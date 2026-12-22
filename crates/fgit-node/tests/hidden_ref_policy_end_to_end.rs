#![forbid(unsafe_code)]
// This suite intentionally transports blobs. Native tags permit those targets;
// commit-only branch roots are exercised in the dedicated ref_roots suites.
//! The hidden-ref policy, proven end to end on the production carrier
//! (`frankengit-jkbo`, acceptance lines 2 and 3).
//!
//! Every other test of this feature builds a policy by hand or sets
//! `AdmissionSnapshot::hidden_refs` directly. None of them shows that a policy a
//! repository actually *stores* reaches the guards, and for most of this bead's
//! life it could not: the rule list lived on a schema major-1 configuration body
//! that [`OneNode`] can neither write nor open, so the feature was correct and
//! inert.
//!
//! The carrier ruling moved the rules into a separate `HiddenRefPolicyBody`
//! named by a `policy_root`, and `frankengit-fg059` gave the incarnation carrier
//! that field at schema 2.1 — the carrier `OneNode::init` actually stages. So
//! the helpers below run the whole chain against the durable store:
//!
//! 1. initialize a repository through the production path;
//! 2. push `refs/tags/visible` and `refs/private/secret`, at two *different*
//!    objects, through the production durable receive path;
//! 3. stage a policy body hiding `refs/private`;
//! 4. stage a 2.1 configuration naming it by `policy_root`, differing from the
//!    configuration the node itself staged *only* by that field;
//! 5. publish a head selecting it, by authenticated exact-predecessor CAS;
//! 6. reopen the node and materialize through `materialize_admission_in`;
//! 7. record what the policy answers, what the production upload-pack view
//!    advertises, and what a real protocol-v2 `ls-refs` session emits.
//!
//! Step 7 is the part no other test reaches. `upload_advertisement_visibility`
//! proves a snapshot-carried policy filters the advertisement, but it hands the
//! view a hand-built snapshot; nothing joined that to a stored policy.
//!
//! # Why every assertion is paired
//!
//! The two read-side tests run the identical repository twice — same refs, same
//! objects, same production push — differing only in whether a policy was ever
//! staged, and assert the *difference* the policy makes rather than an absolute
//! list. That matters two ways. It cannot be satisfied by a view that serves
//! nothing, and it does not have to assume whether `HEAD` is advertised at all:
//! whatever else the advertisement contains must be identical on both sides, and
//! the hidden ref must be the one and only entry that disappears.
//!
//! The write-side test pairs differently, because there the repository has to
//! stay the same: one push beneath the stored rule and one push to a name no
//! rule matches, into the *same* repository under the *same* policy. Without
//! that twin the refusal is equally explained by a repository that refuses every
//! push — and that is not hypothetical, since a malformed stored rule is
//! specified to refuse the whole snapshot rather than one name.
//!
//! The two refs point at *different* blobs on purpose. With one shared object
//! the hidden ref's object id would still be advertised as the visible ref's,
//! and the wire test could not tell "the name is gone" from "the ref is gone".
//! Distinct objects make the object id independently checkable, which is the
//! stronger disclosure: advertising a hidden ref's oid leaks more than the fact
//! that it exists.
//!
//! # What "end to end" does and does not mean here
//!
//! The upload wire test drives `serve_git_daemon_upload_pack` over in-memory
//! streams, answering the `ls-refs` command `git ls-remote` sends over protocol
//! v2. The receive test additionally drives real TCP sessions against
//! `OneNode::serve_git_daemon_once_with_limits`, checking both advertisement
//! visibility and durable publication. These tests stage the stored policy
//! through the authority API, not a CLI configuration command; they do not
//! establish shell-level CLI coverage.
//! Every scenario runs in both native object-format domains, including pack
//! checksums, protocol negotiation, publication and reads after reopen.

use std::convert::Infallible;
use std::io::{self, Cursor, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use fgit_admission::AdmissionLimits;
use fgit_authority::{
    AuthorityLimits, HeadGeneration, HeadKey, HeadRead, IdempotencyKey, StoreInstanceId,
    read_repository_incarnation_configuration_async,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_codec::{DecodeLimits, HiddenRefPolicyBody, RepositoryAuthorityHeadBody, decode_body};
use fgit_crypto::{GitObjectFormat, GitObjectKind, git_object_id, sha1_digest, sha256_digest};
use fgit_git_object::ParseLimits;
use fgit_node::{
    GitDaemonSessionOutcome, GitDaemonSessionTimeout, LoopbackReceiveSession, NodeConfig, OneNode,
    StreamBundleExportQuery, StreamBundleExportRefusal, serve_git_daemon_upload_pack,
};
use fgit_pack::full_bundle::FullBundleHeader;
use fgit_pack::read_streamed_pack;
use fgit_runtime::{BudgetClass, RuntimeProfile};
use fgit_types::cell::ReadLabel;
use fgit_types::{
    DecisionOutcome, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, PrincipalId,
    RefusalCode, RepositoryId, TenantId, TxId,
};
use fgit_wire::receive::{ReceiveContext, ReceiveLimits, SignedPushProfile};
use fgit_wire::visibility::RefVisibility;
use fgit_wire::{
    Capabilities, PackPayloadSource, Packet, UploadPackRepository, WireError, WireLimits,
    encode_packets,
};
use fsqlite_types::cx::Cx as FsqliteCx;

const HEAD_KEY_PREFIX: &[u8] = b"frankengit/node/head/";
const AUTHORITY_DATABASE_FILE: &str = "authority.fsqlite";
const STORE_INSTANCE: StoreInstanceId = StoreInstanceId::from_raw(1);
const REPOSITORY_ID: RepositoryId = RepositoryId::from_bytes([0x0B; 16]);
const VISIBLE_REF: &[u8] = b"refs/tags/visible";
const HIDDEN_REF: &[u8] = b"refs/private/secret";
const HIDE_RULE: &[u8] = b"refs/private";
const VISIBLE_BLOB: &[u8] = b"hidden-ref policy end-to-end: the advertised blob\n";
const HIDDEN_BLOB: &[u8] = b"hidden-ref policy end-to-end: the concealed blob\n";
/// A ref beneath the stored hide rule, created after the policy exists.
const REFUSED_REF: &[u8] = b"refs/private/attempted";
const REFUSED_BLOB: &[u8] = b"hidden-ref policy end-to-end: the refused push blob\n";
/// Its permitted twin: same repository, same policy, a name no rule matches.
const ADMITTED_REF: &[u8] = b"refs/tags/other";
const ADMITTED_BLOB: &[u8] = b"hidden-ref policy end-to-end: the admitted push blob\n";

static NEXT_SCRATCH_DIRECTORY: AtomicU64 = AtomicU64::new(1);

struct ScratchDirectory(PathBuf);

impl ScratchDirectory {
    fn new() -> Self {
        let sequence = NEXT_SCRATCH_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!(
            "frankengit-hidden-ref-policy-e2e-{}-{sequence}",
            std::process::id()
        )))
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(root: PathBuf, format: GitHashAlgorithm) -> NodeConfig {
    NodeConfig::new(root, TenantId::from_bytes([0x4C; 16]), REPOSITORY_ID)
        .with_object_format(format)
}

fn config_for(root: PathBuf, algorithm: GitHashAlgorithm) -> NodeConfig {
    config(root, algorithm)
}

const fn object_format(algorithm: GitHashAlgorithm) -> GitObjectFormat {
    match algorithm {
        GitHashAlgorithm::Sha1 => GitObjectFormat::Sha1,
        GitHashAlgorithm::Sha256 => GitObjectFormat::Sha256,
    }
}

fn zero_oid(algorithm: GitHashAlgorithm) -> String {
    "00".repeat(object_format(algorithm).digest_len())
}

fn authority_path(root: &Path) -> String {
    root.join(AUTHORITY_DATABASE_FILE)
        .into_os_string()
        .into_string()
        .expect("test scratch paths are UTF-8")
}

fn head_key(repository_id: RepositoryId) -> HeadKey {
    let mut bytes = Vec::with_capacity(HEAD_KEY_PREFIX.len() + repository_id.as_bytes().len());
    bytes.extend_from_slice(HEAD_KEY_PREFIX);
    bytes.extend_from_slice(repository_id.as_bytes());
    HeadKey::new(bytes).expect("the fixed node head key is within the key bound")
}

fn visible_oid(format: GitHashAlgorithm) -> GitOid {
    git_object_id(format, GitObjectKind::Blob, VISIBLE_BLOB)
}

fn hidden_oid(format: GitHashAlgorithm) -> GitOid {
    git_object_id(format, GitObjectKind::Blob, HIDDEN_BLOB)
}

fn visible_oid_for(algorithm: GitHashAlgorithm) -> GitOid {
    visible_oid(algorithm)
}

fn hidden_oid_for(algorithm: GitHashAlgorithm) -> GitOid {
    hidden_oid(algorithm)
}

// ---------------------------------------------------------------------------
// Two real refs at two real objects, through the production durable receive path
// ---------------------------------------------------------------------------

fn receive_context(format: GitHashAlgorithm) -> ReceiveContext {
    let limits = ReceiveLimits::default();
    ReceiveContext::new(
        object_format(format),
        Capabilities::parse_v1(
            format!(
                "report-status delete-refs object-format={}",
                format.as_str()
            )
            .as_bytes(),
            &limits.wire,
        )
        .expect("fixed capabilities parse"),
        limits,
        SignedPushProfile::Refuse,
    )
    .expect("fixed receive context is coherent")
}

fn receive_context_for(algorithm: GitHashAlgorithm) -> ReceiveContext {
    receive_context(algorithm)
}

const fn receive_command_caps(algorithm: GitHashAlgorithm) -> &'static str {
    match algorithm {
        GitHashAlgorithm::Sha1 => "report-status",
        GitHashAlgorithm::Sha256 => "report-status object-format=sha256",
    }
}

fn upload_capabilities_for(algorithm: GitHashAlgorithm) -> Capabilities {
    let cap_text = match algorithm {
        GitHashAlgorithm::Sha1 => "agent=hidden-ref-policy-e2e",
        GitHashAlgorithm::Sha256 => "agent=hidden-ref-policy-e2e object-format=sha256",
    };
    Capabilities::parse_v1(cap_text.as_bytes(), &WireLimits::default())
        .expect("deterministic test capabilities")
}

fn object_header(kind: u8, declared_size: usize) -> Vec<u8> {
    let mut remaining = declared_size;
    let mut first = (kind << 4) | u8::try_from(remaining & 0x0f).expect("masked size");
    remaining >>= 4;
    if remaining == 0 {
        return vec![first];
    }
    first |= 0x80;
    let mut header = vec![first];
    while remaining != 0 {
        let mut next = u8::try_from(remaining & 0x7f).expect("masked size");
        remaining >>= 7;
        if remaining != 0 {
            next |= 0x80;
        }
        header.push(next);
    }
    header
}

fn zlib_stored(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).expect("small bounded fixture");
    let mut output = vec![0x78, 0x01, 0x01];
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(&(!length).to_le_bytes());
    output.extend_from_slice(bytes);
    let (adler_a, adler_b) = bytes.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next_a = (a + u32::from(*byte)) % 65_521;
        (next_a, (b + next_a) % 65_521)
    });
    output.extend_from_slice(&((adler_b << 16) | adler_a).to_be_bytes());
    output
}

/// A bounded whole-object pack carrying `bodies` as blobs, in order.
fn blob_pack(format: GitHashAlgorithm, bodies: &[&[u8]]) -> Vec<u8> {
    let count = u32::try_from(bodies.len()).expect("small bounded fixture");
    let mut pack = b"PACK\0\0\0\x02".to_vec();
    pack.extend_from_slice(&count.to_be_bytes());
    for body in bodies {
        pack.extend_from_slice(&object_header(3, body.len()));
        pack.extend_from_slice(&zlib_stored(body));
    }
    match format {
        GitHashAlgorithm::Sha1 => {
            let trailer = sha1_digest(&pack);
            pack.extend_from_slice(&trailer);
        }
        GitHashAlgorithm::Sha256 => {
            let trailer = sha256_digest(&pack);
            pack.extend_from_slice(&trailer);
        }
    }
    pack
}

fn blob_pack_for(algorithm: GitHashAlgorithm, bodies: &[&[u8]]) -> Vec<u8> {
    blob_pack(algorithm, bodies)
}

/// Drives one complete receive session through the production durable path and
/// returns its authenticated per-command outcomes.
///
/// `creations` are `(ref name, blob body)` pairs; each ref is created from the
/// zero id at the blob's native identity, and the pack carries exactly those
/// blobs. The session re-materializes internally through the node's own
/// projection, so the policy the guard sees is the one the repository stores at
/// the moment of the push, not one this helper supplies.
fn push_for(
    node: &OneNode,
    algorithm: GitHashAlgorithm,
    creations: &[(&[u8], &[u8])],
    idempotency_key: &[u8],
) -> Vec<DecisionOutcome> {
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("the current head materializes before a receive");

    let zero = zero_oid(algorithm);
    let caps = receive_command_caps(algorithm);
    let mut packets = Vec::with_capacity(creations.len() + 1);
    for (index, (name, body)) in creations.iter().enumerate() {
        let name = String::from_utf8(name.to_vec()).expect("fixed ASCII ref name");
        let oid = git_object_id(algorithm, GitObjectKind::Blob, body);
        // Only the first command carries the capability suffix, as a client does.
        let command = if index == 0 {
            format!("{zero} {oid} {name}\0{caps}")
        } else {
            format!("{zero} {oid} {name}")
        };
        packets.push(Packet::Data(command.into_bytes()));
    }
    packets.push(Packet::Flush);

    let bodies: Vec<&[u8]> = creations.iter().map(|(_, body)| *body).collect();
    let mut input =
        encode_packets(&packets, &WireLimits::default()).expect("bounded command packets encode");
    input.extend_from_slice(&blob_pack_for(algorithm, &bodies));

    let mut live = || true;
    let outcome = node
        .runtime()
        .block_on(
            node.receive_loopback_pack_durable_in(
                &node.request_context(),
                &LoopbackReceiveSession::authenticated(
                    PrincipalId::from_bytes([0x73; 16]),
                    IdempotencyKey::new(idempotency_key.to_vec())
                        .expect("bounded retry key constructs"),
                ),
                &materialized,
                receive_context_for(algorithm),
                &input,
                ParseLimits {
                    tree_reference_bytes: object_format(algorithm).digest_len(),
                    ..ParseLimits::default()
                },
                AdmissionLimits::default(),
                &mut live,
            ),
        )
        .expect("the verified raw pack reaches durable admission");

    outcome
        .commands
        .iter()
        .map(|command| command.terminal.outcome)
        .collect()
}

fn push(
    node: &OneNode,
    creations: &[(&[u8], &[u8])],
    idempotency_key: &[u8],
) -> Vec<DecisionOutcome> {
    push_for(node, node.object_format(), creations, idempotency_key)
}

/// Publishes [`VISIBLE_REF`] and [`HIDDEN_REF`] at two distinct objects.
///
/// Both refs are created BEFORE any policy exists, which is the only order that
/// makes the later assertions meaningful: a push to an already-hidden ref is
/// refused, so a policy staged first would leave nothing to hide.
fn push_two_refs_for(node: &OneNode, algorithm: GitHashAlgorithm) {
    assert_ne!(
        visible_oid_for(algorithm),
        hidden_oid_for(algorithm),
        "the fixture objects must differ, or the object-id assertions are vacuous"
    );
    let outcomes = push_for(
        node,
        algorithm,
        &[(VISIBLE_REF, VISIBLE_BLOB), (HIDDEN_REF, HIDDEN_BLOB)],
        b"hidden-ref-policy-end-to-end-genesis",
    );

    assert_eq!(outcomes.len(), 2);
    for outcome in &outcomes {
        assert!(
            matches!(outcome, DecisionOutcome::Committed { .. }),
            "both fixture refs must be published before any policy exists, got {outcome:?}"
        );
    }
}

fn push_two_refs(node: &OneNode) {
    push_two_refs_for(node, node.object_format());
}

// ---------------------------------------------------------------------------
// A policy the repository DURABLY STORES
// ---------------------------------------------------------------------------

/// Stages a policy hiding `rules` and republishes the head's configuration at
/// schema 2.1 naming it by `policy_root`.
///
/// The republished configuration is read back from the one the node itself
/// staged and differs from it ONLY by `policy_root`. Any other difference would
/// make a passing assertion ambiguous: a changed `root_layout` or
/// `repository_incarnation_id` would fail materialization for its own reasons,
/// and a coincidentally different one could pass for the wrong reason.
fn publish_policy(root: &Path, repository_id: RepositoryId, rules: &[&[u8]]) {
    let runtime = RuntimeProfile::production(1)
        .build()
        .expect("the bounded test runtime builds");
    {
        let cx = FsqliteCx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let mut store = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                authority_path(root),
                STORE_INSTANCE,
                AuthorityLimits::default(),
            ))
            .expect("the persistent authority store reopens");

        let head_key = head_key(repository_id);
        let HeadRead::Present(receipt) = runtime
            .block_on(store.read_head(&cx, &head_key))
            .expect("the initialized repository has a persistent authority head")
        else {
            panic!("the initialized repository unexpectedly has no authority head");
        };
        let advanced: RepositoryAuthorityHeadBody =
            decode_body(receipt.body(), DecodeLimits::DEFAULT)
                .expect("the current authority head decodes");

        let existing = runtime
            .block_on(read_repository_incarnation_configuration_async(
                &store,
                &cx,
                &advanced.configuration_root,
            ))
            .expect("the head names a resolvable incarnation configuration");
        assert!(
            existing.policy_root.is_none(),
            "the node's own configuration must start policy-free, or this test \
             could pass against a policy it did not stage"
        );

        let policy = HiddenRefPolicyBody {
            rules: rules.iter().map(|rule| rule.to_vec()).collect(),
        };
        let tx_id = TxId::from_digest(
            DigestAlgorithmId::try_new(2).expect("valid slot"),
            fgit_types::CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0x55; 32]).expect("32 bytes"),
        );
        runtime
            .block_on(
                fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                    &store,
                    &cx,
                    &head_key,
                    TenantId::from_bytes([0x4C; 16]),
                    Some(&policy),
                    tx_id,
                ),
            )
            .expect("the authenticated exact-predecessor CAS publishes the policy-bearing head");

        runtime
            .block_on(store.close(&cx))
            .expect("the persistent authority worker closes before node reopen");
    }
    assert!(
        runtime.join_root(Duration::from_secs(5)),
        "the authority mutation runtime reaches quiescence"
    );
}

// ---------------------------------------------------------------------------
// A real protocol-v2 ls-refs session, the command `git ls-remote` issues
// ---------------------------------------------------------------------------

struct EmptyPayload;

impl PackPayloadSource for EmptyPayload {
    fn next_chunk(&mut self, _maximum_chunk_bytes: usize) -> Result<Option<Vec<u8>>, WireError> {
        Ok(None)
    }
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut framed = format!("{:04x}", payload.len() + 4).into_bytes();
    framed.extend_from_slice(payload);
    framed
}

/// A v2 greeting, one `ls-refs` command, a flush — the exchange `git ls-remote`
/// performs and nothing more.
fn ls_refs_session(format: GitHashAlgorithm) -> Vec<u8> {
    let mut payload = b"git-upload-pack /demo.git\0".to_vec();
    payload.extend_from_slice(b"version=2\0");
    let mut wire = frame(&payload);
    wire.extend_from_slice(&frame(b"command=ls-refs"));
    wire.extend_from_slice(&frame(
        format!("object-format={}", format.as_str()).as_bytes(),
    ));
    wire.extend_from_slice(b"0001");
    wire.extend_from_slice(b"0000");
    wire
}

// ---------------------------------------------------------------------------
// One repository, observed three ways
// ---------------------------------------------------------------------------

/// What one repository shows a principal.
struct Observed {
    ref_count: usize,
    hides_hidden: bool,
    hides_visible: bool,
    advertised: Vec<Vec<u8>>,
    receive_advertised: Vec<Vec<u8>>,
    served: Vec<u8>,
}

/// Builds a repository storing `rules` (or storing no policy at all) and records
/// what it answers, then shuts the node down.
///
/// The upload-pack view comes from
/// `OneNode::durable_admission_upload_pack_repository_in`, the production
/// entrypoint, rather than from re-composing materialization and
/// `from_snapshot` here. Re-composing them would test my own assembly instead of
/// the node's.
/// Initializes a repository, publishes both fixture refs, optionally stores a
/// policy, and reopens through the production path.
///
/// The scratch directory is returned because it must outlive the node.
fn open_repository(
    format: GitHashAlgorithm,
    rules: Option<&[&[u8]]>,
) -> (ScratchDirectory, OneNode) {
    let scratch = ScratchDirectory::new();
    let node_config = config(scratch.0.clone(), format);

    let (mut created, _) =
        OneNode::init(node_config.clone()).expect("the genesis configuration persists");
    created
        .bring_into_service(HeadGeneration::FIRST)
        .expect("the initialized node enters service");
    push_two_refs_for(&created, format);
    created.shutdown().expect("the initialized node quiesces");

    if let Some(rules) = rules {
        publish_policy(&scratch.0, REPOSITORY_ID, rules);
    }

    let mut node = OneNode::open_existing(node_config).expect("the published head opens");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("the reopened node enters service");
    (scratch, node)
}

fn open_repository_for(
    algorithm: GitHashAlgorithm,
    rules: Option<&[&[u8]]>,
) -> (ScratchDirectory, OneNode) {
    open_repository(algorithm, rules)
}

fn observe_for(format: GitHashAlgorithm, rules: Option<&[&[u8]]>) -> Observed {
    let (_scratch, node) = open_repository(format, rules);

    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("the authenticated head materializes");
    let ref_count = materialized.snapshot().refs.len();
    let hides_hidden = materialized.snapshot().hidden_refs.hides(HIDDEN_REF);
    let hides_visible = materialized.snapshot().hidden_refs.hides(VISIBLE_REF);
    drop(materialized);

    let repository = node
        .runtime()
        .block_on(node.durable_admission_upload_pack_repository_in(
            &node.request_context(),
            &WireLimits::default(),
        ))
        .expect("the materialized snapshot becomes an upload-pack view");
    let advertised: Vec<Vec<u8>> = repository
        .advertised_refs()
        .iter()
        .map(|reference| reference.name.clone())
        .collect();

    // The push advertisement through the production labelled-read entrypoint,
    // which composes the materialized snapshot with the receive-side
    // advertisement type exactly as the daemon's receive lane does. The
    // caller supplies no additional hiding view, so what remains is precisely
    // the repository's stored policy.
    let receive_advertisement = node
        .runtime()
        .block_on(node.labelled_advertisement_in(
            &node.request_context(),
            &RefVisibility::new(),
            &WireLimits::default(),
            ReadLabel::current(),
        ))
        .expect("a serving cell answers a current labelled read");
    let receive_advertised = receive_advertisement
        .refs()
        .iter()
        .map(|reference| reference.name.clone())
        .collect();

    let mut served = Vec::new();
    let outcome = serve_git_daemon_upload_pack(
        &mut Cursor::new(ls_refs_session(format)),
        &mut served,
        &repository,
        upload_capabilities_for(format),
        WireLimits::default(),
        |_request, _pack_request| -> Result<EmptyPayload, Infallible> { Ok(EmptyPayload) },
    )
    .expect("an ls-refs-only session completes without a pack");
    assert!(
        !matches!(outcome, GitDaemonSessionOutcome::Pack(_)),
        "an ls-refs-only session must not produce a pack"
    );

    node.shutdown().expect("the node quiesces");

    Observed {
        ref_count,
        hides_hidden,
        hides_visible,
        advertised,
        receive_advertised,
        served,
    }
}

fn observe(rules: Option<&[&[u8]]>) -> Observed {
    observe_for(GitHashAlgorithm::Sha1, rules)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

// ---------------------------------------------------------------------------
// The property, each half paired with the identical repository storing nothing
// ---------------------------------------------------------------------------

#[test]
fn a_stored_policy_reaches_the_snapshot_and_removes_exactly_that_ref_from_the_advertisement() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        assert_stored_policy_advertisement(format);
    }
}

fn assert_stored_policy_advertisement(format: GitHashAlgorithm) {
    let without = observe_for(format, None);
    let with = observe_for(format, Some(&[HIDE_RULE]));

    // The refs exist on both sides. Without this the omission below is also
    // satisfied by a repository that never published the ref at all.
    assert_eq!(
        without.ref_count, 2,
        "the twin repository publishes both refs"
    );
    assert_eq!(
        with.ref_count, 2,
        "hiding is a view over canonical state, not a deletion from it"
    );

    // Acceptance line 2, at the only site that decides anything in production:
    // the policy the repository STORES reaches the materialized snapshot.
    assert!(
        with.hides_hidden,
        "a rule the repository stores must reach the materialized snapshot — if \
         this fails, the feature is inert no matter how many unit tests pass"
    );
    assert!(
        !with.hides_visible,
        "a ref no stored rule names must stay visible"
    );
    // The repository-level permitted twin. Without it, `hides_hidden` above is
    // also satisfied by a pipeline that hides `refs/private` for some reason
    // unrelated to anything the repository stores.
    assert!(
        !without.hides_hidden,
        "a repository that stores no policy must hide nothing"
    );
    assert!(!without.hides_visible);

    // Acceptance line 3, fetch half, stated as the difference the policy makes.
    // Exact rather than "does not contain", and difference rather than absolute,
    // so it cannot pass against a view that serves nothing and does not have to
    // assume whether HEAD is advertised.
    assert!(
        without
            .advertised
            .iter()
            .any(|name| name.as_slice() == HIDDEN_REF),
        "the twin must advertise the hidden ref, or the omission proves nothing; \
         got {:?}",
        names(&without.advertised)
    );
    let expected: Vec<Vec<u8>> = without
        .advertised
        .iter()
        .filter(|name| name.as_slice() != HIDDEN_REF)
        .cloned()
        .collect();
    assert_eq!(
        names(&with.advertised),
        names(&expected),
        "the stored policy must remove the hidden ref from the production fetch \
         advertisement and change nothing else"
    );

    // Acceptance line 3, push-advertisement half, through the production
    // labelled receive entrypoint: the same stored policy must remove the
    // hidden ref there too, and change nothing else.
    assert!(
        without
            .receive_advertised
            .iter()
            .any(|name| name.as_slice() == HIDDEN_REF),
        "the twin's push advertisement must name the hidden ref, or the \
         omission proves nothing; got {:?}",
        names(&without.receive_advertised)
    );
    let expected_receive: Vec<Vec<u8>> = without
        .receive_advertised
        .iter()
        .filter(|name| name.as_slice() != HIDDEN_REF)
        .cloned()
        .collect();
    assert_eq!(
        names(&with.receive_advertised),
        names(&expected_receive),
        "the stored policy must remove the hidden ref from the production push \
         advertisement and change nothing else"
    );
}

#[test]
fn a_stored_policy_keeps_the_hidden_name_and_object_id_out_of_a_real_ls_refs_session() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        assert_stored_policy_ls_refs(format);
    }
}

fn assert_stored_policy_ls_refs(format: GitHashAlgorithm) {
    // The closest reachable thing to `git ls-remote`: the exact serve function
    // `fg serve` calls, answering the exact command `git ls-remote` sends, with
    // the policy resolved from durable storage rather than handed in.
    //
    // Asserted on the SERVED BYTES rather than on a parsed ref list, because the
    // property is that nothing about the ref reaches the client — a ref filtered
    // out of one section but named in another would still be a disclosure.
    let without = observe_for(format, None);
    let with = observe_for(format, Some(&[HIDE_RULE]));

    let hidden_oid = hidden_oid(format).to_string().into_bytes();
    let visible_oid = visible_oid(format).to_string().into_bytes();

    // The twin first: this is what makes every absence below evidence.
    assert!(
        contains(&without.served, HIDDEN_REF),
        "with no stored policy the ls-refs session must list the hidden ref, or \
         its absence below is attributable to something other than the policy; \
         got {}",
        String::from_utf8_lossy(&without.served)
    );
    assert!(
        contains(&without.served, &hidden_oid),
        "with no stored policy the ls-refs session must carry its object id too"
    );

    assert!(
        !contains(&with.served, HIDDEN_REF),
        "the hidden ref's name must not appear anywhere in the bytes an ls-remote \
         client reads; got {}",
        String::from_utf8_lossy(&with.served)
    );
    // Strictly more than the name: advertising a hidden ref's object id leaks
    // what the ref points at, which is worse than leaking that it exists. The
    // two fixture refs deliberately name different objects so this is checkable
    // at all.
    assert!(
        !contains(&with.served, &hidden_oid),
        "the hidden ref's object id must not appear either; got {}",
        String::from_utf8_lossy(&with.served)
    );

    // The permitted twin inside the same session: an implementation that
    // answered nothing would satisfy both absences above.
    assert!(
        contains(&with.served, VISIBLE_REF),
        "the visible ref must still be listed; got {}",
        String::from_utf8_lossy(&with.served)
    );
    assert!(
        contains(&with.served, &visible_oid),
        "the visible ref's object id must still be served"
    );
}

#[test]
fn a_stored_policy_excludes_hidden_only_objects_from_streamed_bundles_even_if_caller_unhides() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        assert_stored_policy_bundle(format);
    }
}

fn assert_stored_policy_bundle(format: GitHashAlgorithm) {
    for stored in [false, true] {
        let rules = [HIDE_RULE];
        let (_scratch, node) = open_repository(format, stored.then_some(rules.as_slice()));
        let before = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .expect("the authenticated source materializes");
        assert_eq!(before.snapshot().refs.len(), 2);
        assert_eq!(before.snapshot().hidden_refs.hides(HIDDEN_REF), stored);
        assert!(
            node.read_git_object(hidden_oid(format)).is_ok(),
            "the hidden object is physically present"
        );

        // The caller explicitly permits this prefix after hiding it locally.
        // That local exception may never remove a canonical stored hide rule.
        let mut caller = RefVisibility::default();
        caller.push_rule(HIDE_RULE, &WireLimits::default()).unwrap();
        caller
            .push_rule(b"!refs/private", &WireLimits::default())
            .unwrap();
        assert!(!caller.hides(HIDDEN_REF));
        let request = node.request_context();
        let query = StreamBundleExportQuery {
            expected_head: Some(before.basis().id()),
            ..Default::default()
        };
        let mut bytes = Vec::new();
        let selected = node
            .runtime()
            .block_on(node.export_full_git_bundle_stream_in(
                &request,
                &caller,
                query.clone(),
                &mut bytes,
            ))
            .expect("the permitted source streams");
        assert_eq!(selected.head(), before.basis().id());
        assert_eq!(selected.generation(), before.basis().generation());
        let mut input = Cursor::new(&bytes);
        let header =
            FullBundleHeader::read(&mut input, query.limits.envelope, &mut || true).unwrap();
        let names: Vec<&[u8]> = header
            .references()
            .iter()
            .map(|reference| reference.name().as_bytes())
            .collect();
        let expected_names = if stored {
            vec![VISIBLE_REF]
        } else {
            vec![HIDDEN_REF, VISIBLE_REF]
        };
        assert_eq!(names, expected_names);
        assert!(header.head().is_none());
        let mut objects = std::collections::BTreeSet::new();
        read_streamed_pack(
            &mut input,
            header.format(),
            &query.limits.pack,
            &mut || true,
            |entry| -> Result<(), io::Error> {
                let kind = fgit_pack::object_type_from_base_entry(entry.entry.header.kind).unwrap();
                let id = git_object_id(header.format(), kind, &entry.entry.inflated);
                assert!(objects.insert(id));
                Ok(())
            },
        )
        .expect("the native streamed reader verifies every emitted object and pack checksum");
        let mut expected_objects = std::collections::BTreeSet::from([visible_oid(format)]);
        if !stored {
            expected_objects.insert(hidden_oid(format));
        }
        assert_eq!(objects, expected_objects);
        assert_eq!(
            usize::try_from(selected.receipt().object_count()).unwrap(),
            expected_objects.len()
        );
        assert_eq!(
            selected.receipt().bundle_sha256(),
            fgit_crypto::sha256_digest(&bytes)
        );
        if stored {
            caller
                .push_rule(VISIBLE_REF, &WireLimits::default())
                .unwrap();
            let mut rejected_output = Vec::new();
            let result = node
                .runtime()
                .block_on(node.export_full_git_bundle_stream_in(
                    &request,
                    &caller,
                    query,
                    &mut rejected_output,
                ));
            assert!(matches!(result, Err(StreamBundleExportRefusal::Source(_))));
            assert!(rejected_output.is_empty());
        }
        let after = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .expect("the source remains readable");
        assert_eq!(after.basis(), before.basis());
        assert_eq!(after.snapshot().refs, before.snapshot().refs);
        node.shutdown().expect("the exporting node quiesces");
    }
}

#[test]
fn a_stored_policy_refuses_a_push_beneath_the_hidden_prefix_and_admits_its_twin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        assert_stored_policy_push(format);
    }
}

fn assert_stored_policy_push(format: GitHashAlgorithm) {
    // Acceptance line 3's push half, from DURABLE storage. `fgit-admission`
    // already proves a stored rule list drives the guard, but it builds the
    // snapshot in memory after a codec round trip. This drives the production
    // receive path against a repository that genuinely stores the policy, so the
    // guard sees a policy the node resolved for itself.
    //
    // Note the receive path re-materializes through the node's own projection
    // rather than trusting the `MaterializedAdmission` a caller hands it, so the
    // policy consulted here is the repository's at the moment of the push.
    let (scratch, node) = open_repository(format, Some(&[HIDE_RULE]));
    let staged = || {
        std::fs::read_dir(scratch.0.join("staging"))
            .expect("the node's staging directory exists")
            .count()
    };
    let blob = |body: &[u8]| git_object_id(format, GitObjectKind::Blob, body);

    let refused = push(
        &node,
        &[(REFUSED_REF, REFUSED_BLOB)],
        b"hidden-ref-policy-end-to-end-refused",
    );
    assert_eq!(refused.len(), 1);
    assert!(
        matches!(
            refused[0],
            DecisionOutcome::Refused {
                code: RefusalCode::HiddenRefUnauthorized,
                ..
            }
        ),
        "a push creating a ref beneath the stored hide rule must be refused as \
         hidden-ref-unauthorized, got {:?}",
        refused[0]
    );
    // Neither the hidden-ref refusal nor a stale-info refusal of a pack of the
    // same size publishes or keeps an object: both stage alike and skip only
    // the link, so the refusal discloses nothing by what it stores
    // (frankengit-tz5z).
    assert!(node.read_git_object(blob(REFUSED_BLOB)).is_err());
    assert_eq!(staged(), 0);
    let stale_blob = b"hidden-ref policy end-to-end: the stale push blob..\n";
    assert_eq!(stale_blob.len(), REFUSED_BLOB.len());
    let stale = push(
        &node,
        &[(VISIBLE_REF, stale_blob)],
        b"hidden-ref-policy-end-to-end-stale",
    );
    assert!(
        matches!(
            stale[..],
            [DecisionOutcome::Refused {
                code: RefusalCode::ExpectedOldRefMismatch,
                ..
            }]
        ),
        "recreating an existing visible ref must be refused as stale, got {stale:?}"
    );
    assert!(node.read_git_object(blob(stale_blob)).is_err());
    assert_eq!(staged(), 0);

    // The permitted twin, in the SAME repository under the SAME stored policy,
    // differing only in the ref name. Without it the refusal above is equally
    // explained by a repository that refuses every push — and that is not a
    // hypothetical, since a malformed stored rule is specified to refuse the
    // whole snapshot rather than one name.
    let admitted = push(
        &node,
        &[(ADMITTED_REF, ADMITTED_BLOB)],
        b"hidden-ref-policy-end-to-end-admitted",
    );
    assert_eq!(admitted.len(), 1);
    assert!(
        matches!(admitted[0], DecisionOutcome::Committed { .. }),
        "a push to a ref no stored rule names must still commit, got {:?}",
        admitted[0]
    );
    assert!(node.read_git_object(blob(ADMITTED_BLOB)).is_ok());
    assert_eq!(staged(), 0);

    node.shutdown().expect("the node quiesces");
}

#[test]
fn a_stored_policy_filters_live_daemon_receive_and_refuses_hidden_publication() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        assert_stored_policy_daemon(format);
    }
}

fn assert_stored_policy_daemon(format: GitHashAlgorithm) {
    fn read_through_flush(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
        let mut collected = Vec::new();
        loop {
            let mut header = [0_u8; 4];
            stream.read_exact(&mut header)?;
            collected.extend_from_slice(&header);
            if &header == b"0000" {
                return Ok(collected);
            }
            let text = std::str::from_utf8(&header).map_err(io::Error::other)?;
            let length = usize::from_str_radix(text, 16).map_err(io::Error::other)?;
            if length < 4 || collected.len() + length > 64 * 1024 {
                return Err(io::Error::other("invalid or oversized fixture response"));
            }
            let start = collected.len();
            collected.resize(start + length - 4, 0);
            stream.read_exact(&mut collected[start..])?;
        }
    }

    fn session(
        scratch: &ScratchDirectory,
        format: GitHashAlgorithm,
        target: &[u8],
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let timeout = Duration::from_secs(30);
        let oid = git_object_id(format, GitObjectKind::Blob, REFUSED_BLOB);
        let target = std::str::from_utf8(target).map_err(io::Error::other)?;
        // Both pushes carry the same valid blob; only the destination differs.
        let zero_oid = "00".repeat(format.digest_len());
        let mut body = frame(
            format!(
                "{zero_oid} {oid} {target}\0report-status object-format={}",
                format.as_str()
            )
            .as_bytes(),
        );
        body.extend_from_slice(b"0000");
        body.extend_from_slice(&blob_pack(format, &[REFUSED_BLOB]));

        let listener = TcpListener::bind("127.0.0.1:0")?;
        // Queue the connection before starting the server, so accept cannot be
        // stranded by a client-side connect failure.
        let mut client = TcpStream::connect_timeout(&listener.local_addr()?, timeout)?;
        client.set_read_timeout(Some(timeout))?;
        client.set_write_timeout(Some(timeout))?;
        let configuration = config(scratch.0.clone(), format)
            .with_git_daemon_receive_principal(PrincipalId::from_bytes([0x73; 16]))
            .with_git_daemon_session_timeout(
                GitDaemonSessionTimeout::try_new(timeout).map_err(io::Error::other)?,
            );
        let mut node = OneNode::open_existing(configuration).map_err(io::Error::other)?;
        if let Err(error) = node.bring_into_service(HeadGeneration::FIRST) {
            let shutdown = node.shutdown();
            shutdown.map_err(io::Error::other)?;
            return Err(io::Error::other(error));
        }
        let mut greeting = b"git-receive-pack ".to_vec();
        greeting.extend_from_slice(node.git_daemon_repository_path().as_bytes());
        greeting.extend_from_slice(b"\0host=loopback\0");
        let greeting = frame(&greeting);
        let server = thread::spawn(move || {
            // Even a server panic must release the repository before the test
            // observes it; client errors below likewise cannot bypass joining.
            let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                node.serve_git_daemon_once_with_limits(&listener, WireLimits::default())
                    .map(|_| ())
                    .map_err(io::Error::other)
            }));
            let shutdown = node.shutdown().map_err(io::Error::other);
            shutdown?;
            served.map_err(|_| io::Error::other("receive daemon panicked"))?
        });
        let exchange = (|| {
            client.write_all(&greeting)?;
            let advertisement = read_through_flush(&mut client)?;
            client.write_all(&body)?;
            let report = read_through_flush(&mut client)?;
            Ok((advertisement, report))
        })();
        let _ = client.shutdown(Shutdown::Both);
        drop(client);
        let served = server
            .join()
            .map_err(|_| io::Error::other("server thread panicked"));
        // All assertions in the caller happen after socket cleanup, join, and
        // node shutdown, including when a read or write has timed out.
        served??;
        exchange
    }

    let (without_scratch, without_node) = open_repository(format, None);
    without_node
        .shutdown()
        .expect("the no-policy fixture quiesces");
    let without = session(&without_scratch, format, REFUSED_REF)
        .expect("the no-policy daemon completes a valid push");

    let (scratch, node) = open_repository(format, Some(&[HIDE_RULE]));
    node.shutdown().expect("the stored-policy fixture quiesces");
    let refused = session(&scratch, format, REFUSED_REF)
        .expect("the daemon reports the hidden target refusal");
    let admitted = session(&scratch, format, ADMITTED_REF)
        .expect("the same daemon policy admits the permitted twin");

    let mut node = OneNode::open_existing(config(scratch.0.clone(), format))
        .expect("the daemon's persisted head reopens");
    let refs = node
        .bring_into_service(HeadGeneration::FIRST)
        .map_err(|error| error.to_string())
        .and_then(|()| {
            node.runtime()
                .block_on(node.materialize_admission_in(&node.request_context()))
                .map(|materialized| materialized.snapshot().refs.clone())
                .map_err(|error| error.to_string())
        });
    let shutdown = node.shutdown();
    shutdown.expect("the verifying node quiesces before assertions");
    let refs = refs.expect("the reopened authenticated head materializes");

    let hidden_oid_text = hidden_oid(format).to_string();
    let visible_oid_text = visible_oid(format).to_string();
    assert!(contains(&without.0, HIDDEN_REF));
    assert!(contains(&without.0, hidden_oid_text.as_bytes()));
    assert!(contains(&without.0, VISIBLE_REF));
    assert!(contains(&without.0, visible_oid_text.as_bytes()));
    for advertisement in [&refused.0, &admitted.0] {
        assert!(!contains(advertisement, HIDDEN_REF));
        assert!(!contains(advertisement, hidden_oid_text.as_bytes()));
        assert!(contains(advertisement, VISIBLE_REF));
        assert!(contains(advertisement, visible_oid_text.as_bytes()));
        assert!(contains(advertisement, b"report-status"));
    }

    let refused_name = std::str::from_utf8(REFUSED_REF).expect("ASCII fixture ref");
    let admitted_name = std::str::from_utf8(ADMITTED_REF).expect("ASCII fixture ref");
    assert!(contains(&without.1, &frame(b"unpack ok\n")));
    assert!(contains(
        &without.1,
        &frame(format!("ok {refused_name}\n").as_bytes())
    ));
    assert!(contains(&refused.1, &frame(b"unpack ok\n")));
    assert!(contains(
        &refused.1,
        format!("ng {refused_name} ").as_bytes()
    ));
    assert!(!contains(
        &refused.1,
        &frame(format!("ok {refused_name}\n").as_bytes())
    ));
    assert!(contains(&admitted.1, &frame(b"unpack ok\n")));
    assert!(contains(
        &admitted.1,
        &frame(format!("ok {admitted_name}\n").as_bytes())
    ));
    for report in [&refused.1, &admitted.1] {
        // Echoing REFUSED_REF is not disclosure: the client supplied it. The
        // existing hidden name and its current object id were never supplied.
        assert!(!contains(report, HIDDEN_REF));
        assert!(!contains(report, hidden_oid_text.as_bytes()));
    }

    let hidden = fgit_types::RefName::try_new(HIDDEN_REF).expect("valid fixture ref");
    let attempted = fgit_types::RefName::try_new(REFUSED_REF).expect("valid fixture ref");
    let allowed = fgit_types::RefName::try_new(ADMITTED_REF).expect("valid fixture ref");
    assert_eq!(refs.get(&hidden), Some(&hidden_oid(format)));
    assert!(!refs.contains_key(&attempted));
    let expected = git_object_id(format, GitObjectKind::Blob, REFUSED_BLOB);
    assert_eq!(refs.get(&allowed), Some(&expected));
}

/// Ref names as lossy text, so an assertion failure is readable.
fn names(refs: &[Vec<u8>]) -> Vec<String> {
    refs.iter()
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect()
}

/// Configuration publication may be the first decision in a repository.
/// Later hidden-ref refusals and visible-ref commits extend that same outcome
/// history, including after the durable authority is closed and reopened.
#[test]
fn pushes_after_a_first_policy_publication_commit_before_and_after_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let node_config = config(scratch.0.clone(), format);
        let (created, _) = OneNode::init(node_config.clone()).unwrap();
        created.shutdown().unwrap();
        publish_policy(&scratch.0, REPOSITORY_ID, &[HIDE_RULE]);

        let mut node = OneNode::open_existing(node_config.clone()).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let refused = push(
            &node,
            &[(REFUSED_REF, REFUSED_BLOB)],
            b"policy-first-hidden-push",
        );
        assert!(matches!(
            refused.as_slice(),
            [DecisionOutcome::Refused {
                code: RefusalCode::HiddenRefUnauthorized,
                ..
            }]
        ));
        let committed = push(
            &node,
            &[(ADMITTED_REF, ADMITTED_BLOB)],
            b"policy-first-visible-push",
        );
        assert!(matches!(
            committed.as_slice(),
            [DecisionOutcome::Committed { .. }]
        ));
        node.shutdown().unwrap();

        let mut reopened = OneNode::open_existing(node_config).unwrap();
        reopened.bring_into_service(HeadGeneration::FIRST).unwrap();
        assert!(
            reopened
                .read_git_object(git_object_id(format, GitObjectKind::Blob, ADMITTED_BLOB))
                .is_ok()
        );
        let committed = push(
            &reopened,
            &[(VISIBLE_REF, VISIBLE_BLOB)],
            b"policy-first-push-after-reopen",
        );
        assert!(matches!(
            committed.as_slice(),
            [DecisionOutcome::Committed { .. }]
        ));
        reopened.shutdown().unwrap();
    }
}

/// A node whose first publication is a production forge write, not a receive,
/// still admits pushes, before and after a reopen: each later batch folds its
/// decisions into the cumulative outcome index the forge publication left
/// (frankengit-zooz). That a root carried forward is refused is pinned in
/// fgit-authority's outcome_index cumulative_publication tests.
#[test]
fn pushes_after_a_first_forge_publication_commit_before_and_after_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        assert_first_forge_publication(format);
    }
}

fn assert_first_forge_publication(format: GitHashAlgorithm) {
    use fgit_forge::{
        ExpectedVersion, IssueNumber,
        event::issue::{IssueAction, IssueCommand},
    };

    let scratch = ScratchDirectory::new();
    let node_config = config(scratch.0.clone(), format);
    let (mut created, _) =
        OneNode::init(node_config.clone()).expect("the genesis configuration persists");
    created
        .bring_into_service(HeadGeneration::FIRST)
        .expect("the initialized node enters service");

    let command = IssueCommand {
        number: IssueNumber::try_new(1).expect("issue number one"),
        expected_version: ExpectedVersion::NewStream,
        action: IssueAction::Open {
            title: "first publication".into(),
            body: "A forge write before any receive.".into(),
            labels: vec![],
        },
    };
    let session = LoopbackReceiveSession::authenticated(
        PrincipalId::from_bytes([0x74; 16]),
        IdempotencyKey::new(b"zooz-first-forge-publication".to_vec())
            .expect("bounded retry key constructs"),
    );
    let (_, issue) = created
        .runtime()
        .block_on(created.admit_issue_durable_in(
            &created.request_context(),
            &session,
            &command,
            AdmissionLimits::default(),
        ))
        .expect("the issue reaches durable admission");
    assert!(matches!(issue.outcome, DecisionOutcome::Committed { .. }));

    // The first receive after the forge publication.
    push_two_refs(&created);
    created.shutdown().expect("the node quiesces");

    let mut node = OneNode::open_existing(node_config).expect("the published head opens");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("the reopened node enters service");
    let outcomes = push(
        &node,
        &[(ADMITTED_REF, ADMITTED_BLOB)],
        b"zooz-push-after-reopen",
    );
    assert_eq!(outcomes.len(), 1);
    assert!(
        matches!(outcomes[0], DecisionOutcome::Committed { .. }),
        "a push after the reopen commits, got {:?}",
        outcomes[0]
    );
    node.shutdown().expect("the reopened node quiesces");
}

// ---------------------------------------------------------------------------
// SHA-256 parity and policy-first / forge-first reopen coverage (frankengit-zooz)
// ---------------------------------------------------------------------------

#[test]
fn sha256_stored_policy_reaches_snapshot_ls_refs_and_streamed_bundle() {
    let algorithm = GitHashAlgorithm::Sha256;
    let without = observe_for(algorithm, None);
    let with = observe_for(algorithm, Some(&[HIDE_RULE]));

    assert_eq!(without.ref_count, 2);
    assert_eq!(with.ref_count, 2);
    assert!(with.hides_hidden);
    assert!(!with.hides_visible);
    assert!(!without.hides_hidden);
    assert!(!without.hides_visible);

    assert!(
        without
            .advertised
            .iter()
            .any(|name| name.as_slice() == HIDDEN_REF)
    );
    let expected: Vec<Vec<u8>> = without
        .advertised
        .iter()
        .filter(|name| name.as_slice() != HIDDEN_REF)
        .cloned()
        .collect();
    assert_eq!(names(&with.advertised), names(&expected));

    let expected_receive: Vec<Vec<u8>> = without
        .receive_advertised
        .iter()
        .filter(|name| name.as_slice() != HIDDEN_REF)
        .cloned()
        .collect();
    assert_eq!(names(&with.receive_advertised), names(&expected_receive));

    let hidden_oid_bytes = hidden_oid_for(algorithm).to_string().into_bytes();
    let visible_oid_bytes = visible_oid_for(algorithm).to_string().into_bytes();
    assert!(contains(&without.served, HIDDEN_REF));
    assert!(contains(&without.served, &hidden_oid_bytes));
    assert!(!contains(&with.served, HIDDEN_REF));
    assert!(!contains(&with.served, &hidden_oid_bytes));
    assert!(contains(&with.served, VISIBLE_REF));
    assert!(contains(&with.served, &visible_oid_bytes));

    // Streamed bundle export in SHA-256 must likewise exclude hidden-only objects.
    for stored in [false, true] {
        let rules = [HIDE_RULE];
        let (_scratch, node) = open_repository_for(algorithm, stored.then_some(rules.as_slice()));
        let before = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .expect("the authenticated SHA-256 source materializes");
        let mut caller = RefVisibility::default();
        caller.push_rule(HIDE_RULE, &WireLimits::default()).unwrap();
        caller
            .push_rule(b"!refs/private", &WireLimits::default())
            .unwrap();
        let request = node.request_context();
        let query = StreamBundleExportQuery {
            expected_head: Some(before.basis().id()),
            ..Default::default()
        };
        let mut bytes = Vec::new();
        let selected = node
            .runtime()
            .block_on(node.export_full_git_bundle_stream_in(
                &request,
                &caller,
                query.clone(),
                &mut bytes,
            ))
            .expect("the permitted SHA-256 source streams");
        let mut input = Cursor::new(&bytes);
        let header =
            FullBundleHeader::read(&mut input, query.limits.envelope, &mut || true).unwrap();
        assert_eq!(header.format(), algorithm);
        let mut objects = std::collections::BTreeSet::new();
        read_streamed_pack(
            &mut input,
            header.format(),
            &query.limits.pack,
            &mut || true,
            |entry| -> Result<(), io::Error> {
                let kind = fgit_pack::object_type_from_base_entry(entry.entry.header.kind).unwrap();
                let id = git_object_id(header.format(), kind, &entry.entry.inflated);
                assert!(objects.insert(id));
                Ok(())
            },
        )
        .expect("the native streamed reader verifies SHA-256 bundle objects and trailer");
        let mut expected_objects = std::collections::BTreeSet::from([visible_oid_for(algorithm)]);
        if !stored {
            expected_objects.insert(hidden_oid_for(algorithm));
        }
        assert_eq!(objects, expected_objects);
        assert_eq!(
            selected.receipt().bundle_sha256(),
            fgit_crypto::sha256_digest(&bytes)
        );
        node.shutdown()
            .expect("the SHA-256 exporting node quiesces");
    }
}

#[test]
fn sha256_stored_policy_refuses_push_beneath_hidden_prefix_and_admits_twin() {
    let algorithm = GitHashAlgorithm::Sha256;
    let (scratch, node) = open_repository_for(algorithm, Some(&[HIDE_RULE]));
    let staged = || {
        std::fs::read_dir(scratch.0.join("staging"))
            .expect("the node's staging directory exists")
            .count()
    };
    let blob = |body: &[u8]| git_object_id(algorithm, GitObjectKind::Blob, body);

    let refused = push_for(
        &node,
        algorithm,
        &[(REFUSED_REF, REFUSED_BLOB)],
        b"hidden-ref-policy-e2e-sha256-refused",
    );
    assert!(matches!(
        refused[..],
        [DecisionOutcome::Refused {
            code: RefusalCode::HiddenRefUnauthorized,
            ..
        }]
    ));
    assert!(node.read_git_object(blob(REFUSED_BLOB)).is_err());
    assert_eq!(staged(), 0);

    let stale_blob = b"hidden-ref policy end-to-end: the stale push blob..\n";
    assert_eq!(stale_blob.len(), REFUSED_BLOB.len());
    let stale = push_for(
        &node,
        algorithm,
        &[(VISIBLE_REF, stale_blob)],
        b"hidden-ref-policy-e2e-sha256-stale",
    );
    assert!(matches!(
        stale[..],
        [DecisionOutcome::Refused {
            code: RefusalCode::ExpectedOldRefMismatch,
            ..
        }]
    ));
    assert!(node.read_git_object(blob(stale_blob)).is_err());
    assert_eq!(staged(), 0);

    let admitted = push_for(
        &node,
        algorithm,
        &[(ADMITTED_REF, ADMITTED_BLOB)],
        b"hidden-ref-policy-e2e-sha256-admitted",
    );
    assert!(matches!(admitted[..], [DecisionOutcome::Committed { .. }]));
    assert!(node.read_git_object(blob(ADMITTED_BLOB)).is_ok());
    assert_eq!(staged(), 0);
    node.shutdown().expect("the SHA-256 node quiesces");
}

#[test]
fn sha256_stored_policy_filters_live_daemon_receive_and_refuses_hidden_publication() {
    fn read_through_flush(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
        let mut collected = Vec::new();
        loop {
            let mut header = [0_u8; 4];
            stream.read_exact(&mut header)?;
            collected.extend_from_slice(&header);
            if &header == b"0000" {
                return Ok(collected);
            }
            let text = std::str::from_utf8(&header).map_err(io::Error::other)?;
            let length = usize::from_str_radix(text, 16).map_err(io::Error::other)?;
            if length < 4 || collected.len() + length > 64 * 1024 {
                return Err(io::Error::other("invalid or oversized fixture response"));
            }
            let start = collected.len();
            collected.resize(start + length - 4, 0);
            stream.read_exact(&mut collected[start..])?;
        }
    }

    let algorithm = GitHashAlgorithm::Sha256;
    let session = |scratch: &ScratchDirectory, target: &[u8]| -> io::Result<(Vec<u8>, Vec<u8>)> {
        let timeout = Duration::from_secs(30);
        let zero = zero_oid(algorithm);
        let caps = receive_command_caps(algorithm);
        let oid = git_object_id(algorithm, GitObjectKind::Blob, REFUSED_BLOB);
        let target = std::str::from_utf8(target).map_err(io::Error::other)?;
        let mut body = frame(format!("{zero} {oid} {target}\0{caps}").as_bytes());
        body.extend_from_slice(b"0000");
        body.extend_from_slice(&blob_pack_for(algorithm, &[REFUSED_BLOB]));

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut client = TcpStream::connect_timeout(&listener.local_addr()?, timeout)?;
        client.set_read_timeout(Some(timeout))?;
        client.set_write_timeout(Some(timeout))?;
        let configuration = config_for(scratch.0.clone(), algorithm)
            .with_git_daemon_receive_principal(PrincipalId::from_bytes([0x73; 16]))
            .with_git_daemon_session_timeout(
                GitDaemonSessionTimeout::try_new(timeout).map_err(io::Error::other)?,
            );
        let mut node = OneNode::open_existing(configuration).map_err(io::Error::other)?;
        if let Err(error) = node.bring_into_service(HeadGeneration::FIRST) {
            let shutdown = node.shutdown();
            shutdown.map_err(io::Error::other)?;
            return Err(io::Error::other(error));
        }
        let mut greeting = b"git-receive-pack ".to_vec();
        greeting.extend_from_slice(node.git_daemon_repository_path().as_bytes());
        greeting.extend_from_slice(b"\0host=loopback\0");
        let greeting = frame(&greeting);
        let server = thread::spawn(move || {
            let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                node.serve_git_daemon_once_with_limits(&listener, WireLimits::default())
                    .map(|_| ())
                    .map_err(io::Error::other)
            }));
            let shutdown = node.shutdown().map_err(io::Error::other);
            shutdown?;
            served.map_err(|_| io::Error::other("receive daemon panicked"))?
        });
        let exchange = (|| {
            client.write_all(&greeting)?;
            let advertisement = read_through_flush(&mut client)?;
            client.write_all(&body)?;
            let report = read_through_flush(&mut client)?;
            Ok((advertisement, report))
        })();
        let _ = client.shutdown(Shutdown::Both);
        drop(client);
        let served = server
            .join()
            .map_err(|_| io::Error::other("server thread panicked"));
        served??;
        exchange
    };

    let (without_scratch, without_node) = open_repository_for(algorithm, None);
    without_node
        .shutdown()
        .expect("the no-policy SHA-256 fixture quiesces");
    let without = session(&without_scratch, REFUSED_REF)
        .expect("the no-policy SHA-256 daemon completes a valid push");

    let (scratch, node) = open_repository_for(algorithm, Some(&[HIDE_RULE]));
    node.shutdown()
        .expect("the stored-policy SHA-256 fixture quiesces");
    let refused = session(&scratch, REFUSED_REF)
        .expect("the SHA-256 daemon reports the hidden target refusal");
    let admitted = session(&scratch, ADMITTED_REF)
        .expect("the SHA-256 daemon policy admits the permitted twin");

    let mut node = OneNode::open_existing(config_for(scratch.0.clone(), algorithm))
        .expect("the SHA-256 daemon's persisted head reopens");
    let refs = node
        .bring_into_service(HeadGeneration::FIRST)
        .map_err(|error| error.to_string())
        .and_then(|()| {
            node.runtime()
                .block_on(node.materialize_admission_in(&node.request_context()))
                .map(|materialized| materialized.snapshot().refs.clone())
                .map_err(|error| error.to_string())
        });
    node.shutdown()
        .expect("the verifying SHA-256 node quiesces");
    let refs = refs.expect("the reopened SHA-256 head materializes");

    let hidden_oid_text = hidden_oid_for(algorithm).to_string();
    let visible_oid_text = visible_oid_for(algorithm).to_string();
    assert!(contains(&without.0, HIDDEN_REF));
    assert!(contains(&without.0, hidden_oid_text.as_bytes()));
    for advertisement in [&refused.0, &admitted.0] {
        assert!(!contains(advertisement, HIDDEN_REF));
        assert!(!contains(advertisement, hidden_oid_text.as_bytes()));
        assert!(contains(advertisement, VISIBLE_REF));
        assert!(contains(advertisement, visible_oid_text.as_bytes()));
        assert!(contains(advertisement, b"object-format=sha256"));
    }

    let refused_name = std::str::from_utf8(REFUSED_REF).expect("ASCII fixture ref");
    let admitted_name = std::str::from_utf8(ADMITTED_REF).expect("ASCII fixture ref");
    assert!(contains(
        &without.1,
        &frame(format!("ok {refused_name}\n").as_bytes())
    ));
    assert!(contains(
        &refused.1,
        format!("ng {refused_name} ").as_bytes()
    ));
    assert!(!contains(
        &refused.1,
        &frame(format!("ok {refused_name}\n").as_bytes())
    ));
    assert!(contains(
        &admitted.1,
        &frame(format!("ok {admitted_name}\n").as_bytes())
    ));

    let hidden = fgit_types::RefName::try_new(HIDDEN_REF).expect("valid fixture ref");
    let attempted = fgit_types::RefName::try_new(REFUSED_REF).expect("valid fixture ref");
    let allowed = fgit_types::RefName::try_new(ADMITTED_REF).expect("valid fixture ref");
    assert_eq!(refs.get(&hidden), Some(&hidden_oid_for(algorithm)));
    assert!(!refs.contains_key(&attempted));
    let expected = git_object_id(algorithm, GitObjectKind::Blob, REFUSED_BLOB);
    assert_eq!(refs.get(&allowed), Some(&expected));
}

#[test]
fn sha256_pushes_after_first_forge_publication_commit_before_and_after_reopen() {
    use fgit_forge::{
        ExpectedVersion, IssueNumber,
        event::issue::{IssueAction, IssueCommand},
    };

    let algorithm = GitHashAlgorithm::Sha256;
    let scratch = ScratchDirectory::new();
    let node_config = config_for(scratch.0.clone(), algorithm);
    let (mut created, _) =
        OneNode::init(node_config.clone()).expect("the SHA-256 genesis configuration persists");
    created
        .bring_into_service(HeadGeneration::FIRST)
        .expect("the initialized SHA-256 node enters service");

    let command = IssueCommand {
        number: IssueNumber::try_new(1).expect("issue number one"),
        expected_version: ExpectedVersion::NewStream,
        action: IssueAction::Open {
            title: "first publication sha256".into(),
            body: "A forge write before any receive on SHA-256.".into(),
            labels: vec![],
        },
    };
    let session = LoopbackReceiveSession::authenticated(
        PrincipalId::from_bytes([0x74; 16]),
        IdempotencyKey::new(b"zooz-first-forge-publication-sha256".to_vec())
            .expect("bounded retry key constructs"),
    );
    let (_, issue) = created
        .runtime()
        .block_on(created.admit_issue_durable_in(
            &created.request_context(),
            &session,
            &command,
            AdmissionLimits::default(),
        ))
        .expect("the SHA-256 issue reaches durable admission");
    assert!(matches!(issue.outcome, DecisionOutcome::Committed { .. }));

    push_two_refs_for(&created, algorithm);
    created.shutdown().expect("the SHA-256 node quiesces");

    let mut node = OneNode::open_existing(node_config).expect("the published SHA-256 head opens");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("the reopened SHA-256 node enters service");
    let outcomes = push_for(
        &node,
        algorithm,
        &[(ADMITTED_REF, ADMITTED_BLOB)],
        b"zooz-push-after-reopen-sha256",
    );
    assert!(matches!(outcomes[..], [DecisionOutcome::Committed { .. }]));
    node.shutdown().expect("the reopened SHA-256 node quiesces");
}

/// Acceptance line 2 of `frankengit-zooz`: a node whose VERY FIRST publication
/// after genesis is a stored hidden-ref policy (before any receive) refuses
/// pushes beneath the hidden prefix, commits permitted pushes, and continues to
/// enforce the policy and commit pushes after reopen in both SHA-1 and SHA-256.
#[test]
fn pushes_after_first_stored_policy_publication_commit_before_and_after_reopen_in_both_hash_domains()
 {
    for algorithm in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let node_config = config_for(scratch.0.clone(), algorithm);
        let (mut created, _) =
            OneNode::init(node_config.clone()).expect("genesis configuration persists");
        created
            .bring_into_service(HeadGeneration::FIRST)
            .expect("initialized node enters service");
        created.shutdown().expect("genesis node quiesces");

        // Publish hidden-ref policy as the VERY FIRST post-genesis publication (zero prior receives).
        publish_policy(&scratch.0, REPOSITORY_ID, &[HIDE_RULE]);

        let mut node =
            OneNode::open_existing(node_config.clone()).expect("policy-first head reopens");
        node.bring_into_service(HeadGeneration::FIRST)
            .expect("policy-first node enters service");

        let refused = push_for(
            &node,
            algorithm,
            &[(REFUSED_REF, REFUSED_BLOB)],
            b"zooz-policy-first-refused",
        );
        assert!(matches!(
            refused[..],
            [DecisionOutcome::Refused {
                code: RefusalCode::HiddenRefUnauthorized,
                ..
            }]
        ));
        assert!(
            node.read_git_object(git_object_id(algorithm, GitObjectKind::Blob, REFUSED_BLOB))
                .is_err()
        );

        let first_admitted = push_for(
            &node,
            algorithm,
            &[(VISIBLE_REF, VISIBLE_BLOB)],
            b"zooz-policy-first-admitted-1",
        );
        assert!(matches!(
            first_admitted[..],
            [DecisionOutcome::Committed { .. }]
        ));
        node.shutdown().expect("policy-first node quiesces");

        // Reopen again and verify both the policy guard and new pushes survive reopen.
        let mut reopened = OneNode::open_existing(node_config).expect("reopened node opens");
        reopened
            .bring_into_service(HeadGeneration::FIRST)
            .expect("reopened node enters service");
        let second_refused = push_for(
            &reopened,
            algorithm,
            &[(HIDDEN_REF, HIDDEN_BLOB)],
            b"zooz-policy-first-reopen-refused",
        );
        assert!(matches!(
            second_refused[..],
            [DecisionOutcome::Refused {
                code: RefusalCode::HiddenRefUnauthorized,
                ..
            }]
        ));
        let second_admitted = push_for(
            &reopened,
            algorithm,
            &[(ADMITTED_REF, ADMITTED_BLOB)],
            b"zooz-policy-first-reopen-admitted-2",
        );
        assert!(matches!(
            second_admitted[..],
            [DecisionOutcome::Committed { .. }]
        ));
        let materialized = reopened
            .runtime()
            .block_on(reopened.materialize_admission_in(&reopened.request_context()))
            .expect("reopened policy-first head materializes");
        assert!(materialized.snapshot().hidden_refs.hides(HIDDEN_REF));
        assert_eq!(materialized.snapshot().refs.len(), 2);
        reopened.shutdown().expect("reopened node quiesces");
    }
}
