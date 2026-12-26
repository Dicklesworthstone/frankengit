#![forbid(unsafe_code)]
// This suite intentionally transports blobs. Native tags permit those targets;
// commit-only branch roots are exercised in the dedicated ref_roots suites.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::{AdmissionError, AdmissionLimits};
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id, sha1_digest};
use fgit_git_object::ParseLimits;
use fgit_node::{
    LoopbackReceiveSession, MaterializedAdmission, NodeConfig, NodeReceiveTransportRefusal, OneNode,
};
use fgit_types::cell::CellState;
use fgit_types::numeric::HeadGeneration;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RefName, RefusalCode, RepositoryId, TenantId,
};
use fgit_wire::receive::{ReceiveContext, ReceiveError, ReceiveLimits, SignedPushProfile};
use fgit_wire::{Capabilities, GitObjectFormat, Packet, WireLimits, encode_packets};

static NEXT_SCRATCH_DIRECTORY: AtomicU64 = AtomicU64::new(1);

struct ScratchDirectory {
    root: PathBuf,
}

impl ScratchDirectory {
    fn new() -> Self {
        let sequence = NEXT_SCRATCH_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "frankengit-production-receive-handoff-{}-{sequence}",
            std::process::id()
        ));
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn node(root: PathBuf) -> OneNode {
    OneNode::init(NodeConfig::new(
        root,
        TenantId::from_bytes([0x41; 16]),
        RepositoryId::from_bytes([0x42; 16]),
    ))
    .expect("node initializes")
    .0
}

/// A node that has been brought into service, which is what a cell must be
/// before it will take receive work in at all.
///
/// `OneNode::init` leaves the cell in `CellState::Bootstrapping` and nothing in
/// the library moves it: the lifecycle is operator-driven, so a caller that
/// means to accept pushes says so. Every test below that exercises the receive
/// path itself needs this; the anonymous case deliberately does NOT use it, and
/// says why at its own call site. `frankengit-fg036b`.
fn serving_node(root: PathBuf) -> OneNode {
    let mut node = node(root);
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("a freshly initialised cell comes into service");
    assert_eq!(node.cell_state(), CellState::Serving);
    node
}

fn receive_context() -> ReceiveContext {
    let limits = ReceiveLimits::default();
    ReceiveContext::new(
        GitObjectFormat::Sha1,
        Capabilities::parse_v1(b"report-status delete-refs", &limits.wire)
            .expect("fixed capabilities parse"),
        limits,
        SignedPushProfile::Refuse,
    )
    .expect("fixed receive context is coherent")
}

fn packet_line(command: Vec<u8>, pack: &[u8]) -> Vec<u8> {
    let mut input = encode_packets(
        &[Packet::Data(command), Packet::Flush],
        &WireLimits::default(),
    )
    .expect("bounded command packet encodes");
    input.extend_from_slice(pack);
    input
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

fn one_blob_pack(body: &[u8]) -> Vec<u8> {
    let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
    pack.extend_from_slice(&object_header(3, body.len()));
    pack.extend_from_slice(&zlib_stored(body));
    let trailer = sha1_digest(&pack);
    pack.extend_from_slice(&trailer);
    pack
}

fn thin_ref_delta_pack(base: fgit_types::GitOid, base_body: &[u8], target_body: &[u8]) -> Vec<u8> {
    let suffix = target_body
        .strip_prefix(base_body)
        .expect("fixture target extends its authority-selected base");
    assert_eq!(suffix.len(), 1, "fixture has one literal delta suffix");
    let base_length = u8::try_from(base_body.len()).expect("small bounded fixture");
    let target_length = u8::try_from(target_body.len()).expect("small bounded fixture");
    let mut program = vec![base_length, target_length, 0x91, 0, base_length];
    program.push(u8::try_from(suffix.len()).expect("one-byte literal fixture"));
    program.extend_from_slice(suffix);

    let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
    pack.push(0x70 | u8::try_from(program.len()).expect("small delta program"));
    pack.extend_from_slice(base.as_bytes());
    pack.extend_from_slice(&zlib_stored(&program));
    let trailer = sha1_digest(&pack);
    pack.extend_from_slice(&trailer);
    pack
}

fn authenticated_session() -> LoopbackReceiveSession {
    authenticated_session_with_key(b"production-receive-handoff-retry-key")
}

fn authenticated_session_with_key(key: &[u8]) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        PrincipalId::from_bytes([0x73; 16]),
        IdempotencyKey::new(key.to_vec()).expect("bounded retry key constructs"),
    )
}

const fn zero_oid() -> &'static str {
    "0000000000000000000000000000000000000000"
}

#[test]
fn raw_object_bearing_receive_is_quarantined_then_durably_admitted() {
    let scratch = ScratchDirectory::new();
    let node = serving_node(scratch.path().join("node"));
    let materialization_request = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&materialization_request))
        .expect("empty genesis state materializes");
    let blob = b"quarantined production blob\n";
    let object_id = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, blob);
    let command = format!(
        "{} {object_id} refs/tags/transport-main\0report-status",
        zero_oid()
    )
    .into_bytes();
    let input = packet_line(command, &one_blob_pack(blob));
    let request = node.request_context();
    let mut live = || true;

    let outcome = node
        .runtime()
        .block_on(node.receive_loopback_pack_durable_in(
            &request,
            &authenticated_session(),
            &materialized,
            receive_context(),
            &input,
            ParseLimits::default(),
            AdmissionLimits::default(),
            &mut live,
        ))
        .expect("verified raw pack reaches durable admission");

    assert_eq!(outcome.commands.len(), 1);
    assert!(matches!(
        outcome.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let after_request = node.request_context();
    let after = node
        .runtime()
        .block_on(node.materialize_admission_in(&after_request))
        .expect("committed receive rematerializes");
    assert_eq!(after.snapshot().refs.len(), 1);
    assert!(
        after.snapshot().refs.values().any(|oid| *oid == object_id),
        "the authority-selected ref must name the native object verified from the raw pack"
    );
    node.shutdown().expect("node closes cleanly");
}

#[test]
fn raw_receive_refuses_anonymous_session_before_unpacking() {
    // DELIBERATELY NOT `serving_node`. This cell is left in `Bootstrapping`, so
    // the offer below violates BOTH write-side guards at once — anonymous
    // session AND a state that admits no staging — and the assertion that
    // authentication is the one named is therefore a statement about their
    // ORDER, which a cell already in service could not make.
    let scratch = ScratchDirectory::new();
    let node = node(scratch.path().join("node"));
    let materialization_request = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&materialization_request))
        .expect("empty genesis state materializes");
    let request = node.request_context();
    let mut live = || true;

    let refusal = node
        .runtime()
        .block_on(node.receive_loopback_pack_durable_in(
            &request,
            &LoopbackReceiveSession::anonymous(),
            &materialized,
            receive_context(),
            b"not parsed for anonymous callers",
            ParseLimits::default(),
            AdmissionLimits::default(),
            &mut live,
        ));

    assert!(matches!(
        refusal,
        Err(NodeReceiveTransportRefusal::Unauthenticated)
    ));
    node.shutdown().expect("node closes cleanly");
}

#[test]
fn raw_receive_cancellation_prevents_quarantine_handoff_and_publication() {
    // Cancellation is checked at two boundaries. The bounded intake checks
    // before it retains each fragment of the input; the native machine checks
    // again before the quarantine handoff. Neither boundary may publish.
    for (live_checkpoints, expected) in [
        (
            0,
            ReceiveError::AuthoritativeRefusal(RefusalCode::CancellationInProgress),
        ),
        (1, ReceiveError::Cancelled),
    ] {
        let scratch = ScratchDirectory::new();
        let node = serving_node(scratch.path().join("node"));
        let materialization_request = node.request_context();
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&materialization_request))
            .expect("empty genesis state materializes");
        let blob = b"cancelled quarantine blob\n";
        let object_id = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, blob);
        let command = format!(
            "{} {object_id} refs/tags/transport-main\0report-status",
            zero_oid()
        )
        .into_bytes();
        let input = packet_line(command, &one_blob_pack(blob));
        let request = node.request_context();
        let mut checkpoints = 0;
        let mut live = || {
            checkpoints += 1;
            checkpoints <= live_checkpoints
        };

        let refusal = node
            .runtime()
            .block_on(node.receive_loopback_pack_durable_in(
                &request,
                &authenticated_session(),
                &materialized,
                receive_context(),
                &input,
                ParseLimits::default(),
                AdmissionLimits::default(),
                &mut live,
            ));

        assert!(
            matches!(
                &refusal,
                Err(NodeReceiveTransportRefusal::Admission(error))
                    if matches!(error.as_ref(), AdmissionError::Receive(observed) if *observed == expected)
            ),
            "{live_checkpoints} live checkpoints: {refusal:?}"
        );
        let after_request = node.request_context();
        let after = node
            .runtime()
            .block_on(node.materialize_admission_in(&after_request))
            .expect("cancelled receive leaves the empty head materializable");
        assert!(after.snapshot().refs.is_empty());
        node.shutdown().expect("node closes cleanly");
    }
}

fn materialize(node: &OneNode) -> MaterializedAdmission {
    node.runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("the current head materializes")
}

#[test]
fn a_receive_checked_at_an_older_head_gets_the_answer_of_the_newer_one() {
    // A thin pack may only build on an object that a visible ref reaches. While
    // another tag holds the base, losing the race is no reason to refuse.
    receive_around_a_deletion(true);
    // When the deleted tag was the last one, the push is refused, and for that
    // reason: not because its first check was overtaken (frankengit-2i710).
    receive_around_a_deletion(false);
}

fn receive_around_a_deletion(base_stays_visible: bool) {
    let scratch = ScratchDirectory::new();
    let node = serving_node(scratch.path().join("node"));
    let base_body = b"basis-selected blob\n";
    let base_id = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, base_body);
    let target_body = b"basis-selected blob\n!";
    let target_id = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Blob, target_body);
    let mut live = || true;

    let mut selected_a = materialize(&node);
    let mut names = vec!["transport-base"];
    if base_stays_visible {
        names.push("transport-kept");
    }
    for name in names {
        let command =
            format!("{} {base_id} refs/tags/{name}\0report-status", zero_oid()).into_bytes();
        let create = node
            .runtime()
            .block_on(node.receive_loopback_pack_durable_in(
                &node.request_context(),
                &authenticated_session_with_key(name.as_bytes()),
                &selected_a,
                receive_context(),
                &packet_line(command, &one_blob_pack(base_body)),
                ParseLimits::default(),
                AdmissionLimits::default(),
                &mut live,
            ))
            .expect("base object receives");
        assert!(matches!(
            create.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        selected_a = materialize(&node);
    }
    let base_ref =
        RefName::try_new(b"refs/tags/transport-base").expect("fixed native tag ref is valid");
    assert_eq!(selected_a.snapshot().refs.get(&base_ref), Some(&base_id));

    let delete_command = format!(
        "{base_id} {} refs/tags/transport-base\0report-status delete-refs",
        zero_oid()
    )
    .into_bytes();
    let delete = node
        .runtime()
        .block_on(node.receive_loopback_pack_durable_in(
            &node.request_context(),
            &authenticated_session_with_key(b"basis-stale-delete"),
            &selected_a,
            receive_context(),
            &packet_line(delete_command, &[]),
            ParseLimits::default(),
            AdmissionLimits::default(),
            &mut live,
        ))
        .expect("basis B removes the base ref");
    assert!(matches!(
        delete.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let selected_b = materialize(&node);
    assert_eq!(
        selected_b.snapshot().refs.len(),
        usize::from(base_stays_visible)
    );

    // One push starts at the head after the deletion. The other was checked at
    // the head before it, is checked again, and must get the same answer.
    let mut answers = Vec::new();
    for (name, selected) in [("after", &selected_b), ("before", &selected_a)] {
        let command = format!(
            "{} {target_id} refs/tags/thin-{name}\0report-status",
            zero_oid()
        )
        .into_bytes();
        let received = node
            .runtime()
            .block_on(node.receive_loopback_pack_durable_in(
                &node.request_context(),
                &authenticated_session_with_key(name.as_bytes()),
                selected,
                receive_context(),
                &packet_line(
                    command,
                    &thin_ref_delta_pack(base_id, base_body, target_body),
                ),
                ParseLimits::default(),
                AdmissionLimits::default(),
                &mut live,
            ));
        answers.push(match received {
            Ok(decided) => match decided.commands[0].terminal.outcome {
                DecisionOutcome::Committed { .. } => "committed".to_owned(),
                ref other => format!("{other:?}"),
            },
            Err(refusal) => format!("{refusal:?}"),
        });
    }
    let expected = if base_stays_visible {
        "committed"
    } else {
        "Admission(Receive(AuthoritativeRefusal(ObjectClosureIncomplete)))"
    };
    assert_eq!(
        answers,
        [expected, expected],
        "started after and before the deletion"
    );

    // The older head cannot revive what it saw: this deletion was valid there.
    let gone = node
        .runtime()
        .block_on(
            node.receive_loopback_pack_durable_in(
                &node.request_context(),
                &authenticated_session_with_key(b"basis-stale-delete-again"),
                &selected_a,
                receive_context(),
                &packet_line(
                    format!(
                        "{base_id} {} refs/tags/transport-base\0report-status delete-refs",
                        zero_oid()
                    )
                    .into_bytes(),
                    &[],
                ),
                ParseLimits::default(),
                AdmissionLimits::default(),
                &mut live,
            ),
        )
        .expect("the second deletion is decided");
    assert!(matches!(
        gone.commands[0].terminal.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::ExpectedOldRefMismatch,
            ..
        }
    ));

    let after = materialize(&node);
    let tags: Vec<_> = after
        .snapshot()
        .refs
        .iter()
        .map(|(name, oid)| (name.as_bytes().to_vec(), *oid))
        .collect();
    let mut expected = Vec::new();
    if base_stays_visible {
        expected.push((b"refs/tags/thin-after".to_vec(), target_id));
        expected.push((b"refs/tags/thin-before".to_vec(), target_id));
        expected.push((b"refs/tags/transport-kept".to_vec(), base_id));
    }
    assert_eq!(tags, expected);
    node.shutdown().expect("node closes cleanly");
}
