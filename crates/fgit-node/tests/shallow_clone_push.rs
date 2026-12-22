#![forbid(unsafe_code)]
//! Integration tests for shallow-clone pushes through production `OneNode`
//! receive-pack admission (`frankengit-push-from-shallow-clone-7e4pl`):
//! - AC 4 & 5: shallow push with visible parent commits; missing parent refuses
//!   with exact Git wording `shallow update not allowed`; mixed non-atomic
//!   publishes the good ref and refuses the bad ref; mixed atomic publishes
//!   neither.
//! - AC 7: a commit parent that exists ONLY in hidden history and a parent that
//!   does not exist produce byte-identical wire report-status bytes (zero
//!   hidden-history disclosure oracle).
//! - AC 8 & Deliver 5: lost-response retry with the same `IdempotencyKey`
//!   returns the exact earlier decision and publishes nothing twice, and
//!   `shallow` packets stay out of sealed transaction identity (`TxId`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_admission::AdmissionLimits;
use fgit_authority::{
    AuthorityLimits, HeadKey, HeadRead, IdempotencyKey, StoreInstanceId,
    read_repository_incarnation_configuration_async,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_codec::{DecodeLimits, HiddenRefPolicyBody, RepositoryAuthorityHeadBody, decode_body};
use fgit_crypto::{GitObjectKind, git_object_id, sha1_digest, sha256_digest};
use fgit_git_object::ParseLimits;
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_runtime::{BudgetClass, RuntimeProfile};
use fgit_types::numeric::HeadGeneration;
use fgit_types::{
    DecisionOutcome, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, PrincipalId,
    RefusalCode, RepositoryId, TenantId, TxId,
};
use fgit_wire::receive::{ReceiveContext, ReceiveLimits, SignedPushProfile};
use fgit_wire::{Capabilities, GitObjectFormat, Packet, WireLimits, encode_packet, encode_packets};
use fsqlite_types::cx::Cx as FsqliteCx;

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

const TENANT_BYTES: [u8; 16] = [0x61; 16];
const REPO_BYTES: [u8; 16] = [0x62; 16];
const PRINCIPAL_BYTES: [u8; 16] = [0x63; 16];
const STORE_INSTANCE: StoreInstanceId = StoreInstanceId::from_raw(0x64);

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fg-shallow-push-{tag}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes(TENANT_BYTES),
            RepositoryId::from_bytes(REPO_BYTES),
        )
        .with_store_instance(STORE_INSTANCE)
        .with_object_format(format)
        .with_worker_threads(2)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct RawObj {
    id: GitOid,
    kind: GitObjectKind,
    body: Vec<u8>,
}

fn raw_obj(format: GitHashAlgorithm, kind: GitObjectKind, body: Vec<u8>) -> RawObj {
    RawObj {
        id: git_object_id(format, kind, &body),
        kind,
        body,
    }
}

fn make_blob(format: GitHashAlgorithm, content: &[u8]) -> RawObj {
    raw_obj(format, GitObjectKind::Blob, content.to_vec())
}

fn make_tree(format: GitHashAlgorithm, entries: &[(&str, GitOid)]) -> RawObj {
    let mut body = Vec::new();
    for (name, id) in entries {
        body.extend_from_slice(format!("100644 {name}\0").as_bytes());
        body.extend_from_slice(id.as_bytes());
    }
    raw_obj(format, GitObjectKind::Tree, body)
}

fn make_commit(format: GitHashAlgorithm, tree: GitOid, parents: &[GitOid], msg: &str) -> RawObj {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        writeln!(body, "parent {parent}").expect("write parent");
    }
    writeln!(
        body,
        "author T <t@example.invalid> 1700000000 +0000\ncommitter T <t@example.invalid> 1700000000 +0000\n\n{msg}"
    )
    .expect("write commit");
    raw_obj(format, GitObjectKind::Commit, body.into_bytes())
}

fn stored_zlib(body: &[u8]) -> Vec<u8> {
    let n = u16::try_from(body.len()).expect("fixture object fits stored block");
    let mut out = vec![0x78, 0x01, 0x01];
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&(!n).to_le_bytes());
    out.extend_from_slice(body);
    let (a, b) = body.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65_521;
        (a, (a + b) % 65_521)
    });
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

fn pack_entry_header(kind: GitObjectKind, mut size: usize) -> Vec<u8> {
    let type_bits: u8 = match kind {
        GitObjectKind::Commit => 1,
        GitObjectKind::Tree => 2,
        GitObjectKind::Blob => 3,
        GitObjectKind::Tag => 4,
    };
    let mut out = Vec::new();
    let mut byte = (type_bits << 4) | (size & 0x0f) as u8;
    size >>= 4;
    while size != 0 {
        out.push(byte | 0x80);
        byte = (size & 0x7f) as u8;
        size >>= 7;
    }
    out.push(byte);
    out
}

fn build_pack(format: GitHashAlgorithm, objects: &[&RawObj]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PACK");
    out.extend_from_slice(&2_u32.to_be_bytes());
    out.extend_from_slice(&u32::try_from(objects.len()).unwrap().to_be_bytes());
    for obj in objects {
        out.extend_from_slice(&pack_entry_header(obj.kind, obj.body.len()));
        out.extend_from_slice(&stored_zlib(&obj.body));
    }
    match format {
        GitHashAlgorithm::Sha1 => out.extend_from_slice(sha1_digest(&out).as_slice()),
        GitHashAlgorithm::Sha256 => out.extend_from_slice(sha256_digest(&out).as_slice()),
    }
    out
}

fn zero_oid_hex(format: GitHashAlgorithm) -> String {
    "0".repeat(format.digest_len() * 2)
}

fn receive_context(format: GitHashAlgorithm) -> ReceiveContext {
    let (wire_fmt, name) = match format {
        GitHashAlgorithm::Sha1 => (GitObjectFormat::Sha1, "sha1"),
        GitHashAlgorithm::Sha256 => (GitObjectFormat::Sha256, "sha256"),
    };
    let caps = Capabilities::parse_v1(
        format!("report-status delete-refs ofs-delta atomic push-options object-format={name}")
            .as_bytes(),
        &WireLimits::default(),
    )
    .expect("valid caps");
    ReceiveContext::new(
        wire_fmt,
        caps,
        ReceiveLimits::default(),
        SignedPushProfile::Refuse,
    )
    .expect("valid receive context")
}

fn wire_request(
    format: GitHashAlgorithm,
    shallows: &[GitOid],
    commands: &[(Option<GitOid>, Option<GitOid>, &str)],
    atomic: bool,
    pack: &[u8],
) -> Vec<u8> {
    let fmt_name = format.as_str();
    let zero = zero_oid_hex(format);
    let mut wire = Vec::new();
    for s in shallows {
        wire.extend_from_slice(
            &encode_packet(
                &Packet::Data(format!("shallow {s}").into_bytes()),
                &WireLimits::default(),
            )
            .unwrap(),
        );
    }
    for (idx, (old, new, ref_name)) in commands.iter().enumerate() {
        let old_hex = old.map_or_else(|| zero.clone(), |o| o.to_string());
        let new_hex = new.map_or_else(|| zero.clone(), |o| o.to_string());
        let mut line = format!("{old_hex} {new_hex} {ref_name}").into_bytes();
        if idx == 0 {
            line.push(0);
            if atomic {
                line.extend_from_slice(
                    format!("report-status atomic object-format={fmt_name}").as_bytes(),
                );
            } else {
                line.extend_from_slice(
                    format!("report-status object-format={fmt_name}").as_bytes(),
                );
            }
        }
        wire.extend_from_slice(
            &encode_packet(&Packet::Data(line), &WireLimits::default()).unwrap(),
        );
    }
    wire.extend_from_slice(&encode_packet(&Packet::Flush, &WireLimits::default()).unwrap());
    wire.extend_from_slice(pack);
    wire
}

fn publish_hidden_ref_policy(root: &Path, head_key: &HeadKey, rules: &[&[u8]]) {
    let runtime = RuntimeProfile::production(1).build().expect("runtime");
    {
        let cx = FsqliteCx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let path = root
            .join("node")
            .join("authority.fsqlite")
            .to_str()
            .expect("utf8 path")
            .to_owned();
        let mut store = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                path,
                STORE_INSTANCE,
                AuthorityLimits::default(),
            ))
            .expect("open authority store");
        let HeadRead::Present(receipt) = runtime
            .block_on(store.read_head(&cx, head_key))
            .expect("read head")
        else {
            panic!("missing authority head");
        };
        let head: RepositoryAuthorityHeadBody =
            decode_body(receipt.body(), DecodeLimits::DEFAULT).expect("decode head");
        let existing = runtime
            .block_on(read_repository_incarnation_configuration_async(
                &store,
                &cx,
                &head.configuration_root,
            ))
            .expect("read configuration");
        assert!(existing.policy_root.is_none());
        let policy = HiddenRefPolicyBody {
            rules: rules.iter().map(|r| r.to_vec()).collect(),
        };
        let tx_id = TxId::from_digest(
            DigestAlgorithmId::try_new(2).unwrap(),
            fgit_types::CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0x77; 32]).unwrap(),
        );
        runtime
            .block_on(
                fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                    &store,
                    &cx,
                    head_key,
                    TenantId::from_bytes(TENANT_BYTES),
                    Some(&policy),
                    tx_id,
                ),
            )
            .expect("publish hidden ref policy");
        runtime.block_on(store.close(&cx)).expect("close store");
    }
    assert!(runtime.join_root(Duration::from_secs(5)));
}

fn run_receive(
    node: &OneNode,
    key: &[u8],
    wire: &[u8],
) -> (fgit_admission::AdmissionResult, Vec<u8>) {
    let format = node.object_format();
    let ctx = receive_context(format);
    let mut parser = fgit_wire::receive::ReceivePack::new(ctx.clone()).expect("parser");
    parser.push_bytes(wire).expect("parse wire");
    let mut live_parse = || true;
    let quarantine = parser.into_quarantine(&mut live_parse).expect("quarantine");
    let parsed_request = quarantine.request().clone();
    drop(quarantine);

    let req_ctx = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&req_ctx))
        .expect("materialize");
    let session = LoopbackReceiveSession::authenticated(
        PrincipalId::from_bytes(PRINCIPAL_BYTES),
        IdempotencyKey::new(key.to_vec()).expect("key"),
    );
    let mut live = || true;
    let outcome = node
        .runtime()
        .block_on(node.receive_pack_session_durable_in(
            &req_ctx,
            &session,
            &materialized,
            ctx,
            wire,
            ParseLimits {
                tree_reference_bytes: format.digest_len(),
                ..ParseLimits::default()
            },
            AdmissionLimits::default(),
            &mut live,
        ))
        .expect("receive_pack_session_durable_in");
    let packets = outcome
        .report_packets(&parsed_request, &ReceiveLimits::default())
        .expect("report packets");
    let report_bytes = encode_packets(&packets, &WireLimits::default()).expect("encode report");
    (outcome, report_bytes)
}

#[test]
fn hidden_parent_and_nonexistent_parent_produce_byte_identical_shallow_refusals_dual_hash() {
    for (tag, format) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let scratch = Scratch::new(&format!("hidden-parent-{tag}"));
        let (mut node, _) = OneNode::init(scratch.config(format)).expect("init node");
        node.bring_into_service(HeadGeneration::FIRST)
            .expect("bring into service");

        // Seed visible `refs/heads/main` and soon-to-be-hidden `refs/private/secret`.
        let b_vis = make_blob(format, b"visible content\n");
        let t_vis = make_tree(format, &[("vis.txt", b_vis.id)]);
        let c_vis = make_commit(format, t_vis.id, &[], "visible base");

        let b_sec = make_blob(format, b"secret content\n");
        let t_sec = make_tree(format, &[("sec.txt", b_sec.id)]);
        let c_sec = make_commit(format, t_sec.id, &[], "secret base");

        let seed_pack = build_pack(format, &[&b_vis, &t_vis, &c_vis, &b_sec, &t_sec, &c_sec]);
        let seed_wire = wire_request(
            format,
            &[],
            &[
                (None, Some(c_vis.id), "refs/heads/main"),
                (None, Some(c_sec.id), "refs/private/secret"),
            ],
            true,
            &seed_pack,
        );
        let (seed_out, _) = run_receive(&node, b"seed-key", &seed_wire);
        assert!(
            seed_out
                .commands
                .iter()
                .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. })),
            "seed push must commit ({tag})"
        );
        let head_key = node.authority_head_key().clone();
        node.shutdown().expect("shutdown before policy publish");

        // Install canonical HiddenRefPolicy hiding `refs/private`.
        publish_hidden_ref_policy(&scratch.0, &head_key, &[b"refs/private"]);

        // Reopen node so the stored HiddenRefPolicy is active on materialize_admission_in.
        let mut node = OneNode::open_existing(scratch.config(format)).expect("reopen node");
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("auth head");
        node.bring_into_service(head.receipt().generation())
            .expect("bring reopened node into service");

        // Construct THREE shallow pushes targeting the same visible branch name:
        //   1. Parent = c_sec.id (exists in storage, ONLY reachable via hidden refs/private/secret)
        //   2. Parent = nonexistent OID (absent from storage completely)
        //   3. Permitted twin: Parent = c_vis.id (reachable via visible refs/heads/main)
        let b_new = make_blob(format, b"new child\n");
        let t_new = make_tree(format, &[("child.txt", b_new.id)]);
        let nonexistent_parent = match format {
            GitHashAlgorithm::Sha1 => GitOid::from_hex(format, &"ee".repeat(20)).unwrap(),
            GitHashAlgorithm::Sha256 => GitOid::from_hex(format, &"ee".repeat(32)).unwrap(),
        };

        let c_from_hidden = make_commit(format, t_new.id, &[c_sec.id], "child of hidden");
        let pack_hidden = build_pack(format, &[&b_new, &t_new, &c_from_hidden]);
        let wire_hidden = wire_request(
            format,
            &[c_sec.id],
            &[(None, Some(c_from_hidden.id), "refs/heads/probe")],
            false,
            &pack_hidden,
        );

        let c_from_absent = make_commit(format, t_new.id, &[nonexistent_parent], "child of absent");
        let pack_absent = build_pack(format, &[&b_new, &t_new, &c_from_absent]);
        let wire_absent = wire_request(
            format,
            &[nonexistent_parent],
            &[(None, Some(c_from_absent.id), "refs/heads/probe")],
            false,
            &pack_absent,
        );

        let (out_hidden, bytes_hidden) = run_receive(&node, b"probe-hidden", &wire_hidden);
        let (out_absent, bytes_absent) = run_receive(&node, b"probe-absent", &wire_absent);

        assert!(
            matches!(
                out_hidden.commands[0].terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ShallowUpdateNotAllowed,
                    ..
                }
            ),
            "hidden parent must refuse with ShallowUpdateNotAllowed ({tag}): {:?}",
            out_hidden.commands[0].terminal.outcome
        );
        assert!(
            matches!(
                out_absent.commands[0].terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ShallowUpdateNotAllowed,
                    ..
                }
            ),
            "absent parent must refuse with ShallowUpdateNotAllowed ({tag}): {:?}",
            out_absent.commands[0].terminal.outcome
        );

        // AC 7: EXACT byte-identity on wire report-status!
        assert_eq!(
            bytes_hidden, bytes_absent,
            "hidden-parent and absent-parent refusals MUST be byte-identical ({tag})"
        );
        let report_text = String::from_utf8_lossy(&bytes_hidden);
        assert!(
            report_text.contains("ng refs/heads/probe shallow update not allowed\n"),
            "report must emit exact Git phrase ({tag}): {report_text:?}"
        );

        // Permitted twin: child of visible `c_vis` commits cleanly!
        let c_from_vis = make_commit(format, t_new.id, &[c_vis.id], "child of visible");
        let pack_vis = build_pack(format, &[&b_new, &t_new, &c_from_vis]);
        let wire_vis = wire_request(
            format,
            &[c_vis.id],
            &[(None, Some(c_from_vis.id), "refs/heads/probe")],
            false,
            &pack_vis,
        );
        let (out_vis, bytes_vis) = run_receive(&node, b"probe-visible", &wire_vis);
        assert!(
            matches!(
                out_vis.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            ),
            "visible parent permitted twin must commit ({tag})"
        );
        assert!(
            String::from_utf8_lossy(&bytes_vis).contains("ok refs/heads/probe\n"),
            "visible twin report must report ok"
        );

        node.shutdown().expect("shutdown");
    }
}

#[test]
fn lost_response_retry_returns_earlier_decision_without_republishing_and_excludes_shallow_from_tx_id()
 {
    for (tag, format) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let scratch = Scratch::new(&format!("retry-{tag}"));
        let (mut node, _) = OneNode::init(scratch.config(format)).expect("init");
        node.bring_into_service(HeadGeneration::FIRST)
            .expect("serve");

        let b0 = make_blob(format, b"base\n");
        let t0 = make_tree(format, &[("base.txt", b0.id)]);
        let c0 = make_commit(format, t0.id, &[], "base");
        let seed_pack = build_pack(format, &[&b0, &t0, &c0]);
        let seed_wire = wire_request(
            format,
            &[],
            &[(None, Some(c0.id), "refs/heads/main")],
            true,
            &seed_pack,
        );
        let (seed_out, _) = run_receive(&node, b"seed", &seed_wire);
        assert!(matches!(
            seed_out.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        // Mixed non-atomic shallow push: ref 0 has visible parent c0, ref 1 has absent parent.
        let b1 = make_blob(format, b"good\n");
        let t1 = make_tree(format, &[("good.txt", b1.id)]);
        let c_good = make_commit(format, t1.id, &[c0.id], "good child");

        let absent_parent = match format {
            GitHashAlgorithm::Sha1 => GitOid::from_hex(format, &"dd".repeat(20)).unwrap(),
            GitHashAlgorithm::Sha256 => GitOid::from_hex(format, &"dd".repeat(32)).unwrap(),
        };
        let b2 = make_blob(format, b"bad\n");
        let t2 = make_tree(format, &[("bad.txt", b2.id)]);
        let c_bad = make_commit(format, t2.id, &[absent_parent], "bad child");

        let mix_pack = build_pack(format, &[&b1, &t1, &c_good, &b2, &t2, &c_bad]);
        let mix_wire = wire_request(
            format,
            &[c0.id, absent_parent],
            &[
                (None, Some(c_good.id), "refs/heads/mix-good"),
                (None, Some(c_bad.id), "refs/heads/mix-bad"),
            ],
            false,
            &mix_pack,
        );

        let (first_out, first_bytes) = run_receive(&node, b"mixed-retry-key", &mix_wire);
        assert!(matches!(
            first_out.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert!(matches!(
            first_out.commands[1].terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ShallowUpdateNotAllowed,
                ..
            }
        ));
        let first_text = String::from_utf8_lossy(&first_bytes);
        assert!(
            first_text.contains("ok refs/heads/mix-good\n"),
            "{first_text}"
        );
        assert!(
            first_text.contains("ng refs/heads/mix-bad shallow update not allowed\n"),
            "{first_text}"
        );

        let gen_after_first = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("head after first")
            .receipt()
            .generation();

        // AC 8: Byte-identical retry after lost response returns exact earlier decisions
        // and does NOT advance authority head generation!
        let (retry_out, retry_bytes) = run_receive(&node, b"mixed-retry-key", &mix_wire);
        assert_eq!(retry_out.session.tx_ids, first_out.session.tx_ids);
        assert_eq!(retry_out.commands, first_out.commands);
        assert_eq!(retry_bytes, first_bytes);

        let gen_after_retry = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("head after retry")
            .receipt()
            .generation();
        assert_eq!(
            gen_after_retry, gen_after_first,
            "lost-response retry must not publish anything twice ({tag})"
        );

        // Deliver 5: Single-ref push with vs without `shallow` hint produces the EXACT
        // SAME canonical TxId and recovers the earlier committed decision!
        let c_single = make_commit(format, t1.id, &[c0.id], "single shallow");
        let single_pack = build_pack(format, &[&b1, &t1, &c_single]);
        let wire_with_shallow = wire_request(
            format,
            &[c0.id],
            &[(None, Some(c_single.id), "refs/heads/single-shallow")],
            false,
            &single_pack,
        );
        let wire_without_shallow = wire_request(
            format,
            &[],
            &[(None, Some(c_single.id), "refs/heads/single-shallow")],
            false,
            &single_pack,
        );
        let (out_with, bytes_with) = run_receive(&node, b"txid-exclusion-key", &wire_with_shallow);
        let gen_single = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap()
            .receipt()
            .generation();
        let (out_without, bytes_without) =
            run_receive(&node, b"txid-exclusion-key", &wire_without_shallow);
        let gen_single_after = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap()
            .receipt()
            .generation();

        assert_eq!(
            out_with.session.tx_ids, out_without.session.tx_ids,
            "shallow hints MUST stay out of canonical TxId ({tag})"
        );
        assert_eq!(out_with.commands, out_without.commands);
        assert_eq!(bytes_with, bytes_without);
        assert_eq!(gen_single_after, gen_single);

        // Atomic mixed push: NEITHER ref publishes, and retry returns exact earlier refusal.
        let atom_wire = wire_request(
            format,
            &[c0.id, absent_parent],
            &[
                (None, Some(c_good.id), "refs/heads/atom-good"),
                (None, Some(c_bad.id), "refs/heads/atom-bad"),
            ],
            true,
            &mix_pack,
        );
        let (atom_first, atom_bytes_first) = run_receive(&node, b"atom-retry-key", &atom_wire);
        assert!(atom_first.commands.iter().all(|c| matches!(
            c.terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ShallowUpdateNotAllowed,
                ..
            }
        )));
        let gen_after_atom = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap()
            .receipt()
            .generation();
        let (atom_retry, atom_bytes_retry) = run_receive(&node, b"atom-retry-key", &atom_wire);
        assert_eq!(atom_retry.session.tx_ids, atom_first.session.tx_ids);
        assert_eq!(atom_retry.commands, atom_first.commands);
        assert_eq!(atom_bytes_retry, atom_bytes_first);
        let gen_after_atom_retry = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap()
            .receipt()
            .generation();
        assert_eq!(gen_after_atom_retry, gen_after_atom);

        node.shutdown().expect("shutdown");
    }
}
