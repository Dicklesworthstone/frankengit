#![forbid(unsafe_code)]
//! Real persisted-node tests for `frankengit-root-doctrine-x2mv.4.7`:
//! 1. AC1: 50,000+ canonical issue/PR events across >16,384 settled outbox
//!    entries compacted into 5 MMR chunks, serving cold `read_issues_in`,
//!    `read_pull_requests_in`, live HTTP `/issues` and `/api/v1/pulls`, and
//!    protected-branch merge of PR #1 opened 50,000+ events earlier.
//! 2. AC2: Byte-identical canonical state and SHA-256 reconciliation parity
//!    between incremental SQLite read-model maintenance and cold full rebuild.
//! 3. AC3: Crash convergence at every compaction boundary + Invariant 22
//!    (exactly-once retired delivery lookup across 5 compacted MMR chunks).
//! 4. AC4: Real persisted schema-v1 node migrating cleanly to schema-v2 and
//!    continuing publication across shutdown/reopen.

#[path = "review_merge_http/support.rs"]
mod support;
use support::*;

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fgit_admission::AdmissionLimits;
use fgit_admission::merge::native::delivery;
use fgit_admission::merge::native::settlement::CompactionCrashBoundary;
use fgit_authority::{
    AsyncAuthorityStore, AuthorityLimits, HeadKey, HeadRead, IdempotencyKey, ImmutableKey,
    ImmutableRead, PutOutcome, StoreInstanceId, collect_cumulative_outcomes_async,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_chronicle::{
    PublicationBasis, PublicationPlan, PublicationVerdict, ResultingRoots,
    publish_with_cumulative_async,
};
use fgit_codec::{
    CanonicalBody, CanonicalForgePositionState, CanonicalOutboxEffectState, CanonicalOutboxState,
    CanonicalOutboxStateEntry, CryptoBodyIdentity, DecodeLimits, ForgePositionStateEntry,
    OutboxDeliveryIdentityInput, RepositoryAuthorityHeadBody, RepositoryCommitRecord,
    RepositoryDecisionBatchBody, body_id, decode_body, derive_outbox_delivery_key, encode_body,
    read_frame_header,
};
use fgit_forge::event::issue::{IssueAction, IssueCommand, NativeIssueEvent};
use fgit_forge::event::protection::{ProtectedBranch, ProtectionCommand, ReviewProtection};
use fgit_forge::event::pull_request::{NativePullRequestEvent, PullRequestAction, PullRequestData};
use fgit_forge::{
    AggregateId, AggregateVersion, ExpectedVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
    IssueNumber, PullRequestNumber,
};
use fgit_node::projections::forge_read_model::ForgeReadModelSyncMode;
use fgit_node::{GitDaemonServerLimits, GitDaemonServerReceipt, LoopbackReceiveSession, OneNode};
use fgit_projection::forge_read_model::{
    FORGE_READ_MODEL_TIE_BREAK_POLICY, ForgeReadModelState, ForgeReadModelStore,
};
use fgit_resource::ObligationState;
use fgit_runtime::{BudgetClass, RuntimeProfile};
use fgit_types::{
    AsciiSlug, CANONICAL_CODEC_VERSION, DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes,
    GitHashAlgorithm, PrincipalId, RefName, RepositoryCommitId, RepositoryId, RepositorySequence,
    TenantId, TxId,
};
use fgit_wire::visibility::RefVisibility;
use fsqlite_types::cx::Cx;

const HEAD_KEY_PREFIX: &[u8] = b"frankengit/node/head/";
const EVENT_NAMESPACE: &[u8] = b"frankengit/admission/forge-event-batch/v1/";
const POSITION_NAMESPACE: &[u8] = b"frankengit/admission/forge-position-state/v1/";
const OUTBOX_NAMESPACE: &[u8] = b"frankengit/admission/outbox-state/v1/";
const EFFECT_NAMESPACE: &[u8] = b"frankengit/admission/outbox-effect-state/v1/";

fn head_key_for(repo: RepositoryId) -> HeadKey {
    let mut bytes = Vec::with_capacity(HEAD_KEY_PREFIX.len() + 16);
    bytes.extend_from_slice(HEAD_KEY_PREFIX);
    bytes.extend_from_slice(repo.as_bytes());
    HeadKey::new(bytes).unwrap()
}

fn immutable_key(namespace: &[u8], repo: RepositoryId, digest: Digest) -> ImmutableKey {
    let mut bytes = Vec::with_capacity(namespace.len() + 18 + digest.bytes().len());
    bytes.extend_from_slice(namespace);
    bytes.extend_from_slice(repo.as_bytes());
    bytes.extend_from_slice(&digest.algorithm().code_point().to_be_bytes());
    bytes.extend_from_slice(digest.bytes().as_bytes());
    ImmutableKey::new(bytes).unwrap()
}

fn body_digest<B: CanonicalBody>(body: &B) -> Digest {
    let id = body_id(&CryptoBodyIdentity, body).unwrap();
    Digest::new(id.algorithm(), *id.digest())
}

fn derived_digest(tag: &[u8], counter: u64) -> Digest {
    let mut buf = Vec::with_capacity(tag.len() + 8);
    buf.extend_from_slice(tag);
    buf.extend_from_slice(&counter.to_be_bytes());
    let raw = fgit_crypto::sha256_digest(&buf);
    Digest::new(
        DigestAlgorithmId::try_new(2).unwrap(),
        DigestBytes::try_new(&raw).unwrap(),
    )
}

fn synthetic_tx_id(counter: u64) -> TxId {
    let d = derived_digest(b"x2mv47-tx", counter);
    TxId::from_digest(d.algorithm(), CANONICAL_CODEC_VERSION, *d.bytes())
}

fn aggregate_slug(aggregate: AggregateId) -> AsciiSlug {
    AsciiSlug::try_new("forge_stream", aggregate.to_string().as_bytes()).unwrap()
}

fn make_cx(runtime: &fgit_runtime::NodeRuntime) -> Cx {
    let cx = Cx::new();
    cx.set_native_cx(runtime.request_cx(BudgetClass::BackgroundController));
    cx
}

fn auth_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

struct WaveSeedState<'a> {
    storage_root: &'a Path,
    tenant: TenantId,
    repo: RepositoryId,
    authority_limits: AuthorityLimits,
    candidate_data: &'a PullRequestData,
    issue_versions: BTreeMap<u64, u64>,
    pr_versions: BTreeMap<u64, u64>,
    tx_counter: u64,
}

/// Appends one wave of `rcrs_in_wave` real canonical RCRs (each carrying 3
/// canonical issue/PR events across distinct streams) directly into
/// `<storage_root>/authority.fsqlite` in microbatches of 512 RCRs via
/// `PublicationPlan` + `publish_with_cumulative_async`.
/// Returns `(first_delivery_key_in_wave, events_added)`.
fn append_canonical_wave(
    seed: &mut WaveSeedState<'_>,
    wave_idx: u64,
    rcrs_in_wave: usize,
) -> (AsciiSlug, usize) {
    let storage_root = seed.storage_root;
    let tenant = seed.tenant;
    let repo = seed.repo;
    let authority_limits = seed.authority_limits;
    let candidate_data = seed.candidate_data;
    let issue_versions = &mut seed.issue_versions;
    let pr_versions = &mut seed.pr_versions;
    let tx_counter = &mut seed.tx_counter;
    let runtime = RuntimeProfile::production(2).build().unwrap();
    let cx = make_cx(&runtime);
    let db_path = storage_root.join("authority.fsqlite");
    let store = runtime
        .block_on(FsqliteAuthorityStore::open(
            &cx,
            db_path.to_str().unwrap(),
            StoreInstanceId::from_raw(900 + wave_idx),
            authority_limits,
        ))
        .unwrap();
    let head_key = head_key_for(repo);

    let (first_key, total_events) = runtime.block_on(async {
        let HeadRead::Present(receipt) = store.read_head(&cx, &head_key).await.unwrap() else {
            panic!("authority head must exist");
        };
        let auth = store
            .authenticate_head_receipt(&cx, &receipt)
            .await
            .unwrap();
        let mut head_body: RepositoryAuthorityHeadBody = auth.body().unwrap();
        let mut head_id = fgit_authority::authority_head_identity(&head_body).unwrap();
        let mut head_token = receipt.token();

        let basis = PublicationBasis::new(head_id, head_body.clone());
        let root_layout = fgit_authority::root_layout_for_verification_async(
            &store,
            &cx,
            &head_body.configuration_root,
        )
        .await
        .unwrap();
        let delivery_state = delivery::read_roots_in(&store, &cx, &basis, &|| false)
            .await
            .unwrap();

        let latest_batch_id = head_body.decision_tail_id.unwrap();
        let latest_batch_key =
            fgit_authority::body_key_for_id(latest_batch_id.as_internal_object_id()).unwrap();
        let ImmutableRead::Present(latest_batch_frame) =
            store.read_immutable(&cx, &latest_batch_key).await.unwrap()
        else {
            panic!("latest decision batch frame must exist");
        };
        let latest_batch: RepositoryDecisionBatchBody =
            decode_body(&latest_batch_frame, DecodeLimits::DEFAULT).unwrap();
        let latest_rcr = latest_batch
            .committed_rcrs
            .last()
            .expect("latest batch must contain a committed RCR");
        let template_ref_delta = latest_rcr.ref_delta_root;
        let template_obj_closure = latest_rcr.object_closure_root;
        let template_principal = latest_rcr.principal_snapshot_id;
        let template_policy = latest_rcr.policy_decision_root;
        let template_invariant = latest_rcr.invariant_evidence_root;
        let template_outbox_eff = latest_rcr.outbox_effect_root;
        let template_retention = latest_rcr.retention_delta_root;

        let mut forge_map: BTreeMap<AsciiSlug, ForgePositionStateEntry> = delivery_state
            .forge
            .entries()
            .iter()
            .map(|e| (e.stream(), *e))
            .collect();
        let mut outbox_entries: Vec<CanonicalOutboxStateEntry> =
            delivery_state.outbox.entries().to_vec();
        let outbox_checkpoint = delivery_state.outbox.settled_checkpoint().cloned();
        let mut next_repo_seq = head_body
            .latest_repository_sequence
            .map_or(1, |s| s.get() + 1);
        let mut parent_rcr_id = head_body.latest_committed_rcr_id;

        let effect_class = AsciiSlug::from_static("forge-event");
        let destination = AsciiSlug::from_static("forge-projection");
        let mut first_key_opt: Option<AsciiSlug> = None;
        let mut events_added = 0_usize;

        // 255 issues (numbers 2..=256) and 255 PRs (numbers 2..=256).
        // Each RCR advances 3 distinct streams (2 issues + 1 PR).
        const MICROBATCH_RCRS: usize = 512;
        let mut produced = 0_usize;
        while produced < rcrs_in_wave {
            let chunk_rcrs = (rcrs_in_wave - produced).min(MICROBATCH_RCRS);
            let mut staged: Vec<(ImmutableKey, Vec<u8>)> = Vec::with_capacity(chunk_rcrs * 2 + 2);
            let current_basis = PublicationBasis::new(head_id, head_body.clone());
            let cumulative = collect_cumulative_outcomes_async(&store, &cx, &head_key)
                .await
                .unwrap();
            let mut plan = PublicationPlan::open(current_basis).unwrap();

            for _ in 0..chunk_rcrs {
                *tx_counter += 1;
                let idx = *tx_counter;
                let mut batch_events = Vec::with_capacity(3);

                // Pick 2 distinct issues and 1 PR (cycling across 255 issues & 255 PRs).
                let i1_num = 2 + ((idx * 2) % 255);
                let i2_num = 2 + ((idx * 2 + 1) % 255);
                let pr_num = 2 + (idx % 255);

                for issue_num in [i1_num, i2_num] {
                    let prev_ver = issue_versions.get(&issue_num).copied().unwrap_or(0);
                    let next_ver = prev_ver + 1;
                    issue_versions.insert(issue_num, next_ver);
                    let action = if prev_ver == 0 {
                        IssueAction::Open {
                            title: format!("Scale issue #{issue_num}"),
                            body: format!("Seeded canonical issue #{issue_num}"),
                            labels: vec!["scale".to_owned()],
                        }
                    } else {
                        IssueAction::Comment {
                            body: format!("Event v{next_ver} on issue #{issue_num}"),
                        }
                    };
                    batch_events.push(ForgeEvent {
                        aggregate: AggregateId::Issue(IssueNumber::try_new(issue_num).unwrap()),
                        version: AggregateVersion::try_new(next_ver).unwrap(),
                        payload: ForgeEventPayload::IssueChangedNative(NativeIssueEvent {
                            actor: OWNER,
                            action,
                        }),
                    });
                }
                {
                    let prev_ver = pr_versions.get(&pr_num).copied().unwrap_or(0);
                    let next_ver = prev_ver + 1;
                    pr_versions.insert(pr_num, next_ver);
                    let action = if prev_ver == 0 {
                        PullRequestAction::Open
                    } else {
                        PullRequestAction::Update
                    };
                    batch_events.push(ForgeEvent {
                        aggregate: AggregateId::PullRequest(
                            PullRequestNumber::try_new(pr_num).unwrap(),
                        ),
                        version: AggregateVersion::try_new(next_ver).unwrap(),
                        payload: ForgeEventPayload::PullRequestChangedNative(
                            NativePullRequestEvent {
                                actor: OWNER,
                                action,
                                data: PullRequestData {
                                    source_ref: RefName::try_new(
                                        format!("refs/heads/scale-pr-{pr_num}").as_bytes(),
                                    )
                                    .unwrap(),
                                    target_ref: candidate_data.target_ref.clone(),
                                    source_tip: candidate_data.source_tip,
                                    target_tip: candidate_data.target_tip,
                                    title: format!("Scale PR #{pr_num} v{next_ver}"),
                                    body: format!("Seeded PR #{pr_num} update {next_ver}"),
                                },
                            },
                        ),
                    });
                }

                events_added += batch_events.len();
                let ev_batch = ForgeEventBatch {
                    events: batch_events,
                };
                let ev_root = body_digest(&ev_batch);
                let ev_frame = encode_body(&ev_batch).unwrap();
                staged.push((immutable_key(EVENT_NAMESPACE, repo, ev_root), ev_frame));

                // Advance forge positions for the 3 distinct streams in this batch.
                for ev in &ev_batch.events {
                    let stream = aggregate_slug(ev.aggregate);
                    let pred = ev.version.get() - 1;
                    forge_map.insert(
                        stream,
                        ForgePositionStateEntry::try_new(stream, pred, 1, ev_root).unwrap(),
                    );
                }

                let tx_id = synthetic_tx_id(idx);
                let delivery_key = derive_outbox_delivery_key(OutboxDeliveryIdentityInput::new(
                    repo,
                    effect_class,
                    destination,
                    ev_root,
                    tx_id,
                    parent_rcr_id,
                ))
                .unwrap();
                if first_key_opt.is_none() {
                    first_key_opt = Some(delivery_key);
                }
                let effect =
                    CanonicalOutboxEffectState::committed(repo, delivery_key, tx_id, ev_root);
                let eff_root = effect.root().unwrap();
                let eff_frame = encode_body(&effect).unwrap();
                staged.push((immutable_key(EFFECT_NAMESPACE, repo, eff_root), eff_frame));

                outbox_entries.push(CanonicalOutboxStateEntry::new(
                    delivery_key,
                    effect_class,
                    destination,
                    ev_root,
                    tx_id,
                    parent_rcr_id,
                    eff_root,
                    None,
                ));

                let current_forge = CanonicalForgePositionState::try_new(
                    repo,
                    forge_map.values().copied().collect(),
                )
                .unwrap();
                let current_forge_root =
                    fgit_admission::forge_position_root(root_layout, &current_forge).unwrap();

                let rcr = RepositoryCommitRecord {
                    repository_id: repo,
                    repository_sequence: RepositorySequence::try_new(next_repo_seq).unwrap(),
                    parent_rcr_id,
                    tx_id,
                    principal_snapshot_id: template_principal,
                    canonical_request_digest: derived_digest(b"x2mv47-req", idx),
                    ref_delta_root: template_ref_delta,
                    resulting_ref_root: head_body.ref_root,
                    object_closure_root: template_obj_closure,
                    forge_event_batch_root: ev_root,
                    resulting_forge_position_root: current_forge_root,
                    policy_epoch: head_body.policy_epoch,
                    policy_decision_root: template_policy,
                    invariant_evidence_root: template_invariant,
                    outbox_effect_root: template_outbox_eff,
                    retention_delta_root: template_retention,
                };
                let rcr_id_obj = body_id(&CryptoBodyIdentity, &rcr).unwrap();
                let rcr_id = RepositoryCommitId::from_internal_object_id(rcr_id_obj).unwrap();
                plan.commit(rcr);

                parent_rcr_id = Some(rcr_id);
                next_repo_seq += 1;
            }

            // Stage final forge-position and outbox states for this microbatch.
            let final_forge =
                CanonicalForgePositionState::try_new(repo, forge_map.values().copied().collect())
                    .unwrap();
            let final_forge_root =
                fgit_admission::forge_position_root(root_layout, &final_forge).unwrap();
            let final_forge_frame = encode_body(&final_forge).unwrap();
            staged.push((
                immutable_key(POSITION_NAMESPACE, repo, final_forge_root),
                final_forge_frame,
            ));

            let final_outbox = match &outbox_checkpoint {
                Some(cp) => {
                    CanonicalOutboxState::try_new_v2(repo, outbox_entries.clone(), cp.clone())
                        .unwrap()
                }
                None => CanonicalOutboxState::try_new(repo, outbox_entries.clone()).unwrap(),
            };
            let final_outbox_root = final_outbox.root().unwrap();
            let final_outbox_frame = final_outbox.encode_canonical().unwrap();
            staged.push((
                immutable_key(OUTBOX_NAMESPACE, repo, final_outbox_root),
                final_outbox_frame,
            ));

            let mut cursor = 0_usize;
            while cursor < staged.len() {
                let first_bytes = staged[cursor].0.as_bytes().len() + staged[cursor].1.len();
                if first_bytes > fgit_authority::MAX_IMMUTABLE_BATCH_BYTES {
                    let outcome = store
                        .put_if_absent(&cx, &staged[cursor].0, &staged[cursor].1)
                        .await
                        .unwrap();
                    assert!(
                        !matches!(outcome, PutOutcome::Conflict),
                        "unexpected immutable body conflict while seeding canonical wave"
                    );
                    cursor += 1;
                    continue;
                }
                let mut end = cursor;
                let mut bytes = 0_usize;
                while end < staged.len()
                    && (end - cursor) < fgit_authority::MAX_IMMUTABLE_BATCH_ITEMS
                {
                    let item_bytes = staged[end].0.as_bytes().len() + staged[end].1.len();
                    if end > cursor
                        && bytes + item_bytes > fgit_authority::MAX_IMMUTABLE_BATCH_BYTES
                    {
                        break;
                    }
                    bytes += item_bytes;
                    end += 1;
                }
                let outcomes = store
                    .put_if_absent_batch(&cx, &staged[cursor..end])
                    .await
                    .unwrap();
                for outcome in outcomes {
                    assert!(
                        !matches!(outcome, PutOutcome::Conflict),
                        "unexpected immutable body conflict while seeding canonical wave"
                    );
                }
                cursor = end;
            }

            let resulting_roots = ResultingRoots {
                ref_root: head_body.ref_root,
                forge_position_root: final_forge_root,
                retention_root: head_body.retention_root,
                outbox_root: final_outbox_root,
                policy_epoch: head_body.policy_epoch,
                compaction_generation_link: None,
            };
            let verified = plan
                .seal(
                    &CryptoBodyIdentity,
                    resulting_roots,
                    &cumulative,
                    head_token,
                )
                .unwrap();
            let verdict = publish_with_cumulative_async(
                &store,
                &cx,
                &head_key,
                head_token,
                &verified,
                tenant,
                &cumulative,
            )
            .await
            .unwrap();
            let PublicationVerdict::Published(published) = verdict else {
                panic!("microbatch publication must succeed on exclusive seeder: {verdict:?}");
            };
            head_body = verified.head().clone();
            head_id = fgit_authority::authority_head_identity(&head_body).unwrap();
            head_token = published.head.token();
            produced += chunk_rcrs;
        }

        (first_key_opt.unwrap(), events_added)
    });

    drop(store);
    (first_key, total_events)
}

fn inspect_outbox_schema_major(storage_root: &Path, repo: RepositoryId) -> u16 {
    let runtime = RuntimeProfile::production(2).build().unwrap();
    let cx = make_cx(&runtime);
    let store = runtime
        .block_on(FsqliteAuthorityStore::open(
            &cx,
            storage_root.join("authority.fsqlite").to_str().unwrap(),
            StoreInstanceId::from_raw(999),
            AuthorityLimits::default(),
        ))
        .unwrap();
    let head_key = head_key_for(repo);
    runtime.block_on(async {
        let HeadRead::Present(receipt) = store.read_head(&cx, &head_key).await.unwrap() else {
            panic!("head absent");
        };
        let auth = store
            .authenticate_head_receipt(&cx, &receipt)
            .await
            .unwrap();
        let body = auth.body().unwrap();
        let key = immutable_key(OUTBOX_NAMESPACE, repo, body.outbox_root);
        let ImmutableRead::Present(frame) = store.read_immutable(&cx, &key).await.unwrap() else {
            panic!("outbox frame absent");
        };
        let (header, _) = read_frame_header(&frame, DecodeLimits::DEFAULT).unwrap();
        header.schema.major()
    })
}

struct FullHttpServer {
    client: Endpoint,
    worker: Option<JoinHandle<GitDaemonServerReceipt>>,
}

impl FullHttpServer {
    fn start(node: OneNode, path: &Path, requests: usize) -> Self {
        let route =
            String::from_utf8(node.git_daemon_repository_path().as_bytes().to_vec()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let path = path.to_path_buf();
        let worker = thread::spawn(move || {
            let limits = GitDaemonServerLimits::try_new(requests, 2).unwrap();
            let result = node.serve_repository_http_with_pull_requests_bounded(
                &listener,
                limits,
                &path,
                false,
                true,
                false,
                Duration::from_secs(30),
            );
            node.shutdown().unwrap();
            result.unwrap()
        });
        Self {
            client: Endpoint { address, route },
            worker: Some(worker),
        }
    }

    fn finish(mut self) -> GitDaemonServerReceipt {
        self.worker.take().unwrap().join().unwrap()
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

#[test]
fn forge_rebuild_owns_only_its_data_files_and_retries_after_contention() {
    let scratch = Scratch::new();
    let (node, _) = prepared(&scratch, GitHashAlgorithm::Sha256);
    let sync = || {
        node.runtime()
            .block_on(node.sync_forge_read_model_in(&node.request_context()))
    };
    let first = sync().unwrap();
    let db = node.forge_read_model_path();
    let saved = db.with_extension("fsqlite.operator-copy");
    fs::write(&saved, b"owned by the operator").unwrap();
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .open(db.with_extension("projection-lock"))
        .unwrap();
    lock.try_lock().unwrap();
    fs::write(&db, b"SQLite format 3\0").unwrap();
    assert!(sync().is_err());
    assert_eq!(fs::read(&db).unwrap(), b"SQLite format 3\0");
    lock.unlock().unwrap();

    let cancelled = node.request_context();
    cancelled.cancel();
    assert!(matches!(
        node.runtime()
            .block_on(node.sync_forge_read_model_in(&cancelled)),
        Err(fgit_projection::forge_read_model::ForgeReadModelError::Cancelled)
    ));
    assert_eq!(fs::read(&db).unwrap(), b"SQLite format 3\0");
    let original = fs::File::open(&db).unwrap();
    let repaired = sync().unwrap();
    assert_eq!(repaired.mode, ForgeReadModelSyncMode::FullRebuild);
    assert_eq!(repaired.watermark, first.watermark);
    assert_eq!(repaired.reconciliation_sha256, first.reconciliation_sha256);
    assert!(original.metadata().unwrap().len() >= 100);
    drop(original);
    fs::remove_file(&db).unwrap();
    let cold = sync().unwrap();
    assert_eq!(cold.mode, ForgeReadModelSyncMode::FullRebuild);
    assert_eq!(cold.reconciliation_sha256, first.reconciliation_sha256);
    assert_eq!(fs::read(saved).unwrap(), b"owned by the operator");
    assert_eq!(sync().unwrap().mode, ForgeReadModelSyncMode::UpToDate);
}

#[test]
fn review_only_events_do_not_skew_incremental_reconciliation_or_survive_a_legacy_marker() {
    let root = Scratch::new();
    let format = GitHashAlgorithm::Sha256;
    let config = root.config(format);
    let (node, candidate) = prepared(&root, format);
    let path = root.0.join("credentials");
    let _ = configure(&node, &path);
    let initial = node
        .runtime()
        .block_on(node.sync_forge_read_model_in(&node.request_context()))
        .unwrap();
    assert_eq!(initial.watermark.events_applied, 0);
    let queued_basis = node
        .runtime()
        .block_on(node.materialize_admission())
        .unwrap()
        .basis()
        .clone();
    assert_eq!(queued_basis.id(), initial.watermark.authority_head);
    let server = Server::start(node, &path, 2, true, false);
    open(&server.client, &candidate);
    accepted(&send(
        &server.client,
        "reviews/approve",
        'b',
        "review-outside-read-model",
        &review_form(&candidate, 0),
        Some(&candidate.bundle),
        false,
    ));
    assert_eq!(server.finish().accepted_sessions(), 2);

    let node = reopen(&config);
    let sync = || {
        node.runtime()
            .block_on(node.sync_forge_read_model_in(&node.request_context()))
            .unwrap()
    };
    let incremental = sync();
    assert_eq!(incremental.mode, ForgeReadModelSyncMode::Incremental);
    assert_ne!(
        incremental.watermark.authority_head,
        initial.watermark.authority_head
    );
    assert_eq!(
        incremental.watermark.events_applied, 1,
        "only the open PR belongs to this model"
    );

    // The first reader chose its head before waiting for the file. A
    // second reader already installed the successor while it was queued.
    assert!(matches!(
        node.runtime()
            .block_on(node.sync_forge_read_model_at_in(&node.request_context(), &queued_basis)),
        Err(fgit_projection::forge_read_model::ForgeReadModelError::WatermarkMismatch)
    ));
    let retained = sync();
    assert_eq!(retained.mode, ForgeReadModelSyncMode::UpToDate);
    assert_eq!(
        retained.reconciliation_sha256,
        incremental.reconciliation_sha256
    );

    // Plant a disposable generation-1 image with the old inflated count and
    // no rows. Keeping the same head must not let it satisfy a current read.
    let mut legacy = incremental.watermark;
    legacy.schema_generation = 1;
    legacy.events_applied = 2;
    let cx = node.runtime().request_cx(BudgetClass::BackgroundController);
    node.runtime().block_on(async {
        let store = ForgeReadModelStore::open(&cx, &node.forge_read_model_path())
            .await
            .unwrap();
        store
            .rebuild_from_state(&cx, &legacy, &ForgeReadModelState::new())
            .await
            .unwrap();
        store.close(&cx).await.unwrap();
    });
    let rebuilt = sync();
    assert_eq!(rebuilt.mode, ForgeReadModelSyncMode::FullRebuild);
    assert_eq!(rebuilt.watermark, incremental.watermark);
    assert_eq!(
        rebuilt.reconciliation_sha256,
        incremental.reconciliation_sha256
    );
    let warm = sync();
    assert_eq!(warm.mode, ForgeReadModelSyncMode::UpToDate);
    assert_eq!(warm.reconciliation_sha256, rebuilt.reconciliation_sha256);

    // A corrupt generation in a derived file cannot block a real current
    // sync. Recheck authority before deciding that the request is stale.
    let mut inflated = warm.watermark;
    inflated.authority_generation = inflated.authority_generation.next().unwrap();
    node.runtime().block_on(async {
        let store = ForgeReadModelStore::open(&cx, &node.forge_read_model_path())
            .await
            .unwrap();
        store
            .rebuild_from_state(&cx, &inflated, &ForgeReadModelState::new())
            .await
            .unwrap();
        store.close(&cx).await.unwrap();
    });
    let corrected = sync();
    assert_eq!(corrected.mode, ForgeReadModelSyncMode::FullRebuild);
    assert_eq!(corrected.watermark, warm.watermark);
    assert_eq!(corrected.reconciliation_sha256, warm.reconciliation_sha256);
}

#[test]
fn real_persisted_50k_events_serves_reads_http_protected_merge_rebuild_parity_and_invariant22() {
    let root = Scratch::new();
    let format = GitHashAlgorithm::Sha1;
    let config = root.config(format);
    let storage_root = root.0.join("node");
    let tenant = TenantId::from_bytes([0x31; 16]);
    let repo = RepositoryId::from_bytes([0x32; 16]);

    let (node, mut candidate) = prepared(&root, format);
    let creds_path = root.0.join("credentials");
    let _ = configure(&node, &creds_path);

    // 1. Install real canonical branch protection requiring REVIEWER approval on refs/heads/main.
    {
        let request = node.request_context();
        let session = auth_session(OWNER, "install-protection-50k");
        let protection = ReviewProtection {
            administrators: vec![OWNER],
            ref_policy: None,
            branches: vec![ProtectedBranch {
                name: candidate.data.target_ref.clone(),
                reviewers: vec![REVIEWER],
                required_approvals: 1,
                required_checks: Vec::new(),
                required_candidate_checks: Vec::new(),
                require_merge_queue: false,
                path_reviews: Vec::new(),
                allowed_merge_methods: Default::default(),
                approval_survival:
                    fgit_forge::event::protection::ApprovalSurvivalRule::ExactCandidate,
                require_authenticated_reviewers: false,
            }],
        };
        let cmd = ProtectionCommand {
            expected_version: ExpectedVersion::NewStream,
            expected_epoch: candidate.epoch,
            protection,
        };
        let (_, outcome) = node
            .runtime()
            .block_on(node.admit_review_protection_durable_in(
                &request,
                &session,
                &cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
        // Policy epoch advanced by 1; update candidate binding to the active epoch.
        candidate.epoch = node
            .runtime()
            .block_on(node.materialize_admission())
            .unwrap()
            .basis()
            .body()
            .policy_epoch;
    }

    // 2. Open Issue #1 via native admission, and open + approve PR #1 via HTTP server.
    {
        let request = node.request_context();
        let session = auth_session(OWNER, "open-issue-1-50k");
        let cmd = IssueCommand {
            number: IssueNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: "Initial issue before 50k events".into(),
                body: "Must remain readable in O(1) after 50,000 events".into(),
                labels: vec!["genesis".to_owned()],
            },
        };
        let (_, outcome) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &request,
                &session,
                &cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    }
    {
        let server = Server::start(node, &creds_path, 2, true, false);
        open(&server.client, &candidate);
        let approval = send(
            &server.client,
            "reviews/approve",
            'b',
            "approve-pr1-before-50k",
            &review_form(&candidate, 0),
            Some(&candidate.bundle),
            false,
        );
        accepted(&approval);
        assert_eq!(server.finish().accepted_sessions(), 2);
    }

    assert_eq!(
        inspect_outbox_schema_major(&storage_root, repo),
        1,
        "pre-compaction persisted node starts on schema v1"
    );

    // 3. Seed 5 waves x 3,400 RCRs x 3 events = 51,000 real canonical issue/PR
    //    events across 17,000+ distinct outbox entries (> 16,384 ceiling!),
    //    compacting each wave into a canonical MMR chunk via OneNode.
    let mut seed = WaveSeedState {
        storage_root: &storage_root,
        tenant,
        repo,
        authority_limits: config.authority_limits(),
        candidate_data: &candidate.data,
        issue_versions: BTreeMap::new(),
        pr_versions: BTreeMap::new(),
        tx_counter: 0,
    };
    let mut total_seeded_events = 0_usize;
    let mut chunk1_delivery_key: Option<AsciiSlug> = None;

    for wave in 1..=5_u64 {
        let (first_key, added) = append_canonical_wave(&mut seed, wave, 3400);
        total_seeded_events += added;
        if wave == 1 {
            chunk1_delivery_key = Some(first_key);
        }

        let node = reopen(&config);
        let request = node.outbox_delivery_context();
        let session = auth_session(OWNER, &format!("compact-wave-{wave}"));
        let report = node
            .runtime()
            .block_on(node.settle_and_compact_projection_outbox_in(
                &request,
                &session,
                AdmissionLimits::default(),
                4096,
                CompactionCrashBoundary::None,
            ))
            .unwrap()
            .expect("wave must compact settled outbox entries");
        assert_eq!(report.migrated_from_v1, wave == 1);
        assert_eq!(report.chunk_ordinal, wave);
        assert_eq!(report.remaining_active_entries, 0);
        if wave == 5 {
            assert!(
                report.settled_count > fgit_codec::MAX_OUTBOX_STATE_ENTRIES as u64,
                "settled_count {} must exceed v1 16,384 ceiling",
                report.settled_count
            );
        }
        node.shutdown().unwrap();
    }

    assert!(
        total_seeded_events >= 50_000,
        "seeded {total_seeded_events} canonical issue/PR events (need >= 50,000)"
    );
    assert_eq!(
        inspect_outbox_schema_major(&storage_root, repo),
        2,
        "compacted persisted node migrated cleanly to schema v2"
    );

    // Optional live-E2E export hook so `scripts/e2e/suites/projection/forge_50k_history.sh`
    // can drive the real `fg` binary against this exact persisted 50,000-event node.
    if let Ok(export_dir) = std::env::var("FG_E2E_EXPORT_50K_DIR") {
        let export_path = Path::new(&export_dir);
        copy_dir_recursive(&storage_root, &export_path.join("node"));
        fs::copy(&creds_path, export_path.join("credentials")).unwrap();
        fs::write(export_path.join("pr1_candidate.bundle"), &candidate.bundle).unwrap();
        let meta = format!(
            "{{\"tenant\":\"{}\",\"repository\":\"{}\",\"owner\":\"{}\",\"reviewer\":\"{}\",\"merger\":\"{}\",\"epoch\":{},\"total_events\":{},\"merge_form\":\"{}\"}}\n",
            tenant,
            repo,
            OWNER,
            REVIEWER,
            MERGER,
            candidate.epoch.get(),
            total_seeded_events,
            merge_form(&candidate, &[REVIEWER]),
        );
        fs::write(export_path.join("meta.json"), meta).unwrap();
    }

    // 4. Cold reopen after 51,000+ events: verify bounded-cost reads!
    let node = reopen(&config);
    let request = node.request_context();

    let t_issue = Instant::now();
    let issue_page = node
        .runtime()
        .block_on(node.read_issues_in(&request, 0, 25, None))
        .unwrap();
    let issue_ms = t_issue.elapsed().as_millis();
    assert_eq!(issue_page.issues.len(), 25);
    assert_eq!(issue_page.issues[0].number, IssueNumber::FIRST);
    assert_eq!(
        issue_page.issues[0].title,
        "Initial issue before 50k events"
    );
    assert!(issue_page.issues[1].comments >= 50);
    assert_eq!(issue_page.next_after, Some(25));

    let t_pr = Instant::now();
    let pr_page = node
        .runtime()
        .block_on(node.read_pull_requests_in(&request, &RefVisibility::new(), 0, 25, None))
        .unwrap();
    let pr_ms = t_pr.elapsed().as_millis();
    assert_eq!(pr_page.pull_requests.len(), 25);
    assert_eq!(pr_page.pull_requests[0].number, PullRequestNumber::FIRST);
    assert_eq!(pr_page.pull_requests[0].opened_by, Some(OWNER));
    assert_eq!(pr_page.next_after, Some(25));

    // Read through the page boundary at the original authority head. These
    // reads must not duplicate the cursor row or skip the lookahead row.
    assert_eq!(pr_page.source_head, issue_page.source_head);
    let next_issues = node
        .runtime()
        .block_on(node.read_issues_in(
            &request,
            issue_page.next_after.unwrap(),
            1,
            Some(issue_page.source_head),
        ))
        .unwrap();
    assert_eq!(next_issues.source_head, issue_page.source_head);
    assert_eq!(next_issues.issues[0].number.get(), 26);
    assert_eq!(next_issues.next_after, Some(26));
    let next_prs = node
        .runtime()
        .block_on(node.read_pull_requests_in(
            &request,
            &RefVisibility::new(),
            pr_page.next_after.unwrap(),
            1,
            Some(pr_page.source_head),
        ))
        .unwrap();
    assert_eq!(next_prs.source_head, pr_page.source_head);
    assert_eq!(next_prs.pull_requests[0].number.get(), 26);
    assert_eq!(next_prs.next_after, Some(26));

    // Verify visibility filtering still blocks hidden refs before disclosure.
    let mut hide_pr1 = RefVisibility::new();
    hide_pr1
        .push_rule(candidate.data.source_ref.as_bytes(), &Default::default())
        .unwrap();
    let filtered_prs = node
        .runtime()
        .block_on(node.read_pull_requests_in(&request, &hide_pr1, 0, 5, None))
        .unwrap();
    assert!(
        filtered_prs
            .pull_requests
            .iter()
            .all(|pr| pr.number != PullRequestNumber::FIRST),
        "hidden source ref must be filtered before disclosure"
    );

    // 5. Verify Invariant 22 across 5 compacted MMR chunks (51,000+ events ago!).
    let retired_basis = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap()
        .basis()
        .clone();
    // Open direct store check on chunk1_delivery_key via delivery/history contract.
    let chunk1_key = chunk1_delivery_key.unwrap();
    let receipt = node
        .runtime()
        .block_on(node.read_retired_forge_receipt_in(
            &request,
            chunk1_key,
            AsciiSlug::from_static("forge-projection"),
            Some(retired_basis.id()),
        ))
        .expect(
            "Invariant 22: delivery compacted in chunk 1 must remain provably retired after 51k events",
        );
    assert_eq!(receipt.effect().state(), ObligationState::Acknowledged);
    assert_eq!(receipt.receipt().delivery_key(), chunk1_key);

    // 6. Serve live HTTP `/api/v1/issues`, `/api/v1/pulls`, AND merge PR #1 into
    //    protected `refs/heads/main` (verifying review_gate across 51,000+ events!).
    let t_warm_issue = Instant::now();
    let warm_issue_page = node
        .runtime()
        .block_on(node.read_issues_in(&request, 0, 25, None))
        .unwrap();
    let warm_issue_ms = t_warm_issue.elapsed().as_millis();
    assert_eq!(warm_issue_page.issues.len(), 25);

    let t_warm_pr = Instant::now();
    let warm_pr_page = node
        .runtime()
        .block_on(node.read_pull_requests_in(&request, &RefVisibility::new(), 0, 25, None))
        .unwrap();
    let warm_pr_ms = t_warm_pr.elapsed().as_millis();
    assert_eq!(warm_pr_page.pull_requests.len(), 25);

    let server = FullHttpServer::start(node, &creds_path, 4);
    let t_http_issues = Instant::now();
    let http_issues = get(&server.client, "/api/v1/issues?limit=25", 'd');
    let http_issues_ms = t_http_issues.elapsed().as_millis();
    status(&http_issues, 200);
    assert!(http_issues.body.contains("Initial issue before 50k events"));

    let t_http_pulls = Instant::now();
    let http_pulls = get(&server.client, "/api/v1/pulls?limit=25", 'a');
    let http_pulls_ms = t_http_pulls.elapsed().as_millis();
    status(&http_pulls, 200);
    assert!(http_pulls.body.contains("\"number\":1"));

    let t_merge = Instant::now();
    let merge_reply = send(
        &server.client,
        "merge",
        'c',
        "merge-pr1-after-50k",
        &merge_form(&candidate, &[REVIEWER]),
        Some(&candidate.bundle),
        false,
    );
    let merge_ms = t_merge.elapsed().as_millis();
    accepted(&merge_reply);

    let post_merge_pulls = get(&server.client, "/api/v1/pulls?limit=5", 'a');
    status(&post_merge_pulls, 200);
    assert!(post_merge_pulls.body.contains("\"state\":\"merged\""));
    assert_eq!(server.finish().accepted_sessions(), 4);

    // 7. AC2: Verify BYTE-IDENTICAL canonical state between incremental SQLite
    //    maintenance (including the post-50k merge!) and cold full rebuild.
    let node = reopen(&config);
    let request = node.request_context();
    let inc_sync = node
        .runtime()
        .block_on(node.sync_forge_read_model_in(&request))
        .unwrap();
    assert_eq!(inc_sync.mode, ForgeReadModelSyncMode::UpToDate);
    let native_cx = node.runtime().request_cx(BudgetClass::BackgroundController);
    let db_path = node.forge_read_model_path();
    let inc_bytes = node.runtime().block_on(async {
        let store = ForgeReadModelStore::open(&native_cx, &db_path)
            .await
            .unwrap();
        let bytes = store.canonical_state_bytes(&native_cx).await.unwrap();
        store.close(&native_cx).await.unwrap();
        bytes
    });

    let expected_digest = fgit_crypto::lowercase_hex(&fgit_crypto::sha256_digest(&inc_bytes));
    assert_eq!(inc_sync.reconciliation_sha256, expected_digest);

    // Remove the persisted read model and trigger a clean cold FullRebuild.
    fs::remove_file(&db_path).unwrap();
    let _ = fs::remove_file(db_path.with_extension("fsqlite-wal"));
    let _ = fs::remove_file(db_path.with_extension("fsqlite-shm"));
    let rebuild_request = node.outbox_delivery_context();
    let t_rebuild = Instant::now();
    let rebuild_sync = node
        .runtime()
        .block_on(node.sync_forge_read_model_in(&rebuild_request))
        .unwrap();
    let rebuild_ms = t_rebuild.elapsed().as_millis();
    assert_eq!(rebuild_sync.mode, ForgeReadModelSyncMode::FullRebuild);
    assert_eq!(
        rebuild_sync.reconciliation_sha256, inc_sync.reconciliation_sha256,
        "cold rebuild SHA-256 must equal incremental maintenance (policy: {FORGE_READ_MODEL_TIE_BREAK_POLICY})"
    );
    let rebuild_bytes = node.runtime().block_on(async {
        let store = ForgeReadModelStore::open(&native_cx, &db_path)
            .await
            .unwrap();
        let bytes = store.canonical_state_bytes(&native_cx).await.unwrap();
        store.close(&native_cx).await.unwrap();
        bytes
    });
    assert_eq!(
        rebuild_bytes, inc_bytes,
        "cold rebuild canonical bytes must be byte-identical to incremental maintenance"
    );

    eprintln!(
        "X2MV_4_7_METRICS events={} cold_issue_list_ms={} cold_pr_list_ms={} warm_issue_list_ms={} warm_pr_list_ms={} http_issues_ms={} http_pulls_ms={} protected_merge_ms={} cold_rebuild_ms={} sha256={}",
        total_seeded_events,
        issue_ms,
        pr_ms,
        warm_issue_ms,
        warm_pr_ms,
        http_issues_ms,
        http_pulls_ms,
        merge_ms,
        rebuild_ms,
        rebuild_sync.reconciliation_sha256
    );
    node.shutdown().unwrap();
}

#[test]
fn real_persisted_v1_node_migrates_cleanly_to_v2_through_crash_boundaries_and_reopen() {
    let root = Scratch::new();
    let format = GitHashAlgorithm::Sha256;
    let config = root.config(format);
    let storage_root = root.0.join("node");
    let repo = RepositoryId::from_bytes([0x32; 16]);

    let (node, _candidate) = prepared(&root, format);
    // Open two issues on pure schema v1.
    for n in 1..=2_u64 {
        let request = node.request_context();
        let session = auth_session(OWNER, &format!("v1-issue-{n}"));
        let cmd = IssueCommand {
            number: IssueNumber::try_new(n).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: format!("Pre-migration v1 issue #{n}"),
                body: format!("Created on schema v1 #{n}"),
                labels: vec!["v1".to_owned()],
            },
        };
        let (_, outcome) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &request,
                &session,
                &cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    }
    node.shutdown().unwrap();

    assert_eq!(inspect_outbox_schema_major(&storage_root, repo), 1);

    // Reopen and exercise every pre-CAS crash boundary on the real persisted v1 node.
    for boundary in [
        CompactionCrashBoundary::BeforeSettledChunkStage,
        CompactionCrashBoundary::AfterSettledChunkStageBeforeOutboxV2Stage,
        CompactionCrashBoundary::AfterOutboxV2StageBeforeAuthorityCas,
    ] {
        let node = reopen(&config);
        let request = node.outbox_delivery_context();
        let session = auth_session(OWNER, &format!("v1-crash-{boundary:?}"));
        assert!(
            node.runtime()
                .block_on(node.settle_and_compact_projection_outbox_in(
                    &request,
                    &session,
                    AdmissionLimits::default(),
                    64,
                    boundary,
                ))
                .is_err()
        );
        node.shutdown().unwrap();
        assert_eq!(
            inspect_outbox_schema_major(&storage_root, repo),
            1,
            "pre-CAS crash {boundary:?} must keep authority on schema v1"
        );
    }

    // Complete v1 -> v2 migration with post-CAS lost-reply crash, then verify convergence.
    {
        let node = reopen(&config);
        let request = node.outbox_delivery_context();
        let session = auth_session(OWNER, "v1-migrate-post-cas");
        assert!(
            node.runtime()
                .block_on(node.settle_and_compact_projection_outbox_in(
                    &request,
                    &session,
                    AdmissionLimits::default(),
                    64,
                    CompactionCrashBoundary::AfterAuthorityCasBeforeReply,
                ))
                .is_err()
        );
        node.shutdown().unwrap();
    }
    assert_eq!(
        inspect_outbox_schema_major(&storage_root, repo),
        2,
        "post-CAS crash already published canonical schema v2"
    );

    // Reopen on v2, verify convergence, publish issue #3 on top of v2, and reopen again!
    {
        let node = reopen(&config);
        let request = node.outbox_delivery_context();
        let session = auth_session(OWNER, "v2-retry-converge");
        let retry = node
            .runtime()
            .block_on(node.settle_and_compact_projection_outbox_in(
                &request,
                &session,
                AdmissionLimits::default(),
                64,
                CompactionCrashBoundary::None,
            ))
            .unwrap();
        assert!(retry.is_none());

        let write_req = node.request_context();
        let write_sess = auth_session(OWNER, "v2-issue-3");
        let cmd = IssueCommand {
            number: IssueNumber::try_new(3).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: "Post-migration v2 issue #3".into(),
                body: "Published on top of schema-v2 compaction checkpoint".into(),
                labels: vec!["v2".to_owned()],
            },
        };
        let (_, outcome) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &write_req,
                &write_sess,
                &cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
        node.shutdown().unwrap();
    }
    assert_eq!(
        inspect_outbox_schema_major(&storage_root, repo),
        2,
        "writing on top of v2 must preserve schema v2 and its settled checkpoint"
    );

    let reopened = reopen(&config);
    let request = reopened.request_context();
    let page = reopened
        .runtime()
        .block_on(reopened.read_issues_in(&request, 0, 10, None))
        .unwrap();
    assert_eq!(page.issues.len(), 3);
    assert_eq!(page.issues[0].title, "Pre-migration v1 issue #1");
    assert_eq!(page.issues[1].title, "Pre-migration v1 issue #2");
    assert_eq!(page.issues[2].title, "Post-migration v2 issue #3");
    reopened.shutdown().unwrap();
}
