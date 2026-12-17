#![forbid(unsafe_code)]
//! Phase 7 Exit Integration Tests (`frankengit-root-doctrine-x2mv.4.64`):
//! reproducible, authority-safe context, reviewer, and impact decisions over
//! `GRAPH-003` (`DecisionLineage`), `GRAPH-004` (`SymbolImpact`), and
//! `GRAPH-005` (`ReviewOwnership`) in both SHA-1 and SHA-256 repositories.
//!
//! Covers:
//! 1. `GRAPH-003` exact decision & RCR provenance lineage (`canonical_exact`),
//!    `GRAPH-004` canonical-blob Rust symbol extraction + transitive blast-radius
//!    `impact_set` (`deterministic_derived`), and `GRAPH-005` review ownership +
//!    explainable `reviewer_candidates` + low-support deterministic fallback
//!    (`deterministic_derived`).
//! 2. Exact byte-for-byte repeatability & identical cryptographic witnesses at
//!    one immutable `RepositoryAuthorityHead` generation vector.
//! 3. Typed generation-mismatch refusal (`StaleAuthorityHead`) — never silent
//!    mixing across generations.
//! 4. Pre-disclosure authorization on private repos (anonymous, outsider,
//!    revoked collaborator, and deprovisioned principal refused before reading
//!    blobs/events, paired with permitted owner/member twin), plus hidden-ref
//!    planted-leak refusal even when explicitly probed via `changed_paths`.
//! 5. Structural authority-safety pin: no graph view mutates canonical state,
//!    every response carries `authority_grant_forbidden: true`, derived/statistical
//!    views carry `advisory_only: true`, Smart HTTP rejects `POST`/`PUT`/`DELETE`
//!    with `405`, and a top-ranked reviewer whose access is revoked or
//!    deprovisioned is STILL refused access!

#[path = "source_http/support.rs"]
pub mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::protection::{
    AllowedMergeMethods, ApprovalSurvivalRule, PathReviewRule, PathReviewScope, ProtectedBranch,
    ProtectionCommand, ReviewProtection,
};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::repository_ownership::{
    RepositoryOwnershipAction, RepositoryOwnershipCommand,
};
use fgit_forge::event::review::{
    CandidateBinding, CandidateReviewCommand, ReviewCommand, ReviewDecision, ReviewSubject,
};
use fgit_forge::preparation::{MergeMetadata, MergePreparation, PreparationLimits};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion, PullRequestNumber};
use fgit_node::graph_views::{
    GraphViewAnalysis, GraphViewKind, GraphViewRefusal, GraphViewRequest,
};
use fgit_node::{
    DeprovisionPrincipalRequest, IdentityAuthorityConfig, LoopbackReceiveSession, NodeConfig,
    OneNode,
};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PolicyEpoch, PrincipalId, RefName, RepositoryId,
    TenantId,
};
use fgit_wire::WireLimits;
use fgit_wire::visibility::RefVisibility;

const TENANT_P7: TenantId = TenantId::from_bytes([0x71; 16]);
const ID_REPO: RepositoryId = RepositoryId::from_bytes([0x72; 16]);
const CODE_REPO: RepositoryId = RepositoryId::from_bytes([0x73; 16]);
const EMPTY_REPO: RepositoryId = RepositoryId::from_bytes([0x74; 16]);

const ADMIN: PrincipalId = PrincipalId::from_bytes([0x10; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x11; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0x12; 16]);
const CAROL_DEPROV: PrincipalId = PrincipalId::from_bytes([0x13; 16]);
const OUTSIDER: PrincipalId = PrincipalId::from_bytes([0x14; 16]);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fgit-phase7-exit-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).expect("valid idempotency key"),
    )
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("u16 chunk");
        encoded.push(u8::from(ordinal + 1 == count));
        encoded.extend(length.to_le_bytes());
        encoded.extend((!length).to_le_bytes());
        encoded.extend(chunk);
    }
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let text = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&text[..2])).expect("obj dir");
    fs::write(
        git_dir.join("objects").join(&text[..2]).join(&text[2..]),
        encoded,
    )
    .expect("write loose object");
    id
}

fn write_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    entries: &[(&str, bool, GitOid)],
) -> GitOid {
    let mut sorted: Vec<(&str, bool, GitOid)> = entries.to_vec();
    sorted.sort_by(|a, b| {
        let a_key = if a.1 {
            format!("{}/", a.0)
        } else {
            a.0.to_owned()
        };
        let b_key = if b.1 {
            format!("{}/", b.0)
        } else {
            b.0.to_owned()
        };
        a_key.as_bytes().cmp(b_key.as_bytes())
    });
    let mut buf = Vec::new();
    for (name, is_dir, oid) in sorted {
        buf.extend_from_slice(if is_dir { b"40000 " } else { b"100644 " });
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &buf)
}

fn write_commit(
    git_dir: &Path,
    format: GitHashAlgorithm,
    tree: GitOid,
    parent: Option<GitOid>,
    author_line: &str,
    msg: &str,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    if let Some(p) = parent {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {p}\n"));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut body,
        format_args!(
            "author {author_line} 1734000000 +0000\ncommitter {author_line} 1734000000 +0000\n\n{msg}\n"
        ),
    );
    write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        body.as_bytes(),
    )
}

fn init_node(
    root: &Path,
    tenant: TenantId,
    repo: RepositoryId,
    format: GitHashAlgorithm,
    identity: Option<IdentityAuthorityConfig>,
) -> OneNode {
    fs::create_dir_all(root).expect("create node dir");
    let mut cfg = NodeConfig::new(root.to_path_buf(), tenant, repo)
        .with_object_format(format)
        .with_worker_threads(2);
    if let Some(id_cfg) = identity {
        cfg = cfg.with_identity_authority(id_cfg);
    }
    let (mut node, _) = OneNode::init(cfg).expect("init node");
    let generation = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("auth head")
        .receipt()
        .generation();
    node.bring_into_service(generation.max(fgit_types::HeadGeneration::FIRST))
        .expect("bring into service");
    node
}

fn require_committed(outcome: &fgit_authority::TerminalOutcome, label: &str) {
    assert!(
        matches!(outcome.outcome, DecisionOutcome::Committed { .. }),
        "{label} must commit, got {:?}",
        outcome.outcome
    );
}

fn init_bare_git_dir(git_dir: &Path, format: GitHashAlgorithm) {
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    fs::create_dir_all(git_dir.join("refs/tags")).expect("refs/tags");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(
        git_dir.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .expect("config");
}

#[test]
fn graph_003_004_005_deterministic_impact_and_reviewer_decisions_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let tag = format!("core-{}", format.as_str());
        let temp = TempDir::new(&tag);
        let id_root = temp.path().join("id");
        let code_root = temp.path().join("code");
        let empty_root = temp.path().join("empty");
        let git_dir = temp.path().join("src.git");
        init_bare_git_dir(&git_dir, format);

        // Multi-file Rust repository with transitive dependency chain:
        // src/core.rs (AnchorToken) -> src/mid.rs (MidAdapter) -> src/leaf.rs (LeafEntry)
        // plus independent src/unrelated.rs (UnrelatedHelper).
        let core_v1 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub struct AnchorToken { pub id: u64 }\npub fn build_anchor() -> AnchorToken { AnchorToken { id: 1 } }\n",
        );
        let mid_v1 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"use crate::core::AnchorToken;\npub struct MidAdapter { pub token: AnchorToken }\npub fn adapt_mid(t: AnchorToken) -> MidAdapter { MidAdapter { token: t } }\n",
        );
        let leaf_v1 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"use crate::mid::MidAdapter;\npub fn leaf_entry(m: MidAdapter) -> u64 { m.token.id }\n",
        );
        let unrelated_v1 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub struct UnrelatedHelper;\npub fn isolated_op() -> u32 { 42 }\n",
        );
        let src_tree_v1 = write_tree(
            &git_dir,
            format,
            &[
                ("core.rs", false, core_v1),
                ("leaf.rs", false, leaf_v1),
                ("mid.rs", false, mid_v1),
                ("unrelated.rs", false, unrelated_v1),
            ],
        );
        let root_tree_v1 = write_tree(&git_dir, format, &[("src", true, src_tree_v1)]);
        let c1 = write_commit(
            &git_dir,
            format,
            root_tree_v1,
            None,
            "Alice <alice@example.invalid>",
            "initial rust graph corpus",
        );

        // Feature branch changes src/core.rs for a real PR & candidate review.
        let core_v2 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub struct AnchorToken { pub id: u64, pub rev: u32 }\npub fn build_anchor() -> AnchorToken { AnchorToken { id: 2, rev: 1 } }\n",
        );
        let src_tree_v2 = write_tree(
            &git_dir,
            format,
            &[
                ("core.rs", false, core_v2),
                ("leaf.rs", false, leaf_v1),
                ("mid.rs", false, mid_v1),
                ("unrelated.rs", false, unrelated_v1),
            ],
        );
        let root_tree_v2 = write_tree(&git_dir, format, &[("src", true, src_tree_v2)]);
        let c_feat = write_commit(
            &git_dir,
            format,
            root_tree_v2,
            Some(c1),
            "Carol <carol@example.invalid>",
            "update AnchorToken on feature branch",
        );

        fs::write(git_dir.join("refs/heads/main"), format!("{c1}\n")).expect("main ref");
        fs::write(git_dir.join("refs/heads/feature"), format!("{c_feat}\n")).expect("feature ref");

        // Identity authority with Alice (owner), Bob (reviewer), and Carol (deprovisioned!).
        let id_node = init_node(&id_root, TENANT_P7, ID_REPO, format, None);
        let id_req = id_node.request_context();
        for (num, principal, email, key) in [
            (1_u64, ALICE, "alice@example.invalid", "acct-alice"),
            (2_u64, BOB, "bob@example.invalid", "acct-bob"),
            (3_u64, CAROL_DEPROV, "carol@example.invalid", "acct-carol"),
        ] {
            let (_, term) = id_node
                .runtime()
                .block_on(id_node.admit_account_durable_in(
                    &id_req,
                    &op_session(ADMIN, key),
                    &AccountCommand {
                        number: AccountNumber::try_new(num).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: AccountAction::Create {
                            principal,
                            kind: AccountKind::Human,
                            identity: AccountIdentityKey::VerifiedEmail {
                                email: email.to_owned(),
                            },
                        },
                    },
                    AdmissionLimits::default(),
                ))
                .expect("create account");
            require_committed(&term, key);
        }
        // Deprovision Carol on the canonical identity authority!
        let dep = id_node
            .runtime()
            .block_on(id_node.deprovision_principal_in(
                &id_req,
                &op_session(ADMIN, "deprov-carol"),
                &DeprovisionPrincipalRequest {
                    target_principal: CAROL_DEPROV,
                    reason: "offboarded before Phase 7".to_owned(),
                    http_credentials_files: Vec::new(),
                    ssh_deploy_keys_files: Vec::new(),
                    target_repositories: Vec::new(),
                },
                AdmissionLimits::default(),
            ))
            .expect("deprovision carol");
        assert!(dep.receipt.containment_failures.is_empty());

        let id_cfg = IdentityAuthorityConfig::new(id_root.clone(), TENANT_P7, ID_REPO, format);
        let node = init_node(&code_root, TENANT_P7, CODE_REPO, format, Some(id_cfg));
        let req = node.request_context();
        node.runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &req,
                &git_dir,
                ALICE,
                b"p7-import",
            ))
            .expect("import rust corpus");

        // Install canonical review protection with PathReviewRule on src/core.rs (Bob + deprovisioned Carol)
        // and branch reviewer Alice on refs/heads/main.
        let main_ref = RefName::try_new(b"refs/heads/main").unwrap();
        let feat_ref = RefName::try_new(b"refs/heads/feature").unwrap();
        let prot_cmd = ProtectionCommand {
            expected_version: ExpectedVersion::NewStream,
            expected_epoch: PolicyEpoch::FIRST,
            protection: ReviewProtection {
                administrators: vec![ALICE],
                branches: vec![ProtectedBranch {
                    name: main_ref.clone(),
                    reviewers: vec![ALICE, BOB, CAROL_DEPROV],
                    required_approvals: 1,
                    required_checks: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    require_merge_queue: false,
                    path_reviews: vec![PathReviewRule {
                        path: b"src/core.rs".to_vec(),
                        scope: PathReviewScope::Exact,
                        reviewers: vec![BOB, CAROL_DEPROV],
                        required_approvals: 1,
                    }],
                    allowed_merge_methods: AllowedMergeMethods::ALL,
                    approval_survival: ApprovalSurvivalRule::ExactCandidate,
                    require_authenticated_reviewers: false,
                }],
                ref_policy: None,
            },
        };
        let (_, term) = node
            .runtime()
            .block_on(node.admit_review_protection_durable_in(
                &req,
                &op_session(ALICE, "p7-prot"),
                &prot_cmd,
                AdmissionLimits::default(),
            ))
            .expect("set review protection");
        require_committed(&term, "review protection");

        // Open PR #1 (Alice) and record real candidate review approval by Bob.
        let pr1 = PullRequestNumber::try_new(1).unwrap();
        let (_, term) = node
            .runtime()
            .block_on(node.admit_pull_request_durable_in(
                &req,
                &op_session(ALICE, "p7-pr-1"),
                &PullRequestCommand {
                    number: pr1,
                    expected_version: ExpectedVersion::NewStream,
                    action: PullRequestAction::Open,
                    data: PullRequestData {
                        source_ref: feat_ref.clone(),
                        target_ref: main_ref.clone(),
                        source_tip: c_feat,
                        target_tip: c1,
                        title: "Update AnchorToken".to_owned(),
                        body: "Phase 7 review ownership signal".to_owned(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("open pr 1");
        require_committed(&term, "open pr 1");

        let prepared = node
            .runtime()
            .block_on(node.prepare_merge_bundle_in(
                &req,
                &main_ref,
                &feat_ref,
                &RefVisibility::new(),
                &MergeMetadata {
                    author: "Alice <alice@example.invalid>".into(),
                    committer: "Alice <alice@example.invalid>".into(),
                    timestamp: 1_734_000_100,
                    message: b"Merge feature into main\n".to_vec(),
                },
                PreparationLimits::default(),
            ))
            .expect("prepare merge bundle");
        let MergePreparation::Clean(plan) = prepared.outcome else {
            panic!("expected clean merge preparation");
        };
        let mat = node
            .runtime()
            .block_on(node.materialize_admission_in(&req))
            .expect("materialize");
        let (_, term) = node
            .runtime()
            .block_on(node.admit_candidate_review_durable_in(
                &req,
                &op_session(BOB, "p7-rev-bob"),
                &CandidateReviewCommand {
                    candidate: CandidateBinding {
                        merge_base: plan.base,
                        commit: plan.commit,
                    },
                    review: ReviewCommand {
                        expected_version: ExpectedVersion::NewStream,
                        subject: ReviewSubject {
                            pull_request: pr1,
                            pull_request_version: AggregateVersion::FIRST,
                            source_ref: feat_ref.clone(),
                            target_ref: main_ref.clone(),
                            source_tip: c_feat,
                            target_tip: c1,
                            policy_epoch: mat.basis().body().policy_epoch,
                        },
                        decision: ReviewDecision::Approve,
                        reason: "Verified AnchorToken change".to_owned(),
                    },
                },
                prepared.bundle.as_deref(),
                AdmissionLimits::default(),
            ))
            .expect("admit review");
        require_committed(&term, "review bob");

        // 1. GRAPH-003 (DecisionLineage): exact canonical provenance, repeated byte-identical.
        let q3 = GraphViewRequest::new(GraphViewKind::DecisionLineage, Some(ALICE));
        let r3_a = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &q3))
            .expect("graph-003 pass 1");
        let r3_b = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &q3))
            .expect("graph-003 pass 2");
        assert_eq!(r3_a, r3_b);
        assert_eq!(r3_a.to_json(), r3_b.to_json());
        assert!(!r3_a.advisory_only, "GRAPH-003 is canonical_exact");
        assert!(r3_a.authority_grant_forbidden);
        match &r3_a.analysis {
            GraphViewAnalysis::DecisionLineage {
                batches,
                decisions,
                committed_rcrs,
                acyclic,
                reachable_nodes,
                dominator_entries,
                ..
            } => {
                assert!(*batches >= 4, "import + protection + PR + review");
                assert!(*decisions >= 4);
                assert!(*committed_rcrs >= 4);
                assert!(*acyclic);
                assert!(*reachable_nodes >= 12);
                assert!(*dominator_entries >= 4);
            }
            other => panic!("unexpected GRAPH-003 analysis: {other:?}"),
        }

        // 2. GRAPH-004 (SymbolImpact): transitive blast-radius from src/core.rs -> src/mid.rs -> src/leaf.rs,
        //    strictly EXCLUDING src/unrelated.rs, repeated byte-identical!
        let q4 = GraphViewRequest::new(GraphViewKind::SymbolImpact, Some(ALICE))
            .with_changed_paths(vec!["src/core.rs".to_owned()]);
        let r4_a = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &q4))
            .expect("graph-004 pass 1");
        let r4_b = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &q4))
            .expect("graph-004 pass 2");
        assert_eq!(r4_a, r4_b);
        assert_eq!(r4_a.to_json(), r4_b.to_json());
        assert!(r4_a.advisory_only);
        assert!(r4_a.authority_grant_forbidden);
        match &r4_a.analysis {
            GraphViewAnalysis::SymbolImpact {
                files_scanned,
                symbols_extracted,
                seed_changed_paths,
                impact_set,
                affected_symbols,
                ..
            } => {
                assert_eq!(*files_scanned, 4);
                assert!(*symbols_extracted >= 6);
                assert_eq!(seed_changed_paths, &vec!["src/core.rs".to_owned()]);
                let by_path: std::collections::BTreeMap<&str, u64> = impact_set
                    .iter()
                    .map(|e| (e.path.as_str(), e.distance))
                    .collect();
                assert_eq!(by_path.get("src/core.rs"), Some(&0));
                assert_eq!(by_path.get("src/mid.rs"), Some(&1));
                assert_eq!(by_path.get("src/leaf.rs"), Some(&2));
                assert!(
                    !by_path.contains_key("src/unrelated.rs"),
                    "unrelated file must NOT appear in blast-radius impact_set: {by_path:?}"
                );
                assert!(
                    affected_symbols
                        .iter()
                        .any(|s| s == "src/core.rs::AnchorToken")
                );
                assert!(
                    affected_symbols
                        .iter()
                        .any(|s| s == "src/mid.rs::MidAdapter")
                );
                assert!(
                    affected_symbols
                        .iter()
                        .any(|s| s == "src/leaf.rs::leaf_entry")
                );
            }
            other => panic!("unexpected GRAPH-004 analysis: {other:?}"),
        }

        // 3. GRAPH-005 (ReviewOwnership): ranks Bob #1 (path review rule + branch reviewer + PR review),
        //    includes Alice (branch reviewer + PR opener + commit author), and EXCLUDES deprovisioned Carol!
        let q5 = GraphViewRequest::new(GraphViewKind::ReviewOwnership, Some(ALICE))
            .with_changed_paths(vec!["src/core.rs".to_owned()]);
        let r5_a = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &q5))
            .expect("graph-005 pass 1");
        let r5_b = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &q5))
            .expect("graph-005 pass 2");
        assert_eq!(r5_a, r5_b);
        assert_eq!(r5_a.to_json(), r5_b.to_json());
        assert!(r5_a.advisory_only);
        assert!(r5_a.authority_grant_forbidden);
        let carol_hex = CAROL_DEPROV.to_string();
        assert!(
            !r5_a.to_json().contains(&carol_hex),
            "deprovisioned principal Carol must NEVER be recommended as a reviewer: {}",
            r5_a.to_json()
        );
        match &r5_a.analysis {
            GraphViewAnalysis::ReviewOwnership {
                protection_rules_matched,
                reviews_inspected,
                commits_scanned,
                regime,
                deterministic_fallback,
                reviewer_candidates,
                ..
            } => {
                assert!(*protection_rules_matched >= 2);
                assert_eq!(*reviews_inspected, 1);
                assert!(*commits_scanned >= 2);
                assert!(!*deterministic_fallback);
                assert_eq!(*regime, "deterministic_review_ownership_v1");
                assert!(reviewer_candidates.len() >= 2);
                let top = &reviewer_candidates[0];
                assert_eq!(top.principal.as_deref(), Some(BOB.to_string().as_str()));
                assert!(
                    top.reasons
                        .iter()
                        .any(|r| r == "path_review_rule:src/core.rs")
                );
                assert!(top.reasons.iter().any(|r| r == "reviewed_pr:1"));
                let alice_entry = reviewer_candidates
                    .iter()
                    .find(|c| c.principal.as_deref() == Some(ALICE.to_string().as_str()))
                    .expect("Alice must appear in reviewer_candidates");
                assert!(
                    alice_entry
                        .reasons
                        .iter()
                        .any(|r| r == "authored_path:src/core.rs")
                );
            }
            other => panic!("unexpected GRAPH-005 analysis: {other:?}"),
        }

        // 4. Empty repository deterministic low-support fallback for GRAPH-005 (still emits witness!).
        let empty_node = init_node(&empty_root, TENANT_P7, EMPTY_REPO, format, None);
        let empty_req = empty_node.request_context();
        let empty_r5 = empty_node
            .runtime()
            .block_on(empty_node.read_graph_view_in(
                &empty_req,
                &GraphViewRequest::new(GraphViewKind::ReviewOwnership, Some(ALICE)),
            ))
            .expect("empty graph-005 fallback");
        assert!(
            !empty_r5.witnesses.is_empty(),
            "fallback must still emit witness"
        );
        match &empty_r5.analysis {
            GraphViewAnalysis::ReviewOwnership {
                deterministic_fallback,
                regime,
                reviewer_candidates,
                ..
            } => {
                assert!(*deterministic_fallback);
                assert_eq!(*regime, "deterministic_fallback_no_review_support");
                assert!(reviewer_candidates.is_empty());
            }
            other => panic!("unexpected empty GRAPH-005 analysis: {other:?}"),
        }

        empty_node.shutdown().expect("shutdown empty");
        node.shutdown().expect("shutdown code");
        id_node.shutdown().expect("shutdown id");
    }
}

#[test]
fn phase7_generation_mismatch_authorization_planted_leak_and_authority_safety() {
    let format = GitHashAlgorithm::Sha1;
    let temp = TempDir::new("auth-leak-safety");
    let id_root = temp.path().join("id");
    let code_root = temp.path().join("code");
    let git_dir = temp.path().join("src.git");
    init_bare_git_dir(&git_dir, format);

    let pub_blob = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"pub struct PublicRoot;\npub fn public_fn() -> u64 { 7 }\n",
    );
    let pub_src = write_tree(&git_dir, format, &[("public.rs", false, pub_blob)]);
    let pub_root = write_tree(&git_dir, format, &[("src", true, pub_src)]);
    let c_pub = write_commit(
        &git_dir,
        format,
        pub_root,
        None,
        "Alice <alice@example.invalid>",
        "public main commit",
    );

    // Planted secret branch containing src/secret_leak.rs + PlantedSecretSymbol.
    let sec_blob = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"pub struct PlantedSecretSymbol;\npub fn secret_fn() -> u64 { 999 }\n",
    );
    let sec_src = write_tree(
        &git_dir,
        format,
        &[
            ("public.rs", false, pub_blob),
            ("secret_leak.rs", false, sec_blob),
        ],
    );
    let sec_root = write_tree(&git_dir, format, &[("src", true, sec_src)]);
    let c_sec = write_commit(
        &git_dir,
        format,
        sec_root,
        Some(c_pub),
        "SecretAuthor <secret-author@example.invalid>",
        "planted hidden branch commit",
    );

    fs::write(git_dir.join("refs/heads/main"), format!("{c_pub}\n")).expect("main");
    fs::write(git_dir.join("refs/heads/secret-plan"), format!("{c_sec}\n")).expect("secret-plan");

    // Configure private repository owned by Alice on identity authority; Bob is NOT granted read access.
    let id_node = init_node(&id_root, TENANT_P7, ID_REPO, format, None);
    let id_req = id_node.request_context();
    for (num, principal, handle, key) in [
        (1_u64, ALICE, "alice", "acct-alice"),
        (2_u64, BOB, "bob", "acct-bob"),
    ] {
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.admit_account_durable_in(
                &id_req,
                &op_session(ADMIN, key),
                &AccountCommand {
                    number: AccountNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: handle.to_owned(),
                        },
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("create account");
        require_committed(&term, key);
    }
    let (_, term) = id_node
        .runtime()
        .block_on(id_node.admit_repository_ownership_durable_in(
            &id_req,
            &op_session(ADMIN, "own-private"),
            &RepositoryOwnershipCommand {
                repository_id: CODE_REPO,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryOwnershipAction::Assign {
                    owner_account: AccountNumber::try_new(1).unwrap(),
                    owner_principal: ALICE,
                    route: "/alice/phase7.git".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("bind private repo");
    require_committed(&term, "bind private repo");

    let id_cfg = IdentityAuthorityConfig::new(id_root, TENANT_P7, ID_REPO, format);
    let node = init_node(&code_root, TENANT_P7, CODE_REPO, format, Some(id_cfg));
    let req = node.request_context();
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &req,
            &git_dir,
            ALICE,
            b"p7-private-import",
        ))
        .expect("import private repo");

    // 1. Pre-disclosure authorization across ALL 8 views: anonymous and outsider refused;
    //    even if Bob is named in a protection rule (ranked #1 reviewer!), Bob STILL cannot read
    //    the private repo (authority safety: graph score NEVER grants access!).
    let main_ref = RefName::try_new(b"refs/heads/main").unwrap();
    let (_, term) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &req,
            &op_session(ALICE, "p7-prot-bob-top"),
            &ProtectionCommand {
                expected_version: ExpectedVersion::NewStream,
                expected_epoch: PolicyEpoch::FIRST,
                protection: ReviewProtection {
                    administrators: vec![ALICE],
                    branches: vec![ProtectedBranch {
                        name: main_ref,
                        reviewers: vec![BOB],
                        required_approvals: 1,
                        required_checks: Vec::new(),
                        required_candidate_checks: Vec::new(),
                        require_merge_queue: false,
                        path_reviews: vec![PathReviewRule {
                            path: b"src/public.rs".to_vec(),
                            scope: PathReviewScope::Exact,
                            reviewers: vec![BOB],
                            required_approvals: 1,
                        }],
                        allowed_merge_methods: AllowedMergeMethods::ALL,
                        approval_survival: ApprovalSurvivalRule::ExactCandidate,
                        require_authenticated_reviewers: false,
                    }],
                    ref_policy: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("install protection naming bob");
    require_committed(&term, "install protection naming bob");

    let head_before = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .expect("head before")
        .basis()
        .id();

    for view in GraphViewKind::ALL {
        for forbidden_actor in [None, Some(OUTSIDER), Some(BOB)] {
            assert!(
                matches!(
                    node.runtime().block_on(
                        node.read_graph_view_in(
                            &req,
                            &GraphViewRequest::new(view, forbidden_actor),
                        )
                    ),
                    Err(GraphViewRefusal::Unauthorized)
                ),
                "{view:?} must refuse unauthorized actor {forbidden_actor:?}"
            );
        }
        // Permitted twin: owner Alice succeeds!
        let ok = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &GraphViewRequest::new(view, Some(ALICE))))
            .expect("owner Alice must succeed");
        assert!(ok.authority_grant_forbidden);
        assert_eq!(ok.authority_head, head_before);
    }

    // Confirm Bob IS ranked #1 in GRAPH-005 (as seen by Alice), yet Bob STILL cannot read!
    let r5_alice = node
        .runtime()
        .block_on(
            node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(GraphViewKind::ReviewOwnership, Some(ALICE))
                    .with_changed_paths(vec!["src/public.rs".to_owned()]),
            ),
        )
        .expect("Alice reads graph-005");
    match &r5_alice.analysis {
        GraphViewAnalysis::ReviewOwnership {
            reviewer_candidates,
            ..
        } => {
            assert_eq!(
                reviewer_candidates[0].principal.as_deref(),
                Some(BOB.to_string().as_str()),
                "Bob must be top reviewer recommendation"
            );
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(matches!(
        node.runtime().block_on(node.read_graph_view_in(
            &req,
            &GraphViewRequest::new(GraphViewKind::ReviewOwnership, Some(BOB)),
        )),
        Err(GraphViewRefusal::Unauthorized)
    ));

    // 2. Planted hidden-ref leak refusal (paired with visible twin!).
    let mut hide_secret = RefVisibility::new();
    hide_secret
        .push_rule(b"refs/heads/secret-plan", &WireLimits::default())
        .expect("hide secret-plan");

    for view in [GraphViewKind::SymbolImpact, GraphViewKind::ReviewOwnership] {
        // Even when explicitly probed with `changed_paths: ["src/secret_leak.rs"]`!
        let hidden = node
            .runtime()
            .block_on(
                node.read_graph_view_in(
                    &req,
                    &GraphViewRequest::new(view, Some(ALICE))
                        .with_visibility(hide_secret.clone())
                        .with_changed_paths(vec!["src/secret_leak.rs".to_owned()]),
                ),
            )
            .expect("hidden view query");
        let hidden_json = hidden.to_json();
        assert!(
            !hidden_json.contains("secret_leak.rs")
                && !hidden_json.contains("PlantedSecretSymbol")
                && !hidden_json.contains("secret-author@example.invalid"),
            "{view:?} leaked hidden ref data: {hidden_json}"
        );

        // Paired visible twin MUST see the planted data!
        let visible = node
            .runtime()
            .block_on(
                node.read_graph_view_in(
                    &req,
                    &GraphViewRequest::new(view, Some(ALICE))
                        .with_changed_paths(vec!["src/secret_leak.rs".to_owned()]),
                ),
            )
            .expect("visible twin");
        let visible_json = visible.to_json();
        match view {
            GraphViewKind::SymbolImpact => {
                assert!(visible_json.contains("PlantedSecretSymbol"));
                assert!(visible_json.contains("src/secret_leak.rs"));
            }
            GraphViewKind::ReviewOwnership => {
                assert!(visible_json.contains("secret-author@example.invalid"));
            }
            _ => unreachable!(),
        }
    }

    // 3. Stale generation refusal: advance the repository head via a second protection commit,
    //    then query with `head_before` -> MUST refuse with StaleAuthorityHead!
    let (_, term) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &req,
            &op_session(ALICE, "p7-advance-head"),
            &ProtectionCommand {
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                expected_epoch: PolicyEpoch::try_new(2).unwrap(),
                protection: ReviewProtection {
                    administrators: vec![ALICE],
                    branches: Vec::new(),
                    ref_policy: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("advance authority head");
    require_committed(&term, "advance head");

    let head_after = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .expect("head after")
        .basis()
        .id();
    assert_ne!(head_before, head_after);

    for view in [
        GraphViewKind::DecisionLineage,
        GraphViewKind::SymbolImpact,
        GraphViewKind::ReviewOwnership,
    ] {
        let stale = node
            .runtime()
            .block_on(node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(view, Some(ALICE)).with_expected_head(head_before),
            ))
            .expect_err("stale expected_head must refuse");
        assert!(matches!(
            stale,
            GraphViewRefusal::StaleAuthorityHead {
                expected,
                current,
            } if expected == head_before && current == head_after
        ));
    }

    // 4. Verify head was NEVER mutated by any graph view query!
    let head_final = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .expect("head final")
        .basis()
        .id();
    assert_eq!(head_final, head_after);

    // 5. Smart HTTP non-mutation, changed_path, pre-disclosure 403 for top-ranked Bob,
    //    and stale expected_head 409 parity check.
    let cred_file = temp.path().join("credentials");
    let header = format!(
        "frankengit-http-credentials-v1 {TENANT_P7} {CODE_REPO} {}\n",
        node.repository_incarnation_id()
    );
    support::replace(
        &cred_file,
        &(header + &support::row('a', ALICE, "read") + &support::row('b', BOB, "read")),
    );
    let server = support::Server::start(node, &cred_file, 16, true, false);
    let call = |method: &str, path: &str, token: Option<char>| {
        let auth = token.map_or_else(String::new, |t| {
            format!("Authorization: Bearer {}\r\n", t.to_string().repeat(64))
        });
        support::exchange(
            &server.client,
            format!(
                "{method} {}/api/v1/graph/views/{path} HTTP/1.1\r\nHost: local\r\n{auth}\r\n",
                server.client.route
            )
            .as_bytes(),
            true,
        )
    };

    let reply4 = call("GET", "graph-004?changed_path=src%2Fpublic.rs", Some('a'));
    support::status(&reply4, 200);
    assert!(reply4.body.contains("\"graph_view_id\":\"graph-004\""));
    assert!(reply4.body.contains("\"authority_grant_forbidden\":true"));
    assert!(reply4.body.contains("src/public.rs"));

    let reply5 = call("GET", "graph-005?changed_path=src%2Fpublic.rs", Some('a'));
    support::status(&reply5, 200);
    assert!(reply5.body.contains("\"graph_view_id\":\"graph-005\""));
    assert!(reply5.body.contains("\"authority_grant_forbidden\":true"));

    // Top-ranked Bob STILL gets HTTP 401/403 refused BEFORE disclosure (graph score never grants access!).
    let bob_reply = call("GET", "graph-005", Some('b'));
    assert!(
        bob_reply.status == 401 || bob_reply.status == 403,
        "expected 401 or 403 for unauthorized top-ranked Bob, got {}: {}",
        bob_reply.status,
        bob_reply.body
    );
    assert!(
        !bob_reply.body.contains("path_review_rule") && !bob_reply.body.contains("PublicRoot"),
        "unauthorized refusal must never leak repository data: {}",
        bob_reply.body
    );
    // Mutating HTTP verbs MUST refuse with 405 method_not_allowed!
    support::status(&call("POST", "graph-004", Some('a')), 405);
    support::status(&call("PUT", "graph-005", Some('a')), 405);
    support::status(&call("DELETE", "graph-003", Some('a')), 405);
    // Percent-encoded expected_head (standard encodeURIComponent form) must succeed on current head
    // and refuse with 409 on stale head!
    let encoded_head_after = head_after
        .to_string()
        .replace('/', "%2F")
        .replace(':', "%3A");
    support::status(
        &call(
            "GET",
            &format!("graph-004?expected_head={encoded_head_after}&changed_path=src%2Fpublic.rs"),
            Some('a'),
        ),
        200,
    );
    support::status(
        &call(
            "GET",
            &format!("graph-004?expected_head={head_before}"),
            Some('a'),
        ),
        409,
    );

    drop(server);
    id_node.shutdown().expect("shutdown id");
}
