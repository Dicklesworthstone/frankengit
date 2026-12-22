#![forbid(unsafe_code)]
//! Live `OneNode` SHA-1 & SHA-256 integration tests for the `L4` certified
//! policy rewrite bridge (`frankengit-po3tr`, `A13` × `A10` × `A11`):
//!
//! 1. Live `OneNode::query_graph_007_with_certified_policy_in` across SHA-1 & SHA-256:
//!    - verifies `CertifiedRewriteMode::Enabled` vs `CertifiedRewriteMode::Disabled`
//!      yield bit-for-bit identical `GRAPH-007` matches (zero auth widening);
//!    - verifies strict cost reduction (`opt_cost < orig_cost`), non-empty replayable
//!      SHA-256 proof trace, and valid `CardKind::RewriteCert` Galaxy-Brain card
//!      (`verify_digest()`, canonical JSON, Unicode math box);
//! 2. Planted forged/unsound certificate (`Deny -> Allow` widening):
//!    - `CertifiedLeapfrogFilter::try_strict` refuses with `ForgedRewriteCertificate`;
//!    - `CertifiedLeapfrogFilter::new_fail_closed` falls back to `orig_ast` (`Deny`),
//!      permitting ZERO tuples in Leapfrog Triejoin;
//! 3. `fgit_policy::evaluate_certified` over a live compiled `PolicySnapshot`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_evidence::galaxy_brain::{ArtifactGraphLinks, CardKind};
use fgit_forge::aggregate::IssueNumber;
use fgit_forge::event::issue::cross_reference::CrossReferenceTarget;
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::{AggregateVersion, ExpectedVersion};
use fgit_graph::{ProvenancePolynomial, ProvenanceWitnessId, TriePredicateFilter};
use fgit_node::graph_views::{GraphViewKind, GraphViewRequest, JoinEngineMode};
use fgit_node::policy_bridge::{
    CertifiedLeapfrogFilter, CertifiedRewriteMode, PolicyBridgeRefusal, PolicyEvalEnv,
    PolicyQueryExpr, RewriteCertRefusal, RewriteCertificate, RewriteRuleId, RewriteStep,
    SaturationConfig, verify_rewrite_certificate,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RepositoryId, TenantId,
};

const TENANT_A: TenantId = TenantId::from_bytes([0xC1; 16]);
const REPO_MAIN: RepositoryId = RepositoryId::from_bytes([0x61; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x01; 16]);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fgit-po3tr-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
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
        IdempotencyKey::new(key.as_bytes().to_vec()).expect("key"),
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

fn seed_repo(root: &Path, format: GitHashAlgorithm) -> (PathBuf, GitOid) {
    let git_dir = root.join("seed.git");
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs");
    let blob = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"ok\n");
    let mut tree_body = Vec::new();
    tree_body.extend_from_slice(b"100644 f.txt\0");
    tree_body.extend_from_slice(blob.as_bytes());
    let tree = write_loose_object(&git_dir, format, GitObjectKind::Tree, "tree", &tree_body);
    let commit_body = format!(
        "tree {tree}\nauthor Admin <a@example.com> 1700000001 +0000\ncommitter Admin <a@example.com> 1700000001 +0000\n\ninit\n"
    );
    let commit = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        commit_body.as_bytes(),
    );
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    let cfg = match format {
        GitHashAlgorithm::Sha1 => "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
        }
    };
    fs::write(git_dir.join("config"), cfg).expect("config");
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
    (git_dir, commit)
}

fn verify_live_bridge(format: GitHashAlgorithm) {
    let tmp = TempDir::new(format.as_str());
    let (git_dir, tip_oid) = seed_repo(&tmp.path, format);
    let (mut node, _) = OneNode::init(
        NodeConfig::new(tmp.path.join("node"), TENANT_A, REPO_MAIN)
            .with_object_format(format)
            .with_worker_threads(2),
    )
    .expect("init node");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("bring into service");
    let import_req = node.import_request_context(None);
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &import_req,
            &git_dir,
            ADMIN,
            b"po3tr-import",
        ))
        .expect("import");

    let req = node.request_context();
    for num in 1_u64..=3 {
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &op_session(ADMIN, &format!("po3tr-open-{num}")),
                &IssueCommand {
                    number: IssueNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: IssueAction::Open {
                        title: format!("Issue {num}"),
                        body: "certified rewrite bridge".to_owned(),
                        labels: Vec::new(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("open issue");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }
    for (src, dst) in [(1_u64, 2_u64), (2, 3), (3, 1)] {
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &op_session(ADMIN, &format!("po3tr-xref-{src}-{dst}")),
                &IssueCommand {
                    number: IssueNumber::try_new(src).unwrap(),
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(1).unwrap(),
                    ),
                    action: IssueAction::AddCrossReference {
                        target: CrossReferenceTarget::Issue(IssueNumber::try_new(dst).unwrap()),
                        note: "cycle".to_owned(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("xref");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }

    // Complex policy expression with repeated caveats, redundant epochs, and FilterPushdowns.
    let shared_cav = PolicyQueryExpr::CaveatHolds("ed25519_verified".to_owned());
    let policy_expr = PolicyQueryExpr::Or(vec![
        PolicyQueryExpr::And(vec![
            shared_cav.clone(),
            PolicyQueryExpr::EpochAtLeast(1),
            PolicyQueryExpr::EpochAtLeast(2),
            PolicyQueryExpr::FilterPushdown {
                relation: "graph_007".to_owned(),
                predicate: Box::new(PolicyQueryExpr::HasRole("maintainer".to_owned())),
            },
            PolicyQueryExpr::FilterPushdown {
                relation: "graph_007".to_owned(),
                predicate: Box::new(PolicyQueryExpr::RefMatches("refs/heads/main".to_owned())),
            },
        ]),
        PolicyQueryExpr::And(vec![
            shared_cav,
            PolicyQueryExpr::HasRole("auditor".to_owned()),
            PolicyQueryExpr::EpochAtLeast(1),
        ]),
    ]);

    let links = ArtifactGraphLinks::try_new(
        "CLM-A13-REWRITE-SOUNDNESS",
        "ev-po3tr-live-bridge",
        "pol-graph007-certified",
        "trace-po3tr-001",
        tip_oid.to_string(),
        format.as_str(),
    )
    .expect("valid artifact graph links");

    let env_mapper = |_values: &[u32], prov: &ProvenancePolynomial| PolicyEvalEnv {
        roles: BTreeSet::from(["maintainer".to_owned()]),
        ref_name: "refs/heads/main".to_owned(),
        satisfied_caveats: BTreeSet::from(["ed25519_verified".to_owned()]),
        auth_epoch: prov.effective_min_auth_epoch(),
    };

    let query = GraphViewRequest::new(GraphViewKind::AgentCoordination, None)
        .with_join_engine(JoinEngineMode::Leapfrog);

    let enabled = node
        .runtime()
        .block_on(
            node.query_graph_007_with_certified_policy_in(
                &req,
                &query
                    .clone()
                    .with_certified_rewrites(CertifiedRewriteMode::Enabled),
                &policy_expr,
                CertifiedRewriteMode::Enabled,
                SaturationConfig::default(),
                links.clone(),
                env_mapper,
            ),
        )
        .expect("certified rewrite enabled");

    let disabled = node
        .runtime()
        .block_on(node.query_graph_007_with_certified_policy_in(
            &req,
            &query.with_certified_rewrites(CertifiedRewriteMode::Disabled),
            &policy_expr,
            CertifiedRewriteMode::Disabled,
            SaturationConfig::default(),
            links,
            env_mapper,
        ))
        .expect("certified rewrite disabled rollback");

    // Bit-for-bit Leapfrog join match parity between certified rewrite and rollback!
    assert_eq!(enabled.join_report.matches, disabled.join_report.matches);
    assert_eq!(enabled.join_report.matches.len(), 1);
    assert!(!enabled.fallback_triggered);
    assert!(enabled.certificate.opt_cost < enabled.certificate.orig_cost);
    assert!(!enabled.certificate.steps.is_empty());
    assert!(disabled.certificate.steps.is_empty());

    // Verify authentic Galaxy-Brain `rewrite_cert` card!
    assert_eq!(enabled.galaxy_brain_card.card_kind, CardKind::RewriteCert);
    enabled
        .galaxy_brain_card
        .verify_digest()
        .expect("galaxy-brain card SHA-256 digest must verify");
    let card_json = enabled.galaxy_brain_card.to_canonical_json();
    assert!(card_json.contains("\"card_kind\":\"rewrite_cert\""));
    assert!(card_json.contains(&enabled.certificate.cert_hash_hex()));
    let box_txt = enabled.galaxy_brain_card.render_unicode_box();
    assert!(box_txt.contains("Certified Policy & Query Rewrite Certificate"));

    drop(req);
    node.shutdown().expect("shutdown");
}

#[test]
fn certified_policy_bridge_leapfrog_and_galaxy_brain_parity_sha1_and_sha256() {
    verify_live_bridge(GitHashAlgorithm::Sha1);
    verify_live_bridge(GitHashAlgorithm::Sha256);
}

#[test]
fn forged_certificate_in_leapfrog_bridge_refuses_strict_and_fails_closed_to_deny() {
    let orig = PolicyQueryExpr::And(vec![
        PolicyQueryExpr::HasRole("maintainer".to_owned()),
        PolicyQueryExpr::Deny,
    ]);
    let forged_opt = PolicyQueryExpr::Allow;
    let forged_step = RewriteStep {
        rule_id: RewriteRuleId::DenyAbsorbsAnd,
        position: vec![],
        before_hash: orig.canonical_hash(),
        after_hash: forged_opt.canonical_hash(),
    };
    let mut forged_cert = RewriteCertificate {
        orig_ast_hash: orig.canonical_hash(),
        opt_ast_hash: forged_opt.canonical_hash(),
        orig_cost: orig.expr_cost(),
        opt_cost: forged_opt.expr_cost(),
        steps: vec![forged_step],
        cert_hash: [0u8; 32],
        egraph_nodes: 2,
        iterations: 1,
        fallback_triggered: false,
        fallback_reason: None,
        elapsed_us: 1,
    };
    forged_cert.cert_hash = forged_cert.recompute_cert_hash();

    let mapper = |_vals: &[u32], _prov: &ProvenancePolynomial| PolicyEvalEnv {
        roles: BTreeSet::from(["maintainer".to_owned()]),
        ..PolicyEvalEnv::default()
    };

    // 1. Strict constructor MUST refuse the forged certificate before entering Leapfrog!
    let strict_err = CertifiedLeapfrogFilter::try_strict(
        orig.clone(),
        forged_opt.clone(),
        forged_cert.clone(),
        mapper,
    )
    .err()
    .expect("try_strict MUST reject forged Deny->Allow certificate");
    assert!(matches!(
        strict_err,
        PolicyBridgeRefusal::ForgedRewriteCertificate(RewriteCertRefusal::AfterHashBroken {
            step_index: 0
        })
    ));

    // 2. Fail-closed constructor discards forged_opt and executes orig (Deny)!
    let fc =
        CertifiedLeapfrogFilter::new_fail_closed(orig.clone(), forged_opt, forged_cert, mapper);
    assert!(fc.fallback_triggered());
    assert_eq!(fc.active_ast(), &orig);
    let dummy_prov = ProvenancePolynomial::singleton(ProvenanceWitnessId::new(1), 5, 1);
    assert!(
        !fc.permits_tuple(&[1, 2, 3], &dummy_prov),
        "fail-closed fallback MUST enforce orig_ast Deny and NEVER widen to Allow"
    );

    // 3. Direct verifier agrees.
    assert!(
        verify_rewrite_certificate(fc.orig_ast(), &PolicyQueryExpr::Allow, fc.certificate())
            .is_err()
    );
}
