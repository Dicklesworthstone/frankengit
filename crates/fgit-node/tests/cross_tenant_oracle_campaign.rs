#![forbid(unsafe_code)]

//! FG-071: Cross-tenant isolation and existence-oracle structural production-seam
//! campaign (`frankengit-fg071-cross-tenant-oracle-nrpg`, normative invariant 17).
//!
//! Verifies deterministic structural controls across all seven required domains:
//!   1. Storage (`LocalArtifactStore` / `ArtifactScope` + `OneNode` tenant binding)
//!   2. Cache (`CacheGrant` / `CacheBinding` / `CacheScope` / `CachePermit`)
//!   3. Index / Search / Graph (`OneNode::read_graph_view_in` + canonical search)
//!   4. Context (`OneNode::collect_agent_situation_in` + `AgentSituationDisclosurePolicy`)
//!   5. Runner (`FileOutputStore` / `OutputStoreScope` + `TrustDomain` + `SecretBroker`)
//!   6. Log & Quota/Billing (`ScopeChain` / `ScopeCeilings` / `FairnessQueue` + secret-safe logs)
//!   7. Repair / Deletion / Key-Domain Rotation (`SecretKey<TenantEncryption>` /
//!      `SealedEnvelope` + `RepositoryDeletionStatus` + scoped repair commitments)
//!
//! Every forbidden cross-tenant probe is paired with a clean same-tenant
//! authorized control. No mocks or fake storage engines are substituted.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fgit_admission::AdmissionLimits;
use fgit_agent::{
    AuthorityReadReceipt, ClassSet, IntentRun, LogicalTime, OperationClass, RunId,
    SituationComponentKind, SituationOmissionReason,
};
use fgit_authority::IdempotencyKey;
use fgit_crypto::{
    EnvelopeError, EnvelopeNonce, GitObjectKind, KeyEpoch, KeyScope, RootSecret, SecretKey,
    TenantEncryption, git_object_id, sha256_digest,
};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::organisation::{OrganisationAction, OrganisationCommand};
use fgit_forge::event::repository_ownership::{
    RepositoryOwnershipAction, RepositoryOwnershipCommand,
};
use fgit_forge::{AccountNumber, ExpectedVersion, OrganisationNumber};
use fgit_node::agent_situation::{
    ActivePeerRecord, AgentSituationCollectionRequest, AgentSituationDisclosurePolicy,
    AgentSituationRefusal,
};
use fgit_node::graph_views::{GraphViewKind, GraphViewRefusal, GraphViewRequest};
use fgit_node::smart_http::server::{
    CatalogReloadRequest, HttpRepositoryRoute, HttpRepositoryServices,
    serve_http_catalog_until_stopped_with_reload,
};
use fgit_node::{
    HttpIngressPolicy, IdentityAuthorityConfig, LoopbackReceiveSession, NodeConfig, OneNode,
};
use fgit_object_fabric::artifact::storage::{
    ArtifactOperation, ArtifactPut, ArtifactScope, LocalArtifactStore,
};
use fgit_object_fabric::{ArtifactIdentity, ArtifactPayloadKind, MediaType, RetentionProfile};
use fgit_repair::repository_deletion::{RepositoryDeletionState, RepositoryDeletionStatus};
use fgit_resource::cache_grant::{
    CacheBinding, CacheGrant, CacheGrantRefusal, CachePermit, CacheScope,
};
use fgit_resource::custody::{LeakDisposition, ObligationLedger};
use fgit_resource::kinds::{
    ContainmentClass, ExitClass, NetworkPolicy, RunnerReaped, SandboxProfile,
};
use fgit_resource::quota::admission::{
    AdmissionOutcome, AdmissionRequest, HardRefusalReason, admit,
};
use fgit_resource::quota::fairness::{FairnessKey, FairnessQueue};
use fgit_resource::quota::hierarchy::{ScopeCeilings, ScopeChain, ScopeSegment};
use fgit_resource::{Grade, OpaqueHandle, RegionId, ResourceVector};
use fgit_runner::output_store::{FileOutputStore, OutputStoreLimits, OutputStoreScope};
use fgit_runner::{
    BuildCommand, BuildInputCapsule, CheckReceipt, Commitment, ContainmentSubstrate,
    DeterminismDeclaration, EnvironmentBinding, ExecutionRunId, ForkPolicy, JobRequest,
    LogRedactionReceipt, LoweredWorkflowStep, ResourceCeilings, ResourceUsage, ReuseDecision,
    ReuseMiss, ReusePolicy, RunnerControlPlane, RunnerPolicy, RunnerRefusal, RunnerText,
    SandboxPlan, SecretBroker, SecretRequest, SourceObject, SpotCheckSchedule,
    SubstrateObservation, SubstrateRefusal, TrustDomain, WorkflowStepDeclaration,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes,
    GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RefName, RepositoryAuthorityHeadId,
    RepositoryId, RepositoryIncarnationId, TenantId,
};

const TENANT_A: TenantId = TenantId::from_bytes([0xA1; 16]);
const TENANT_B: TenantId = TenantId::from_bytes([0xB2; 16]);
const ID_REPO_A: RepositoryId = RepositoryId::from_bytes([0x90; 16]);
const REPO_A: RepositoryId = RepositoryId::from_bytes([0x51; 16]);
const REPO_B: RepositoryId = RepositoryId::from_bytes([0x52; 16]);
const INC_A: RepositoryIncarnationId = RepositoryIncarnationId::from_bytes([0x61; 16]);
const INC_B: RepositoryIncarnationId = RepositoryIncarnationId::from_bytes([0x62; 16]);
const ADMIN_A: PrincipalId = PrincipalId::from_bytes([0x01; 16]);
const ORG_A: PrincipalId = PrincipalId::from_bytes([0x02; 16]);
const ALICE_A: PrincipalId = PrincipalId::from_bytes([0x03; 16]);
const BOB_B: PrincipalId = PrincipalId::from_bytes([0x09; 16]);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fgit-fg071-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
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
        IdempotencyKey::new(key.as_bytes().to_vec()).expect("idempotency key"),
    )
}

fn sha256_typed(bytes: &[u8]) -> Digest {
    let raw = sha256_digest(bytes);
    let alg = DigestAlgorithmId::try_new(2).expect("registered sha256 algorithm id");
    Digest::new(alg, DigestBytes::try_new(&raw).expect("digest bytes"))
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    header_tag: &str,
    payload: &[u8],
) -> GitOid {
    let oid = git_object_id(format, kind, payload);
    let hex = oid.to_string();
    let raw = [
        format!("{header_tag} {}\0", payload.len()).as_bytes(),
        payload,
    ]
    .concat();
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
    let obj_dir = git_dir.join("objects").join(&hex[..2]);
    fs::create_dir_all(&obj_dir).expect("object dir");
    fs::write(obj_dir.join(&hex[2..]), encoded).expect("write loose object");
    oid
}

fn write_single_file_commit(
    git_dir: &Path,
    format: GitHashAlgorithm,
    ref_name: &str,
    filename: &str,
    content: &[u8],
    msg: &str,
) -> GitOid {
    let blob = write_loose_object(git_dir, format, GitObjectKind::Blob, "blob", content);
    let mut tree_payload = Vec::new();
    tree_payload.extend_from_slice(b"100644 ");
    tree_payload.extend_from_slice(filename.as_bytes());
    tree_payload.push(0);
    tree_payload.extend_from_slice(blob.as_bytes());
    let tree = write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &tree_payload);
    let commit_body = format!(
        "tree {tree}\nauthor Alice <alice@tenant-a.example> 1700000000 +0000\ncommitter Alice <alice@tenant-a.example> 1700000000 +0000\n\n{msg}\n"
    );
    let commit = write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        commit_body.as_bytes(),
    );
    let ref_path = git_dir.join(ref_name);
    if let Some(parent) = ref_path.parent() {
        fs::create_dir_all(parent).expect("ref parent");
    }
    fs::write(&ref_path, format!("{commit}\n")).expect("write ref");
    let cfg = if format == GitHashAlgorithm::Sha256 {
        "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
    } else {
        "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    };
    fs::write(git_dir.join("config"), cfg).expect("write config");
    fs::write(git_dir.join("HEAD"), format!("ref: {ref_name}\n")).expect("write HEAD");
    commit
}

fn init_serving_node(
    root: &Path,
    tenant: TenantId,
    repo: RepositoryId,
    format: GitHashAlgorithm,
    identity: Option<IdentityAuthorityConfig>,
) -> OneNode {
    fs::create_dir_all(root).expect("node dir");
    // Domain 8 sends more wrong credentials than one address may send by default.
    let ingress = HttpIngressPolicy::new()
        .with_auth_failure_limit(
            HttpIngressPolicy::MAX_AUTH_FAILURE_LIMIT,
            Duration::from_secs(60),
        )
        .expect("ingress policy");
    let mut cfg = NodeConfig::new(root.to_path_buf(), tenant, repo)
        .with_object_format(format)
        .with_http_ingress_policy(ingress)
        .with_worker_threads(2);
    if let Some(id_cfg) = identity {
        cfg = cfg.with_identity_authority(id_cfg);
    }
    let (mut node, _) = OneNode::init(cfg).expect("init node");
    let head_gen = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("auth head")
        .receipt()
        .generation();
    node.bring_into_service(head_gen).expect("serve node");
    node
}

fn build_private_tenant_a_node(
    scratch: &TempDir,
    format: GitHashAlgorithm,
    canary: &str,
) -> (OneNode, GitOid) {
    let id_root = scratch.path().join("id-a");
    let repo_root = scratch.path().join("repo-a");
    let git_dir = scratch.path().join("seed-a.git");

    let id_node = init_serving_node(&id_root, TENANT_A, ID_REPO_A, format, None);
    let id_req = id_node.request_context();
    let (_, t_org) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &op_session(ADMIN_A, "acct-org-a"),
            &AccountCommand {
                number: AccountNumber::try_new(1).expect("acct 1"),
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ORG_A,
                    kind: AccountKind::Organisation,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "tenant-a".to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("org acct");
    assert!(matches!(t_org.outcome, DecisionOutcome::Committed { .. }));
    let (_, t_alice) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &op_session(ADMIN_A, "acct-alice-a"),
            &AccountCommand {
                number: AccountNumber::try_new(2).expect("acct 2"),
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ALICE_A,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "alice-a".to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("alice acct");
    assert!(matches!(t_alice.outcome, DecisionOutcome::Committed { .. }));
    let (_, t_org_rec) = id_node
        .runtime()
        .block_on(id_node.admit_organisation_durable_in(
            &id_req,
            &op_session(ADMIN_A, "org-rec-a"),
            &OrganisationCommand {
                number: OrganisationNumber::try_new(1).expect("org 1"),
                expected_version: ExpectedVersion::NewStream,
                action: OrganisationAction::Create {
                    slug: "tenant-a".to_owned(),
                    display_name: "Tenant A".to_owned(),
                    initial_owners: vec![ADMIN_A, ALICE_A],
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("org record");
    assert!(matches!(
        t_org_rec.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, t_assign) = id_node
        .runtime()
        .block_on(id_node.admit_repository_ownership_durable_in(
            &id_req,
            &op_session(ADMIN_A, "assign-repo-a"),
            &RepositoryOwnershipCommand {
                repository_id: REPO_A,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryOwnershipAction::Assign {
                    owner_account: AccountNumber::try_new(1).expect("acct 1"),
                    owner_principal: ORG_A,
                    route: "/tenant-a/vault.git".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("assign private repo");
    assert!(matches!(
        t_assign.outcome,
        DecisionOutcome::Committed { .. }
    ));
    drop(id_node);

    let id_cfg = IdentityAuthorityConfig::new(id_root, TENANT_A, ID_REPO_A, format);
    let repo_node = init_serving_node(&repo_root, TENANT_A, REPO_A, format, Some(id_cfg));
    let commit = write_single_file_commit(
        &git_dir,
        format,
        "refs/heads/main",
        "vault.rs",
        format!("pub fn secret_token() -> &'static str {{ \"{canary}\" }}\n").as_bytes(),
        "seed private tenant-a commit",
    );
    let import_req = repo_node.import_request_context(None);
    let imported = repo_node
        .runtime()
        .block_on(repo_node.import_loose_git_directory_durable_in(
            &import_req,
            &git_dir,
            ADMIN_A,
            b"import-tenant-a-private",
        ))
        .expect("import tenant-a commit");
    assert!(
        imported
            .commands
            .iter()
            .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
    );

    (repo_node, commit)
}

#[test]
fn domain_1_storage_isolation_no_cross_tenant_dedup_or_incarnation_bleed() {
    let scratch = TempDir::new("d1-storage");
    let shared_root = scratch.path().join("shared-artifact-root");
    fs::create_dir_all(&shared_root).expect("shared root");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shared_root, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }

    let scope_a = ArtifactScope::new(TENANT_A, REPO_A, INC_A, "tenant-a-domain").expect("scope a");
    let scope_b = ArtifactScope::new(TENANT_B, REPO_B, INC_B, "tenant-b-domain").expect("scope b");
    assert_ne!(scope_a.commitment(), scope_b.commitment());

    let store_a = LocalArtifactStore::open(&shared_root, scope_a).expect("open store a");
    let store_b = LocalArtifactStore::open(&shared_root, scope_b).expect("open store b");

    let live = || true;
    let op = ArtifactOperation::new(1024 * 1024, Duration::from_secs(30), &live).expect("op");

    // Identical payload bytes uploaded by Tenant A and later by Tenant B.
    let shared_payload = b"CONFIDENTIAL_DUPLICATE_PAYLOAD_CROSS_TENANT_CHECK_9911";
    let identity = ArtifactIdentity::new(
        sha256_typed(shared_payload),
        u64::try_from(shared_payload.len()).expect("len"),
        MediaType::parse("application/octet-stream").expect("media type"),
        ArtifactPayloadKind::CiArtifact,
        None,
        None,
        None,
        RetentionProfile::HotEphemeral { ttl_seconds: 3600 },
    );

    // 1. Tenant A uploads the payload -> Created fresh.
    let put_a1 = store_a
        .put_reader(&identity, &mut Cursor::new(shared_payload), &op)
        .expect("tenant A put");
    assert_eq!(put_a1, ArtifactPut::Created);

    // Same-tenant control: Tenant A can inspect & read its own artifact, and re-uploading
    // within the SAME tenant scope sees existing custody.
    assert!(store_a.inspect(identity.artifact_id(), &op).is_ok());
    assert_eq!(
        store_a
            .read_payload(identity.artifact_id(), &op)
            .expect("read a")
            .1,
        shared_payload
    );
    let put_a2 = store_a
        .put_reader(&identity, &mut Cursor::new(shared_payload), &op)
        .expect("tenant A repeat put");
    assert_eq!(put_a2, ArtifactPut::AlreadyPresent);

    // 2. Cross-tenant probe: Tenant B inspects the exact same content-derived ArtifactId -> MUST fail NotFound!
    assert!(
        store_b.inspect(identity.artifact_id(), &op).is_err(),
        "Tenant B must NOT observe Tenant A's identical artifact via content hash"
    );
    assert!(
        store_b.read_payload(identity.artifact_id(), &op).is_err(),
        "Tenant B must NOT read Tenant A's artifact"
    );

    // 3. Duplicate upload in Tenant B MUST store independently (never deduplicate across tenants!).
    let put_b1 = store_b
        .put_reader(&identity, &mut Cursor::new(shared_payload), &op)
        .expect("tenant B duplicate upload");
    assert_eq!(
        put_b1,
        ArtifactPut::Created,
        "duplicate upload in Tenant B must store cleanly, never expose AlreadyPresent from Tenant A"
    );

    // 4. Deleting Tenant A's unretained copy MUST NOT affect Tenant B's independent copy!
    assert!(
        store_a
            .delete_unretained(identity.artifact_id(), &op)
            .expect("delete tenant A copy")
            .is_some()
    );
    assert!(store_a.inspect(identity.artifact_id(), &op).is_err());
    assert_eq!(
        store_b
            .read_payload(identity.artifact_id(), &op)
            .expect("tenant B copy survives tenant A deletion")
            .1,
        shared_payload
    );

    // 5. Canonical OneNode storage enforces repository-ID and incarnation binding on open:
    // opening Tenant A's root under another RepositoryId or a stale/foreign incarnation refuses!
    let node_root = scratch.path().join("node-tenant-a");
    let node_a = init_serving_node(&node_root, TENANT_A, REPO_A, GitHashAlgorithm::Sha1, None);
    let actual_inc_a = node_a.repository_incarnation_id();
    drop(node_a);

    // Same-tenant exact control succeeds.
    let valid_reopen = OneNode::open_existing(
        NodeConfig::new(node_root.clone(), TENANT_A, REPO_A)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_expected_repository_incarnation(actual_inc_a)
            .with_worker_threads(2),
    );
    assert!(
        valid_reopen.is_ok(),
        "same-tenant exact (repository, incarnation) reopen must succeed"
    );
    drop(valid_reopen);

    // Cross-repository root confusion refuses with AuthorityHeadAbsent.
    let wrong_repo_open = OneNode::open_existing(
        NodeConfig::new(node_root.clone(), TENANT_B, REPO_B)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_worker_threads(2),
    );
    assert!(
        wrong_repo_open.is_err(),
        "OneNode::open_existing must refuse cross-tenant RepositoryId mismatch"
    );

    // Wrong / superseded incarnation refuses with RepositoryIncarnationMismatch.
    let wrong_inc_open = OneNode::open_existing(
        NodeConfig::new(node_root, TENANT_A, REPO_A)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_expected_repository_incarnation(INC_B)
            .with_worker_threads(2),
    );
    assert!(
        wrong_inc_open.is_err(),
        "OneNode::open_existing must refuse stale/foreign RepositoryIncarnationId"
    );
}

#[test]
fn domain_2_cache_grant_scope_isolation_and_warm_cold_noninterference() {
    let head_a = RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(2).expect("registered sha256"),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&sha256_digest(b"head-a-v1")).expect("32-byte digest"),
    );
    let gen_a = HeadGeneration::try_new(7).expect("gen 7");
    let scope_a = CacheScope::new(
        OpaqueHandle::new(&sha256_digest(b"tenant-a/security-domain-v1")).expect("scope a handle"),
    );
    let scope_b = CacheScope::new(
        OpaqueHandle::new(&sha256_digest(b"tenant-b/security-domain-v1")).expect("scope b handle"),
    );

    let binding_a = CacheBinding::new(REPO_A, head_a, gen_a, scope_a);
    let binding_b = CacheBinding::new(REPO_A, head_a, gen_a, scope_b);
    let binding_aba = CacheBinding::new(
        REPO_A,
        head_a,
        HeadGeneration::try_new(8).expect("gen 8"),
        scope_a,
    );

    let ledger = ObligationLedger::root(
        RegionId::new(1),
        LeakDisposition::RecordAndContinue,
        ResourceVector::from_grades(&[
            (Grade::Bytes, 65_536),
            (Grade::Objects, 64),
            (Grade::CpuMicros, 100_000),
            (Grade::MemoryBytes, 65_536),
        ]),
    );
    let budget = ledger
        .grant(ResourceVector::from_grades(&[
            (Grade::Bytes, 4_096),
            (Grade::Objects, 1),
            (Grade::CpuMicros, 1_000),
            (Grade::MemoryBytes, 4_096),
        ]))
        .expect("reserve cache warm budget");
    let grant = CacheGrant::reserve(binding_a, budget).expect("reserve cache grant");
    let permit = grant.accept(binding_a).expect("warm Tenant A cache permit");

    // Clean same-tenant control: matching Tenant A binding succeeds.
    assert_eq!(
        CachePermit::require_matching(Some(&permit), binding_a),
        Ok(())
    );

    // Cross-tenant probe: Tenant B scope fails closed with BasisMismatch even on identical repo/head/gen!
    assert_eq!(
        CachePermit::require_matching(Some(&permit), binding_b),
        Err(CacheGrantRefusal::BasisMismatch)
    );
    // ABA generation shift fails closed with BasisMismatch!
    assert_eq!(
        CachePermit::require_matching(Some(&permit), binding_aba),
        Err(CacheGrantRefusal::BasisMismatch)
    );
    assert!(ledger.close().is_quiescent());
}

#[test]
fn domain_3_and_4_index_graph_search_and_context_authorize_before_disclosure() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = TempDir::new(format.as_str());
        let canary = "CANARY_TENANT_A_SECRET_SYMBOL_4490";
        let peer_canary = "CANARY_PEER_SCOPE_TENANT_A_8812";
        let (repo_a, commit_a) = build_private_tenant_a_node(&scratch, format, canary);
        let req = repo_a.request_context();
        let auth_head = repo_a
            .runtime()
            .block_on(repo_a.authenticate_authority_head())
            .expect("auth head");
        let authority = AuthorityReadReceipt::from_authenticated_head(
            &auth_head,
            LogicalTime::new(10),
            sha256_digest(b"fg071-verifier-v1"),
        )
        .expect("authority receipt");
        let head_id = authority.authority_head_id();

        // Domain 3: All five GraphViews refuse Tenant B outsider BEFORE lookup/disclosure!
        for view in [
            GraphViewKind::ObjectClosure,
            GraphViewKind::SymbolImpact,
            GraphViewKind::ReviewOwnership,
            GraphViewKind::BuildProvenance,
            GraphViewKind::AgentCoordination,
        ] {
            let denied_query = GraphViewRequest::new(view, Some(BOB_B));
            let err = repo_a
                .runtime()
                .block_on(repo_a.read_graph_view_in(&req, &denied_query))
                .expect_err("Tenant B outsider must be refused graph view");
            assert!(
                matches!(err, GraphViewRefusal::Unauthorized),
                "expected Unauthorized for {view:?}, got {err:?}"
            );

            // Clean same-tenant authorized control: ALICE_A succeeds on the exact same view.
            let allowed_query = GraphViewRequest::new(view, Some(ALICE_A));
            let report = repo_a
                .runtime()
                .block_on(repo_a.read_graph_view_in(&req, &allowed_query))
                .expect("Tenant A owner must read graph view");
            assert_eq!(report.view, view);
            assert_eq!(report.authority_head, head_id);
            if matches!(
                view,
                GraphViewKind::ObjectClosure | GraphViewKind::SymbolImpact
            ) {
                assert!(
                    !report.nodes.is_empty(),
                    "expected populated nodes for {view:?}"
                );
            }
        }

        // Domain 4: Agent Situation context enforces uniform pre-disclosure Unauthorized across all 10 components!
        let run_a = IntentRun::new_authenticated(
            RunId::new(7101),
            authority,
            ClassSet::from_classes(&[
                OperationClass::ReadCanonicalObject,
                OperationClass::ReadDerivedGeneration,
            ]),
            ResourceVector::from_grades(&[(Grade::Bytes, 32_768)]),
            LogicalTime::new(200),
        )
        .expect("run a");

        // Probe with existing canary vs absent nonexistent symbol -> indistinguishable for BOB_B!
        let mut bob_present = AgentSituationCollectionRequest::new(
            &run_a,
            LogicalTime::new(20),
            RefName::try_new(b"refs/heads/main").expect("main"),
        );
        bob_present.principal = Some(BOB_B);
        bob_present.search_terms = vec![canary.to_owned()];
        bob_present.active_peers = vec![ActivePeerRecord {
            peer_run_id: RunId::new(7102),
            authority_head_id: head_id,
            work_scope: peer_canary.to_owned(),
            reserved_paths: vec!["vault.rs".to_owned()],
        }];

        let mut bob_absent = bob_present.clone();
        bob_absent.search_terms = vec!["NONEXISTENT_SYMBOL_ZZZ_000".to_owned()];
        bob_absent.target_ref = RefName::try_new(b"refs/heads/does-not-exist").expect("absent");

        let res_present = repo_a
            .runtime()
            .block_on(repo_a.collect_agent_situation_in(&req, &bob_present))
            .expect("bob present");
        let res_absent = repo_a
            .runtime()
            .block_on(repo_a.collect_agent_situation_in(&req, &bob_absent))
            .expect("bob absent");

        // Observable equivalence: identical SituationId, identical 10/10 Unauthorized components,
        // identical JSON log line, and zero canary disclosure!
        assert_eq!(res_present.pinned_commit_oid, None);
        assert_eq!(res_absent.pinned_commit_oid, None);
        assert_eq!(
            res_present.receipt.situation_id(),
            res_absent.receipt.situation_id()
        );
        assert_eq!(
            res_present.to_json_log_line(),
            res_absent.to_json_log_line()
        );
        assert!(!res_present.to_json_log_line().contains(canary));
        assert!(!res_present.to_json_log_line().contains(peer_canary));
        for kind in SituationComponentKind::ALL {
            assert_eq!(
                res_present.receipt.component(kind).omission_reason(),
                Some(SituationOmissionReason::Unauthorized)
            );
            assert_eq!(
                res_absent.receipt.component(kind).omission_reason(),
                Some(SituationOmissionReason::Unauthorized)
            );
        }

        // Same-tenant authorized control (ALICE_A): sees commit, search hit, graph nodes, and peers,
        // while the structured JSON log STILL never leaks private source text or peer scopes!
        let mut alice_req = bob_present;
        alice_req.principal = Some(ALICE_A);
        alice_req.disclosure = AgentSituationDisclosurePolicy::full_authorized();
        let res_alice = repo_a
            .runtime()
            .block_on(repo_a.collect_agent_situation_in(&req, &alice_req))
            .expect("alice authorized");
        assert_eq!(res_alice.pinned_commit_oid, Some(commit_a));
        assert_eq!(res_alice.disclosed_search_hits.len(), 1);
        assert_eq!(res_alice.disclosed_peers.len(), 1);
        assert!(!res_alice.to_json_log_line().contains(canary));
        assert!(!res_alice.to_json_log_line().contains(peer_canary));

        // Cross-tenant run confusion: presenting Tenant A's IntentRun against Tenant B's OneNode refuses!
        let repo_b_root = scratch.path().join("repo-b");
        let repo_b = init_serving_node(&repo_b_root, TENANT_B, REPO_B, format, None);
        let req_b = repo_b.request_context();
        let cross_run_err = repo_b
            .runtime()
            .block_on(repo_b.collect_agent_situation_in(&req_b, &alice_req))
            .expect_err("Tenant A IntentRun must fail closed on Tenant B node");
        assert!(matches!(
            cross_run_err,
            AgentSituationRefusal::RunAuthorityBinding(_)
        ));
    }
}

struct StubSubstrate(SubstrateObservation);

impl ContainmentSubstrate for StubSubstrate {
    fn launch(&mut self, _plan: &SandboxPlan) -> Result<SubstrateObservation, SubstrateRefusal> {
        Ok(self.0.clone())
    }
}

fn runner_text(val: &str) -> RunnerText {
    RunnerText::parse("fg071", val).expect("valid runner text")
}

#[test]
fn domain_5_runner_trust_domain_cache_and_secret_isolation() {
    let scratch = TempDir::new("d5-runner");
    let journal_path = scratch.path().join("outputs.journal");
    let scope_a = OutputStoreScope {
        tenant: TENANT_A,
        repository: REPO_A,
        store_id: Commitment::of_bytes(b"runner-store-a"),
    };
    let scope_b = OutputStoreScope {
        tenant: TENANT_B,
        repository: REPO_B,
        store_id: Commitment::of_bytes(b"runner-store-a"),
    };

    let trust_a = TrustDomain::new(runner_text("tenant-a-trusted"));
    let trust_b = TrustDomain::new(runner_text("tenant-b-trusted"));

    let capsule = BuildInputCapsule::new(
        Commitment::of_bytes(b"head-commit"),
        vec![SourceObject::new(Commitment::of_bytes(b"src"), 42)],
        Commitment::of_bytes(b"lockfile"),
        runner_text("nightly-2026-08-31"),
        BuildCommand::new(runner_text("cargo"), vec![runner_text("build")]).expect("cmd"),
        vec![EnvironmentBinding::new(runner_text("PROFILE"), runner_text("release")).expect("env")],
    )
    .expect("capsule");
    let step: LoweredWorkflowStep = WorkflowStepDeclaration::new(
        runner_text("compile"),
        DeterminismDeclaration::DeclaredDeterministic,
    )
    .lower();
    let policy = ReusePolicy::new(
        vec![step.step_id().clone()],
        SpotCheckSchedule::new(0, 1, Commitment::of_bytes(b"seed")).expect("spot check"),
    )
    .expect("policy");

    let ceilings = ResourceCeilings::new(100, 100, 100, 0, 4, 100).expect("ceilings");
    let mut control = RunnerControlPlane::new(ceilings, 1).expect("control plane");
    let mut broker = SecretBroker::default();

    // 1. SecretBroker enforces TrustDomain isolation: Tenant A's secret cannot be bound by Tenant B!
    let secret_a = broker
        .issue(
            SecretRequest::new(
                runner_text("DEPLOY_TOKEN"),
                trust_a.clone(),
                ForkPolicy::TrustedOnly,
                100,
            ),
            1,
        )
        .expect("issue secret A");

    let cross_domain_err = control
        .admit(
            capsule.clone(),
            RunnerPolicy::new(
                trust_b.clone(),
                SandboxProfile::ProcessIsolated,
                NetworkPolicy::Denied,
                ceilings,
            )
            .expect("policy b"),
            JobRequest::new(false, vec![secret_a], Vec::new(), 10).expect("job b"),
            &mut broker,
            10,
        )
        .expect_err("Tenant B job must NOT bind Tenant A secret");
    assert_eq!(cross_domain_err, RunnerRefusal::SecretTrustDomainMismatch);

    // Clean same-tenant control: Tenant A admits its own secret and produces a verified CheckReceipt.
    let admitted_a = control
        .admit(
            capsule.clone(),
            RunnerPolicy::new(
                trust_a.clone(),
                SandboxProfile::ProcessIsolated,
                NetworkPolicy::Denied,
                ceilings,
            )
            .expect("policy a"),
            JobRequest::new(false, vec![secret_a], Vec::new(), 11).expect("job a"),
            &mut broker,
            11,
        )
        .expect("admit tenant A job");
    let mut substrate = StubSubstrate(SubstrateObservation {
        exit: ExitClass::Succeeded,
        usage: ResourceUsage::measured(10, 20, 30, 0, 1, 15),
        reaped: RunnerReaped {
            processes_reaped: 1,
            containment: ContainmentClass::NonCooperative,
        },
        log_redaction: LogRedactionReceipt::new(Commitment::of_bytes(b"redacted"), 64, 1),
        artifacts: vec![Commitment::of_bytes(b"artifact-a")],
    });
    let receipt: CheckReceipt = control
        .execute(admitted_a, &mut substrate, &mut broker)
        .expect("execute job a");

    // 2. OutputStore scopes build reuse by BOTH OutputStoreScope (tenant+repo) AND TrustDomain!
    let mut store = FileOutputStore::create(&journal_path, scope_a, OutputStoreLimits::default())
        .expect("create output store");
    store
        .record_execution(
            trust_a.clone(),
            &capsule,
            &step,
            &policy,
            ExecutionRunId::parse("run-tenant-a-1").expect("run id"),
            &receipt,
            &|| true,
        )
        .expect("record execution");

    // Same-tenant control hits cache.
    assert!(matches!(
        store
            .decide(trust_a, &capsule, &step, &policy)
            .expect("decide a"),
        ReuseDecision::Reuse(_)
    ));
    // Cross-tenant trust domain MUST miss (never observe or reuse Tenant A's build output!).
    assert!(matches!(
        store
            .decide(trust_b, &capsule, &step, &policy)
            .expect("decide b"),
        ReuseDecision::Execute(miss) if matches!(*miss, ReuseMiss::ExactOutputAbsent { .. })
    ));
    drop(store);

    // Reopening Tenant A's journal under Tenant B's OutputStoreScope MUST fail closed!
    let cross_open = FileOutputStore::open(
        &journal_path,
        scope_b,
        OutputStoreLimits::default(),
        None,
        &|| true,
    );
    assert!(
        cross_open.is_err(),
        "FileOutputStore::open must refuse Tenant B opening Tenant A's store"
    );
}

#[test]
fn domain_6_quota_billing_fairness_and_log_isolation() {
    let chain_a = ScopeChain::new(vec![ScopeSegment::Tenant(TENANT_A)]).expect("chain a");
    let chain_b = ScopeChain::new(vec![ScopeSegment::Tenant(TENANT_B)]).expect("chain b");

    let mut ceilings = ScopeCeilings::new();
    ceilings
        .declare(
            vec![ScopeSegment::Tenant(TENANT_A)],
            ResourceVector::single(Grade::Bytes, 1_024),
        )
        .expect("declare tenant a ceiling");
    ceilings
        .declare(
            vec![ScopeSegment::Tenant(TENANT_B)],
            ResourceVector::single(Grade::Bytes, 1_048_576),
        )
        .expect("declare tenant b ceiling");

    let ledger = ObligationLedger::root(
        RegionId::new(1),
        LeakDisposition::RecordAndContinue,
        ResourceVector::single(Grade::Bytes, 10_000_000),
    );

    // Tenant A exceeding its billing ceiling gets HardRefusal without affecting Tenant B's admission!
    let outcome_a = admit(
        &ledger,
        &chain_a,
        &ceilings,
        &AdmissionRequest::exact(ResourceVector::single(Grade::Bytes, 2_048)),
    );
    assert!(matches!(
        outcome_a,
        AdmissionOutcome::HardRefusal {
            reason: HardRefusalReason::CeilingExceeded {
                grade: Grade::Bytes
            }
        }
    ));

    let outcome_b = admit(
        &ledger,
        &chain_b,
        &ceilings,
        &AdmissionRequest::exact(ResourceVector::single(Grade::Bytes, 65_536)),
    );
    match outcome_b {
        AdmissionOutcome::AdmittedWithReservation { grant } => {
            let _released = grant.release();
        }
        other => panic!("expected Tenant B admission, got {other:?}"),
    }
    assert!(ledger.close().is_quiescent());

    // FairnessQueue prevents a noisy Tenant A from starving Tenant B!
    let mut queue = FairnessQueue::new();
    let key_a = FairnessKey {
        tenant: TENANT_A,
        principal: ALICE_A,
    };
    let key_b = FairnessKey {
        tenant: TENANT_B,
        principal: BOB_B,
    };
    for _ in 0..8 {
        let _ = queue.push(key_a);
    }
    let _ = queue.push(key_b);
    let first_two = [queue.dequeue_picked(), queue.dequeue_picked()];
    assert!(
        first_two
            .iter()
            .any(|item| item.as_ref().is_some_and(|(queued, _)| queued.key == key_b)),
        "Tenant B must be served promptly despite Tenant A backlog: {first_two:?}"
    );
}

#[test]
fn domain_7_repair_deletion_and_key_domain_rotation_isolation() {
    let root = RootSecret::from_bytes([0x5A; 32]);
    let scope_a = KeyScope::repository(TENANT_A.as_bytes(), REPO_A.as_bytes());
    let scope_b = KeyScope::repository(TENANT_B.as_bytes(), REPO_A.as_bytes());

    let key_a_v1 = SecretKey::<TenantEncryption>::derive(&root, KeyEpoch::FIRST, scope_a);
    let key_a_v2 = SecretKey::<TenantEncryption>::derive(
        &root,
        KeyEpoch::FIRST.next().expect("epoch 2"),
        scope_a,
    );
    let key_b_v1 = SecretKey::<TenantEncryption>::derive(&root, KeyEpoch::FIRST, scope_b);

    assert_ne!(key_a_v1.id(), key_b_v1.id());
    assert_ne!(key_a_v1.id(), key_a_v2.id());

    let nonce = EnvelopeNonce::from_bytes([0x33; 24]);
    let aad = b"segment:repair:v1";
    let plaintext = b"TENANT_A_REPAIR_SYMBOL_PAYLOAD";

    let sealed_a = key_a_v1.seal(nonce, aad, plaintext);
    let sealed_b = key_b_v1.seal(nonce, aad, plaintext);
    // Identical plaintext + nonce + repo ID under different tenants produce distinct ciphertexts!
    assert_ne!(sealed_a.ciphertext(), sealed_b.ciphertext());

    // Same-tenant control opens cleanly.
    assert_eq!(key_a_v1.open(&sealed_a, aad).expect("open a"), plaintext);
    // Cross-tenant key refuses cleanly.
    assert_eq!(
        key_b_v1.open(&sealed_a, aad),
        Err(EnvelopeError::KeyDomainMismatch)
    );
    // Rotated epoch-2 key refuses epoch-1 envelope cleanly (no silent epoch downgrade).
    assert_eq!(
        key_a_v2.open(&sealed_a, aad),
        Err(EnvelopeError::KeyDomainMismatch)
    );
    // Tampered AAD (wrong repair segment binding) refuses cleanly.
    assert_eq!(
        key_a_v1.open(&sealed_a, b"segment:repair:tampered"),
        Err(EnvelopeError::Unauthenticated)
    );

    // Deletion & retention lifecycle is repo- and incarnation-bound and refuses incarnation confusion.
    let del_a = RepositoryDeletionStatus::hidden(REPO_A, INC_A);
    let del_b = RepositoryDeletionStatus::hidden(REPO_B, INC_B);
    assert_eq!(del_a.repository_id(), REPO_A);
    assert_ne!(del_a.repository_id(), del_b.repository_id());
    assert!(del_a.require_current_incarnation(INC_A).is_ok());
    assert!(del_a.require_current_incarnation(INC_B).is_err());
    // Cannot jump directly from Hidden to CryptographicallyErased without each intermediate stage.
    assert!(
        del_a
            .advance(RepositoryDeletionState::CryptographicallyErased)
            .is_err()
    );
    let del_a_tomb = del_a
        .advance(RepositoryDeletionState::TombstonedWithinRecoveryGrace)
        .expect("advance to tombstoned");
    assert!(!del_a_tomb.state().hot_placements_deleted());
}

#[test]
fn domain_8_live_http_catalog_unauthorized_equivalence_and_timing_floor() {
    let scratch = TempDir::new("d8-http-catalog");
    let canary_a = "CANARY_LIVE_CATALOG_A_7188";
    let (repo_a, _commit_a) =
        build_private_tenant_a_node(&scratch, GitHashAlgorithm::Sha1, canary_a);
    let repo_b_root = scratch.path().join("repo-b-catalog");
    let repo_b = init_serving_node(&repo_b_root, TENANT_B, REPO_B, GitHashAlgorithm::Sha1, None);

    let route_a = HttpRepositoryRoute::try_new_canonical(
        "/tenant-a/vault.git".to_owned(),
        &repo_a,
        HttpRepositoryServices::default(),
    )
    .expect("route a");
    let route_b = HttpRepositoryRoute::try_new_canonical(
        "/tenant-b/vault.git".to_owned(),
        &repo_b,
        HttpRepositoryServices::default(),
    )
    .expect("route b");
    drop(repo_a);
    drop(repo_b);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let handle = std::thread::spawn(move || {
        serve_http_catalog_until_stopped_with_reload(
            &listener,
            4,
            vec![route_a, route_b],
            &|| Ok(stop_srv.load(Ordering::Acquire)),
            &|| CatalogReloadRequest::None,
        )
    });

    let probe_as = |target: &str, authorization: &str| -> (Vec<u8>, u128) {
        let req = format!(
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{authorization}Connection: close\r\n\r\n",
            addr.port()
        );
        let t0 = Instant::now();
        let mut stream = TcpStream::connect(addr).expect("connect loopback");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        stream.write_all(req.as_bytes()).expect("write request");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).expect("read response");
        let elapsed_us = t0.elapsed().as_micros();
        (resp, elapsed_us)
    };
    let probe = |target: &str| probe_as(target, "");

    // A token without a valid format gets the helpful text, and a well-formed
    // unknown one the short text, whether or not the repository exists
    // (frankengit-nb52q).
    let unknown = format!("Authorization: Bearer {}\r\n", "ab".repeat(32));
    for (authorization, explains_format) in [
        ("Authorization: Bearer not-a-token\r\n", true),
        ("Authorization: Basic eDpiYWQtdG9rZW4=\r\n", true), // x:bad-token
        ("Authorization: Bearer fg_pat_short\r\n", true),
        ("Authorization: Bearer fgagent_short\r\n", true),
        (unknown.as_str(), false),
    ] {
        for suffix in [
            "/info/refs?service=git-upload-pack",
            "/api/v1/issues",
            "/api/v1/account",
            "/ui/",
        ] {
            let (private, _) = probe_as(&format!("/tenant-a/vault.git{suffix}"), authorization);
            let (absent, _) = probe_as(&format!("/tenant-a/absent.git{suffix}"), authorization);
            let text = String::from_utf8_lossy(&private);
            assert_eq!(
                text,
                String::from_utf8_lossy(&absent),
                "{authorization} {suffix}: private and absent differ"
            );
            assert!(text.starts_with("HTTP/1.1 401 "), "{suffix}: {text}");
            assert_eq!(
                text.contains("unsupported format"),
                explains_format,
                "{authorization} {suffix}: {text}"
            );
        }
    }

    // Warmup both routes once before measuring.
    let _ = probe("/tenant-a/absent.git/info/refs?service=git-upload-pack");
    let _ = probe("/tenant-a/vault.git/info/refs?service=git-upload-pack");

    let mut abs_times_us = Vec::new();
    let mut priv_times_us = Vec::new();
    for i in 0..16_usize {
        let (r_priv, t_priv) = probe("/tenant-a/vault.git/info/refs?service=git-upload-pack");
        let (r_abs, t_abs) = probe("/tenant-a/absent.git/info/refs?service=git-upload-pack");
        assert!(
            r_priv.starts_with(b"HTTP/1.1 401 "),
            "expected 401 on unauthorized private route"
        );
        assert_eq!(
            r_priv, r_abs,
            "iteration {i}: private unauthorized response must be byte-for-byte identical to absent route"
        );
        assert!(
            !String::from_utf8_lossy(&r_priv).contains(canary_a),
            "canary leaked in unauthorized response"
        );
        priv_times_us.push(t_priv);
        abs_times_us.push(t_abs);
    }

    stop.store(true, Ordering::Release);
    // Wake accept loop cleanly once stop is armed.
    let _ = TcpStream::connect(addr);
    let receipt = handle
        .join()
        .expect("server thread joined")
        .expect("catalog server shut down cleanly");
    assert!(receipt.accepted_sessions() >= 32);

    abs_times_us.sort_unstable();
    priv_times_us.sort_unstable();
    let med_abs = abs_times_us[abs_times_us.len() / 2];
    let med_priv = priv_times_us[priv_times_us.len() / 2];

    // Both arms hit the stateless 10ms catalog unauthorized timing floor, collapsing the
    // prior ~3ms absent-vs-private timing cliff!
    assert!(
        med_abs >= 9_000,
        "absent route median ({med_abs} us) must respect 10ms catalog unauthorized floor"
    );
    assert!(
        med_priv >= 9_000,
        "private route median ({med_priv} us) must respect 10ms catalog unauthorized floor"
    );
    assert!(
        med_priv.abs_diff(med_abs) < 2_500,
        "absent ({med_abs} us) vs private ({med_priv} us) unauthorized median gap exceeded 2.5ms"
    );
}
