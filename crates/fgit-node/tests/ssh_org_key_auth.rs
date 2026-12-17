#![forbid(unsafe_code)]
//! Integration tests for NB-08 organisation-member SSH key authorization, live
//! revocation, principal deprovisioning enforcement, and strict cross-tenant
//! identity authority isolation (`frankengit-root-doctrine-x2mv.1.3`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{DsseEd25519SigningKey, VerifyingKey};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::organisation::{OrganisationAction, OrganisationCommand, OrganisationRole};
use fgit_forge::event::repository_ownership::{
    RepositoryOwnershipAction, RepositoryOwnershipCommand,
};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion, OrganisationNumber};
use fgit_identity::deploy_key::{DeployKeyBinding, DeployKeyRefusal, DeployKeyScope};
use fgit_node::{
    CanonicalDeployKeyAuthorizer, DeprovisionPrincipalRequest, IdentityAuthorityConfig,
    LoopbackReceiveSession, NodeConfig, NodeSshRefusal, OneNode, SshRepositoryRoute,
};
use fgit_ssh::command::SshGitService;
use fgit_ssh::{AuthRefusal, SshCommandAuthorizer, StaticDeployKeyAuthorizer};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fgit-ssh-org-auth-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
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

const TENANT_A: TenantId = TenantId::from_bytes([0xA1; 16]);
const TENANT_B: TenantId = TenantId::from_bytes([0xB2; 16]);
const ID_REPO_A: RepositoryId = RepositoryId::from_bytes([0x10; 16]);
const ID_REPO_B: RepositoryId = RepositoryId::from_bytes([0x11; 16]);
const REPO_SHARED: RepositoryId = RepositoryId::from_bytes([0x55; 16]);
const ABSENT_REPO: RepositoryId = RepositoryId::from_bytes([0x99; 16]);

const ADMIN: PrincipalId = PrincipalId::from_bytes([0x01; 16]);
const ORG_ACME: PrincipalId = PrincipalId::from_bytes([0x02; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x03; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0x04; 16]);
const CAROL: PrincipalId = PrincipalId::from_bytes([0x05; 16]);
const DAVE: PrincipalId = PrincipalId::from_bytes([0x06; 16]);
const EVE: PrincipalId = PrincipalId::from_bytes([0x07; 16]);

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).expect("valid idempotency key"),
    )
}

fn pubkey(seed: u8) -> [u8; 32] {
    *DsseEd25519SigningKey::from_seed([seed; 32])
        .verifying_key()
        .as_bytes()
}

fn init_serving_node(
    root: &Path,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    identity: Option<IdentityAuthorityConfig>,
) -> OneNode {
    fs::create_dir_all(root).expect("create node dir");
    let mut cfg = NodeConfig::new(root.to_path_buf(), tenant_id, repository_id)
        .with_object_format(GitHashAlgorithm::Sha1)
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
    node.bring_into_service(generation)
        .expect("bring into service");
    node
}

fn admit_account(node: &OneNode, cmd: &AccountCommand, key: &str) {
    let req = node.request_context();
    let (_, terminal) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, key),
            cmd,
            AdmissionLimits::default(),
        ))
        .expect("admit account");
    assert!(
        matches!(terminal.outcome, DecisionOutcome::Committed { .. }),
        "expected committed account mutation for {key}, got {:?}",
        terminal.outcome
    );
}

fn admit_org(node: &OneNode, actor: PrincipalId, cmd: &OrganisationCommand, key: &str) {
    let req = node.request_context();
    let (_, terminal) = node
        .runtime()
        .block_on(node.admit_organisation_durable_in(
            &req,
            &op_session(actor, key),
            cmd,
            AdmissionLimits::default(),
        ))
        .expect("admit organisation");
    assert!(
        matches!(terminal.outcome, DecisionOutcome::Committed { .. }),
        "expected committed organisation mutation for {key}, got {:?}",
        terminal.outcome
    );
}

fn assign_owner(
    node: &OneNode,
    repo_id: RepositoryId,
    owner_account: u64,
    owner_principal: PrincipalId,
    route: &str,
    key: &str,
) {
    let req = node.request_context();
    let cmd = RepositoryOwnershipCommand {
        repository_id: repo_id,
        expected_version: ExpectedVersion::NewStream,
        action: RepositoryOwnershipAction::Assign {
            owner_account: AccountNumber::try_new(owner_account).expect("nonzero account"),
            owner_principal,
            route: route.to_owned(),
        },
    };
    let (_, terminal) = node
        .runtime()
        .block_on(node.admit_repository_ownership_durable_in(
            &req,
            &op_session(ADMIN, key),
            &cmd,
            AdmissionLimits::default(),
        ))
        .expect("assign repo ownership");
    assert!(
        matches!(terminal.outcome, DecisionOutcome::Committed { .. }),
        "expected committed ownership for {key}, got {:?}",
        terminal.outcome
    );
}

fn create_account_with_key(
    node: &OneNode,
    number: u64,
    principal: PrincipalId,
    kind: AccountKind,
    identity: AccountIdentityKey,
    ssh_key: [u8; 32],
    tag: &str,
) {
    let num = AccountNumber::try_new(number).expect("nonzero account number");
    admit_account(
        node,
        &AccountCommand {
            number: num,
            expected_version: ExpectedVersion::NewStream,
            action: AccountAction::Create {
                principal,
                kind,
                identity,
            },
        },
        &format!("create-acct-{tag}"),
    );
    admit_account(
        node,
        &AccountCommand {
            number: num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            action: AccountAction::AddSshKey {
                key_id: 1,
                public_key: ssh_key,
                label: format!("{tag}-key"),
            },
        },
        &format!("add-key-{tag}"),
    );
}

#[test]
fn org_owner_maintainer_member_and_outsider_ssh_authorization_with_live_revocation() {
    let scratch = TempDir::new("org-roles");
    let id_root = scratch.path().join("identity-a");
    let repo_root = scratch.path().join("repo-core");

    let id_node = init_serving_node(&id_root, TENANT_A, ID_REPO_A, None);
    let id_cfg = IdentityAuthorityConfig::new(id_root, TENANT_A, ID_REPO_A, GitHashAlgorithm::Sha1);
    let repo_node = init_serving_node(&repo_root, TENANT_A, REPO_SHARED, Some(id_cfg));

    let k_org = pubkey(0x10);
    let k_alice = pubkey(0x11);
    let k_bob = pubkey(0x12);
    let k_carol = pubkey(0x13);
    let k_dave = pubkey(0x14);

    create_account_with_key(
        &id_node,
        1,
        ORG_ACME,
        AccountKind::Organisation,
        AccountIdentityKey::OperatorHandle {
            handle: "acme".to_owned(),
        },
        k_org,
        "acme-org",
    );
    create_account_with_key(
        &id_node,
        2,
        ALICE,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "alice".to_owned(),
        },
        k_alice,
        "alice",
    );
    create_account_with_key(
        &id_node,
        3,
        BOB,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "bob".to_owned(),
        },
        k_bob,
        "bob",
    );
    create_account_with_key(
        &id_node,
        4,
        CAROL,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "carol".to_owned(),
        },
        k_carol,
        "carol",
    );
    create_account_with_key(
        &id_node,
        5,
        DAVE,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "dave".to_owned(),
        },
        k_dave,
        "dave",
    );

    let org_num = OrganisationNumber::try_new(1).expect("org 1");
    admit_org(
        &id_node,
        ADMIN,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::NewStream,
            action: OrganisationAction::Create {
                slug: "acme".to_owned(),
                display_name: "Acme Corp".to_owned(),
                initial_owners: vec![ADMIN, ALICE],
            },
        },
        "org-create-acme",
    );
    admit_org(
        &id_node,
        ALICE,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            action: OrganisationAction::AddMember {
                principal: BOB,
                role: OrganisationRole::Maintainer,
            },
        },
        "org-add-bob",
    );
    admit_org(
        &id_node,
        ALICE,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
            action: OrganisationAction::AddMember {
                principal: CAROL,
                role: OrganisationRole::Member,
            },
        },
        "org-add-carol",
    );

    assign_owner(
        &id_node,
        REPO_SHARED,
        1,
        ORG_ACME,
        "/acme/core.git",
        "own-core",
    );

    // Put Bob's key into a static fallback authorizer as well so we prove a
    // revoked canonical account key on an org member NEVER falls back to files.
    let fallback: Arc<dyn SshCommandAuthorizer> = Arc::new(StaticDeployKeyAuthorizer::new(vec![
        DeployKeyBinding::register(
            REPO_SHARED,
            BOB,
            VerifyingKey::from_bytes(k_bob),
            &[DeployKeyScope::Read, DeployKeyScope::Write],
        )
        .expect("static fallback binding"),
    ]));
    let authorizer = CanonicalDeployKeyAuthorizer::for_node(&repo_node, Some(fallback));

    // Org account's own key: read + write.
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_org, REPO_SHARED, SshGitService::UploadPack)
            .expect("org key fetch")
            .principal(),
        ORG_ACME
    );
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_org, REPO_SHARED, SshGitService::ReceivePack)
            .expect("org key push")
            .principal(),
        ORG_ACME
    );

    // Org Owner (Alice): read + write.
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::UploadPack)
            .expect("owner fetch")
            .principal(),
        ALICE
    );
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::ReceivePack)
            .expect("owner push")
            .principal(),
        ALICE
    );

    // Org Maintainer (Bob): read + write.
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_bob, REPO_SHARED, SshGitService::UploadPack)
            .expect("maintainer fetch")
            .principal(),
        BOB
    );
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_bob, REPO_SHARED, SshGitService::ReceivePack)
            .expect("maintainer push")
            .principal(),
        BOB
    );

    // Org Member (Carol): read permitted (twin), write refused with ScopeNotGranted.
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_carol, REPO_SHARED, SshGitService::UploadPack)
            .expect("member fetch")
            .principal(),
        CAROL
    );
    assert_eq!(
        authorizer.authorize_command_grant(&k_carol, REPO_SHARED, SshGitService::ReceivePack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
            requested: DeployKeyScope::Write,
        }))
    );

    // Outsider (Dave) on private org repo: uniform NoBindingForKey matching absent repo.
    let dave_private =
        authorizer.authorize_command_grant(&k_dave, REPO_SHARED, SshGitService::UploadPack);
    let dave_absent =
        authorizer.authorize_command_grant(&k_dave, ABSENT_REPO, SshGitService::UploadPack);
    assert_eq!(
        dave_private,
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );
    assert_eq!(dave_private, dave_absent);
    assert_eq!(
        authorizer.authorize_command_grant(&k_dave, REPO_SHARED, SshGitService::ReceivePack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );

    // Live SSH key removal on org Maintainer (Bob) fails closed with Revoked and
    // NEVER falls back to the static fallback binding.
    admit_account(
        &id_node,
        &AccountCommand {
            number: AccountNumber::try_new(3).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
            action: AccountAction::RemoveSshKey {
                key_id: 1,
                reason: "key rotated".to_owned(),
            },
        },
        "revoke-bob-key",
    );
    assert_eq!(
        authorizer.authorize_command_grant(&k_bob, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
    );
    assert_eq!(
        authorizer.authorize_command_grant(&k_bob, REPO_SHARED, SshGitService::ReceivePack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
    );

    // Live org member removal on Carol immediately revokes access with zero
    // private-repo existence oracle (`NoBindingForKey`).
    admit_org(
        &id_node,
        ALICE,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(3).unwrap()),
            action: OrganisationAction::RemoveMember { principal: CAROL },
        },
        "org-remove-carol",
    );
    assert_eq!(
        authorizer.authorize_command_grant(&k_carol, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );

    // Org account ReadOnly lifecycle refuses Owner writes while keeping reads permitted.
    admit_account(
        &id_node,
        &AccountCommand {
            number: AccountNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
            action: AccountAction::SetReadOnly {
                changed_at: 1_750_000_000,
                reason: "billing pause".to_owned(),
            },
        },
        "org-set-readonly",
    );
    assert_eq!(
        authorizer.authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::ReceivePack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
            requested: DeployKeyScope::Write,
        }))
    );
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::UploadPack)
            .expect("owner fetch still permitted while org ReadOnly")
            .principal(),
        ALICE
    );

    // Restoring org account Active restores Owner writes immediately.
    admit_account(
        &id_node,
        &AccountCommand {
            number: AccountNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(3).unwrap()),
            action: AccountAction::RestoreActive {
                changed_at: 1_750_000_060,
                reason: "resumed".to_owned(),
            },
        },
        "org-restore-active",
    );
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::ReceivePack)
            .expect("owner push permitted after restore")
            .principal(),
        ALICE
    );

    // Deprovisioning Alice immediately refuses SSH access with Revoked.
    let deprov_req = id_node.request_context();
    let receipt = id_node
        .runtime()
        .block_on(id_node.deprovision_principal_in(
            &deprov_req,
            &op_session(ADMIN, "deprov-alice"),
            &DeprovisionPrincipalRequest {
                target_principal: ALICE,
                reason: "offboarded".to_owned(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: Vec::new(),
            },
            AdmissionLimits::default(),
        ))
        .expect("deprovision alice");
    assert!(receipt.receipt.containment_failures.is_empty());
    // Alice was removed from org and her SSH key was revoked; next SSH command fails closed
    // with zero private-repo existence oracle (`NoBindingForKey`).
    assert_eq!(
        authorizer.authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );
    // Attempting to add a fresh SSH key to a deprovisioned principal's account
    // fails closed at admission (`RefusalCode::AgentIdentityRevoked`) and never
    // grants SSH access.
    let k_alice_new = pubkey(0x19);
    let add_err = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_node.request_context(),
            &op_session(ADMIN, "add-key-alice-while-deprovisioned"),
            &AccountCommand {
                number: AccountNumber::try_new(2).unwrap(),
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(3).unwrap()),
                action: AccountAction::AddSshKey {
                    key_id: 2,
                    public_key: k_alice_new,
                    label: "post-deprov-key".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect_err("adding an SSH key to a deprovisioned principal must fail closed");
    assert!(
        matches!(
            add_err,
            fgit_node::NodeReceiveTransportRefusal::Admission(ref err)
                if matches!(
                    err.as_ref(),
                    fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                        fgit_types::RefusalCode::AgentIdentityRevoked
                    )
                )
        ),
        "expected AgentIdentityRevoked when adding SSH key to deprovisioned principal, got {add_err:?}"
    );
    assert_eq!(
        authorizer.authorize_command_grant(&k_alice_new, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );

    drop(authorizer);
    repo_node.shutdown().expect("shutdown repo");
    id_node.shutdown().expect("shutdown identity");
}

#[test]
fn external_numeric_id_org_resolves_by_owner_principal_never_mutable_login() {
    let scratch = TempDir::new("org-ext-id");
    let id_root = scratch.path().join("identity-ext");
    let repo_root = scratch.path().join("repo-ext");

    let id_node = init_serving_node(&id_root, TENANT_A, ID_REPO_A, None);
    let id_cfg = IdentityAuthorityConfig::new(id_root, TENANT_A, ID_REPO_A, GitHashAlgorithm::Sha1);
    let repo_node = init_serving_node(&repo_root, TENANT_A, REPO_SHARED, Some(id_cfg));

    let k_org = pubkey(0x20);
    let k_alice = pubkey(0x21);
    let k_bob = pubkey(0x22);

    // Org account uses ExternalNumericId with mutable login="acme" (must NEVER
    // bind by login alone to an unrelated canonical Organisation slug="acme").
    create_account_with_key(
        &id_node,
        1,
        ORG_ACME,
        AccountKind::Organisation,
        AccountIdentityKey::ExternalNumericId {
            provider: "github".to_owned(),
            external_id: 9001,
            login: "acme".to_owned(),
        },
        k_org,
        "ext-org",
    );
    create_account_with_key(
        &id_node,
        2,
        ALICE,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "alice".to_owned(),
        },
        k_alice,
        "alice",
    );
    create_account_with_key(
        &id_node,
        3,
        BOB,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "bob".to_owned(),
        },
        k_bob,
        "bob",
    );

    // Canonical org #1 has slug="acme" owned ONLY by ALICE (not ORG_ACME).
    admit_org(
        &id_node,
        ADMIN,
        &OrganisationCommand {
            number: OrganisationNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: OrganisationAction::Create {
                slug: "acme".to_owned(),
                display_name: "Unrelated Acme".to_owned(),
                initial_owners: vec![ALICE],
            },
        },
        "org-create-unrelated",
    );
    assign_owner(
        &id_node,
        REPO_SHARED,
        1,
        ORG_ACME,
        "/ext/repo.git",
        "own-ext",
    );

    let authorizer = CanonicalDeployKeyAuthorizer::for_node(&repo_node, None);
    // Refusal case: ALICE is NOT authorized via mutable login="acme".
    assert_eq!(
        authorizer.authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );

    // Permitted twin: canonical org #2 lists ORG_ACME as Owner and BOB as Maintainer.
    let org_two = OrganisationNumber::try_new(2).unwrap();
    admit_org(
        &id_node,
        ADMIN,
        &OrganisationCommand {
            number: org_two,
            expected_version: ExpectedVersion::NewStream,
            action: OrganisationAction::Create {
                slug: "ext-bound".to_owned(),
                display_name: "Externally Bound Org".to_owned(),
                initial_owners: vec![ORG_ACME],
            },
        },
        "org-create-bound",
    );
    admit_org(
        &id_node,
        ORG_ACME,
        &OrganisationCommand {
            number: org_two,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            action: OrganisationAction::AddMember {
                principal: BOB,
                role: OrganisationRole::Maintainer,
            },
        },
        "org-bound-add-bob",
    );
    assert_eq!(
        authorizer
            .authorize_command_grant(&k_bob, REPO_SHARED, SshGitService::ReceivePack)
            .expect("principal-bound org maintainer push")
            .principal(),
        BOB
    );
    // ALICE remains refused.
    assert_eq!(
        authorizer.authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );

    drop(authorizer);
    repo_node.shutdown().expect("shutdown repo");
    id_node.shutdown().expect("shutdown identity");
}

#[test]
fn cross_tenant_identity_authority_refused_in_authorizer_and_route() {
    let scratch = TempDir::new("tenant-isolation");
    let id_a_root = scratch.path().join("id-a");
    let id_b_root = scratch.path().join("id-b");
    let repo_a_root = scratch.path().join("repo-a");
    let repo_b_root = scratch.path().join("repo-b");

    let id_a = init_serving_node(&id_a_root, TENANT_A, ID_REPO_A, None);
    let id_b = init_serving_node(&id_b_root, TENANT_B, ID_REPO_B, None);

    let k_alice = pubkey(0x31);
    let k_eve = pubkey(0x32);

    // Tenant A owns REPO_SHARED under ALICE; Tenant B owns the EXACT SAME
    // RepositoryId (REPO_SHARED) under EVE.
    create_account_with_key(
        &id_a,
        1,
        ALICE,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "alice".to_owned(),
        },
        k_alice,
        "alice-a",
    );
    assign_owner(&id_a, REPO_SHARED, 1, ALICE, "/acme/shared.git", "own-a");

    create_account_with_key(
        &id_b,
        1,
        EVE,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "eve".to_owned(),
        },
        k_eve,
        "eve-b",
    );
    assign_owner(&id_b, REPO_SHARED, 1, EVE, "/beta/shared.git", "own-b");

    let id_cfg_a =
        IdentityAuthorityConfig::new(id_a_root, TENANT_A, ID_REPO_A, GitHashAlgorithm::Sha1);
    let id_cfg_b =
        IdentityAuthorityConfig::new(id_b_root, TENANT_B, ID_REPO_B, GitHashAlgorithm::Sha1);

    // 1. Misconfigured Tenant B repository attached to Tenant A identity authority
    //    MUST fail closed at both SshRepositoryRoute::try_new AND CanonicalDeployKeyAuthorizer!
    let repo_b_bad = init_serving_node(&repo_b_root, TENANT_B, REPO_SHARED, Some(id_cfg_a.clone()));
    let bad_auth = CanonicalDeployKeyAuthorizer::for_node(&repo_b_bad, None);
    assert_eq!(
        bad_auth.authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::AuthorizationSourceUnavailable)
    );
    assert_eq!(
        bad_auth.authorize_command_grant(&k_eve, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::AuthorizationSourceUnavailable)
    );
    let bad_route = SshRepositoryRoute::try_new(
        "beta/shared.git".to_owned(),
        &repo_b_bad,
        Arc::new(bad_auth),
        true,
    );
    assert!(
        matches!(
            bad_route,
            Err(NodeSshRefusal::InvalidRoutes(
                "identity authority tenant mismatch"
            ))
        ),
        "expected tenant mismatch route refusal, got {bad_route:?}"
    );
    repo_b_bad.shutdown().expect("shutdown bad repo b");

    // 2. Also verify `with_identity_authority` fails closed on cross-tenant attachment.
    let repo_b_good = OneNode::open_existing(
        NodeConfig::new(repo_b_root, TENANT_B, REPO_SHARED)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_worker_threads(2)
            .with_identity_authority(id_cfg_b),
    )
    .expect("reopen repo b with matching identity");
    let mut repo_b_good = repo_b_good;
    let gen_b = repo_b_good
        .runtime()
        .block_on(repo_b_good.authenticate_authority_head())
        .expect("auth b")
        .receipt()
        .generation();
    repo_b_good.bring_into_service(gen_b).expect("serve b");

    let bad_attached = CanonicalDeployKeyAuthorizer::for_node(&repo_b_good, None)
        .with_identity_authority(id_cfg_a.clone());
    assert_eq!(
        bad_attached.authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::ReceivePack),
        Err(AuthRefusal::AuthorizationSourceUnavailable)
    );
    drop(bad_attached);

    // 3. Permitted twins: matching tenant identity authorities succeed cleanly
    //    and enforce strict cross-tenant isolation on the exact same RepositoryId.
    let repo_a_good = init_serving_node(&repo_a_root, TENANT_A, REPO_SHARED, Some(id_cfg_a));
    let auth_a = Arc::new(CanonicalDeployKeyAuthorizer::for_node(&repo_a_good, None));
    let auth_b = Arc::new(CanonicalDeployKeyAuthorizer::for_node(&repo_b_good, None));

    assert!(
        SshRepositoryRoute::try_new(
            "acme/shared.git".to_owned(),
            &repo_a_good,
            Arc::clone(&auth_a) as Arc<dyn SshCommandAuthorizer>,
            true,
        )
        .is_ok()
    );
    assert!(
        SshRepositoryRoute::try_new(
            "beta/shared.git".to_owned(),
            &repo_b_good,
            Arc::clone(&auth_b) as Arc<dyn SshCommandAuthorizer>,
            true,
        )
        .is_ok()
    );

    assert_eq!(
        auth_a
            .authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::ReceivePack)
            .expect("tenant A alice push")
            .principal(),
        ALICE
    );
    assert_eq!(
        auth_a.authorize_command_grant(&k_eve, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );

    assert_eq!(
        auth_b
            .authorize_command_grant(&k_eve, REPO_SHARED, SshGitService::ReceivePack)
            .expect("tenant B eve push")
            .principal(),
        EVE
    );
    assert_eq!(
        auth_b.authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );

    drop(auth_a);
    drop(auth_b);
    repo_a_good.shutdown().expect("shutdown repo a");
    repo_b_good.shutdown().expect("shutdown repo b");
    id_a.shutdown().expect("shutdown id a");
    id_b.shutdown().expect("shutdown id b");
}

#[test]
fn deleted_outsider_ssh_key_never_leaks_private_repo_existence_while_member_and_public_refuse_revoked()
 {
    use fgit_crypto::sha256_digest;
    use fgit_forge::event::repository_access::{
        RepositoryAccessAction, RepositoryAccessCommand, RepositoryVisibility,
    };

    let scratch = TempDir::new("deleted-outsider-oracle");
    let id_root = scratch.path().join("identity");
    let priv_root = scratch.path().join("private-repo");
    let pub_root = scratch.path().join("public-repo");

    let public_repo = RepositoryId::from_bytes([0x66; 16]);
    let id_node = init_serving_node(&id_root, TENANT_A, ID_REPO_A, None);
    let id_cfg = IdentityAuthorityConfig::new(id_root, TENANT_A, ID_REPO_A, GitHashAlgorithm::Sha1);
    let priv_node = init_serving_node(&priv_root, TENANT_A, REPO_SHARED, Some(id_cfg.clone()));
    let pub_node = init_serving_node(&pub_root, TENANT_A, public_repo, Some(id_cfg));

    let k_org = pubkey(0x51);
    let k_alice = pubkey(0x52);
    let k_carol = pubkey(0x53);
    let k_dave = pubkey(0x54);
    let k_eve = pubkey(0x55);
    let eve = PrincipalId::from_bytes([0xE5; 16]);

    create_account_with_key(
        &id_node,
        1,
        ORG_ACME,
        AccountKind::Organisation,
        AccountIdentityKey::OperatorHandle {
            handle: "acme".to_owned(),
        },
        k_org,
        "acme-org",
    );
    create_account_with_key(
        &id_node,
        2,
        ALICE,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "alice".to_owned(),
        },
        k_alice,
        "alice",
    );
    create_account_with_key(
        &id_node,
        3,
        CAROL,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "carol".to_owned(),
        },
        k_carol,
        "carol",
    );
    create_account_with_key(
        &id_node,
        4,
        DAVE,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "dave".to_owned(),
        },
        k_dave,
        "dave",
    );

    // Create org acme with Alice (Owner) and Carol (Member); Dave is an outsider.
    let id_req = id_node.request_context();
    let limits = AdmissionLimits::default();
    let org_num = OrganisationNumber::try_new(1).expect("org 1");
    admit_org(
        &id_node,
        ADMIN,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::NewStream,
            action: OrganisationAction::Create {
                slug: "acme".to_owned(),
                display_name: "Acme Corp".to_owned(),
                initial_owners: vec![ADMIN, ALICE],
            },
        },
        "create-acme",
    );
    admit_org(
        &id_node,
        ALICE,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            action: OrganisationAction::AddMember {
                principal: CAROL,
                role: OrganisationRole::Member,
            },
        },
        "add-carol",
    );

    // Assign REPO_SHARED (private by default) and public_repo (explicitly public) to acme.
    assign_owner(
        &id_node,
        REPO_SHARED,
        1,
        ORG_ACME,
        "acme/secret.git",
        "own-priv",
    );
    assign_owner(
        &id_node,
        public_repo,
        1,
        ORG_ACME,
        "acme/public.git",
        "own-pub",
    );
    let (_, pub_vis) = id_node
        .runtime()
        .block_on(id_node.admit_repository_access_durable_in(
            &id_req,
            &op_session(ORG_ACME, "set-pub-vis"),
            &RepositoryAccessCommand {
                repository_id: public_repo,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryAccessAction::SetVisibility {
                    visibility: RepositoryVisibility::Public,
                },
            },
            limits,
        ))
        .expect("set public repo visibility");
    assert!(matches!(pub_vis.outcome, DecisionOutcome::Committed { .. }));

    // Delete outsider Dave's account AND member Carol's account (leaving SSH keys active in account snapshots).
    let now = 1_700_000_000_u64;
    for (acct_num, principal, tag) in [(4_u64, DAVE, "dave"), (3_u64, CAROL, "carol")] {
        let num = AccountNumber::try_new(acct_num).unwrap();
        let (_, close_out) = id_node
            .runtime()
            .block_on(id_node.request_account_close_in(
                &id_req,
                &op_session(principal, &format!("close-{tag}")),
                num,
                now,
                now + 60,
                60,
                format!("close {tag}"),
                limits,
            ))
            .expect("request close");
        assert!(matches!(
            close_out.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let (_, del_out) = id_node
            .runtime()
            .block_on(id_node.commit_account_deletion_in(
                &id_req,
                &op_session(ADMIN, &format!("delete-{tag}")),
                num,
                now + 61,
                sha256_digest(format!("delete {tag}").as_bytes()),
                format!("delete {tag}"),
                limits,
            ))
            .expect("commit delete");
        assert!(matches!(del_out.outcome, DecisionOutcome::Committed { .. }));
    }

    // 1b. Also create outsider Eve with an Active account + active SSH key on
    //     id_node, and deprovision Eve on both priv_node and pub_node (proving
    //     split-authority repo-local deprovisioning never leaks private repo
    //     existence while still refusing public-repo reads with Revoked).
    create_account_with_key(
        &id_node,
        5,
        eve,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "eve".to_owned(),
        },
        k_eve,
        "eve",
    );
    for (repo_node, tag) in [(&priv_node, "priv"), (&pub_node, "pub")] {
        let req = repo_node.request_context();
        let deprov_eve = repo_node
            .runtime()
            .block_on(repo_node.deprovision_principal_in(
                &req,
                &op_session(ADMIN, &format!("deprov-eve-{tag}")),
                &DeprovisionPrincipalRequest {
                    target_principal: eve,
                    reason: format!("repo-local deprovision outsider ({tag})"),
                    http_credentials_files: Vec::new(),
                    ssh_deploy_keys_files: Vec::new(),
                    target_repositories: Vec::new(),
                },
                limits,
            ))
            .expect("deprovision eve on repo node");
        assert!(deprov_eve.receipt.containment_failures.is_empty());
    }

    let priv_auth = CanonicalDeployKeyAuthorizer::for_node(&priv_node, None);
    let pub_auth = CanonicalDeployKeyAuthorizer::for_node(&pub_node, None);

    // 1. Deleted outsider Dave AND deprovisioned live-key outsider Eve on
    //    PRIVATE repo MUST return NoBindingForKey (matching ABSENT_REPO),
    //    never Revoked (which would leak private repo existence!).
    for service in [SshGitService::UploadPack, SshGitService::ReceivePack] {
        for (label, key) in [("deleted Dave", &k_dave), ("deprovisioned Eve", &k_eve)] {
            assert_eq!(
                priv_auth.authorize_command_grant(key, REPO_SHARED, service),
                Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)),
                "{label} on private repo must match absent repo for {service:?}"
            );
            assert_eq!(
                priv_auth.authorize_command_grant(key, ABSENT_REPO, service),
                Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
            );
        }
    }

    // 2. On PUBLIC repo:
    //    - Deleted outsider Dave's SSH key was atomically revoked by
    //      CommitDeletion, and unrelated accounts' revoked keys must return
    //      NoBindingForKey so they never shadow a repo deploy key.
    //    - Deprovisioned live-key outsider Eve (not DenyPrivate on Public repo)
    //      still fails closed with Revoked!
    assert_eq!(
        pub_auth.authorize_command_grant(&k_dave, public_repo, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );
    assert_eq!(
        pub_auth.authorize_command_grant(&k_eve, public_repo, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
    );

    // 3. Deleted org member Carol on PRIVATE repo fails closed with Revoked (never granted read!).
    assert_eq!(
        priv_auth.authorize_command_grant(&k_carol, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
    );

    // 4. Permitted twin: active org owner Alice still succeeds on both read and write!
    assert_eq!(
        priv_auth
            .authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::ReceivePack)
            .expect("active owner alice push")
            .principal(),
        ALICE
    );

    // 5. Repo-local deprovisioning on priv_node (even when identity_node says active) fails closed!
    let priv_req = priv_node.request_context();
    let deprov = priv_node
        .runtime()
        .block_on(priv_node.deprovision_principal_in(
            &priv_req,
            &op_session(ADMIN, "repo-local-deprov-alice"),
            &DeprovisionPrincipalRequest {
                target_principal: ALICE,
                reason: "repo-local emergency revoke".to_owned(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: Vec::new(),
            },
            limits,
        ))
        .expect("repo-local deprovision alice");
    assert!(deprov.receipt.containment_failures.is_empty());
    assert_eq!(
        priv_auth.authorize_command_grant(&k_alice, REPO_SHARED, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
    );

    drop(priv_auth);
    drop(pub_auth);
    priv_node.shutdown().expect("shutdown priv node");
    pub_node.shutdown().expect("shutdown pub node");
    id_node.shutdown().expect("shutdown id node");
}

#[test]
fn canonical_and_fallback_deploy_keys_enforce_principal_account_lifecycle_while_active_owner_and_bot_twins_succeed()
 {
    use std::sync::Arc;

    use fgit_crypto::{VerifyingKey, sha256_digest};
    use fgit_forge::DeployKeyNumber;
    use fgit_forge::event::deploy_key::{
        DEPLOY_KEY_SCOPE_READ, DEPLOY_KEY_SCOPE_WRITE, DeployKeyAction, DeployKeyCommand,
    };
    use fgit_identity::deploy_key::{DeployKeyBinding, DeployKeyRefusal, DeployKeyScope};
    use fgit_ssh::StaticDeployKeyAuthorizer;

    const BOT: PrincipalId = PrincipalId::from_bytes([0xB0; 16]);

    let scratch = TempDir::new("dk-principal-lifecycle");
    let id_root = scratch.path().join("identity");
    let repo_root = scratch.path().join("repo");

    let id_node = init_serving_node(&id_root, TENANT_A, ID_REPO_A, None);
    let id_cfg = IdentityAuthorityConfig::new(id_root, TENANT_A, ID_REPO_A, GitHashAlgorithm::Sha1);
    let repo_node = init_serving_node(&repo_root, TENANT_A, REPO_SHARED, Some(id_cfg));

    let k_org = pubkey(0x61);
    let k_bob_acct = pubkey(0x62);
    let k_bob_canonical_dk = pubkey(0x63);
    let k_bob_fallback_dk = pubkey(0x64);
    let k_bot_canonical_dk = pubkey(0x65);

    create_account_with_key(
        &id_node,
        1,
        ORG_ACME,
        AccountKind::Organisation,
        AccountIdentityKey::OperatorHandle {
            handle: "acme".to_owned(),
        },
        k_org,
        "acme",
    );
    create_account_with_key(
        &id_node,
        2,
        BOB,
        AccountKind::Human,
        AccountIdentityKey::OperatorHandle {
            handle: "bob".to_owned(),
        },
        k_bob_acct,
        "bob",
    );
    assign_owner(
        &id_node,
        REPO_SHARED,
        1,
        ORG_ACME,
        "acme/deploy-keys.git",
        "own-dk-repo",
    );

    // Register two canonical deploy keys on repo_node:
    // #1 bound to BOB (who has a canonical Account on id_node),
    // #2 bound to BOT (standalone CI principal with NO canonical Account).
    let limits = AdmissionLimits::default();
    let repo_req = repo_node.request_context();
    for (num, principal, key, tag) in [
        (1_u64, BOB, k_bob_canonical_dk, "bob-dk"),
        (2_u64, BOT, k_bot_canonical_dk, "bot-dk"),
    ] {
        let (_, out) = repo_node
            .runtime()
            .block_on(repo_node.admit_deploy_key_durable_in(
                &repo_req,
                &op_session(ADMIN, tag),
                &DeployKeyCommand {
                    number: DeployKeyNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: DeployKeyAction::Create {
                        principal,
                        public_key: key,
                        scope_bits: DEPLOY_KEY_SCOPE_READ | DEPLOY_KEY_SCOPE_WRITE,
                        ref_scope_spec: String::new(),
                        label: tag.to_owned(),
                    },
                },
                limits,
            ))
            .expect("register canonical deploy key");
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }
    drop(repo_req);

    // Register a static/file-fallback deploy key also bound to BOB.
    let fallback: Arc<dyn SshCommandAuthorizer> = Arc::new(StaticDeployKeyAuthorizer::new(vec![
        DeployKeyBinding::register(
            REPO_SHARED,
            BOB,
            VerifyingKey::from_bytes(k_bob_fallback_dk),
            &[DeployKeyScope::Read, DeployKeyScope::Write],
        )
        .unwrap(),
    ]));
    let auth = CanonicalDeployKeyAuthorizer::for_node(&repo_node, Some(fallback));

    // 1. Active baseline: BOB canonical DK, BOB fallback DK, and BOT canonical
    //    DK ALL succeed on UploadPack and ReceivePack.
    for (key, expected_principal) in [
        (&k_bob_canonical_dk, BOB),
        (&k_bob_fallback_dk, BOB),
        (&k_bot_canonical_dk, BOT),
    ] {
        for service in [SshGitService::UploadPack, SshGitService::ReceivePack] {
            assert_eq!(
                auth.authorize_command_grant(key, REPO_SHARED, service)
                    .expect("active deploy key must succeed")
                    .principal(),
                expected_principal
            );
        }
    }

    // 2. Transition BOB (account #2) to ReadOnly while ORG_ACME (#1) stays Active:
    //    BOB's canonical and fallback deploy keys MUST refuse ReceivePack with
    //    ScopeNotGranted(Write), permit UploadPack, while BOT twin still pushes!
    let now = 1_700_000_000_u64;
    let bob_acct = AccountNumber::try_new(2).unwrap();
    let id_req = id_node.request_context();
    let (_, ro_out) = id_node
        .runtime()
        .block_on(id_node.set_account_read_only_in(
            &id_req,
            &op_session(ADMIN, "dk-bob-ro"),
            bob_acct,
            now,
            "bob read-only".to_owned(),
            limits,
        ))
        .expect("set bob read-only");
    assert!(matches!(ro_out.outcome, DecisionOutcome::Committed { .. }));

    for key in [&k_bob_canonical_dk, &k_bob_fallback_dk] {
        assert_eq!(
            auth.authorize_command_grant(key, REPO_SHARED, SshGitService::UploadPack)
                .expect("read-only principal deploy key upload-pack")
                .principal(),
            BOB
        );
        assert_eq!(
            auth.authorize_command_grant(key, REPO_SHARED, SshGitService::ReceivePack),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                requested: DeployKeyScope::Write,
            }))
        );
    }
    assert_eq!(
        auth.authorize_command_grant(&k_bot_canonical_dk, REPO_SHARED, SshGitService::ReceivePack)
            .expect("standalone bot deploy key unaffected by bob read-only")
            .principal(),
        BOT
    );

    // 3. Transition BOB (account #2) to Deleted while ORG_ACME (#1) stays Active:
    //    BOTH BOB's canonical and fallback deploy keys MUST refuse UploadPack
    //    AND ReceivePack with Revoked, while BOT twin still succeeds!
    let (_, restore_out) = id_node
        .runtime()
        .block_on(id_node.restore_account_active_in(
            &id_req,
            &op_session(ADMIN, "dk-bob-restore"),
            bob_acct,
            now + 1,
            "restore before close".to_owned(),
            limits,
        ))
        .expect("restore bob");
    assert!(matches!(
        restore_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, close_out) = id_node
        .runtime()
        .block_on(id_node.request_account_close_in(
            &id_req,
            &op_session(BOB, "dk-bob-close"),
            bob_acct,
            now + 2,
            now + 62,
            60,
            "close bob".to_owned(),
            limits,
        ))
        .expect("close bob");
    assert!(matches!(
        close_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, del_out) = id_node
        .runtime()
        .block_on(id_node.commit_account_deletion_in(
            &id_req,
            &op_session(ADMIN, "dk-bob-delete"),
            bob_acct,
            now + 63,
            sha256_digest(b"dk-bob-delete-retention"),
            "delete bob".to_owned(),
            limits,
        ))
        .expect("delete bob");
    assert!(matches!(del_out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);

    for key in [&k_bob_canonical_dk, &k_bob_fallback_dk] {
        for service in [SshGitService::UploadPack, SshGitService::ReceivePack] {
            assert_eq!(
                auth.authorize_command_grant(key, REPO_SHARED, service),
                Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
            );
        }
    }
    assert_eq!(
        auth.authorize_command_grant(&k_bot_canonical_dk, REPO_SHARED, SshGitService::ReceivePack)
            .expect("standalone bot deploy key unaffected by bob deletion")
            .principal(),
        BOT
    );

    drop(auth);
    repo_node.shutdown().expect("shutdown repo node");
    id_node.shutdown().expect("shutdown id node");
}
