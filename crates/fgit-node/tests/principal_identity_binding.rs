#![forbid(unsafe_code)]
//! End-to-end integration tests for canonical principal identity binding
//! (`frankengit-root-doctrine-x2mv.4.13`):
//! 1. Live HTTP canonical token lifecycle (create, rotate, immediate revoke)
//!    and live SSH canonical deploy-key lifecycle (create, rotate, immediate revoke).
//! 2. Protected merge with `require_authenticated_reviewers: true` refusing
//!    operator-asserted approvals (`OperatorAssertion`) and admitting
//!    authenticated approvals (`HttpToken`).
//! 3. RCR evidence naming the principal and authentication kind across write
//!    surfaces (`OperatorAssertion` vs `HttpToken`).
//! 4. Org/team membership changes taking immediate effect for `actor.teams`
//!    ref policies (schema 1.8) and visible at historical authority heads.
//! 5. Reopened node readiness generation (`bring_into_service_at_current_head`).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_admission::evidence::AdmissionAuthentication;
use fgit_admission::merge::native::{NativeMergeIntent, objects::MergeObjectLimits};
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::event::deploy_key::{
    DEPLOY_KEY_SCOPE_READ, DEPLOY_KEY_SCOPE_WRITE, DeployKeyAction, DeployKeyCommand,
};
use fgit_forge::event::organisation::{OrganisationAction, OrganisationCommand};
use fgit_forge::event::principal_token::{PrincipalTokenAction, PrincipalTokenCommand};
use fgit_forge::event::protection::{
    ProtectedBranch, ProtectionCommand, ReviewProtection, compile_ref_policy,
};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::review::{
    CandidateBinding, CandidateReviewCommand, ReviewAuthentication, ReviewCommand, ReviewDecision,
    ReviewSubject,
};
use fgit_forge::event::team::{TeamAction, TeamCommand};
use fgit_forge::{
    AggregateVersion, DeployKeyNumber, ExpectedVersion, OrganisationNumber, PrincipalTokenNumber,
    PullRequestNumber, TeamNumber,
};
use fgit_identity::deploy_key::DeployKeyRefusal;
use fgit_node::{
    CanonicalDeployKeyAuthorizer, GitDaemonServerLimits, LoopbackReceiveSession, NodeConfig,
    OneNode, generate_principal_token,
};
use fgit_pack::{
    CanonicalObjectSource, CanonicalPackObject, PackLimits, PackPlanner, PackWriteError,
    PackWriteProfile, PackWriter,
};
use fgit_ssh::command::SshGitService;
use fgit_ssh::{AuthRefusal, SigningKey, SshCommandAuthorizer};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RefName, RefusalCode,
    RepositoryAuthorityHeadId, RepositoryId, TenantId,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fgit-principal-id-binding-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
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

const TENANT: TenantId = TenantId::from_bytes([0x11; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x22; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x33; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0x44; 16]);
const REVIEWER: PrincipalId = PrincipalId::from_bytes([0x55; 16]);

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn issue_canonical_token(
    node: &OneNode,
    number: u64,
    principal: PrincipalId,
    scopes: &[&str],
    key: &str,
) -> String {
    let req = node.request_context();
    let raw = generate_principal_token();
    let cmd = PrincipalTokenCommand {
        number: PrincipalTokenNumber::try_new(number).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: PrincipalTokenAction::Create {
            principal,
            token_sha256: sha256_digest(raw.as_bytes()),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            ref_scope_spec: String::new(),
            expires_at: None,
            label: format!("test-token-{number}"),
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_principal_token_durable_in(
            &req,
            &op_session(ADMIN, key),
            &cmd,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    raw
}

fn http_token_session(node: &OneNode, raw_token: &str, key: &str) -> LoopbackReceiveSession {
    let req = node.request_context();
    let authenticated = node
        .runtime()
        .block_on(node.authenticate_principal_token_in(&req, raw_token.as_bytes(), 1_700_000_000))
        .unwrap();
    authenticated.receive_session(IdempotencyKey::new(key.as_bytes().to_vec()).unwrap())
}

fn current_head_id(node: &OneNode) -> RepositoryAuthorityHeadId {
    let authenticated = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    fgit_authority::authority_head_identity(&authenticated.body().unwrap()).unwrap()
}

fn init_node(dir: &TempDir) -> OneNode {
    let config = NodeConfig::new(dir.path().join("node"), TENANT, REPO)
        .with_object_format(GitHashAlgorithm::Sha1)
        .with_http_protection_admin();
    let (mut node, _) = OneNode::init(config).unwrap();
    let generation = node.bring_into_service_at_current_head().unwrap();
    assert_eq!(generation, HeadGeneration::FIRST);
    node
}

fn write_loose(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    label: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{label} {}\0", body.len()).as_bytes(), body].concat();
    let length = u16::try_from(raw.len()).unwrap();
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend(length.to_le_bytes());
    zlib.extend((!length).to_le_bytes());
    zlib.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65_521;
        (a, (b + a) % 65_521)
    });
    zlib.extend(((b << 16) | a).to_be_bytes());
    let name = id.to_string();
    let directory = root.join("objects").join(&name[..2]);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join(&name[2..]), zlib).unwrap();
    id
}

fn commit_bytes(tree: GitOid, parents: &[GitOid], message: &str) -> Vec<u8> {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    body.push_str(
        "author Fixture <test@example.invalid> 1750000000 +0000\n\
         committer Fixture <test@example.invalid> 1750000000 +0000\n\n",
    );
    body.push_str(message);
    body.into_bytes()
}

/// Seeds `refs/heads/main` and `refs/heads/topic` (with `topic` fast-forwardable
/// from `main`) via native loose-Git import, returning `(main_oid, topic_oid)`.
fn seed_main_and_topic(dir: &TempDir, node: &OneNode) -> (GitOid, GitOid) {
    let format = GitHashAlgorithm::Sha1;
    let src = dir.path().join("seed-git");
    fs::create_dir_all(src.join("refs/heads")).unwrap();
    fs::write(src.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        src.join("config"),
        "[core]\nrepositoryformatversion = 0\nbare = true\n",
    )
    .unwrap();
    let empty_tree = write_loose(&src, format, GitObjectKind::Tree, "tree", b"");
    let main_oid = write_loose(
        &src,
        format,
        GitObjectKind::Commit,
        "commit",
        &commit_bytes(empty_tree, &[], "base commit\n"),
    );
    let blob = write_loose(
        &src,
        format,
        GitObjectKind::Blob,
        "blob",
        b"topic content\n",
    );
    let tree_body = [b"100644 topic.txt\0".as_slice(), blob.as_bytes()].concat();
    let topic_tree = write_loose(&src, format, GitObjectKind::Tree, "tree", &tree_body);
    let topic_oid = write_loose(
        &src,
        format,
        GitObjectKind::Commit,
        "commit",
        &commit_bytes(topic_tree, &[main_oid], "topic commit\n"),
    );
    fs::write(src.join("refs/heads/main"), format!("{main_oid}\n")).unwrap();
    fs::write(src.join("refs/heads/topic"), format!("{topic_oid}\n")).unwrap();
    let req = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(&req, &src, ADMIN, b"seed-import"))
        .unwrap();
    assert_eq!(imported.commands.len(), 2);
    for cmd in imported.commands {
        assert!(matches!(
            cmd.terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
    }
    (main_oid, topic_oid)
}

struct SingleCommitSource(CanonicalPackObject);
impl CanonicalObjectSource for SingleCommitSource {
    fn load(&self, id: &GitOid) -> Result<CanonicalPackObject, PackWriteError> {
        if *id == self.0.id() {
            Ok(self.0.clone())
        } else {
            Err(PackWriteError::MissingCanonicalObject(*id))
        }
    }
}

fn fast_forward_review_bundle(node: &OneNode, target: GitOid, source: GitOid) -> Vec<u8> {
    let obj = SingleCommitSource(CanonicalPackObject::new(
        source,
        GitObjectKind::Commit,
        node.read_git_object(source).unwrap().payload().to_vec(),
        Vec::new(),
        0,
        0,
    ));
    let limits = PackLimits::default();
    let plan = PackPlanner::new(
        source.algorithm(),
        PackWriteProfile::COMPRESSED_NO_DELTA_V1,
        limits.clone(),
    )
    .plan_selected(&obj, &[source], &mut || true)
    .unwrap();
    let (pack, _) = PackWriter::new(limits).write(&plan, &mut || true).unwrap();
    let mut bytes = format!(
        "# v3 git bundle\n@object-format={}\n-{target} target\n{source} refs/heads/main\n\n",
        source.algorithm().as_str(),
    )
    .into_bytes();
    bytes.extend(pack);
    bytes
}

fn send_http(addr: std::net::SocketAddr, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, response)
}

#[test]
fn canonical_http_token_revocation_and_rotation_take_immediate_effect_and_record_rcr_auth() {
    let dir = TempDir::new().unwrap();
    let node = init_node(&dir);
    let req = node.request_context();

    let raw_t1 = generate_principal_token();
    let raw_t2 = generate_principal_token();
    let raw_t2_rotated = generate_principal_token();

    for (num, raw, key) in [
        (PrincipalTokenNumber::FIRST, &raw_t1, "create-token-1"),
        (
            PrincipalTokenNumber::try_new(2).unwrap(),
            &raw_t2,
            "create-token-2",
        ),
    ] {
        let cmd = PrincipalTokenCommand {
            number: num,
            expected_version: ExpectedVersion::NewStream,
            action: PrincipalTokenAction::Create {
                principal: ADMIN,
                token_sha256: sha256_digest(raw.as_bytes()),
                scopes: vec![
                    "protection-read".to_owned(),
                    "read".to_owned(),
                    "receive".to_owned(),
                ],
                ref_scope_spec: String::new(),
                expires_at: None,
                label: format!("token-{num}"),
            },
        };
        let (_, term) = node
            .runtime()
            .block_on(node.admit_principal_token_durable_in(
                &req,
                &op_session(ADMIN, key),
                &cmd,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }

    // RCR evidence for operator-asserted token creation records OperatorAssertion.
    let evidence = node
        .runtime()
        .block_on(node.read_decision_evidence_at_head_in(&req, None))
        .unwrap();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].principal_id, ADMIN);
    assert_eq!(
        evidence[0].authentication,
        Some(AdmissionAuthentication::OperatorAssertion)
    );

    let route = String::from_utf8(node.git_daemon_repository_path().as_bytes().to_vec()).unwrap();

    let probe = |token: &str| -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let wire = format!(
            "GET {route}/api/v1/protection HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        std::thread::scope(|scope| {
            let client = scope.spawn(move || send_http(addr, &wire));
            node.serve_repository_http_with_canonical_credentials_bounded(
                &listener,
                GitDaemonServerLimits::try_new(1, 1).unwrap(),
                fgit_node::smart_http::server::HttpRepositoryServices::ALL,
                Duration::from_secs(5),
            )
            .unwrap();
            client.join().unwrap().0
        })
    };

    assert_eq!(probe(&raw_t1), 200);
    assert_eq!(probe(&raw_t2), 200);

    // Revoke token 1 -> next request with token 1 returns 401; live twin token 2 returns 200.
    let revoke_t1 = PrincipalTokenCommand {
        number: PrincipalTokenNumber::FIRST,
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: PrincipalTokenAction::Revoke {
            reason: "compromised".to_owned(),
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_principal_token_durable_in(
            &req,
            &op_session(ADMIN, "revoke-token-1"),
            &revoke_t1,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    assert_eq!(probe(&raw_t1), 401);
    assert_eq!(probe(&raw_t2), 200);

    // Rotate token 2 -> old secret returns 401; rotated secret returns 200.
    let rotate_t2 = PrincipalTokenCommand {
        number: PrincipalTokenNumber::try_new(2).unwrap(),
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: PrincipalTokenAction::Rotate {
            new_token_sha256: sha256_digest(raw_t2_rotated.as_bytes()),
            expires_at: None,
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_principal_token_durable_in(
            &req,
            &op_session(ADMIN, "rotate-token-2"),
            &rotate_t2,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    assert_eq!(probe(&raw_t2), 401);
    assert_eq!(probe(&raw_t2_rotated), 200);

    // Readiness-audit generation on reopen matches persisted generation > FIRST.
    let expected_gen = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap()
        .receipt()
        .generation();
    assert!(expected_gen.get() > HeadGeneration::FIRST.get());
    node.shutdown().unwrap();

    let mut reopened = OneNode::open_existing(
        NodeConfig::new(dir.path().join("node"), TENANT, REPO)
            .with_object_format(GitHashAlgorithm::Sha1),
    )
    .unwrap();
    let observed_gen = reopened.bring_into_service_at_current_head().unwrap();
    assert_eq!(observed_gen, expected_gen);
    reopened.shutdown().unwrap();
}

#[test]
fn canonical_ssh_deploy_key_revocation_and_rotation_take_immediate_effect() {
    let dir = TempDir::new().unwrap();
    let node = init_node(&dir);
    let req = node.request_context();

    let k1 = SigningKey::from_bytes(&[0x1a; 32])
        .verifying_key()
        .to_bytes();
    let k2 = SigningKey::from_bytes(&[0x2b; 32])
        .verifying_key()
        .to_bytes();
    let k2_rotated = SigningKey::from_bytes(&[0x3c; 32])
        .verifying_key()
        .to_bytes();

    for (num, pubkey, key) in [
        (DeployKeyNumber::FIRST, k1, "create-dk-1"),
        (DeployKeyNumber::try_new(2).unwrap(), k2, "create-dk-2"),
    ] {
        let cmd = DeployKeyCommand {
            number: num,
            expected_version: ExpectedVersion::NewStream,
            action: DeployKeyAction::Create {
                principal: BOB,
                public_key: pubkey,
                scope_bits: DEPLOY_KEY_SCOPE_READ | DEPLOY_KEY_SCOPE_WRITE,
                ref_scope_spec: String::new(),
                label: format!("deploy-{num}"),
            },
        };
        let (_, term) = node
            .runtime()
            .block_on(node.admit_deploy_key_durable_in(
                &req,
                &op_session(ADMIN, key),
                &cmd,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }

    let authorizer = CanonicalDeployKeyAuthorizer::for_node(&node, None);
    assert_eq!(
        authorizer
            .authorize_command_grant(&k1, REPO, SshGitService::ReceivePack)
            .unwrap()
            .principal(),
        BOB
    );
    assert_eq!(
        authorizer
            .authorize_command_grant(&k2, REPO, SshGitService::UploadPack)
            .unwrap()
            .principal(),
        BOB
    );

    // Revoke k1 -> next SSH authorization refuses k1 as Revoked; k2 remains live.
    let revoke_k1 = DeployKeyCommand {
        number: DeployKeyNumber::FIRST,
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: DeployKeyAction::Revoke {
            reason: "retired".to_owned(),
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_deploy_key_durable_in(
            &req,
            &op_session(ADMIN, "revoke-dk-1"),
            &revoke_k1,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    assert_eq!(
        authorizer.authorize_command_grant(&k1, REPO, SshGitService::ReceivePack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
    );
    assert_eq!(
        authorizer
            .authorize_command_grant(&k2, REPO, SshGitService::ReceivePack)
            .unwrap()
            .principal(),
        BOB
    );

    // Rotate k2 -> old pubkey rejected; rotated pubkey immediately admitted.
    let rotate_k2 = DeployKeyCommand {
        number: DeployKeyNumber::try_new(2).unwrap(),
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: DeployKeyAction::Rotate {
            new_public_key: k2_rotated,
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_deploy_key_durable_in(
            &req,
            &op_session(ADMIN, "rotate-dk-2"),
            &rotate_k2,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    assert_eq!(
        authorizer.authorize_command_grant(&k2, REPO, SshGitService::ReceivePack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );
    assert_eq!(
        authorizer
            .authorize_command_grant(&k2_rotated, REPO, SshGitService::ReceivePack)
            .unwrap()
            .principal(),
        BOB
    );

    drop(authorizer);
    node.shutdown().unwrap();
}

#[test]
fn org_team_membership_governs_ref_policy_and_is_visible_at_historical_heads() {
    let dir = TempDir::new().unwrap();
    let node = init_node(&dir);
    let req = node.request_context();
    let (tip, _) = seed_main_and_topic(&dir, &node);

    let create_org = OrganisationCommand {
        number: OrganisationNumber::FIRST,
        expected_version: ExpectedVersion::NewStream,
        action: OrganisationAction::Create {
            slug: "acme".to_owned(),
            display_name: "Acme Corp".to_owned(),
            initial_owners: vec![ADMIN],
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_organisation_durable_in(
            &req,
            &op_session(ADMIN, "org-create"),
            &create_org,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

    let create_team = TeamCommand {
        number: TeamNumber::FIRST,
        expected_version: ExpectedVersion::NewStream,
        action: TeamAction::Create {
            organisation: OrganisationNumber::FIRST,
            slug: "maintainers".to_owned(),
            display_name: "Maintainers".to_owned(),
            initial_members: Vec::new(),
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_team_durable_in(
            &req,
            &op_session(ADMIN, "team-create"),
            &create_team,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

    let team_policy = compile_ref_policy(
        r#"policy maintainers_only {
          rule allow_team {
            when actor.authentication >= single_factor
                 and actor.teams contains acme/maintainers
            then allow
          }
          default deny "acme/maintainers membership required"
        }"#,
    )
    .unwrap();
    let current_prot = node
        .runtime()
        .block_on(node.read_review_protection_in(&req))
        .unwrap();
    let set_prot = ProtectionCommand {
        expected_version: ExpectedVersion::NewStream,
        expected_epoch: current_prot.policy_epoch,
        protection: ReviewProtection {
            administrators: vec![ADMIN],
            branches: Vec::new(),
            ref_policy: Some(team_policy),
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &req,
            &op_session(ADMIN, "install-team-policy"),
            &set_prot,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

    let bob_token = issue_canonical_token(&node, 1, BOB, &["read", "receive"], "mint-bob-team-tok");
    let head_before_membership = current_head_id(&node);

    let denied = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &req,
            &http_token_session(&node, &bob_token, "bob-branch-before-team"),
            &[RefCommand {
                name: RefName::try_new(b"refs/heads/bob-before").unwrap(),
                expected_old: ExpectedOld::Absent,
                proposed_new: ProposedNew::Update(tip),
                force: false,
            }],
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        denied.commands[0].terminal.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::ProtectedRefTransitionDenied,
            ..
        }
    ));

    // Add BOB to acme/maintainers -> subsequent HTTP-authenticated branch create SUCCEEDS!
    let add_member = TeamCommand {
        number: TeamNumber::FIRST,
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: TeamAction::AddMember { principal: BOB },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_team_durable_in(
            &req,
            &op_session(ADMIN, "team-add-bob"),
            &add_member,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

    let head_with_membership = current_head_id(&node);

    let allowed = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &req,
            &http_token_session(&node, &bob_token, "bob-branch-in-team"),
            &[RefCommand {
                name: RefName::try_new(b"refs/heads/bob-allowed").unwrap(),
                expected_old: ExpectedOld::Absent,
                proposed_new: ProposedNew::Update(tip),
                force: false,
            }],
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        allowed.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let evidence = node
        .runtime()
        .block_on(node.read_decision_evidence_at_head_in(&req, None))
        .unwrap();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].principal_id, BOB);
    assert_eq!(
        evidence[0].authentication,
        Some(AdmissionAuthentication::HttpToken)
    );
    assert_eq!(
        evidence[0].policy_profile,
        Some("reference_team_membership_v1")
    );
    assert_eq!(
        evidence[0].actor_teams,
        Some(vec!["acme/maintainers".to_owned()])
    );

    // Remove BOB from acme/maintainers -> subsequent branch create is REFUSED again.
    let remove_member = TeamCommand {
        number: TeamNumber::FIRST,
        expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
        action: TeamAction::RemoveMember { principal: BOB },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_team_durable_in(
            &req,
            &op_session(ADMIN, "team-remove-bob"),
            &remove_member,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

    let denied_after = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &req,
            &http_token_session(&node, &bob_token, "bob-branch-after-removal"),
            &[RefCommand {
                name: RefName::try_new(b"refs/heads/bob-after").unwrap(),
                expected_old: ExpectedOld::Absent,
                proposed_new: ProposedNew::Update(tip),
                force: false,
            }],
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        denied_after.commands[0].terminal.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::ProtectedRefTransitionDenied,
            ..
        }
    ));

    // Historical heads accurately retain team membership before, during, and after!
    let teams_before = node
        .runtime()
        .block_on(node.read_teams_at_head_in(&req, Some(head_before_membership)))
        .unwrap();
    assert_eq!(teams_before.len(), 1);
    assert!(!teams_before[0].members.contains(&BOB));

    let teams_during = node
        .runtime()
        .block_on(node.read_teams_at_head_in(&req, Some(head_with_membership)))
        .unwrap();
    assert_eq!(teams_during.len(), 1);
    assert!(teams_during[0].members.contains(&BOB));

    let teams_now = node.runtime().block_on(node.read_teams_in(&req)).unwrap();
    assert!(!teams_now[0].members.contains(&BOB));

    node.shutdown().unwrap();
}

#[test]
fn protected_merge_requiring_authenticated_reviewers_refuses_operator_asserted_and_admits_http_token()
 {
    let dir = TempDir::new().unwrap();
    let node = init_node(&dir);
    let req = node.request_context();
    let main_ref = RefName::try_new(b"refs/heads/main").unwrap();
    let topic_ref = RefName::try_new(b"refs/heads/topic").unwrap();
    let (base_oid, topic_oid) = seed_main_and_topic(&dir, &node);
    let bundle = fast_forward_review_bundle(&node, base_oid, topic_oid);

    // Install branch protection on main requiring REVIEWER with require_authenticated_reviewers = true.
    let prot_before = node
        .runtime()
        .block_on(node.read_review_protection_in(&req))
        .unwrap();
    let prot_cmd = ProtectionCommand {
        expected_version: ExpectedVersion::NewStream,
        expected_epoch: prot_before.policy_epoch,
        protection: ReviewProtection {
            administrators: vec![ADMIN],
            ref_policy: None,
            branches: vec![ProtectedBranch {
                name: main_ref.clone(),
                reviewers: vec![REVIEWER],
                required_approvals: 1,
                required_checks: Vec::new(),
                required_candidate_checks: Vec::new(),
                path_reviews: Vec::new(),
                require_merge_queue: false,
                allowed_merge_methods: Default::default(),
                approval_survival: Default::default(),
                require_authenticated_reviewers: true,
            }],
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &req,
            &op_session(ADMIN, "install-auth-reviewers"),
            &prot_cmd,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    let epoch = prot_before.policy_epoch.next().unwrap();

    // Open PR #1 as ADMIN.
    let open_pr = PullRequestCommand {
        number: PullRequestNumber::FIRST,
        expected_version: ExpectedVersion::NewStream,
        action: PullRequestAction::Open,
        data: PullRequestData {
            title: "Add topic.txt".to_owned(),
            body: "Test authenticated reviewer gate".to_owned(),
            source_ref: topic_ref.clone(),
            target_ref: main_ref.clone(),
            source_tip: topic_oid,
            target_tip: base_oid,
        },
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &op_session(ADMIN, "open-pr-1"),
            &open_pr,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

    let subject = ReviewSubject {
        pull_request: PullRequestNumber::FIRST,
        pull_request_version: AggregateVersion::FIRST,
        source_ref: topic_ref.clone(),
        target_ref: main_ref.clone(),
        source_tip: topic_oid,
        target_tip: base_oid,
        policy_epoch: epoch,
    };
    let binding = CandidateBinding {
        merge_base: base_oid,
        commit: topic_oid,
    };

    // Step 1: REVIEWER approves using OperatorAssertion (--trusted-local).
    let op_review = CandidateReviewCommand {
        review: ReviewCommand {
            expected_version: ExpectedVersion::NewStream,
            subject: subject.clone(),
            decision: ReviewDecision::Approve,
            reason: "operator asserted approval".to_owned(),
        },
        candidate: binding,
    };
    let (_, term) = node
        .runtime()
        .block_on(node.admit_candidate_review_durable_in(
            &req,
            &op_session(REVIEWER, "op-review-1"),
            &op_review,
            Some(&bundle),
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

    let page = node
        .runtime()
        .block_on(node.read_reviews_in(
            &req,
            &Default::default(),
            PullRequestNumber::FIRST,
            None,
            10,
            None,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(page.reviews.len(), 1);
    assert_eq!(
        page.reviews[0].event.authentication,
        Some(ReviewAuthentication::OperatorAssertion)
    );

    // Protected fast-forward merge MUST be REFUSED because approval was OperatorAssertion!
    let merge_intent = NativeMergeIntent::fast_forward_only(
        PullRequestNumber::FIRST,
        AggregateVersion::FIRST,
        topic_ref,
        topic_oid,
        main_ref,
        base_oid,
    )
    .unwrap();
    let refused_merge = node
        .runtime()
        .block_on(node.admit_native_merge_durable_in(
            &req,
            &op_session(BOB, "merge-with-op-review"),
            &merge_intent,
            Default::default(),
            MergeObjectLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        refused_merge.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::ProtectedRefTransitionDenied,
            ..
        }
    ));

    // Step 2: REVIEWER supersedes approval using authenticated HttpToken!
    let auth_review = CandidateReviewCommand {
        review: ReviewCommand {
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            subject,
            decision: ReviewDecision::Approve,
            reason: "authenticated token approval".to_owned(),
        },
        candidate: binding,
    };
    let reviewer_token = issue_canonical_token(
        &node,
        1,
        REVIEWER,
        &["read", "reviews-write"],
        "mint-reviewer-tok",
    );
    let (_, term) = node
        .runtime()
        .block_on(node.admit_candidate_review_durable_in(
            &req,
            &http_token_session(&node, &reviewer_token, "http-review-2"),
            &auth_review,
            Some(&bundle),
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

    let page = node
        .runtime()
        .block_on(node.read_reviews_in(
            &req,
            &Default::default(),
            PullRequestNumber::FIRST,
            None,
            10,
            None,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        page.reviews[0].event.authentication,
        Some(ReviewAuthentication::HttpToken)
    );

    // Now the protected fast-forward merge MUST SUCCEED!
    let admitted_merge = node
        .runtime()
        .block_on(node.admit_native_merge_durable_in(
            &req,
            &op_session(BOB, "merge-with-http-review"),
            &merge_intent,
            Default::default(),
            MergeObjectLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        admitted_merge.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Step 3: With ReviewProtection installed (administrators: [ADMIN]), a
    // non-administrator (BOB) is refused from minting tokens or revoking
    // REVIEWER's token, while REVIEWER is permitted to self-revoke their own token.
    let unauthorized_create = PrincipalTokenCommand {
        number: PrincipalTokenNumber::try_new(99).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: PrincipalTokenAction::Create {
            principal: BOB,
            token_sha256: sha256_digest(generate_principal_token().as_bytes()),
            scopes: vec!["protection-write".to_owned()],
            ref_scope_spec: String::new(),
            expires_at: None,
            label: "unprivileged-escalation".to_owned(),
        },
    };
    let (_, denied_create) = node
        .runtime()
        .block_on(node.admit_principal_token_durable_in(
            &req,
            &op_session(BOB, "bob-unauth-create-tok"),
            &unauthorized_create,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        denied_create.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::ProtectedRefTransitionDenied,
            ..
        }
    ));

    let revoke_reviewer_tok = PrincipalTokenCommand {
        number: PrincipalTokenNumber::try_new(1).unwrap(),
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: PrincipalTokenAction::Revoke {
            reason: "self-revoke check".to_owned(),
        },
    };
    let (_, denied_revoke) = node
        .runtime()
        .block_on(node.admit_principal_token_durable_in(
            &req,
            &op_session(BOB, "bob-unauth-revoke-reviewer-tok"),
            &revoke_reviewer_tok,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        denied_revoke.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::ProtectedRefTransitionDenied,
            ..
        }
    ));

    let (_, self_revoke) = node
        .runtime()
        .block_on(node.admit_principal_token_durable_in(
            &req,
            &http_token_session(&node, &reviewer_token, "reviewer-self-revoke-tok"),
            &revoke_reviewer_tok,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        self_revoke.outcome,
        DecisionOutcome::Committed { .. }
    ));
    assert!(matches!(
        node.runtime()
            .block_on(node.authenticate_principal_token_in(
                &req,
                reviewer_token.as_bytes(),
                1_700_000_000,
            )),
        Err(fgit_node::NodeReceiveTransportRefusal::Unauthenticated)
    ));

    node.shutdown().unwrap();
}
