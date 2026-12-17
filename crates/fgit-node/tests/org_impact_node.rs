#![forbid(unsafe_code)]
//! Live `OneNode` integration tests for `fgit_node::org_impact` (`frankengit-9zbb`).
//!
//! Exercises the real production query path end-to-end against real `OneNode`
//! storage (zero caller-asserted manifest/live/auth files, zero placeholder IDs):
//! - Authenticated `RepositoryAuthorityHead`, `RepositoryIncarnationId`,
//!   `RepositoryCommitId` decision root, and `GRAPH-001` retained generations.
//! - Real `FG-060` canonical releases/assets with `v1 -> v2` supersession and
//!   committed `.frankengit/dependencies.json` manifests across SHA-1 and SHA-256.
//! - Canonical organisation membership & repository access + real collaborator
//!   revocation with clean-room byte-for-byte non-interference verification.
//! - Cross-process checkpoint bundle persistence/resume + real invalidations
//!   (revocation, org membership change, `GRAPH-001` retention loss, force-push).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::ReleaseNumber;
use fgit_forge::aggregate::{AccountNumber, AggregateVersion, ExpectedVersion, OrganisationNumber};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::organisation::{OrganisationAction, OrganisationCommand, OrganisationRole};
use fgit_forge::event::release::ReleaseAssetMeta;
use fgit_forge::event::repository_access::{CollaboratorPermission, RepositoryVisibility};
use fgit_node::org_impact::{
    ImpactNodeKey, InvalidationReason, NodeOrgImpactConfig, NodeOrgImpactOutcome,
    NodeOrgImpactQuery, NodeOrgImpactRefusal, OrgImpactExecutionOutcome, OrgImpactRefusal,
    OrgImpactWorkBudget, OrgRepoSpec, execute_org_impact_from_storage,
    resume_org_impact_from_storage,
};
use fgit_node::{
    AttachReleaseAssetInput, BundleRefMapping, CreateReleaseInput, DeprovisionPrincipalRequest,
    LocalGitFetchUpdatePolicy, LoopbackReceiveSession, NodeConfig, OneNode,
    PrincipalDeprovisionRefusal,
};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};

const TENANT: TenantId = TenantId::from_bytes([0x91; 16]);
const IDENTITY_REPO: RepositoryId = RepositoryId::from_bytes([0x92; 16]);
const PRODUCER_REPO: RepositoryId = RepositoryId::from_bytes([0x93; 16]);
const CONSUMER_OLD_REPO: RepositoryId = RepositoryId::from_bytes([0x94; 16]);
const CONSUMER_NEW_REPO: RepositoryId = RepositoryId::from_bytes([0x95; 16]);
const SECRET_REPO: RepositoryId = RepositoryId::from_bytes([0x96; 16]);
const UNRELATED_REPO: RepositoryId = RepositoryId::from_bytes([0x97; 16]);

const OWNER: PrincipalId = PrincipalId::from_bytes([0xa1; 16]);
const ANALYST: PrincipalId = PrincipalId::from_bytes([0xa2; 16]);
const PEER: PrincipalId = PrincipalId::from_bytes([0xa3; 16]);

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-9zbb-node-{label}-{}-{}",
            std::process::id(),
            NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create scratch dir");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).expect("idempotency key"),
    )
}

fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn init_serving_node(storage: PathBuf, repo: RepositoryId, format: GitHashAlgorithm) -> OneNode {
    let config = NodeConfig::new(storage, TENANT, repo)
        .with_object_format(format)
        .with_persistent_graph_ancestry(true)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config).expect("init OneNode");
    node.bring_into_service_at_current_head()
        .expect("bring into service");
    node
}

fn open_serving_node(storage: PathBuf, repo: RepositoryId, format: GitHashAlgorithm) -> OneNode {
    let config = NodeConfig::new(storage, TENANT, repo)
        .with_object_format(format)
        .with_persistent_graph_ancestry(true)
        .with_worker_threads(2);
    let mut node = OneNode::open_existing(config).expect("open OneNode");
    node.bring_into_service_at_current_head()
        .expect("bring into service");
    node
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    header_name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{header_name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk length");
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
    let hex = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&hex[..2])).expect("obj fanout");
    fs::write(
        git_dir.join("objects").join(&hex[..2]).join(&hex[2..]),
        encoded,
    )
    .expect("write loose object");
    id
}

fn write_blob(git_dir: &Path, format: GitHashAlgorithm, content: &[u8]) -> GitOid {
    write_loose_object(git_dir, format, GitObjectKind::Blob, "blob", content)
}

fn write_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    mut entries: Vec<(&'static str, String, GitOid)>,
) -> GitOid {
    entries.sort_by(|l, r| {
        let mut lb = l.1.as_bytes().to_vec();
        if l.0 == "40000" {
            lb.push(b'/');
        }
        let mut rb = r.1.as_bytes().to_vec();
        if r.0 == "40000" {
            rb.push(b'/');
        }
        lb.cmp(&rb)
    });
    let mut body = Vec::new();
    for (mode, name, oid) in entries {
        body.extend_from_slice(mode.as_bytes());
        body.push(b' ');
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &body)
}

fn write_commit(
    git_dir: &Path,
    format: GitHashAlgorithm,
    tree: GitOid,
    parents: &[GitOid],
    message: &str,
    ts: u64,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut body,
        format_args!(
            "author OrgTest <org@frankengit.invalid> {ts} +0000\n\
         committer OrgTest <org@frankengit.invalid> {ts} +0000\n\n{message}\n"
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

fn write_ref(git_dir: &Path, ref_name: &str, oid: GitOid) {
    let path = git_dir.join(ref_name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("ref parent");
    }
    fs::write(path, format!("{oid}\n")).expect("write ref");
}

fn seed_node_from_git_dir(node: &OneNode, git_dir: &Path, key: &[u8]) {
    let res = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            git_dir,
            OWNER,
            key,
        ))
        .expect("import loose git directory");
    assert!(
        res.commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
}

struct LiveOrgFixture {
    scratch: Scratch,
    identity_storage: PathBuf,
    producer_storage: PathBuf,
    consumer_old_storage: PathBuf,
    consumer_new_storage: PathBuf,
    secret_storage: Option<PathBuf>,
    unrelated_storage: PathBuf,
    producer_v1_commit: GitOid,
    producer_v2_commit: GitOid,
    secret_head_commit: Option<GitOid>,
    v1_sha256: [u8; 32],
    v2_sha256: [u8; 32],
}

impl LiveOrgFixture {
    fn build(label: &str, include_secret: bool) -> Self {
        let scratch = Scratch::new(label);
        let root = scratch.0.clone();

        let identity_storage = root.join("identity-node");
        let producer_storage = root.join("producer-node");
        let consumer_old_storage = root.join("consumer-old-node");
        let consumer_new_storage = root.join("consumer-new-node");
        let secret_storage = include_secret.then(|| root.join("secret-node"));
        let unrelated_storage = root.join("unrelated-node");

        // 1. Canonical identity authority: accounts, org #1 (owner + analyst),
        //    repo ownership & visibility + collaborator grant on secret_consumer.
        let id_node = init_serving_node(
            identity_storage.clone(),
            IDENTITY_REPO,
            GitHashAlgorithm::Sha1,
        );
        let req = id_node.request_context();
        let owner_acct = AccountNumber::try_new(1).unwrap();
        let analyst_acct = AccountNumber::try_new(2).unwrap();

        for (num, principal, handle, key) in [
            (owner_acct, OWNER, "org-owner", "acct-owner"),
            (analyst_acct, ANALYST, "org-analyst", "acct-analyst"),
        ] {
            let cmd = AccountCommand {
                number: num,
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: handle.to_owned(),
                    },
                },
            };
            let (_, term) = id_node
                .runtime()
                .block_on(id_node.admit_account_durable_in(
                    &req,
                    &op_session(OWNER, key),
                    &cmd,
                    AdmissionLimits::default(),
                ))
                .expect("create account");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }

        let org_num = OrganisationNumber::try_new(1).unwrap();
        let org_create = OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::NewStream,
            action: OrganisationAction::Create {
                slug: "acme".to_owned(),
                display_name: "Acme Org".to_owned(),
                initial_owners: vec![OWNER],
            },
        };
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.admit_organisation_durable_in(
                &req,
                &op_session(OWNER, "org-create"),
                &org_create,
                AdmissionLimits::default(),
            ))
            .expect("create org");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

        let org_add = OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            action: OrganisationAction::AddMember {
                principal: ANALYST,
                role: OrganisationRole::Member,
            },
        };
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.admit_organisation_durable_in(
                &req,
                &op_session(OWNER, "org-add-analyst"),
                &org_add,
                AdmissionLimits::default(),
            ))
            .expect("add analyst to org");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

        let mut repo_list = vec![
            (PRODUCER_REPO, "acme/producer", RepositoryVisibility::Public),
            (
                CONSUMER_OLD_REPO,
                "acme/consumer-old",
                RepositoryVisibility::Public,
            ),
            (
                CONSUMER_NEW_REPO,
                "acme/consumer-new",
                RepositoryVisibility::Public,
            ),
            (
                UNRELATED_REPO,
                "acme/unrelated",
                RepositoryVisibility::Public,
            ),
        ];
        if include_secret {
            repo_list.push((
                SECRET_REPO,
                "acme/secret-consumer",
                RepositoryVisibility::Private,
            ));
        }

        for (idx, (repo_id, route, visibility)) in repo_list.into_iter().enumerate() {
            let (_, term) = id_node
                .runtime()
                .block_on(id_node.assign_repository_owner_in(
                    &req,
                    &op_session(OWNER, &format!("own-{idx}")),
                    repo_id,
                    owner_acct,
                    route.to_owned(),
                    AdmissionLimits::default(),
                ))
                .expect("assign repo owner");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

            let (_, term) = id_node
                .runtime()
                .block_on(id_node.set_repository_visibility_in(
                    &req,
                    &op_session(OWNER, &format!("vis-{idx}")),
                    repo_id,
                    visibility,
                    None,
                    AdmissionLimits::default(),
                ))
                .expect("set repo visibility");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }

        if include_secret {
            let (_, term) = id_node
                .runtime()
                .block_on(id_node.grant_repository_collaborator_in(
                    &req,
                    &op_session(OWNER, "grant-secret-analyst"),
                    SECRET_REPO,
                    analyst_acct,
                    CollaboratorPermission::Read,
                    None,
                    AdmissionLimits::default(),
                ))
                .expect("grant collaborator on secret repo");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }
        id_node.shutdown().expect("shutdown identity node");

        // 2. Producer repository (SHA-1) with v1 -> v2 commits and canonical
        //    FG-060 releases/assets replacing `libcore.pkg`.
        let v1_bytes = b"libcore-v1-verified-payload\n";
        let v2_bytes = b"libcore-v2-verified-replacement-payload\n";
        let v1_sha256 = sha256_digest(v1_bytes);
        let v2_sha256 = sha256_digest(v2_bytes);

        let prod_git = root.join("src-producer.git");
        init_bare_git_dir(&prod_git, GitHashAlgorithm::Sha1);
        let b1 = write_blob(
            &prod_git,
            GitHashAlgorithm::Sha1,
            b"pub const VER: u32 = 1;\n",
        );
        let t1 = write_tree(
            &prod_git,
            GitHashAlgorithm::Sha1,
            vec![("100644", "lib.rs".to_owned(), b1)],
        );
        let producer_v1_commit = write_commit(
            &prod_git,
            GitHashAlgorithm::Sha1,
            t1,
            &[],
            "release v1",
            100,
        );
        let b2 = write_blob(
            &prod_git,
            GitHashAlgorithm::Sha1,
            b"pub const VER: u32 = 2;\n",
        );
        let t2 = write_tree(
            &prod_git,
            GitHashAlgorithm::Sha1,
            vec![("100644", "lib.rs".to_owned(), b2)],
        );
        let producer_v2_commit = write_commit(
            &prod_git,
            GitHashAlgorithm::Sha1,
            t2,
            &[producer_v1_commit],
            "release v2",
            200,
        );
        write_ref(&prod_git, "refs/heads/main", producer_v2_commit);
        write_ref(&prod_git, "refs/tags/v1", producer_v1_commit);
        write_ref(&prod_git, "refs/tags/v2", producer_v2_commit);

        let prod_node = init_serving_node(
            producer_storage.clone(),
            PRODUCER_REPO,
            GitHashAlgorithm::Sha1,
        );
        seed_node_from_git_dir(&prod_node, &prod_git, b"seed-producer");
        let preq = prod_node.request_context();
        for (rel_num, tag, name, payload, sha) in [
            (
                1_u64,
                "refs/tags/v1",
                "v1.0.0",
                v1_bytes.as_slice(),
                v1_sha256,
            ),
            (
                2_u64,
                "refs/tags/v2",
                "v2.0.0",
                v2_bytes.as_slice(),
                v2_sha256,
            ),
        ] {
            let number = ReleaseNumber::try_new(rel_num).unwrap();
            let (_, snap) = prod_node
                .runtime()
                .block_on(prod_node.create_release_in(
                    &preq,
                    &op_session(OWNER, &format!("rel-create-{rel_num}")),
                    CreateReleaseInput {
                        number,
                        tag_name: RefName::try_new(tag.as_bytes()).unwrap(),
                        name: name.to_owned(),
                        body: format!("release {name}"),
                        draft: false,
                        prerelease: false,
                    },
                    AdmissionLimits::default(),
                ))
                .expect("create release");
            let (_, _) = prod_node
                .runtime()
                .block_on(prod_node.attach_release_asset_bytes_in(
                    &preq,
                    &op_session(OWNER, &format!("rel-asset-{rel_num}")),
                    AttachReleaseAssetInput {
                        number,
                        expected_version: ExpectedVersion::Exactly(snap.version),
                        asset: ReleaseAssetMeta {
                            name: "libcore.pkg".to_owned(),
                            media_type: "application/octet-stream".to_owned(),
                            byte_length: payload.len() as u64,
                            sha256: sha,
                        },
                    },
                    payload,
                    AdmissionLimits::default(),
                ))
                .expect("attach release asset");
        }
        prod_node
            .runtime()
            .block_on(prod_node.build_graph_ancestry_index_in(&preq))
            .expect("build GRAPH-001 on producer");
        prod_node.shutdown().expect("shutdown producer");

        // 3. Consumer-old (SHA-1) pinned to superseded v1 artifact in committed
        //    `.frankengit/dependencies.json`.
        seed_consumer_repo(
            &root,
            "consumer-old",
            consumer_old_storage.clone(),
            CONSUMER_OLD_REPO,
            GitHashAlgorithm::Sha1,
            Some(("consumer-old", PRODUCER_REPO, "libcore.pkg", &v1_sha256)),
        );

        // 4. Consumer-new (SHA-256!) pinned to v2 artifact — proves cross-hash-domain
        //    org graph joining SHA-1 producer -> SHA-256 consumer.
        seed_consumer_repo(
            &root,
            "consumer-new",
            consumer_new_storage.clone(),
            CONSUMER_NEW_REPO,
            GitHashAlgorithm::Sha256,
            Some(("consumer-new", PRODUCER_REPO, "libcore.pkg", &v2_sha256)),
        );

        // 5. Optional private Secret-consumer (SHA-1) pinned to v2 artifact.
        let secret_head_commit = secret_storage.as_ref().map(|storage| {
            seed_consumer_repo(
                &root,
                "secret-consumer",
                storage.clone(),
                SECRET_REPO,
                GitHashAlgorithm::Sha1,
                Some(("secret-consumer", PRODUCER_REPO, "libcore.pkg", &v2_sha256)),
            )
        });

        // 6. Unrelated repo (SHA-1) with no dependencies on producer.
        seed_consumer_repo(
            &root,
            "unrelated",
            unrelated_storage.clone(),
            UNRELATED_REPO,
            GitHashAlgorithm::Sha1,
            None,
        );

        Self {
            scratch,
            identity_storage,
            producer_storage,
            consumer_old_storage,
            consumer_new_storage,
            secret_storage,
            unrelated_storage,
            producer_v1_commit,
            producer_v2_commit,
            secret_head_commit,
            v1_sha256,
            v2_sha256,
        }
    }

    fn config_for(&self, principal: PrincipalId) -> NodeOrgImpactConfig {
        let mut repositories = vec![
            OrgRepoSpec {
                repository_id: PRODUCER_REPO,
                storage_root: self.producer_storage.clone(),
                object_format: GitHashAlgorithm::Sha1,
            },
            OrgRepoSpec {
                repository_id: CONSUMER_OLD_REPO,
                storage_root: self.consumer_old_storage.clone(),
                object_format: GitHashAlgorithm::Sha1,
            },
            OrgRepoSpec {
                repository_id: CONSUMER_NEW_REPO,
                storage_root: self.consumer_new_storage.clone(),
                object_format: GitHashAlgorithm::Sha256,
            },
            OrgRepoSpec {
                repository_id: UNRELATED_REPO,
                storage_root: self.unrelated_storage.clone(),
                object_format: GitHashAlgorithm::Sha1,
            },
        ];
        if let Some(secret_storage) = &self.secret_storage {
            repositories.push(OrgRepoSpec {
                repository_id: SECRET_REPO,
                storage_root: secret_storage.clone(),
                object_format: GitHashAlgorithm::Sha1,
            });
        }
        NodeOrgImpactConfig {
            tenant_id: TENANT,
            identity_storage_root: self.identity_storage.clone(),
            identity_repository_id: IDENTITY_REPO,
            identity_object_format: GitHashAlgorithm::Sha1,
            organisation_number: OrganisationNumber::try_new(1).unwrap(),
            principal,
            repositories,
            require_retained_generation: true,
        }
    }
}

fn seed_consumer_repo(
    root: &Path,
    label: &str,
    storage: PathBuf,
    repo_id: RepositoryId,
    format: GitHashAlgorithm,
    dep: Option<(&str, RepositoryId, &str, &[u8; 32])>,
) -> GitOid {
    let git_dir = root.join(format!("src-{label}.git"));
    init_bare_git_dir(&git_dir, format);
    let readme = write_blob(&git_dir, format, format!("# {label}\n").as_bytes());
    let mut root_entries = vec![("100644", "README.md".to_owned(), readme)];
    if let Some((pkg, upstream_repo, artifact_name, sha)) = dep {
        let manifest_json = format!(
            "{{\"schema_version\":1,\"package\":\"{pkg}\",\"dependencies\":[{{\"kind\":\"artifact\",\"upstream_repo\":\"{upstream_repo}\",\"artifact_name\":\"{artifact_name}\",\"artifact_sha256\":\"{}\"}}]}}\n",
            hex_32(sha)
        );
        let dep_blob = write_blob(&git_dir, format, manifest_json.as_bytes());
        let fg_dir_tree = write_tree(
            &git_dir,
            format,
            vec![("100644", "dependencies.json".to_owned(), dep_blob)],
        );
        root_entries.push(("40000", ".frankengit".to_owned(), fg_dir_tree));
    }
    let root_tree = write_tree(&git_dir, format, root_entries);
    let head = write_commit(
        &git_dir,
        format,
        root_tree,
        &[],
        &format!("init {label}"),
        300,
    );
    write_ref(&git_dir, "refs/heads/main", head);

    let node = init_serving_node(storage, repo_id, format);
    seed_node_from_git_dir(&node, &git_dir, format!("seed-{label}").as_bytes());
    let req = node.request_context();
    node.runtime()
        .block_on(node.build_graph_ancestry_index_in(&req))
        .expect("build GRAPH-001 on consumer");
    node.shutdown().expect("shutdown consumer");
    head
}

#[test]
fn live_onenode_org_impact_binds_real_heads_generations_fg060_releases_and_revocation_non_interference()
 {
    let org = LiveOrgFixture::build("live-main", true);
    let control = LiveOrgFixture::build("live-control", false);
    assert_eq!(org.producer_v1_commit, control.producer_v1_commit);
    assert_eq!(org.producer_v2_commit, control.producer_v2_commit);
    assert_eq!(org.v1_sha256, control.v1_sha256);
    assert_eq!(org.v2_sha256, control.v2_sha256);

    let seed = ImpactNodeKey::SourceCommit {
        repo: PRODUCER_REPO,
        oid: org.producer_v1_commit,
    };
    let query = NodeOrgImpactQuery {
        seed,
        budget: OrgImpactWorkBudget::default(),
        max_edges_per_step: None,
    };

    // 1. Before revocation: analyst sees producer, consumer-old (superseded v1),
    //    consumer-new (SHA-256 on v2), AND private secret-consumer (v2), while
    //    unrelated repo never appears in any path.
    let before = execute_org_impact_from_storage(&org.config_for(ANALYST), &query)
        .expect("query before revocation");
    let NodeOrgImpactOutcome::Completed {
        outcome: OrgImpactExecutionOutcome::Explained(report_before),
        bound_repositories: bound_before,
        ..
    } = before
    else {
        panic!("expected Explained report before revocation");
    };
    assert_eq!(bound_before.len(), 5);
    assert!(bound_before.iter().all(|b| b.retained_generation));
    assert!(
        report_before.ordered_paths.iter().any(|p| p
            .nodes
            .iter()
            .any(|n| n.repository_id() == CONSUMER_OLD_REPO)
            && !p.superseded_artifacts.is_empty()),
        "consumer-old path must annotate superseded v1 artifact"
    );
    assert!(
        report_before.ordered_paths.iter().any(|p| p
            .nodes
            .iter()
            .any(|n| n.repository_id() == CONSUMER_NEW_REPO)),
        "SHA-256 consumer-new must be reached across hash domains"
    );
    assert!(
        report_before
            .ordered_paths
            .iter()
            .any(|p| p.nodes.iter().any(|n| n.repository_id() == SECRET_REPO)),
        "authorized private secret-consumer must be reached before revocation"
    );
    assert!(
        !report_before
            .ordered_paths
            .iter()
            .any(|p| p.nodes.iter().any(|n| n.repository_id() == UNRELATED_REPO)),
        "unrelated repo must not appear in impact paths"
    );

    // 2. Real canonical revocation of analyst's collaborator grant on secret-consumer.
    let id_node = open_serving_node(
        org.identity_storage.clone(),
        IDENTITY_REPO,
        GitHashAlgorithm::Sha1,
    );
    let ireq = id_node.request_context();
    let (_, term) = id_node
        .runtime()
        .block_on(id_node.revoke_repository_collaborator_in(
            &ireq,
            &op_session(OWNER, "revoke-secret-analyst"),
            SECRET_REPO,
            AccountNumber::try_new(2).unwrap(),
            None,
            AdmissionLimits::default(),
        ))
        .expect("revoke collaborator");
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    id_node.shutdown().expect("shutdown identity node");

    // 3. Re-query after real revocation AND compare against clean-room control org
    //    that NEVER contained secret-consumer: paths, ties, omissions, counters,
    //    policy_snapshot, policy_epoch, and witness bytes MUST match identically!
    let after = execute_org_impact_from_storage(&org.config_for(ANALYST), &query)
        .expect("query after revocation");
    let ctrl = execute_org_impact_from_storage(&control.config_for(ANALYST), &query)
        .expect("query on clean-room control org");

    let (
        NodeOrgImpactOutcome::Completed {
            outcome: OrgImpactExecutionOutcome::Explained(report_after),
            ..
        },
        NodeOrgImpactOutcome::Completed {
            outcome: OrgImpactExecutionOutcome::Explained(report_ctrl),
            ..
        },
    ) = (after, ctrl)
    else {
        panic!("expected Explained reports after revocation and on control org");
    };

    assert!(
        !report_after
            .ordered_paths
            .iter()
            .any(|p| p.nodes.iter().any(|n| n.repository_id() == SECRET_REPO)),
        "revoked secret-consumer must vanish completely"
    );
    assert_eq!(
        report_after.ordered_paths.len(),
        report_ctrl.ordered_paths.len()
    );
    assert_eq!(report_after.ties.len(), report_ctrl.ties.len());
    assert_eq!(report_after.omissions, report_ctrl.omissions);
    assert_eq!(report_after.counters, report_ctrl.counters);
    assert_eq!(
        report_after.witness.policy_snapshot,
        report_ctrl.witness.policy_snapshot
    );
    assert_eq!(
        report_after.witness.policy_epoch,
        report_ctrl.witness.policy_epoch
    );
    assert_eq!(
        report_after.witness.witness_bytes,
        report_ctrl.witness.witness_bytes
    );

    // 4. Querying directly for the revoked secret commit must be indistinguishable
    //    from a nonexistent commit (SeedNotDisclosable, 0 visited edges).
    let secret_seed_query = NodeOrgImpactQuery {
        seed: ImpactNodeKey::SourceCommit {
            repo: SECRET_REPO,
            oid: org.secret_head_commit.unwrap(),
        },
        budget: OrgImpactWorkBudget::default(),
        max_edges_per_step: None,
    };
    let secret_res = execute_org_impact_from_storage(&org.config_for(ANALYST), &secret_seed_query)
        .expect("secret seed query");
    let NodeOrgImpactOutcome::Completed {
        outcome:
            OrgImpactExecutionOutcome::SeedNotDisclosable {
                counters: secret_counters,
                witness: secret_witness,
            },
        ..
    } = secret_res
    else {
        panic!("revoked secret seed must return SeedNotDisclosable");
    };
    assert_eq!(secret_counters.visited_edges, 0);
    assert_eq!(secret_witness.bound_repositories.len(), 4);
}

#[test]
fn live_onenode_checkpoint_resume_and_real_invalidations() {
    let org = LiveOrgFixture::build("live-invalidations", true);
    let cfg = org.config_for(ANALYST);
    let seed = ImpactNodeKey::SourceCommit {
        repo: PRODUCER_REPO,
        oid: org.producer_v1_commit,
    };

    // Baseline uninterrupted run.
    let full = execute_org_impact_from_storage(
        &cfg,
        &NodeOrgImpactQuery {
            seed: seed.clone(),
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: None,
        },
    )
    .expect("full run");
    let NodeOrgImpactOutcome::Completed {
        outcome: OrgImpactExecutionOutcome::Explained(full_report),
        ..
    } = full
    else {
        panic!("expected full Explained report");
    };

    // Pause after 2 edge inspections and serialize checkpoint bundle.
    let paused = execute_org_impact_from_storage(
        &cfg,
        &NodeOrgImpactQuery {
            seed,
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: Some(2),
        },
    )
    .expect("paused step");
    let NodeOrgImpactOutcome::Paused { bundle, .. } = paused else {
        panic!("expected Paused checkpoint bundle with max_edges_per_step=2");
    };
    let bundle_bytes = bundle.encode_bytes().expect("encode checkpoint bundle");

    // Tampered checkpoint bundle fails closed.
    let mut tampered = bundle_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(matches!(
        resume_org_impact_from_storage(&cfg, &tampered, 1024),
        Err(NodeOrgImpactRefusal::InvalidCheckpointBundle(_))
    ));

    // Clean resume produces exact same paths/ties/omissions/result_root as uninterrupted run.
    let resumed =
        resume_org_impact_from_storage(&cfg, &bundle_bytes, 1024).expect("clean checkpoint resume");
    let NodeOrgImpactOutcome::Completed {
        outcome: OrgImpactExecutionOutcome::Explained(resumed_report),
        ..
    } = resumed
    else {
        panic!("expected Completed Explained report on clean resume");
    };
    assert_eq!(resumed_report.ordered_paths, full_report.ordered_paths);
    assert_eq!(resumed_report.ties, full_report.ties);
    assert_eq!(resumed_report.omissions, full_report.omissions);
    assert_eq!(
        resumed_report.witness.result_root,
        full_report.witness.result_root
    );
    assert_eq!(resumed_report.counters.steps_executed, 2);

    // Real invalidation 1: delete persistent GRAPH-001 index file -> RetainedGenerationLost.
    let derived_dir = org.producer_storage.join("derived-index-generations");
    let mut removed_graph_files = Vec::new();
    for entry in fs::read_dir(&derived_dir).expect("read derived-index-generations") {
        let path = entry.expect("dir entry").path();
        if path.is_file() {
            let bytes = fs::read(&path).expect("backup graph file");
            fs::remove_file(&path).expect("remove graph file");
            removed_graph_files.push((path, bytes));
        }
    }
    assert!(!removed_graph_files.is_empty());
    let ret_err = resume_org_impact_from_storage(&cfg, &bundle_bytes, 1024).unwrap_err();
    assert!(
        matches!(
            ret_err,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::RetainedGenerationLost {
                    repository_id,
                    ..
                }
            )) if repository_id == PRODUCER_REPO
        ),
        "expected RetainedGenerationLost for producer, got {ret_err:?}"
    );
    // Restore GRAPH-001 index file for subsequent invalidation checks.
    for (path, bytes) in removed_graph_files {
        fs::write(path, bytes).expect("restore graph file");
    }

    // Real invalidation 2: non-fast-forward force-push on producer -> ForcePushDetected.
    {
        let prod_node = open_serving_node(
            org.producer_storage.clone(),
            PRODUCER_REPO,
            GitHashAlgorithm::Sha1,
        );
        let preq = prod_node.request_context();
        let rw_git = org.scratch.0.join("src-producer-rewind.git");
        init_bare_git_dir(&rw_git, GitHashAlgorithm::Sha1);
        let b_alt = write_blob(&rw_git, GitHashAlgorithm::Sha1, b"rewritten history\n");
        let t_alt = write_tree(
            &rw_git,
            GitHashAlgorithm::Sha1,
            vec![("100644", "lib.rs".to_owned(), b_alt)],
        );
        let c_alt = write_commit(
            &rw_git,
            GitHashAlgorithm::Sha1,
            t_alt,
            &[],
            "force-pushed orphan root",
            999,
        );
        write_ref(&rw_git, "refs/heads/main", c_alt);
        let import_res = prod_node
            .runtime()
            .block_on(prod_node.fetch_loose_git_directory_with_policy_durable_in(
                &preq,
                &rw_git,
                OWNER,
                b"force-push-producer",
                &[BundleRefMapping {
                    source: RefName::try_new(b"refs/heads/main").unwrap(),
                    destination: RefName::try_new(b"refs/heads/main").unwrap(),
                    expected_old: Some(org.producer_v2_commit),
                }],
                LocalGitFetchUpdatePolicy::AllowRewrites,
                None,
            ))
            .expect("force-push import on producer");
        assert!(
            import_res
                .commands
                .iter()
                .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
        );
        prod_node
            .shutdown()
            .expect("shutdown producer after force-push");

        let fp_err = resume_org_impact_from_storage(&cfg, &bundle_bytes, 1024).unwrap_err();
        assert!(
            matches!(
                fp_err,
                NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(
                    InvalidationReason::ForcePushDetected {
                        repository_id,
                        ..
                    }
                )) if repository_id == PRODUCER_REPO
            ),
            "expected ForcePushDetected for producer, got {fp_err:?}"
        );
    }

    // Real invalidation 3: organisation membership change (add peer to org #1)
    // -> MembershipChanged (checked before per-repo live checks!).
    {
        let id_node = open_serving_node(
            org.identity_storage.clone(),
            IDENTITY_REPO,
            GitHashAlgorithm::Sha1,
        );
        let ireq = id_node.request_context();
        let org_add_peer = OrganisationCommand {
            number: OrganisationNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
            action: OrganisationAction::AddMember {
                principal: PEER,
                role: OrganisationRole::Member,
            },
        };
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.admit_organisation_durable_in(
                &ireq,
                &op_session(OWNER, "org-add-peer"),
                &org_add_peer,
                AdmissionLimits::default(),
            ))
            .expect("add peer to org");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        id_node.shutdown().expect("shutdown identity node");

        let mem_err = resume_org_impact_from_storage(&cfg, &bundle_bytes, 1024).unwrap_err();
        assert!(
            matches!(
                mem_err,
                NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(
                    InvalidationReason::MembershipChanged { .. }
                ))
            ),
            "expected MembershipChanged, got {mem_err:?}"
        );
    }

    // Real invalidation 4: collaborator revocation -> PolicySnapshotChanged
    // (checked before MembershipChanged!).
    {
        let id_node =
            open_serving_node(org.identity_storage, IDENTITY_REPO, GitHashAlgorithm::Sha1);
        let ireq = id_node.request_context();
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.revoke_repository_collaborator_in(
                &ireq,
                &op_session(OWNER, "revoke-secret-after-cp"),
                SECRET_REPO,
                AccountNumber::try_new(2).unwrap(),
                None,
                AdmissionLimits::default(),
            ))
            .expect("revoke collaborator");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        id_node.shutdown().expect("shutdown identity node");

        let pol_err = resume_org_impact_from_storage(&cfg, &bundle_bytes, 1024).unwrap_err();
        assert!(
            matches!(
                pol_err,
                NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(
                    InvalidationReason::PolicySnapshotChanged { .. }
                ))
            ),
            "expected PolicySnapshotChanged on revocation, got {pol_err:?}"
        );
    }
}

#[test]
fn live_onenode_respects_canonical_head_target_and_blocks_closing_principal() {
    let org = LiveOrgFixture::build("head-target-and-closing-principal", true);

    // Initialize an extra consumer repository whose canonical HEAD is
    // `refs/heads/trunk` while also containing a decoy `refs/heads/main`
    // without `.frankengit/dependencies.json`. `org_impact` MUST resolve
    // `head_target` (`refs/heads/trunk`) rather than hardcoding `main`.
    let trunk_repo = RepositoryId::from_bytes([0x98; 16]);
    let trunk_storage = org.scratch.0.join("fg-trunk-consumer");
    let trunk_ref = RefName::try_new(b"refs/heads/trunk").unwrap();
    let trunk_src = org.scratch.0.join("src-trunk.git");
    init_bare_git_dir(&trunk_src, GitHashAlgorithm::Sha1);

    let main_blob = write_blob(&trunk_src, GitHashAlgorithm::Sha1, b"decoy main\n");
    let main_tree = write_tree(
        &trunk_src,
        GitHashAlgorithm::Sha1,
        vec![("100644", "README.md".to_owned(), main_blob)],
    );
    let decoy_main_commit = write_commit(
        &trunk_src,
        GitHashAlgorithm::Sha1,
        main_tree,
        &[],
        "decoy main without dependencies",
        10,
    );
    write_ref(&trunk_src, "refs/heads/main", decoy_main_commit);

    let dep_json = format!(
        "{{\"schema_version\":1,\"package\":\"trunk-consumer\",\"dependencies\":[{{\"kind\":\"artifact\",\"upstream_repo\":\"{PRODUCER_REPO}\",\"artifact_name\":\"libcore.pkg\",\"artifact_sha256\":\"{}\"}}]}}\n",
        hex_32(&org.v2_sha256),
    );
    let dep_blob = write_blob(&trunk_src, GitHashAlgorithm::Sha1, dep_json.as_bytes());
    let fg_dir_tree = write_tree(
        &trunk_src,
        GitHashAlgorithm::Sha1,
        vec![("100644", "dependencies.json".to_owned(), dep_blob)],
    );
    let trunk_tree = write_tree(
        &trunk_src,
        GitHashAlgorithm::Sha1,
        vec![("40000", ".frankengit".to_owned(), fg_dir_tree)],
    );
    let trunk_commit = write_commit(
        &trunk_src,
        GitHashAlgorithm::Sha1,
        trunk_tree,
        &[],
        "trunk declares libcore v2 dependency",
        20,
    );
    write_ref(&trunk_src, "refs/heads/trunk", trunk_commit);

    {
        let (mut trunk_node, _) = OneNode::init(
            NodeConfig::new(trunk_storage.clone(), TENANT, trunk_repo)
                .with_object_format(GitHashAlgorithm::Sha1)
                .with_initial_branch(trunk_ref)
                .with_persistent_graph_ancestry(true)
                .with_worker_threads(2),
        )
        .expect("create trunk node");
        trunk_node
            .bring_into_service_at_current_head()
            .expect("bring trunk node into service");
        let req = trunk_node.request_context();
        let imp = trunk_node
            .runtime()
            .block_on(trunk_node.import_loose_git_directory_durable_in(
                &req,
                &trunk_src,
                OWNER,
                b"imp-trunk-1",
            ))
            .expect("import trunk repo");
        assert!(
            imp.commands
                .iter()
                .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
        );
        trunk_node
            .runtime()
            .block_on(trunk_node.build_graph_ancestry_index_in(&req))
            .expect("build GRAPH-001 on trunk repo");
        trunk_node.shutdown().expect("shutdown trunk node");
    }

    // Assign trunk_repo to OWNER and make it Public in the canonical identity store.
    {
        let id_node = open_serving_node(
            org.identity_storage.clone(),
            IDENTITY_REPO,
            GitHashAlgorithm::Sha1,
        );
        let ireq = id_node.request_context();
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.assign_repository_owner_in(
                &ireq,
                &op_session(OWNER, "assign-trunk"),
                trunk_repo,
                AccountNumber::try_new(1).unwrap(),
                "/acme/trunk-consumer.git".to_owned(),
                AdmissionLimits::default(),
            ))
            .expect("assign trunk repo");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.set_repository_visibility_in(
                &ireq,
                &op_session(OWNER, "public-trunk"),
                trunk_repo,
                RepositoryVisibility::Public,
                None,
                AdmissionLimits::default(),
            ))
            .expect("set trunk public");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        id_node.shutdown().expect("shutdown identity node");
    }

    let mut cfg = org.config_for(ANALYST);
    cfg.repositories.push(OrgRepoSpec {
        repository_id: trunk_repo,
        storage_root: trunk_storage,
        object_format: GitHashAlgorithm::Sha1,
    });

    let seed_v2 = ImpactNodeKey::SourceCommit {
        repo: PRODUCER_REPO,
        oid: org.producer_v2_commit,
    };

    // 1. Canonical `head_target` (`refs/heads/trunk`) wins over decoy `refs/heads/main`.
    let out = execute_org_impact_from_storage(
        &cfg,
        &NodeOrgImpactQuery {
            seed: seed_v2.clone(),
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: None,
        },
    )
    .expect("query with trunk consumer");
    let NodeOrgImpactOutcome::Completed {
        outcome: OrgImpactExecutionOutcome::Explained(report),
        bound_repositories,
        ..
    } = out
    else {
        panic!("expected Completed Explained report");
    };
    let trunk_binding = bound_repositories
        .iter()
        .find(|b| b.repository_id == trunk_repo)
        .expect("trunk repo must be bound");
    assert_eq!(
        trunk_binding.head_oid, trunk_commit,
        "org_impact must bind canonical head_target (refs/heads/trunk), not decoy refs/heads/main"
    );
    assert!(
        report.ordered_paths.iter().any(|p| p.nodes.iter().any(|n| {
            matches!(
                n,
                ImpactNodeKey::PackageDependency {
                    repo,
                    package_name,
                    ..
                } if *repo == trunk_repo && package_name == "trunk-consumer"
            )
        })),
        "trunk-consumer dependency declared on refs/heads/trunk must be discovered"
    );

    // 2. Capture a paused checkpoint before closing ANALYST's account.
    let paused = execute_org_impact_from_storage(
        &cfg,
        &NodeOrgImpactQuery {
            seed: seed_v2.clone(),
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: Some(1),
        },
    )
    .expect("pause before principal close");
    let NodeOrgImpactOutcome::Paused { bundle, .. } = paused else {
        panic!("expected Paused");
    };
    let cp_bytes = bundle.encode_bytes().expect("encode checkpoint bundle");

    // 3. Transition ANALYST (AccountNumber(2)) to Closing via canonical account close.
    {
        let id_node = open_serving_node(
            org.identity_storage.clone(),
            IDENTITY_REPO,
            GitHashAlgorithm::Sha1,
        );
        let ireq = id_node.request_context();
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.request_account_close_in(
                &ireq,
                &op_session(OWNER, "close-analyst-account"),
                AccountNumber::try_new(2).unwrap(),
                1_797_000_000,
                1_797_086_400,
                86_400,
                "deprovisioning analyst".to_owned(),
                AdmissionLimits::default(),
            ))
            .expect("request analyst account close");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        id_node.shutdown().expect("shutdown identity node");
    }

    // 4. Pre-close checkpoint MUST fail closed with PolicySnapshotChanged.
    let resume_err = resume_org_impact_from_storage(&cfg, &cp_bytes, 1024).unwrap_err();
    assert!(
        matches!(
            resume_err,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::PolicySnapshotChanged { .. }
            ))
        ),
        "expected PolicySnapshotChanged after requesting principal entered Closing, got {resume_err:?}"
    );

    // 5. Fresh query by Closing principal MUST deny all repos fail-closed with zero leaks
    //    (empty authorized snapshot vector refused before any repository inspection).
    let closed_err = execute_org_impact_from_storage(
        &cfg,
        &NodeOrgImpactQuery {
            seed: seed_v2.clone(),
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: None,
        },
    )
    .expect_err("closed principal query must fail closed with EmptySnapshotVector");
    assert!(
        matches!(
            closed_err,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::EmptySnapshotVector)
        ),
        "expected EmptySnapshotVector for Closing principal, got {closed_err:?}"
    );

    // 6. Paired permitted twin: Active OWNER on the exact same live storage still succeeds.
    let mut owner_cfg = org.config_for(OWNER);
    owner_cfg.repositories.push(OrgRepoSpec {
        repository_id: trunk_repo,
        storage_root: cfg
            .repositories
            .iter()
            .find(|r| r.repository_id == trunk_repo)
            .expect("trunk spec")
            .storage_root
            .clone(),
        object_format: GitHashAlgorithm::Sha1,
    });
    let owner_out = execute_org_impact_from_storage(
        &owner_cfg,
        &NodeOrgImpactQuery {
            seed: seed_v2,
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: None,
        },
    )
    .expect("Active OWNER still queries the live org");
    let NodeOrgImpactOutcome::Completed {
        outcome: OrgImpactExecutionOutcome::Explained(_),
        bound_repositories,
        ..
    } = owner_out
    else {
        panic!("expected Completed Explained for Active OWNER");
    };
    assert!(
        bound_repositories
            .iter()
            .any(|b| b.repository_id == trunk_repo && b.head_oid == trunk_commit)
    );
}

#[test]
fn live_onenode_blocks_deprovisioned_principal_including_sole_org_owner() {
    let org = LiveOrgFixture::build("deprov-sole-owner", true);
    let owner_cfg = org.config_for(OWNER);
    let analyst_cfg = org.config_for(ANALYST);
    let seed_v2 = ImpactNodeKey::SourceCommit {
        repo: PRODUCER_REPO,
        oid: org.producer_v2_commit,
    };

    // 1. Permitted twin before deprovisioning: Active sole org OWNER pauses a
    //    live checkpoint and completes a full query cleanly.
    let paused = execute_org_impact_from_storage(
        &owner_cfg,
        &NodeOrgImpactQuery {
            seed: seed_v2.clone(),
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: Some(1),
        },
    )
    .expect("Active OWNER must pause cleanly before deprovisioning");
    let NodeOrgImpactOutcome::Paused { bundle, .. } = paused else {
        panic!("expected Paused for Active OWNER");
    };
    let cp_bytes = bundle.encode_bytes().expect("encode owner checkpoint");

    // 2. Deprovision OWNER via canonical `deprovision_principal_in`. Because
    //    OWNER is the sole organisation owner, `OrganisationAction::RemoveMember`
    //    records a ContainmentFailure leaving OWNER inside `org.members`, while
    //    `PrincipalLifecycle(OWNER)` commits `Deprovisioned` and OWNER's account
    //    remains `AccountLifecycleState::Active`.
    {
        let id_node = open_serving_node(
            org.identity_storage.clone(),
            IDENTITY_REPO,
            GitHashAlgorithm::Sha1,
        );
        let ireq = id_node.request_context();
        let err = id_node
            .runtime()
            .block_on(id_node.deprovision_principal_in(
                &ireq,
                &op_session(OWNER, "deprovision-sole-org-owner"),
                &DeprovisionPrincipalRequest {
                    target_principal: OWNER,
                    reason: "emergency sole-owner offboarding".to_owned(),
                    http_credentials_files: Vec::new(),
                    ssh_deploy_keys_files: Vec::new(),
                    target_repositories: Vec::new(),
                },
                AdmissionLimits::default(),
            ))
            .expect_err("sole org owner deprovision must record ContainmentFailure");
        assert!(
            matches!(err, PrincipalDeprovisionRefusal::ContainmentFailure(_)),
            "expected ContainmentFailure for sole org owner, got {err:?}"
        );
        id_node.shutdown().expect("shutdown identity node");
    }

    // 3. Pre-deprovision checkpoint MUST fail closed with PolicySnapshotChanged.
    let resume_err = resume_org_impact_from_storage(&owner_cfg, &cp_bytes, 1024).unwrap_err();
    assert!(
        matches!(
            resume_err,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::PolicySnapshotChanged { .. }
            ))
        ),
        "expected PolicySnapshotChanged after OWNER deprovisioning, got {resume_err:?}"
    );

    // 4. Fresh org_impact query by deprovisioned OWNER MUST fail closed with
    //    EmptySnapshotVector (zero repo or secret disclosure) even though OWNER
    //    remains in `org.members` and has an `Active` AccountLifecycleState.
    let deprov_err = execute_org_impact_from_storage(
        &owner_cfg,
        &NodeOrgImpactQuery {
            seed: seed_v2.clone(),
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: None,
        },
    )
    .expect_err("deprovisioned sole org owner must fail closed with EmptySnapshotVector");
    assert!(
        matches!(
            deprov_err,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::EmptySnapshotVector)
        ),
        "expected EmptySnapshotVector for deprovisioned OWNER, got {deprov_err:?}"
    );

    // 5. Paired permitted twin: non-deprovisioned active org member ANALYST
    //    still queries the exact same live org storage cleanly.
    let analyst_out = execute_org_impact_from_storage(
        &analyst_cfg,
        &NodeOrgImpactQuery {
            seed: seed_v2.clone(),
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: None,
        },
    )
    .expect("Active ANALYST must still query the live org");
    assert!(matches!(
        analyst_out,
        NodeOrgImpactOutcome::Completed {
            outcome: OrgImpactExecutionOutcome::Explained(_),
            ..
        }
    ));

    // 6. After membership-only reactivation, OWNER regains fresh query access
    //    while the pre-deprovisioning checkpoint STILL fails closed because the
    //    lifecycle stream version advanced.
    {
        let id_node =
            open_serving_node(org.identity_storage, IDENTITY_REPO, GitHashAlgorithm::Sha1);
        let ireq = id_node.request_context();
        id_node
            .runtime()
            .block_on(id_node.reactivate_principal_in(
                &ireq,
                &op_session(OWNER, "reactivate-sole-org-owner"),
                OWNER,
                "owner restored after incident".to_owned(),
                AdmissionLimits::default(),
            ))
            .expect("reactivate OWNER");
        id_node.shutdown().expect("shutdown identity node");
    }
    let replay_after_reactivate =
        resume_org_impact_from_storage(&owner_cfg, &cp_bytes, 1024).unwrap_err();
    assert!(
        matches!(
            replay_after_reactivate,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::PolicySnapshotChanged { .. }
            ))
        ),
        "pre-deprovision checkpoint must remain invalidated after reactivation, got {replay_after_reactivate:?}"
    );
    let restored_out = execute_org_impact_from_storage(
        &owner_cfg,
        &NodeOrgImpactQuery {
            seed: seed_v2,
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: None,
        },
    )
    .expect("reactivated OWNER must be able to run a fresh org_impact query");
    assert!(matches!(
        restored_out,
        NodeOrgImpactOutcome::Completed {
            outcome: OrgImpactExecutionOutcome::Explained(_),
            ..
        }
    ));
}

struct OrgOwnedPrivateFixture {
    _scratch: Scratch,
    identity_storage: PathBuf,
    producer_storage: PathBuf,
    consumer_storage: PathBuf,
    rival_unopened_storage: Option<PathBuf>,
    producer_commit: GitOid,
}

impl OrgOwnedPrivateFixture {
    fn build(label: &str, include_rival: bool) -> Self {
        const ORG_ACME: PrincipalId = PrincipalId::from_bytes([0xb1; 16]);
        const ORG_RIVAL: PrincipalId = PrincipalId::from_bytes([0xb2; 16]);

        let scratch = Scratch::new(label);
        let root = scratch.0.clone();
        let identity_storage = root.join("identity-node");
        let producer_storage = root.join("producer-node");
        let consumer_storage = root.join("consumer-node");
        let rival_unopened_storage = include_rival.then(|| root.join("must-never-open-rival"));

        let id_node = init_serving_node(
            identity_storage.clone(),
            IDENTITY_REPO,
            GitHashAlgorithm::Sha1,
        );
        let req = id_node.request_context();
        let owner_acct = AccountNumber::try_new(1).unwrap();
        let analyst_acct = AccountNumber::try_new(2).unwrap();
        let org_acme_acct = AccountNumber::try_new(3).unwrap();
        let org_rival_acct = AccountNumber::try_new(4).unwrap();
        let peer_acct = AccountNumber::try_new(5).unwrap();

        let mut accounts = vec![
            (
                owner_acct,
                OWNER,
                AccountKind::Human,
                "org-owner",
                "acct-owner",
            ),
            (
                analyst_acct,
                ANALYST,
                AccountKind::Human,
                "org-analyst",
                "acct-analyst",
            ),
            (
                org_acme_acct,
                ORG_ACME,
                AccountKind::Organisation,
                "acme",
                "acct-org-acme",
            ),
        ];
        if include_rival {
            accounts.push((
                org_rival_acct,
                ORG_RIVAL,
                AccountKind::Organisation,
                "rival",
                "acct-org-rival",
            ));
            accounts.push((
                peer_acct,
                PEER,
                AccountKind::Human,
                "rival-owner",
                "acct-rival-owner",
            ));
        }

        for (number, principal, kind, handle, key) in accounts {
            let cmd = AccountCommand {
                number,
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal,
                    kind,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: handle.to_owned(),
                    },
                },
            };
            let (_, term) = id_node
                .runtime()
                .block_on(id_node.admit_account_durable_in(
                    &req,
                    &op_session(OWNER, key),
                    &cmd,
                    AdmissionLimits::default(),
                ))
                .expect("create account");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }

        let acme_org = OrganisationNumber::try_new(1).unwrap();
        for (cmd, key) in [
            (
                OrganisationCommand {
                    number: acme_org,
                    expected_version: ExpectedVersion::NewStream,
                    action: OrganisationAction::Create {
                        slug: "acme".to_owned(),
                        display_name: "Acme Org".to_owned(),
                        initial_owners: vec![OWNER],
                    },
                },
                "org-acme-create",
            ),
            (
                OrganisationCommand {
                    number: acme_org,
                    expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    action: OrganisationAction::AddMember {
                        principal: ANALYST,
                        role: OrganisationRole::Member,
                    },
                },
                "org-acme-add-analyst",
            ),
        ] {
            let (_, term) = id_node
                .runtime()
                .block_on(id_node.admit_organisation_durable_in(
                    &req,
                    &op_session(OWNER, key),
                    &cmd,
                    AdmissionLimits::default(),
                ))
                .expect("admit acme org command");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }

        if include_rival {
            let rival_org = OrganisationNumber::try_new(2).unwrap();
            let (_, term) = id_node
                .runtime()
                .block_on(id_node.admit_organisation_durable_in(
                    &req,
                    &op_session(OWNER, "org-rival-create"),
                    &OrganisationCommand {
                        number: rival_org,
                        expected_version: ExpectedVersion::NewStream,
                        action: OrganisationAction::Create {
                            slug: "rival".to_owned(),
                            display_name: "Rival Org".to_owned(),
                            initial_owners: vec![PEER],
                        },
                    },
                    AdmissionLimits::default(),
                ))
                .expect("create rival org");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }

        // Assign private repos to AccountKind::Organisation accounts with ZERO
        // individual collaborator grants.
        let mut owned_repos = vec![
            (
                PRODUCER_REPO,
                org_acme_acct,
                ORG_ACME,
                "acme/private-producer",
            ),
            (
                CONSUMER_OLD_REPO,
                org_acme_acct,
                ORG_ACME,
                "acme/private-consumer",
            ),
        ];
        if include_rival {
            owned_repos.push((
                SECRET_REPO,
                org_rival_acct,
                ORG_RIVAL,
                "rival/private-secret",
            ));
        }
        for (idx, (repo_id, owner_account, owner_principal, route)) in
            owned_repos.into_iter().enumerate()
        {
            let (_, term) = id_node
                .runtime()
                .block_on(id_node.assign_repository_owner_in(
                    &req,
                    &op_session(OWNER, &format!("org-own-{idx}")),
                    repo_id,
                    owner_account,
                    route.to_owned(),
                    AdmissionLimits::default(),
                ))
                .expect("assign org repo owner");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
            let (_, term) = id_node
                .runtime()
                .block_on(id_node.set_repository_visibility_in(
                    &req,
                    &op_session(owner_principal, &format!("org-vis-{idx}")),
                    repo_id,
                    RepositoryVisibility::Private,
                    None,
                    AdmissionLimits::default(),
                ))
                .expect("set org repo private");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }
        id_node.shutdown().expect("shutdown identity node");

        let payload = b"org-private-libcore-v1\n";
        let payload_sha = sha256_digest(payload);
        let prod_git = root.join("src-org-producer.git");
        init_bare_git_dir(&prod_git, GitHashAlgorithm::Sha1);
        let blob = write_blob(
            &prod_git,
            GitHashAlgorithm::Sha1,
            b"pub const V: u32 = 1;\n",
        );
        let tree = write_tree(
            &prod_git,
            GitHashAlgorithm::Sha1,
            vec![("100644", "lib.rs".to_owned(), blob)],
        );
        let producer_commit =
            write_commit(&prod_git, GitHashAlgorithm::Sha1, tree, &[], "init v1", 100);
        write_ref(&prod_git, "refs/heads/main", producer_commit);
        write_ref(&prod_git, "refs/tags/v1", producer_commit);

        let prod_node = init_serving_node(
            producer_storage.clone(),
            PRODUCER_REPO,
            GitHashAlgorithm::Sha1,
        );
        seed_node_from_git_dir(&prod_node, &prod_git, b"seed-org-producer");
        let preq = prod_node.request_context();
        let rel_num = ReleaseNumber::try_new(1).unwrap();
        let (_, snap) = prod_node
            .runtime()
            .block_on(prod_node.create_release_in(
                &preq,
                &op_session(OWNER, "org-rel-create-1"),
                CreateReleaseInput {
                    number: rel_num,
                    tag_name: RefName::try_new(b"refs/tags/v1").unwrap(),
                    name: "v1.0.0".to_owned(),
                    body: "org private release".to_owned(),
                    draft: false,
                    prerelease: false,
                },
                AdmissionLimits::default(),
            ))
            .expect("create release");
        let (_, _) = prod_node
            .runtime()
            .block_on(prod_node.attach_release_asset_bytes_in(
                &preq,
                &op_session(OWNER, "org-rel-asset-1"),
                AttachReleaseAssetInput {
                    number: rel_num,
                    expected_version: ExpectedVersion::Exactly(snap.version),
                    asset: ReleaseAssetMeta {
                        name: "libcore.pkg".to_owned(),
                        media_type: "application/octet-stream".to_owned(),
                        byte_length: payload.len() as u64,
                        sha256: payload_sha,
                    },
                },
                payload,
                AdmissionLimits::default(),
            ))
            .expect("attach release asset");
        prod_node
            .runtime()
            .block_on(prod_node.build_graph_ancestry_index_in(&preq))
            .expect("build GRAPH-001 on producer");
        prod_node.shutdown().expect("shutdown producer");

        seed_consumer_repo(
            &root,
            "org-private-consumer",
            consumer_storage.clone(),
            CONSUMER_OLD_REPO,
            GitHashAlgorithm::Sha1,
            Some(("org-consumer", PRODUCER_REPO, "libcore.pkg", &payload_sha)),
        );

        Self {
            _scratch: scratch,
            identity_storage,
            producer_storage,
            consumer_storage,
            rival_unopened_storage,
            producer_commit,
        }
    }

    fn config_for(&self, principal: PrincipalId) -> NodeOrgImpactConfig {
        let mut repositories = vec![
            OrgRepoSpec {
                repository_id: PRODUCER_REPO,
                storage_root: self.producer_storage.clone(),
                object_format: GitHashAlgorithm::Sha1,
            },
            OrgRepoSpec {
                repository_id: CONSUMER_OLD_REPO,
                storage_root: self.consumer_storage.clone(),
                object_format: GitHashAlgorithm::Sha1,
            },
        ];
        if let Some(rival_storage) = &self.rival_unopened_storage {
            repositories.push(OrgRepoSpec {
                repository_id: SECRET_REPO,
                storage_root: rival_storage.clone(),
                object_format: GitHashAlgorithm::Sha1,
            });
        }
        NodeOrgImpactConfig {
            tenant_id: TENANT,
            identity_storage_root: self.identity_storage.clone(),
            identity_repository_id: IDENTITY_REPO,
            identity_object_format: GitHashAlgorithm::Sha1,
            organisation_number: OrganisationNumber::try_new(1).unwrap(),
            principal,
            repositories,
            require_retained_generation: true,
        }
    }
}

#[test]
fn live_onenode_org_owned_private_repos_zero_oracle_and_membership_invalidation() {
    let main_org = OrgOwnedPrivateFixture::build("org-owned-main", true);
    let ctrl_org = OrgOwnedPrivateFixture::build("org-owned-ctrl", false);
    assert_eq!(main_org.producer_commit, ctrl_org.producer_commit);

    let seed = ImpactNodeKey::SourceCommit {
        repo: PRODUCER_REPO,
        oid: main_org.producer_commit,
    };
    let query = NodeOrgImpactQuery {
        seed: seed.clone(),
        budget: OrgImpactWorkBudget::default(),
        max_edges_per_step: None,
    };

    // 1. Permitted twin: active OrganisationRole::Member (ANALYST) with ZERO
    //    individual collaborator entries reads both private org-owned repos and
    //    NEVER opens the rival org's private repo; output matches clean-room
    //    control byte-for-byte (zero-oracle non-interference).
    let analyst_cfg = main_org.config_for(ANALYST);
    let main_out = execute_org_impact_from_storage(&analyst_cfg, &query)
        .expect("org member must read org-owned private repos without collaborator grants");
    let ctrl_out = execute_org_impact_from_storage(&ctrl_org.config_for(ANALYST), &query)
        .expect("clean-room control query");
    let (
        NodeOrgImpactOutcome::Completed {
            outcome: OrgImpactExecutionOutcome::Explained(report_main),
            bound_repositories: bound_main,
            ..
        },
        NodeOrgImpactOutcome::Completed {
            outcome: OrgImpactExecutionOutcome::Explained(report_ctrl),
            ..
        },
    ) = (main_out, ctrl_out)
    else {
        panic!("expected Explained reports for org-owned private query and control");
    };
    assert_eq!(bound_main.len(), 2);
    assert!(
        report_main.ordered_paths.iter().any(|p| p
            .nodes
            .iter()
            .any(|n| n.repository_id() == CONSUMER_OLD_REPO)),
        "org member must discover impact path into private org-owned consumer"
    );
    assert_eq!(
        report_main.ordered_paths.len(),
        report_ctrl.ordered_paths.len()
    );
    assert_eq!(report_main.ties.len(), report_ctrl.ties.len());
    assert_eq!(report_main.omissions, report_ctrl.omissions);
    assert_eq!(report_main.counters, report_ctrl.counters);
    assert_eq!(
        report_main.witness.policy_snapshot,
        report_ctrl.witness.policy_snapshot
    );
    assert_eq!(
        report_main.witness.policy_epoch,
        report_ctrl.witness.policy_epoch
    );
    assert_eq!(
        report_main.witness.witness_bytes,
        report_ctrl.witness.witness_bytes
    );

    // 2. Direct query seeded on rival org's private repo returns SeedNotDisclosable
    //    with 0 visited edges and never opens the rival repo's storage root.
    let rival_seed_out = execute_org_impact_from_storage(
        &analyst_cfg,
        &NodeOrgImpactQuery {
            seed: ImpactNodeKey::SourceCommit {
                repo: SECRET_REPO,
                oid: main_org.producer_commit,
            },
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: None,
        },
    )
    .expect("rival org seed query");
    let NodeOrgImpactOutcome::Completed {
        outcome:
            OrgImpactExecutionOutcome::SeedNotDisclosable {
                counters: rival_counters,
                witness: rival_witness,
            },
        ..
    } = rival_seed_out
    else {
        panic!("rival org private repo seed must return SeedNotDisclosable");
    };
    assert_eq!(rival_counters.visited_edges, 0);
    assert_eq!(rival_witness.bound_repositories.len(), 2);

    // 3. Pause mid-query as ANALYST, then remove ANALYST from owning org #1:
    //    resume MUST fail closed with PolicySnapshotChanged and fresh query MUST
    //    fail closed with EmptySnapshotVector.
    let paused_analyst = execute_org_impact_from_storage(
        &analyst_cfg,
        &NodeOrgImpactQuery {
            seed: seed.clone(),
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: Some(1),
        },
    )
    .expect("pause analyst org query");
    let NodeOrgImpactOutcome::Paused {
        bundle: analyst_bundle,
        ..
    } = paused_analyst
    else {
        panic!("expected Paused for analyst org query");
    };
    let analyst_cp = analyst_bundle.encode_bytes().expect("encode analyst cp");

    {
        let id_node = open_serving_node(
            main_org.identity_storage.clone(),
            IDENTITY_REPO,
            GitHashAlgorithm::Sha1,
        );
        let ireq = id_node.request_context();
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.admit_organisation_durable_in(
                &ireq,
                &op_session(OWNER, "org-acme-remove-analyst"),
                &OrganisationCommand {
                    number: OrganisationNumber::try_new(1).unwrap(),
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(2).unwrap(),
                    ),
                    action: OrganisationAction::RemoveMember { principal: ANALYST },
                },
                AdmissionLimits::default(),
            ))
            .expect("remove analyst from acme org");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        id_node.shutdown().expect("shutdown identity node");
    }

    let removed_resume =
        resume_org_impact_from_storage(&analyst_cfg, &analyst_cp, 1024).unwrap_err();
    assert!(
        matches!(
            removed_resume,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::PolicySnapshotChanged { .. }
            ))
        ),
        "expected PolicySnapshotChanged after removing analyst from owning org, got {removed_resume:?}"
    );
    let removed_fresh = execute_org_impact_from_storage(&analyst_cfg, &query).unwrap_err();
    assert!(
        matches!(
            removed_fresh,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::EmptySnapshotVector)
        ),
        "expected EmptySnapshotVector after removing analyst from owning org, got {removed_fresh:?}"
    );

    // 4. Permitted twin for OWNER, then close the owning AccountKind::Organisation
    //    account (#3) while OWNER's human account (#1) remains Active: resume
    //    and fresh queries MUST both fail closed immediately.
    let owner_cfg = main_org.config_for(OWNER);
    let paused_owner = execute_org_impact_from_storage(
        &owner_cfg,
        &NodeOrgImpactQuery {
            seed,
            budget: OrgImpactWorkBudget::default(),
            max_edges_per_step: Some(1),
        },
    )
    .expect("owner must read active org-owned private repos");
    let NodeOrgImpactOutcome::Paused {
        bundle: owner_bundle,
        ..
    } = paused_owner
    else {
        panic!("expected Paused for owner org query");
    };
    let owner_cp = owner_bundle.encode_bytes().expect("encode owner cp");

    {
        let id_node = open_serving_node(
            main_org.identity_storage,
            IDENTITY_REPO,
            GitHashAlgorithm::Sha1,
        );
        let ireq = id_node.request_context();
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.request_account_close_in(
                &ireq,
                &op_session(OWNER, "close-acme-org-account"),
                AccountNumber::try_new(3).unwrap(),
                1_797_000_000,
                1_797_086_400,
                86_400,
                "closing org account".to_owned(),
                AdmissionLimits::default(),
            ))
            .expect("close org account");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        id_node.shutdown().expect("shutdown identity node");
    }

    let closed_resume = resume_org_impact_from_storage(&owner_cfg, &owner_cp, 1024).unwrap_err();
    assert!(
        matches!(
            closed_resume,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(
                InvalidationReason::PolicySnapshotChanged { .. }
            ))
        ),
        "expected PolicySnapshotChanged after closing owning org account, got {closed_resume:?}"
    );
    let closed_fresh = execute_org_impact_from_storage(&owner_cfg, &query).unwrap_err();
    assert!(
        matches!(
            closed_fresh,
            NodeOrgImpactRefusal::Engine(OrgImpactRefusal::EmptySnapshotVector)
        ),
        "expected EmptySnapshotVector after closing owning org account, got {closed_fresh:?}"
    );
}
