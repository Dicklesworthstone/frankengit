use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::sha256_digest;
use fgit_node::smart_http::server::HttpRepositoryServices;
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{GitHashAlgorithm, PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};

use super::SupervisorLogRecord;
use super::files::{
    ActiveListenerDispatch, CredentialGrantRow, ensure_private_dir, render_catalog,
    render_credentials_v1, render_dispatch_table_json, write_private_file_atomic,
};
use super::placement::{
    AccountSpec, IsolationClass, MAX_ROUTES_PER_LISTENER, OsResourceLimits, PlacementRefusal,
    RepositoryRouteSpec, SupervisorSpec, parse_services, rebuild_spec_from_roots,
};
use super::runtime::{parse_drained_line, parse_listening_address};

static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let id = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fgit-supervisor-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        ensure_private_dir(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id_bytes(seed: u64) -> [u8; 16] {
    let mut out = [0_u8; 16];
    out[..8].copy_from_slice(&seed.to_be_bytes());
    out[8..].copy_from_slice(&(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1).to_be_bytes());
    out
}

fn sample_repo(account: &str, name: &str, seed: u64) -> RepositoryRouteSpec {
    RepositoryRouteSpec {
        route: format!("/{account}/{name}.git"),
        storage_root: PathBuf::from(format!("/srv/fgit/{account}/{name}/storage")),
        tenant_id: TenantId::from_bytes(id_bytes(seed)),
        repository_id: RepositoryId::from_bytes(id_bytes(seed + 10_000)),
        incarnation_id: RepositoryIncarnationId::from_bytes(id_bytes(seed + 20_000)),
        credentials_file: PathBuf::from(format!("/srv/fgit/{account}/{name}/credentials")),
        services: parse_services("receive,issues,outcomes").unwrap(),
        required_lfs_root: None,
    }
}

#[test]
fn placement_packs_shared_pools_and_isolates_dedicated_accounts_deterministically() {
    let mut accounts = BTreeMap::new();
    // 2 dedicated accounts
    accounts.insert(
        "alpha".to_owned(),
        AccountSpec {
            account_id: "alpha".to_owned(),
            isolation: IsolationClass::Dedicated,
            max_in_flight: 8,
            preferred_port: 0,
            limits: OsResourceLimits {
                memory_bytes: Some(512 * 1024 * 1024),
                max_open_files: Some(1024),
                max_processes: Some(64),
            },
            repositories: vec![
                sample_repo("alpha", "core", 1),
                sample_repo("alpha", "web", 2),
            ],
        },
    );
    accounts.insert(
        "beta".to_owned(),
        AccountSpec {
            account_id: "beta".to_owned(),
            isolation: IsolationClass::Dedicated,
            max_in_flight: 4,
            preferred_port: 0,
            limits: OsResourceLimits::default(),
            repositories: vec![sample_repo("beta", "api", 3)],
        },
    );
    // 198 shared accounts (200 total accounts on one host!) -> 4 shared pools at 64 routes/pool
    for idx in 0..198_u64 {
        let acct = format!("shared-{idx:03}");
        accounts.insert(
            acct.clone(),
            AccountSpec {
                account_id: acct.clone(),
                isolation: IsolationClass::SharedPool,
                max_in_flight: 4,
                preferred_port: 0,
                limits: OsResourceLimits::default(),
                repositories: vec![sample_repo(&acct, "repo", 100 + idx)],
            },
        );
    }

    let spec = SupervisorSpec {
        max_routes_per_shared_listener: MAX_ROUTES_PER_LISTENER,
        accounts,
    };
    let rendered = spec.render_text();
    let reparsed = SupervisorSpec::parse_text(&rendered).unwrap();
    assert_eq!(reparsed, spec);

    let plan = reparsed
        .plan(OsResourceLimits {
            memory_bytes: None,
            max_open_files: Some(2048),
            max_processes: Some(128),
        })
        .unwrap();

    // 2 dedicated + ceil(198 / 64) = 4 shared pools = 6 listeners total
    assert_eq!(plan.listeners.len(), 6);
    assert_eq!(plan.route_listener.len(), 201);
    assert_eq!(plan.listeners["acct-alpha"].accounts, vec!["alpha"]);
    assert_eq!(
        plan.listeners["acct-alpha"].limits.max_open_files,
        Some(1024)
    );
    assert_eq!(
        plan.listeners["acct-beta"].limits.max_open_files,
        Some(2048)
    );
    for listener in plan.listeners.values() {
        assert!(!listener.routes.is_empty());
        assert!(listener.routes.len() <= MAX_ROUTES_PER_LISTENER);
        let catalog = render_catalog(listener).unwrap();
        assert!(catalog.starts_with("frankengit-http-repositories-v1\n"));
    }
}

#[test]
fn placement_refusals_are_typed_and_paired_with_accepted_twins() {
    let base_repo = sample_repo("acme", "app", 1);
    let make_spec = |repo: RepositoryRouteSpec| SupervisorSpec {
        max_routes_per_shared_listener: 64,
        accounts: BTreeMap::from([(
            "acme".to_owned(),
            AccountSpec {
                account_id: "acme".to_owned(),
                isolation: IsolationClass::Dedicated,
                max_in_flight: 4,
                preferred_port: 0,
                limits: OsResourceLimits::default(),
                repositories: vec![repo],
            },
        )]),
    };

    // Accepted twin
    let valid = make_spec(base_repo.clone());
    assert!(valid.validate().is_ok());

    // Wrong owner prefix in route -> InvalidRoute
    let mut wrong_owner = base_repo.clone();
    wrong_owner.route = "/other/app.git".to_owned();
    assert!(matches!(
        make_spec(wrong_owner).validate(),
        Err(PlacementRefusal::InvalidRoute { .. })
    ));

    // Duplicate route -> DuplicateRoute
    let mut dup_route = valid.clone();
    let mut second = sample_repo("acme", "app", 2);
    second.route = base_repo.route.clone();
    dup_route
        .accounts
        .get_mut("acme")
        .unwrap()
        .repositories
        .push(second);
    assert!(matches!(
        dup_route.validate(),
        Err(PlacementRefusal::DuplicateRoute { .. })
    ));

    // Duplicate canonical identity -> DuplicateRepositoryIdentity
    let mut dup_id = valid.clone();
    let mut second_id = base_repo.clone();
    second_id.route = "/acme/other.git".to_owned();
    second_id.storage_root = PathBuf::from("/srv/fgit/acme/other/storage");
    dup_id
        .accounts
        .get_mut("acme")
        .unwrap()
        .repositories
        .push(second_id);
    assert!(matches!(
        dup_id.validate(),
        Err(PlacementRefusal::DuplicateRepositoryIdentity { .. })
    ));

    // Parent/child storage root overlap -> StorageRootOverlap
    let mut overlap = valid.clone();
    let mut nested = sample_repo("acme", "nested", 3);
    nested.storage_root = PathBuf::from("/srv/fgit/acme/app/storage/child");
    overlap
        .accounts
        .get_mut("acme")
        .unwrap()
        .repositories
        .push(nested);
    assert!(matches!(
        overlap.validate(),
        Err(PlacementRefusal::StorageRootOverlap { .. })
    ));

    // Unsafe resource limit floor -> InvalidResourceLimit
    let bad_limit = OsResourceLimits {
        memory_bytes: Some(1024),
        max_open_files: None,
        max_processes: None,
    };
    assert!(matches!(
        bad_limit.validate(),
        Err(PlacementRefusal::InvalidResourceLimit { .. })
    ));

    // Immutable name enforcement: adding a repo succeeds, renaming an existing repo fails!
    let mut added = valid.clone();
    added
        .accounts
        .get_mut("acme")
        .unwrap()
        .repositories
        .push(sample_repo("acme", "docs", 4));
    assert!(valid.validate_transition(&added).is_ok());

    let mut renamed = valid.clone();
    renamed.accounts.get_mut("acme").unwrap().repositories[0].route =
        "/acme/renamed.git".to_owned();
    assert!(matches!(
        valid.validate_transition(&renamed),
        Err(PlacementRefusal::RouteRenameUnsupported { .. })
    ));
}

#[test]
fn atomic_private_file_writes_enforce_0600_refuse_symlinks_and_render_dispatch() {
    let scratch = ScratchDir::new("atomic");
    let target = scratch.path().join("catalog.txt");
    write_private_file_atomic(&target, b"v1\n").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"v1\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Atomic replacement preserves 0600 and replaces cleanly.
    write_private_file_atomic(&target, b"v2\n").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"v2\n");

    // Symlink target is refused (paired with regular file accepted above).
    #[cfg(unix)]
    {
        let link = scratch.path().join("symlink.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_private_file_atomic(&link, b"evil\n").is_err());
    }

    // Credentials v1 rendering: valid hash accepted, malformed hash refused.
    let tenant = TenantId::from_bytes(id_bytes(1));
    let repo = RepositoryId::from_bytes(id_bytes(2));
    let inc = RepositoryIncarnationId::from_bytes(id_bytes(3));
    let token_hash: String = sha256_digest(b"secret-token")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let ok_creds = render_credentials_v1(
        tenant,
        repo,
        inc,
        &[CredentialGrantRow {
            token_sha256_hex: token_hash,
            principal_id: PrincipalId::from_bytes(id_bytes(4)),
            scopes: "read,receive,outcomes-read".to_owned(),
        }],
    )
    .unwrap();
    assert!(ok_creds.starts_with("frankengit-http-credentials-v1 "));
    assert!(
        render_credentials_v1(
            tenant,
            repo,
            inc,
            &[CredentialGrantRow {
                token_sha256_hex: "not-hex".to_owned(),
                principal_id: PrincipalId::from_bytes(id_bytes(4)),
                scopes: "read".to_owned(),
            }],
        )
        .is_err()
    );

    // Dispatch table explicitly marks hint-only authority.
    let mut active = BTreeMap::new();
    active.insert(
        "acct-alpha".to_owned(),
        ActiveListenerDispatch {
            listener_id: "acct-alpha".to_owned(),
            isolation: "dedicated",
            bind_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41234),
            pid: 9999,
            generation: 2,
            accounts: vec!["alpha".to_owned()],
            routes: vec!["/alpha/core.git".to_owned()],
            catalog_path: target,
        },
    );
    let json = render_dispatch_table_json(2, &active);
    assert!(json.contains("\"schema\":\"frankengit.hosted-dispatch.v1\""));
    assert!(json.contains("\"authority\":\"hint_only\""));
    assert!(json.contains(
        "\"/alpha/core.git\":{\"listener_id\":\"acct-alpha\",\"url\":\"http://127.0.0.1:41234\"}"
    ));
}

#[test]
fn rebuild_from_canonical_roots_authenticates_real_incarnations() {
    let scratch = ScratchDir::new("rebuild");
    let repo_dir = scratch.path().join("acme").join("widgets");
    let storage = repo_dir.join("storage");
    ensure_private_dir(&storage).unwrap();

    let tenant = TenantId::from_bytes(id_bytes(77));
    let repo = RepositoryId::from_bytes(id_bytes(88));
    let (node, _) = OneNode::init(
        NodeConfig::new(storage.clone(), tenant, repo).with_object_format(GitHashAlgorithm::Sha1),
    )
    .unwrap();
    let real_incarnation = node.repository_incarnation_id();
    node.shutdown().unwrap();

    // Even if credentials header had a stale incarnation placeholder, rebuild reads the real
    // canonical incarnation from OneNode!
    let creds_path = repo_dir.join("credentials");
    let stale_inc = RepositoryIncarnationId::from_bytes(id_bytes(999));
    let creds = render_credentials_v1(tenant, repo, stale_inc, &[]).unwrap();
    write_private_file_atomic(&creds_path, creds.as_bytes()).unwrap();

    let rebuilt = rebuild_spec_from_roots(
        scratch.path(),
        IsolationClass::Dedicated,
        HttpRepositoryServices::NONE
            .with_receive(true)
            .with_outcomes(true),
        4,
    )
    .unwrap();

    let acct = rebuilt.accounts.get("acme").unwrap();
    assert_eq!(acct.repositories.len(), 1);
    assert_eq!(acct.repositories[0].route, "/acme/widgets.git");
    assert_eq!(acct.repositories[0].incarnation_id, real_incarnation);
}

#[test]
fn ndjson_log_and_serve_http_parsers_preserve_every_required_field() {
    let rec = SupervisorLogRecord::info("alpha", "acct-alpha", 43210, 2, "listener_started");
    let line = rec.to_ndjson();
    for field in [
        "\"sha\":",
        "\"account_id\":\"alpha\"",
        "\"listener_id\":\"acct-alpha\"",
        "\"port\":43210",
        "\"routes\":2",
        "\"event\":\"listener_started\"",
        "\"in_flight\":0",
        "\"rss_bytes\":0",
        "\"drain_ms\":0",
        "\"p50_ms\":0",
        "\"p99_ms\":0",
        "\"failed_requests\":0",
        "\"outcome\":\"ok\"",
        "\"refusal_cause\":null",
    ] {
        assert!(line.contains(field), "missing {field} in {line}");
    }

    let listen_line = "{\"type\":\"smart_http_listening\",\"schema_version\":1,\"address\":\"127.0.0.1:45678\",\"routing\":\"explicit-v1\",\"repositories\":2,\"credential_mode\":\"reloadable\",\"lifetime\":\"continuous\"}";
    assert_eq!(
        parse_listening_address(listen_line),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45678))
    );
    let drain_line = "{\"type\":\"smart_http_drained\",\"schema_version\":1,\"accepted\":12,\"completed_transports\":11,\"refused_transports\":1}";
    assert_eq!(parse_drained_line(drain_line), Some((12, 11, 1)));
}

#[test]
fn fresh_eyes_regressions_shard_collision_pool_merge_whitespace_creds_and_symlinks() {
    // 1. Dedicated shard IDs never collide with an account literally named "<foo>-s1".
    let mut accounts = BTreeMap::new();
    let mut foo_repos = Vec::new();
    for i in 0..65_u64 {
        foo_repos.push(sample_repo("foo", &format!("r{i:02}"), 1_000 + i));
    }
    accounts.insert(
        "foo".to_owned(),
        AccountSpec {
            account_id: "foo".to_owned(),
            isolation: IsolationClass::Dedicated,
            max_in_flight: 4,
            preferred_port: 0,
            limits: OsResourceLimits::default(),
            repositories: foo_repos,
        },
    );
    accounts.insert(
        "foo-s1".to_owned(),
        AccountSpec {
            account_id: "foo-s1".to_owned(),
            isolation: IsolationClass::Dedicated,
            max_in_flight: 4,
            preferred_port: 0,
            limits: OsResourceLimits::default(),
            repositories: vec![sample_repo("foo-s1", "only", 2_000)],
        },
    );
    let shard_spec = SupervisorSpec {
        max_routes_per_shared_listener: MAX_ROUTES_PER_LISTENER,
        accounts,
    };
    let shard_plan = shard_spec.plan(OsResourceLimits::default()).unwrap();
    assert_eq!(shard_plan.listeners.len(), 3);
    assert!(shard_plan.listeners.contains_key("acct-foo"));
    assert!(shard_plan.listeners.contains_key("shard-1-foo"));
    assert!(shard_plan.listeners.contains_key("acct-foo-s1"));
    assert_eq!(shard_plan.route_listener.len(), 66);

    // 2. Shared pools honor max_in_flight < 4 AND merge OsResourceLimits across accounts.
    let mut pool_accounts = BTreeMap::new();
    pool_accounts.insert(
        "pool-a".to_owned(),
        AccountSpec {
            account_id: "pool-a".to_owned(),
            isolation: IsolationClass::SharedPool,
            max_in_flight: 2,
            preferred_port: 0,
            limits: OsResourceLimits {
                memory_bytes: Some(256 * 1024 * 1024),
                max_open_files: Some(512),
                max_processes: None,
            },
            repositories: vec![sample_repo("pool-a", "one", 3_001)],
        },
    );
    pool_accounts.insert(
        "pool-b".to_owned(),
        AccountSpec {
            account_id: "pool-b".to_owned(),
            isolation: IsolationClass::SharedPool,
            max_in_flight: 1,
            preferred_port: 0,
            limits: OsResourceLimits {
                memory_bytes: Some(512 * 1024 * 1024),
                max_open_files: Some(256),
                max_processes: Some(64),
            },
            repositories: vec![sample_repo("pool-b", "two", 3_002)],
        },
    );
    let pool_spec = SupervisorSpec {
        max_routes_per_shared_listener: MAX_ROUTES_PER_LISTENER,
        accounts: pool_accounts,
    };
    let pool_plan = pool_spec.plan(OsResourceLimits::default()).unwrap();
    let pool0 = &pool_plan.listeners["pool-0"];
    assert_eq!(pool0.max_in_flight, 2);
    assert_eq!(pool0.limits.memory_bytes, Some(512 * 1024 * 1024));
    assert_eq!(pool0.limits.max_open_files, Some(512));
    assert_eq!(pool0.limits.max_processes, Some(64));

    // 3. Paths containing whitespace are rejected by validate() and render_catalog().
    let mut bad_ws_repo = sample_repo("acme", "app", 4_001);
    bad_ws_repo.storage_root = PathBuf::from("/srv/fgit/has space/storage");
    let bad_ws_spec = SupervisorSpec {
        max_routes_per_shared_listener: MAX_ROUTES_PER_LISTENER,
        accounts: BTreeMap::from([(
            "acme".to_owned(),
            AccountSpec {
                account_id: "acme".to_owned(),
                isolation: IsolationClass::Dedicated,
                max_in_flight: 2,
                preferred_port: 0,
                limits: OsResourceLimits::default(),
                repositories: vec![bad_ws_repo],
            },
        )]),
    };
    assert!(matches!(
        bad_ws_spec.validate(),
        Err(PlacementRefusal::InvalidSpec { .. })
    ));

    // 4. render_credentials_v1 rejects duplicate token hashes and > 256 grants.
    let tenant = TenantId::from_bytes(id_bytes(11));
    let repo = RepositoryId::from_bytes(id_bytes(12));
    let inc = RepositoryIncarnationId::from_bytes(id_bytes(13));
    let h1: String = sha256_digest(b"tok-1")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let dup_row = CredentialGrantRow {
        token_sha256_hex: h1,
        principal_id: PrincipalId::from_bytes(id_bytes(14)),
        scopes: "read".to_owned(),
    };
    assert!(matches!(
        render_credentials_v1(tenant, repo, inc, &[dup_row.clone(), dup_row]),
        Err(PlacementRefusal::InvalidSpec { .. })
    ));
    let too_many: Vec<CredentialGrantRow> = (0..257_u32)
        .map(|n| CredentialGrantRow {
            token_sha256_hex: sha256_digest(&n.to_be_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            principal_id: PrincipalId::from_bytes(id_bytes(15)),
            scopes: "read".to_owned(),
        })
        .collect();
    assert!(matches!(
        render_credentials_v1(tenant, repo, inc, &too_many),
        Err(PlacementRefusal::CapacityExceeded { .. })
    ));

    // 5. rebuild_spec_from_roots refuses symlinked storage roots.
    #[cfg(unix)]
    {
        let scratch = ScratchDir::new("rebuild-symlink");
        let real_storage = scratch.path().join("outside");
        ensure_private_dir(&real_storage).unwrap();
        let repo_dir = scratch.path().join("acme").join("linked");
        ensure_private_dir(&repo_dir).unwrap();
        std::os::unix::fs::symlink(&real_storage, repo_dir.join("storage")).unwrap();
        let creds = render_credentials_v1(tenant, repo, inc, &[]).unwrap();
        write_private_file_atomic(&repo_dir.join("credentials"), creds.as_bytes()).unwrap();
        assert!(matches!(
            rebuild_spec_from_roots(
                scratch.path(),
                IsolationClass::Dedicated,
                HttpRepositoryServices::default(),
                2,
            ),
            Err(PlacementRefusal::CanonicalDiscoveryFailed { .. })
        ));
    }
}

#[test]
fn supervisor_run_config_parses_validates_and_renders_residency_flags() {
    let base = |extra: &[&str]| -> Vec<String> {
        let mut args = vec![
            "--spec".to_owned(),
            "/tmp/spec.txt".to_owned(),
            "--state-dir".to_owned(),
            "/tmp/state".to_owned(),
            "--dispatch-file".to_owned(),
            "/tmp/dispatch.json".to_owned(),
            "--stop-file".to_owned(),
            "/tmp/stop".to_owned(),
            "--fg-bin".to_owned(),
            "/usr/bin/true".to_owned(),
        ];
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        args
    };

    // Opt-in default: omitted residency flags keep residency disabled.
    let default_cfg = super::parse_run_config(&base(&[])).expect("default config parses");
    assert_eq!(default_cfg.residency, None);

    // Explicit bounded residency flags parse and forward exact serve-http flags.
    let explicit_cfg = super::parse_run_config(&base(&[
        "--route-idle-timeout-secs",
        "12",
        "--max-resident-routes",
        "4",
        "--max-concurrent-opens",
        "2",
    ]))
    .expect("explicit residency config parses");
    let policy = explicit_cfg.residency.expect("residency policy enabled");
    assert_eq!(
        policy.route_idle_timeout,
        std::time::Duration::from_secs(12)
    );
    assert_eq!(policy.max_resident_routes, 4);
    assert_eq!(policy.max_concurrent_opens, 2);
    assert_eq!(
        super::runtime::residency_cli_args(policy),
        [
            "--route-idle-timeout-secs",
            "12",
            "--max-resident-routes",
            "4",
            "--max-concurrent-opens",
            "2",
        ]
    );

    // Partial flag fills documented bounded defaults.
    let partial_cfg = super::parse_run_config(&base(&["--route-idle-timeout-secs", "45"]))
        .expect("partial residency flag parses");
    let partial = partial_cfg.residency.expect("residency enabled");
    assert_eq!(
        partial.route_idle_timeout,
        std::time::Duration::from_secs(45)
    );
    assert_eq!(partial.max_resident_routes, 16);
    assert_eq!(partial.max_concurrent_opens, 4);

    // Out-of-bounds and duplicate residency flags refuse cleanly.
    for bad in [
        &["--route-idle-timeout-secs", "0"][..],
        &["--route-idle-timeout-secs", "86401"][..],
        &["--max-resident-routes", "0"][..],
        &["--max-resident-routes", "65"][..],
        &["--max-concurrent-opens", "0"][..],
        &["--max-concurrent-opens", "17"][..],
        &[
            "--route-idle-timeout-secs",
            "10",
            "--route-idle-timeout-secs",
            "20",
        ][..],
    ] {
        assert!(
            super::parse_run_config(&base(bad)).is_err(),
            "expected residency flag rejection for {bad:?}"
        );
    }
}

#[test]
fn supervisor_spec_reader_enforces_size_bound_and_refuses_symlinks() {
    let scratch = ScratchDir::new("bounded-spec-read");
    let ok_path = scratch.path().join("placement.spec");
    fs::write(&ok_path, "frankengit-supervisor-spec-v1\n").unwrap();
    assert_eq!(
        super::runtime::read_bounded_spec_file(&ok_path).unwrap(),
        "frankengit-supervisor-spec-v1\n"
    );

    let oversized = scratch.path().join("huge.spec");
    fs::write(&oversized, vec![b'x'; super::placement::MAX_SPEC_BYTES + 1]).unwrap();
    assert!(super::runtime::read_bounded_spec_file(&oversized).is_err());

    #[cfg(unix)]
    {
        let link = scratch.path().join("link.spec");
        std::os::unix::fs::symlink(&ok_path, &link).unwrap();
        assert!(super::runtime::read_bounded_spec_file(&link).is_err());
    }
}
