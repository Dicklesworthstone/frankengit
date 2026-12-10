use super::*;

#[test]
fn route_paths_are_literal_qualified_names() {
    for path in ["/team/repo.git", "/a/b", "/Team-2/.repo_3", "/team/repo"] {
        HttpRepositoryRoute::validate_path(path).unwrap();
        assert_eq!(repository_path(path), Some(path));
    }
    for path in [
        "",
        "/",
        "//",
        "team/repo",
        "/repo.git",
        "//team/repo.git",
        "/team//repo.git",
        "/team/repo.git/",
        "/team/nested/repo.git",
        "/./repo",
        "/team/..",
        "/-team/repo",
        "/team/-repo",
        "/team/repo name",
        "/team/repo;name",
        "/team/repo\\name",
        "/team/répô",
        "/team/%72epo",
        "/team/repo?query",
        "/team/repo#fragment",
        "/team/repo\n",
    ] {
        assert!(
            HttpRepositoryRoute::validate_path(path).is_err(),
            "{path:?}"
        );
    }
    let maximum = format!("/a/{}", "b".repeat(509));
    HttpRepositoryRoute::validate_path(&maximum).unwrap();
    assert!(HttpRepositoryRoute::validate_path(&(maximum + "b")).is_err());
}

#[test]
fn selection_keeps_component_boundaries_and_retry_routes_in_the_same_repository() {
    for suffix in [
        "",
        "?key=value",
        "/info/refs?service=git-upload-pack",
        "/git-receive-pack",
        "/.fgit-receive/0123456789abcdef/info/refs?service=git-receive-pack",
        "/.fgit-receive/0123456789abcdef/git-receive-pack",
        "/api/v1/issues/1/open",
        "/api/v1/source/tree",
        "/ui/",
        "/info/lfs/objects/batch",
    ] {
        let request = format!("/team/repo.git{suffix}");
        assert_eq!(repository_path(&request), Some("/team/repo.git"));
    }
    // Prefixes, case and suffix variants are distinct lookup keys, never
    // aliases. Endpoint validation remains with the selected native adapter.
    for request in [
        "/team/repo.git-extra/info/refs",
        "/Team/repo.git/info/refs",
        "/team/repo/info/refs",
        "/team/repository.git/info/refs",
    ] {
        assert_ne!(repository_path(request), Some("/team/repo.git"));
    }
    for request in [
        "http://localhost/team/repo.git/info/refs",
        "/team",
        "/team/",
        "/team//repo.git",
        "//team/repo.git/info/refs",
        "/team%2frepo.git/info/refs",
        "/team/%72epo.git/info/refs",
        "/./repo.git/info/refs",
        "/team/../repo.git/info/refs",
        "*",
        "/team?repo.git/info/refs",
    ] {
        assert_eq!(repository_path(request), None, "{request}");
    }
}

#[test]
fn catalog_diff_tracks_adds_removes_unchanged_and_incarnation_replacements() {
    let t1 = TenantId::from_bytes([0x11; 16]);
    let t2 = TenantId::from_bytes([0x22; 16]);
    let r1 = RepositoryId::from_bytes([0x33; 16]);
    let i1 = RepositoryIncarnationId::from_bytes([0x44; 16]);
    let i2 = RepositoryIncarnationId::from_bytes([0x55; 16]);

    let before = BTreeMap::from([("/a/one.git", (t1, r1, i1)), ("/a/two.git", (t2, r1, i1))]);
    let after_add = BTreeMap::from([
        ("/a/one.git", (t1, r1, i1)),
        ("/a/two.git", (t2, r1, i1)),
        ("/a/three.git", (t1, r1, i2)),
    ]);
    assert_eq!(
        diff_identity_maps(&before, &after_add),
        CatalogReloadDiff {
            routes_before: 2,
            routes_after: 3,
            added: 1,
            removed: 0,
        }
    );

    let after_remove = BTreeMap::from([("/a/one.git", (t1, r1, i1))]);
    assert_eq!(
        diff_identity_maps(&before, &after_remove),
        CatalogReloadDiff {
            routes_before: 2,
            routes_after: 1,
            added: 0,
            removed: 1,
        }
    );

    // Same route path with a different incarnation counts as removed + added
    // so the old node pool is retired and never reused.
    let after_reincarnated =
        BTreeMap::from([("/a/one.git", (t1, r1, i2)), ("/a/two.git", (t2, r1, i1))]);
    assert_eq!(
        diff_identity_maps(&before, &after_reincarnated),
        CatalogReloadDiff {
            routes_before: 2,
            routes_after: 2,
            added: 1,
            removed: 1,
        }
    );
}

#[test]
fn idle_retention_redivides_across_route_count_without_changing_global_limit() {
    assert_eq!(idle_retention_per_route(16, 0), 0);
    assert_eq!(idle_retention_per_route(16, 1), 16);
    assert_eq!(idle_retention_per_route(16, 2), 8);
    assert_eq!(idle_retention_per_route(16, 4), 4);
    assert_eq!(idle_retention_per_route(16, 8), 2);
    assert_eq!(idle_retention_per_route(16, 16), 1);
    assert_eq!(idle_retention_per_route(16, 17), 0);
    assert_eq!(idle_retention_per_route(4, 64), 0);
}

#[test]
fn catalog_reload_failure_causes_are_closed_and_non_disclosing() {
    let all = [
        CatalogReloadFailure::ShuttingDown,
        CatalogReloadFailure::InvalidReloadControl,
        CatalogReloadFailure::ReadTableFailed,
        CatalogReloadFailure::InvalidTableSyntax,
        CatalogReloadFailure::RouteLimitExceeded,
        CatalogReloadFailure::DuplicateRoute,
        CatalogReloadFailure::DuplicateIdentity,
        CatalogReloadFailure::OverlappingRoots,
        CatalogReloadFailure::RoutePreparationFailed,
        CatalogReloadFailure::CatalogValidationFailed,
    ];
    let mut seen = BTreeSet::new();
    for cause in all {
        let label = cause.as_str();
        assert!(!label.is_empty());
        assert!(
            label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
            "cause label must be closed snake_case ASCII: {label}"
        );
        assert!(seen.insert(label), "duplicate cause label: {label}");
    }
}

#[test]
fn validate_catalog_rejects_empty_route_set() {
    assert!(HttpRepositoryRoute::validate_catalog(&[]).is_err());
}

#[cfg(unix)]
#[test]
fn live_reload_refuses_during_shutdown_and_serializes_valid_and_invalid_reloads() {
    use fgit_crypto::sha256_digest;
    use fgit_types::{GitHashAlgorithm, PrincipalId};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let scratch = std::env::temp_dir().join(format!(
        "fg-routing-reload-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch)
        .unwrap();

    let make_repo = |name: &str, tenant_byte: u8| {
        let tenant = TenantId::from_bytes([tenant_byte; 16]);
        let repo = RepositoryId::from_bytes([0x22; 16]);
        let principal = PrincipalId::from_bytes([0x44; 16]);
        let root = scratch.join(name);
        let cfg = crate::NodeConfig::new(root.clone(), tenant, repo)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init(cfg).unwrap();
        let generation = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap()
            .receipt()
            .generation();
        node.bring_into_service(generation).unwrap();
        let incarnation = node.repository_incarnation_id();
        let creds = scratch.join(format!("{name}.credentials"));
        let token = format!("{tenant_byte:02x}").repeat(32);
        let digest: String = sha256_digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&creds)
            .unwrap();
        writeln!(
            f,
            "frankengit-http-credentials-v1 {tenant} {repo} {incarnation}\n{digest} {principal} read"
        )
        .unwrap();
        let route = HttpRepositoryRoute::try_new(
            format!("/team/{name}.git"),
            &node,
            &creds,
            HttpRepositoryServices::default(),
        )
        .unwrap();
        (node, route, token)
    };

    let (node_a, route_a, token_a) = make_repo("alpha", 0x11);
    let (node_b, route_b, token_b) = make_repo("beta", 0x33);
    node_b.shutdown().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let reload_step = Arc::new(AtomicUsize::new(0));
    let reload_done = Arc::new(AtomicUsize::new(0));
    let stop_srv = Arc::clone(&stop_flag);
    let step_srv = Arc::clone(&reload_step);
    let done_srv = Arc::clone(&reload_done);
    let route_a_clone = route_a.clone();
    let route_b_clone = route_b.clone();

    let server_thread = std::thread::spawn(move || {
        let res = node_a.serve_http_repositories_until_stopped_with_reload(
            &listener,
            4,
            vec![route_a],
            &|| Ok(stop_srv.load(Ordering::Acquire)),
            &|| {
                let current = step_srv.swap(0, Ordering::AcqRel);
                match current {
                    1 => {
                        done_srv.store(1, Ordering::Release);
                        CatalogReloadRequest::Requested(Ok(vec![
                            route_a_clone.clone(),
                            route_a_clone.clone(),
                        ]))
                    }
                    2 => {
                        done_srv.store(2, Ordering::Release);
                        CatalogReloadRequest::Requested(Ok(vec![
                            route_a_clone.clone(),
                            route_b_clone.clone(),
                        ]))
                    }
                    3 => {
                        done_srv.store(3, Ordering::Release);
                        CatalogReloadRequest::Requested(Ok(vec![route_a_clone.clone()]))
                    }
                    _ => CatalogReloadRequest::None,
                }
            },
        );
        let _ = node_a.shutdown();
        res
    });

    let probe = |path: &str, token: &str| -> String {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(
            s,
            "GET {path}/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nGit-Protocol: version=2\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    };

    // Initial state: alpha serves 200, beta matches an unconfigured path (401, no oracle).
    let unconfigured = probe("/team/never.git", &token_b);
    assert!(unconfigured.starts_with("HTTP/1.1 401"), "{unconfigured}");
    assert!(probe("/team/alpha.git", &token_a).starts_with("HTTP/1.1 200"));
    assert_eq!(probe("/team/beta.git", &token_b), unconfigured);

    // Invalid reload (duplicate route): refused, alpha stays 200 and beta stays unconfigured.
    reload_step.store(1, Ordering::Release);
    while reload_done.load(Ordering::Acquire) < 1 {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(20));
    assert!(probe("/team/alpha.git", &token_a).starts_with("HTTP/1.1 200"));
    assert_eq!(probe("/team/beta.git", &token_b), unconfigured);

    // Valid reload adding beta: both alpha and beta serve 200.
    reload_step.store(2, Ordering::Release);
    while reload_done.load(Ordering::Acquire) < 2 {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(20));
    assert!(probe("/team/alpha.git", &token_a).starts_with("HTTP/1.1 200"));
    assert!(probe("/team/beta.git", &token_b).starts_with("HTTP/1.1 200"));

    // Queue reload + stop simultaneously: shutdown wins and refuses reload cleanly.
    reload_step.store(3, Ordering::Release);
    stop_flag.store(true, Ordering::Release);
    let receipt = server_thread.join().unwrap().unwrap();
    assert_eq!(receipt.accepted_sessions(), 7);

    let _ = std::fs::remove_dir_all(&scratch);
}
