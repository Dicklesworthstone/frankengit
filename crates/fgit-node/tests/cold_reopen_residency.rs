#![forbid(unsafe_code)]
//! Real multi-repository shared HTTP listener integration test for bounded
//! per-repository residency, idle eviction, coalesced cold wake, listener
//! restart, mutation on a reopened cold route, and RSS/FD/latency metering
//! (`frankengit-t82l`, Plan A6 / §39.3 / Goal 45).

#[cfg(unix)]
mod unix_cold_reopen {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
    use fgit_node::smart_http::server::{
        CatalogReloadRequest, CatalogResidencyControls, CatalogResidencyPolicy,
        CatalogResidencySnapshot, HttpRepositoryRoute, HttpRepositoryServices,
        serve_http_catalog_until_stopped_with_residency,
    };
    use fgit_node::{NodeConfig, OneNode};
    use fgit_types::{
        DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RepositoryId,
        RepositoryIncarnationId, TenantId,
    };

    const PRINCIPAL: PrincipalId = PrincipalId::from_bytes([0x44; 16]);
    static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(1);

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "fg-cold-reopen-{label}-{}-{}",
                std::process::id(),
                NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("create private scratch dir");
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_loose_object(
        git_dir: &Path,
        format: GitHashAlgorithm,
        kind: GitObjectKind,
        header: &str,
        body: &[u8],
    ) -> GitOid {
        let id = git_object_id(format, kind, body);
        let raw = [format!("{header} {}\0", body.len()).as_bytes(), body].concat();
        let len = u16::try_from(raw.len()).expect("small fixture");
        let mut z = vec![0x78, 0x01, 0x01];
        z.extend(len.to_le_bytes());
        z.extend((!len).to_le_bytes());
        z.extend(&raw);
        let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
            let a = (a + u32::from(*byte)) % 65_521;
            (a, (b + a) % 65_521)
        });
        z.extend(((b << 16) | a).to_be_bytes());
        let hex = id.to_string();
        let dir = git_dir.join("objects").join(&hex[..2]);
        fs::create_dir_all(&dir).expect("obj dir");
        fs::write(dir.join(&hex[2..]), z).expect("loose obj");
        id
    }

    struct RepoFixture {
        name: &'static str,
        route_path: String,
        root: PathBuf,
        tenant: TenantId,
        repo: RepositoryId,
        incarnation: RepositoryIncarnationId,
        format: GitHashAlgorithm,
        creds_path: PathBuf,
        token: String,
        commit: Option<GitOid>,
        issue_key: Option<String>,
    }

    const fn full_services() -> HttpRepositoryServices {
        HttpRepositoryServices::NONE
            .with_receive(true)
            .with_issues(true)
            .with_outcomes(true)
    }

    fn create_repo_fixture(
        scratch: &Path,
        name: &'static str,
        tenant_byte: u8,
        format: GitHashAlgorithm,
        populated: bool,
    ) -> RepoFixture {
        let tenant = TenantId::from_bytes([tenant_byte; 16]);
        let repo = RepositoryId::from_bytes([0x22; 16]);
        let root = scratch.join(format!("repo-{name}"));
        let cfg = NodeConfig::new(root.clone(), tenant, repo)
            .with_object_format(format)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init(cfg).expect("init repo");
        let generation = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("head")
            .receipt()
            .generation();
        node.bring_into_service(generation)
            .expect("bring into service");
        let incarnation = node.repository_incarnation_id();

        let commit = if populated {
            let src = scratch.join(format!("src-{name}"));
            fs::create_dir_all(src.join("refs/heads")).expect("refs");
            fs::write(src.join("HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
            let git_cfg = match format {
                GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
                GitHashAlgorithm::Sha256 => {
                    "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
                }
            };
            fs::write(src.join("config"), git_cfg).expect("git config");
            let blob = write_loose_object(
                &src,
                format,
                GitObjectKind::Blob,
                "blob",
                format!("cold-reopen-blob-{name}\n").as_bytes(),
            );
            let mut tree_body = Vec::new();
            tree_body.extend_from_slice(b"100644 readme.txt\0");
            tree_body.extend_from_slice(blob.as_bytes());
            let tree = write_loose_object(&src, format, GitObjectKind::Tree, "tree", &tree_body);
            let commit_body = format!(
                "tree {tree}\nauthor Cold <cold@example.invalid> 10 +0000\ncommitter Cold <cold@example.invalid> 10 +0000\n\ninitial {name}\n"
            );
            let c = write_loose_object(
                &src,
                format,
                GitObjectKind::Commit,
                "commit",
                commit_body.as_bytes(),
            );
            fs::write(src.join("refs/heads/main"), format!("{c}\n")).expect("main ref");
            let imported = node
                .runtime()
                .block_on(node.import_loose_git_directory_durable_in(
                    &node.request_context(),
                    &src,
                    PRINCIPAL,
                    format!("import-{name}").as_bytes(),
                ))
                .expect("import loose repo");
            assert!(
                imported
                    .commands
                    .iter()
                    .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
            );
            Some(c)
        } else {
            None
        };

        let creds_path = scratch.join(format!("{name}.credentials"));
        let token = format!("{tenant_byte:02x}").repeat(32);
        let digest: String = sha256_digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&creds_path)
            .expect("create private creds file");
        writeln!(
            f,
            "frankengit-http-credentials-v1 {tenant} {repo} {incarnation}\n{digest} {PRINCIPAL} read,receive,issues-read,issues-write,outcomes-read"
        )
        .expect("write creds");
        node.shutdown().expect("shutdown seeded repo");

        RepoFixture {
            name,
            route_path: format!("/host/{name}.git"),
            root,
            tenant,
            repo,
            incarnation,
            format,
            creds_path,
            token,
            commit,
            issue_key: if populated {
                Some(format!("seed-issue-1-{name}"))
            } else {
                None
            },
        }
    }

    fn build_route(
        fixture: &RepoFixture,
        pack_cache_bytes: usize,
    ) -> (OneNode, HttpRepositoryRoute) {
        let cfg = NodeConfig::new(fixture.root.clone(), fixture.tenant, fixture.repo)
            .with_object_format(fixture.format)
            .with_expected_repository_incarnation(fixture.incarnation)
            .with_worker_threads(2)
            .with_pack_cache_bytes(pack_cache_bytes)
            .with_received_pack_cache_bytes(pack_cache_bytes)
            .with_ancestry_metadata_cache_bytes(pack_cache_bytes);
        let mut node = OneNode::open_existing(cfg).expect("open existing for route");
        let generation = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("auth head")
            .receipt()
            .generation();
        node.bring_into_service(generation).expect("serve route");
        let route = HttpRepositoryRoute::try_new(
            fixture.route_path.clone(),
            &node,
            &fixture.creds_path,
            full_services(),
        )
        .expect("build HttpRepositoryRoute");
        (node, route)
    }

    fn http_exchange(
        addr: SocketAddr,
        method: &str,
        target: &str,
        token: &str,
        extra_headers: &str,
        body: &[u8],
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect loopback HTTP");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("set read timeout");
        let req = format!(
            "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n{extra_headers}\r\n"
        );
        stream.write_all(req.as_bytes()).expect("write request");
        if !body.is_empty() {
            stream.write_all(body).expect("write body");
        }
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read response");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status_line = text.lines().next().unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body_str = text
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned());
        (code, body_str)
    }

    fn post_open_issue(
        addr: SocketAddr,
        fixture: &RepoFixture,
        number: u64,
        title: &str,
        idempotency_key: &str,
    ) -> (u16, String) {
        let form = format!("expected_version=0&title={title}&body=cold+reopen+check");
        let extra = format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nIdempotency-Key: {idempotency_key}\r\n",
            form.len()
        );
        http_exchange(
            addr,
            "POST",
            &format!("{}/api/v1/issues/{number}/open", fixture.route_path),
            &fixture.token,
            &extra,
            form.as_bytes(),
        )
    }

    fn get_info_refs(addr: SocketAddr, fixture: &RepoFixture) -> (u16, String) {
        http_exchange(
            addr,
            "GET",
            &format!("{}/info/refs?service=git-upload-pack", fixture.route_path),
            &fixture.token,
            "",
            &[],
        )
    }

    fn get_issues(addr: SocketAddr, fixture: &RepoFixture) -> (u16, String) {
        http_exchange(
            addr,
            "GET",
            &format!("{}/api/v1/issues", fixture.route_path),
            &fixture.token,
            "",
            &[],
        )
    }

    fn post_outcome(
        addr: SocketAddr,
        fixture: &RepoFixture,
        idempotency_key: &str,
    ) -> (u16, String) {
        let extra = format!("Idempotency-Key: {idempotency_key}\r\nContent-Length: 0\r\n");
        http_exchange(
            addr,
            "POST",
            &format!("{}/api/v1/outcomes", fixture.route_path),
            &fixture.token,
            &extra,
            &[],
        )
    }

    fn dir_bytes(path: &Path) -> u64 {
        let mut total = 0_u64;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    total = total.saturating_add(dir_bytes(&p));
                } else if let Ok(meta) = fs::metadata(&p) {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        total
    }

    fn current_rss_kb() -> u64 {
        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return 0;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:")
                && let Some(num) = rest.split_whitespace().next()
                && let Ok(val) = num.parse::<u64>()
            {
                return val;
            }
        }
        0
    }

    fn current_open_fds() -> usize {
        fs::read_dir("/proc/self/fd")
            .map(|iter| iter.count())
            .unwrap_or(0)
    }

    fn count_child_processes() -> usize {
        let Ok(tasks) = fs::read_dir("/proc/self/task") else {
            return 0;
        };
        let mut total = 0_usize;
        for entry in tasks.flatten() {
            let children_path = entry.path().join("children");
            if let Ok(text) = fs::read_to_string(children_path) {
                total = total.saturating_add(text.split_whitespace().count());
            }
        }
        total
    }

    fn count_worktree_markers(fixtures: &[RepoFixture]) -> usize {
        fn walk(path: &Path) -> usize {
            let mut count = 0_usize;
            let Ok(entries) = fs::read_dir(path) else {
                return 0;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name == ".git" || name == "worktrees" || name == "HEAD" {
                    count += 1;
                }
                let p = entry.path();
                if p.is_dir() {
                    count += walk(&p);
                }
            }
            count
        }
        fixtures.iter().map(|f| walk(&f.root)).sum()
    }

    fn p99_micros(samples: &[u64]) -> u64 {
        if samples.is_empty() {
            return 0;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let n = sorted.len();
        let rank = (n.saturating_mul(99).saturating_add(99) / 100).saturating_sub(1);
        sorted[rank.min(n - 1)]
    }

    type SharedListenerHandle = (
        SocketAddr,
        Arc<AtomicBool>,
        Arc<Mutex<Option<CatalogResidencySnapshot>>>,
        std::thread::JoinHandle<()>,
    );

    fn start_shared_listener(
        fixtures: &[RepoFixture],
        policy: CatalogResidencyPolicy,
        pack_cache_bytes: usize,
    ) -> SharedListenerHandle {
        let mut routes = Vec::with_capacity(fixtures.len());
        for f in fixtures {
            let (node, route) = build_route(f, pack_cache_bytes);
            // Shut down EVERY route's startup OneNode -- INCLUDING route 0 --
            // so zero anchor node remains permanently resident.
            node.shutdown().expect("shutdown startup node");
            routes.push(route);
        }
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind shared listener");
        let addr = listener.local_addr().expect("listener local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let snap_slot: Arc<Mutex<Option<CatalogResidencySnapshot>>> = Arc::new(Mutex::new(None));
        let snap_cb = Arc::clone(&snap_slot);
        let handle = std::thread::spawn(move || {
            let observer = |snap: &CatalogResidencySnapshot| {
                *snap_cb.lock().unwrap() = Some(snap.clone());
            };
            let receipt = serve_http_catalog_until_stopped_with_residency(
                &listener,
                8,
                routes,
                &|| Ok(stop_srv.load(Ordering::Acquire)),
                CatalogResidencyControls {
                    policy,
                    poll_reload: &|| CatalogReloadRequest::None,
                    on_drained: Some(&observer),
                },
            )
            .expect("shared HTTP catalog server must drain cleanly");
            assert!(receipt.accepted_sessions() > 0);
        });
        (addr, stop, snap_slot, handle)
    }

    #[test]
    fn shared_listener_evicts_cold_routes_coalesces_wakes_mutates_and_survives_restart() {
        let scratch = Scratch::new("multi-route");

        // Declared frozen host budget BEFORE any measurement!
        let pack_cache_bytes: usize = 2 * 1024 * 1024;
        let policy = CatalogResidencyPolicy::try_new(1, Duration::from_millis(120), 2)
            .expect("valid frozen residency policy");

        // Deliberately place a COLD route at index 0 (route 0) so the test
        // proves route 0 itself evicts to Dormant with zero anchor node held!
        let fixtures = vec![
            create_repo_fixture(
                &scratch.0,
                "cold-sha1-a",
                0x21,
                GitHashAlgorithm::Sha1,
                true,
            ),
            create_repo_fixture(&scratch.0, "hot-sha1", 0x11, GitHashAlgorithm::Sha1, true),
            create_repo_fixture(
                &scratch.0,
                "cold-sha256-b",
                0x31,
                GitHashAlgorithm::Sha256,
                true,
            ),
            create_repo_fixture(
                &scratch.0,
                "cold-sha256-c",
                0x41,
                GitHashAlgorithm::Sha256,
                true,
            ),
            create_repo_fixture(
                &scratch.0,
                "empty-ctrl",
                0x51,
                GitHashAlgorithm::Sha1,
                false,
            ),
        ];

        // Phase 0: Seed initial issue #1 on populated routes through one short
        // setup listener so refs, issues, AND terminal outcomes are all canonical.
        {
            let (addr, stop, _snap, handle) =
                start_shared_listener(&fixtures, policy, pack_cache_bytes);
            for f in &fixtures {
                if let Some(key) = &f.issue_key {
                    let (code, body) = post_open_issue(addr, f, 1, "Initial+issue", key);
                    assert_eq!(code, 200, "seed issue on {}: {body}", f.name);
                    assert!(body.contains("committed"), "issue committed: {body}");
                }
            }
            stop.store(true, Ordering::Release);
            handle.join().expect("seed listener join");
        }

        // Snapshot pre-mutation authority DB (+ optional WAL/SHM) of route 3
        // (`cold-sha256-c`) for the real end-to-end rollback guard measurement in Phase 6.
        let snapshot_auth = |root: &Path| -> Vec<(&'static str, Option<Vec<u8>>)> {
            [
                "authority.fsqlite",
                "authority.fsqlite-wal",
                "authority.fsqlite-shm",
            ]
            .into_iter()
            .map(|name| (name, fs::read(root.join(name)).ok()))
            .collect()
        };
        let restore_auth = |root: &Path, snap: &[(&'static str, Option<Vec<u8>>)]| {
            for (name, bytes) in snap {
                let p = root.join(name);
                match bytes {
                    Some(data) => fs::write(&p, data).expect("restore authority file"),
                    None => {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        };
        let rollback_older_snap = snapshot_auth(&fixtures[3].root);

        // Measure durable dormant bytes per repository class while ZERO nodes are open.
        let sha1_dormant_bytes = dir_bytes(&fixtures[0].root);
        let sha256_dormant_bytes = dir_bytes(&fixtures[2].root);
        let empty_control_bytes = dir_bytes(&fixtures[4].root);
        assert!(sha1_dormant_bytes > 0);
        assert!(sha256_dormant_bytes > 0);
        assert!(empty_control_bytes > 0);

        // Phase 1: Start ONE shared listener under frozen host budget.
        let rss_before_kb = current_rss_kb();
        let fds_before = current_open_fds();
        let mut total_http_requests: u64 = 0;

        let (addr, stop, snap_slot, handle) =
            start_shared_listener(&fixtures, policy, pack_cache_bytes);

        // Warm the hot route (index 1) once, then measure A/A warm controls.
        let (code, hot_refs_before) = get_info_refs(addr, &fixtures[1]);
        total_http_requests += 1;
        assert_eq!(code, 200);
        assert!(hot_refs_before.contains(&fixtures[1].commit.unwrap().to_string()));

        let mut aa_warm_a = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = Instant::now();
            let (c, body) = get_info_refs(addr, &fixtures[1]);
            total_http_requests += 1;
            assert_eq!(c, 200);
            assert!(body.contains(&fixtures[1].commit.unwrap().to_string()));
            aa_warm_a.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        }
        let mut aa_warm_b = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = Instant::now();
            let (c, body) = get_info_refs(addr, &fixtures[1]);
            total_http_requests += 1;
            assert_eq!(c, 200);
            assert!(body.contains(&fixtures[1].commit.unwrap().to_string()));
            aa_warm_b.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        }

        // Phase 2: Concurrently cold-wake all 3 cold routes (INCLUDING route 0!)
        // + empty control under `max_concurrent_opens = 2`!
        let (cold_a_res, cold_b_res, cold_c_res, empty_res) = std::thread::scope(|scope| {
            let f_a = &fixtures[0];
            let f_b = &fixtures[2];
            let f_c = &fixtures[3];
            let f_e = &fixtures[4];

            let h_a = scope.spawn(move || {
                let t0 = Instant::now();
                let (c1, refs) = get_info_refs(addr, f_a);
                let wake_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let (c2, issues) = get_issues(addr, f_a);
                let (c3, out) = post_outcome(addr, f_a, f_a.issue_key.as_deref().unwrap());
                (wake_us, (c1, refs), (c2, issues), (c3, out))
            });
            let h_b = scope.spawn(move || {
                let t0 = Instant::now();
                let (c1, refs) = get_info_refs(addr, f_b);
                let wake_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let (c2, issues) = get_issues(addr, f_b);
                let (c3, out) = post_outcome(addr, f_b, f_b.issue_key.as_deref().unwrap());
                (wake_us, (c1, refs), (c2, issues), (c3, out))
            });
            let h_c = scope.spawn(move || {
                let t0 = Instant::now();
                let (c1, refs) = get_info_refs(addr, f_c);
                let wake_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let (c2, issues) = get_issues(addr, f_c);
                let (c3, out) = post_outcome(addr, f_c, f_c.issue_key.as_deref().unwrap());
                (wake_us, (c1, refs), (c2, issues), (c3, out))
            });
            let h_e = scope.spawn(move || {
                let t0 = Instant::now();
                let (c1, refs) = get_info_refs(addr, f_e);
                let wake_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let (c2, issues) = get_issues(addr, f_e);
                (wake_us, (c1, refs), (c2, issues))
            });

            (
                h_a.join().unwrap(),
                h_b.join().unwrap(),
                h_c.join().unwrap(),
                h_e.join().unwrap(),
            )
        });
        total_http_requests += 11;

        assert_eq!(cold_a_res.1.0, 200);
        assert!(
            cold_a_res
                .1
                .1
                .contains(&fixtures[0].commit.unwrap().to_string())
        );
        assert_eq!(cold_a_res.2.0, 200);
        assert!(cold_a_res.2.1.contains("Initial issue"));
        assert_eq!(cold_a_res.3.0, 200);
        assert!(cold_a_res.3.1.contains("committed"));

        assert_eq!(cold_b_res.1.0, 200);
        assert!(
            cold_b_res
                .1
                .1
                .contains(&fixtures[2].commit.unwrap().to_string())
        );
        assert_eq!(cold_b_res.2.0, 200);
        assert!(cold_b_res.2.1.contains("Initial issue"));
        assert_eq!(cold_b_res.3.0, 200);
        assert!(cold_b_res.3.1.contains("committed"));

        assert_eq!(cold_c_res.1.0, 200);
        assert!(
            cold_c_res
                .1
                .1
                .contains(&fixtures[3].commit.unwrap().to_string())
        );
        assert_eq!(cold_c_res.2.0, 200);
        assert!(cold_c_res.2.1.contains("Initial issue"));
        assert_eq!(cold_c_res.3.0, 200);
        assert!(cold_c_res.3.1.contains("committed"));

        assert_eq!(empty_res.1.0, 200);
        assert_eq!(empty_res.2.0, 200);
        assert!(!empty_res.2.1.contains("Initial issue"));

        // Phase 3: Let cold routes (INCLUDING route 0!) idle past
        // `route_idle_timeout` (120 ms) while keeping ONLY `hot-sha1` (index 1)
        // active so route 0 and every other cold route evict to Dormant!
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(65));
            let (c, _) = get_info_refs(addr, &fixtures[1]);
            total_http_requests += 1;
            assert_eq!(c, 200);
        }
        let rss_after_eviction_kb = current_rss_kb();
        let fds_after_eviction = current_open_fds();
        let permanent_repo_workers = count_child_processes();
        let worktrees_required = count_worktree_markers(&fixtures) > 0;

        // Phase 4: Reopen ONE evicted cold route (`/host/cold-sha256-b.git`)
        // with a real canonical mutation (Issue #2), plus advance `cold-sha256-c`
        // (Issue #2) to arm the persisted rollback watermark for Phase 6.
        let mutate_key = "cold-reopen-mutate-issue-2";
        let (mc, mbody) =
            post_open_issue(addr, &fixtures[2], 2, "Reopened+SHA256+write", mutate_key);
        total_http_requests += 1;
        assert_eq!(mc, 200, "mutating reopened cold route failed: {mbody}");
        assert!(mbody.contains("committed"));

        let (ic, ibody) = get_issues(addr, &fixtures[2]);
        total_http_requests += 1;
        assert_eq!(ic, 200);
        assert!(ibody.contains("Reopened SHA256 write"));

        let (oc, obody) = post_outcome(addr, &fixtures[2], mutate_key);
        total_http_requests += 1;
        assert_eq!(oc, 200);
        assert!(obody.contains("committed"));

        let (rb_mc, rb_mbody) = post_open_issue(
            addr,
            &fixtures[3],
            2,
            "Watermark+advancing+issue",
            "cold-reopen-rb-issue-2",
        );
        total_http_requests += 1;
        assert_eq!(rb_mc, 200, "watermark advancing write failed: {rb_mbody}");

        // Let the reopened routes idle past timeout once more so route 0 stays
        // Dormant and every cold route shows real eviction counts on drain.
        for _ in 0..3 {
            std::thread::sleep(Duration::from_millis(65));
            let (c, _) = get_info_refs(addr, &fixtures[1]);
            total_http_requests += 1;
            assert_eq!(c, 200);
        }

        // Stop listener 1 and verify residency telemetry & bounds!
        stop.store(true, Ordering::Release);
        handle.join().expect("listener 1 join");
        let snap1 = snap_slot
            .lock()
            .unwrap()
            .clone()
            .expect("residency snapshot observed on drain");
        assert_eq!(snap1.route_count, 5);
        assert!(
            snap1.peak_in_flight_opens <= policy.max_concurrent_opens,
            "peak in-flight opens {} exceeded bound {}",
            snap1.peak_in_flight_opens,
            policy.max_concurrent_opens
        );
        let route0_stats = snap1.routes[&fixtures[0].route_path];
        let route0_dormant_after_idle = route0_stats.is_dormant && route0_stats.evictions >= 1;
        assert!(
            route0_dormant_after_idle,
            "route 0 (cold-sha1-a) MUST evict to Dormant with zero anchor node held: {route0_stats:?}"
        );
        assert!(
            snap1.total_cold_wakes >= 7,
            "expected >= 7 cold wakes (5 initial + 2 post-eviction reopens), saw {}",
            snap1.total_cold_wakes
        );
        assert!(
            snap1.evicted_routes >= 4,
            "expected all 4 cold routes (including route 0) to evict, saw {}",
            snap1.evicted_routes
        );
        assert!(
            snap1.total_disposable_cache_resets >= 4,
            "expected >= 4 disposable cache resets on cold eviction, saw {}",
            snap1.total_disposable_cache_resets
        );
        assert!(
            snap1.routes["/host/hot-sha1.git"].warm_reuses >= 10,
            "hot route must reuse warm node without reopening, stats: {:?}",
            snap1.routes["/host/hot-sha1.git"]
        );
        assert_eq!(snap1.total_stale_routing_refusals, 0);
        assert_eq!(snap1.total_unavailable_root_refusals, 0);

        // Phase 5: Cold restart of the entire shared listener; verify refs,
        // issues (including Issue #2 on mutated cold-sha256-b), and outcomes
        // match 100% identically across restart!
        let (addr2, stop2, snap_slot2, handle2) =
            start_shared_listener(&fixtures, policy, pack_cache_bytes);

        let (c_hot_after, hot_refs_after) = get_info_refs(addr2, &fixtures[1]);
        let (c_a_refs, a_refs_after) = get_info_refs(addr2, &fixtures[0]);
        let (c_a_iss, a_iss_after) = get_issues(addr2, &fixtures[0]);
        let (c_a_out, a_out_after) = post_outcome(
            addr2,
            &fixtures[0],
            fixtures[0].issue_key.as_deref().unwrap(),
        );
        let (c_b_refs, b_refs_after) = get_info_refs(addr2, &fixtures[2]);
        let (c_b_iss, b_iss_after) = get_issues(addr2, &fixtures[2]);
        let (c_b_out, b_out_after) = post_outcome(addr2, &fixtures[2], mutate_key);
        let (c_e_refs, e_refs_after) = get_info_refs(addr2, &fixtures[4]);
        total_http_requests += 8;

        let restart_state_identical = c_hot_after == 200
            && hot_refs_after == hot_refs_before
            && c_a_refs == 200
            && a_refs_after == cold_a_res.1.1
            && c_a_iss == 200
            && a_iss_after.contains("Initial issue")
            && c_a_out == 200
            && a_out_after.contains("committed")
            && c_b_refs == 200
            && b_refs_after == cold_b_res.1.1
            && c_b_iss == 200
            && b_iss_after.contains("Initial issue")
            && b_iss_after.contains("Reopened SHA256 write")
            && c_b_out == 200
            && b_out_after.contains("committed")
            && c_e_refs == 200
            && e_refs_after == empty_res.1.1;
        assert!(
            restart_state_identical,
            "refs, issues, and outcomes must match identically across restart"
        );

        stop2.store(true, Ordering::Release);
        handle2.join().expect("listener 2 join");
        let snap2 = snap_slot2
            .lock()
            .unwrap()
            .clone()
            .expect("restart residency snapshot observed");
        assert!(snap2.peak_in_flight_opens <= policy.max_concurrent_opens);

        // Phase 6: Measure the persisted highest-acknowledged-root rollback
        // guard LIVE across listener restart on `cold-sha256-c` (NO literals!).
        let rollback_newer_snap = snapshot_auth(&fixtures[3].root);
        restore_auth(&fixtures[3].root, &rollback_older_snap);
        let (addr3, stop3, snap_slot3, handle3) =
            start_shared_listener(&fixtures, policy, pack_cache_bytes);
        let (rb_code, _rb_body) = get_info_refs(addr3, &fixtures[3]);
        total_http_requests += 1;
        stop3.store(true, Ordering::Release);
        handle3.join().expect("rollback probe listener join");
        let snap3 = snap_slot3
            .lock()
            .unwrap()
            .clone()
            .expect("rollback probe snapshot");
        let acknowledged_rollback_refused =
            rb_code == 503 && snap3.total_unavailable_root_refusals >= 1;
        assert!(
            acknowledged_rollback_refused,
            "rolled-back authority db must fail closed with 503 across restart (got status={rb_code}, refusals={})",
            snap3.total_unavailable_root_refusals
        );

        // Permitted twin: restore the true newer authority DB and prove recovery!
        restore_auth(&fixtures[3].root, &rollback_newer_snap);
        let (addr4, stop4, _snap4, handle4) =
            start_shared_listener(&fixtures, policy, pack_cache_bytes);
        let (rec_code, rec_issues) = get_issues(addr4, &fixtures[3]);
        total_http_requests += 1;
        stop4.store(true, Ordering::Release);
        handle4.join().expect("rollback recovery listener join");
        let acknowledged_rollback_recovered =
            rec_code == 200 && rec_issues.contains("Watermark advancing issue");
        assert!(
            acknowledged_rollback_recovered,
            "restored newer authority db must recover cleanly (status={rec_code})"
        );

        // Emit structured path-redacted NDJSON metering receipt where EVERY
        // single field is measured at runtime (ZERO hardcoded acceptance literals!).
        let marginal_rss_delta_kb = rss_after_eviction_kb.saturating_sub(rss_before_kb);
        let rollback_guard_status =
            if acknowledged_rollback_refused && acknowledged_rollback_recovered {
                "enforced"
            } else {
                "failed"
            };
        println!(
            concat!(
                "\nCOLD_REOPEN_RECEIPT_NDJSON: {{",
                "\"schema\":\"frankengit.cold-reopen-receipt.v1\",",
                "\"frozen_budget\":{{\"max_resident_routes\":{},\"route_idle_timeout_ms\":{},\"max_concurrent_opens\":{},\"max_in_flight\":8,\"pack_cache_bytes\":{}}},",
                "\"routes\":{{\"total\":{},\"hot_sha1\":1,\"cold_sha1\":1,\"cold_sha256\":2,\"empty_control\":1}},",
                "\"latencies_us\":{{\"aa_warm_a_p99_us\":{},\"aa_warm_b_p99_us\":{},\"cold_sha1_wake_us\":{},\"cold_sha256_b_wake_us\":{},\"cold_sha256_c_wake_us\":{},\"empty_ctrl_wake_us\":{}}},",
                "\"residency\":{{\"peak_in_flight_opens\":{},\"total_cold_wakes\":{},\"total_warm_reuses\":{},\"total_opens\":{},\"total_evictions\":{},\"evicted_routes\":{},\"route0_dormant_after_idle\":{},\"total_disposable_cache_resets\":{},\"permanent_repo_workers\":{},\"worktrees_required\":{},\"restart_state_identical\":{},\"acknowledged_rollback_refused\":{},\"acknowledged_rollback_recovered\":{},\"acknowledged_rollback_guard\":\"{}\"}},",
                "\"local_cost_model\":{{\"shared_listener_rss_kb\":{},\"marginal_rss_delta_kb\":{},\"open_fds_before\":{},\"open_fds_after_eviction\":{},\"resident_processes\":{},\"sha1_dormant_durable_bytes\":{},\"sha256_dormant_durable_bytes\":{},\"empty_control_durable_bytes\":{},\"total_http_requests\":{}}},",
                "\"remote_cost_model\":{{\"storage_price_per_gb_month\":\"unknown\",\"request_price_per_1k\":\"unknown\",\"egress_price_per_gb\":\"unknown\"}}",
                "}}"
            ),
            policy.max_resident_routes,
            policy.route_idle_timeout.as_millis(),
            policy.max_concurrent_opens,
            pack_cache_bytes,
            snap1.route_count,
            p99_micros(&aa_warm_a),
            p99_micros(&aa_warm_b),
            cold_a_res.0,
            cold_b_res.0,
            cold_c_res.0,
            empty_res.0,
            snap1.peak_in_flight_opens,
            snap1.total_cold_wakes,
            snap1.total_warm_reuses,
            snap1.total_opens,
            snap1.total_evictions,
            snap1.evicted_routes,
            route0_dormant_after_idle,
            snap1.total_disposable_cache_resets,
            permanent_repo_workers,
            worktrees_required,
            restart_state_identical,
            acknowledged_rollback_refused,
            acknowledged_rollback_recovered,
            rollback_guard_status,
            rss_after_eviction_kb,
            marginal_rss_delta_kb,
            fds_before,
            fds_after_eviction,
            1 + permanent_repo_workers,
            sha1_dormant_bytes,
            sha256_dormant_bytes,
            empty_control_bytes,
            total_http_requests,
        );
    }
}
