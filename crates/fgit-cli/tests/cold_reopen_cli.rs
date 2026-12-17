#![forbid(unsafe_code)]
//! Real-binary `fg serve-http` and `fg supervise run` integration test for
//! bounded per-repository residency, route-0 dormancy, coalesced cold wake,
//! mutation after reopen, full process restart parity, persisted cross-restart
//! rollback refusal, and hosted supervisor residency flag forwarding
//! (`frankengit-t82l`, Plan A6 / §39.3 / Goal 45).

#[cfg(unix)]
mod unix_cold_reopen_cli {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
    use fgit_types::{GitHashAlgorithm, GitOid, PrincipalId, RepositoryId, TenantId};

    const PRINCIPAL: PrincipalId = PrincipalId::from_bytes([0x55; 16]);
    static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(1);

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "fg-cold-reopen-cli-{label}-{}-{}",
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

    fn fg_bin() -> PathBuf {
        std::env::var_os("FG_BIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fg")))
    }

    fn write_private_file(path: &Path, content: &[u8]) {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("open private 0600 file");
        f.write_all(content).expect("write private file");
        f.sync_all().expect("sync private file");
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
        incarnation_hex: String,
        creds_path: PathBuf,
        token: String,
        commit: Option<GitOid>,
        issue_key: Option<String>,
    }

    fn extract_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
        let start = text.find(key)? + key.len();
        let rest = &text[start..];
        let end = rest
            .find(|c: char| {
                !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.' && c != ':'
            })
            .unwrap_or(rest.len());
        Some(&rest[..end])
    }

    fn extract_json_u64(line: &str, key: &str) -> Option<u64> {
        let needle = format!("\"{key}\":");
        let start = line.find(&needle)? + needle.len();
        let rest = &line[start..];
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    }

    fn extract_json_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
        let needle = format!("\"{key}\":\"");
        let start = line.find(&needle)? + needle.len();
        let rest = &line[start..];
        let end = rest.find('"')?;
        Some(&rest[..end])
    }

    fn init_repo_via_fg(
        fg: &Path,
        scratch: &Path,
        name: &'static str,
        tenant_byte: u8,
        format: GitHashAlgorithm,
        populated: bool,
    ) -> RepoFixture {
        let tenant = TenantId::from_bytes([tenant_byte; 16]);
        let repo = RepositoryId::from_bytes([0x33; 16]);
        let root = scratch.join(format!("repo-{name}"));
        let fmt_arg = match format {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        };
        let init_out = Command::new(fg)
            .args([
                "init",
                root.to_str().unwrap(),
                &tenant.to_string(),
                &repo.to_string(),
                fmt_arg,
            ])
            .output()
            .expect("run fg init");
        assert!(
            init_out.status.success(),
            "fg init failed for {name}: stdout={} stderr={}",
            String::from_utf8_lossy(&init_out.stdout),
            String::from_utf8_lossy(&init_out.stderr)
        );
        let doctor_out = Command::new(fg)
            .args([
                "doctor",
                root.to_str().unwrap(),
                &tenant.to_string(),
                &repo.to_string(),
            ])
            .output()
            .expect("run fg doctor");
        assert!(
            doctor_out.status.success(),
            "fg doctor failed for {name}: stderr={}",
            String::from_utf8_lossy(&doctor_out.stderr)
        );
        let doc_stdout = String::from_utf8_lossy(&doctor_out.stdout);
        let incarnation_hex = extract_field(&doc_stdout, "repository_incarnation=")
            .or_else(|| extract_field(&doc_stdout, "incarnation="))
            .unwrap_or_else(|| panic!("cannot find incarnation in fg doctor output: {doc_stdout}"))
            .to_owned();
        assert_eq!(
            incarnation_hex.len(),
            32,
            "expected 32-hex incarnation id, got {incarnation_hex:?}"
        );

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
                format!("cold-reopen-cli-blob-{name}\n").as_bytes(),
            );
            let mut tree_body = Vec::new();
            tree_body.extend_from_slice(b"100644 readme.txt\0");
            tree_body.extend_from_slice(blob.as_bytes());
            let tree = write_loose_object(&src, format, GitObjectKind::Tree, "tree", &tree_body);
            let commit_body = format!(
                "tree {tree}\nauthor Cli <cli@example.invalid> 10 +0000\ncommitter Cli <cli@example.invalid> 10 +0000\n\ninitial {name}\n"
            );
            let c = write_loose_object(
                &src,
                format,
                GitObjectKind::Commit,
                "commit",
                commit_body.as_bytes(),
            );
            fs::write(src.join("refs/heads/main"), format!("{c}\n")).expect("main ref");
            let imp_out = Command::new(fg)
                .args([
                    "import",
                    root.to_str().unwrap(),
                    &tenant.to_string(),
                    &repo.to_string(),
                    &PRINCIPAL.to_string(),
                    &format!("cli-import-{name}"),
                    src.to_str().unwrap(),
                    "--expected-incarnation",
                    &incarnation_hex,
                ])
                .output()
                .expect("run fg import");
            assert!(
                imp_out.status.success(),
                "fg import failed for {name}: stdout={} stderr={}",
                String::from_utf8_lossy(&imp_out.stdout),
                String::from_utf8_lossy(&imp_out.stderr)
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
        let creds = format!(
            "frankengit-http-credentials-v1 {tenant} {repo} {incarnation_hex}\n{digest} {PRINCIPAL} read,receive,issues-read,issues-write,outcomes-read\n"
        );
        write_private_file(&creds_path, creds.as_bytes());

        RepoFixture {
            name,
            route_path: format!("/host/{name}.git"),
            root,
            tenant,
            repo,
            incarnation_hex,
            creds_path,
            token,
            commit,
            issue_key: if populated {
                Some(format!("cli-seed-issue-1-{name}"))
            } else {
                None
            },
        }
    }

    fn write_catalog(path: &Path, fixtures: &[RepoFixture]) {
        let mut text = String::from("frankengit-http-repositories-v1\n");
        for f in fixtures {
            let _ = std::fmt::Write::write_fmt(
                &mut text,
                format_args!(
                    "{} {} {} {} {} {} receive,issues,outcomes -\n",
                    f.route_path,
                    f.root.display(),
                    f.tenant,
                    f.repo,
                    f.incarnation_hex,
                    f.creds_path.display()
                ),
            );
        }
        write_private_file(path, text.as_bytes());
    }

    struct LiveServeHttp {
        child: Child,
        pid: u32,
        addr: SocketAddr,
        stop_file: PathBuf,
        stderr_rx: mpsc::Receiver<String>,
        stdout_thread: Option<thread::JoinHandle<Vec<String>>>,
        stderr_thread: Option<thread::JoinHandle<()>>,
    }

    impl LiveServeHttp {
        fn spawn(fg: &Path, catalog: &Path, stop_file: PathBuf) -> Self {
            let _ = fs::remove_file(&stop_file);
            let mut child = Command::new(fg)
                .args([
                    "serve-http",
                    "127.0.0.1:0",
                    "--trusted-local",
                    "--repositories-file",
                    catalog.to_str().unwrap(),
                    "--allow-receive",
                    "--allow-issues",
                    "--allow-outcomes",
                    "--continuous",
                    "--stop-file",
                    stop_file.to_str().unwrap(),
                    "--max-in-flight",
                    "8",
                    "--route-idle-timeout-secs",
                    "1",
                    "--max-resident-routes",
                    "1",
                    "--max-concurrent-opens",
                    "2",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn fg serve-http");
            let pid = child.id();
            let stdout = child.stdout.take().expect("stdout pipe");
            let stderr = child.stderr.take().expect("stderr pipe");
            let (addr_tx, addr_rx) = mpsc::channel();
            let stdout_thread = Some(thread::spawn(move || {
                let mut lines = Vec::new();
                let mut sent = false;
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if !sent
                        && line.contains("\"type\":\"smart_http_listening\"")
                        && let Some(addr_str) = extract_json_str(&line, "address")
                        && let Ok(addr) = addr_str.parse::<SocketAddr>()
                    {
                        let _ = addr_tx.send(addr);
                        sent = true;
                    }
                    lines.push(line);
                }
                lines
            }));
            let (stderr_tx, stderr_rx) = mpsc::channel();
            let stderr_thread = Some(thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    let _ = stderr_tx.send(line);
                }
            }));
            let addr = addr_rx
                .recv_timeout(Duration::from_secs(20))
                .unwrap_or_else(|e| {
                    let _ = child.kill();
                    let _ = child.wait();
                    let mut errs = Vec::new();
                    while let Ok(l) = stderr_rx.try_recv() {
                        errs.push(l);
                    }
                    panic!(
                        "fg serve-http failed to emit smart_http_listening ({e}): stderr={errs:?}"
                    )
                });
            Self {
                child,
                pid,
                addr,
                stop_file,
                stderr_rx,
                stdout_thread,
                stderr_thread,
            }
        }

        fn stop_and_collect(mut self) -> (Vec<String>, Vec<String>) {
            write_private_file(&self.stop_file, b"stop\n");
            let status = self.child.wait().expect("wait fg serve-http");
            let stdout_lines = self
                .stdout_thread
                .take()
                .map(|h| h.join().unwrap_or_default())
                .unwrap_or_default();
            if let Some(h) = self.stderr_thread.take() {
                let _ = h.join();
            }
            let mut stderr_lines = Vec::new();
            while let Ok(line) = self.stderr_rx.try_recv() {
                stderr_lines.push(line);
            }
            assert!(
                status.success(),
                "fg serve-http exited non-zero ({status}): stdout={stdout_lines:?} stderr={stderr_lines:?}"
            );
            (stdout_lines, stderr_lines)
        }
    }

    impl Drop for LiveServeHttp {
        fn drop(&mut self) {
            if self.stdout_thread.is_some() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    fn pid_rss_kb(pid: u32) -> u64 {
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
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

    fn pid_open_fds(pid: u32) -> usize {
        fs::read_dir(format!("/proc/{pid}/fd"))
            .map(|it| it.count())
            .unwrap_or(0)
    }

    fn pid_child_processes(pid: u32) -> usize {
        let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
            return 0;
        };
        let mut total = 0_usize;
        for entry in tasks.flatten() {
            if let Ok(text) = fs::read_to_string(entry.path().join("children")) {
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

    fn http_exchange(
        addr: SocketAddr,
        method: &str,
        target: &str,
        token: &str,
        extra_headers: &str,
        body: &[u8],
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect fg serve-http");
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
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

    fn post_open_issue(
        addr: SocketAddr,
        fixture: &RepoFixture,
        number: u64,
        title: &str,
        idempotency_key: &str,
    ) -> (u16, String) {
        let form = format!("expected_version=0&title={title}&body=real+binary+cold+reopen");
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

    #[test]
    fn real_fg_serve_http_and_supervisor_drive_bounded_residency_eviction_restart_and_rollback_guard()
     {
        let fg = fg_bin();
        let scratch = Scratch::new("real-bin");

        // Route 0 is intentionally COLD (`cold-sha1-a`) so we prove no anchor
        // node stays permanently open in `fg serve-http`!
        let fixtures = vec![
            init_repo_via_fg(
                &fg,
                &scratch.0,
                "cold-sha1-a",
                0x21,
                GitHashAlgorithm::Sha1,
                true,
            ),
            init_repo_via_fg(
                &fg,
                &scratch.0,
                "hot-sha1",
                0x11,
                GitHashAlgorithm::Sha1,
                true,
            ),
            init_repo_via_fg(
                &fg,
                &scratch.0,
                "cold-sha256-b",
                0x31,
                GitHashAlgorithm::Sha256,
                true,
            ),
            init_repo_via_fg(
                &fg,
                &scratch.0,
                "cold-sha256-c",
                0x41,
                GitHashAlgorithm::Sha256,
                true,
            ),
            init_repo_via_fg(
                &fg,
                &scratch.0,
                "empty-ctrl",
                0x51,
                GitHashAlgorithm::Sha1,
                false,
            ),
        ];
        let catalog_path = scratch.0.join("catalog.repositories");
        write_catalog(&catalog_path, &fixtures);

        // Phase 0: Seed initial issue #1 on populated routes via real `fg serve-http`.
        {
            let seed_srv = LiveServeHttp::spawn(&fg, &catalog_path, scratch.0.join("stop-seed"));
            for f in &fixtures {
                if let Some(key) = &f.issue_key {
                    let (code, body) = post_open_issue(seed_srv.addr, f, 1, "Initial+issue", key);
                    assert_eq!(code, 200, "seed issue on {}: {body}", f.name);
                    assert!(body.contains("committed"), "seed issue committed: {body}");
                }
            }
            let _ = seed_srv.stop_and_collect();
        }

        // Snapshot older authority DB (+ optional WAL/SHM) of route 3 before advancing it.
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

        let sha1_dormant_bytes = dir_bytes(&fixtures[0].root);
        let sha256_dormant_bytes = dir_bytes(&fixtures[2].root);
        let empty_control_bytes = dir_bytes(&fixtures[4].root);

        // Phase 1: Launch real `fg serve-http` with residency flags active!
        let srv1 = LiveServeHttp::spawn(&fg, &catalog_path, scratch.0.join("stop-1"));
        let rss_before_kb = pid_rss_kb(srv1.pid);
        let fds_before = pid_open_fds(srv1.pid);
        let mut total_http_requests: u64 = 0;

        let (c0, hot_refs_before) = get_info_refs(srv1.addr, &fixtures[1]);
        total_http_requests += 1;
        assert_eq!(c0, 200);
        assert!(hot_refs_before.contains(&fixtures[1].commit.unwrap().to_string()));

        let mut aa_warm_a = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = Instant::now();
            let (c, _) = get_info_refs(srv1.addr, &fixtures[1]);
            total_http_requests += 1;
            assert_eq!(c, 200);
            aa_warm_a.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        }
        let mut aa_warm_b = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = Instant::now();
            let (c, _) = get_info_refs(srv1.addr, &fixtures[1]);
            total_http_requests += 1;
            assert_eq!(c, 200);
            aa_warm_b.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        }

        // Phase 2: Concurrently cold-wake all 4 cold routes (including route 0!) under bound=2.
        let addr1 = srv1.addr;
        let (cold_a_res, cold_b_res, cold_c_res, empty_res) = thread::scope(|scope| {
            let f_a = &fixtures[0];
            let f_b = &fixtures[2];
            let f_c = &fixtures[3];
            let f_e = &fixtures[4];
            let h_a = scope.spawn(move || {
                let t0 = Instant::now();
                let (c1, refs) = get_info_refs(addr1, f_a);
                let wake_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let (c2, iss) = get_issues(addr1, f_a);
                let (c3, out) = post_outcome(addr1, f_a, f_a.issue_key.as_deref().unwrap());
                (wake_us, (c1, refs), (c2, iss), (c3, out))
            });
            let h_b = scope.spawn(move || {
                let t0 = Instant::now();
                let (c1, refs) = get_info_refs(addr1, f_b);
                let wake_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let (c2, iss) = get_issues(addr1, f_b);
                let (c3, out) = post_outcome(addr1, f_b, f_b.issue_key.as_deref().unwrap());
                (wake_us, (c1, refs), (c2, iss), (c3, out))
            });
            let h_c = scope.spawn(move || {
                let t0 = Instant::now();
                let (c1, refs) = get_info_refs(addr1, f_c);
                let wake_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let (c2, iss) = get_issues(addr1, f_c);
                let (c3, out) = post_outcome(addr1, f_c, f_c.issue_key.as_deref().unwrap());
                (wake_us, (c1, refs), (c2, iss), (c3, out))
            });
            let h_e = scope.spawn(move || {
                let t0 = Instant::now();
                let (c1, refs) = get_info_refs(addr1, f_e);
                let wake_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let (c2, iss) = get_issues(addr1, f_e);
                (wake_us, (c1, refs), (c2, iss))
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
        assert_eq!(cold_b_res.1.0, 200);
        assert_eq!(cold_c_res.1.0, 200);
        assert_eq!(empty_res.1.0, 200);

        // Phase 3: Keep ONLY `hot-sha1` (route 1) warm for 1.3s so route 0 and
        // all other cold routes exceed `--route-idle-timeout-secs 1` and evict!
        for _ in 0..4 {
            thread::sleep(Duration::from_millis(340));
            let (c, _) = get_info_refs(srv1.addr, &fixtures[1]);
            total_http_requests += 1;
            assert_eq!(c, 200);
        }
        let rss_after_eviction_kb = pid_rss_kb(srv1.pid);
        let fds_after_eviction = pid_open_fds(srv1.pid);
        let permanent_repo_workers = pid_child_processes(srv1.pid);
        let worktrees_required = count_worktree_markers(&fixtures) > 0;

        // Phase 4: Reopen evicted `cold-sha256-b` with a real mutation (Issue #2),
        // and advance `cold-sha256-c` (Issue #2) to arm its persisted watermark.
        let mutate_key = "cli-reopen-mutate-issue-2";
        let (mc, mbody) =
            post_open_issue(srv1.addr, &fixtures[2], 2, "CLI+Reopened+Write", mutate_key);
        total_http_requests += 1;
        assert_eq!(mc, 200, "mutating reopened route failed: {mbody}");
        assert!(mbody.contains("committed"));

        let (rb_mc, rb_mbody) = post_open_issue(
            srv1.addr,
            &fixtures[3],
            2,
            "CLI+Watermark+Advance",
            "cli-reopen-rb-issue-2",
        );
        total_http_requests += 1;
        assert_eq!(rb_mc, 200, "watermark advance failed: {rb_mbody}");

        // Let reopened cold routes idle past 1s again so drain snapshot shows
        // >= 4 dormant routes (including route 0!).
        for _ in 0..4 {
            thread::sleep(Duration::from_millis(340));
            let (c, _) = get_info_refs(srv1.addr, &fixtures[1]);
            total_http_requests += 1;
            assert_eq!(c, 200);
        }

        let (_out1, err1) = srv1.stop_and_collect();
        let residency_line1 = err1
            .iter()
            .find(|l| l.contains("\"type\":\"smart_http_residency\""))
            .unwrap_or_else(|| panic!("missing smart_http_residency in fg stderr: {err1:?}"));
        let routes_reported = extract_json_u64(residency_line1, "routes").unwrap();
        let dormant_routes = extract_json_u64(residency_line1, "dormant_routes").unwrap();
        let evicted_routes = extract_json_u64(residency_line1, "evicted_routes").unwrap();
        let peak_in_flight = extract_json_u64(residency_line1, "peak_in_flight_opens").unwrap();
        let total_cold_wakes = extract_json_u64(residency_line1, "cold_wakes").unwrap();
        let total_warm_reuses = extract_json_u64(residency_line1, "warm_reuses").unwrap();
        let total_opens = extract_json_u64(residency_line1, "total_opens").unwrap();
        let total_evictions = extract_json_u64(residency_line1, "evictions").unwrap();
        let cache_resets = extract_json_u64(residency_line1, "disposable_cache_resets").unwrap();

        assert_eq!(routes_reported, 5);
        assert!(
            peak_in_flight <= 2,
            "peak_in_flight_opens {peak_in_flight} exceeded --max-concurrent-opens 2: {residency_line1}"
        );
        assert!(
            evicted_routes >= 4 && dormant_routes >= 4,
            "all 4 cold routes (including route 0) must evict to Dormant: {residency_line1}"
        );
        assert!(
            total_warm_reuses >= 10,
            "hot route must reuse warm node: {residency_line1}"
        );
        assert!(
            cache_resets >= 4,
            "disposable caches must reset on eviction: {residency_line1}"
        );

        // Phase 5: Restart a fresh real `fg serve-http` process and verify refs,
        // issues, and outcomes match 100% identically across process restart!
        let srv2 = LiveServeHttp::spawn(&fg, &catalog_path, scratch.0.join("stop-2"));
        let (c_hot_after, hot_refs_after) = get_info_refs(srv2.addr, &fixtures[1]);
        let (c_a_refs, a_refs_after) = get_info_refs(srv2.addr, &fixtures[0]);
        let (c_a_iss, a_iss_after) = get_issues(srv2.addr, &fixtures[0]);
        let (c_a_out, a_out_after) = post_outcome(
            srv2.addr,
            &fixtures[0],
            fixtures[0].issue_key.as_deref().unwrap(),
        );
        let (c_b_refs, b_refs_after) = get_info_refs(srv2.addr, &fixtures[2]);
        let (c_b_iss, b_iss_after) = get_issues(srv2.addr, &fixtures[2]);
        let (c_b_out, b_out_after) = post_outcome(srv2.addr, &fixtures[2], mutate_key);
        let (c_e_refs, e_refs_after) = get_info_refs(srv2.addr, &fixtures[4]);
        total_http_requests += 8;
        let _ = srv2.stop_and_collect();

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
            && b_iss_after.contains("CLI Reopened Write")
            && c_b_out == 200
            && b_out_after.contains("committed")
            && c_e_refs == 200
            && e_refs_after == empty_res.1.1;
        assert!(
            restart_state_identical,
            "refs, issues, and outcomes must match identically across real fg process restart"
        );

        // Phase 6: Real cross-restart rollback guard probe on `cold-sha256-c`!
        let rollback_newer_snap = snapshot_auth(&fixtures[3].root);
        restore_auth(&fixtures[3].root, &rollback_older_snap);
        let srv3 = LiveServeHttp::spawn(&fg, &catalog_path, scratch.0.join("stop-3"));
        let (rb_code, _) = get_info_refs(srv3.addr, &fixtures[3]);
        total_http_requests += 1;
        let (_out3, err3) = srv3.stop_and_collect();
        let rb_line = err3
            .iter()
            .find(|l| l.contains("\"type\":\"smart_http_residency\""))
            .expect("smart_http_residency on rollback probe");
        let rb_refusals = extract_json_u64(rb_line, "unavailable_root_refusals").unwrap_or(0);
        let acknowledged_rollback_refused = rb_code == 503 && rb_refusals >= 1;
        assert!(
            acknowledged_rollback_refused,
            "real fg serve-http must refuse rolled-back authority across restart (status={rb_code}, line={rb_line})"
        );

        // Permitted twin: restore newer authority db and prove live recovery!
        restore_auth(&fixtures[3].root, &rollback_newer_snap);
        let srv4 = LiveServeHttp::spawn(&fg, &catalog_path, scratch.0.join("stop-4"));
        let (rec_code, rec_issues) = get_issues(srv4.addr, &fixtures[3]);
        total_http_requests += 1;
        let _ = srv4.stop_and_collect();
        let acknowledged_rollback_recovered =
            rec_code == 200 && rec_issues.contains("CLI Watermark Advance");
        assert!(
            acknowledged_rollback_recovered,
            "restored newer authority db must serve cleanly (status={rec_code})"
        );

        // Phase 7: Verify `fg supervise run` wires residency flags into managed `fg serve-http`!
        let sup_spec_path = scratch.0.join("supervisor.spec");
        let sup_state_dir = scratch.0.join("supervisor-state");
        let sup_dispatch_path = scratch.0.join("supervisor-dispatch.json");
        let sup_stop_path = scratch.0.join("supervisor.stop");
        let sup_spec = format!(
            "frankengit-hosted-placement-v1\naccount host dedicated 4 0 - - -\nrepo host {} {} {} {} {} {} receive,issues,outcomes -\n",
            fixtures[0].route_path,
            fixtures[0].root.display(),
            fixtures[0].tenant,
            fixtures[0].repo,
            fixtures[0].incarnation_hex,
            fixtures[0].creds_path.display()
        );
        write_private_file(&sup_spec_path, sup_spec.as_bytes());
        let mut sup_child = Command::new(&fg)
            .args([
                "supervise",
                "run",
                "--spec",
                sup_spec_path.to_str().unwrap(),
                "--state-dir",
                sup_state_dir.to_str().unwrap(),
                "--dispatch-file",
                sup_dispatch_path.to_str().unwrap(),
                "--stop-file",
                sup_stop_path.to_str().unwrap(),
                "--fg-bin",
                fg.to_str().unwrap(),
                "--route-idle-timeout-secs",
                "1",
                "--max-resident-routes",
                "1",
                "--max-concurrent-opens",
                "2",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fg supervise run with residency flags");

        let mut sup_addr: Option<SocketAddr> = None;
        let mut sup_child_pid: Option<u64> = None;
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Ok(dispatch) = fs::read_to_string(&sup_dispatch_path)
                && let Some(url) = extract_json_str(&dispatch, "url")
                && let Some(addr_str) = url.strip_prefix("http://")
                && let Ok(parsed) = addr_str.parse::<SocketAddr>()
            {
                sup_addr = Some(parsed);
                sup_child_pid = extract_json_u64(&dispatch, "pid");
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let Some(sup_addr) = sup_addr else {
            let _ = sup_child.kill();
            let out = sup_child.wait_with_output().unwrap();
            panic!(
                "fg supervise run failed to publish dispatch table: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let child_cmdline = sup_child_pid
            .and_then(|pid| fs::read(format!("/proc/{pid}/cmdline")).ok())
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let child_received_residency_flags = child_cmdline
            .windows(2)
            .any(|w| w == ["--route-idle-timeout-secs", "1"])
            && child_cmdline
                .windows(2)
                .any(|w| w == ["--max-resident-routes", "1"])
            && child_cmdline
                .windows(2)
                .any(|w| w == ["--max-concurrent-opens", "2"]);
        let (sup_http_code, _) = get_info_refs(sup_addr, &fixtures[0]);
        write_private_file(&sup_stop_path, b"stop\n");
        let sup_out = sup_child.wait_with_output().expect("wait fg supervise run");
        let supervisor_residency_wired =
            child_received_residency_flags && sup_http_code == 200 && sup_out.status.success();
        assert!(
            supervisor_residency_wired,
            "fg supervise run with residency flags failed: flags={child_received_residency_flags} cmdline={child_cmdline:?} http={sup_http_code} status={} stderr={}",
            sup_out.status,
            String::from_utf8_lossy(&sup_out.stderr)
        );

        let marginal_rss_delta_kb = rss_after_eviction_kb.saturating_sub(rss_before_kb);
        let rollback_guard_status =
            if acknowledged_rollback_refused && acknowledged_rollback_recovered {
                "enforced"
            } else {
                "failed"
            };
        println!(
            concat!(
                "\nCOLD_REOPEN_CLI_RECEIPT_NDJSON: {{",
                "\"schema\":\"frankengit.cold-reopen-cli-receipt.v1\",",
                "\"frozen_budget\":{{\"max_resident_routes\":1,\"route_idle_timeout_secs\":1,\"max_concurrent_opens\":2,\"max_in_flight\":8}},",
                "\"routes\":{{\"total\":{},\"hot_sha1\":1,\"cold_sha1\":1,\"cold_sha256\":2,\"empty_control\":1}},",
                "\"latencies_us\":{{\"aa_warm_a_p99_us\":{},\"aa_warm_b_p99_us\":{},\"cold_sha1_wake_us\":{},\"cold_sha256_b_wake_us\":{},\"cold_sha256_c_wake_us\":{},\"empty_ctrl_wake_us\":{}}},",
                "\"residency\":{{\"peak_in_flight_opens\":{},\"total_cold_wakes\":{},\"total_warm_reuses\":{},\"total_opens\":{},\"total_evictions\":{},\"evicted_routes\":{},\"dormant_routes\":{},\"total_disposable_cache_resets\":{},\"permanent_repo_workers\":{},\"worktrees_required\":{},\"restart_state_identical\":{},\"acknowledged_rollback_refused\":{},\"acknowledged_rollback_recovered\":{},\"acknowledged_rollback_guard\":\"{}\",\"supervisor_residency_wired\":{}}},",
                "\"local_cost_model\":{{\"shared_listener_rss_kb\":{},\"marginal_rss_delta_kb\":{},\"open_fds_before\":{},\"open_fds_after_eviction\":{},\"resident_processes\":{},\"sha1_dormant_durable_bytes\":{},\"sha256_dormant_durable_bytes\":{},\"empty_control_durable_bytes\":{},\"total_http_requests\":{}}},",
                "\"remote_cost_model\":{{\"storage_price_per_gb_month\":\"unknown\",\"request_price_per_1k\":\"unknown\",\"egress_price_per_gb\":\"unknown\"}}",
                "}}"
            ),
            routes_reported,
            p99_micros(&aa_warm_a),
            p99_micros(&aa_warm_b),
            cold_a_res.0,
            cold_b_res.0,
            cold_c_res.0,
            empty_res.0,
            peak_in_flight,
            total_cold_wakes,
            total_warm_reuses,
            total_opens,
            total_evictions,
            evicted_routes,
            dormant_routes,
            cache_resets,
            permanent_repo_workers,
            worktrees_required,
            restart_state_identical,
            acknowledged_rollback_refused,
            acknowledged_rollback_recovered,
            rollback_guard_status,
            supervisor_residency_wired,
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
