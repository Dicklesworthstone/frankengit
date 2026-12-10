//! The actual executable must select catalog mode, bind the announced listener,
//! reload route credentials and drain. Native transport tests cover publication.

use fgit_crypto::sha256_digest;
use fgit_node::{NodeConfig, OneNode};
use fgit_schema::json;
use fgit_types::{GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);
const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0x22; 16]);
const PRINCIPAL: PrincipalId = PrincipalId::from_bytes([0x44; 16]);

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-http-catalog-binary-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

struct Repository {
    config: NodeConfig,
    row: String,
    header: String,
    token: String,
    credentials: PathBuf,
}

fn repository(scratch: &Scratch, name: &str, tenant: u8, format: GitHashAlgorithm) -> Repository {
    let tenant = TenantId::from_bytes([tenant; 16]);
    let root = scratch.0.join(name);
    let config = NodeConfig::new(root.clone(), tenant, REPOSITORY)
        .with_object_format(format)
        .with_worker_threads(2);
    let (node, _) = OneNode::init(config.clone()).unwrap();
    let incarnation = node.repository_incarnation_id();
    node.shutdown().unwrap();
    let credentials = scratch.0.join(format!("{name}.credentials"));
    let token = format!("{:02x}", tenant.as_bytes()[0]).repeat(32);
    let digest: String = sha256_digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let header = format!("frankengit-http-credentials-v1 {tenant} {REPOSITORY} {incarnation}\n");
    private_write(
        &credentials,
        format!("{header}{digest} {PRINCIPAL} read,receive\n").as_bytes(),
    );
    let row = format!(
        "/team/{name}.git {} {tenant} {REPOSITORY} {incarnation} {} receive -",
        root.display(),
        credentials.display()
    );
    Repository {
        config,
        row,
        header,
        token,
        credentials,
    }
}

fn command(table: &Path, maximum: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fg"));
    command
        .args([
            "serve-http",
            "127.0.0.1:0",
            "--trusted-local",
            "--repositories-file",
        ])
        .arg(table)
        .args([
            "--max-sessions",
            maximum,
            "--max-in-flight",
            "2",
            "--idle-timeout-secs",
            "5",
            "--session-timeout-secs",
            "30",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn request(address: SocketAddr, path: &str, token: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(10)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nGit-Protocol: version=2\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = Vec::new();
    stream.take(1 << 20).read_to_end(&mut response).unwrap();
    String::from_utf8(response).unwrap()
}

#[test]
fn binary_catalog_routes_two_hash_formats_keeps_credentials_separate_and_reloads_revocation() {
    let scratch = Scratch::new();
    let first = repository(&scratch, "core", 0x11, GitHashAlgorithm::Sha1);
    let second = repository(&scratch, "models", 0x33, GitHashAlgorithm::Sha256);
    let table = scratch.0.join("repositories");
    private_write(
        &table,
        format!(
            "frankengit-http-repositories-v1\n{}\n{}\n",
            first.row, second.row
        )
        .as_bytes(),
    );
    let mut process = Process(command(&table, "7").spawn().unwrap());
    let stdout = process.0.stdout.take().unwrap();
    let stderr = process.0.stderr.take().unwrap();
    let (ready_send, ready_receive) = std::sync::mpsc::sync_channel(1);
    let output = std::thread::spawn(move || {
        let mut lines = Vec::new();
        for line in BufReader::new(stdout).lines() {
            let line = line.unwrap();
            if lines.is_empty() {
                let _ = ready_send.send(line.clone());
            }
            lines.push(line);
        }
        lines
    });
    let errors = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.take(64 * 1024).read_to_end(&mut bytes).unwrap();
        bytes
    });
    let ready = ready_receive
        .recv_timeout(Duration::from_secs(60))
        .expect("catalog never announced readiness");
    let ready = json::parse(ready.as_bytes()).unwrap();
    let fields = ready.object().unwrap();
    assert_eq!(fields["type"].text(), Some("smart_http_listening"));
    assert_eq!(fields["routing"].text(), Some("explicit-v1"));
    assert_eq!(fields["repositories"].unsigned(), Some(2));
    let address: SocketAddr = fields["address"].text().unwrap().parse().unwrap();
    let discovery = "/info/refs?service=git-upload-pack";
    let first_reply = request(address, &format!("/team/core.git{discovery}"), &first.token);
    assert!(first_reply.starts_with("HTTP/1.1 200"), "{first_reply}");
    assert!(first_reply.contains("object-format=sha1"), "{first_reply}");
    let second_reply = request(
        address,
        &format!("/team/models.git{discovery}"),
        &second.token,
    );
    assert!(second_reply.starts_with("HTTP/1.1 200"), "{second_reply}");
    assert!(
        second_reply.contains("object-format=sha256"),
        "{second_reply}"
    );
    let wrong = request(
        address,
        &format!("/team/core.git{discovery}"),
        &second.token,
    );
    assert!(wrong.starts_with("HTTP/1.1 401"), "{wrong}");
    let absent = request(
        address,
        &format!("/team/missing.git{discovery}"),
        &first.token,
    );
    assert_eq!(
        wrong, absent,
        "a missing route must not disclose route existence"
    );
    // Both catalog rows and credentials permit receive. The omitted global
    // --allow-receive still prevents discovery and publication.
    let disabled = request(
        address,
        "/team/core.git/info/refs?service=git-receive-pack",
        &first.token,
    );
    assert!(disabled.starts_with("HTTP/1.1 403"), "{disabled}");
    let replacement = scratch.0.join("revoked.credentials");
    private_write(&replacement, first.header.as_bytes());
    fs::rename(&replacement, &first.credentials).unwrap();
    let revoked = request(address, &format!("/team/core.git{discovery}"), &first.token);
    assert!(revoked.starts_with("HTTP/1.1 401"), "{revoked}");
    assert!(
        request(
            address,
            &format!("/team/models.git{discovery}"),
            &second.token
        )
        .starts_with("HTTP/1.1 200")
    );
    let started = Instant::now();
    let status = loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "HTTP catalog did not drain"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let output = output.join().unwrap();
    let errors = errors.join().unwrap();
    assert!(
        status.success(),
        "{output:?}\n{}",
        String::from_utf8_lossy(&errors)
    );
    let drained = json::parse(output.last().unwrap().as_bytes()).unwrap();
    let drained = drained.object().unwrap();
    assert_eq!(drained["type"].text(), Some("smart_http_drained"));
    assert_eq!(drained["accepted"].unsigned(), Some(7));
    assert_eq!(
        drained["completed_transports"].unsigned().unwrap()
            + drained["refused_transports"].unsigned().unwrap(),
        7
    );
    for repository in [first, second] {
        let node = OneNode::open_existing(repository.config).unwrap();
        node.runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap();
        node.shutdown().unwrap();
    }
}

#[test]
fn a_later_invalid_route_never_reports_readiness_and_releases_prepared_nodes() {
    let scratch = Scratch::new();
    let first = repository(&scratch, "core", 0x11, GitHashAlgorithm::Sha1);
    let second = repository(&scratch, "models", 0x33, GitHashAlgorithm::Sha256);
    fs::write(&second.credentials, "invalid final credential table\n").unwrap();
    let table = scratch.0.join("repositories");
    private_write(
        &table,
        format!(
            "frankengit-http-repositories-v1\n{}\n{}\n",
            first.row, second.row
        )
        .as_bytes(),
    );
    let output = command(&table, "1").output().unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("smart_http_listening"));
    assert!(
        !output.stderr.is_empty(),
        "startup refusal must be diagnosable"
    );
    for repository in [first, second] {
        let node = OneNode::open_existing(repository.config).unwrap();
        node.runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap();
        node.shutdown().unwrap();
    }
}

fn atomic_replace_private(scratch: &Scratch, tag: &str, dest: &Path, bytes: &[u8]) {
    let tmp = scratch.0.join(format!("tmp-{tag}"));
    private_write(&tmp, bytes);
    fs::rename(&tmp, dest).unwrap();
}

#[test]
fn binary_catalog_hot_reloads_add_remove_reincarnate_and_refuses_invalid_under_load() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    let scratch = Scratch::new();
    let repo_a = repository(&scratch, "core", 0x11, GitHashAlgorithm::Sha1);
    let repo_b1 = repository(&scratch, "models", 0x33, GitHashAlgorithm::Sha256);

    // Prepare B_v2 and B_v3 at DIFFERENT storage roots with distinct incarnations
    // that will reuse the exact route path `/team/models.git`.
    let make_reincarnated = |dir_name: &str, tenant_byte: u8, format: GitHashAlgorithm| {
        let tenant = TenantId::from_bytes([tenant_byte; 16]);
        let root = scratch.0.join(dir_name);
        let config = NodeConfig::new(root.clone(), tenant, REPOSITORY)
            .with_object_format(format)
            .with_worker_threads(2);
        let (node, _) = OneNode::init(config.clone()).unwrap();
        let incarnation = node.repository_incarnation_id();
        node.shutdown().unwrap();
        let credentials = scratch.0.join(format!("{dir_name}.credentials"));
        let token = format!("{tenant_byte:02x}").repeat(32);
        let digest: String = sha256_digest(token.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let header =
            format!("frankengit-http-credentials-v1 {tenant} {REPOSITORY} {incarnation}\n");
        private_write(
            &credentials,
            format!("{header}{digest} {PRINCIPAL} read,receive\n").as_bytes(),
        );
        let row = format!(
            "/team/models.git {} {tenant} {REPOSITORY} {incarnation} {} receive -",
            root.display(),
            credentials.display()
        );
        Repository {
            config,
            row,
            header,
            token,
            credentials,
        }
    };
    let repo_b2 = make_reincarnated("models-v2", 0x55, GitHashAlgorithm::Sha1);
    let repo_b3 = make_reincarnated("models-v3", 0x77, GitHashAlgorithm::Sha256);

    let table = scratch.0.join("repositories");
    private_write(
        &table,
        format!("frankengit-http-repositories-v1\n{}\n", repo_a.row).as_bytes(),
    );
    let stop_file = scratch.0.join("http.stop");
    let reload_file = scratch.0.join("http.reload");

    // Pre-existing reload file must refuse startup.
    fs::write(&reload_file, b"stale").unwrap();
    let refused_start = Command::new(env!("CARGO_BIN_EXE_fg"))
        .args([
            "serve-http",
            "127.0.0.1:0",
            "--trusted-local",
            "--repositories-file",
        ])
        .arg(&table)
        .args(["--continuous", "--stop-file"])
        .arg(&stop_file)
        .args(["--reload-file"])
        .arg(&reload_file)
        .output()
        .unwrap();
    assert!(!refused_start.status.success());
    fs::remove_file(&reload_file).unwrap();

    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_fg"))
            .args([
                "serve-http",
                "127.0.0.1:0",
                "--trusted-local",
                "--repositories-file",
            ])
            .arg(&table)
            .args(["--max-in-flight", "4", "--session-timeout-secs", "30"])
            .args(["--continuous", "--stop-file"])
            .arg(&stop_file)
            .args(["--reload-file"])
            .arg(&reload_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let pid = process.0.id();
    let stdout = process.0.stdout.take().unwrap();
    let stderr = process.0.stderr.take().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (event_tx, event_rx) = std::sync::mpsc::channel::<String>();

    let out_thread = std::thread::spawn(move || {
        let mut lines = Vec::new();
        for line in BufReader::new(stdout).lines() {
            let line = line.unwrap();
            if lines.is_empty() {
                let _ = ready_tx.send(line.clone());
            }
            lines.push(line);
        }
        lines
    });
    let err_thread = std::thread::spawn(move || {
        let mut lines = Vec::new();
        for line in BufReader::new(stderr).lines() {
            let line = line.unwrap();
            let _ = event_tx.send(line.clone());
            lines.push(line);
        }
        lines
    });

    let ready = ready_rx
        .recv_timeout(Duration::from_secs(60))
        .expect("catalog listener never reported readiness");
    let ready_val = json::parse(ready.as_bytes()).unwrap();
    let address: SocketAddr = ready_val.object().unwrap()["address"]
        .text()
        .unwrap()
        .parse()
        .unwrap();

    let wait_event = |expected_type: &str| -> String {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for stderr event {expected_type}"
            );
            let line = event_rx.recv_timeout(remaining).unwrap();
            if let Ok(parsed) = json::parse(line.as_bytes())
                && parsed
                    .object()
                    .and_then(|obj| obj.get("type"))
                    .and_then(|val| val.text())
                    == Some(expected_type)
            {
                return line;
            }
        }
    };

    let discovery = "/info/refs?service=git-upload-pack";

    // Start continuous background load on route A while all reloads run.
    let load_stop = Arc::new(AtomicBool::new(false));
    let load_ok = Arc::new(AtomicUsize::new(0));
    let load_err = Arc::new(AtomicUsize::new(0));
    let load_stop_bg = Arc::clone(&load_stop);
    let load_ok_bg = Arc::clone(&load_ok);
    let load_err_bg = Arc::clone(&load_err);
    let token_a_bg = repo_a.token.clone();
    let load_thread = std::thread::spawn(move || {
        while !load_stop_bg.load(Ordering::Acquire) {
            let reply = request(address, &format!("/team/core.git{discovery}"), &token_a_bg);
            if reply.starts_with("HTTP/1.1 200") && reply.contains("object-format=sha1") {
                load_ok_bg.fetch_add(1, Ordering::Relaxed);
            } else {
                load_err_bg.fetch_add(1, Ordering::Relaxed);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    // Wait until background load is actively succeeding on A.
    while load_ok.load(Ordering::Acquire) < 3 {
        std::thread::sleep(Duration::from_millis(10));
    }

    // Unconfigured path baseline: B must answer identically to a never-configured path.
    let unconfigured = request(
        address,
        &format!("/team/never.git{discovery}"),
        &repo_b1.token,
    );
    let b_before = request(
        address,
        &format!("/team/models.git{discovery}"),
        &repo_b1.token,
    );
    assert_eq!(b_before, unconfigured);

    // 1. Invalid reload (duplicate route) must be refused while A keeps serving.
    atomic_replace_private(
        &scratch,
        "invalid",
        &table,
        format!(
            "frankengit-http-repositories-v1\n{}\n{}\n",
            repo_a.row, repo_a.row
        )
        .as_bytes(),
    );
    fs::write(&reload_file, b"r1-invalid").unwrap();
    let refused_ev = wait_event("catalog_reload_refused");
    let refused_obj = json::parse(refused_ev.as_bytes()).unwrap();
    let refused_fields = refused_obj.object().unwrap();
    assert_eq!(refused_fields["schema_version"].unsigned(), Some(1));
    assert_eq!(refused_fields["cause"].text(), Some("duplicate_route"));
    assert_eq!(refused_fields["reload_generation"].unsigned(), Some(0));
    assert_eq!(
        request(
            address,
            &format!("/team/models.git{discovery}"),
            &repo_b1.token
        ),
        unconfigured
    );

    // 2. Valid reload adding B (SHA-256) via --reload-file.
    atomic_replace_private(
        &scratch,
        "add-b1",
        &table,
        format!(
            "frankengit-http-repositories-v1\n{}\n{}\n",
            repo_a.row, repo_b1.row
        )
        .as_bytes(),
    );
    fs::write(&reload_file, b"r2-add-b1-longer").unwrap();
    let added_ev = wait_event("catalog_reloaded");
    let added_obj = json::parse(added_ev.as_bytes()).unwrap();
    let added_fields = added_obj.object().unwrap();
    assert_eq!(added_fields["reload_generation"].unsigned(), Some(1));
    assert_eq!(added_fields["routes_before"].unsigned(), Some(1));
    assert_eq!(added_fields["routes_after"].unsigned(), Some(2));
    assert_eq!(added_fields["added"].unsigned(), Some(1));
    assert_eq!(added_fields["removed"].unsigned(), Some(0));
    let b1_reply = request(
        address,
        &format!("/team/models.git{discovery}"),
        &repo_b1.token,
    );
    assert!(b1_reply.starts_with("HTTP/1.1 200"), "{b1_reply}");
    assert!(b1_reply.contains("object-format=sha256"), "{b1_reply}");

    // 3. Valid reload removing B via SIGHUP on Unix.
    atomic_replace_private(
        &scratch,
        "remove-b1",
        &table,
        format!("frankengit-http-repositories-v1\n{}\n", repo_a.row).as_bytes(),
    );
    let raw_pid = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
    rustix::process::kill_process(raw_pid, rustix::process::Signal::HUP).unwrap();
    let removed_ev = wait_event("catalog_reloaded");
    let removed_obj = json::parse(removed_ev.as_bytes()).unwrap();
    let removed_fields = removed_obj.object().unwrap();
    assert_eq!(removed_fields["reload_generation"].unsigned(), Some(2));
    assert_eq!(removed_fields["routes_before"].unsigned(), Some(2));
    assert_eq!(removed_fields["routes_after"].unsigned(), Some(1));
    assert_eq!(removed_fields["added"].unsigned(), Some(0));
    assert_eq!(removed_fields["removed"].unsigned(), Some(1));
    let b_after_remove = request(
        address,
        &format!("/team/models.git{discovery}"),
        &repo_b1.token,
    );
    assert_eq!(
        b_after_remove, unconfigured,
        "removed route must answer identically to unconfigured path"
    );

    // 4. Re-add exact same route path `/team/models.git` with a NEW SHA-1 incarnation (B_v2).
    atomic_replace_private(
        &scratch,
        "readd-b2",
        &table,
        format!(
            "frankengit-http-repositories-v1\n{}\n{}\n",
            repo_a.row, repo_b2.row
        )
        .as_bytes(),
    );
    fs::remove_file(&reload_file).unwrap();
    std::thread::sleep(Duration::from_millis(80));
    fs::write(&reload_file, b"r4-readd-b2").unwrap();
    let readded_ev = wait_event("catalog_reloaded");
    let readded_obj = json::parse(readded_ev.as_bytes()).unwrap();
    let readded_fields = readded_obj.object().unwrap();
    assert_eq!(readded_fields["reload_generation"].unsigned(), Some(3));
    assert_eq!(readded_fields["added"].unsigned(), Some(1));
    assert_eq!(readded_fields["removed"].unsigned(), Some(0));
    let b2_reply = request(
        address,
        &format!("/team/models.git{discovery}"),
        &repo_b2.token,
    );
    assert!(b2_reply.starts_with("HTTP/1.1 200"), "{b2_reply}");
    assert!(b2_reply.contains("object-format=sha1"), "{b2_reply}");
    assert!(
        request(
            address,
            &format!("/team/models.git{discovery}"),
            &repo_b1.token
        )
        .starts_with("HTTP/1.1 401")
    );

    // 5. Direct in-place incarnation replacement (`/team/models.git` B_v2 -> B_v3 SHA-256).
    atomic_replace_private(
        &scratch,
        "replace-b3",
        &table,
        format!(
            "frankengit-http-repositories-v1\n{}\n{}\n",
            repo_a.row, repo_b3.row
        )
        .as_bytes(),
    );
    rustix::process::kill_process(raw_pid, rustix::process::Signal::HUP).unwrap();
    let replaced_ev = wait_event("catalog_reloaded");
    let replaced_obj = json::parse(replaced_ev.as_bytes()).unwrap();
    let replaced_fields = replaced_obj.object().unwrap();
    assert_eq!(replaced_fields["reload_generation"].unsigned(), Some(4));
    assert_eq!(replaced_fields["routes_before"].unsigned(), Some(2));
    assert_eq!(replaced_fields["routes_after"].unsigned(), Some(2));
    assert_eq!(replaced_fields["added"].unsigned(), Some(1));
    assert_eq!(replaced_fields["removed"].unsigned(), Some(1));
    let b3_reply = request(
        address,
        &format!("/team/models.git{discovery}"),
        &repo_b3.token,
    );
    assert!(b3_reply.starts_with("HTTP/1.1 200"), "{b3_reply}");
    assert!(b3_reply.contains("object-format=sha256"), "{b3_reply}");
    assert!(
        request(
            address,
            &format!("/team/models.git{discovery}"),
            &repo_b2.token
        )
        .starts_with("HTTP/1.1 401")
    );

    // Stop load thread and verify ZERO errors on route A across all reloads!
    load_stop.store(true, Ordering::Release);
    load_thread.join().unwrap();
    assert_eq!(
        load_err.load(Ordering::Acquire),
        0,
        "route A saw errors during catalog reloads"
    );
    assert!(load_ok.load(Ordering::Acquire) >= 5);

    // Stop server cleanly via stop file.
    fs::write(&stop_file, b"stop").unwrap();
    let status = process.0.wait().unwrap();
    let out_lines = out_thread.join().unwrap();
    let err_lines = err_thread.join().unwrap();
    assert!(status.success(), "{out_lines:?}\n{err_lines:?}");

    // Verify ZERO route paths, filesystem paths, or IDs leaked in any reload event.
    let scratch_str = scratch.0.to_string_lossy().into_owned();
    for ev in &err_lines {
        if ev.contains("catalog_reload") {
            for secret in [
                "/team/core.git",
                "/team/models.git",
                scratch_str.as_str(),
                repo_a.token.as_str(),
                repo_b1.token.as_str(),
                repo_b2.token.as_str(),
                repo_b3.token.as_str(),
            ] {
                assert!(
                    !ev.contains(secret),
                    "reload event leaked sensitive string {secret:?}: {ev}"
                );
            }
        }
    }

    for repo in [repo_a, repo_b1, repo_b2, repo_b3] {
        let node = OneNode::open_existing(repo.config).unwrap();
        node.runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap();
        node.shutdown().unwrap();
    }
}
