#![forbid(unsafe_code)]

//! Real-process integration tests for `fg supervise` (`frankengit-epic-zy8q.44`).
//!
//! Spawns the real `fg` binary (`CARGO_BIN_EXE_fg`) supervising real loopback
//! `fg serve-http` children:
//! 1. Restart/reconcile of one account's listener under active concurrent HTTP
//!    load on another account completes with zero failed requests, and Linux
//!    `prlimit64` limits are applied and verified in `/proc/<pid>/limits`.
//! 2. A killed (`SIGKILL`) listener is automatically detected and restarted,
//!    and a canonical mutation accepted before the kill settles through its
//!    original `Idempotency-Key` outcome on `/api/v1/outcomes`.
//! 3. Cancelling the supervisor (`--stop-file`) drains and reaps every child
//!    process (zero live PIDs remaining) and `fg supervise rebuild` reconstructs
//!    placement cleanly from canonical repository roots.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fgit_crypto::sha256_digest;
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};

static RUN_SEQ: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let id = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fgit-sup-int-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fg_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fg"))
}

fn write_private_0600(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let tmp = path.with_extension("tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp).unwrap();
    file.write_all(data).unwrap();
    file.sync_all().unwrap();
    fs::rename(&tmp, path).unwrap();
}

struct RepoFixture {
    account: String,
    route: String,
    storage_root: PathBuf,
    creds_file: PathBuf,
    tenant_hex: String,
    repo_hex: String,
    incarnation_hex: String,
    token: String,
}

fn create_repo_fixture(root: &Path, account: &str, name: &str, seed: u8) -> RepoFixture {
    let repo_dir = root.join(account).join(name);
    let storage_root = repo_dir.join("storage");
    fs::create_dir_all(&storage_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&storage_root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let tenant = TenantId::from_bytes([seed; 16]);
    let repo = RepositoryId::from_bytes([seed.wrapping_add(100); 16]);
    let principal = PrincipalId::from_bytes([seed.wrapping_add(50); 16]);
    let (node, _) = OneNode::init(
        NodeConfig::new(storage_root.clone(), tenant, repo)
            .with_object_format(GitHashAlgorithm::Sha1),
    )
    .unwrap();
    let incarnation = node.repository_incarnation_id();
    node.shutdown().unwrap();

    let token: String = sha256_digest(&[b't', seed, b'k', seed])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let token_hash: String = sha256_digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let creds_file = repo_dir.join("credentials");
    let creds_text = format!(
        "frankengit-http-credentials-v1 {tenant} {repo} {incarnation}\n\
         {token_hash} {principal} read,receive,issues-read,issues-write,outcomes-read\n"
    );
    write_private_0600(&creds_file, creds_text.as_bytes());

    RepoFixture {
        account: account.to_owned(),
        route: format!("/{account}/{name}.git"),
        storage_root,
        creds_file,
        tenant_hex: tenant.to_string(),
        repo_hex: repo.to_string(),
        incarnation_hex: incarnation.to_string(),
        token,
    }
}

fn spec_repo_line(r: &RepoFixture) -> String {
    format!(
        "repo {} {} {} {} {} {} {} receive,issues,outcomes -\n",
        r.account,
        r.route,
        r.storage_root.display(),
        r.tenant_hex,
        r.repo_hex,
        r.incarnation_hex,
        r.creds_file.display(),
    )
}

fn http_call(
    port: u16,
    method: &str,
    path: &str,
    token: &str,
    extra_headers: &str,
    body: &str,
) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("connect 127.0.0.1:{port}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         {extra_headers}\r\n\
         {body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .map_err(|e| format!("read: {e}"))?;
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_ascii_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {raw:?}"))?;
    let body_part = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b).to_owned();
    Ok((status, body_part))
}

fn parse_listener_from_dispatch(dispatch_json: &str, listener_id: &str) -> Option<(u16, u32)> {
    let marker = format!("\"{listener_id}\":{{");
    let start = dispatch_json.find(&marker)?;
    let slice = &dispatch_json[start..];
    let port_marker = "\"port\":";
    let p_start = slice.find(port_marker)? + port_marker.len();
    let port: u16 = slice[p_start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()?;
    let pid_marker = "\"pid\":";
    let pid_start = slice.find(pid_marker)? + pid_marker.len();
    let pid: u32 = slice[pid_start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()?;
    Some((port, pid))
}

fn wait_for_supervisor_ready(child: &mut Child, timeout: Duration) -> String {
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(line) = rx.recv_timeout(Duration::from_millis(50))
            && line.contains("\"type\":\"supervisor_ready\"")
        {
            return line;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("fg supervise exited prematurely: {status}");
        }
    }
    panic!("timed out waiting for supervisor_ready");
}

#[cfg(target_os = "linux")]
fn process_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    let Some(p) = rustix::process::Pid::from_raw(raw) else {
        return false;
    };
    rustix::process::test_kill_process(p).is_ok()
}

#[cfg(target_os = "linux")]
fn kill_pid(pid: u32) {
    let p = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
    rustix::process::kill_process(p, rustix::process::Signal::KILL).unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn supervisor_restart_under_load_crash_recovery_outcome_and_cancellation_reap() {
    let scratch = Scratch::new("lifecycle");
    let accounts_root = scratch.path().join("accounts");
    let state_dir = scratch.path().join("state");
    let dispatch_file = scratch.path().join("dispatch.json");
    let spec_file = scratch.path().join("placement.spec");
    let stop_file = scratch.path().join("supervisor.stop");
    let reconcile_file = scratch.path().join("supervisor.reconcile");

    let alpha_1 = create_repo_fixture(&accounts_root, "alpha", "core", 11);
    let alpha_2 = create_repo_fixture(&accounts_root, "alpha", "extra", 12);
    let beta_1 = create_repo_fixture(&accounts_root, "beta", "app", 21);

    let initial_spec = format!(
        "frankengit-hosted-placement-v1\n\
         shared_max_routes 64\n\
         account alpha dedicated 4 0 - 512 -\n\
         account beta dedicated 4 0 - 512 -\n\
         {}{}",
        spec_repo_line(&alpha_1),
        spec_repo_line(&beta_1),
    );
    write_private_0600(&spec_file, initial_spec.as_bytes());

    let mut sup = Command::new(fg_bin())
        .args([
            "supervise",
            "run",
            "--spec",
            spec_file.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--dispatch-file",
            dispatch_file.to_str().unwrap(),
            "--stop-file",
            stop_file.to_str().unwrap(),
            "--reconcile-file",
            reconcile_file.to_str().unwrap(),
            "--update-mode",
            "restart",
            "--poll-ms",
            "25",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let ready_line = wait_for_supervisor_ready(&mut sup, Duration::from_secs(30));
    assert!(ready_line.contains("\"listeners\":2"));

    let dispatch_1 = fs::read_to_string(&dispatch_file).unwrap();
    let (alpha_port_1, alpha_pid_1) =
        parse_listener_from_dispatch(&dispatch_1, "acct-alpha").unwrap();
    let (beta_port_1, beta_pid_1) = parse_listener_from_dispatch(&dispatch_1, "acct-beta").unwrap();
    assert!(process_alive(alpha_pid_1));
    assert!(process_alive(beta_pid_1));

    // Verify Linux prlimit64 applied `max_open_files = 512` to child listener!
    let limits_text = fs::read_to_string(format!("/proc/{alpha_pid_1}/limits")).unwrap();
    let nofile_line = limits_text
        .lines()
        .find(|l| l.starts_with("Max open files"))
        .unwrap();
    assert!(
        nofile_line.contains("512"),
        "expected Max open files 512 in {nofile_line:?}"
    );

    // 1. Keep continuous HTTP load on `beta` while restarting `alpha` to add `alpha/extra.git`.
    let load_stop = Arc::new(AtomicBool::new(false));
    let load_stop_bg = Arc::clone(&load_stop);
    let beta_token = beta_1.token.clone();
    let beta_route = beta_1.route.clone();
    let load_ok = Arc::new(AtomicU64::new(0));
    let load_fail = Arc::new(AtomicU64::new(0));
    let load_ok_bg = Arc::clone(&load_ok);
    let load_fail_bg = Arc::clone(&load_fail);
    let loader = thread::spawn(move || {
        while !load_stop_bg.load(Ordering::Relaxed) {
            match http_call(
                beta_port_1,
                "GET",
                &format!("{beta_route}/info/refs?service=git-upload-pack"),
                &beta_token,
                "",
                "",
            ) {
                Ok((200, _)) => {
                    load_ok_bg.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    load_fail_bg.fetch_add(1, Ordering::Relaxed);
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let updated_spec = format!("{initial_spec}{}", spec_repo_line(&alpha_2),);
    write_private_0600(&spec_file, updated_spec.as_bytes());
    write_private_0600(&reconcile_file, b"reconcile-1\n");

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut alpha_after = None;
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&dispatch_file)
            && text.contains("/alpha/extra.git")
        {
            alpha_after = parse_listener_from_dispatch(&text, "acct-alpha");
            let (_, beta_pid_now) = parse_listener_from_dispatch(&text, "acct-beta").unwrap();
            assert_eq!(
                beta_pid_now, beta_pid_1,
                "beta listener must stay untouched"
            );
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let (alpha_port_2, alpha_pid_2) = alpha_after.expect("alpha restarted with new route");
    assert_ne!(alpha_pid_2, alpha_pid_1);

    load_stop.store(true, Ordering::Relaxed);
    loader.join().unwrap();
    assert!(load_ok.load(Ordering::Relaxed) >= 3);
    assert_eq!(
        load_fail.load(Ordering::Relaxed),
        0,
        "restarting alpha must cause zero failed requests on beta"
    );
    let (st_extra, _) = http_call(
        alpha_port_2,
        "GET",
        "/alpha/extra.git/info/refs?service=git-upload-pack",
        &alpha_2.token,
        "",
        "",
    )
    .unwrap();
    assert_eq!(st_extra, 200);

    // 2. Commit a canonical write on `alpha/core.git` with an explicit Idempotency-Key,
    //    then SIGKILL `acct-alpha` and confirm supervisor detects & restarts it AND the
    //    previously accepted write settles through `/api/v1/outcomes`!
    let idem_key = "sup-kill-recovery-issue-1";
    let (open_st, open_body) = http_call(
        alpha_port_2,
        "POST",
        "/alpha/core.git/api/v1/issues/1/open",
        &alpha_1.token,
        &format!(
            "Content-Type: application/x-www-form-urlencoded\r\nIdempotency-Key: {idem_key}\r\n"
        ),
        "expected_version=0&title=before-kill&body=committed",
    )
    .unwrap();
    assert_eq!(open_st, 200, "issue open failed: {open_body}");

    kill_pid(alpha_pid_2);

    let crash_deadline = Instant::now() + Duration::from_secs(20);
    let mut alpha_recovered = None;
    while Instant::now() < crash_deadline {
        if let Ok(text) = fs::read_to_string(&dispatch_file)
            && let Some((port, pid)) = parse_listener_from_dispatch(&text, "acct-alpha")
            && pid != alpha_pid_2
        {
            alpha_recovered = Some((port, pid));
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let (alpha_port_3, alpha_pid_3) = alpha_recovered.expect("killed listener restarted");
    assert!(process_alive(alpha_pid_3));

    // Recover original outcome through `/api/v1/outcomes` after crash restart!
    let (out_st, out_body) = http_call(
        alpha_port_3,
        "POST",
        "/alpha/core.git/api/v1/outcomes",
        &alpha_1.token,
        &format!("Idempotency-Key: {idem_key}\r\n"),
        "",
    )
    .unwrap();
    assert_eq!(out_st, 200, "outcome recovery failed: {out_body}");
    assert!(
        out_body.contains("committed") || out_body.contains("decided"),
        "expected settled outcome in {out_body}"
    );

    // 3. Cancel supervisor via stop file -> drains and reaps EVERY child!
    write_private_0600(&stop_file, b"stop\n");
    let status = sup.wait().unwrap();
    assert!(status.success(), "supervisor exited non-zero: {status}");
    assert!(!process_alive(alpha_pid_1));
    assert!(!process_alive(alpha_pid_2));
    assert!(!process_alive(alpha_pid_3));
    assert!(!process_alive(beta_pid_1));

    // 4. Whole-host recovery: rebuild spec purely from canonical repository roots!
    let rebuilt_spec = scratch.path().join("rebuilt.spec");
    let rebuild_out = Command::new(fg_bin())
        .args([
            "supervise",
            "rebuild",
            "--accounts-root",
            accounts_root.to_str().unwrap(),
            "--output-spec",
            rebuilt_spec.to_str().unwrap(),
            "--default-isolation",
            "dedicated",
            "--services",
            "receive,issues,outcomes",
        ])
        .output()
        .unwrap();
    assert!(
        rebuild_out.status.success(),
        "rebuild failed: {}",
        String::from_utf8_lossy(&rebuild_out.stderr)
    );
    let rebuilt_text = fs::read_to_string(&rebuilt_spec).unwrap();
    assert!(rebuilt_text.contains("/alpha/core.git"));
    assert!(rebuilt_text.contains("/alpha/extra.git"));
    assert!(rebuilt_text.contains("/beta/app.git"));
    assert!(rebuilt_text.contains(&alpha_1.incarnation_hex));
}
