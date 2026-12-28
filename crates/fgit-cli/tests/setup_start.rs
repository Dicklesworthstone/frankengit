#![forbid(unsafe_code)]
//! Integration and golden-file tests for `fg setup start <directory>`
//! (`frankengit-one-command-start-m19d3`).

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fgit_schema::json as bounded_json;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fg-setup-start-{tag}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fg")
}

fn wait_for_json_lines_and_stop(
    mut child: Child,
    stop_file: &Path,
    expected_ready_lines: usize,
) -> (Vec<String>, String) {
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut lines = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while lines.len() < expected_ready_lines {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected_ready_lines} readiness lines; saw: {lines:?}"
        );
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read stdout line");
        assert!(n > 0, "fg setup start exited early; saw: {lines:?}");
        let trimmed = line.trim().to_owned();
        if !trimmed.is_empty() {
            lines.push(trimmed);
        }
    }

    fs::write(stop_file, b"stop\n").expect("write stop file");

    let mut line = String::new();
    while reader.read_line(&mut line).expect("read remaining stdout") > 0 {
        let trimmed = line.trim().to_owned();
        if !trimmed.is_empty() {
            lines.push(trimmed);
        }
        line.clear();
    }

    let status = child.wait().expect("wait for fg setup start");
    let mut stderr_text = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut stderr_text);
    }
    assert!(
        status.success(),
        "fg setup start failed ({status}): stderr={stderr_text}"
    );
    (lines, stderr_text)
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn scrub_json_record(
    raw: &str,
    dir: &Path,
    tenant: &str,
    repo: &str,
    port: &str,
) -> bounded_json::Value {
    let parsed = bounded_json::parse(raw.as_bytes()).expect("valid JSON line");
    let dir_s = dir.display().to_string();
    let bounded_json::Value::Object(mut obj) = parsed else {
        panic!("expected JSON object: {raw}");
    };
    for (k, v) in &mut obj {
        match k.as_str() {
            "issued_at_unix" | "expires_at_unix" | "claimed_at_unix" => {
                assert!(v.unsigned().is_some(), "expected unix timestamp for {k}");
                *v = bounded_json::text("<UNIX>");
            }
            "setup_token" => {
                let s = v.text().expect("string");
                assert!(s.starts_with("fg_setup_") && is_lower_hex(&s[9..], 64));
                *v = bounded_json::text("fg_setup_<HEX64>");
            }
            "operator_token" => {
                let s = v.text().expect("string");
                assert!(s.starts_with("fg_pat_") && is_lower_hex(&s[7..], 64));
                *v = bounded_json::text("fg_pat_<HEX64>");
            }
            "token_sha256" | "operator_token_sha256" => {
                let s = v.text().expect("string");
                assert!(is_lower_hex(s, 64));
                *v = bounded_json::text("<HEX64>");
            }
            "incarnation_id" | "principal_id" => {
                let s = v.text().expect("string");
                assert!(is_lower_hex(s, 32));
                *v = bounded_json::text("<HEX32>");
            }
            "tenant_id" => {
                assert_eq!(v.text(), Some(tenant));
                *v = bounded_json::text("<TENANT>");
            }
            "repository_id" => {
                assert_eq!(v.text(), Some(repo));
                *v = bounded_json::text("<REPO>");
            }
            "tx_id" => {
                assert!(!v.text().expect("string").is_empty());
                *v = bounded_json::text("<TX>");
            }
            _ => {
                if let Some(s) = v.text() {
                    let replaced = s
                        .replace(&dir_s, "<DIR>")
                        .replace(tenant, "<TENANT>")
                        .replace(repo, "<REPO>")
                        .replace(&format!("127.0.0.1:{port}"), "127.0.0.1:<PORT>");
                    *v = bounded_json::text(replaced);
                }
            }
        }
    }
    bounded_json::Value::Object(obj)
}

fn assert_json_golden_for_format(fmt: &str, golden_text: &str) {
    let scratch = ScratchDir::new(&format!("golden-{fmt}"));
    let forge_dir = scratch.0.join("forge");
    let stop1 = scratch.0.join("stop1");
    let stop2 = scratch.0.join("stop2");

    let child1 = Command::new(fg_bin())
        .args([
            "setup",
            "start",
            &forge_dir.display().to_string(),
            "--listen",
            "127.0.0.1:0",
            "--object-format",
            fmt,
            "--stop-file",
            &stop1.display().to_string(),
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn first fg setup start");
    let (lines1, _err1) = wait_for_json_lines_and_stop(child1, &stop1, 3);
    assert_eq!(
        lines1.len(),
        4,
        "first start emits 4 JSON lines: {lines1:?}"
    );

    let init_v = bounded_json::parse(lines1[0].as_bytes()).unwrap();
    let init_obj = init_v.object().unwrap();
    let listen1_v = bounded_json::parse(lines1[2].as_bytes()).unwrap();
    let listen1_obj = listen1_v.object().unwrap();
    let tenant = init_obj
        .get("tenant_id")
        .unwrap()
        .text()
        .unwrap()
        .to_owned();
    let repo = init_obj
        .get("repository_id")
        .unwrap()
        .text()
        .unwrap()
        .to_owned();
    let port1 = listen1_obj
        .get("address")
        .unwrap()
        .text()
        .unwrap()
        .rsplit_once(':')
        .unwrap()
        .1
        .to_owned();

    let first_scrubbed: Vec<bounded_json::Value> = lines1
        .iter()
        .map(|l| scrub_json_record(l, &forge_dir, &tenant, &repo, &port1))
        .collect();

    // Restart on the same forge directory; token and repository must be preserved.
    let token_before = fs::read_to_string(forge_dir.join("config/operator.token")).unwrap();
    let child2 = Command::new(fg_bin())
        .args([
            "setup",
            "start",
            &forge_dir.display().to_string(),
            "--listen",
            "127.0.0.1:0",
            "--stop-file",
            &stop2.display().to_string(),
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn restart fg setup start");
    let (lines2, _err2) = wait_for_json_lines_and_stop(child2, &stop2, 1);
    assert_eq!(lines2.len(), 2, "restart emits 2 JSON lines: {lines2:?}");
    let listen2_v = bounded_json::parse(lines2[0].as_bytes()).unwrap();
    let listen2_obj = listen2_v.object().unwrap();
    let port2 = listen2_obj
        .get("address")
        .unwrap()
        .text()
        .unwrap()
        .rsplit_once(':')
        .unwrap()
        .1
        .to_owned();
    let restart_scrubbed: Vec<bounded_json::Value> = lines2
        .iter()
        .map(|l| scrub_json_record(l, &forge_dir, &tenant, &repo, &port2))
        .collect();

    let token_after = fs::read_to_string(forge_dir.join("config/operator.token")).unwrap();
    assert_eq!(
        token_before, token_after,
        "restart must preserve operator token"
    );
    assert!(
        !lines2.iter().any(|l| l.contains(token_before.trim())),
        "restart JSON must not re-print plaintext operator token"
    );

    let actual = bounded_json::object([
        ("first_start", bounded_json::Value::Array(first_scrubbed)),
        ("restart", bounded_json::Value::Array(restart_scrubbed)),
    ]);
    let expected = bounded_json::parse(golden_text.as_bytes()).expect("parse committed golden");
    assert_eq!(
        actual, expected,
        "scrubbed --json output drifted from golden for {fmt}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for secret in [
            "config/operator.token",
            "config/git-credentials",
            "config/setup-token.json",
            "config/.setup-token.key",
            "config/repositories.table",
        ] {
            let mode = fs::symlink_metadata(forge_dir.join(secret))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{secret} must be mode 0600, got {mode:o}");
        }
        for dir_rel in ["store", "config", "config/credentials", "run"] {
            let mode = fs::symlink_metadata(forge_dir.join(dir_rel))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "{dir_rel} must be mode 0700, got {mode:o}");
        }
    }
}

#[test]
fn setup_start_json_matches_committed_goldens_for_sha1_and_sha256() {
    assert_json_golden_for_format("sha1", include_str!("goldens/setup_start_sha1.json"));
    assert_json_golden_for_format("sha256", include_str!("goldens/setup_start_sha256.json"));
}

#[test]
fn setup_start_refuses_foreign_dir_taken_port_and_running_lock_without_modifying_data() {
    let scratch = ScratchDir::new("refusals");

    // 1. Foreign non-empty directory is refused without touching its contents.
    let foreign = scratch.0.join("foreign");
    fs::create_dir_all(&foreign).unwrap();
    fs::write(foreign.join("important.txt"), b"keep-me\n").unwrap();
    let out = Command::new(fg_bin())
        .args([
            "setup",
            "start",
            &foreign.display().to_string(),
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .expect("run setup start on foreign dir");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not empty"), "{stderr}");
    assert_eq!(
        fs::read(foreign.join("important.txt")).unwrap(),
        b"keep-me\n"
    );
    assert!(!foreign.join("config").exists());
    assert!(!foreign.join("store").exists());

    // 2. Taken port on an empty directory is refused with ZERO files created.
    let occupied = TcpListener::bind("127.0.0.1:0").expect("bind occupied port");
    let occupied_addr = occupied.local_addr().unwrap();
    let empty_taken = scratch.0.join("empty-taken");
    fs::create_dir_all(&empty_taken).unwrap();
    let out = Command::new(fg_bin())
        .args([
            "setup",
            "start",
            &empty_taken.display().to_string(),
            "--listen",
            &occupied_addr.to_string(),
        ])
        .output()
        .expect("run setup start on taken port");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("already in use"), "{stderr}");
    assert_eq!(fs::read_dir(&empty_taken).unwrap().count(), 0);
    drop(occupied);

    // 3. Running instance refuses a second start on the same directory without
    //    modifying any existing state.
    let live_dir = scratch.0.join("live");
    let stop_file = scratch.0.join("live-stop");
    let mut first = Command::new(fg_bin())
        .args([
            "setup",
            "start",
            &live_dir.display().to_string(),
            "--listen",
            "127.0.0.1:0",
            "--stop-file",
            &stop_file.display().to_string(),
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn live instance");

    let stdout = first.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    for _ in 0..3 {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
    }
    let token_snapshot = fs::read_to_string(live_dir.join("config/operator.token")).unwrap();

    let second = Command::new(fg_bin())
        .args([
            "setup",
            "start",
            &live_dir.display().to_string(),
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .expect("spawn conflicting second start");
    assert!(!second.status.success());
    let second_err = String::from_utf8_lossy(&second.stderr);
    assert!(second_err.contains("already running"), "{second_err}");
    assert_eq!(
        fs::read_to_string(live_dir.join("config/operator.token")).unwrap(),
        token_snapshot
    );

    fs::write(&stop_file, b"stop\n").unwrap();
    let status = first.wait().unwrap();
    assert!(status.success());

    // 4. Restarting with a mismatched --object-format refuses without changing data.
    let mismatch = Command::new(fg_bin())
        .args([
            "setup",
            "start",
            &live_dir.display().to_string(),
            "--listen",
            "127.0.0.1:0",
            "--object-format",
            "sha256",
        ])
        .output()
        .expect("run setup start with mismatched format");
    assert!(!mismatch.status.success());
    let mismatch_err = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        mismatch_err.contains("object format sha1"),
        "{mismatch_err}"
    );
    assert_eq!(
        fs::read_to_string(live_dir.join("config/operator.token")).unwrap(),
        token_snapshot
    );
}

/// The first two commands of the README. A newcomer sees nothing but the result, and a refusal in words even when
/// stdout goes to a file.
#[test]
fn setup_init_and_claim_say_nothing_beside_their_result_and_explain_a_refusal() {
    let scratch = ScratchDir::new("quiet");
    let path = |name: &str| scratch.0.join(name).display().to_string();
    let (store, config, stop) = (path("store"), path("config"), path("stop"));
    let run = |args: &[&str]| {
        let out = Command::new(fg_bin())
            .arg("setup")
            .args(args)
            .output()
            .expect("run fg setup");
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).expect("UTF-8");
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let field = |json: &str, name: &str| {
        let start = json
            .split_once(&format!("\"{name}\":\""))
            .unwrap_or_else(|| panic!("no {name} in {json}"))
            .1;
        start.split('"').next().expect("value").to_owned()
    };

    let (code, stdout, stderr) = run(&[
        "init",
        &store,
        &config,
        "--listen",
        "127.0.0.1:0",
        "--stop-file",
        &stop,
    ]);
    assert_eq!((code, stderr.as_str()), (Some(0), ""), "{stdout}");
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let token = field(&stdout, "setup_token");

    // One character off: refused, and the reason is readable without stdout.
    let last = if token.ends_with('0') { "1" } else { "0" };
    let wrong = format!("{}{last}", &token[..token.len() - 1]);
    let claim = |token: &str| {
        run(&[
            "claim",
            &config,
            "--idempotency-key",
            "first",
            "--token",
            token,
        ])
    };
    let (code, stdout, stderr) = claim(&wrong);
    assert_eq!(code, Some(3), "{stdout}{stderr}");
    let cause = field(&stdout, "refusal_cause");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.starts_with("setup claim refused: "), "{stderr}");
    assert!(
        stderr.trim_end().ends_with(&format!("({cause})")),
        "{stderr}"
    );
    assert!(
        !stderr.contains(&wrong) && !stderr.contains(&token),
        "{stderr}"
    );

    let (code, stdout, stderr) = claim(&token);
    assert_eq!((code, stderr.as_str()), (Some(0), ""), "{stdout}");
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert!(stdout.contains("\"outcome\":\"committed\""), "{stdout}");
}
