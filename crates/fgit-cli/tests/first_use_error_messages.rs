#![forbid(unsafe_code)]

//! Acceptance tests for `frankengit-first-use-error-messages-1cdtn`:
//! - AC 1: Every command listed in `fg --help` exits 0 on `--help` with its own text;
//!         `fg` alone prints the short starter; `fg --help` groups all commands by task.
//! - AC 2: First four user-error cases print field, reason, and next step (or 401 with
//!         accepted token formats, keeping well-formed unknown 401 byte-identical),
//!         each with a permitted twin that succeeds.
//! - AC 3: Table-driven test with >= 2 bad inputs for every command in Deliver 5 refusing
//!         Rust debug syntax and internal type names.
//! - AC 4: Planted secret canaries across every secret-bearing input never appear in any output.
//! - AC 5: Script-facing JSON error codes and exit codes remain unchanged (`--help` -> 0).

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const TENANT: &str = "11111111111111111111111111111111";
const REPO: &str = "22222222222222222222222222222222";
const ADMIN: &str = "33333333333333333333333333333333";
const ALICE: &str = "44444444444444444444444444444444";

struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fg-1cdtn-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fg")
}

fn run_fg(args: &[&str]) -> Output {
    Command::new(fg_bin())
        .args(args)
        .output()
        .expect("spawn fg binary")
}

fn write_private(path: &Path, content: &[u8]) {
    fs::write(path, content).expect("write private file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

fn sha256_hex(bytes: &[u8]) -> String {
    fgit_crypto::sha256_digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn extract_human_error(stderr: &str) -> String {
    for line in stderr.lines().rev() {
        let trimmed = line.trim();
        if trimmed.starts_with('{')
            && let Ok(fgit_schema::json::Value::Object(map)) =
                fgit_schema::json::parse(trimmed.as_bytes())
            && let Some(fgit_schema::json::Value::String(msg)) = map.get("error")
        {
            return msg.clone();
        }
    }
    stderr.trim().to_owned()
}

fn contains_camel_case_identifier(message: &str) -> Option<String> {
    // Strip documented brand name ("FrankenGit") and JSON `"refusal_code":"..."`
    // machine tokens before scanning for leaked Rust type/variant names.
    let mut sanitized = message.replace("FrankenGit", "");
    while let Some(pos) = sanitized.find("\"refusal_code\":\"") {
        let start = pos + "\"refusal_code\":\"".len();
        if let Some(end_rel) = sanitized[start..].find('"') {
            sanitized.replace_range(pos..start + end_rel + 1, "");
        } else {
            break;
        }
    }
    for token in sanitized.split(|c: char| !c.is_ascii_alphanumeric()) {
        let bytes = token.as_bytes();
        if bytes.len() < 3 || !bytes[0].is_ascii_uppercase() {
            continue;
        }
        let mut saw_lower = false;
        let mut saw_second_upper = false;
        for &b in &bytes[1..] {
            if b.is_ascii_lowercase() {
                saw_lower = true;
            } else if b.is_ascii_uppercase() && saw_lower {
                saw_second_upper = true;
            }
        }
        if saw_lower && saw_second_upper {
            return Some(token.to_owned());
        }
    }
    None
}

fn assert_no_rust_debug_or_internal_types(label: &str, message: &str) {
    assert!(
        !message.trim().is_empty(),
        "{label}: error message was empty"
    );
    if let Some(camel) = contains_camel_case_identifier(message) {
        panic!("{label}: error message leaked CamelCase internal identifier '{camel}': {message}");
    }
    for forbidden in ["Err(", "Some(", "None", "::", "{", "}"] {
        assert!(
            !message.contains(forbidden),
            "{label}: error message leaked Rust debug syntax '{forbidden}': {message}"
        );
    }
    assert!(
        !message.ends_with(": Unavailable") && !message.ends_with(": RefUnavailable"),
        "{label}: error message leaked bare Rust variant: {message}"
    );
}

struct ChildGuard {
    child: Child,
    stop_file: PathBuf,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.stop_file, b"stop\n");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_serve_http(args: &[&str], stop_file: PathBuf) -> (ChildGuard, String, String) {
    let mut child = Command::new(fg_bin())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fg serve-http");
    let stdout = child.stdout.take().expect("capture serve-http stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read ready JSON line");
    let parsed = fgit_schema::json::parse(line.trim().as_bytes())
        .unwrap_or_else(|e| panic!("invalid serve-http ready JSON `{line}`: {e}"));
    let fgit_schema::json::Value::Object(map) = parsed else {
        panic!("expected JSON object from serve-http, got `{line}`");
    };
    let url = match map.get("url") {
        Some(fgit_schema::json::Value::String(u)) => u.clone(),
        _ => panic!("missing url in serve-http ready JSON: `{line}`"),
    };
    let addr = url
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('/'))
        .map(|(a, _)| a.to_owned())
        .expect("parse listen address");
    let route = url
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('/'))
        .map(|(_, r)| format!("/{r}"))
        .expect("parse route");
    (ChildGuard { child, stop_file }, addr, route)
}

fn current_head_token(storage_str: &str) -> String {
    let at_out = run_fg(&["at", storage_str, TENANT, REPO, "latest"]);
    assert_eq!(
        at_out.status.code(),
        Some(0),
        "fg at latest failed: {}",
        String::from_utf8_lossy(&at_out.stderr)
    );
    let text = String::from_utf8(at_out.stdout).expect("UTF-8 at output");
    let after_head = text
        .split_once("(head ")
        .expect("missing `(head ` in fg at output")
        .1;
    after_head
        .split([',', ')', ' '])
        .next()
        .expect("head token")
        .to_owned()
}

fn raw_http_get(addr: &str, target: &str, authorization: Option<&str>) -> (String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to serve-http");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let auth_header = authorization
        .map(|v| format!("Authorization: {v}\r\n"))
        .unwrap_or_default();
    let req =
        format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}Connection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .expect("write HTTP request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");
    let text = String::from_utf8(raw).expect("UTF-8 HTTP response");
    let (head, body) = text.split_once("\r\n\r\n").expect("split HTTP head/body");
    (head.to_owned(), body.to_owned())
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[test]
fn ac1_fg_help_groups_all_commands_and_every_command_help_exits_zero_with_own_text() {
    // Bare `fg` prints the short starter with the 3 newcomer commands and exits 0.
    let bare = run_fg(&[]);
    assert_eq!(
        bare.status.code(),
        Some(0),
        "bare fg stderr: {}",
        String::from_utf8_lossy(&bare.stderr)
    );
    let bare_out = String::from_utf8(bare.stdout).unwrap();
    assert!(bare_out.contains("fg setup"), "{bare_out}");
    assert!(bare_out.contains("fg import"), "{bare_out}");
    assert!(bare_out.contains("fg serve-http"), "{bare_out}");
    assert!(bare_out.contains("fg --help"), "{bare_out}");
    assert!(
        bare_out.lines().count() <= 15,
        "bare fg should stay short:\n{bare_out}"
    );

    // `fg --help` exits 0 and groups all commands by the 6 task headings.
    let global = run_fg(&["--help"]);
    assert_eq!(
        global.status.code(),
        Some(0),
        "fg --help stderr: {}",
        String::from_utf8_lossy(&global.stderr)
    );
    let global_out = String::from_utf8(global.stdout).unwrap();
    for heading in [
        "Start:",
        "Work with Git:",
        "Review and merge:",
        "Operate:",
        "Agents:",
        "Verify:",
    ] {
        assert!(
            global_out.contains(heading),
            "missing group heading `{heading}` in fg --help"
        );
    }

    // Extract every `fg <command>` listed in `fg --help` and check every single one!
    let mut commands = Vec::new();
    let mut seen = BTreeSet::new();
    for line in global_out.lines() {
        if let Some(rest) = line.strip_prefix("  fg ") {
            let name = rest.split_whitespace().next().unwrap();
            assert!(
                seen.insert(name.to_owned()),
                "duplicate command `{name}` in fg --help"
            );
            commands.push(name.to_owned());
        }
    }
    assert!(
        commands.len() >= 83,
        "expected all >=83 dispatched commands in fg --help, found {}",
        commands.len()
    );

    for cmd in &commands {
        let out = run_fg(&[cmd.as_str(), "--help"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "fg {cmd} --help failed (rc={:?}): stdout={}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = if stdout.trim().is_empty() {
            stderr.as_ref()
        } else {
            stdout.as_ref()
        };
        assert!(
            !combined.trim().is_empty(),
            "fg {cmd} --help produced empty output"
        );
        assert_ne!(
            combined.trim(),
            global_out.trim(),
            "fg {cmd} --help printed the global help wall instead of its own help"
        );
    }
}

#[test]
fn ac2_first_four_error_cases_and_permitted_twins() {
    let scratch = Scratch::new("ac2");
    let storage = scratch.0.join("repo-legacy");
    let storage_str = storage.to_str().unwrap();

    // Initialize default (legacy) repository.
    let init = run_fg(&["init", storage_str, TENANT, REPO]);
    assert_eq!(
        init.status.code(),
        Some(0),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // ---- Case 1: `fg token create` without `--label` vs permitted twin with `--label` ----
    let bad_tok = run_fg(&[
        "token",
        "create",
        storage_str,
        TENANT,
        REPO,
        "--trusted-local",
        "--principal",
        ADMIN,
        "--idempotency-key",
        "tok-missing-label",
        "--number",
        "1",
        "--for-principal",
        ALICE,
        "--scopes",
        "read",
    ]);
    assert_eq!(bad_tok.status.code(), Some(2));
    let bad_tok_err = extract_human_error(&String::from_utf8_lossy(&bad_tok.stderr));
    assert!(
        bad_tok_err.contains("--label"),
        "must name field --label: {bad_tok_err}"
    );
    assert!(
        bad_tok_err.contains("requires"),
        "must state reason: {bad_tok_err}"
    );
    assert!(
        bad_tok_err.contains("pass --label"),
        "must state next step: {bad_tok_err}"
    );
    assert_no_rust_debug_or_internal_types("token create without --label", &bad_tok_err);

    let good_tok = run_fg(&[
        "token",
        "create",
        storage_str,
        TENANT,
        REPO,
        "--trusted-local",
        "--principal",
        ADMIN,
        "--idempotency-key",
        "tok-with-label",
        "--number",
        "1",
        "--for-principal",
        ALICE,
        "--scopes",
        "read",
        "--label",
        "ci-deploy",
    ]);
    assert_eq!(
        good_tok.status.code(),
        Some(0),
        "token twin failed: {}",
        String::from_utf8_lossy(&good_tok.stderr)
    );
    let good_tok_out = String::from_utf8(good_tok.stdout).unwrap();
    assert!(
        good_tok_out.contains("\"committed\":true"),
        "{good_tok_out}"
    );
    assert!(good_tok_out.contains("fg_pat_"), "{good_tok_out}");

    // ---- Case 2: Credentials file unknown scope & out-of-order scope vs permitted twin ----
    let header_out = run_fg(&[
        "serve-http",
        storage_str,
        TENANT,
        REPO,
        "127.0.0.1:0",
        "--trusted-local",
        "--print-credentials-header",
    ]);
    assert_eq!(header_out.status.code(), Some(0));
    let header_line = String::from_utf8(header_out.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let valid_token = "a".repeat(64);
    let valid_digest = sha256_hex(valid_token.as_bytes());
    let bad_scope_creds = scratch.0.join("creds-unknown-scope");
    write_private(
        &bad_scope_creds,
        format!("{header_line}\n{valid_digest} {ALICE} write\n").as_bytes(),
    );
    let out = run_fg(&[
        "serve-http",
        storage_str,
        TENANT,
        REPO,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        bad_scope_creds.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let err = extract_human_error(&String::from_utf8_lossy(&out.stderr));
    assert!(err.contains("line 2"), "{err}");
    assert!(err.contains("field scopes"), "{err}");
    assert!(err.contains("'write'"), "{err}");
    assert!(err.contains("valid scopes are:"), "{err}");
    assert!(!err.contains(&valid_digest), "digest leaked: {err}");
    assert_no_rust_debug_or_internal_types("creds unknown scope", &err);

    let bad_order_creds = scratch.0.join("creds-bad-order");
    write_private(
        &bad_order_creds,
        format!("{header_line}\n{valid_digest} {ALICE} receive,read\n").as_bytes(),
    );
    let out = run_fg(&[
        "serve-http",
        storage_str,
        TENANT,
        REPO,
        "127.0.0.1:0",
        "--trusted-local",
        "--credentials-file",
        bad_order_creds.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let err = extract_human_error(&String::from_utf8_lossy(&out.stderr));
    assert!(err.contains("line 2"), "{err}");
    assert!(err.contains("field scopes"), "{err}");
    assert!(err.contains("'read'"), "{err}");
    assert!(err.contains("'receive'"), "{err}");
    assert!(err.contains("canonical order"), "{err}");
    assert_no_rust_debug_or_internal_types("creds out-of-order", &err);

    // Permitted twin for Case 2 AND live server for Case 3 & Case 4!
    let good_creds = scratch.0.join("creds-good");
    write_private(
        &good_creds,
        format!("{header_line}\n{valid_digest} {ALICE} read,receive\n").as_bytes(),
    );
    let stop_file = scratch.0.join("stop-legacy");
    let (_guard, addr, route) = spawn_serve_http(
        &[
            "serve-http",
            storage_str,
            TENANT,
            REPO,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            good_creds.to_str().unwrap(),
            "--allow-source",
            "--continuous",
            "--stop-file",
            stop_file.to_str().unwrap(),
        ],
        stop_file.clone(),
    );

    // ---- Case 4: HTTP 401 malformed token vs well-formed unknown token vs valid token ----
    let info_refs = format!("{route}/info/refs?service=git-upload-pack");
    let (head_mal, body_mal) = raw_http_get(&addr, &info_refs, Some("Bearer wrong-short-token"));
    assert!(
        head_mal.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "{head_mal}"
    );
    assert!(
        body_mal.contains("64 lowercase hexadecimal characters"),
        "{body_mal}"
    );
    assert!(body_mal.contains("fg_pat_<64 lowercase hex>"), "{body_mal}");
    assert!(
        body_mal.contains("fgagent_<64 lowercase hex>"),
        "{body_mal}"
    );
    assert!(
        !body_mal.contains("wrong-short-token"),
        "token echoed: {body_mal}"
    );

    let basic_mal = format!("Basic {}", base64_encode(b"git:wrong-short-token"));
    let (head_bmal, body_bmal) = raw_http_get(&addr, &info_refs, Some(&basic_mal));
    assert!(
        head_bmal.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "{head_bmal}"
    );
    assert!(
        body_bmal.contains("64 lowercase hexadecimal characters"),
        "{body_bmal}"
    );
    assert!(
        !body_bmal.contains("wrong-short-token"),
        "basic password echoed: {body_bmal}"
    );

    // Well-formed unknown token keeps byte-identical body!
    let unknown_valid_fmt = "b".repeat(64);
    let (head_unk, body_unk) = raw_http_get(
        &addr,
        &info_refs,
        Some(&format!("Bearer {unknown_valid_fmt}")),
    );
    assert!(
        head_unk.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "{head_unk}"
    );
    assert_eq!(body_unk, "Smart HTTP request refused\n");

    // Permitted twin: valid token succeeds with HTTP 200!
    let (head_ok, _body_ok) =
        raw_http_get(&addr, &info_refs, Some(&format!("Bearer {valid_token}")));
    assert!(head_ok.starts_with("HTTP/1.1 200 OK\r\n"), "{head_ok}");

    // ---- Case 3: `fg verify-read` on legacy repo gets 409 reason + remedy ----
    let token_file = scratch.0.join("client-token");
    write_private(&token_file, format!("{valid_token}\n").as_bytes());
    let head_str = current_head_token(storage_str);
    let vr_url = format!("http://{addr}{route}");
    let bad_vr = run_fg(&[
        "verify-read",
        "--url",
        &vr_url,
        "--token-file",
        token_file.to_str().unwrap(),
        "--trusted-head",
        &head_str,
        "--ref",
        "refs/heads/main",
        "--path",
        "README.md",
    ]);
    assert_eq!(bad_vr.status.code(), Some(2));
    let bad_vr_stderr = String::from_utf8(bad_vr.stderr).unwrap();
    // AC 5: JSON error code remains `http_status`!
    assert!(
        bad_vr_stderr.contains("\"code\":\"http_status\""),
        "{bad_vr_stderr}"
    );
    let bad_vr_err = extract_human_error(&bad_vr_stderr);
    assert!(
        bad_vr_err.contains("verified_blob_layout_unavailable"),
        "{bad_vr_err}"
    );
    assert!(bad_vr_err.contains("--root-layout"), "{bad_vr_err}");
    assert!(bad_vr_err.contains("ref-merkle-v2"), "{bad_vr_err}");
    assert_no_rust_debug_or_internal_types("verify-read legacy 409", &bad_vr_err);

    // Permitted twin for Case 3: repo initialized with `--root-layout ref-merkle-v2` + initial commit.
    let v2_storage = scratch.0.join("repo-v2");
    let v2_str = v2_storage.to_str().unwrap();
    let init_v2 = run_fg(&[
        "init",
        v2_str,
        TENANT,
        REPO,
        "--root-layout",
        "ref-merkle-v2",
    ]);
    assert_eq!(init_v2.status.code(), Some(0));
    let patch_file = scratch.0.join("initial.patch");
    fs::write(
        &patch_file,
        "diff --git a/README.md b/README.md\nnew file mode 100644\n--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+verified-blob-ok\n",
    )
    .unwrap();
    let patch_bundle = scratch.0.join("init.bundle");
    let prep = run_fg(&[
        "patch",
        "prepare-initial",
        v2_str,
        TENANT,
        REPO,
        "refs/heads/main",
        patch_file.to_str().unwrap(),
        patch_bundle.to_str().unwrap(),
        "--trusted-local",
        "--profile",
        "exact-v1",
        "--author",
        "Test <test@example.com>",
        "--timestamp",
        "1750000000",
        "--message",
        "initial",
    ]);
    assert_eq!(
        prep.status.code(),
        Some(0),
        "prepare-initial failed: {}",
        String::from_utf8_lossy(&prep.stderr)
    );
    let prep_json = fgit_schema::json::parse(prep.stdout.as_slice()).unwrap();
    let expected_commit = match &prep_json {
        fgit_schema::json::Value::Object(m) => match m.get("candidate_commit") {
            Some(fgit_schema::json::Value::String(c)) => c.clone(),
            _ => panic!(
                "missing candidate_commit: {}",
                String::from_utf8_lossy(&prep.stdout)
            ),
        },
        _ => panic!("expected JSON object"),
    };
    let apply = run_fg(&[
        "patch",
        "apply-initial",
        v2_str,
        TENANT,
        REPO,
        "refs/heads/main",
        patch_bundle.to_str().unwrap(),
        "--trusted-local",
        "--principal",
        ADMIN,
        "--idempotency-key",
        "init-commit-1",
        "--expected-commit",
        &expected_commit,
    ]);
    assert_eq!(
        apply.status.code(),
        Some(0),
        "apply-initial failed: {}",
        String::from_utf8_lossy(&apply.stderr)
    );

    let v2_header = String::from_utf8(
        run_fg(&[
            "serve-http",
            v2_str,
            TENANT,
            REPO,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ])
        .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let v2_creds = scratch.0.join("creds-v2");
    write_private(
        &v2_creds,
        format!("{v2_header}\n{valid_digest} {ALICE} read\n").as_bytes(),
    );
    let stop_v2 = scratch.0.join("stop-v2");
    let (_guard_v2, addr_v2, route_v2) = spawn_serve_http(
        &[
            "serve-http",
            v2_str,
            TENANT,
            REPO,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            v2_creds.to_str().unwrap(),
            "--allow-source",
            "--continuous",
            "--stop-file",
            stop_v2.to_str().unwrap(),
        ],
        stop_v2.clone(),
    );
    let v2_head = current_head_token(v2_str);
    let good_vr = run_fg(&[
        "verify-read",
        "--url",
        &format!("http://{addr_v2}{route_v2}"),
        "--token-file",
        token_file.to_str().unwrap(),
        "--trusted-head",
        &v2_head,
        "--ref",
        "refs/heads/main",
        "--path",
        "README.md",
    ]);
    assert_eq!(
        good_vr.status.code(),
        Some(0),
        "verify-read twin failed: {}",
        String::from_utf8_lossy(&good_vr.stderr)
    );
    assert_eq!(good_vr.stdout, b"verified-blob-ok\n");
}

#[test]
fn ac3_table_driven_deliver5_bad_inputs_never_emit_debug_or_internal_types() {
    let scratch = Scratch::new("ac3");
    let storage = scratch.0.join("repo");
    let storage_str = storage.to_str().unwrap();
    assert_eq!(
        run_fg(&["init", storage_str, TENANT, REPO]).status.code(),
        Some(0)
    );

    let header_line = String::from_utf8(
        run_fg(&[
            "serve-http",
            storage_str,
            TENANT,
            REPO,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ])
        .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let valid_digest = sha256_hex("a".repeat(64).as_bytes());
    let bad_creds_1 = scratch.0.join("creds-bad-1");
    write_private(
        &bad_creds_1,
        format!("{header_line}\n{valid_digest} {ALICE} bogus-scope\n").as_bytes(),
    );
    let bad_creds_2 = scratch.0.join("creds-bad-2");
    write_private(
        &bad_creds_2,
        format!("{header_line}\nnot-hex {ALICE} read\n").as_bytes(),
    );

    let oid1 = "1".repeat(40);
    let oid2 = "2".repeat(40);
    let zero_oid = "0".repeat(40);
    let fake_bundle = scratch.0.join("bundle.bin");
    fs::write(&fake_bundle, b"dummy").unwrap();
    let backup_out = scratch.0.join("backup.fgsrc");

    // At least 2 bad inputs for EACH of the 9 commands in Deliver 5:
    // init, import, serve-http, token, credentials, issue, pr, merge, backup.
    let cases: &[(&str, Vec<&str>)] = &[
        // 1. init (2 bad inputs)
        (
            "init/bad-tenant",
            vec!["init", storage_str, "not-a-tenant", REPO],
        ),
        (
            "init/bad-layout",
            vec![
                "init",
                storage_str,
                TENANT,
                REPO,
                "--root-layout",
                "bogus-layout",
            ],
        ),
        // 2. import (2 bad inputs)
        (
            "import/bad-tenant",
            vec![
                "import",
                storage_str,
                "bad-tenant",
                REPO,
                ADMIN,
                "k1",
                storage_str,
            ],
        ),
        (
            "import/unknown-flag",
            vec![
                "import",
                storage_str,
                TENANT,
                REPO,
                ADMIN,
                "k1",
                storage_str,
                "--bogus-flag",
                "1",
            ],
        ),
        // 3. serve-http (2 bad inputs)
        (
            "serve-http/bad-eviction",
            vec![
                "serve-http",
                storage_str,
                TENANT,
                REPO,
                "127.0.0.1:0",
                "--trusted-local",
                "--canonical-credentials",
                "--eviction-policy",
                "bogus",
            ],
        ),
        (
            "serve-http/bad-retry",
            vec![
                "serve-http",
                storage_str,
                TENANT,
                REPO,
                "127.0.0.1:0",
                "--trusted-local",
                "--canonical-credentials",
                "--authority-retry-policy",
                "bogus",
            ],
        ),
        // 4. token (2 bad inputs)
        (
            "token/missing-label",
            vec![
                "token",
                "create",
                storage_str,
                TENANT,
                REPO,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "k1",
                "--number",
                "1",
                "--for-principal",
                ALICE,
                "--scopes",
                "read",
            ],
        ),
        (
            "token/unknown-scope",
            vec![
                "token",
                "create",
                storage_str,
                TENANT,
                REPO,
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "k2",
                "--number",
                "1",
                "--for-principal",
                ALICE,
                "--scopes",
                "bogus-scope",
                "--label",
                "ci",
            ],
        ),
        // 5. credentials file (2 bad inputs)
        (
            "credentials/unknown-scope",
            vec![
                "serve-http",
                storage_str,
                TENANT,
                REPO,
                "127.0.0.1:0",
                "--trusted-local",
                "--credentials-file",
                bad_creds_1.to_str().unwrap(),
            ],
        ),
        (
            "credentials/bad-digest",
            vec![
                "serve-http",
                storage_str,
                TENANT,
                REPO,
                "127.0.0.1:0",
                "--trusted-local",
                "--credentials-file",
                bad_creds_2.to_str().unwrap(),
            ],
        ),
        // 6. issue (2 bad inputs)
        (
            "issue/bad-tenant",
            vec![
                "issue",
                "open",
                storage_str,
                "bad-tenant",
                REPO,
                "1",
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "k1",
                "--expected-version",
                "0",
                "--title",
                "hi",
                "--body",
                "",
            ],
        ),
        (
            "issue/unknown-option",
            vec![
                "issue",
                "open",
                storage_str,
                TENANT,
                REPO,
                "1",
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "k1",
                "--expected-version",
                "0",
                "--title",
                "hi",
                "--body",
                "",
                "--bogus",
                "1",
            ],
        ),
        // 7. pr (2 bad inputs)
        (
            "pr/bad-tenant",
            vec![
                "pr",
                "open",
                storage_str,
                "bad-tenant",
                REPO,
                "1",
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "k1",
                "--source-ref",
                "refs/heads/feat",
                "--expected-source",
                &oid1,
                "--target-ref",
                "refs/heads/main",
                "--expected-target",
                &oid2,
                "--expected-version",
                "0",
                "--title",
                "t",
                "--body",
                "",
            ],
        ),
        (
            "pr/unknown-option",
            vec![
                "pr",
                "open",
                storage_str,
                TENANT,
                REPO,
                "1",
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "k1",
                "--source-ref",
                "refs/heads/feat",
                "--expected-source",
                &oid1,
                "--target-ref",
                "refs/heads/main",
                "--expected-target",
                &oid2,
                "--expected-version",
                "0",
                "--title",
                "t",
                "--body",
                "",
                "--bogus",
                "1",
            ],
        ),
        // 8. merge (2 bad inputs)
        (
            "merge/zero-oid",
            vec![
                "merge",
                "apply",
                storage_str,
                TENANT,
                REPO,
                "refs/heads/main",
                fake_bundle.to_str().unwrap(),
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "k1",
                "--source-ref",
                "refs/heads/feat",
                "--expected-source",
                &zero_oid,
                "--expected-target",
                &oid2,
                "--merge-base",
                &oid1,
                "--expected-commit",
                &oid1,
                "--pull-request",
                "1",
                "--expected-version",
                "1",
            ],
        ),
        (
            "merge/non-branch-ref",
            vec![
                "merge",
                "apply",
                storage_str,
                TENANT,
                REPO,
                "refs/tags/v1",
                fake_bundle.to_str().unwrap(),
                "--trusted-local",
                "--principal",
                ADMIN,
                "--idempotency-key",
                "k1",
                "--source-ref",
                "refs/tags/v2",
                "--expected-source",
                &oid1,
                "--expected-target",
                &oid2,
                "--merge-base",
                &oid1,
                "--expected-commit",
                &oid1,
                "--pull-request",
                "1",
                "--expected-version",
                "1",
            ],
        ),
        // 9. backup (2 bad inputs)
        (
            "backup/missing-trusted-local",
            vec![
                "backup",
                "export",
                storage_str,
                backup_out.to_str().unwrap(),
                TENANT,
                REPO,
            ],
        ),
        (
            "backup/unknown-option",
            vec![
                "backup",
                "export",
                storage_str,
                backup_out.to_str().unwrap(),
                TENANT,
                REPO,
                "--trusted-local",
                "--bogus-option",
            ],
        ),
    ];

    for (label, argv) in cases {
        let out = run_fg(argv);
        assert!(
            !out.status.success(),
            "{label}: expected non-zero exit code, got 0"
        );
        let msg = extract_human_error(&String::from_utf8_lossy(&out.stderr));
        assert_no_rust_debug_or_internal_types(label, &msg);
    }

    // Additional newcomer mistakes from 1cdtn rework (WildLeopard Item 2 & Item 3):
    // 1. `fg init` on a regular file names the path + next step.
    let regular_file = scratch.0.join("afile");
    fs::write(&regular_file, b"not a dir").unwrap();
    let init_file = run_fg(&["init", regular_file.to_str().unwrap(), TENANT, REPO]);
    assert_eq!(init_file.status.code(), Some(2));
    let init_file_msg = extract_human_error(&String::from_utf8_lossy(&init_file.stderr));
    assert!(init_file_msg.contains("afile"), "{init_file_msg}");
    assert_no_rust_debug_or_internal_types("init/file-path", &init_file_msg);

    // 2. `fg init` again with another object format names BOTH existing and requested formats.
    let init_fmt_conflict = run_fg(&["init", storage_str, TENANT, REPO, "sha256"]);
    assert_eq!(init_fmt_conflict.status.code(), Some(2));
    let init_fmt_msg = extract_human_error(&String::from_utf8_lossy(&init_fmt_conflict.stderr));
    assert!(
        init_fmt_msg.contains("sha1") && init_fmt_msg.contains("sha256"),
        "must name existing sha1 and requested sha256 formats: {init_fmt_msg}"
    );
    assert_no_rust_debug_or_internal_types("init/format-conflict", &init_fmt_msg);

    // 3. `fg import` of an empty bare Git directory says empty/no branches (never "admission limit 0").
    let empty_git = scratch.0.join("empty-git");
    fs::create_dir_all(empty_git.join("refs/heads")).unwrap();
    fs::create_dir_all(empty_git.join("objects")).unwrap();
    fs::write(empty_git.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        empty_git.join("config"),
        b"[core]\nrepositoryformatversion = 0\nbare = true\n",
    )
    .unwrap();
    let imp_empty = run_fg(&[
        "import",
        storage_str,
        TENANT,
        REPO,
        ADMIN,
        "empty-k1",
        empty_git.to_str().unwrap(),
    ]);
    assert_eq!(imp_empty.status.code(), Some(2));
    let imp_empty_msg = extract_human_error(&String::from_utf8_lossy(&imp_empty.stderr));
    assert!(
        imp_empty_msg.contains("empty") && !imp_empty_msg.contains("admission limit 0"),
        "{imp_empty_msg}"
    );
    assert!(
        !imp_empty_msg.contains("interrupted publication"),
        "empty repo import must refuse before sealing: {imp_empty_msg}"
    );
    assert_no_rust_debug_or_internal_types("import/empty-repo", &imp_empty_msg);

    // 4. `fg import` of SHA-1 bare repo into SHA-256 store explains format mismatch without GitOidSha256.
    let sha1_src = scratch.0.join("sha1-src");
    fs::create_dir_all(sha1_src.join("refs/heads")).unwrap();
    fs::create_dir_all(sha1_src.join("objects")).unwrap();
    fs::write(sha1_src.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        sha1_src.join("config"),
        b"[core]\nrepositoryformatversion = 0\nbare = true\n",
    )
    .unwrap();
    fs::write(
        sha1_src.join("refs/heads/main"),
        format!("{}\n", "1".repeat(40)),
    )
    .unwrap();
    let store_sha256 = scratch.0.join("repo-sha256");
    assert_eq!(
        run_fg(&[
            "init",
            store_sha256.to_str().unwrap(),
            TENANT,
            REPO,
            "sha256"
        ])
        .status
        .code(),
        Some(0)
    );
    let imp_mismatch = run_fg(&[
        "import",
        store_sha256.to_str().unwrap(),
        TENANT,
        REPO,
        ADMIN,
        "fmt-k1",
        sha1_src.to_str().unwrap(),
    ]);
    assert_eq!(imp_mismatch.status.code(), Some(2));
    let imp_mismatch_msg = extract_human_error(&String::from_utf8_lossy(&imp_mismatch.stderr));
    assert!(
        imp_mismatch_msg.contains("SHA-1") && imp_mismatch_msg.contains("SHA-256"),
        "{imp_mismatch_msg}"
    );
    assert_no_rust_debug_or_internal_types("import/sha1-into-sha256", &imp_mismatch_msg);

    // 5. Wrong repository ID on import, serve-http, and backup export never says "run fg init before doctor".
    let wrong_repo = "44".repeat(16);
    let tok_file = scratch.0.join("valid-tok");
    write_private(&tok_file, format!("{}\n", "ab".repeat(32)).as_bytes());
    for (label, argv) in [
        (
            "import/wrong-repo-id",
            vec![
                "import",
                storage_str,
                TENANT,
                wrong_repo.as_str(),
                ADMIN,
                "wr-1",
                sha1_src.to_str().unwrap(),
            ],
        ),
        (
            "serve-http/wrong-repo-id",
            vec![
                "serve-http",
                storage_str,
                TENANT,
                wrong_repo.as_str(),
                "127.0.0.1:0",
                "--trusted-local",
                "--token-file",
                tok_file.to_str().unwrap(),
                "--principal",
                ADMIN,
            ],
        ),
        (
            "backup/wrong-repo-id",
            vec![
                "backup",
                "export",
                storage_str,
                backup_out.to_str().unwrap(),
                TENANT,
                wrong_repo.as_str(),
                "--trusted-local",
            ],
        ),
    ] {
        let out = run_fg(&argv);
        assert_eq!(out.status.code(), Some(2), "{label}");
        let msg = extract_human_error(&String::from_utf8_lossy(&out.stderr));
        assert!(
            !msg.contains("before doctor"),
            "{label}: misleading doctor advice: {msg}"
        );
        assert!(
            msg.contains(&wrong_repo) || msg.contains("repository"),
            "{label}: must name repository ID: {msg}"
        );
        assert_no_rust_debug_or_internal_types(label, &msg);
    }

    // 6. Missing token file on serve-http & missing store on backup export include the path.
    let missing_tok = scratch.0.join("no-such-token-file");
    let srv_missing_tok = run_fg(&[
        "serve-http",
        storage_str,
        TENANT,
        REPO,
        "127.0.0.1:0",
        "--trusted-local",
        "--token-file",
        missing_tok.to_str().unwrap(),
        "--principal",
        ADMIN,
    ]);
    assert_eq!(srv_missing_tok.status.code(), Some(2));
    let srv_tok_msg = extract_human_error(&String::from_utf8_lossy(&srv_missing_tok.stderr));
    assert!(srv_tok_msg.contains("no-such-token-file"), "{srv_tok_msg}");
    assert_no_rust_debug_or_internal_types("serve-http/missing-token-file", &srv_tok_msg);

    let missing_store = scratch.0.join("no-such-store");
    let bak_missing = run_fg(&[
        "backup",
        "export",
        missing_store.to_str().unwrap(),
        backup_out.to_str().unwrap(),
        TENANT,
        REPO,
        "--trusted-local",
    ]);
    assert_eq!(bak_missing.status.code(), Some(2));
    let bak_missing_msg = extract_human_error(&String::from_utf8_lossy(&bak_missing.stderr));
    assert!(
        bak_missing_msg.contains("no-such-store"),
        "{bak_missing_msg}"
    );
    assert_no_rust_debug_or_internal_types("backup/missing-store", &bak_missing_msg);

    // 7. `fg merge prepare` and `fg log` with missing branch never leak `RefUnavailable`/`Unavailable`.
    let merge_out = scratch.0.join("merge-bundle");
    let merge_missing = run_fg(&[
        "merge",
        "prepare",
        storage_str,
        TENANT,
        REPO,
        "refs/heads/main",
        merge_out.to_str().unwrap(),
        "--trusted-local",
        "--source-ref",
        "refs/heads/nope",
        "--author",
        "a <a@example.invalid>",
        "--timestamp",
        "1",
        "--message",
        "m",
    ]);
    assert_eq!(merge_missing.status.code(), Some(2));
    let merge_msg = extract_human_error(&String::from_utf8_lossy(&merge_missing.stderr));
    assert!(merge_msg.contains("refs/heads/nope"), "{merge_msg}");
    assert_no_rust_debug_or_internal_types("merge/missing-source-branch", &merge_msg);

    let log_missing = run_fg(&[
        "log",
        storage_str,
        TENANT,
        REPO,
        "refs/heads/nope",
        "--trusted-local",
    ]);
    assert_eq!(log_missing.status.code(), Some(2));
    let log_msg = extract_human_error(&String::from_utf8_lossy(&log_missing.stderr));
    assert_no_rust_debug_or_internal_types("log/missing-branch", &log_msg);
}

#[test]
fn ac4_planted_secrets_never_appear_in_any_output() {
    let scratch = Scratch::new("ac4");
    let storage = scratch.0.join("repo");
    let storage_str = storage.to_str().unwrap();
    assert_eq!(
        run_fg(&["init", storage_str, TENANT, REPO]).status.code(),
        Some(0)
    );

    let header_line = String::from_utf8(
        run_fg(&[
            "serve-http",
            storage_str,
            TENANT,
            REPO,
            "127.0.0.1:0",
            "--trusted-local",
            "--print-credentials-header",
        ])
        .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let canary_str = "SUPERSECRET_CANARY_987654321";
    let canary_pat = "fg_pat_cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe";
    let canary_hex64 = "deadbeef".repeat(8);
    let canary_digest = sha256_hex(canary_hex64.as_bytes());
    let all_canaries = [
        canary_str,
        canary_pat,
        canary_hex64.as_str(),
        canary_digest.as_str(),
    ];

    let assert_no_leak = |label: &str, out: &Output| {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        for canary in all_canaries {
            assert!(
                !stdout.contains(canary),
                "{label}: canary `{canary}` leaked to stdout: {stdout}"
            );
            assert!(
                !stderr.contains(canary),
                "{label}: canary `{canary}` leaked to stderr: {stderr}"
            );
        }
    };

    // 1. `fg token create --token <canary>` (both malformed and unknown well-formed PAT)
    for bad_tok in [canary_str, canary_pat] {
        let out = run_fg(&[
            "token",
            "create",
            storage_str,
            TENANT,
            REPO,
            "--token",
            bad_tok,
            "--idempotency-key",
            "secret-test",
            "--number",
            "9",
            "--for-principal",
            ALICE,
            "--scopes",
            "read",
            "--label",
            "ci",
        ]);
        assert!(!out.status.success());
        assert_no_leak("fg token --token", &out);
    }

    // 2. `fg serve-http --token-file <canary>`
    let bad_tok_file = scratch.0.join("bad-token-file");
    write_private(&bad_tok_file, format!("{canary_str}\n").as_bytes());
    let out = run_fg(&[
        "serve-http",
        storage_str,
        TENANT,
        REPO,
        "127.0.0.1:0",
        "--trusted-local",
        "--token-file",
        bad_tok_file.to_str().unwrap(),
        "--principal",
        ADMIN,
    ]);
    assert!(!out.status.success());
    assert_no_leak("fg serve-http --token-file", &out);

    // 3. `fg serve-http --credentials-file` with canary in digest, scopes, and duplicate digest
    for (idx, body) in [
        format!("{header_line}\n{canary_str} {ALICE} read\n"),
        format!("{header_line}\n{canary_pat} {ALICE} read\n"),
        format!("{header_line}\n{canary_digest} {ALICE} {canary_str}\n"),
        format!("{header_line}\n{canary_digest} {ALICE} {canary_pat}\n"),
        format!("{header_line}\n{canary_digest} {ALICE} {canary_hex64}\n"),
        format!("{header_line}\n{canary_digest} {ALICE} read\n{canary_digest} {ADMIN} receive\n"),
    ]
    .iter()
    .enumerate()
    {
        let p = scratch.0.join(format!("creds-canary-{idx}"));
        write_private(&p, body.as_bytes());
        let out = run_fg(&[
            "serve-http",
            storage_str,
            TENANT,
            REPO,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            p.to_str().unwrap(),
        ]);
        assert!(!out.status.success());
        assert_no_leak(&format!("credentials-file-{idx}"), &out);
    }

    // 4. `fg verify-read --token-file <canary>`
    let out = run_fg(&[
        "verify-read",
        "--url",
        "http://127.0.0.1:1/repo",
        "--token-file",
        bad_tok_file.to_str().unwrap(),
        "--trusted-head",
        &format!("alg:2:{}", "1".repeat(64)),
        "--ref",
        "refs/heads/main",
        "--path",
        "README.md",
    ]);
    assert!(!out.status.success());
    assert_no_leak("verify-read --token-file", &out);

    // 5. Live HTTP Authorization Bearer and Basic with canaries
    let live_creds = scratch.0.join("creds-live");
    write_private(
        &live_creds,
        format!("{header_line}\n{canary_digest} {ALICE} read\n").as_bytes(),
    );
    let stop = scratch.0.join("stop-ac4");
    let (_guard, addr, route) = spawn_serve_http(
        &[
            "serve-http",
            storage_str,
            TENANT,
            REPO,
            "127.0.0.1:0",
            "--trusted-local",
            "--credentials-file",
            live_creds.to_str().unwrap(),
            "--continuous",
            "--stop-file",
            stop.to_str().unwrap(),
        ],
        stop.clone(),
    );
    let info_refs = format!("{route}/info/refs?service=git-upload-pack");
    for auth in [
        format!("Bearer {canary_str}"),
        format!("Bearer {canary_pat}"),
        format!(
            "Basic {}",
            base64_encode(format!("git:{canary_str}").as_bytes())
        ),
    ] {
        let (head, body) = raw_http_get(&addr, &info_refs, Some(&auth));
        assert!(head.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{head}");
        for canary in all_canaries {
            assert!(!head.contains(canary), "HTTP head leaked canary `{canary}`");
            assert!(!body.contains(canary), "HTTP body leaked canary `{canary}`");
        }
    }
}

#[test]
fn ac5_idempotency_key_reuse_preserves_normative_rejection_code_and_human_explanation() {
    let scratch = Scratch::new("ac5-idem");
    let storage = scratch.0.join("repo");
    let storage_str = storage.to_str().unwrap();
    assert_eq!(
        run_fg(&["init", storage_str, TENANT, REPO]).status.code(),
        Some(0)
    );

    // First issue open binds idempotency key `reuse-key-1`.
    let first = run_fg(&[
        "issue",
        "open",
        storage_str,
        TENANT,
        REPO,
        "1",
        "--trusted-local",
        "--principal",
        ADMIN,
        "--idempotency-key",
        "reuse-key-1",
        "--expected-version",
        "0",
        "--title",
        "first title",
        "--body",
        "first body",
    ]);
    assert_eq!(
        first.status.code(),
        Some(0),
        "initial issue open failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    // Reusing the same idempotency key for a different canonical request must
    // preserve the normative contract code `IdempotencyKeyReuse` alongside the
    // human-readable explanation so scripts and operators can distinguish it
    // from retryable refusals.
    let reused = run_fg(&[
        "issue",
        "open",
        storage_str,
        TENANT,
        REPO,
        "2",
        "--trusted-local",
        "--principal",
        ADMIN,
        "--idempotency-key",
        "reuse-key-1",
        "--expected-version",
        "0",
        "--title",
        "different title",
        "--body",
        "different body",
    ]);
    assert_eq!(reused.status.code(), Some(2));
    assert!(
        reused.stdout.is_empty(),
        "pre-seal key reuse must not emit a terminal publication receipt"
    );
    let stderr = String::from_utf8_lossy(&reused.stderr);
    assert!(
        stderr.contains("IdempotencyKeyReuse"),
        "missing normative RequestRejectionCode IdempotencyKeyReuse: {stderr}"
    );
    assert!(
        stderr.contains("idempotency key already bound to a different canonical request"),
        "missing human explanation alongside IdempotencyKeyReuse: {stderr}"
    );
}
