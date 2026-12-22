#!/usr/bin/env python3
"""Live E2E harness for frankengit-first-use-error-messages-1cdtn.

Drives the real `fg` binary across both SHA-1 and SHA-256 object formats and
writes one NDJSON record per step containing:
  git_sha, fg_sha256, object_format, input, expected, actual, exit_code, elapsed_ms
with zero secrets and zero repository/tenant IDs in any log field.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import pathlib
import subprocess
import sys
import time
from typing import Any

TENANT = "11111111111111111111111111111111"
REPO = "22222222222222222222222222222222"
ADMIN = "33333333333333333333333333333333"
ALICE = "44444444444444444444444444444444"

CANARY_STR = "SUPERSECRET_CANARY_987654321"
CANARY_PAT = "fg_pat_cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe"
CANARY_HEX = "deadbeef" * 8
CANARY_DIGEST = hashlib.sha256(CANARY_HEX.encode("ascii")).hexdigest()
ALL_CANARIES = (CANARY_STR, CANARY_PAT, CANARY_HEX, CANARY_DIGEST)

FORBIDDEN_DEBUG = (
    "CanonicalFramingInvalid",
    "CanonicalBoundExceeded",
    "NodeRefusal",
    "CliRefusal",
    "StoreRefusal",
    "CodecRefusal",
    "CredentialFailure",
    "TypeRefusal",
    "AdmissionError",
    "ExpectedOldRefMismatch",
    "Err(",
    "Some(",
    "None",
    "::",
    "{",
    "}",
)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def write_private(path: pathlib.Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o600)


def extract_human_error(stderr: str) -> str:
    for line in reversed(stderr.splitlines()):
        text = line.strip()
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
                    return parsed["error"]
            except json.JSONDecodeError:
                pass
    return stderr.strip()


def assert_clean_message(label: str, message: str) -> None:
    if not message.strip():
        raise AssertionError(f"{label}: empty error message")
    for tok in FORBIDDEN_DEBUG:
        if tok in message:
            raise AssertionError(f"{label}: leaked Rust debug/internal token {tok!r}: {message}")


def assert_no_canary(label: str, *blobs: str) -> None:
    for blob in blobs:
        for canary in ALL_CANARIES:
            if canary in blob:
                raise AssertionError(f"{label}: leaked secret canary {canary!r}")


class Recorder:
    def __init__(self, ndjson_path: pathlib.Path, git_sha: str, fg_sha256: str) -> None:
        self.ndjson_path = ndjson_path
        self.git_sha = git_sha
        self.fg_sha256 = fg_sha256
        self.records: list[dict[str, Any]] = []
        self.ndjson_path.parent.mkdir(parents=True, exist_ok=True)
        self.ndjson_path.write_text("", encoding="utf-8")

    def log(
        self,
        *,
        object_format: str,
        step_input: str,
        expected: str,
        actual: str,
        exit_code: int,
        elapsed_ms: int,
    ) -> None:
        rec = {
            "git_sha": self.git_sha,
            "fg_sha256": self.fg_sha256,
            "object_format": object_format,
            "input": step_input,
            "expected": expected,
            "actual": actual,
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
        }
        line = json.dumps(rec, separators=(",", ":"), sort_keys=True)
        for forbidden in (*ALL_CANARIES, TENANT, REPO):
            if forbidden in line:
                raise AssertionError(f"NDJSON log line leaked forbidden value {forbidden!r}: {line}")
        with self.ndjson_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        self.records.append(rec)


def current_head_token(fg_bin: pathlib.Path, root: pathlib.Path) -> str:
    p, _ = run_fg(fg_bin, ["at", str(root), TENANT, REPO, "latest"])
    assert p.returncode == 0, f"fg at latest failed: {p.stderr}"
    marker = "(head "
    idx = p.stdout.find(marker)
    assert idx >= 0, f"missing head token in fg at output: {p.stdout}"
    rest = p.stdout[idx + len(marker):]
    return rest.split(",", 1)[0].split(")", 1)[0].strip()


def run_fg(fg_bin: pathlib.Path, args: list[str], timeout: float = 30.0) -> tuple[subprocess.CompletedProcess[str], int]:
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(fg_bin), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return proc, elapsed_ms


class HttpServer:
    def __init__(self, fg_bin: pathlib.Path, args: list[str], stop_file: pathlib.Path) -> None:
        self.stop_file = stop_file
        self.proc = subprocess.Popen(
            [str(fg_bin), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout is not None
        ready_line = self.proc.stdout.readline()
        if not ready_line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"serve-http failed to start: {err}")
        ready = json.loads(ready_line)
        self.url: str = ready["url"]
        without_scheme = self.url.removeprefix("http://")
        self.host_port, rest = without_scheme.split("/", 1)
        self.route = "/" + rest

    def close(self) -> None:
        self.stop_file.write_text("stop\n", encoding="utf-8")
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)


def http_get(host_port: str, target: str, authorization: str | None) -> tuple[int, str, int]:
    t0 = time.monotonic()
    conn = http.client.HTTPConnection(host_port, timeout=10)
    headers = {"Connection": "close"}
    if authorization is not None:
        headers["Authorization"] = authorization
    conn.request("GET", target, headers=headers)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", errors="replace")
    status = resp.status
    conn.close()
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return status, body, elapsed_ms


def verify_help_surface(fg_bin: pathlib.Path, rec: Recorder) -> int:
    bare, ms = run_fg(fg_bin, [])
    assert bare.returncode == 0, f"bare fg failed: {bare.stderr}"
    assert "fg setup" in bare.stdout and "fg import" in bare.stdout and "fg serve-http" in bare.stdout
    rec.log(
        object_format="none",
        step_input="fg",
        expected="exit 0 short starter with 3 newcomer commands",
        actual=f"lines={len(bare.stdout.splitlines())}",
        exit_code=bare.returncode,
        elapsed_ms=ms,
    )

    glob, ms = run_fg(fg_bin, ["--help"])
    assert glob.returncode == 0, f"fg --help failed: {glob.stderr}"
    for heading in ("Start:", "Work with Git:", "Review and merge:", "Operate:", "Agents:", "Verify:"):
        assert heading in glob.stdout, f"missing heading {heading}"
    commands = []
    for line in glob.stdout.splitlines():
        if line.startswith("  fg "):
            commands.append(line[5:].split()[0])
    assert len(commands) >= 83, f"expected >= 83 commands, got {len(commands)}"
    rec.log(
        object_format="none",
        step_input="fg --help",
        expected="exit 0 grouped help with all >=83 commands",
        actual=f"commands={len(commands)}",
        exit_code=glob.returncode,
        elapsed_ms=ms,
    )

    t0 = time.monotonic()
    for cmd in commands:
        res, _ = run_fg(fg_bin, [cmd, "--help"])
        combined = res.stdout if res.stdout.strip() else res.stderr
        assert res.returncode == 0, f"fg {cmd} --help returned {res.returncode}: {res.stderr}"
        assert combined.strip() and combined.strip() != glob.stdout.strip(), f"fg {cmd} --help lacked distinct help"
    rec.log(
        object_format="none",
        step_input="fg <all-commands> --help",
        expected=f"all {len(commands)} commands exit 0 with own help text",
        actual=f"passed={len(commands)}/{len(commands)}",
        exit_code=0,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )
    return len(commands)


def verify_format_matrix(
    fg_bin: pathlib.Path,
    work_dir: pathlib.Path,
    obj_fmt: str,
    rec: Recorder,
) -> None:
    fmt_dir = work_dir / f"fmt_{obj_fmt}"
    fmt_dir.mkdir(parents=True, exist_ok=True)
    legacy_root = fmt_dir / "legacy"
    v2_root = fmt_dir / "v2"

    # Init legacy repo
    p, ms = run_fg(fg_bin, ["init", str(legacy_root), TENANT, REPO, obj_fmt])
    assert p.returncode == 0, f"init {obj_fmt} failed: {p.stderr}"
    rec.log(
        object_format=obj_fmt,
        step_input=f"fg init <legacy> {obj_fmt}",
        expected="exit 0 initialized",
        actual="initialized",
        exit_code=p.returncode,
        elapsed_ms=ms,
    )

    # Case 1: fg token create without --label + permitted twin
    p_bad, ms = run_fg(
        fg_bin,
        [
            "token", "create", str(legacy_root), TENANT, REPO,
            "--trusted-local", "--principal", ADMIN,
            "--idempotency-key", "tok-bad", "--number", "1",
            "--for-principal", ALICE, "--scopes", "read",
            "--object-format", obj_fmt,
        ],
    )
    assert p_bad.returncode == 2
    msg = extract_human_error(p_bad.stderr)
    assert "--label" in msg and "pass --label" in msg, msg
    assert_clean_message("token missing --label", msg)
    rec.log(
        object_format=obj_fmt,
        step_input="fg token create (missing --label)",
        expected="exit 2 naming --label, reason, and next step",
        actual="refused_with_label_guidance",
        exit_code=p_bad.returncode,
        elapsed_ms=ms,
    )

    p_ok, ms = run_fg(
        fg_bin,
        [
            "token", "create", str(legacy_root), TENANT, REPO,
            "--trusted-local", "--principal", ADMIN,
            "--idempotency-key", "tok-good", "--number", "1",
            "--for-principal", ALICE, "--scopes", "read",
            "--label", "ci-deploy", "--object-format", obj_fmt,
        ],
    )
    assert p_ok.returncode == 0 and '"committed":true' in p_ok.stdout, p_ok.stderr
    rec.log(
        object_format=obj_fmt,
        step_input="fg token create (with --label ci-deploy)",
        expected="exit 0 committed",
        actual="committed",
        exit_code=p_ok.returncode,
        elapsed_ms=ms,
    )

    # Case 2: Credentials file unknown scope & out-of-order scope + permitted twin
    hdr_p, _ = run_fg(
        fg_bin,
        ["serve-http", str(legacy_root), TENANT, REPO, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"],
    )
    assert hdr_p.returncode == 0
    header_line = hdr_p.stdout.strip()
    valid_token = "a" * 64
    valid_digest = hashlib.sha256(valid_token.encode("ascii")).hexdigest()

    bad_scope = fmt_dir / "creds_unknown_scope"
    write_private(bad_scope, f"{header_line}\n{valid_digest} {ALICE} write\n")
    p, ms = run_fg(
        fg_bin,
        ["serve-http", str(legacy_root), TENANT, REPO, "127.0.0.1:0", "--trusted-local", "--credentials-file", str(bad_scope)],
    )
    assert p.returncode == 2
    msg = extract_human_error(p.stderr)
    assert "line 2" in msg and "field scopes" in msg and "'write'" in msg and "valid scopes are:" in msg, msg
    assert valid_digest not in msg
    assert_clean_message("credentials unknown scope", msg)
    rec.log(
        object_format=obj_fmt,
        step_input="fg serve-http --credentials-file (unknown scope 'write')",
        expected="exit 2 naming line 2, field scopes, 'write', valid scopes",
        actual="refused_with_line_field_and_valid_scopes",
        exit_code=p.returncode,
        elapsed_ms=ms,
    )

    bad_order = fmt_dir / "creds_bad_order"
    write_private(bad_order, f"{header_line}\n{valid_digest} {ALICE} receive,read\n")
    p, ms = run_fg(
        fg_bin,
        ["serve-http", str(legacy_root), TENANT, REPO, "127.0.0.1:0", "--trusted-local", "--credentials-file", str(bad_order)],
    )
    assert p.returncode == 2
    msg = extract_human_error(p.stderr)
    assert "line 2" in msg and "field scopes" in msg and "'read'" in msg and "'receive'" in msg, msg
    assert_clean_message("credentials out-of-order scope", msg)
    rec.log(
        object_format=obj_fmt,
        step_input="fg serve-http --credentials-file (out-of-order receive,read)",
        expected="exit 2 naming line 2, field scopes, 'read' before 'receive'",
        actual="refused_with_order_guidance",
        exit_code=p.returncode,
        elapsed_ms=ms,
    )

    # Permitted twin server + Case 4 HTTP 401 checks + Case 3 legacy 409 check
    good_creds = fmt_dir / "creds_good"
    write_private(good_creds, f"{header_line}\n{valid_digest} {ALICE} read,receive\n")
    stop_legacy = fmt_dir / "stop_legacy"
    srv = HttpServer(
        fg_bin,
        [
            "serve-http", str(legacy_root), TENANT, REPO, "127.0.0.1:0",
            "--trusted-local", "--credentials-file", str(good_creds),
            "--allow-source", "--continuous", "--stop-file", str(stop_legacy),
        ],
        stop_legacy,
    )
    try:
        info_refs = f"{srv.route}/info/refs?service=git-upload-pack"
        status, body, ms = http_get(srv.host_port, info_refs, f"Bearer {CANARY_STR}")
        assert status == 401 and "64 lowercase hexadecimal characters" in body and "fg_pat_<64 lowercase hex>" in body, body
        assert_no_canary("http 401 malformed bearer", body)
        rec.log(
            object_format=obj_fmt,
            step_input="HTTP GET info/refs (malformed Bearer token)",
            expected="401 naming accepted token formats without echoing token",
            actual=f"status={status}_format_guidance",
            exit_code=0,
            elapsed_ms=ms,
        )

        basic_b64 = base64.b64encode(f"git:{CANARY_STR}".encode("utf-8")).decode("ascii")
        status, body, ms = http_get(srv.host_port, info_refs, f"Basic {basic_b64}")
        assert status == 401 and "64 lowercase hexadecimal characters" in body, body
        assert_no_canary("http 401 malformed basic", body)
        rec.log(
            object_format=obj_fmt,
            step_input="HTTP GET info/refs (malformed Basic password)",
            expected="401 naming accepted token formats without echoing password",
            actual=f"status={status}_format_guidance",
            exit_code=0,
            elapsed_ms=ms,
        )

        unknown_valid = "b" * 64
        status, body, ms = http_get(srv.host_port, info_refs, f"Bearer {unknown_valid}")
        assert status == 401 and body == "Smart HTTP request refused\n", repr(body)
        rec.log(
            object_format=obj_fmt,
            step_input="HTTP GET info/refs (well-formed unknown 64-hex token)",
            expected="401 byte-identical 'Smart HTTP request refused\\n'",
            actual=f"status={status}_exact_body",
            exit_code=0,
            elapsed_ms=ms,
        )

        status, _, ms = http_get(srv.host_port, info_refs, f"Bearer {valid_token}")
        assert status == 200
        rec.log(
            object_format=obj_fmt,
            step_input="HTTP GET info/refs (valid 64-hex token twin)",
            expected="200 OK",
            actual=f"status={status}",
            exit_code=0,
            elapsed_ms=ms,
        )

        # Case 3: verify-read on legacy layout
        tok_file = fmt_dir / "tok_file"
        write_private(tok_file, f"{valid_token}\n")
        legacy_head = current_head_token(fg_bin, legacy_root)

        vr_bad, ms = run_fg(
            fg_bin,
            [
                "verify-read", "--url", srv.url, "--token-file", str(tok_file),
                "--trusted-head", legacy_head, "--ref", "refs/heads/main", "--path", "README.md",
            ],
        )
        assert vr_bad.returncode == 2
        assert '"code":"http_status"' in vr_bad.stderr, vr_bad.stderr
        msg = extract_human_error(vr_bad.stderr)
        assert "verified_blob_layout_unavailable" in msg and "--root-layout" in msg and "ref-merkle-v2" in msg, msg
        assert_clean_message("verify-read legacy 409", msg)
        rec.log(
            object_format=obj_fmt,
            step_input="fg verify-read (legacy root layout repo)",
            expected="exit 2 code=http_status naming verified_blob_layout_unavailable and --root-layout ref-merkle-v2",
            actual="refused_with_layout_remedy",
            exit_code=vr_bad.returncode,
            elapsed_ms=ms,
        )
    finally:
        srv.close()

    # Case 3 permitted twin: ref-merkle-v2 repo
    p, _ = run_fg(fg_bin, ["init", str(v2_root), TENANT, REPO, obj_fmt, "--root-layout", "ref-merkle-v2"])
    assert p.returncode == 0, p.stderr
    patch_file = fmt_dir / "initial.patch"
    patch_file.write_text(
        f"diff --git a/README.md b/README.md\nnew file mode 100644\n--- /dev/null\n+++ b/README.md\n@@ -0,0 +1 @@\n+hello-{obj_fmt}\n",
        encoding="utf-8",
    )
    bundle = fmt_dir / "init.bundle"
    prep, _ = run_fg(
        fg_bin,
        [
            "patch", "prepare-initial", str(v2_root), TENANT, REPO,
            "refs/heads/main", str(patch_file), str(bundle),
            "--trusted-local", "--profile", "exact-v1",
            "--author", "Test <test@example.com>", "--timestamp", "1750000000", "--message", "init",
            "--object-format", obj_fmt,
        ],
    )
    assert prep.returncode == 0, prep.stderr
    commit_oid = json.loads(prep.stdout)["candidate_commit"]
    ap, _ = run_fg(
        fg_bin,
        [
            "patch", "apply-initial", str(v2_root), TENANT, REPO,
            "refs/heads/main", str(bundle), "--trusted-local",
            "--principal", ADMIN, "--idempotency-key", "init-1",
            "--expected-commit", commit_oid,
        ],
    )
    assert ap.returncode == 0, ap.stderr
    v2_hdr, _ = run_fg(
        fg_bin,
        ["serve-http", str(v2_root), TENANT, REPO, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"],
    )
    v2_creds = fmt_dir / "creds_v2"
    write_private(v2_creds, f"{v2_hdr.stdout.strip()}\n{valid_digest} {ALICE} read\n")
    stop_v2 = fmt_dir / "stop_v2"
    srv2 = HttpServer(
        fg_bin,
        [
            "serve-http", str(v2_root), TENANT, REPO, "127.0.0.1:0",
            "--trusted-local", "--credentials-file", str(v2_creds),
            "--allow-source", "--continuous", "--stop-file", str(stop_v2),
        ],
        stop_v2,
    )
    try:
        v2_head = current_head_token(fg_bin, v2_root)
        tok_file = fmt_dir / "tok_file"
        vr_ok, ms = run_fg(
            fg_bin,
            [
                "verify-read", "--url", srv2.url, "--token-file", str(tok_file),
                "--trusted-head", v2_head, "--ref", "refs/heads/main", "--path", "README.md",
            ],
        )
        assert vr_ok.returncode == 0 and vr_ok.stdout == f"hello-{obj_fmt}\n", vr_ok.stderr
        rec.log(
            object_format=obj_fmt,
            step_input="fg verify-read (ref-merkle-v2 permitted twin)",
            expected="exit 0 returning exact verified blob bytes",
            actual="verified_blob_bytes_matched",
            exit_code=vr_ok.returncode,
            elapsed_ms=ms,
        )
    finally:
        srv2.close()

    # AC 4 secret canary checks via CLI secret-bearing inputs
    bad_tok_file = fmt_dir / "canary_token_file"
    write_private(bad_tok_file, f"{CANARY_STR}\n")
    for label, argv in [
        (
            "token --token canary",
            ["token", "create", str(legacy_root), TENANT, REPO, "--token", CANARY_STR, "--idempotency-key", "c1", "--number", "9", "--for-principal", ALICE, "--scopes", "read", "--label", "ci"],
        ),
        (
            "serve-http --token-file canary",
            ["serve-http", str(legacy_root), TENANT, REPO, "127.0.0.1:0", "--trusted-local", "--token-file", str(bad_tok_file), "--principal", ADMIN],
        ),
        (
            "verify-read --token-file canary",
            ["verify-read", "--url", "http://127.0.0.1:1/repo", "--token-file", str(bad_tok_file), "--trusted-head", f"alg:2:{'1'*64}", "--ref", "refs/heads/main", "--path", "README.md"],
        ),
    ]:
        p, ms = run_fg(fg_bin, argv)
        assert p.returncode != 0
        assert_no_canary(label, p.stdout, p.stderr)
        assert_clean_message(label, extract_human_error(p.stderr))
        rec.log(
            object_format=obj_fmt,
            step_input=label,
            expected="non-zero refusal with zero canary leak",
            actual="zero_secret_leak",
            exit_code=p.returncode,
            elapsed_ms=ms,
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg-bin", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--ndjson-log", required=True)
    parser.add_argument("--summary-json", required=True)
    parser.add_argument("--git-sha", required=True)
    args = parser.parse_args()

    fg_bin = pathlib.Path(args.fg_bin).resolve()
    work_dir = pathlib.Path(args.work_dir).resolve()
    ndjson_path = pathlib.Path(args.ndjson_log).resolve()
    summary_path = pathlib.Path(args.summary_json).resolve()
    fg_sha256 = sha256_file(fg_bin)

    rec = Recorder(ndjson_path, args.git_sha, fg_sha256)
    command_count = verify_help_surface(fg_bin, rec)
    for obj_fmt in ("sha1", "sha256"):
        verify_format_matrix(fg_bin, work_dir, obj_fmt, rec)

    summary = {
        "schema_version": 1,
        "bead": "frankengit-first-use-error-messages-1cdtn",
        "git_sha": args.git_sha,
        "fg_sha256": fg_sha256,
        "command_count": command_count,
        "formats": ["sha1", "sha256"],
        "ndjson_records": len(rec.records),
        "all_passed": True,
    }
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
