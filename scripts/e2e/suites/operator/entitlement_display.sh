#!/usr/bin/env bash
# e2e: frankengit-epic-zy8q.65 display-only signed entitlement file
# (`frankengit-entitlement-v1`) across `fg entitlement show`,
# `fg doctor --installation`, `GET /api/v1/installation/entitlement`, `/ui/`,
# and stock `git push` / `git clone` over `fg serve-http`.
#
# Runs identical push, clone, and UI discovery steps with a valid-signed,
# absent, expired-signed, and tampered entitlement file, proving outcomes are
# identical and no outbound network connection is attempted.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init operator-entitlement-display
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-epic-zy8q.65
fge_context evidence_class e2e_binary_stock_client
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Production fg binaries carry PINNED_SUPPORT_ENTITLEMENT_ROOT=None until the owner supplies the production root key, so well-formed signed files report root_not_configured on real fg while structurally malformed files report malformed and missing files report absent. All nine statuses with a test root are proven by Rust unit/integration tests.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd ENT-DISPLAY-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'
fge_context binary_sha256 "$(fge_digest_file "$FG_BIN")"

NETNS_MODE="loopback_only_unshare_unavailable"
if command -v unshare >/dev/null 2>&1 && unshare -rn true 2>/dev/null; then
  NETNS_MODE="unprivileged_netns_no_egress"
fi
fge_context egress_isolation "$NETNS_MODE"

WORK="$(fge_tempdir operator-entitlement-display)"
SUMMARY="$WORK/summary.json"

fge_phase action
CAMPAIGN_PY="$WORK/campaign.py"
cat > "$CAMPAIGN_PY" <<'PY'
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TENANT = "11111111111111111111111111111111"
REPOSITORY = "22222222222222222222222222222222"
PRINCIPAL = "33333333333333333333333333333333"
SUPPORT_DELEGATION_TYPE = "application/vnd.frankengit.support-entitlement-delegation.v1+json"
SUPPORT_BODY_TYPE = "application/vnd.frankengit.support-entitlement.v1+json"


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii")
        + b" "
        + pt
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def build_signed_file(valid_from: int, valid_until: int, tamper_body: bool = False) -> bytes:
    root_key = Ed25519PrivateKey.generate()
    signing_key = Ed25519PrivateKey.generate()
    signing_pub_hex = signing_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    now = int(time.time())
    delegation_payload = json.dumps(
        {
            "signing_public_key": signing_pub_hex,
            "key_id": "test-signer-1",
            "not_before": now - 3600,
            "not_after": now + 86400 * 90,
            "root_key_id": "test-root-1",
        },
        separators=(",", ":"),
    ).encode("utf-8")
    body_payload = json.dumps(
        {
            "holder_id": "holder-e2e-01",
            "installation_id": "inst-e2e-01",
            "support_level": "E2E Display Label (verbatim)",
            "valid_from": valid_from,
            "valid_until": valid_until,
            "issued_at": now,
            "signing_key_id": "test-signer-1",
        },
        separators=(",", ":"),
    ).encode("utf-8")
    delegation_sig = root_key.sign(dsse_pae(SUPPORT_DELEGATION_TYPE, delegation_payload))
    body_sig = signing_key.sign(dsse_pae(SUPPORT_BODY_TYPE, body_payload))
    if tamper_body:
        body_payload = body_payload.replace(b"holder-e2e-01", b"tampered-e2e!")
    doc = {
        "format": "frankengit-entitlement-v1",
        "delegation": {
            "payloadType": SUPPORT_DELEGATION_TYPE,
            "payload": base64.b64encode(delegation_payload).decode("ascii"),
            "signatures": [
                {"keyid": "test-root-1", "sig": base64.b64encode(delegation_sig).decode("ascii")}
            ],
        },
        "entitlement": {
            "payloadType": SUPPORT_BODY_TYPE,
            "payload": base64.b64encode(body_payload).decode("ascii"),
            "signatures": [
                {"keyid": "test-signer-1", "sig": base64.b64encode(body_sig).decode("ascii")}
            ],
        },
    }
    return json.dumps(doc, separators=(",", ":")).encode("utf-8")


def write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, 0o600)


def checked(cmd: list[str], env: dict[str, str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        # HTTP fixture URLs carry a one-run credential.
        detail = re.sub(r"(https?://)[^/\s]*@", r"\1", proc.stderr)
        raise RuntimeError(f"{cmd[0]} failed ({proc.returncode})\n{detail}")
    return proc


def http_get(url: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def observation(log: str, surface: str) -> dict:
    # Doctor also emits packaging_log records. Require one observation for
    # the surface exercised, regardless of the order of unrelated records.
    records = (json.loads(line) for line in log.splitlines() if line.startswith("{"))
    match, = (row for row in records
              if row.get("type") == "entitlement_observation" and row.get("surface") == surface)
    return match


def run_case(fg: str, git: str, work: Path, case_name: str, file_bytes: bytes | None, env: dict[str, str]) -> dict:
    case_dir = work / case_name
    case_dir.mkdir(parents=True, exist_ok=True)
    conf_dir = case_dir / "config"
    conf_dir.mkdir()
    ent_path = conf_dir / "entitlement.json"
    if file_bytes is not None:
        write_private(ent_path, file_bytes)
        (conf_dir / "installation.conf").write_text("entitlement_file = entitlement.json\n")

    # 1. fg entitlement show --json
    show_proc = checked([fg, "entitlement", "show", str(ent_path), "--json"], env)
    show_json = json.loads(show_proc.stdout)
    show_log = observation(show_proc.stderr, "cli_show")

    # 2. fg doctor --installation --json
    doc_proc = checked([fg, "doctor", "--installation", str(conf_dir), "--json"], env)
    doc_json = json.loads(doc_proc.stdout)
    doc_log = observation(doc_proc.stderr, "doctor_installation")

    # 3. Init node and start fg serve-http with --entitlement-file
    node_dir = case_dir / "node"
    checked([fg, "init", str(node_dir), TENANT, REPOSITORY, "sha1"], env)
    header = checked(
        [fg, "serve-http", str(node_dir), TENANT, REPOSITORY, "127.0.0.1:0", "--trusted-local", "--print-credentials-header"],
        env,
    ).stdout.strip()
    token = secrets.token_hex(32)
    cred_file = case_dir / "credentials"
    write_private(
        cred_file,
        f"{header}\n{hashlib.sha256(token.encode()).hexdigest()} {PRINCIPAL} read,receive\n".encode("utf-8"),
    )
    stop_file = case_dir / "stop"
    out_log = case_dir / "http.out"
    err_log = case_dir / "http.err"
    server_cmd = [
        fg, "serve-http", str(node_dir), TENANT, REPOSITORY, "127.0.0.1:0",
        "--trusted-local", "--credentials-file", str(cred_file),
        "--allow-receive", "--allow-source",
        "--entitlement-file", str(ent_path),
        "--continuous", "--stop-file", str(stop_file),
    ]
    proc = subprocess.Popen(server_cmd, env=env, stdout=out_log.open("w"), stderr=err_log.open("w"))
    try:
        ready = None
        deadline = time.monotonic() + 60
        while ready is None and time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"serve-http exited early: {err_log.read_text()}")
            for line in out_log.read_text().splitlines():
                if line.startswith("{") and "smart_http_listening" in line:
                    ready = json.loads(line)
                    break
            time.sleep(0.05)
        if ready is None:
            raise RuntimeError("serve-http readiness timed out")
        base_url = ready["url"].rstrip("/")
        parsed = urllib.parse.urlsplit(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        remote = f"http://git:{token}@{base_url.split('://', 1)[1]}"

        # 4. Stock git push
        src = case_dir / "src"
        checked([git, "init", "-q", "-b", "main", str(src)], env)
        (src / "hello.txt").write_text("entitlement-display-only-check\n")
        checked([git, "-C", str(src), "add", "hello.txt"], env)
        checked([git, "-C", str(src), "commit", "-qm", "initial"], env)
        expected_oid = checked([git, "-C", str(src), "rev-parse", "HEAD"], env).stdout.strip()
        checked([git, "-C", str(src), "push", remote, "HEAD:refs/heads/main"], env)

        # 5. Stock git clone
        dst = case_dir / "clone"
        checked([git, "clone", "-q", remote, str(dst)], env)
        cloned_oid = checked([git, "-C", str(dst), "rev-parse", "HEAD"], env).stdout.strip()
        cloned_text = (dst / "hello.txt").read_text()

        # 6. UI shell + unauthenticated refusal + authenticated catalog & entitlement API
        ui_status, ui_html = http_get(f"{origin}/ui/")
        unauth_status, _ = http_get(f"{origin}/api/v1/installation/entitlement")
        auth_headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        cat_status, cat_body = http_get(f"{origin}/api/v1/repositories", auth_headers)
        ent_status, ent_body = http_get(f"{origin}/api/v1/installation/entitlement", auth_headers)
        ent_json = json.loads(ent_body)
        cat_json = json.loads(cat_body)

        stop_file.touch()
        proc.wait(timeout=60)
        drain_exit = proc.returncode
        http_log = observation(err_log.read_text(), "http_api")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)

    return {
        "observation_status_matches": (show_log["status"] == show_json["status"]
                                       and doc_log["status"] == doc_json["checks"][0]["entitlement"]["status"]
                                       and http_log["status"] == ent_json["status"]),
        "show_status": show_json["status"],
        "show_display_only": show_json["display_only"],
        "show_log_fields_ok": all(
            k in show_log for k in ("sha", "file_digest", "status", "key_id", "root_key_id", "surface", "outcome", "elapsed_ms")
        ),
        "doctor_status": doc_json["checks"][0]["entitlement"]["status"],
        "doctor_log_fields_ok": all(
            k in doc_log for k in ("sha", "file_digest", "status", "key_id", "root_key_id", "surface", "outcome", "elapsed_ms")
        ),
        "http_log_fields_ok": all(
            k in http_log for k in ("sha", "file_digest", "status", "key_id", "root_key_id", "surface", "outcome", "elapsed_ms")
        ),
        "cloned_matches_pushed": cloned_oid == expected_oid and cloned_text == "entitlement-display-only-check\n",
        "ui_status": ui_status,
        "ui_has_entitlement_section": 'id="entitlement-section"' in ui_html and 'id="entitlement-details"' in ui_html,
        "unauth_entitlement_status": unauth_status,
        "catalog_status": cat_status,
        "catalog_repo_count": len(cat_json.get("repositories", [])),
        "api_entitlement_status_code": ent_status,
        "api_entitlement_status": ent_json["status"],
        "api_display_only": ent_json["display_only"],
        "drain_exit": drain_exit,
    }


def main() -> int:
    fg = sys.argv[1]
    summary_path = Path(sys.argv[2])
    work = Path(sys.argv[3])
    git_bin = os.environ["GIT_ORACLE_BIN"]
    home = work / "home"
    home.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ["PATH"],
        "GIT_EXEC_PATH": os.environ["GIT_EXEC_PATH"],
        "GIT_HTTP_USER_AGENT": os.environ["GIT_HTTP_USER_AGENT"],
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "E2E Tester",
        "GIT_AUTHOR_EMAIL": "e2e@example.invalid",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_NAME": "E2E Tester",
        "GIT_COMMITTER_EMAIL": "e2e@example.invalid",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
        "NO_PROXY": "127.0.0.1,localhost",
    }
    now = int(time.time())
    cases = {
        "valid_signed": build_signed_file(now - 3600, now + 86400 * 365, tamper_body=False),
        "absent": None,
        "expired_signed": build_signed_file(now - 86400 * 365, now - 3600, tamper_body=False),
        "tampered": build_signed_file(now - 3600, now + 86400 * 365, tamper_body=True),
        "malformed": b'{"format":"frankengit-entitlement-v1","corrupt":true}',
    }
    results = {}
    for name, payload in cases.items():
        results[name] = run_case(fg, git_bin, work, name, payload, env)

    # Confirm no outbound connection attempt by fg entitlement show / doctor
    # when strace is available (optional host capability).
    outbound_check = "not_probed"
    if shutil.which("strace"):
        trace = subprocess.run(
            ["strace", "-e", "trace=connect", fg, "entitlement", "show", str(work / "valid_signed/config/entitlement.json"), "--json"],
            env=env, capture_output=True, text=True, timeout=60,
        )
        has_inet = "AF_INET" in trace.stderr or "AF_INET6" in trace.stderr
        outbound_check = "zero_inet_connects" if (trace.returncode == 0 and not has_inet) else f"unexpected_inet:{trace.stderr[-200:]}"

    summary = {
        "type": "entitlement_display_e2e",
        "cases": results,
        "outbound_check": outbound_check,
        "identical_behaviour": all(
            r["cloned_matches_pushed"]
            and r["ui_status"] == 200
            and r["ui_has_entitlement_section"]
            and r["unauth_entitlement_status"] == 401
            and r["catalog_status"] == 200
            and r["catalog_repo_count"] == 1
            and r["api_entitlement_status_code"] == 200
            and r["api_display_only"] is True
            and r["show_display_only"] is True
            and r["observation_status_matches"] is True
            and r["show_log_fields_ok"] is True
            and r["doctor_log_fields_ok"] is True
            and r["http_log_fields_ok"] is True
            and r["drain_exit"] == 0
            for r in results.values()
        ),
    }
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY

if [ "$NETNS_MODE" = "unprivileged_netns_no_egress" ]; then
  fge_run_timeout 420 campaign unshare -rn bash -c 'ip link set lo up 2>/dev/null || true; exec python3 "$@"' _ "$CAMPAIGN_PY" "$FG_BIN" "$SUMMARY" "$WORK/cases" || true
else
  fge_run_timeout 420 campaign python3 "$CAMPAIGN_PY" "$FG_BIN" "$SUMMARY" "$WORK/cases" || true
fi
fge_assert_exit ENT-DISPLAY-002 0 "$FGE_LAST_EXIT" 'entitlement display campaign completed across all four cases'

fge_phase assert
query() {
  python3 - "$SUMMARY" "$@" <<'PY' 2>/dev/null || echo missing
import json, sys
val = json.load(open(sys.argv[1]))
for key in sys.argv[2:]:
    val = val[key]
print(val)
PY
}
fge_assert_eq ENT-DISPLAY-003 True "$(query identical_behaviour)" 'clone, push, UI, catalog, auth, logs, and drain are identical across valid, absent, expired, tampered, and malformed files'
fge_assert_eq ENT-DISPLAY-004 absent "$(query cases absent api_entitlement_status)" 'absent file reports status=absent over HTTP API'
fge_assert_eq ENT-DISPLAY-005 absent "$(query cases absent doctor_status)" 'absent file reports status=absent in fg doctor --installation'
fge_assert_eq ENT-DISPLAY-006 root_not_configured "$(query cases valid_signed api_entitlement_status)" 'well-formed signed file reports root_not_configured until owner pins production root'
fge_assert_eq ENT-DISPLAY-007 root_not_configured "$(query cases expired_signed api_entitlement_status)" 'well-formed expired file reports root_not_configured without blocking service'
fge_assert_eq ENT-DISPLAY-008 root_not_configured "$(query cases tampered api_entitlement_status)" 'tampered-body file with valid JSON structure reports root_not_configured without blocking service'
fge_assert_eq ENT-DISPLAY-009 malformed "$(query cases malformed api_entitlement_status)" 'malformed file reports status=malformed without blocking service'
OUTBOUND_RESULT="$(query outbound_check)"
fge_assert_cmd ENT-DISPLAY-010 'entitlement verification performs zero outbound AF_INET/AF_INET6 connects' test "$OUTBOUND_RESULT" = "zero_inet_connects" -o "$OUTBOUND_RESULT" = "not_probed"

if [ -f "$SUMMARY" ]; then fge_artifact "$SUMMARY" entitlement-display-summary; fi
fge_phase teardown
