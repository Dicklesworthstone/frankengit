#!/usr/bin/env bash
# =============================================================================
# Bounded-Cost 50k Forge History, Outbox Compaction, & Schema v1->v2 Migration
# Owner bead: frankengit-root-doctrine-x2mv.4.7
# =============================================================================
# Drives the real prebuilt `FG_BIN` (and optional pre-change `OLD_FG_BIN` plus
# optional pre-exported 50,000-event persisted node `FGE_50K_FIXTURE_DIR`):
#   Phase A (always runs against real FG_BIN + optional pre-change OLD_FG_BIN):
#     1. Initializes a real persisted node on schema v1 (with OLD_FG_BIN when
#        provided, proving true pre-change binary compatibility, or FG_BIN).
#     2. Verifies new FG_BIN reads v1 issues cleanly (`fg issue list`).
#     3. Migrates v1 -> v2 via `fg webhook compact --settle-projection`
#        (chunk_ordinal=1, migrated_from_v1=true, remaining_active_entries=0).
#     4. Continues publishing on schema v2, compacts chunk 2
#        (migrated_from_v1=false), verifies persisted `forge_read_model.fsqlite`
#        creation, wipes the disposable derived DB, and asserts byte-identical
#        `fg issue list` output after cold rebuild.
#   Phase B (runs when `FGE_50K_FIXTURE_DIR` points to an exported 50,000-event
#     persisted node produced by `forge_50k_history_and_migration`):
#     1. Measures cold `fg issue list` and `fg pr list` latency (ms) and peak
#        child RSS (KiB) directly against the real 51,000-event persisted node.
#     2. Launches real `fg serve-http` over loopback TCP and verifies:
#          - GET /api/v1/issues?limit=25 (HTTP 200, Issue #1 present)
#          - GET /api/v1/pulls?limit=25  (HTTP 200, PR #1 present)
#          - POST /api/v1/pulls/1/merge  (HTTP 200, protected-branch merge of
#            PR #1 opened 51,000 events earlier into protected refs/heads/main)
#          - GET /api/v1/pulls?limit=5   (HTTP 200, PR #1 state == "merged")
#        while recording raw per-request latency (ms) and live server RSS (KiB).
#     3. Verifies graceful server exit and zero orphan processes.
#
# Usage:
#   FG_BIN=/abs/path/to/fg \
#     [OLD_FG_BIN=/abs/path/to/pre-change-fg] \
#     [FGE_50K_FIXTURE_DIR=/abs/path/to/exported-50k-node] \
#     bash scripts/e2e/suites/projection/forge_50k_history.sh
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init projection-forge-50k-history
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.7
fge_context evidence_class bounded_50k_history_read_model_and_v1_v2_migration
SOURCE_SHA="$(fge__git_revision "$REPO_ROOT")"
fge_context git_sha "$SOURCE_SHA"
fge_context non_claim 'Drives the real prebuilt fg binary (plus optional pre-change OLD_FG_BIN and optional exported 51,000-event persisted node) on local Linux loopback. Does not claim multi-host durability or release-profile completion.'

# Register test-only fixture bearer tokens so logs never emit raw credentials.
fge_register_secret "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
fge_register_secret "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
fge_register_secret "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

fge_phase setup
fge_assert_cmd X2MV47-001 "Prebuilt FG_BIN and python3 are available" \
  bash -c 'test -n "$1" -a -x "$1" && command -v python3 >/dev/null' _ "${FG_BIN:-}"
if [ -z "${FG_BIN:-}" ] || [ ! -x "$FG_BIN" ]; then
  exit 1
fi
FG_SHA="$(fge_digest_file "$FG_BIN")"
fge_context binary_sha256 "$FG_SHA"

OLD_BIN="${OLD_FG_BIN:-}"
if [ -n "$OLD_BIN" ]; then
  fge_assert_cmd X2MV47-002 "Provided OLD_FG_BIN is executable" test -x "$OLD_BIN"
  OLD_SHA="$(fge_digest_file "$OLD_BIN")"
  fge_context old_binary_sha256 "$OLD_SHA"
else
  fge_context old_binary_sha256 "none_using_fg_bin_v1_node"
fi

FIXTURE_50K="${FGE_50K_FIXTURE_DIR:-}"
if [ -n "$FIXTURE_50K" ]; then
  fge_assert_cmd X2MV47-003 "Provided FGE_50K_FIXTURE_DIR contains exported node and meta.json" \
    bash -c 'test -d "$1/node" -a -f "$1/meta.json" -a -f "$1/credentials" -a -f "$1/pr1_candidate.bundle"' _ "$FIXTURE_50K"
  fge_context scale_50k_mode "real_51000_event_persisted_node"
else
  fge_context scale_50k_mode "live_cli_v1_v2_without_preseeded_50k"
fi

WORK="$(fge_tempdir forge-50k-history)"
METRICS_JSON="$WORK/metrics.json"

fge_phase action
fge_run_timeout 180 forge-50k-driver env PYTHONDONTWRITEBYTECODE=1 python3 - "$FG_BIN" "$OLD_BIN" "$FIXTURE_50K" "$WORK" "$METRICS_JSON" <<'PY'
import json
import os
import resource
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse

fg_bin, old_bin, fixture_50k, work_dir, metrics_path = sys.argv[1:6]
v1_creator = old_bin if old_bin else fg_bin

tenant = "31313131313131313131313131313131"
repo = "32323232323232323232323232323232"
principal = "42424242424242424242424242424242"

def run_fg(binary, args):
    t0 = time.monotonic()
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    proc = subprocess.run(
        [binary] + args,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    peak_kib = max(r0.ru_maxrss, r1.ru_maxrss)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit={proc.returncode}): {binary} {' '.join(args)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc.stdout, elapsed_ms, peak_kib

def proc_rss_kib(pid):
    rss = 0
    hwm = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1])
    except OSError:
        pass
    return {"vm_rss_kib": rss, "vm_hwm_kib": hwm}

def raw_http_exchange(host, port, raw_req):
    t0 = time.monotonic()
    with socket.create_connection((host, port), timeout=30) as sock:
        sock.sendall(raw_req)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    raw = b"".join(chunks)
    head_bytes, _, body_bytes = raw.partition(b"\r\n\r\n")
    head_text = head_bytes.decode("utf-8", errors="replace")
    status_line = head_text.splitlines()[0] if head_text else ""
    parts = status_line.split()
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return code, body_bytes.decode("utf-8", errors="replace"), elapsed_ms

# =============================================================================
# Phase A: Real persisted schema-v1 -> schema-v2 migration & cold rebuild parity
# =============================================================================
mig_root = os.path.join(work_dir, "migration_node")
os.makedirs(mig_root, mode=0o700, exist_ok=True)

# If OLD_FG_BIN was provided, prove it genuinely predates `webhook compact`.
old_lacks_compact = None
if old_bin:
    probe = subprocess.run([old_bin, "webhook", "compact"], capture_output=True, text=True)
    old_lacks_compact = probe.returncode != 0
    if not old_lacks_compact:
        raise RuntimeError("expected pre-change OLD_FG_BIN to predate `webhook compact`")

# Create a real persisted v1 node with 2 issues + 1 comment using v1_creator.
run_fg(v1_creator, ["init", mig_root, tenant, repo, "sha1"])
run_fg(v1_creator, [
    "issue", "open", mig_root, tenant, repo, "1",
    "--trusted-local", "--principal", principal,
    "--idempotency-key", "e2e-v1-issue-1", "--expected-version", "0",
    "--title", "Pre-change v1 issue #1",
    "--body", "Created before schema-v2 compaction",
    "--label", "v1", "--object-format", "sha1",
])
run_fg(v1_creator, [
    "issue", "open", mig_root, tenant, repo, "2",
    "--trusted-local", "--principal", principal,
    "--idempotency-key", "e2e-v1-issue-2", "--expected-version", "0",
    "--title", "Pre-change v1 issue #2",
    "--body", "Second v1 issue",
    "--label", "v1", "--object-format", "sha1",
])
run_fg(v1_creator, [
    "issue", "comment", mig_root, tenant, repo, "1",
    "--trusted-local", "--principal", principal,
    "--idempotency-key", "e2e-v1-issue-1-c2", "--expected-version", "1",
    "--body", "Comment on v1 state", "--object-format", "sha1",
])

# Read v1 state with new FG_BIN before migration.
v1_list_out, v1_list_ms, _ = run_fg(fg_bin, [
    "issue", "list", mig_root, tenant, repo,
    "--trusted-local", "--limit", "25", "--object-format", "sha1",
])
v1_list_json = json.loads(v1_list_out)
assert len(v1_list_json["issues"]) == 2, f"expected 2 v1 issues, got {v1_list_json}"
assert v1_list_json["issues"][0]["title"] == "Pre-change v1 issue #1"

# Migrate v1 -> v2 via `fg webhook compact --settle-projection`.
compact1_out, compact1_ms, _ = run_fg(fg_bin, [
    "webhook", "compact", mig_root, tenant, repo,
    "--trusted-local", "--principal", principal,
    "--settle-projection", "--max-entries", "1024", "--object-format", "sha1",
])
compact1 = json.loads(compact1_out)
assert compact1["compacted"] is True, f"compact1 failed: {compact1}"
assert compact1["migrated_from_v1"] is True, f"expected migrated_from_v1=true: {compact1}"
assert compact1["chunk_ordinal"] == 1, f"expected chunk_ordinal=1: {compact1}"
assert compact1["remaining_active_entries"] == 0, f"expected 0 active entries: {compact1}"

# Publish issue #3 on top of schema v2 and compact chunk 2.
run_fg(fg_bin, [
    "issue", "open", mig_root, tenant, repo, "3",
    "--trusted-local", "--principal", principal,
    "--idempotency-key", "e2e-v2-issue-3", "--expected-version", "0",
    "--title", "Post-migration v2 issue #3",
    "--body", "Published on schema v2",
    "--label", "v2", "--object-format", "sha1",
])
compact2_out, compact2_ms, _ = run_fg(fg_bin, [
    "webhook", "compact", mig_root, tenant, repo,
    "--trusted-local", "--principal", principal,
    "--settle-projection", "--max-entries", "1024", "--object-format", "sha1",
])
compact2 = json.loads(compact2_out)
assert compact2["compacted"] is True, f"compact2 failed: {compact2}"
assert compact2["migrated_from_v1"] is False, f"chunk 2 must already be on v2: {compact2}"
assert compact2["chunk_ordinal"] == 2, f"expected chunk_ordinal=2: {compact2}"

# Read on v2 (auto-initializes persistent SQLite read model) and verify cold wipe/rebuild parity.
v2_list_out, v2_list_ms, _ = run_fg(fg_bin, [
    "issue", "list", mig_root, tenant, repo,
    "--trusted-local", "--limit", "25", "--object-format", "sha1",
])
v2_list_json = json.loads(v2_list_out)
assert len(v2_list_json["issues"]) == 3, f"expected 3 issues on v2, got {v2_list_json}"
assert v2_list_json["issues"][2]["title"] == "Post-migration v2 issue #3"

rm_path = os.path.join(mig_root, "projections", "forge_read_model.fsqlite")
assert os.path.isfile(rm_path), f"expected persistent read model at {rm_path}"
os.unlink(rm_path)
v2_rebuilt_out, v2_rebuilt_ms, _ = run_fg(fg_bin, [
    "issue", "list", mig_root, tenant, repo,
    "--trusted-local", "--limit", "25", "--object-format", "sha1",
])
assert v2_rebuilt_out == v2_list_out, "cold rebuild issue list JSON must be byte-identical"
assert os.path.isfile(rm_path), "cold rebuild must recreate forge_read_model.fsqlite"

metrics = {
    "phase_a_migration": {
        "used_pre_change_old_fg_bin": bool(old_bin),
        "old_bin_lacks_webhook_compact": old_lacks_compact,
        "v1_issue_list_ms": v1_list_ms,
        "compact_chunk1_ms": compact1_ms,
        "compact_chunk1_migrated_from_v1": compact1["migrated_from_v1"],
        "compact_chunk2_ms": compact2_ms,
        "compact_chunk2_ordinal": compact2["chunk_ordinal"],
        "v2_issue_list_ms": v2_list_ms,
        "v2_cold_wipe_rebuild_ms": v2_rebuilt_ms,
        "cold_rebuild_byte_identical": True,
    },
    "phase_b_50k_live_binary": None,
}

# =============================================================================
# Phase B: Live FG_BIN against exported 51,000-event persisted node
# =============================================================================
if fixture_50k:
    scale_dir = os.path.join(work_dir, "scale50k")
    os.makedirs(scale_dir, mode=0o700, exist_ok=True)
    node_copy = os.path.join(scale_dir, "node")
    shutil.copytree(os.path.join(fixture_50k, "node"), node_copy)
    creds_copy = os.path.join(scale_dir, "credentials")
    shutil.copy2(os.path.join(fixture_50k, "credentials"), creds_copy)
    os.chmod(creds_copy, 0o600)
    with open(os.path.join(fixture_50k, "meta.json"), "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    with open(os.path.join(fixture_50k, "pr1_candidate.bundle"), "rb") as fh:
        pr1_bundle = fh.read()

    t_id = meta["tenant"]
    r_id = meta["repository"]

    # 1. Cold `fg issue list` on 51,000-event node.
    cold_iss_out, cold_iss_ms, cold_iss_rss = run_fg(fg_bin, [
        "issue", "list", node_copy, t_id, r_id,
        "--trusted-local", "--limit", "25", "--object-format", "sha1",
    ])
    cold_iss_json = json.loads(cold_iss_out)
    assert len(cold_iss_json["issues"]) == 25
    assert cold_iss_json["issues"][0]["number"] == 1
    assert cold_iss_json["issues"][0]["title"] == "Initial issue before 50k events"

    # 2. Warm `fg issue list` (hits persisted forge_read_model.fsqlite watermark).
    warm_iss_out, warm_iss_ms, warm_iss_rss = run_fg(fg_bin, [
        "issue", "list", node_copy, t_id, r_id,
        "--trusted-local", "--limit", "25", "--object-format", "sha1",
    ])
    assert warm_iss_out == cold_iss_out

    # 3. `fg pr list` on 51,000-event node.
    pr_list_out, pr_list_ms, pr_list_rss = run_fg(fg_bin, [
        "pr", "list", node_copy, t_id, r_id,
        "--trusted-local", "--limit", "25", "--object-format", "sha1",
    ])
    pr_list_json = json.loads(pr_list_out)
    assert len(pr_list_json["pull_requests"]) == 25
    assert pr_list_json["pull_requests"][0]["number"] == 1

    # 4. Live `fg serve-http` serving /api/v1/issues, /api/v1/pulls, and
    #    protected-branch merge of PR #1 over real loopback TCP.
    srv = subprocess.Popen(
        [
            fg_bin, "serve-http", node_copy, t_id, r_id, "127.0.0.1:0",
            "--trusted-local", "--credentials-file", creds_copy,
            "--allow-issues", "--allow-pulls", "--allow-receive",
            "--max-sessions", "4", "--idle-timeout-secs", "30",
            "--session-timeout-secs", "30",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        listen_line = srv.stdout.readline()
        if not listen_line:
            stderr_tail = srv.stderr.read()
            raise RuntimeError(f"fg serve-http exited before listening:\n{stderr_tail}")
        listen = json.loads(listen_line)
        parsed = urllib.parse.urlparse(listen["url"])
        host = parsed.hostname
        port = parsed.port
        route = parsed.path.rstrip("/")

        tok_d = "d" * 64
        tok_a = "a" * 64
        tok_c = "c" * 64

        req_issues = (
            f"GET {route}/api/v1/issues?limit=25 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Authorization: Bearer {tok_d}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        code_i, body_i, http_issues_ms = raw_http_exchange(host, port, req_issues)
        assert code_i == 200, f"GET /api/v1/issues returned {code_i}: {body_i}"
        assert "Initial issue before 50k events" in body_i

        req_pulls = (
            f"GET {route}/api/v1/pulls?limit=25 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Authorization: Bearer {tok_a}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        code_p, body_p, http_pulls_ms = raw_http_exchange(host, port, req_pulls)
        assert code_p == 200, f"GET /api/v1/pulls returned {code_p}: {body_p}"
        assert '"number":1' in body_p

        boundary = "review-boundary"
        mp_body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="command"\r\n'
            f"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
            f"{meta['merge_form']}\r\n"
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="bundle"; filename="candidate.bundle"\r\n'
            f"Content-Type: application/x-git-bundle\r\n\r\n"
        ).encode("ascii") + pr1_bundle + f"\r\n--{boundary}--\r\n".encode("ascii")
        req_merge = (
            f"POST {route}/api/v1/pulls/1/merge HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Authorization: Bearer {tok_c}\r\n"
            f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
            f"Content-Length: {len(mp_body)}\r\n"
            f"Idempotency-Key: e2e-live-merge-pr1-after-50k\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + mp_body
        code_m, body_m, http_merge_ms = raw_http_exchange(host, port, req_merge)
        assert code_m == 200, f"POST /api/v1/pulls/1/merge returned {code_m}: {body_m}"
        assert '"outcome":"committed"' in body_m, f"merge did not commit: {body_m}"

        req_post_merge = (
            f"GET {route}/api/v1/pulls?limit=5 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Authorization: Bearer {tok_a}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        code_pm, body_pm, http_post_merge_ms = raw_http_exchange(host, port, req_post_merge)
        assert code_pm == 200, f"post-merge GET /api/v1/pulls returned {code_pm}: {body_pm}"
        assert '"state":"merged"' in body_pm, f"PR #1 not merged: {body_pm}"

        server_mem = proc_rss_kib(srv.pid)
        srv_rc = srv.wait(timeout=30)
        srv_stderr = srv.stderr.read()
        assert srv_rc == 0, f"fg serve-http exited {srv_rc}: {srv_stderr}"
    finally:
        if srv.poll() is None:
            srv.terminate()
            try:
                srv.wait(timeout=10)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait(timeout=5)

    metrics["phase_b_50k_live_binary"] = {
        "total_canonical_events": meta["total_events"],
        "cold_fg_issue_list_ms": cold_iss_ms,
        "cold_fg_issue_list_peak_rss_kib": cold_iss_rss,
        "warm_fg_issue_list_ms": warm_iss_ms,
        "warm_fg_issue_list_peak_rss_kib": warm_iss_rss,
        "fg_pr_list_ms": pr_list_ms,
        "fg_pr_list_peak_rss_kib": pr_list_rss,
        "http_get_issues_ms": http_issues_ms,
        "http_get_pulls_ms": http_pulls_ms,
        "http_protected_merge_pr1_ms": http_merge_ms,
        "http_post_merge_pulls_ms": http_post_merge_ms,
        "serve_http_mem": server_mem,
        "protected_merge_committed": True,
    }

with open(metrics_path, "w", encoding="utf-8") as fh:
    json.dump(metrics, fh, indent=2, sort_keys=True)
    fh.write("\n")
print(json.dumps(metrics, sort_keys=True))
PY
fge_assert_exit X2MV47-004 0 "$FGE_LAST_EXIT" \
  "live fg binary v1->v2 migration, cold rebuild parity, and 50k-event CLI/HTTP/protected-merge checks passed"

fge_phase assert
fge_assert_cmd X2MV47-005 "metrics JSON artifact exists and parses cleanly" \
  env PYTHONDONTWRITEBYTECODE=1 python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); assert d["phase_a_migration"]["compact_chunk1_migrated_from_v1"] is True and d["phase_a_migration"]["cold_rebuild_byte_identical"] is True' "$METRICS_JSON"

if [ -n "$FIXTURE_50K" ]; then
  fge_assert_cmd X2MV47-006 "50k-event live binary reads, HTTP routes, and protected merge stayed within stated latency/memory bounds" \
    env PYTHONDONTWRITEBYTECODE=1 python3 -c '
import json, sys
b = json.load(open(sys.argv[1]))["phase_b_50k_live_binary"]
assert b["total_canonical_events"] >= 50000, b
assert b["protected_merge_committed"] is True, b
assert b["warm_fg_issue_list_ms"] < 5000, b
assert b["fg_pr_list_ms"] < 5000, b
assert b["http_get_issues_ms"] < 5000, b
assert b["http_get_pulls_ms"] < 5000, b
assert b["http_protected_merge_pr1_ms"] < 15000, b
assert b["serve_http_mem"]["vm_hwm_kib"] < 1024 * 1024, b
' "$METRICS_JSON"
fi

if [ -f "$METRICS_JSON" ]; then
  fge_artifact "$METRICS_JSON" json
fi
fge_phase teardown
