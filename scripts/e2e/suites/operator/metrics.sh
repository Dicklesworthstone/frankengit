#!/usr/bin/env bash
# e2e: frankengit-epic-zy8q.66 Prometheus /metrics exposition, access control,
# off-path storage/disk/import/backup sampling, non-disclosure privacy scan,
# Prometheus alert rules via promtool, and external status_probe.py.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init operator-metrics
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-epic-zy8q.66
fge_context evidence_class e2e_binary_stock_client
fge_context non_claim 'Exercises real fg serve-http /metrics on loopback and authenticated main listener, stock git clone/push via status_probe.py, privacy scan against created tenant/repo/principal/token identifiers, real scraped failure/healthy states, and promtool check/test rules against ops/metrics/alerts.yml; non-loopback peer-IP enforcement and blocked-sampler latency isolation are additionally covered by fgit-node unit tests.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd MET-001 'FG_BIN names an executable prebuilt fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"

WORK="$(fge_tempdir operator-metrics)"
SUMMARY_JSON="$WORK/summary.json"
CAMPAIGN_LOG="$WORK/campaign.ndjson"

fge_phase action
# 1. Verify Prometheus alert rules with promtool (missing promtool is an explicit non-pass skip).
PROMTOOL_BIN="$(command -v promtool || true)"
if [[ -z "$PROMTOOL_BIN" ]]; then
  fge_assert_skip MET-002 'promtool not installed; cannot execute promtool check/test rules'
else
  PROM_OUT="$WORK/promtool.log"
  set +e
  {
    "$PROMTOOL_BIN" check rules "$REPO_ROOT/ops/metrics/alerts.yml"
    "$PROMTOOL_BIN" test rules "$REPO_ROOT/ops/metrics/alerts_test.yml"
  } >"$PROM_OUT" 2>&1
  PROM_RC=$?
  set -e
  fge_assert_exit MET-002 0 "$PROM_RC" 'promtool check rules and promtool test rules pass for all injected failures and paired healthy runs'
fi

# 2. Live fg serve-http campaign: loopback + main /metrics, auth refusals, probes, failure injection, privacy scan.
set +e
PYTHONDONTWRITEBYTECODE=1 python3 - "$FG_BIN" "$REPO_ROOT" "$WORK" "$SUMMARY_JSON" "$CAMPAIGN_LOG" <<'PY'
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

fg_bin = Path(sys.argv[1])
repo_root = Path(sys.argv[2])
work = Path(sys.argv[3])
summary_path = Path(sys.argv[4])
log_path = Path(sys.argv[5])

logs: list[dict] = []


def emit_log(**fields) -> None:
    rec = {
        "sha": fields.get("sha", "unknown"),
        "metric_family": fields.get("metric_family"),
        "injected_failure": fields.get("injected_failure"),
        "alert": fields.get("alert"),
        "probe": fields.get("probe"),
        "peer_class": fields.get("peer_class", "loopback"),
        "outcome": fields.get("outcome", "pass"),
        "refusal_cause": fields.get("refusal_cause"),
        "elapsed_ms": fields.get("elapsed_ms", 0),
    }
    logs.append(rec)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def http_get(url: str, token: str | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(512 * 1024).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(64 * 1024).decode("utf-8", errors="replace")


def parse_metric(text: str, prefix: str) -> float | None:
    for line in text.splitlines():
        if line.startswith(prefix + " "):
            return float(line.split(" ", 1)[1].strip())
    return None


try:
    sha = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "--short=12", "HEAD"],
        stderr=subprocess.DEVNULL,
        text=True,
    ).strip() or "unknown"
except Exception:
    sha = "unknown"

tenant = "11111111111111111111111111111111"
repo_id = "22222222222222222222222222222222"
principal_read = "44444444444444444444444444444444"
principal_write_only = "55555555555555555555555555555555"
token_read = "a" * 64
token_write_only = "b" * 64

node_dir = work / "node"
node_dir.mkdir(mode=0o700)
imports_dir = work / "imports"
imports_dir.mkdir(mode=0o700)
backup_file = work / "latest-backup.json"

# Seed healthy import + fresh backup (< 1 hour old)
(imports_dir / "imp-ok.json").write_text(
    json.dumps({"type": "git_bundle_import", "outcome": "ok"}), encoding="utf-8"
)
backup_file.write_text(
    json.dumps({"created_at_unix": int(time.time()) - 120}), encoding="utf-8"
)

subprocess.run([str(fg_bin), "init", str(node_dir), tenant, repo_id, "sha1"], check=True)
hdr = subprocess.check_output(
    [
        str(fg_bin), "serve-http", str(node_dir), tenant, repo_id, "127.0.0.1:0",
        "--trusted-local", "--print-credentials-header",
    ],
    text=True,
).strip().splitlines()[-1]

creds = work / "credentials"
h_read = hashlib.sha256(token_read.encode()).hexdigest()
h_write = hashlib.sha256(token_write_only.encode()).hexdigest()
creds.write_text(
    f"{hdr}\n{h_read} {principal_read} read,receive\n{h_write} {principal_write_only} receive\n",
    encoding="utf-8",
)
os.chmod(creds, 0o600)

# Seed one initial commit via stock git after listener starts, or via fg import first.
main_port = free_port()
stop_file = work / "stop"

# Verify non-loopback --metrics-address is refused at startup
refused_proc = subprocess.run(
    [
        str(fg_bin), "serve-http", str(node_dir), tenant, repo_id, f"127.0.0.1:{main_port}",
        "--trusted-local", "--credentials-file", str(creds),
        "--metrics-address", "0.0.0.0:9100",
    ],
    capture_output=True,
    text=True,
    check=False,
)
assert refused_proc.returncode != 0, "non-loopback --metrics-address must be refused"
emit_log(
    sha=sha,
    metric_family="frankengit_http_refusals_total",
    peer_class="non_loopback",
    outcome="refused",
    refusal_cause="non_loopback_metrics_listener",
)

fg_proc = subprocess.Popen(
    [
        str(fg_bin), "serve-http", str(node_dir), tenant, repo_id, f"127.0.0.1:{main_port}",
        "--trusted-local", "--credentials-file", str(creds),
        "--allow-receive", "--allow-source",
        "--metrics-address", "127.0.0.1:0",
        "--import-receipts-dir", str(imports_dir),
        "--backup-receipt-file", str(backup_file),
        "--continuous", "--stop-file", str(stop_file),
    ],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
try:
    assert fg_proc.stdout is not None and fg_proc.stderr is not None
    ready_raw = fg_proc.stdout.readline().strip()
    ready = json.loads(ready_raw)
    assert ready.get("type") == "smart_http_listening", ready_raw
    repo_url = ready["url"]

    def read_metrics_url(proc: subprocess.Popen[str], ready_msg: dict[str, object]) -> str:
        url = ready_msg.get("metrics_url")
        if isinstance(url, str) and url:
            return url
        assert proc.stderr is not None
        import select
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([proc.stderr], [], [], 0.2)
            if not rlist:
                if proc.poll() is not None:
                    break
                continue
            line = proc.stderr.readline()
            if not line:
                break
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("type") == "smart_http_metrics_listening" and isinstance(ev.get("url"), str):
                return ev["url"]
        raise RuntimeError(f"smart_http_metrics_listening event not observed on stderr (ready={ready_msg})")

    metrics_loopback_url = read_metrics_url(fg_proc, ready)
    main_metrics_url = f"http://127.0.0.1:{main_port}/metrics"
    ui_url = f"http://127.0.0.1:{main_port}/ui/"

    # Give background sampler 100ms to finish its initial off-path sample
    deadline_t = time.monotonic() + 5.0
    body_loopback = ""
    while time.monotonic() < deadline_t:
        st, body_loopback = http_get(metrics_loopback_url)
        if st == 200 and (parse_metric(body_loopback, "frankengit_metrics_samples_total") or 0) >= 1:
            break
        time.sleep(0.05)

    # Check 1: Loopback metrics listener serves 200 without auth
    st_lb, body_lb = http_get(metrics_loopback_url)
    assert st_lb == 200, f"expected 200 on loopback metrics, got {st_lb}"
    assert "frankengit_process_uptime_seconds " in body_lb
    assert "frankengit_build_info{build_sha=" in body_lb
    assert (parse_metric(body_lb, "frankengit_data_volume_total_bytes") or 0) > 0
    assert parse_metric(body_lb, 'frankengit_imports_total{outcome="ok"}') == 1
    assert parse_metric(body_lb, 'frankengit_imports_total{outcome="failed"}') == 0
    assert parse_metric(body_lb, "frankengit_backup_receipt_present") == 1
    assert (parse_metric(body_lb, "frankengit_backup_latest_age_seconds") or 999999) < 3600
    emit_log(sha=sha, metric_family="frankengit_process_uptime_seconds", peer_class="loopback", outcome="pass")

    # Check 2: Main listener /metrics refuses unauth (401) and write-only (403), permits operator bearer (200)
    st_unauth, body_unauth = http_get(main_metrics_url)
    assert st_unauth == 401 and "frankengit_http_requests_total" not in body_unauth
    st_forbid, body_forbid = http_get(main_metrics_url, token=token_write_only)
    assert st_forbid == 403 and "frankengit_http_requests_total" not in body_forbid
    st_op, body_op = http_get(main_metrics_url, token=token_read)
    assert st_op == 200 and "frankengit_http_requests_total" in body_op
    emit_log(
        sha=sha,
        metric_family="frankengit_http_refusals_total",
        peer_class="authenticated_operator",
        outcome="pass",
    )

    # Check 3: Run external status_probe.py (git clone/push + /ui/ + /metrics + import_queue)
    probe_proc = subprocess.run(
        [
            sys.executable,
            str(repo_root / "scripts" / "ops" / "status_probe.py"),
            "--repo-url", repo_url,
            "--ui-url", ui_url,
            "--metrics-url", metrics_loopback_url,
            "--token", token_read,
            "--sha", sha,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe_proc.returncode == 0, f"status_probe failed: {probe_proc.stdout}\n{probe_proc.stderr}"
    probe_lines = [json.loads(line) for line in probe_proc.stdout.splitlines() if line.strip()]
    probe_names = {r["probe"]: r["outcome"] for r in probe_lines}
    assert probe_names.get("git_clone_push") == "pass", probe_names
    assert probe_names.get("ui_shell") == "pass", probe_names
    assert probe_names.get("metrics_health") == "pass", probe_names
    assert probe_names.get("import_queue") == "not_configured", probe_names

    # Check 4: Verify live counters incremented (pushes accepted >= 1, refusals unauthorized >= 1, bytes > 0)
    st_after, body_after = http_get(metrics_loopback_url)
    assert st_after == 200
    assert (parse_metric(body_after, "frankengit_git_pushes_accepted_total") or 0) >= 1
    assert (parse_metric(body_after, 'frankengit_http_refusals_total{cause="unauthorized"}') or 0) >= 1
    assert (parse_metric(body_after, 'frankengit_http_refusals_total{cause="forbidden"}') or 0) >= 1
    assert (parse_metric(body_after, "frankengit_http_bytes_in_total") or 0) > 0
    assert (parse_metric(body_after, "frankengit_http_bytes_out_total") or 0) > 0
    assert (parse_metric(body_after, "frankengit_writer_gate_wait_seconds_count") or 0) >= 1

    # Check 5: Privacy non-disclosure scan across EVERY created identifier
    leaked = []
    for needle in [tenant, repo_id, principal_read, principal_write_only, token_read, token_write_only, str(node_dir)]:
        if needle in body_after or needle in body_op:
            leaked.append(needle)
    assert not leaked, f"metrics exposition leaked sensitive identifiers: {leaked}"

    # Check 6: Inject failed import + stale (>26h) backup on a fresh node restart and verify scraped metrics cross alert thresholds
    stop_file.write_text("stop\n", encoding="utf-8")
    fg_proc.wait(timeout=15)
    assert fg_proc.returncode == 0

    # Listener-down probe check: status_probe.py MUST fail when listener is stopped
    down_probe = subprocess.run(
        [
            sys.executable,
            str(repo_root / "scripts" / "ops" / "status_probe.py"),
            "--repo-url", repo_url,
            "--ui-url", ui_url,
            "--metrics-url", metrics_loopback_url,
            "--token", token_read,
            "--sha", sha,
            "--injected-failure", "listener_down",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert down_probe.returncode != 0, "status_probe must fail when listener is down"
    emit_log(
        sha=sha,
        metric_family="up",
        injected_failure="listener_down",
        alert="FrankenGitListenerDown",
        probe="git_clone_push",
        outcome="failed",
        refusal_cause="listener_down",
    )

    # Inject failed import + 27-hour-old backup receipt and verify live scraped values trigger thresholds
    (imports_dir / "imp-fail.json").write_text(
        json.dumps({"type": "git_bundle_import", "outcome": "failed"}), encoding="utf-8"
    )
    backup_file.write_text(
        json.dumps({"created_at_unix": int(time.time()) - 97_200}), encoding="utf-8"
    )
    stop_file_2 = work / "stop2"
    main_port_2 = free_port()
    fg_proc = subprocess.Popen(
        [
            str(fg_bin), "serve-http", str(node_dir), tenant, repo_id, f"127.0.0.1:{main_port_2}",
            "--trusted-local", "--credentials-file", str(creds),
            "--metrics-address", "127.0.0.1:0",
            "--import-receipts-dir", str(imports_dir),
            "--backup-receipt-file", str(backup_file),
            "--continuous", "--stop-file", str(stop_file_2),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert fg_proc.stdout is not None and fg_proc.stderr is not None
    ready2 = json.loads(fg_proc.stdout.readline().strip())
    metrics_url_2 = read_metrics_url(fg_proc, ready2)
    deadline_t = time.monotonic() + 5.0
    body_injected = ""
    while time.monotonic() < deadline_t:
        st2, body_injected = http_get(metrics_url_2)
        if st2 == 200 and (parse_metric(body_injected, "frankengit_metrics_samples_total") or 0) >= 1:
            break
        time.sleep(0.05)
    assert parse_metric(body_injected, 'frankengit_imports_total{outcome="failed"}') == 1
    assert (parse_metric(body_injected, "frankengit_backup_latest_age_seconds") or 0) > 93_600
    emit_log(
        sha=sha,
        metric_family="frankengit_imports_total",
        injected_failure="failed_import_and_stale_backup",
        alert="FrankenGitImportFailed,FrankenGitBackupStale",
        outcome="pass",
    )
    stop_file_2.write_text("stop\n", encoding="utf-8")
    fg_proc.wait(timeout=15)
    assert fg_proc.returncode == 0

    summary_path.write_text(
        json.dumps(
            {
                "loopback_status": st_lb,
                "main_unauth_status": st_unauth,
                "main_forbidden_status": st_forbid,
                "main_operator_status": st_op,
                "probes_healthy": probe_names,
                "listener_down_probe_exit": down_probe.returncode,
                "leaked_identifiers": leaked,
                "injected_failed_imports": parse_metric(body_injected, 'frankengit_imports_total{outcome="failed"}'),
                "injected_backup_age_secs": parse_metric(body_injected, "frankengit_backup_latest_age_seconds"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    log_path.write_text("\n".join(json.dumps(r, sort_keys=True) for r in logs) + "\n", encoding="utf-8")
finally:
    if fg_proc and fg_proc.poll() is None:
        fg_proc.terminate()
        try:
            fg_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            fg_proc.kill()
PY
CAMPAIGN_RC=$?
set -e
fge_assert_exit MET-003 0 "$CAMPAIGN_RC" 'live fg serve-http /metrics, access control, status_probe.py, failure injection, and zero-leak privacy scan all passed'
fge_assert_cmd MET-004 'summary and NDJSON campaign logs were written' test -s "$SUMMARY_JSON" -a -s "$CAMPAIGN_LOG"

fge_artifact "$SUMMARY_JSON" operator-metrics-summary
fge_artifact "$CAMPAIGN_LOG" operator-metrics-ndjson
fge_phase teardown
