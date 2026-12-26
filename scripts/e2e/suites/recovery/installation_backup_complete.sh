#!/usr/bin/env bash
# Live dual-hash E2E suite for frankengit-installation-backup-complete-utb5q:
#   AC 1: Installs packaged frankengit-backup.sh, creates repo with commit +
#         LFS object + release asset + issue attachment, backs up, restores
#         into new roots, compares every payload byte-for-byte (SHA-1 & SHA-256).
#   AC 2: Unreadable forge-custody, deleted payload, modified payload -> exit
#         non-zero, names item, complete:false, newest-complete metric does NOT
#         advance; untouched twin passes.
#   AC 3: Repo > 1 GiB source bytes + 33 MiB blob backs up without editing script.
#   AC 4: Old v1 receipt without `complete` -> "completeness unknown", never complete.
#   AC 5: Concurrent attachment upload during backup -> complete for captured head
#         or fails closed; never silently short.
#   AC 6: Interrupting backup leaves previous receipt and archives intact.
#   AC 7: Post-write archive damage caught by next rotation; doctor & /metrics
#         name the repository; low scratch space skips drill cleanly without failing backup.
#   AC 8: promtool verifies ops/metrics/alerts.yml & ops/metrics/alerts_test.yml.
#   Files elsewhere: credentials in another folder, a linked credentials folder,
#         a catalog and a proxy secret outside the configuration folder, a linked
#         configuration folder, and the control with everything inside. Each
#         installation is moved away and restored from its backup alone; a server
#         then starts and accepts the old token. Missing or unreadable credentials
#         give an incomplete backup. Every file is synced before the receipt.
#   AC 9: One NDJSON record per step with sha, fg_digest, object_format, input,
#         expected, actual, exit_code, elapsed_ms; zero secrets or repo IDs.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init recovery-installation-backup-complete
fge_kind e2e-binary
fge_context bead frankengit-installation-backup-complete-utb5q
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Verifies packaged frankengit-backup.sh completeness (Git + LFS + forge-custody release assets & attachments + files named outside the configuration folder), derived >1 GiB / 33 MiB export limits, completeness-unknown legacy v1 handling, concurrent upload consistency, interrupt preservation, rotation restore drill (damaged archive detection + low-scratch skip), doctor & /metrics reporting, and promtool alert rules in SHA-1 and SHA-256.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd BAK-CMP-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd BAK-CMP-002 'python3, strace and pinned git oracle are available' \
  bash -c 'command -v python3 >/dev/null && command -v strace >/dev/null && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir recovery-installation-backup-complete)"
SUMMARY_REL="installation_backup_complete_summary.json"
NDJSON_REL="installation_backup_complete_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout "${FGIT_INSTALLATION_BACKUP_TIMEOUT_SECS:-3000}" installation-backup-complete-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/installation_backup_complete.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --repo-root "$REPO_ROOT" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" installation_backup_complete_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" installation_backup_complete_receipts
fi

fge_phase assert
fge_assert_eq BAK-CMP-003 0 "$DRIVER_RC" 'installation backup completeness driver passed all ACs in SHA-1 and SHA-256'
fge_assert_cmd BAK-CMP-004 'summary and NDJSON receipts exist and contain no secret or repository ID' \
  python3 -c '
import json, pathlib, sys
summary = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
assert summary["all_passed"] is True, summary
lines = [json.loads(line) for line in pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").splitlines() if line.strip()]
assert len(lines) >= 21, len(lines)
wanted = {
    "files_elsewhere_restored", "files_elsewhere_faults", "files_synced_before_receipt",
    "ac1_dual_hash_roundtrip", "ac2_custody_faults_and_twin", "ac3_over_1gib_and_33mib", "ac4_legacy_v1_unknown",
    "ac5_concurrent_upload_consistency", "ac6_interrupt_preservation", "ac7_rotation_damage_and_low_scratch_skip",
}
missing = sorted(name for name in wanted if summary["results"].get(name) is not True)
assert not missing, f"steps that did not run: {missing}"
required = {"sha", "fg_digest", "object_format", "input", "expected", "actual", "exit_code", "elapsed_ms"}
for rec in lines:
    assert required.issubset(rec.keys()), rec
raw = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
for forbidden in summary["forbidden_log_tokens"]:
    assert forbidden not in raw, f"NDJSON log leaked forbidden token: {forbidden}"
' "$SUMMARY_JSON" "$NDJSON_LOG"
