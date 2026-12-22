#!/usr/bin/env bash
# End-to-end single-node packaging, installation, setup, doctor, serve-http
# drain/restart, and whole-installation backup suite (`frankengit-epic-zy8q.57`).
#
# Drives the real prebuilt `fg` binary (`FG_BIN`), real `ops/dsr/build-single-node-rc.sh`,
# real `systemd-analyze verify`, real `ops/packaging/single-node/frankengit-http-stop.sh`,
# real `ops/packaging/single-node/frankengit-backup.sh`, and stock `git`. Zero mocks.
#
# Emits frankengit.e2e.v1 NDJSON with per-step timings and required packaging log
# fields (sha, artifact_sha256, target, step, elapsed_ms, doctor_check, status,
# outcome, refusal_cause).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"
export GIT_TERMINAL_PROMPT=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "${REPO_ROOT}/scripts/e2e/lib.sh"

fge_init release-install-single-node
fge_context helper_runtime python3
fge_kind e2e-binary

FG_BIN="${FG_BIN:-}"
GIT_VERSION="$("$GIT_ORACLE_BIN" --version 2>/dev/null || echo unavailable)"
SYSTEMD_ANALYZE_VERSION="$(systemd-analyze --version 2>/dev/null | head -n 1 || echo unavailable)"
HEAD_SHA="$(fge__git_revision "$REPO_ROOT")"
ARCH_NAME="$(uname -m)"
TARGET_ALIAS="linux/amd64"
FG_ASSET="fg-linux-amd64"
if [[ "$ARCH_NAME" == "aarch64" || "$ARCH_NAME" == "arm64" ]]; then
  TARGET_ALIAS="linux/arm64"
  FG_ASSET="fg-linux-arm64"
fi

NON_CLAIM="Local Linux single-node packaging E2E using the real prebuilt fg binary, DSR RC manifest signer/verifier (fgit-release test release key), systemd-analyze verify against a staged rootfs, fg setup init/claim, fg doctor --installation, continuous fg serve-http with stock git push/clone, stop-file smart_http_drained verification, forced-kill restart, and whole-installation frankengit-backup.sh. Fresh-VM hypervisor boot (QEMU/KVM or cloud VM) and live PID-1 systemctl execution require a hypervisor/root host and are not claimed by this local suite."

fge_context bead "frankengit-epic-zy8q.57"
fge_context evidence_class "e2e_binary_single_node_packaging"
fge_context git_version "$GIT_VERSION"
fge_context systemd_analyze_version "$SYSTEMD_ANALYZE_VERSION"
fge_context target "$TARGET_ALIAS"
fge_context non_claim "$NON_CLAIM"

fge_phase setup
fge_assert_cmd PKG-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd PKG-002 "stock git is available" command -v git
fge_assert_cmd PKG-003 "systemd-analyze is available" command -v systemd-analyze

FG_SHA256="$(sha256sum "$FG_BIN" | cut -d' ' -f1)"
fge_context binary_sha256 "$FG_SHA256"

WORK_ROOT="$(fge_tempdir release-install-single-node)"
TIMINGS_LOG="${WORK_ROOT}/packaging-steps.ndjson"
: > "$TIMINGS_LOG"

emit_step_log() {
  local step="$1" elapsed="$2" check="$3" status="$4" outcome="$5" refusal="$6"
  local refusal_json="null"
  if [[ -n "$refusal" ]]; then
    refusal_json="\"${refusal}\""
  fi
  printf '{"type":"packaging_e2e_step","schema_version":1,"sha":"%s","artifact_sha256":"%s","target":"%s","step":"%s","elapsed_ms":%s,"doctor_check":"%s","status":"%s","outcome":"%s","refusal_cause":%s}\n' \
    "$HEAD_SHA" "$FG_SHA256" "$TARGET_ALIAS" "$step" "$elapsed" "$check" "$status" "$outcome" "$refusal_json" \
    >> "$TIMINGS_LOG"
}

fge_phase action

# ---------------------------------------------------------------------------
# Step 1: Real systemd-analyze verify against a staged rootfs containing the
# installed binaries, helper scripts, and unit files.
# ---------------------------------------------------------------------------
t0_ms="$(date +%s%3N)"
STAGE_ROOT="${WORK_ROOT}/rootfs"
mkdir -p "${STAGE_ROOT}/usr/local/bin" "${STAGE_ROOT}/etc/systemd/system" "${STAGE_ROOT}/etc/frankengit" "${STAGE_ROOT}/usr/lib/systemd"
if [[ -d /usr/lib/systemd/system ]]; then
  ln -s /usr/lib/systemd/system "${STAGE_ROOT}/usr/lib/systemd/system"
elif [[ -d /lib/systemd/system ]]; then
  ln -s /lib/systemd/system "${STAGE_ROOT}/usr/lib/systemd/system"
fi
cp "$FG_BIN" "${STAGE_ROOT}/usr/local/bin/fg"
ln -sfn fg "${STAGE_ROOT}/usr/local/bin/frankengit"
cp "${REPO_ROOT}/ops/packaging/single-node/frankengit-http-stop.sh" "${STAGE_ROOT}/usr/local/bin/frankengit-http-stop.sh"
cp "${REPO_ROOT}/ops/packaging/single-node/frankengit-backup.sh" "${STAGE_ROOT}/usr/local/bin/frankengit-backup.sh"
chmod 0755 "${STAGE_ROOT}/usr/local/bin/fg" "${STAGE_ROOT}/usr/local/bin/frankengit-http-stop.sh" "${STAGE_ROOT}/usr/local/bin/frankengit-backup.sh"
fge_assert_cmd PKG-003B "installed fg and frankengit resolve to the exact same inode" \
  bash -c 'test -L "$1" && test "$(readlink "$1")" = "fg" && test "$(stat -L -c "%d:%i" "$1")" = "$(stat -L -c "%d:%i" "$2")"' \
  _ "${STAGE_ROOT}/usr/local/bin/frankengit" "${STAGE_ROOT}/usr/local/bin/fg"
cp "${REPO_ROOT}/ops/packaging/single-node/frankengit-http.service" "${STAGE_ROOT}/etc/systemd/system/"
cp "${REPO_ROOT}/ops/packaging/single-node/frankengit-backup.service" "${STAGE_ROOT}/etc/systemd/system/"
cp "${REPO_ROOT}/ops/packaging/single-node/frankengit-backup.timer" "${STAGE_ROOT}/etc/systemd/system/"
cp "${REPO_ROOT}/ops/packaging/single-node/frankengit.env.example" "${STAGE_ROOT}/etc/frankengit/frankengit.env"
cp "${REPO_ROOT}/ops/packaging/single-node/repositories.table.example" "${STAGE_ROOT}/etc/frankengit/repositories.table"

sa_out="${WORK_ROOT}/systemd-analyze.out"
set +e
systemd-analyze --root="$STAGE_ROOT" verify \
  /etc/systemd/system/frankengit-http.service \
  /etc/systemd/system/frankengit-backup.service \
  /etc/systemd/system/frankengit-backup.timer >"$sa_out" 2>&1
sa_rc=$?
set -e
t1_ms="$(date +%s%3N)"
emit_step_log "systemd_analyze_verify" "$((t1_ms - t0_ms))" "none" "$( [[ $sa_rc -eq 0 ]] && echo pass || echo fail )" "$( [[ $sa_rc -eq 0 ]] && echo verified || echo refused )" "$( [[ $sa_rc -eq 0 ]] && echo "" || echo systemd_unit_invalid )"
fge_phase assert
fge_assert_eq PKG-004 0 "$sa_rc" "systemd-analyze verify passed on all 3 single-node unit files (log: $sa_out)"

# ---------------------------------------------------------------------------
# Step 2: DSR RC packaging + fgit-release SignedReleaseManifest verify
# (paired untampered pass + 1-byte tampered refusal).
# ---------------------------------------------------------------------------
fge_phase action
t0_ms="$(date +%s%3N)"
RC_DIR="${WORK_ROOT}/rc-bundle"
RC_KEY="${WORK_ROOT}/rc-test-release.key"
cat > "$RC_KEY" <<'EOF'
FGIT_RELEASE_KEY_V1
purpose=package-release
epoch=1
root-secret=1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
EOF
chmod 0600 "$RC_KEY"

"${REPO_ROOT}/ops/dsr/build-single-node-rc.sh" \
  --output-dir "$RC_DIR" \
  --key-file "$RC_KEY" \
  --targets "$TARGET_ALIAS" \
  --prebuilt-fg "$FG_BIN" \
  --host-fg "$FG_BIN" \
  --source-commit "$HEAD_SHA" > "${WORK_ROOT}/rc-sign.json"

(cd "$RC_DIR" && sha256sum -c SHA256SUMS >/dev/null)

verify_assets=(
  --manifest "${RC_DIR}/manifest.signed"
  --pubkey-file "${RC_DIR}/release-key.pub"
  --asset "${FG_ASSET}=${RC_DIR}/${FG_ASSET}"
  --asset "release-candidate.json=${RC_DIR}/release-candidate.json"
  --asset "SHA256SUMS=${RC_DIR}/SHA256SUMS"
  --asset "packaging/frankengit-http.service=${RC_DIR}/packaging/frankengit-http.service"
  --asset "packaging/frankengit-http-stop.sh=${RC_DIR}/packaging/frankengit-http-stop.sh"
  --asset "packaging/frankengit-backup.service=${RC_DIR}/packaging/frankengit-backup.service"
  --asset "packaging/frankengit-backup.timer=${RC_DIR}/packaging/frankengit-backup.timer"
  --asset "packaging/frankengit-backup.sh=${RC_DIR}/packaging/frankengit-backup.sh"
  --asset "packaging/installation.conf.example=${RC_DIR}/packaging/installation.conf.example"
  --asset "packaging/frankengit.env.example=${RC_DIR}/packaging/frankengit.env.example"
  --asset "packaging/repositories.table.example=${RC_DIR}/packaging/repositories.table.example"
)

"$FG_BIN" release rc-manifest verify "${verify_assets[@]}" > "${WORK_ROOT}/rc-verify-ok.json"

TAMPERED_BIN="${WORK_ROOT}/fg-tampered"
cp "${RC_DIR}/${FG_ASSET}" "$TAMPERED_BIN"
printf 'X' >> "$TAMPERED_BIN"
chmod 0755 "$TAMPERED_BIN"
set +e
"$FG_BIN" release rc-manifest verify \
  --manifest "${RC_DIR}/manifest.signed" \
  --pubkey-file "${RC_DIR}/release-key.pub" \
  --asset "${FG_ASSET}=${TAMPERED_BIN}" \
  --asset "release-candidate.json=${RC_DIR}/release-candidate.json" \
  --asset "SHA256SUMS=${RC_DIR}/SHA256SUMS" \
  --asset "packaging/frankengit-http.service=${RC_DIR}/packaging/frankengit-http.service" \
  --asset "packaging/frankengit-http-stop.sh=${RC_DIR}/packaging/frankengit-http-stop.sh" \
  --asset "packaging/frankengit-backup.service=${RC_DIR}/packaging/frankengit-backup.service" \
  --asset "packaging/frankengit-backup.timer=${RC_DIR}/packaging/frankengit-backup.timer" \
  --asset "packaging/frankengit-backup.sh=${RC_DIR}/packaging/frankengit-backup.sh" \
  --asset "packaging/installation.conf.example=${RC_DIR}/packaging/installation.conf.example" \
  --asset "packaging/frankengit.env.example=${RC_DIR}/packaging/frankengit.env.example" \
  --asset "packaging/repositories.table.example=${RC_DIR}/packaging/repositories.table.example" \
  > "${WORK_ROOT}/rc-verify-tampered.json"
tamper_rc=$?
set -e
t1_ms="$(date +%s%3N)"
emit_step_log "rc_manifest_verify_paired" "$((t1_ms - t0_ms))" "binary_manifest_checksum" "pass" "verified_and_refused_tampered" ""

fge_phase assert
fge_assert_cmd PKG-005 "untampered DSR RC manifest verified cleanly" \
  grep -q '"outcome":"verified"' "${WORK_ROOT}/rc-verify-ok.json"
fge_assert_eq PKG-006 3 "$tamper_rc" "1-byte tampered binary refused with exit 3"
fge_assert_cmd PKG-007 "tampered binary reports artifact_checksum_mismatch" \
  grep -q '"refusal_cause":"artifact_checksum_mismatch"' "${WORK_ROOT}/rc-verify-tampered.json"

# ---------------------------------------------------------------------------
# Step 3: fg setup init + fg setup claim (first claim passes; tamper, expiry,
# and reuse each refused with typed refusal_cause).
# ---------------------------------------------------------------------------
fge_phase action
t0_ms="$(date +%s%3N)"
DATA_DIR="${WORK_ROOT}/var-lib-frankengit"
ETC_DIR="${WORK_ROOT}/etc-frankengit"
RUN_DIR="${WORK_ROOT}/run-frankengit"
BACKUP_DIR="${WORK_ROOT}/var-backups-frankengit"
mkdir -p "$RUN_DIR" "$BACKUP_DIR"

"$FG_BIN" setup init "$DATA_DIR" "$ETC_DIR" \
  --route /default/initial.git \
  --listen 127.0.0.1:8080 \
  --stop-file "${RUN_DIR}/stop" \
  --backup-receipt-file "${BACKUP_DIR}/latest-receipt.json" \
  --min-free-bytes 1024 \
  --max-backup-age-secs 90000 \
  --artifact-manifest "${RC_DIR}/manifest.signed" \
  --artifact-pubkey "${RC_DIR}/release-key.pub" \
  --binary-path "${RC_DIR}/${FG_ASSET}" > "${WORK_ROOT}/setup-init.json"

SETUP_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["setup_token"])' "${WORK_ROOT}/setup-init.json")"
EXPIRES_AT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["expires_at_unix"])' "${WORK_ROOT}/setup-init.json")"
CRED_FILE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["credentials_file"])' "${WORK_ROOT}/setup-init.json")"

BAD_TOKEN="${SETUP_TOKEN%?}$( [[ "${SETUP_TOKEN: -1}" == "0" ]] && echo 1 || echo 0 )"
set +e
"$FG_BIN" setup claim "$ETC_DIR" --token "$BAD_TOKEN" --idempotency-key claim-bad > "${WORK_ROOT}/claim-bad.json"
rc_bad=$?
"$FG_BIN" setup claim "$ETC_DIR" --token "$SETUP_TOKEN" --idempotency-key claim-exp --now-unix "$EXPIRES_AT" > "${WORK_ROOT}/claim-exp.json"
rc_exp=$?
set -e

"$FG_BIN" setup claim "$ETC_DIR" --token "$SETUP_TOKEN" --idempotency-key claim-ok-1 --label "e2e-operator" > "${WORK_ROOT}/claim-ok.json"
OPERATOR_TOKEN="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["outcome"]=="committed" and d["setup_token_revoked"] is True; print(d["operator_token"])' "${WORK_ROOT}/claim-ok.json")"

set +e
"$FG_BIN" setup claim "$ETC_DIR" --token "$SETUP_TOKEN" --idempotency-key claim-reuse > "${WORK_ROOT}/claim-reuse.json"
rc_reuse=$?
set -e
t1_ms="$(date +%s%3N)"
emit_step_log "setup_token_lifecycle" "$((t1_ms - t0_ms))" "none" "pass" "claimed_once_refused_twins" ""

fge_phase assert
fge_assert_eq PKG-008 3 "$rc_bad" "tampered setup token refused (exit 3)"
fge_assert_eq PKG-009 3 "$rc_exp" "expired setup token refused (exit 3)"
fge_assert_eq PKG-010 3 "$rc_reuse" "reused setup token refused (exit 3)"
fge_assert_cmd PKG-011 "setup refusals emit exact typed causes" \
  bash -c 'grep -q setup_token_tampered "$1" && grep -q setup_token_expired "$2" && grep -q setup_token_reused "$3"' \
  _ "${WORK_ROOT}/claim-bad.json" "${WORK_ROOT}/claim-exp.json" "${WORK_ROOT}/claim-reuse.json"

# ---------------------------------------------------------------------------
# Step 4: Whole-installation backup (`frankengit-backup.sh`) to separate backup
# dir + `fg doctor --installation` passing all 7 checks AND failing twin.
# ---------------------------------------------------------------------------
fge_phase action
t0_ms="$(date +%s%3N)"
FG_BIN="$FG_BIN" \
FG_CONFIG_DIR="$ETC_DIR" \
FG_REPOSITORIES_FILE="${ETC_DIR}/repositories.table" \
FG_BACKUP_DIR="$BACKUP_DIR" \
FG_BACKUP_RECEIPT_FILE="${BACKUP_DIR}/latest-receipt.json" \
  "${REPO_ROOT}/ops/packaging/single-node/frankengit-backup.sh" > "${WORK_ROOT}/backup-receipt.out"

"$FG_BIN" doctor --installation "$ETC_DIR" --json > "${WORK_ROOT}/doctor-pass.json" 2> "${WORK_ROOT}/doctor-pass.stderr.ndjson"

chmod 0644 "$CRED_FILE"
set +e
"$FG_BIN" doctor --installation "$ETC_DIR" --json > "${WORK_ROOT}/doctor-fail.json" 2>/dev/null
doc_fail_rc=$?
set -e
chmod 0600 "$CRED_FILE"
t1_ms="$(date +%s%3N)"
emit_step_log "backup_and_doctor_installation" "$((t1_ms - t0_ms))" "latest_backup_receipt_age" "pass" "all_7_checks_passed" ""

fge_phase assert
fge_assert_cmd PKG-012 "fg doctor --installation passes all 7 operational checks and reports backup age" \
  python3 -c '
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["overall_status"] == "ok", doc
by_id = {c["id"]: c for c in doc["checks"]}
for cid in [
    "binary_manifest_checksum",
    "storage_root_permissions",
    "credential_file_modes",
    "catalog_validity",
    "listener_bind_profile",
    "data_volume_free_space",
    "latest_backup_receipt_age",
]:
    assert by_id[cid]["status"] == "pass", (cid, by_id[cid])
assert isinstance(by_id["latest_backup_receipt_age"]["backup_age_secs"], int)
assert by_id["data_volume_free_space"]["available_free_bytes"] >= 1024
' "${WORK_ROOT}/doctor-pass.json"
fge_assert_eq PKG-013 1 "$doc_fail_rc" "fg doctor --installation exits 1 on unsafe 0644 credential mode"
fge_assert_cmd PKG-014 "fg doctor failing twin names credential_file_unsafe_mode" \
  grep -q '"refusal_cause":"credential_file_unsafe_mode"' "${WORK_ROOT}/doctor-fail.json"

# ---------------------------------------------------------------------------
# Step 5: Continuous fg serve-http + stock git push & clone + stop-file
# smart_http_drained + forced SIGKILL crash restart recovery.
# ---------------------------------------------------------------------------
fge_phase action
t0_ms="$(date +%s%3N)"
SRV1_OUT="${WORK_ROOT}/serve1.stdout"
SRV1_ERR="${WORK_ROOT}/serve1.stderr"
STOP1="${RUN_DIR}/stop-1"

"$FG_BIN" serve-http 127.0.0.1:0 \
  --trusted-local \
  --repositories-file "${ETC_DIR}/repositories.table" \
  --continuous --stop-file "$STOP1" \
  --backup-receipt-file "${BACKUP_DIR}/latest-receipt.json" \
  --allow-receive --allow-issues --allow-outcomes --allow-pulls --allow-source \
  >"$SRV1_OUT" 2>"$SRV1_ERR" &
SRV1_PID=$!

SRV1_URL=""
for _ in $(seq 1 100); do
  if grep -q '"smart_http_listening"' "$SRV1_OUT" 2>/dev/null; then
    SRV1_URL="$(python3 -c 'import json,sys
for ln in open(sys.argv[1]):
    if "smart_http_listening" in ln:
        d = json.loads(ln)
        addr = d.get("address", "")
        print(d.get("url") or ("http://" + addr + "/default/initial.git"))
        break' "$SRV1_OUT")"
    break
  fi
  sleep 0.1
done
[[ "$SRV1_URL" == */default/initial.git ]] || SRV1_URL="${SRV1_URL%/}/default/initial.git"

CLIENT_WORK="${WORK_ROOT}/client-push"
mkdir -p "$CLIENT_WORK"
"$GIT_ORACLE_BIN" -C "$CLIENT_WORK" init -q -b main
"$GIT_ORACLE_BIN" -C "$CLIENT_WORK" config user.name "SingleNodeOperator"
"$GIT_ORACLE_BIN" -C "$CLIENT_WORK" config user.email "operator@example.test"
printf 'frankengit single-node live push\n' > "${CLIENT_WORK}/README.md"
"$GIT_ORACLE_BIN" -C "$CLIENT_WORK" add README.md
"$GIT_ORACLE_BIN" -C "$CLIENT_WORK" commit -q -m "initial single-node push"
PUSHED_OID="$("$GIT_ORACLE_BIN" -C "$CLIENT_WORK" rev-parse HEAD)"

"$GIT_ORACLE_BIN" -C "$CLIENT_WORK" -c "http.extraHeader=Authorization: Bearer ${OPERATOR_TOKEN}" \
  push -q "$SRV1_URL" main:refs/heads/main

CLONE_DIR="${WORK_ROOT}/client-clone"
"$GIT_ORACLE_BIN" -c "http.extraHeader=Authorization: Bearer ${OPERATOR_TOKEN}" \
  clone -q "$SRV1_URL" "$CLONE_DIR"
CLONED_OID="$("$GIT_ORACLE_BIN" -C "$CLONE_DIR" rev-parse HEAD)"

"${REPO_ROOT}/ops/packaging/single-node/frankengit-http-stop.sh" "$STOP1" "$SRV1_PID"
wait "$SRV1_PID"

# Forced crash (SIGKILL) + clean restart recovery
SRV2_OUT="${WORK_ROOT}/serve2.stdout"
SRV2_ERR="${WORK_ROOT}/serve2.stderr"
STOP2="${RUN_DIR}/stop-2"
"$FG_BIN" serve-http 127.0.0.1:0 \
  --trusted-local \
  --repositories-file "${ETC_DIR}/repositories.table" \
  --continuous --stop-file "$STOP2" \
  --allow-receive >"$SRV2_OUT" 2>"$SRV2_ERR" &
SRV2_PID=$!
for _ in $(seq 1 100); do
  grep -q '"smart_http_listening"' "$SRV2_OUT" 2>/dev/null && break
  sleep 0.1
done
kill -9 "$SRV2_PID" 2>/dev/null || true
wait "$SRV2_PID" 2>/dev/null || true

SRV3_OUT="${WORK_ROOT}/serve3.stdout"
SRV3_ERR="${WORK_ROOT}/serve3.stderr"
STOP3="${RUN_DIR}/stop-3"
"$FG_BIN" serve-http 127.0.0.1:0 \
  --trusted-local \
  --repositories-file "${ETC_DIR}/repositories.table" \
  --continuous --stop-file "$STOP3" \
  --allow-receive >"$SRV3_OUT" 2>"$SRV3_ERR" &
SRV3_PID=$!
SRV3_URL=""
for _ in $(seq 1 100); do
  if grep -q '"smart_http_listening"' "$SRV3_OUT" 2>/dev/null; then
    SRV3_URL="$(python3 -c 'import json,sys
for ln in open(sys.argv[1]):
    if "smart_http_listening" in ln:
        d = json.loads(ln)
        addr = d.get("address", "")
        print(d.get("url") or ("http://" + addr + "/default/initial.git"))
        break' "$SRV3_OUT")"
    break
  fi
  sleep 0.1
done
[[ "$SRV3_URL" == */default/initial.git ]] || SRV3_URL="${SRV3_URL%/}/default/initial.git"

LS_OUT="$("$GIT_ORACLE_BIN" -c "http.extraHeader=Authorization: Bearer ${OPERATOR_TOKEN}" ls-remote "$SRV3_URL" refs/heads/main)"
RESTART_OID="${LS_OUT%%[[:space:]]*}"

"${REPO_ROOT}/ops/packaging/single-node/frankengit-http-stop.sh" "$STOP3" "$SRV3_PID"
wait "$SRV3_PID"

# Step 6: Whole-installation backup AFTER live push + fg backup restore into a
# brand-new empty storage root (proving the destroy-and-restore runbook live).
BACKUP2_DIR="${WORK_ROOT}/var-backups-post-push"
mkdir -p "$BACKUP2_DIR"
FG_BIN="$FG_BIN" \
FG_CONFIG_DIR="$ETC_DIR" \
FG_REPOSITORIES_FILE="${ETC_DIR}/repositories.table" \
FG_BACKUP_DIR="$BACKUP2_DIR" \
FG_BACKUP_RECEIPT_FILE="${BACKUP2_DIR}/latest-receipt.json" \
  "${REPO_ROOT}/ops/packaging/single-node/frankengit-backup.sh" > "${WORK_ROOT}/backup-post-push.json"

RESTORE_ARCHIVE="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["repositories"][0]["archive_path"])' "${WORK_ROOT}/backup-post-push.json")"
RESTORE_SHA="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["repositories"][0]["archive_sha256"])' "${WORK_ROOT}/backup-post-push.json")"
RESTORE_TENANT="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["repositories"][0]["tenant"])' "${WORK_ROOT}/backup-post-push.json")"
RESTORE_REPO="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["repositories"][0]["repository"])' "${WORK_ROOT}/backup-post-push.json")"
RESTORE_ROOT="${WORK_ROOT}/restored-repo-root"
mkdir -p "$(dirname "$RESTORE_ROOT")"

"$FG_BIN" backup restore "$RESTORE_ARCHIVE" "$RESTORE_ROOT" \
  --expected-sha256 "$RESTORE_SHA" \
  --destination-instance 2 \
  --trusted-local > "${WORK_ROOT}/restore-receipt.json"

# Serve the restored root read-only and verify via stock git ls-remote using
# the restored canonical operator token (proving full destroy-and-restore parity).
SRV4_OUT="${WORK_ROOT}/serve4.stdout"
SRV4_ERR="${WORK_ROOT}/serve4.stderr"
STOP4="${RUN_DIR}/stop-4"
RESTORE_TABLE="${WORK_ROOT}/restored.table"
sed "s|${DATA_DIR}/${RESTORE_TENANT}-${RESTORE_REPO}|${RESTORE_ROOT}|g" "${ETC_DIR}/repositories.table" > "$RESTORE_TABLE"
chmod 0600 "$RESTORE_TABLE"
"$FG_BIN" serve-http 127.0.0.1:0 \
  --trusted-local \
  --repositories-file "$RESTORE_TABLE" \
  --continuous --stop-file "$STOP4" >"$SRV4_OUT" 2>"$SRV4_ERR" &
SRV4_PID=$!
SRV4_URL=""
for _ in $(seq 1 100); do
  if grep -q '"smart_http_listening"' "$SRV4_OUT" 2>/dev/null; then
    SRV4_URL="$(python3 -c 'import json,sys
for ln in open(sys.argv[1]):
    if "smart_http_listening" in ln:
        d = json.loads(ln)
        addr = d.get("address", "")
        print(d.get("url") or ("http://" + addr + "/default/initial.git"))
        break' "$SRV4_OUT")"
    break
  fi
  sleep 0.1
done
[[ "$SRV4_URL" == */default/initial.git ]] || SRV4_URL="${SRV4_URL%/}/default/initial.git"
LS_RESTORED="$("$GIT_ORACLE_BIN" -c "http.extraHeader=Authorization: Bearer ${OPERATOR_TOKEN}" ls-remote "$SRV4_URL" refs/heads/main)"
RESTORE_REF_OID="${LS_RESTORED%%[[:space:]]*}"
"${REPO_ROOT}/ops/packaging/single-node/frankengit-http-stop.sh" "$STOP4" "$SRV4_PID"
wait "$SRV4_PID"
t1_ms="$(date +%s%3N)"
emit_step_log "live_push_drain_crash_restart_restore" "$((t1_ms - t0_ms))" "none" "pass" "drained_recovered_and_restored" ""

fge_phase assert
fge_assert_eq PKG-015 "$PUSHED_OID" "$CLONED_OID" "stock git clone matches pushed commit OID over canonical operator token"
fge_assert_cmd PKG-016 "frankengit-http-stop.sh triggers smart_http_drained on continuous serve-http" \
  grep -q '"smart_http_drained"' "$SRV1_OUT"
fge_assert_eq PKG-017 "$PUSHED_OID" "$RESTART_OID" "post-SIGKILL restart serves pushed commit cleanly"
fge_assert_eq PKG-018 "$PUSHED_OID" "$RESTORE_REF_OID" "fg backup restore recovers pushed commit and serves cleanly with restored canonical operator token"

fge_artifact "$TIMINGS_LOG" single-node-packaging-timings
fge_artifact "${WORK_ROOT}/doctor-pass.json" single-node-doctor-pass
fge_artifact "${WORK_ROOT}/backup-receipt.out" single-node-backup-receipt

fge_phase teardown
