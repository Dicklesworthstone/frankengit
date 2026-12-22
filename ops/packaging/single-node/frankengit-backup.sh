#!/usr/bin/env bash
# Single-node whole-installation backup runner for frankengit-backup.service.
#
# Single-repository `fg backup export` captures one repository's canonical
# authority state, admitted Git object closure, and optional paired LFS custody,
# and explicitly excludes external host keys, routing tables, credentials,
# forge custody (`<storage-root>/forge-custody`), workflow artifacts, and
# installation configuration (`crates/fgit-node/src/source_retrieval/backup/repository/mod.rs`).
#
# This script performs a complete, fail-closed whole-installation backup:
#   1. Inspects each catalog repository read-only (`fg backup inventory`) to
#      detect object format (`sha1`/`sha256`) and derive export limits from the
#      store's own inventory plus margin up to the documented ceilings.
#   2. Exports each repository archive (`.fgsrc`) FIRST, pairing `--lfs-root` /
#      `--lfs-output` whenever the catalog row configures an `lfs_root`.
#   3. Exports verified custody payloads SECOND (`fg backup export-custody`)
#      against the captured `.fgsrc` authority head from `<storage-root>/forge-custody`
#      (release assets + attachments) and optional `FG_WORKFLOW_ARTIFACT_ROOT`.
#   4. Archives `/etc/frankengit` (mode 0600) plus optional account state and
#      SSH host keys.
#   5. Runs a rotation restore drill against one repository archive in a
#      private scratch directory (skipping cleanly when scratch space is low),
#      verifying restored head generation, object count, LFS, and custody, then
#      removing only that scratch directory.
#   6. Atomically publishes `latest-receipt.json` (`schema_version: 2`) with
#      `complete: true|false`, `omitted`, `last_complete_created_at_unix`, and
#      per-repository restore-drill proof timestamps, exiting non-zero when
#      incomplete. Interrupting at any stage leaves prior receipts and archives
#      intact.
set -euo pipefail
umask 0077

FG_BIN="${FG_BIN:-/usr/local/bin/fg}"
CONFIG_DIR="${FG_CONFIG_DIR:-/etc/frankengit}"
[[ "$CONFIG_DIR" != "/" ]] && CONFIG_DIR="${CONFIG_DIR%/}"
CATALOG_FILE="${FG_REPOSITORIES_FILE:-${CONFIG_DIR}/repositories.table}"
BACKUP_DIR="${FG_BACKUP_DIR:-/var/backups/frankengit}"
[[ "$BACKUP_DIR" != "/" ]] && BACKUP_DIR="${BACKUP_DIR%/}"
RECEIPT_FILE="${FG_BACKUP_RECEIPT_FILE:-${BACKUP_DIR}/latest-receipt.json}"
ACCOUNT_STATE_DIR="${FG_ACCOUNT_STATE_DIR:-}"
SSH_HOST_KEY_DIR="${FG_SSH_HOST_KEY_DIR:-}"
WORKFLOW_ARTIFACT_ROOT="${FG_WORKFLOW_ARTIFACT_ROOT:-}"
RESTORE_DRILL_SCRATCH_ROOT="${FG_RESTORE_DRILL_SCRATCH_DIR:-${BACKUP_DIR}/.restore-drill-scratch}"
[[ "$RESTORE_DRILL_SCRATCH_ROOT" != "/" ]] && RESTORE_DRILL_SCRATCH_ROOT="${RESTORE_DRILL_SCRATCH_ROOT%/}"
RESTORE_DRILL_MIN_FREE_BYTES="${FG_RESTORE_DRILL_MIN_FREE_BYTES:-}"
RESTORE_DRILL_MAX_UNPROVEN_DAYS="${FG_RESTORE_DRILL_MAX_UNPROVEN_DAYS:-7}"
BACKUP_TIMEOUT_SECS="${FG_BACKUP_TIMEOUT_SECS:-3600}"

for p in \
  "$CONFIG_DIR" \
  "$CATALOG_FILE" \
  "$BACKUP_DIR" \
  "$RECEIPT_FILE" \
  "$ACCOUNT_STATE_DIR" \
  "$SSH_HOST_KEY_DIR" \
  "$WORKFLOW_ARTIFACT_ROOT" \
  "$RESTORE_DRILL_SCRATCH_ROOT"; do
  if [[ "$p" == *\"* || "$p" == *\\* || "$p" == *$'\n'* || "$p" == *$'\t'* ]]; then
    echo "frankengit-backup: path contains unsupported control/JSON character: $p" >&2
    exit 1
  fi
done

if [[ ! -x "$FG_BIN" ]]; then
  echo "frankengit-backup: fg binary not executable at $FG_BIN" >&2
  exit 1
fi
if [[ ! -f "$CATALOG_FILE" ]]; then
  echo "frankengit-backup: catalog file missing at $CATALOG_FILE" >&2
  exit 1
fi

run_ts="$(date -u +%Y%m%dT%H%M%SZ)"
now_unix="$(date -u +%s)"
mkdir -p "${BACKUP_DIR}/runs"
chmod 0700 "$BACKUP_DIR" "${BACKUP_DIR}/runs"

# Unique run directory under runs/ (avoid collision if two backups run within the same second).
run_id="$run_ts"
suffix=0
while [[ -e "${BACKUP_DIR}/runs/${run_id}" ]]; do
  suffix=$((suffix + 1))
  run_id="${run_ts}-${suffix}"
done

run_dir="${BACKUP_DIR}/runs/${run_id}"
staging_dir="${BACKUP_DIR}/runs/.staging-${run_id}.$$"
state_dir="${BACKUP_DIR}/runs/.state-${run_id}.$$"
drill_scratch=""
promoted=0

cleanup() {
  if [[ -n "$drill_scratch" && -d "$drill_scratch" ]]; then
    rm -rf -- "$drill_scratch" || true
  fi
  if [[ -d "$state_dir" ]]; then
    rm -rf -- "$state_dir" || true
  fi
  if (( promoted == 0 )) && [[ -d "$staging_dir" ]]; then
    rm -rf -- "$staging_dir" || true
  fi
}
trap cleanup EXIT INT TERM

mkdir -p "$staging_dir" "$state_dir"
chmod 0700 "$staging_dir" "$state_dir"

repo_count=0
saw_header=0

while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
  line="$(printf '%s' "$raw_line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  [[ -z "$line" || "$line" == \#* ]] && continue
  if (( saw_header == 0 )); then
    if [[ "$line" != "frankengit-http-repositories-v1" ]]; then
      echo "frankengit-backup: invalid catalog header: $line" >&2
      exit 1
    fi
    saw_header=1
    continue
  fi

  read -r route root tenant repo incarnation creds services lfs_root extra <<< "$line"
  if [[ -z "${creds:-}" || -z "${services:-}" || -z "${lfs_root:-}" || -n "${extra:-}" ]]; then
    echo "frankengit-backup: malformed catalog row: $line" >&2
    exit 1
  fi

  repo_count=$((repo_count + 1))
  idx="$(printf '%04d' "$repo_count")"
  lfs_configured="false"
  if [[ "$lfs_root" != "-" ]]; then
    lfs_configured="true"
  fi
  wf_configured="false"
  if [[ -n "$WORKFLOW_ARTIFACT_ROOT" ]]; then
    wf_configured="true"
  fi

  archive_rel="repo-${tenant}-${repo}.fgsrc"
  lfs_rel="repo-${tenant}-${repo}.fglf"
  custody_rel="custody-${tenant}-${repo}"

  cat > "${state_dir}/repo-${idx}.spec" <<EOF
route=${route}
root=${root}
tenant=${tenant}
repository=${repo}
incarnation=${incarnation}
lfs_root=${lfs_root}
lfs_configured=${lfs_configured}
workflow_artifacts_configured=${wf_configured}
archive_rel=${archive_rel}
lfs_rel=${lfs_rel}
custody_rel=${custody_rel}
EOF

  # 1. Read-only store inventory -> object format + derived export limits.
  inv_json="${state_dir}/repo-${idx}.inventory.json"
  inv_err="${state_dir}/repo-${idx}.inventory.err"
  if ! "$FG_BIN" backup inventory "$root" "$tenant" "$repo" --trusted-local > "$inv_json" 2> "$inv_err"; then
    err_msg="$(tr '\n' ' ' < "$inv_err" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    echo "frankengit-backup: inventory failed for ${route}: ${err_msg}" >&2
    printf 'inventory\t%s\n' "${err_msg:-inventory failed}" >> "${state_dir}/repo-${idx}.omitted"
    continue
  fi

  fields_line="$("$FG_BIN" backup installation-read-fields "$inv_json" \
    object_format \
    derived_max_archive_bytes \
    derived_max_blob_bytes \
    derived_max_objects \
    exceeds_documented_maximum)"
  IFS=$'\t' read -r obj_format max_archive_bytes max_blob_bytes max_objects exceeds_max <<< "$fields_line"

  if [[ "$exceeds_max" == "true" ]]; then
    err_msg="repository inventory exceeds documented backup export maximums"
    echo "frankengit-backup: ${route}: ${err_msg}" >&2
    printf 'export\t%s\n' "$err_msg" >> "${state_dir}/repo-${idx}.omitted"
    continue
  fi

  # 2. Repository export FIRST (including paired LFS custody when configured).
  out_file="${staging_dir}/${archive_rel}"
  export_json="${state_dir}/repo-${idx}.export.json"
  export_err="${state_dir}/repo-${idx}.export.err"
  export_cmd=(
    "$FG_BIN" backup export "$root" "$out_file" "$tenant" "$repo"
    --trusted-local
    --object-format "$obj_format"
    --max-archive-bytes "$max_archive_bytes"
    --max-blob-bytes "$max_blob_bytes"
    --max-objects "$max_objects"
    --timeout-secs "$BACKUP_TIMEOUT_SECS"
  )
  if [[ "$lfs_configured" == "true" ]]; then
    export_cmd+=(--lfs-root "$lfs_root" --lfs-output "${staging_dir}/${lfs_rel}")
  fi

  if ! "${export_cmd[@]}" > "$export_json" 2> "$export_err"; then
    err_msg="$(tr '\n' ' ' < "$export_err" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    echo "frankengit-backup: repository export failed for ${route}: ${err_msg}" >&2
    printf 'repository_export\t%s\n' "${err_msg:-repository export failed}" >> "${state_dir}/repo-${idx}.omitted"
    continue
  fi

  archive_sha="$(sha256sum "$out_file" | awk '{print $1}')"
  archive_bytes="$(stat -c%s "$out_file")"
  exp_fields="$("$FG_BIN" backup installation-read-fields "$export_json" sha256 head_generation objects)"
  IFS=$'\t' read -r exp_sha exp_head_gen exp_objects <<< "$exp_fields"
  if [[ "$exp_sha" != "$archive_sha" ]]; then
    err_msg="exported archive checksum mismatch (receipt=${exp_sha}, disk=${archive_sha})"
    echo "frankengit-backup: ${route}: ${err_msg}" >&2
    printf 'repository_export\t%s\n' "$err_msg" >> "${state_dir}/repo-${idx}.omitted"
    continue
  fi

  cat >> "${state_dir}/repo-${idx}.spec" <<EOF
object_format=${obj_format}
derived_max_archive_bytes=${max_archive_bytes}
derived_max_blob_bytes=${max_blob_bytes}
derived_max_objects=${max_objects}
archive_sha256=${archive_sha}
archive_bytes=${archive_bytes}
head_generation=${exp_head_gen}
objects=${exp_objects}
EOF

  # 3. Custody & workflow-artifact export SECOND, verified against the captured archive head.
  custody_out="${staging_dir}/${custody_rel}"
  custody_json="${state_dir}/repo-${idx}.custody.json"
  custody_err="${state_dir}/repo-${idx}.custody.err"
  custody_cmd=(
    "$FG_BIN" backup export-custody "$root" "$out_file" "$custody_out"
    --trusted-local
    --expected-archive-sha256 "$archive_sha"
    --max-archive-bytes "$max_archive_bytes"
    --max-blob-bytes "$max_blob_bytes"
    --max-objects "$max_objects"
    --timeout-secs "$BACKUP_TIMEOUT_SECS"
  )
  if [[ "$wf_configured" == "true" ]]; then
    custody_cmd+=(--workflow-artifact-root "$WORKFLOW_ARTIFACT_ROOT")
  fi

  if ! "${custody_cmd[@]}" > "$custody_json" 2> "$custody_err"; then
    err_msg="$(tr '\n' ' ' < "$custody_err" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    echo "frankengit-backup: custody export failed for ${route}: ${err_msg}" >&2
    printf 'custody_payloads\t%s\n' "${err_msg:-custody export failed}" >> "${state_dir}/repo-${idx}.omitted"
    continue
  fi
done < "$CATALOG_FILE"

if (( repo_count == 0 )); then
  echo "frankengit-backup: catalog declared zero repositories" >&2
  exit 1
fi

# 4. Capture whole-installation metadata (excluded from single-repo `fg backup export`).
meta_archive="${staging_dir}/installation-metadata.tar.gz"
tar -czf "$meta_archive" -C "$(dirname "$CONFIG_DIR")" "$(basename "$CONFIG_DIR")"
chmod 0600 "$meta_archive"
meta_sha="$(sha256sum "$meta_archive" | awk '{print $1}')"
meta_bytes="$(stat -c%s "$meta_archive")"

acct_archive_rel=""
acct_sha=""
if [[ -n "$ACCOUNT_STATE_DIR" ]]; then
  if [[ -d "$ACCOUNT_STATE_DIR" ]]; then
    acct_archive="${staging_dir}/account-state.tar.gz"
    tar -czf "$acct_archive" -C "$(dirname "$ACCOUNT_STATE_DIR")" "$(basename "$ACCOUNT_STATE_DIR")"
    chmod 0600 "$acct_archive"
    acct_sha="$(sha256sum "$acct_archive" | awk '{print $1}')"
    acct_archive_rel="account-state.tar.gz"
  else
    echo "frankengit-backup: configured FG_ACCOUNT_STATE_DIR missing at $ACCOUNT_STATE_DIR" >&2
    printf 'account_state\tconfigured FG_ACCOUNT_STATE_DIR missing at %s\n' "$ACCOUNT_STATE_DIR" >> "${state_dir}/global.omitted"
  fi
fi

ssh_archive_rel=""
ssh_sha=""
if [[ -n "$SSH_HOST_KEY_DIR" ]]; then
  if [[ -d "$SSH_HOST_KEY_DIR" ]]; then
    ssh_archive="${staging_dir}/ssh-host-keys.tar.gz"
    tar -czf "$ssh_archive" -C "$(dirname "$SSH_HOST_KEY_DIR")" "$(basename "$SSH_HOST_KEY_DIR")"
    chmod 0600 "$ssh_archive"
    ssh_sha="$(sha256sum "$ssh_archive" | awk '{print $1}')"
    ssh_archive_rel="ssh-host-keys.tar.gz"
  else
    echo "frankengit-backup: configured FG_SSH_HOST_KEY_DIR missing at $SSH_HOST_KEY_DIR" >&2
    printf 'ssh_host_keys\tconfigured FG_SSH_HOST_KEY_DIR missing at %s\n' "$SSH_HOST_KEY_DIR" >> "${state_dir}/global.omitted"
  fi
fi

cat > "${state_dir}/metadata.meta" <<EOF
metadata_archive=${run_dir}/installation-metadata.tar.gz
metadata_sha256=${meta_sha}
metadata_bytes=${meta_bytes}
account_state_archive=${acct_archive_rel:+${run_dir}/${acct_archive_rel}}
account_state_sha256=${acct_sha}
ssh_host_keys_archive=${ssh_archive_rel:+${run_dir}/${ssh_archive_rel}}
ssh_host_keys_sha256=${ssh_sha}
EOF

# Promote staged run directory before restore drill and receipt publication.
# Any earlier interruption leaves prior runs and `latest-receipt.json` untouched.
mv "$staging_dir" "$run_dir"
promoted=1

# 5. Proof by restoring: restore one repository archive in rotation into a private
#    scratch directory, verify head/object count/custody, and remove ONLY that scratch.
drill_plan="${state_dir}/drill-plan.tsv"
drill_result="${state_dir}/drill-result.meta"
if "$FG_BIN" backup installation-plan-drill \
  --previous-receipt "$RECEIPT_FILE" \
  --repos-dir "$state_dir" \
  --run-dir "$run_dir" \
  --max-unproven-days "$RESTORE_DRILL_MAX_UNPROVEN_DAYS" > "$drill_plan" 2> "${state_dir}/drill-plan.err"; then
  if [[ -s "$drill_plan" ]]; then
    IFS=$'\t' read -r \
      drill_route \
      drill_tenant \
      drill_repo \
      drill_format \
      drill_archive \
      drill_sha \
      drill_bytes \
      drill_head_gen \
      drill_objects \
      drill_max_archive \
      drill_max_blob \
      drill_max_objects \
      drill_lfs_path \
      drill_lfs_sha \
      drill_custody_dir \
      drill_custody_sha \
      drill_wf_configured < "$drill_plan"

    mkdir -p "$RESTORE_DRILL_SCRATCH_ROOT"
    chmod 0700 "$RESTORE_DRILL_SCRATCH_ROOT"
    avail_bytes="$(df -PB1 "$RESTORE_DRILL_SCRATCH_ROOT" | awk 'NR==2 {print $4}')"
    if [[ -n "$RESTORE_DRILL_MIN_FREE_BYTES" ]]; then
      needed_bytes="$RESTORE_DRILL_MIN_FREE_BYTES"
    else
      needed_bytes=$(( drill_bytes * 3 + 67108864 ))
    fi

    if (( avail_bytes < needed_bytes )); then
      skip_msg="insufficient scratch space for restore drill (${avail_bytes} bytes free < ${needed_bytes} bytes required)"
      echo "frankengit-backup: ${skip_msg}; skipping drill for ${drill_route}" >&2
      cat > "$drill_result" <<EOF
status=skipped_scratch_space
selected_route=${drill_route}
archive_path=${drill_archive}
tested_at_unix=${now_unix}
verified_head_generation=0
verified_objects=0
detail=${skip_msg}
EOF
    else
      drill_scratch="${RESTORE_DRILL_SCRATCH_ROOT}/drill-${run_id}.$$"
      mkdir -p "$drill_scratch"
      chmod 0700 "$drill_scratch"

      drill_ok=1
      drill_detail=""
      verified_head=0
      verified_objs=0

      restore_cmd=(
        "$FG_BIN" backup restore "$drill_archive" "${drill_scratch}/repo"
        --trusted-local
        --expected-sha256 "$drill_sha"
        --destination-instance 999999
        --max-archive-bytes "$drill_max_archive"
        --max-blob-bytes "$drill_max_blob"
        --max-objects "$drill_max_objects"
        --timeout-secs "$BACKUP_TIMEOUT_SECS"
      )
      if [[ "$drill_lfs_path" != "-" && "$drill_lfs_sha" != "-" ]]; then
        restore_cmd+=(--lfs-archive "$drill_lfs_path" --expected-lfs-sha256 "$drill_lfs_sha")
      fi

      if ! "${restore_cmd[@]}" > "${state_dir}/drill-restore.json" 2> "${state_dir}/drill-restore.err"; then
        drill_ok=0
        drill_detail="$(tr '\n' ' ' < "${state_dir}/drill-restore.err" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        echo "frankengit-backup: restore drill FAILED for ${drill_route} (${drill_archive}): ${drill_detail}" >&2
      fi

      if (( drill_ok == 1 )) && [[ "$drill_custody_dir" != "-" && "$drill_custody_sha" != "-" ]]; then
        rc_cmd=(
          "$FG_BIN" backup restore-custody "${drill_scratch}/repo" "$drill_custody_dir" "$drill_tenant" "$drill_repo"
          --trusted-local
          --expected-manifest-sha256 "$drill_custody_sha"
          --object-format "$drill_format"
        )
        if [[ "$drill_wf_configured" == "true" ]]; then
          mkdir -p "${drill_scratch}/workflow-artifacts"
          chmod 0700 "${drill_scratch}/workflow-artifacts"
          rc_cmd+=(--workflow-artifact-root "${drill_scratch}/workflow-artifacts")
        fi
        if ! "${rc_cmd[@]}" > "${state_dir}/drill-custody.json" 2> "${state_dir}/drill-custody.err"; then
          drill_ok=0
          drill_detail="$(tr '\n' ' ' < "${state_dir}/drill-custody.err" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
          echo "frankengit-backup: restore drill custody FAILED for ${drill_route}: ${drill_detail}" >&2
        fi
      fi

      if (( drill_ok == 1 )); then
        if "$FG_BIN" backup inventory "${drill_scratch}/repo" "$drill_tenant" "$drill_repo" --trusted-local --object-format "$drill_format" > "${state_dir}/drill-inv.json" 2> "${state_dir}/drill-inv.err"; then
          drill_inv_fields="$("$FG_BIN" backup installation-read-fields "${state_dir}/drill-inv.json" head_generation objects)"
          IFS=$'\t' read -r verified_head verified_objs <<< "$drill_inv_fields"
          if [[ "$verified_head" != "$drill_head_gen" || "$verified_objs" != "$drill_objects" ]]; then
            drill_ok=0
            drill_detail="restored snapshot mismatch: expected head_generation=${drill_head_gen} objects=${drill_objects}, observed head_generation=${verified_head} objects=${verified_objs}"
            echo "frankengit-backup: restore drill FAILED for ${drill_route}: ${drill_detail}" >&2
          else
            drill_detail="verified head_generation=${verified_head} objects=${verified_objs}"
          fi
        else
          drill_ok=0
          drill_detail="$(tr '\n' ' ' < "${state_dir}/drill-inv.err" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        fi
      fi

      # Remove ONLY this drill's private scratch directory.
      rm -rf -- "$drill_scratch"
      drill_scratch=""

      if (( drill_ok == 1 )); then
        cat > "$drill_result" <<EOF
status=passed
selected_route=${drill_route}
archive_path=${drill_archive}
tested_at_unix=${now_unix}
verified_head_generation=${verified_head}
verified_objects=${verified_objs}
detail=${drill_detail}
EOF
      else
        cat > "$drill_result" <<EOF
status=failed
selected_route=${drill_route}
archive_path=${drill_archive}
tested_at_unix=${now_unix}
verified_head_generation=0
verified_objects=0
detail=${drill_detail:-restore drill verification failed}
EOF
      fi
    fi
  fi
fi

# 6. Atomically publish schema_version=2 receipt (both complete and incomplete runs).
#    Exits 0 iff complete == true, non-zero otherwise, keeping previous
#    last_complete_created_at_unix visible on incomplete runs.
emit_args=(
  "$FG_BIN" backup installation-emit-receipt
  --output "$RECEIPT_FILE"
  --previous-receipt "$RECEIPT_FILE"
  --run-id "$run_id"
  --created-at "$now_unix"
  --run-dir "$run_dir"
  --repos-dir "$state_dir"
  --metadata-file "${state_dir}/metadata.meta"
  --max-unproven-days "$RESTORE_DRILL_MAX_UNPROVEN_DAYS"
)
if [[ -f "$drill_result" ]]; then
  emit_args+=(--drill-file "$drill_result")
fi
"${emit_args[@]}"
