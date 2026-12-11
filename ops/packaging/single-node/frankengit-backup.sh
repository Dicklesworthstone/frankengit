#!/usr/bin/env bash
# Single-node whole-installation backup runner for frankengit-backup.service.
#
# Single-repository `fg backup export` captures one repository's canonical
# authority state and admitted Git object closure, and explicitly excludes
# external host keys, routing tables, credentials, and other whole-installation
# metadata (crates/fgit-node/src/source_retrieval/backup/repository/mod.rs:104-108).
#
# Therefore this script backs up BOTH:
#   1. Every repository declared in the HTTP catalog (`FG_REPOSITORIES_FILE`)
#      via `fg backup export --trusted-local` onto the separate backup volume
#      (`FG_BACKUP_DIR`, default `/var/backups/frankengit`), recording each
#      archive's SHA-256 checksum.
#   2. Whole-installation metadata: `/etc/frankengit` (catalog, installation.conf,
#      frankengit.env, credential tables, setup/account state), optional canonical
#      account store (`FG_ACCOUNT_STATE_DIR`), and optional SSH host keys
#      (`FG_SSH_HOST_KEY_DIR`) into a mode-0600 tar.gz bundle with SHA-256.
#   3. Atomically writes `latest-receipt.json` (`FG_BACKUP_RECEIPT_FILE`) with
#      `created_at_unix` so `fg doctor --installation` and `/metrics` report exact
#      backup age.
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

for p in "$CONFIG_DIR" "$CATALOG_FILE" "$BACKUP_DIR" "$RECEIPT_FILE" "$ACCOUNT_STATE_DIR" "$SSH_HOST_KEY_DIR"; do
  if [[ "$p" == *\"* || "$p" == *\\* ]]; then
    echo "frankengit-backup: path contains unsupported JSON escape character: $p" >&2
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
run_dir="${BACKUP_DIR}/runs/${run_ts}"
mkdir -p "$run_dir"
chmod 0700 "$BACKUP_DIR" "${BACKUP_DIR}/runs" "$run_dir"

repo_count=0
repo_entries_json=""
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
  if [[ -z "${lfs_root:-}" || -n "${extra:-}" ]]; then
    echo "frankengit-backup: malformed catalog row: $line" >&2
    exit 1
  fi

  out_file="${run_dir}/repo-${tenant}-${repo}.fgsrc"
  export_out="$("$FG_BIN" backup export "$root" "$out_file" "$tenant" "$repo" --trusted-local)"
  archive_sha="$(sha256sum "$out_file" | awk '{print $1}')"
  archive_bytes="$(stat -c%s "$out_file")"
  repo_count=$((repo_count + 1))

  entry="{\"route\":\"${route}\",\"tenant\":\"${tenant}\",\"repository\":\"${repo}\",\"incarnation\":\"${incarnation}\",\"archive_path\":\"${out_file}\",\"archive_sha256\":\"${archive_sha}\",\"archive_bytes\":${archive_bytes}}"
  if [[ -n "$repo_entries_json" ]]; then
    repo_entries_json="${repo_entries_json},${entry}"
  else
    repo_entries_json="${entry}"
  fi
done < "$CATALOG_FILE"

if (( repo_count == 0 )); then
  echo "frankengit-backup: catalog declared zero repositories" >&2
  exit 1
fi

# Capture whole-installation metadata (excluded from single-repo `fg backup export`).
# Config dir is archived cleanly under its own basename (`frankengit/...`) so
# operators restore `/etc/frankengit` with `tar -xzpf installation-metadata.tar.gz -C /etc`.
meta_archive="${run_dir}/installation-metadata.tar.gz"
tar -czf "$meta_archive" -C "$(dirname "$CONFIG_DIR")" "$(basename "$CONFIG_DIR")"
chmod 0600 "$meta_archive"
meta_sha="$(sha256sum "$meta_archive" | awk '{print $1}')"
meta_bytes="$(stat -c%s "$meta_archive")"

extra_meta_json=""
if [[ -n "$ACCOUNT_STATE_DIR" && -d "$ACCOUNT_STATE_DIR" ]]; then
  acct_archive="${run_dir}/account-state.tar.gz"
  tar -czf "$acct_archive" -C "$(dirname "$ACCOUNT_STATE_DIR")" "$(basename "$ACCOUNT_STATE_DIR")"
  chmod 0600 "$acct_archive"
  acct_sha="$(sha256sum "$acct_archive" | awk '{print $1}')"
  extra_meta_json="${extra_meta_json},\"account_state_archive\":\"${acct_archive}\",\"account_state_sha256\":\"${acct_sha}\""
fi
if [[ -n "$SSH_HOST_KEY_DIR" && -d "$SSH_HOST_KEY_DIR" ]]; then
  ssh_archive="${run_dir}/ssh-host-keys.tar.gz"
  tar -czf "$ssh_archive" -C "$(dirname "$SSH_HOST_KEY_DIR")" "$(basename "$SSH_HOST_KEY_DIR")"
  chmod 0600 "$ssh_archive"
  ssh_sha="$(sha256sum "$ssh_archive" | awk '{print $1}')"
  extra_meta_json="${extra_meta_json},\"ssh_host_keys_archive\":\"${ssh_archive}\",\"ssh_host_keys_sha256\":\"${ssh_sha}\""
fi

# Atomically publish the backup receipt read by `fg doctor --installation` and `/metrics`.
mkdir -p "$(dirname "$RECEIPT_FILE")"
tmp_receipt="${RECEIPT_FILE}.tmp.$$"
cat > "$tmp_receipt" <<EOF
{"type":"single_node_backup_receipt","schema_version":1,"created_at_unix":${now_unix},"run_id":"${run_ts}","backup_dir":"${run_dir}","repositories_count":${repo_count},"repositories":[${repo_entries_json}],"metadata_archive":"${meta_archive}","metadata_sha256":"${meta_sha}","metadata_bytes":${meta_bytes}${extra_meta_json},"single_repo_backup_exclusions_covered":["installation_config","http_catalog","credential_tables","setup_account_state","ssh_host_keys"]}
EOF
chmod 0600 "$tmp_receipt"
mv -f "$tmp_receipt" "$RECEIPT_FILE"

cat "$RECEIPT_FILE"
