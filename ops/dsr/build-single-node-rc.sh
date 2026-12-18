#!/usr/bin/env bash
# Repository-owned DSR single-node release-candidate builder and signer
# (`frankengit-epic-zy8q.57`).
#
# Builds Linux x86_64 and/or aarch64 `fg` release-candidate artifacts (trying
# musl static linkage first under the pinned toolchain in `rust-toolchain.toml`,
# falling back to glibc and recording the exact minimum GLIBC symbol version
# from `readelf`/`objdump`), generates `SHA256SUMS` + `release-candidate.json`,
# and signs the complete asset set through the ONE canonical `fgit-release`
# boundary (`fg release rc-manifest sign --key-file <FGIT_RELEASE_KEY_V1>`).
#
# Never invokes GitHub Actions.
set -euo pipefail
umask 0022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

OUTPUT_DIR=""
KEY_FILE=""
TARGETS_CSV="linux/amd64"
PREBUILT_FG=""
HOST_FG=""
SOURCE_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo "0000000000000000000000000000000000000000")"
TOOLCHAIN_PIN="$(awk -F'"' '/^[[:space:]]*channel[[:space:]]*=/ {print $2; exit}' "${REPO_ROOT}/rust-toolchain.toml" 2>/dev/null || true)"
if [[ ! "$TOOLCHAIN_PIN" =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  echo "build-single-node-rc: rust-toolchain.toml must pin a dated nightly-YYYY-MM-DD channel (got '${TOOLCHAIN_PIN}')" >&2
  exit 2
fi

usage() {
  cat <<'EOF'
usage: ops/dsr/build-single-node-rc.sh --output-dir <dir> --key-file <FGIT_RELEASE_KEY_V1>
         [--targets linux/amd64[,linux/arm64]]
         [--prebuilt-fg <path-to-fg>] [--host-fg <path-to-signing-fg>]
         [--source-commit <40|64hex>]
EOF
}

while (( $# > 0 )); do
  case "$1" in
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --key-file) KEY_FILE="$2"; shift 2 ;;
    --targets) TARGETS_CSV="$2"; shift 2 ;;
    --prebuilt-fg) PREBUILT_FG="$2"; shift 2 ;;
    --host-fg) HOST_FG="$2"; shift 2 ;;
    --source-commit) SOURCE_COMMIT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$OUTPUT_DIR" || -z "$KEY_FILE" ]]; then
  usage >&2
  exit 2
fi
if [[ ! -f "$KEY_FILE" ]]; then
  echo "build-single-node-rc: missing release key file: $KEY_FILE" >&2
  exit 2
fi

mkdir -p "$OUTPUT_DIR"

detect_linkage_and_glibc() {
  local bin="$1"
  local linkage="static-musl"
  local min_glibc="none"
  if command -v readelf >/dev/null 2>&1; then
    if readelf -l "$bin" 2>/dev/null | grep -q "INTERP"; then
      linkage="dynamic-glibc"
      local max_ver=""
      max_ver="$(readelf -V "$bin" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sort -V | tail -n 1 || true)"
      if [[ -n "$max_ver" ]]; then
        min_glibc="${max_ver#GLIBC_}"
      else
        min_glibc="unknown"
      fi
    fi
  elif command -v ldd >/dev/null 2>&1; then
    if ! ldd "$bin" 2>&1 | grep -qiE "not a dynamic executable|statically linked"; then
      linkage="dynamic-glibc"
      min_glibc="unknown"
    fi
  fi
  printf '%s %s\n' "$linkage" "$min_glibc"
}

build_target_binary() {
  local target_alias="$1"
  local out_path="$2"
  local preferred="" fallback=""
  case "$target_alias" in
    linux/amd64)
      preferred="x86_64-unknown-linux-musl"
      fallback="x86_64-unknown-linux-gnu"
      ;;
    linux/arm64)
      preferred="aarch64-unknown-linux-musl"
      fallback="aarch64-unknown-linux-gnu"
      ;;
    *)
      echo "build-single-node-rc: unsupported target alias: $target_alias" >&2
      exit 2
      ;;
  esac

  if [[ -n "$PREBUILT_FG" ]]; then
    cp "$PREBUILT_FG" "$out_path"
    chmod 0755 "$out_path"
    local detected_linkage _detected_glibc
    read -r detected_linkage _detected_glibc < <(detect_linkage_and_glibc "$out_path")
    if [[ "$detected_linkage" == "static-musl" ]]; then
      printf '%s\n' "$preferred"
    else
      printf '%s\n' "$fallback"
    fi
    return 0
  fi

  local cargo_target_dir="${CARGO_TARGET_DIR:-/data/frankengit-targets/dsr-single-node-rc}"
  local musl_log="${TMPDIR:-/tmp}/fg-rc-musl-${target_alias//\//-}-$$.log"
  if CARGO_TARGET_DIR="$cargo_target_dir" cargo build --release --locked --target "$preferred" -p fgit-cli --bin fg >"$musl_log" 2>&1; then
    cp "${cargo_target_dir}/${preferred}/release/fg" "$out_path"
    chmod 0755 "$out_path"
    printf '%s\n' "$preferred"
    return 0
  fi
  echo "build-single-node-rc: musl target ${preferred} unavailable under ${TOOLCHAIN_PIN} (full log: ${musl_log}); building ${fallback}" >&2
  tail -n 20 "$musl_log" >&2 || true
  CARGO_TARGET_DIR="$cargo_target_dir" cargo build --release --locked --target "$fallback" -p fgit-cli --bin fg
  cp "${cargo_target_dir}/${fallback}/release/fg" "$out_path"
  chmod 0755 "$out_path"
  printf '%s\n' "$fallback"
}

# Stage packaging files alongside the binary so the signed manifest covers the
# complete release-candidate asset set.
pkg_dir="${OUTPUT_DIR}/packaging"
mkdir -p "$pkg_dir"
for f in \
  frankengit-http.service \
  frankengit-http-stop.sh \
  frankengit-backup.service \
  frankengit-backup.timer \
  frankengit-backup.sh \
  installation.conf.example \
  frankengit.env.example \
  repositories.table.example
do
  cp "${REPO_ROOT}/ops/packaging/single-node/${f}" "${pkg_dir}/${f}"
done

asset_args=()
target_records_json=""
first_built_fg=""

IFS=',' read -r -a targets <<< "$TARGETS_CSV"
for target_alias in "${targets[@]}"; do
  safe_name="${target_alias//\//-}"
  bin_rel="fg-${safe_name}"
  bin_abs="${OUTPUT_DIR}/${bin_rel}"
  rust_triple="$(build_target_binary "$target_alias" "$bin_abs")"
  if [[ -z "$first_built_fg" ]]; then
    first_built_fg="$bin_abs"
  fi
  read -r linkage min_glibc < <(detect_linkage_and_glibc "$bin_abs")
  bin_sha="$(sha256sum "$bin_abs" | awk '{print $1}')"
  bin_size="$(stat -c%s "$bin_abs")"

  asset_args+=("--asset" "${bin_rel}=${bin_abs}")
  entry="{\"target\":\"${target_alias}\",\"rust_triple\":\"${rust_triple}\",\"asset\":\"${bin_rel}\",\"sha256\":\"${bin_sha}\",\"bytes\":${bin_size},\"linkage\":\"${linkage}\",\"min_glibc\":\"${min_glibc}\"}"
  if [[ -n "$target_records_json" ]]; then
    target_records_json="${target_records_json},${entry}"
  else
    target_records_json="${entry}"
  fi
done

for f in \
  frankengit-http.service \
  frankengit-http-stop.sh \
  frankengit-backup.service \
  frankengit-backup.timer \
  frankengit-backup.sh \
  installation.conf.example \
  frankengit.env.example \
  repositories.table.example
do
  asset_args+=("--asset" "packaging/${f}=${pkg_dir}/${f}")
done

# Write explicit release-candidate metadata (marked release_candidate_test_key).
rc_meta="${OUTPUT_DIR}/release-candidate.json"
cat > "$rc_meta" <<EOF
{
  "type": "frankengit_single_node_rc",
  "schema_version": 1,
  "release_channel": "release_candidate_test_key",
  "signed_with_test_release_key": true,
  "license": "LicenseRef-MIT-OpenAI-Anthropic-Rider",
  "osi_approved_open_source": false,
  "source_commit": "${SOURCE_COMMIT}",
  "toolchain_pin": "${TOOLCHAIN_PIN}",
  "profile": "single-node-single-tenant",
  "non_claims": [
    "distributed_multi_region_operation_fg036b",
    "networked_atp_git_x2mv_4_88",
    "git_lfs_transfer_fg053",
    "hostile_untrusted_runners_fg071",
    "native_tls_client"
  ],
  "targets": [${target_records_json}]
}
EOF
asset_args+=("--asset" "release-candidate.json=${rc_meta}")

# Write deterministic SHA256SUMS across all assets before signing.
sums_file="${OUTPUT_DIR}/SHA256SUMS"
(
  cd "$OUTPUT_DIR"
  find . -maxdepth 2 -type f ! -name 'SHA256SUMS' ! -name 'manifest.signed' ! -name 'release-key.pub' | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum
) > "$sums_file"
asset_args+=("--asset" "SHA256SUMS=${sums_file}")

SIGNING_FG="${HOST_FG:-${PREBUILT_FG:-${first_built_fg}}}"
if [[ ! -x "$SIGNING_FG" ]]; then
  echo "build-single-node-rc: signing fg binary not executable: $SIGNING_FG" >&2
  exit 1
fi

"$SIGNING_FG" release rc-manifest sign \
  --key-file "$KEY_FILE" \
  --source-commit "$SOURCE_COMMIT" \
  --target "$TARGETS_CSV" \
  --toolchain "$TOOLCHAIN_PIN" \
  --output "${OUTPUT_DIR}/manifest.signed" \
  --pubkey-output "${OUTPUT_DIR}/release-key.pub" \
  "${asset_args[@]}"
