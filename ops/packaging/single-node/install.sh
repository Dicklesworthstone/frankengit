#!/usr/bin/env bash
# Verified FrankenGit single-node installer (`frankengit-release-publish-and-install-4x9ar`).
#
# Invariants:
# 1. Stages everything inside a private temporary directory and verifies the
#    Ed25519 SignedReleaseManifest + SHA-256 checksums of EVERY declared asset
#    BEFORE writing a single byte to the target install prefix.
# 2. Refuses any rehearsal (`NOT-A-RELEASE`) build unless the caller explicitly
#    passes `--allow-rehearsal <exact-binary-asset-name>`.
# 3. Refuses tampered bytes, missing assets, undeclared extra assets, or wrong
#    verifying keys without touching the target install prefix.
# 4. Pure shell + verified `fg` binary; never invokes GitHub Actions.
set -euo pipefail
umask 0022

SOURCE_DIR=""
PUBKEY_FILE=""
PREFIX="/usr/local"
ALLOW_REHEARSAL=""
MANIFEST_NAME="manifest.signed"
VERIFIER_FG=""

usage() {
  cat <<'EOF'
usage: ops/packaging/single-node/install.sh \
  --source-dir <published-bundle-dir> \
  --pubkey-file <release-key.pub> \
  [--prefix </usr/local>] \
  [--manifest-name manifest.signed] \
  [--verifier-fg <path-to-verifier-fg>] \
  [--allow-rehearsal <exact-rehearsal-binary-name>]

Verifies signature and SHA-256 digests of every published asset inside a temporary
staging directory before writing any file into --prefix/bin.
Refuses rehearsal ("NOT-A-RELEASE") builds unless requested explicitly by name.
EOF
}

while (( $# > 0 )); do
  case "$1" in
    --source-dir) SOURCE_DIR="$2"; shift 2 ;;
    --pubkey-file) PUBKEY_FILE="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --manifest-name) MANIFEST_NAME="$2"; shift 2 ;;
    --verifier-fg) VERIFIER_FG="$2"; shift 2 ;;
    --allow-rehearsal) ALLOW_REHEARSAL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$SOURCE_DIR" || -z "$PUBKEY_FILE" ]]; then
  usage >&2
  exit 2
fi
if [[ ! -d "$SOURCE_DIR" ]]; then
  echo "install.sh: refused: source bundle directory does not exist: $SOURCE_DIR" >&2
  exit 3
fi
if [[ ! -f "$PUBKEY_FILE" ]]; then
  echo "install.sh: refused: verifying key file does not exist: $PUBKEY_FILE" >&2
  exit 3
fi
if [[ ! -f "${SOURCE_DIR}/${MANIFEST_NAME}" ]]; then
  echo "install.sh: refused: signed manifest ${MANIFEST_NAME} is absent in ${SOURCE_DIR}" >&2
  exit 3
fi

ARCH="$(uname -m)"
if [[ "$ARCH" != "x86_64" ]]; then
  echo "install.sh: refused: target architecture ${ARCH} is not yet available (first release supports x86_64-unknown-linux-gnu only; see docs/RELEASE_TARGETS.md)" >&2
  exit 3
fi

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fg-install-stage.XXXXXX")"
cleanup() {
  rm -rf "$STAGE_DIR"
}
trap cleanup EXIT

# Copy the entire bundle into private staging BEFORE inspecting or executing.
cp -R "${SOURCE_DIR}/." "${STAGE_DIR}/"

# Locate the binary asset inside the staged bundle (must be unique).
mapfile -t BINARY_CANDIDATES < <(
  cd "$STAGE_DIR" && find . -maxdepth 1 -type f \( -name 'fg-*linux*' -o -name 'fg' \) | sed 's|^\./||' | sort
)
if [[ "${#BINARY_CANDIDATES[@]}" -ne 1 ]]; then
  echo "install.sh: refused: expected exactly one primary fg binary asset in bundle, found ${#BINARY_CANDIDATES[@]}" >&2
  exit 3
fi
BINARY_ASSET="${BINARY_CANDIDATES[0]}"

# Enforce rehearsal opt-in rule BEFORE executing or installing anything.
IS_REHEARSAL=0
if [[ "$BINARY_ASSET" == *"NOT-A-RELEASE"* ]]; then
  IS_REHEARSAL=1
fi
if [[ -f "${STAGE_DIR}/release-candidate.json" ]] && grep -q '"not_a_release"[[:space:]]*:[[:space:]]*true' "${STAGE_DIR}/release-candidate.json"; then
  IS_REHEARSAL=1
fi
if [[ -f "${STAGE_DIR}/provenance.slsa.json" ]] && grep -q '"not_a_release"[[:space:]]*:[[:space:]]*true' "${STAGE_DIR}/provenance.slsa.json"; then
  IS_REHEARSAL=1
fi

if [[ "$IS_REHEARSAL" -eq 1 ]]; then
  if [[ -z "$ALLOW_REHEARSAL" ]]; then
    echo "install.sh: refused: ${BINARY_ASSET} is a rehearsal (NOT A RELEASE) build; pass --allow-rehearsal ${BINARY_ASSET} to install it explicitly" >&2
    exit 3
  fi
  if [[ "$ALLOW_REHEARSAL" != "$BINARY_ASSET" ]]; then
    echo "install.sh: refused: --allow-rehearsal ${ALLOW_REHEARSAL} does not match bundle binary ${BINARY_ASSET}" >&2
    exit 3
  fi
fi

# Verify SHA256SUMS if present before invoking any binary.
if [[ -f "${STAGE_DIR}/SHA256SUMS" ]]; then
  (cd "$STAGE_DIR" && sha256sum -c SHA256SUMS >/dev/null) || {
    echo "install.sh: refused: SHA256SUMS verification failed; target prefix untouched" >&2
    exit 3
  }
fi

# Enumerate EVERY file in the staged bundle (excluding the manifest root itself)
# so extra undeclared files are caught by `fg release rc-manifest verify`.
asset_args=()
while IFS= read -r rel; do
  [[ "$rel" == "$MANIFEST_NAME" ]] && continue
  asset_args+=("--asset" "${rel}=${STAGE_DIR}/${rel}")
done < <(cd "$STAGE_DIR" && find . -type f | sed 's|^\./||' | sort)

if [[ "${#asset_args[@]}" -eq 0 ]]; then
  echo "install.sh: refused: bundle contains zero assets" >&2
  exit 3
fi

# Use explicit verifier binary when supplied (avoids executing unverified bytes
# when bootstrapping from an already-trusted fg), otherwise verify with the
# staged binary after SHA256SUMS succeeded.
VERIFY_BIN="${VERIFIER_FG:-${STAGE_DIR}/${BINARY_ASSET}}"
chmod 0755 "${STAGE_DIR}/${BINARY_ASSET}"

"$VERIFY_BIN" release rc-manifest verify \
  --manifest "${STAGE_DIR}/${MANIFEST_NAME}" \
  --pubkey-file "$PUBKEY_FILE" \
  "${asset_args[@]}" >/dev/null || {
  echo "install.sh: refused: signed manifest verification failed; target prefix ${PREFIX} untouched" >&2
  exit 3
}

# All cryptographic signatures, digests, and channel rules passed.
# Now install atomically into --prefix/bin and --prefix/share/frankengit/release.
BIN_DIR="${PREFIX}/bin"
META_DIR="${PREFIX}/share/frankengit/release"
mkdir -p "$BIN_DIR" "$META_DIR"

install -m 0755 "${STAGE_DIR}/${BINARY_ASSET}" "${BIN_DIR}/fg.tmp.$$"
mv -f "${BIN_DIR}/fg.tmp.$$" "${BIN_DIR}/fg"
ln -sfn fg "${BIN_DIR}/frankengit"

for helper in frankengit-http-stop.sh frankengit-backup.sh; do
  if [[ -f "${STAGE_DIR}/packaging/${helper}" ]]; then
    install -m 0755 "${STAGE_DIR}/packaging/${helper}" "${BIN_DIR}/${helper}.tmp.$$"
    mv -f "${BIN_DIR}/${helper}.tmp.$$" "${BIN_DIR}/${helper}"
  fi
done

install -m 0644 "${STAGE_DIR}/${MANIFEST_NAME}" "${META_DIR}/manifest.signed"
install -m 0644 "$PUBKEY_FILE" "${META_DIR}/release-key.pub"
for doc in sbom.cdx.json provenance.slsa.json RELEASE_NOTES.md SHA256SUMS; do
  if [[ -f "${STAGE_DIR}/${doc}" ]]; then
    install -m 0644 "${STAGE_DIR}/${doc}" "${META_DIR}/${doc}"
  fi
done

printf '{"type":"frankengit_install_complete","schema_version":1,"binary":"%s/fg","asset":"%s","rehearsal":%s,"verified":true}\n' \
  "$BIN_DIR" "$BINARY_ASSET" "$([[ "$IS_REHEARSAL" -eq 1 ]] && echo true || echo false)"
