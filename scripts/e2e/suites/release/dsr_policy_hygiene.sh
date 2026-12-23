#!/usr/bin/env bash
# e2e: real-binary fgit-registry-check suite for DSR/RCH/toolchain workflow
# policy enforcement (crz.1).
# Dedicated required suite for single-node manifest row
# `suites-release-dsr_policy_hygiene` (frankengit-ociy).
set -euo pipefail

DWP_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DWP_REPO=$(cd "$DWP_DIR/../../../.." && pwd)
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$DWP_REPO/scripts/e2e/lib.sh}"

fge_init release-dsr-policy-hygiene
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-fg035-dsr-release-crz.1
fge_context checker fgit-registry-check
fge_context evidence_class e2e_binary_checker_policy
fge_context non_claim 'Verifies the built fgit-registry-check binary against isolated planted copies of the live repository tree for DSR/RCH/toolchain workflow policy hygiene; does not exercise remote GitHub Actions.'

fge_phase setup
DWP_WORK=$(fge_tempdir release-dsr-policy-hygiene)

dwp_resolve_checker() {
  local target_dir="${CARGO_TARGET_DIR}"
  local fg_dir=""
  if [[ -n "${FG_BIN:-}" ]]; then
    fg_dir=$(dirname "$FG_BIN")
  fi
  local candidate
  for candidate in \
    "${FGIT_REGISTRY_CHECK_BIN:-}" \
    "${fg_dir:+$fg_dir/fgit-registry-check}" \
    "$target_dir/x86_64-unknown-linux-gnu/release/fgit-registry-check" \
    "$target_dir/x86_64-unknown-linux-gnu/debug/fgit-registry-check" \
    "$target_dir/release/fgit-registry-check" \
    "$target_dir/debug/fgit-registry-check"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      printf '%s' "$candidate"
      return 0
    fi
  done
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$DWP_WORK/target}"
  cargo build --quiet --locked \
    --manifest-path "$DWP_REPO/tools/registry-check/Cargo.toml" \
    --bin fgit-registry-check
  printf '%s' "$CARGO_TARGET_DIR/debug/fgit-registry-check"
}

DWP_CHECKER=$(dwp_resolve_checker)
fge_assert_cmd CHK-POL-019 'fgit-registry-check binary is executable' test -x "$DWP_CHECKER"
fge_context checker_sha256 "$(fge_digest_file "$DWP_CHECKER")"

dwp_copy_tree() {
  local name=$1
  local root="$DWP_WORK/$name"
  mkdir -p "$root/tools" "$root/.github" "$root/web"
  local file
  for file in \
    Cargo.toml \
    Cargo.lock \
    constellation.lock \
    rust-toolchain.toml \
    LICENSE \
    README.md \
    AGENTS.md \
    ARCHITECTURE.md \
    CONTRIBUTING.md \
    SECURITY.md \
    SECURITY_THREAT_MODEL.md \
    VERIFY_SPEC.md \
    COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md; do
    if [[ -f "$DWP_REPO/$file" ]]; then
      cp "$DWP_REPO/$file" "$root/$file"
    fi
  done
  for file in worker.js README.md; do
    if [[ -f "$DWP_REPO/web/$file" ]]; then
      cp "$DWP_REPO/web/$file" "$root/web/$file"
    fi
  done
  local web_dir
  for web_dir in src scripts sdk static engine react-reference; do
    if [[ -d "$DWP_REPO/web/$web_dir" ]]; then
      cp -al "$DWP_REPO/web/$web_dir" "$root/web/" 2>/dev/null || cp -a "$DWP_REPO/web/$web_dir" "$root/web/"
    fi
  done
  local dir
  for dir in crates registries docs ops scripts proofs tests; do
    if [[ -d "$DWP_REPO/$dir" ]]; then
      # Copy into the parent in both branches: across filesystems cp -al
      # creates "$root/$dir" before failing (EXDEV), and a fallback aimed at
      # "$root/$dir" would then nest the tree as "$root/$dir/$dir".
      cp -al "$DWP_REPO/$dir" "$root/" 2>/dev/null || cp -a "$DWP_REPO/$dir" "$root/"
    fi
  done
  cp -al "$DWP_REPO/tools/registry-check" "$root/tools/" 2>/dev/null \
    || cp -a "$DWP_REPO/tools/registry-check" "$root/tools/"
  if [[ -d "$DWP_REPO/.github/ISSUE_TEMPLATE" ]]; then
    cp -a "$DWP_REPO/.github/ISSUE_TEMPLATE" "$root/.github/ISSUE_TEMPLATE"
  fi
  if [[ -d "$DWP_REPO/.github/workflows" ]]; then
    cp -a "$DWP_REPO/.github/workflows" "$root/.github/workflows"
  else
    mkdir -p "$root/.github/workflows"
  fi
  printf '%s' "$root"
}

dwp_run() {
  local fixture=$1 case_name=$2 subcommand=$3
  fge_field fixture "$case_name"
  fge_field subcommand "$subcommand"
  fge_capture "checker-$case_name" \
    "$DWP_CHECKER" "$subcommand" --root "$fixture" || true
  DWP_EXIT=$FGE_LAST_EXIT
  DWP_OUTPUT=$(<"$FGE_LAST_STDERR_FILE")
  DWP_OUTPUT+=$'\n'
  DWP_OUTPUT+=$(<"$FGE_LAST_STDOUT_FILE")
}

fge_phase action

wf_clean=$(dwp_copy_tree workflow-clean)
cat >"$wf_clean/.github/workflows/planted-clean-twin.yml" <<'EOF'
name: Clean local adapter twin
on:
  workflow_dispatch:
jobs:
  clean:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: rustc -Vv
      - run: ./scripts/verify.sh docs
EOF
dwp_run "$wf_clean" workflow-clean docs
wf_clean_exit=$DWP_EXIT
wf_clean_output=$DWP_OUTPUT

# (d) Prohibited RCH_CARGO_WRAPPER_BYPASS.
wf_rch=$(dwp_copy_tree workflow-rch-bypass)
cat >"$wf_rch/.github/workflows/planted-rch-bypass.yml" <<'EOF'
name: Planted RCH bypass
on:
  workflow_dispatch:
jobs:
  bad:
    runs-on: ubuntu-latest
    env:
      RCH_CARGO_WRAPPER_BYPASS: '1'
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: ./scripts/verify.sh docs
EOF
dwp_run "$wf_rch" workflow-rch-bypass docs
wf_rch_exit=$DWP_EXIT
wf_rch_output=$DWP_OUTPUT

# (e) Prohibited hosted GitHub Actions services (actions/cache and actions/upload-artifact).
wf_hosted=$(dwp_copy_tree workflow-hosted-services)
cat >"$wf_hosted/.github/workflows/planted-hosted-services.yml" <<'EOF'
name: Planted hosted Actions services
on:
  workflow_dispatch:
jobs:
  bad:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: actions/cache/restore@5a3ec84eff668545956fd18022155c47e93e2684
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
      - run: ./scripts/verify.sh docs
EOF
dwp_run "$wf_hosted" workflow-hosted-services docs
wf_hosted_exit=$DWP_EXIT
wf_hosted_output=$DWP_OUTPUT

# (f) Hardcoded `rustup toolchain install`.
DWP_PINNED_TC="$(sed -n 's/^channel *= *"\(nightly-20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]\)".*/\1/p' "$DWP_REPO/rust-toolchain.toml" | head -n 1)"
wf_rustup=$(dwp_copy_tree workflow-hardcoded-rustup)
cat >"$wf_rustup/.github/workflows/planted-rustup.yml" <<EOF
name: Planted hardcoded rustup
on:
  workflow_dispatch:
jobs:
  bad:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: rustup toolchain install ${DWP_PINNED_TC} --profile minimal
      - run: ./scripts/verify.sh docs
EOF
dwp_run "$wf_rustup" workflow-hardcoded-rustup docs
wf_rustup_exit=$DWP_EXIT
wf_rustup_output=$DWP_OUTPUT

fge_phase assert

fge_assert_eq CHK-POL-020 0 "$wf_clean_exit" \
  'clean workflow twin passes docs check'
fge_assert_contains CHK-POL-021 "$wf_clean_output" \
  'FrankenGit constitutional verification passed' \
  'clean workflow twin emits pass summary'

fge_assert_ne CHK-POL-022 0 "$wf_rch_exit" \
  'workflow setting RCH_CARGO_WRAPPER_BYPASS exits non-zero'
fge_assert_contains CHK-POL-023 "$wf_rch_output" \
  'prohibited RCH_CARGO_WRAPPER_BYPASS' \
  'workflow RCH bypass violation is named'

fge_assert_ne CHK-POL-024 0 "$wf_hosted_exit" \
  'workflow using hosted Actions cache/upload-artifact exits non-zero'
fge_assert_contains CHK-POL-025 "$wf_hosted_output" \
  'prohibited hosted GitHub Actions service `actions/cache/restore@' \
  'workflow hosted cache violation is named'
fge_assert_contains CHK-POL-026 "$wf_hosted_output" \
  'prohibited hosted GitHub Actions service `actions/upload-artifact@' \
  'workflow hosted upload-artifact violation is named'

fge_assert_ne CHK-POL-027 0 "$wf_rustup_exit" \
  'workflow hardcoding rustup toolchain install exits non-zero'
fge_assert_contains CHK-POL-028 "$wf_rustup_output" \
  'hardcodes `rustup toolchain install`' \
  'workflow hardcoded rustup violation is named'

fge_phase teardown
