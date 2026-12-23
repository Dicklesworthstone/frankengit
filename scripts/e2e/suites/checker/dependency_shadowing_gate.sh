#!/usr/bin/env bash
# e2e: real-binary fgit-registry-check suite for dependency-policy shadowing,
# direct-vs-transitive enforcement, and zero-match allow_by_audit (x2mv.4.83).
# Dedicated required suite for single-node manifest row
# `suites-checker-dependency_shadowing_gate` (frankengit-ociy).
set -euo pipefail

DWP_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DWP_REPO=$(cd "$DWP_DIR/../../../.." && pwd)
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$DWP_REPO/scripts/e2e/lib.sh}"

fge_init checker-dependency-shadowing-gate
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.83
fge_context checker fgit-registry-check
fge_context evidence_class e2e_binary_checker_policy
fge_context non_claim 'Verifies the built fgit-registry-check binary against isolated planted copies of the live repository tree for dependency-policy shadowing, direct-vs-transitive boundaries, and zero-match allow_by_audit; does not exercise crates.io.'

fge_phase setup
DWP_WORK=$(fge_tempdir checker-dependency-shadowing-gate)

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
fge_assert_cmd CHK-POL-001 'fgit-registry-check binary is executable' test -x "$DWP_CHECKER"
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

# Break hardlink before modifying a file inside a copied fixture tree so the
# live repository checkout can never be mutated.
dwp_detach_for_write() {
  local path=$1
  local tmp="${path}.dwp.tmp"
  cp "$path" "$tmp"
  rm -f "$path"
  mv "$tmp" "$path"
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

const_clean=$(dwp_copy_tree const-clean)
dwp_run "$const_clean" const-clean constitution
const_clean_exit=$DWP_EXIT
const_clean_output=$DWP_OUTPUT

# (a) Duplicate active crate_pattern shadowing an existing active row (DEP-001).
const_dup=$(dwp_copy_tree const-duplicate-pattern)
dwp_detach_for_write "$const_dup/registries/dependency_policy.tsv"
printf 'DEP-999\tasupersync\tproduction\tallow_direct_first_party\truntime\tplanted duplicate active shadowing row\texact\tledgered_transitive\tno_ffi\tactive\tdisabled\tdisabled\n' \
  >>"$const_dup/registries/dependency_policy.tsv"
dwp_run "$const_dup" const-duplicate-pattern constitution
const_dup_exit=$DWP_EXIT
const_dup_output=$DWP_OUTPUT

# (b) Direct first-party manifest dependency governed only by an allow_transitive row (DEP-014 `aead`).
const_direct_trans=$(dwp_copy_tree const-direct-transitive)
dwp_detach_for_write "$const_direct_trans/crates/fgit-types/Cargo.toml"
printf '\n[dependencies]\naead = "0.6"\n' >>"$const_direct_trans/crates/fgit-types/Cargo.toml"
dwp_run "$const_direct_trans" const-direct-transitive constitution
const_direct_trans_exit=$DWP_EXIT
const_direct_trans_output=$DWP_OUTPUT

# (c) Active production allow_by_audit row matching zero Cargo.lock packages.
const_phantom=$(dwp_copy_tree const-phantom-allow-by-audit)
dwp_detach_for_write "$const_phantom/registries/dependency_policy.tsv"
printf 'DEP-998\tphantom-unlinked-crate\tproduction\tallow_by_audit\tcrypto\tplanted phantom allow_by_audit placeholder\texact\tledgered\tno_ffi\tactive\tnot_applicable\tnot_applicable\n' \
  >>"$const_phantom/registries/dependency_policy.tsv"
dwp_run "$const_phantom" const-phantom-allow-by-audit constitution
const_phantom_exit=$DWP_EXIT
const_phantom_output=$DWP_OUTPUT

fge_phase assert

fge_assert_eq CHK-POL-010 0 "$const_clean_exit" \
  'clean constitution twin passes'
fge_assert_contains CHK-POL-011 "$const_clean_output" \
  'FrankenGit constitutional verification passed' \
  'clean constitution twin emits pass summary'

fge_assert_ne CHK-POL-012 0 "$const_dup_exit" \
  'duplicate active crate_pattern exits non-zero'
fge_assert_contains CHK-POL-013 "$const_dup_output" \
  'duplicate active crate_pattern `asupersync` on `DEP-999` shadows/collides with `DEP-001`' \
  'duplicate active crate_pattern reports both row IDs'

fge_assert_ne CHK-POL-014 0 "$const_direct_trans_exit" \
  'direct manifest dependency governed only by allow_transitive row exits non-zero'
fge_assert_contains CHK-POL-015 "$const_direct_trans_output" \
  'direct Cargo dependency `aead` in crates/fgit-types/Cargo.toml is governed only by transitive row `DEP-014`' \
  'direct-vs-transitive diagnostic names crate, manifest, and governing row'

fge_assert_ne CHK-POL-016 0 "$const_phantom_exit" \
  'active production allow_by_audit matching zero Cargo.lock packages exits non-zero'
fge_assert_contains CHK-POL-017 "$const_phantom_output" \
  'active production allow row `DEP-998` (`phantom-unlinked-crate`) matches zero packages in Cargo.lock' \
  'zero-match allow_by_audit diagnostic names phantom row'

fge_phase teardown
