#!/usr/bin/env bash
# e2e: real-binary fast-lane baseline and planted failure-control suite
# for frankengit-root-doctrine-x2mv.4.82.
# Dedicated required G0 suite for single-node manifest row
# `suites-release-fast_lane_baseline`.
set -euo pipefail

FLB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
FLB_REPO=$(cd "$FLB_DIR/../../../.." && pwd)
# shellcheck source=/dev/null
. "${FGE_LIB:-$FLB_REPO/scripts/e2e/lib.sh}"

fge_init release-fast-lane-baseline
fge_context helper_runtime python3
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.82
fge_context checker fgit-registry-check
fge_context evidence_class e2e_fast_lane_baseline
fge_context non_claim 'Exercises the assembled fast-lane local and native-binary baseline gates (toolchain bootstrap, docs, constitution, verifier contract tests, workspace rustfmt, generated schema check, cargo metadata, run_fast contract) plus four planted failure controls on isolated copies. Full workspace cargo check, cargo test --no-fail-fast, and cargo clippy -D warnings run in ./scripts/verify.sh fast rather than nested inside this e2e-binary suite.'

fge_phase setup
FLB_WORK=$(fge_tempdir release-fast-lane-baseline)

flb_resolve_tool() {
  local env_var=$1
  local pkg=$2
  local bin=$3
  local env_val="${!env_var:-}"
  local target_dir="${CARGO_TARGET_DIR}"
  local fg_dir=""
  if [[ -n "${FG_BIN:-}" ]]; then
    fg_dir=$(dirname "$FG_BIN")
  fi
  local host=""
  host="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' || true)"
  local candidate
  for candidate in \
    "$env_val" \
    "${fg_dir:+$fg_dir/$bin}" \
    "${host:+$target_dir/$host/release/$bin}" \
    "${host:+$target_dir/$host/debug/$bin}" \
    "$target_dir/release/$bin" \
    "$target_dir/debug/$bin"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      printf '%s' "$candidate"
      return 0
    fi
  done
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$FLB_WORK/target}"
  if [[ -n "$host" ]]; then
    cargo build --quiet --locked --target "$host" -p "$pkg" --bin "$bin"
    printf '%s' "$CARGO_TARGET_DIR/$host/debug/$bin"
  else
    cargo build --quiet --locked -p "$pkg" --bin "$bin"
    printf '%s' "$CARGO_TARGET_DIR/debug/$bin"
  fi
}

FLB_CHECKER=$(flb_resolve_tool FGIT_REGISTRY_CHECK_BIN fgit-registry-check fgit-registry-check)
FLB_SCHEMA=$(flb_resolve_tool FGIT_SCHEMA_GEN_BIN fgit-schema fgit-schema-gen)

fge_assert_cmd FLB-001 'fgit-registry-check binary is executable' test -x "$FLB_CHECKER"
fge_assert_cmd FLB-002 'fgit-schema-gen binary is executable' test -x "$FLB_SCHEMA"
fge_context checker_sha256 "$(fge_digest_file "$FLB_CHECKER")"
fge_context schema_gen_sha256 "$(fge_digest_file "$FLB_SCHEMA")"

flb_copy_tree() {
  local name=$1
  local root="$FLB_WORK/$name"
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
    if [[ -f "$FLB_REPO/$file" ]]; then
      cp "$FLB_REPO/$file" "$root/$file"
    fi
  done
  for file in worker.js README.md; do
    if [[ -f "$FLB_REPO/web/$file" ]]; then
      cp "$FLB_REPO/web/$file" "$root/web/$file"
    fi
  done
  local web_dir
  for web_dir in src scripts sdk static engine react-reference; do
    if [[ -d "$FLB_REPO/web/$web_dir" ]]; then
      cp -al "$FLB_REPO/web/$web_dir" "$root/web/" 2>/dev/null || cp -a "$FLB_REPO/web/$web_dir" "$root/web/"
    fi
  done
  local dir
  for dir in crates registries docs ops scripts proofs tests; do
    if [[ -d "$FLB_REPO/$dir" ]]; then
      # Copy into the parent in both branches so cross-filesystem EXDEV never
      # nests `$root/$dir/$dir` (frankengit-jz91).
      cp -al "$FLB_REPO/$dir" "$root/" 2>/dev/null || cp -a "$FLB_REPO/$dir" "$root/"
    fi
  done
  cp -al "$FLB_REPO/tools/registry-check" "$root/tools/" 2>/dev/null \
    || cp -a "$FLB_REPO/tools/registry-check" "$root/tools/"
  if [[ -d "$FLB_REPO/.github/ISSUE_TEMPLATE" ]]; then
    cp -a "$FLB_REPO/.github/ISSUE_TEMPLATE" "$root/.github/ISSUE_TEMPLATE"
  fi
  if [[ -d "$FLB_REPO/.github/workflows" ]]; then
    cp -a "$FLB_REPO/.github/workflows" "$root/.github/workflows"
  else
    mkdir -p "$root/.github/workflows"
  fi
  printf '%s' "$root"
}

# Break hardlink before mutating a file inside an isolated fixture tree.
flb_detach_for_write() {
  local path=$1
  local tmp="${path}.flb.tmp"
  cp "$path" "$tmp"
  rm -f "$path"
  mv "$tmp" "$path"
}

fge_phase action

# 1. Positive baseline controls on the live assembled revision.
fge_capture flb-toolchain "$FLB_REPO/scripts/check_toolchain_bootstrap_links.sh" || true
toolchain_exit=$FGE_LAST_EXIT
toolchain_out=$(<"$FGE_LAST_STDOUT_FILE")

fge_capture flb-docs "$FLB_CHECKER" docs --root "$FLB_REPO" || true
docs_exit=$FGE_LAST_EXIT
docs_out="$(<"$FGE_LAST_STDERR_FILE")"$'\n'"$(<"$FGE_LAST_STDOUT_FILE")"

fge_capture flb-metadata-full cargo metadata --manifest-path "$FLB_REPO/Cargo.toml" --locked --format-version 1 || true
meta_full_exit=$FGE_LAST_EXIT
fge_capture flb-metadata-nodeps cargo metadata --manifest-path "$FLB_REPO/Cargo.toml" --locked --no-deps --format-version 1 || true
meta_nodeps_exit=$FGE_LAST_EXIT
meta_exit=0
if [[ "$meta_full_exit" -ne 0 || "$meta_nodeps_exit" -ne 0 ]]; then
  meta_exit=1
fi

fge_capture flb-constitution "$FLB_CHECKER" constitution --root "$FLB_REPO" || true
const_exit=$FGE_LAST_EXIT
const_out="$(<"$FGE_LAST_STDERR_FILE")"$'\n'"$(<"$FGE_LAST_STDOUT_FILE")"

fge_capture flb-verify-test bash "$FLB_REPO/scripts/tests/verify_test.sh" || true
vtest_exit=$FGE_LAST_EXIT

fge_capture flb-rustfmt cargo fmt --manifest-path "$FLB_REPO/Cargo.toml" --all -- --check || true
fmt_exit=$FGE_LAST_EXIT

fge_capture flb-schema-check "$FLB_SCHEMA" check "$FLB_REPO/crates/fgit-schema/generated" --workspace-root "$FLB_REPO" || true
schema_exit=$FGE_LAST_EXIT
schema_out="$(<"$FGE_LAST_STDERR_FILE")"$'\n'"$(<"$FGE_LAST_STDOUT_FILE")"

# Verify scripts/verify.sh run_fast() retains all mandatory fast-lane steps (RH-1 guard).
verify_missing=''
verify_src="$FLB_REPO/scripts/verify.sh"
for required_step in \
  'run_docs' \
  'run_constitution' \
  'scripts/tests/verify_test.sh' \
  'cargo fmt --all -- --check' \
  'check --workspace --all-targets --locked' \
  'fgit-schema-gen check' \
  'test --workspace --all-targets --locked --no-fail-fast' \
  'clippy --workspace --all-targets --locked -- -D warnings'; do
  if ! grep -qF "$required_step" "$verify_src"; then
    verify_missing="$verify_missing [$required_step]"
  fi
done

# 2. Planted failure control A: rustfmt drift vs clean twin.
mkdir -p "$FLB_WORK/fmt-control"
cat >"$FLB_WORK/fmt-control/clean.rs" <<'EOF'
pub fn clean_twin(x: u8) -> u8 {
    x
}
EOF
cat >"$FLB_WORK/fmt-control/drifted.rs" <<'EOF'
pub fn   drifted_twin( x:u8 )->u8{x}
EOF
fge_capture flb-fmt-clean rustfmt --edition 2024 --check "$FLB_WORK/fmt-control/clean.rs" || true
fmt_clean_exit=$FGE_LAST_EXIT
fge_capture flb-fmt-drifted rustfmt --edition 2024 --check "$FLB_WORK/fmt-control/drifted.rs" || true
fmt_drifted_exit=$FGE_LAST_EXIT
fmt_drifted_out="$(<"$FGE_LAST_STDERR_FILE")"$'\n'"$(<"$FGE_LAST_STDOUT_FILE")"

# 3. Planted failure control B: stale CLM-001 artifact digest in claims.tsv.
claim_drift=$(flb_copy_tree claim-digest-drift)
flb_detach_for_write "$claim_drift/registries/claims.tsv"
python3 - "$claim_drift/registries/claims.tsv" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = p.read_text().splitlines(keepends=True)
changed = False
for i, line in enumerate(lines):
    if line.startswith("CLM-001\t") and "@sha256:" in line:
        idx = line.index("@sha256:") + len("@sha256:")
        ch = "0" if line[idx] != "0" else "1"
        lines[i] = line[:idx] + ch + line[idx + 1:]
        changed = True
        break
assert changed, "CLM-001 row not found"
p.write_text("".join(lines))
PY
fge_capture flb-claim-drift "$FLB_CHECKER" docs --root "$claim_drift" || true
claim_drift_exit=$FGE_LAST_EXIT
claim_drift_out="$(<"$FGE_LAST_STDERR_FILE")"$'\n'"$(<"$FGE_LAST_STDOUT_FILE")"

# 4. Planted failure control C: missing #![forbid(unsafe_code)] in a first-party crate root.
const_drift=$(flb_copy_tree constitution-unsafe-drift)
flb_detach_for_write "$const_drift/crates/fgit-claim/src/lib.rs"
python3 - "$const_drift/crates/fgit-claim/src/lib.rs" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
src = p.read_text()
assert "#![forbid(unsafe_code)]" in src
p.write_text(src.replace("#![forbid(unsafe_code)]", "// planted missing forbid header", 1))
PY
fge_capture flb-const-drift "$FLB_CHECKER" constitution --root "$const_drift" || true
const_drift_exit=$FGE_LAST_EXIT
const_drift_out="$(<"$FGE_LAST_STDERR_FILE")"$'\n'"$(<"$FGE_LAST_STDOUT_FILE")"

# 5. Planted failure control D: drifted generated schema artifact.
schema_drift="$FLB_WORK/schema-drift"
cp -a "$FLB_REPO/crates/fgit-schema/generated" "$schema_drift"
printf '\n' >>"$schema_drift/canonical-bodies.schema.json"
fge_capture flb-schema-drift "$FLB_SCHEMA" check "$schema_drift" --workspace-root "$FLB_REPO" || true
schema_drift_exit=$FGE_LAST_EXIT
schema_drift_out="$(<"$FGE_LAST_STDERR_FILE")"$'\n'"$(<"$FGE_LAST_STDOUT_FILE")"

fge_phase assert

fge_assert_exit FLB-003 0 "$toolchain_exit" \
  'pinned Rust bootstrap metadata check exits 0'
fge_assert_contains FLB-004 "$toolchain_out" 'consistent pin' \
  'toolchain bootstrap check reports consistent pin'
fge_assert_exit FLB-005 0 "$docs_exit" \
  'fgit-registry-check docs exits 0 on the live checkout'
fge_assert_contains FLB-006 "$docs_out" 'FrankenGit constitutional verification passed' \
  'docs verifier reports pass summary'
fge_assert_exit FLB-007 0 "$meta_exit" \
  'cargo metadata --locked (full and --no-deps) exits 0'
fge_assert_exit FLB-008 0 "$const_exit" \
  'fgit-registry-check constitution exits 0 on the live checkout'
fge_assert_contains FLB-009 "$const_out" 'FrankenGit constitutional verification passed' \
  'constitution verifier reports pass summary'
fge_assert_exit FLB-010 0 "$vtest_exit" \
  'scripts/tests/verify_test.sh exits 0'
fge_assert_exit FLB-011 0 "$fmt_exit" \
  'workspace cargo fmt --all -- --check exits 0'
fge_assert_exit FLB-012 0 "$schema_exit" \
  'fgit-schema-gen check exits 0 on committed generated artifacts'
fge_assert_contains FLB-013 "$schema_out" 'byte-identical to the descriptors' \
  'fgit-schema-gen check reports byte-identical artifacts'
fge_assert_eq FLB-014 '' "$verify_missing" \
  'scripts/verify.sh run_fast retains every mandatory fast-lane step'

fge_assert_exit FLB-015 0 "$fmt_clean_exit" \
  'clean formatted Rust twin passes rustfmt --edition 2024 --check'
fge_assert_ne FLB-016 0 "$fmt_drifted_exit" \
  'planted rustfmt drift fails rustfmt --edition 2024 --check'
fge_assert_contains FLB-017 "$fmt_drifted_out" 'Diff in' \
  'planted rustfmt drift emits diff diagnostic'

fge_assert_ne FLB-018 0 "$claim_drift_exit" \
  'planted CLM-001 SHA-256 mismatch fails fgit-registry-check docs'
fge_assert_contains FLB-019 "$claim_drift_out" 'CLM-001' \
  'planted CLM-001 mismatch names CLM-001'

fge_assert_ne FLB-020 0 "$const_drift_exit" \
  'planted missing #![forbid(unsafe_code)] fails fgit-registry-check constitution'
fge_assert_contains FLB-021 "$const_drift_out" 'crate root lacks #![forbid(unsafe_code)]' \
  'planted constitution defect names missing forbid header'

fge_assert_ne FLB-022 0 "$schema_drift_exit" \
  'planted generated schema drift fails fgit-schema-gen check'
fge_assert_contains FLB-023 "$schema_drift_out" 'canonical-bodies.schema.json' \
  'planted schema drift names canonical-bodies.schema.json'

fge_phase teardown
