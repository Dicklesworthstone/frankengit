#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Replay artifact schema (frankengit.verify-replay.v1), written as one JSON
# object per lane invocation:
#   schema, schema_version, created_at_utc, lane, command_argv, head,
#   dirty, dirty_status, dirty_status_sha256, dirty_diff_sha256,
#   rustc_version, cargo_version, exit_code, wall_time_ms,
#   stdout_sha256, stderr_sha256, captured_output_format,
#   captured_output_file, captured_output_sha256.
# 'captured_output_sha256' hashes the exact bytes of the two captured streams
# under the explicit v1 framing "stdout\0<bytes>\0stderr\0<bytes>". Evidence
# writing retains that exact framed byte stream in the sibling
# 'captured_output_file'. Any evidence-write failure only warns on stderr and
# never replaces the lane's exit status. '--no-artifact' suppresses this wrapper
# for tight local loops.
readonly VERIFY_ARTIFACT_SCHEMA="frankengit.verify-replay.v1"
readonly VERIFY_ARTIFACT_SCHEMA_VERSION=1

export CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}"

# shellcheck source=verify_native_tools.sh
source "$ROOT/scripts/verify_native_tools.sh"

echo_step() { printf '\033[1;36m==> %s\033[0m\n' "$*" >&2; }
artifact_warning() { printf 'verify: replay artifact unavailable: %s\n' "$1" >&2 || true; }
print_usage() {
  printf 'usage: %s [--no-artifact] {docs|constitution|fast|e2e|operator|proof|upgrade|perf|full|release}\n' "$0" >&2
  printf 'feature lanes: exact-patch|index-maintenance|source-symbols|symbol-index|symbol-index-native|symbol-index-maintenance|review-protection|admission-tests|authority-companions|authenticated-publication|native-rebase-check|native-rebase-test|pull-request-checks|continuous-serve|tier-a|lab-admission|release-single-node\n' >&2
}
refuse_dormant() {
  printf '\033[1;33m==> %s\033[0m\n' "$1" >&2
  printf 'This is a typed pre-implementation refusal, not a passing gate.\n' >&2
  exit 3
}

run_docs() {
  echo_step "Checking pinned Rust bootstrap metadata before Cargo"
  "$ROOT/scripts/check_toolchain_bootstrap_links.sh"
  echo_step "Checking FrankenGit documentation and registries"
  run_native_tool fgit-registry-check fgit-registry-check docs --root "$ROOT"
}

run_constitution() {
  echo_step "Checking dependency and memory-safety constitution"
  cargo metadata --locked --format-version 1 >/dev/null
  local -a extra_args=()
  if [[ "${FGIT_REQUIRE_OBSERVED_LINKAGE:-0}" == "1" ]]; then
    extra_args+=(--require-observed-linkage)
  fi
  run_native_tool fgit-registry-check fgit-registry-check constitution "${extra_args[@]}" --root "$ROOT"
  cargo metadata --locked --no-deps --format-version 1 >/dev/null
}

run_cargo_with_job_cap() {
  local subcommand="$1"
  shift
  # Match native tool builds: make the caller's cap visible both to Cargo
  # and to RCH's argv-based slot reservation. Keep Cargo's default when unset.
  if [[ -n "${CARGO_BUILD_JOBS:-}" ]]; then
    cargo "$subcommand" --jobs "$CARGO_BUILD_JOBS" "$@"
  else
    cargo "$subcommand" "$@"
  fi
}

run_fast() {
  run_docs
  run_constitution
  echo_step "Checking verifier command contracts"
  bash "$ROOT/scripts/tests/verify_test.sh"
  echo_step "Checking formatting"
  cargo fmt --all -- --check
  echo_step "Checking workspace"
  run_cargo_with_job_cap check --workspace --all-targets --locked
  # FG-048a: the generated schema artifacts are committed, and this is
  # what keeps that safe. `check` never writes, so a verify run cannot
  # repair the drift it is supposed to report.
  echo_step "Checking the generated schema artifacts are current"
  run_native_tool fgit-schema fgit-schema-gen check "$ROOT/crates/fgit-schema/generated" --workspace-root "$ROOT"
  echo_step "Running workspace tests"
  # --no-fail-fast is mandatory: without it, cargo stops after the first test
  # binary that fails and never runs the rest, so a single red test (e.g. an
  # in-development EXPECTED-RED) silently masks every acceptance test that would
  # have run after it. That truncation produced a false-green orchestrator close
  # of the fg007b/§5.2 acceptance suite; the flag makes every failure visible.
  run_cargo_with_job_cap test --workspace --all-targets --locked --no-fail-fast
  echo_step "Running Clippy"
  run_cargo_with_job_cap clippy --workspace --all-targets --locked -- -D warnings
}

# The product lane (frankengit-root-doctrine-x2mv.4.18). It builds `fg` once
# and runs, through scripts/e2e/run_all.sh, every discovered suite whose
# declared evidence kind says it exercises the product or the browser shell:
# e2e-binary (a prebuilt fg with stock clients, including every registered
# smoke campaign), real-browser (fg plus an installed Chrome) and js-unit (the
# browser contract tests). Cargo-test wrappers are not selected: they are not
# evidence that the product works, and `fast` already runs the tests they wrap.
# Suites that need a missing client (Chrome, Node, the pinned oracle) report a
# non-pass skip, so this lane cannot go green by skipping them.
run_e2e() {
  # fg-mcp is built with fg: the MCP suites drive both executables.
  echo_step "Building the fg and fg-mcp binaries once for the product suites"
  prepare_native_tools
  build_native_tools -p fgit-cli --bin fg --bin fg-mcp
  local executable binary fg_binary mcp_binary
  for binary in fg fg-mcp; do
    executable="$(native_binary_path "$binary")"
    [ -x "$executable" ] || {
      printf 'verify: no returned native executable at %s\n' "$executable" >&2
      return 1
    }
  done
  fg_binary="$(native_binary_path fg)"
  mcp_binary="$(native_binary_path fg-mcp)"
  local -a suites=()
  local suite
  while IFS= read -r suite; do
    suites+=("$suite")
  done < <(grep -rlE --include='*.sh' \
    '^fge_kind (e2e-binary|real-browser|js-unit)$|^fge_smoke_campaign ' \
    "$ROOT/scripts/e2e/suites" | LC_ALL=C sort)
  [ "${#suites[@]}" -gt 0 ] || {
    printf 'verify: e2e: no product suites discovered\n' >&2
    return 1
  }
  echo_step "Running ${#suites[@]} product suites against $fg_binary"
  FG_BIN="$fg_binary" FG_MCP_BIN="$mcp_binary" "$ROOT/scripts/e2e/run_all.sh" \
    --timeout "${FGE_E2E_TIMEOUT:-1800}" "${suites[@]}"
}

# Current operator campaigns, not the complete every-entrypoint qualification
# required by x2mv.4.59. Keep the signed native campaign in this selection even
# when it fails; dispatcher wiring must not narrow away its existing gate.
run_operator() {
  local node="${FGE_NODE:-$(command -v node || true)}"
  if [[ -z "$node" || ! -f "$node" || ! -x "$node" ]]; then
    printf '%s\n' '{"type":"js_verification_refusal","code":"js_runtime_unavailable","scope":"operator","corpus_started":false}' >&2
    return 3
  fi
  "$node" "$ROOT/scripts/verify_js.mjs" runtime

  local discovered suite source_cut current_cut source_state fg_binary
  local operator_dir="$ROOT/scripts/e2e/suites/operator"
  local signed_suite="$ROOT/scripts/e2e/suites/recovery/native_signed_bundle.sh"
  local -a suites=()
  [[ -d "$operator_dir" ]] || { printf 'verify: operator suite directory missing\n' >&2; return 1; }
  discovered="$(find "$operator_dir" -type f -name '*.sh' -print)" || return
  [[ -n "$discovered" ]] || { printf 'verify: no operator suites discovered\n' >&2; return 1; }
  while IFS= read -r suite; do
    [[ -x "$suite" ]] || { printf 'verify: operator suite is not executable: %s\n' "$suite" >&2; return 1; }
    suites+=("$suite")
  done < <(printf '%s\n' "$discovered" | LC_ALL=C sort)
  [[ -f "$signed_suite" && -x "$signed_suite" ]] || {
    printf 'verify: required signed native operator suite missing: %s\n' "$signed_suite" >&2
    return 1
  }
  suites+=("$signed_suite")

  prepare_native_tools
  source_cut="$(git rev-parse --verify HEAD)" || return
  source_state="$(git status --porcelain=v1 --untracked-files=all)" || return
  if ! [[ "$source_cut" =~ ^[0-9a-f]{40}$ ]] || [[ -n "$source_state" ]]; then
    printf 'verify: operator requires a clean, revision-bound source checkout\n' >&2
    return 1
  fi
  echo_step "Building fg once for the current operator campaigns"
  # Operator proof-read size and execution budgets apply to the deployable
  # artifact. Keep those guards and use the repository's normal release profile.
  build_native_tools -p fgit-cli --bin fg --release
  current_cut="$(git rev-parse --verify HEAD)" || return
  source_state="$(git status --porcelain=v1 --untracked-files=all)" || return
  if [[ "$current_cut" != "$source_cut" || -n "$source_state" ]]; then
    printf 'verify: operator source changed during the native build\n' >&2
    return 1
  fi
  fg_binary="$(native_binary_path fg release)"
  [[ -x "$fg_binary" ]] || { printf 'verify: no returned native executable at %s\n' "$fg_binary" >&2; return 1; }
  fg_binary="$("${PYTHON_BIN:-python3}" "$ROOT/scripts/prepare_operator_native.py" \
    "$fg_binary" "$VERIFY_TARGET_DIRECTORY")" || return
  echo_step "Running ${#suites[@]} current operator suites; the full entrypoint matrix remains separate"
  local suite_exit=0 source_failure=0
  FGE_PROFILE=release FGE_NODE="$node" FG_BIN="$fg_binary" FG_SIGNED_BUNDLE_SOURCE_CUT="$source_cut" \
    "$ROOT/scripts/e2e/run_all.sh" --timeout "${FGE_E2E_TIMEOUT:-1800}" "${suites[@]}" || suite_exit=$?
  if ! current_cut="$(git rev-parse --verify HEAD)" || \
      ! source_state="$(git status --porcelain=v1 --untracked-files=all)"; then
    source_failure=1
    printf 'verify: cannot inspect source after operator campaigns\n' >&2 || true
  elif [[ "$current_cut" != "$source_cut" || -n "$source_state" ]]; then
    source_failure=1
    printf 'verify: source changed during operator campaigns\n' >&2 || true
  fi
  # Diagnostic write failures cannot replace the refusal or campaign status.
  if [[ "$suite_exit" -ne 0 ]]; then return "$suite_exit"; fi
  return "$source_failure"
}

run_perf() {
  local fg_binary="${FG_BIN:-}"
  if [[ -z "$fg_binary" || ! -x "$fg_binary" ]]; then
    echo_step "Building fg binary for the single-node performance targets lane"
    prepare_native_tools
    build_native_tools -p fgit-cli --bin fg
    fg_binary="$(native_binary_path fg)"
    [ -x "$fg_binary" ] || {
      printf 'verify: no returned native executable at %s\n' "$fg_binary" >&2
      return 1
    }
  fi
  echo_step "Running single-node performance targets lane against $fg_binary"
  local mode="${PERF_TARGETS_SMOKE:-${GZL_SMOKE:-0}}" measured=0 replay=0
  if [[ "${GZL_SMOKE:-$mode}" != "$mode" || ! "$mode" =~ ^[01]$ ]]; then
    printf 'verify: PERF_TARGETS_SMOKE and GZL_SMOKE must agree on 0 or 1\n' >&2
    return 2
  fi
  FG_BIN="$fg_binary" PERF_TARGETS_SMOKE="$mode" \
    bash "$ROOT/scripts/e2e/suites/benchmark/perf_targets.sh" || measured=$?
  if (( measured >= 128 )); then return "$measured"; fi
  echo_step "Replaying benchmark observations and negative controls"
  FG_BIN="$fg_binary" GZL_SMOKE="$mode" \
    bash "$ROOT/scripts/e2e/suites/benchmark/independent_replay.sh" || replay=$?
  if (( measured )); then return "$measured"; fi
  return "$replay"
}

run_full() {
  refuse_dormant "Full conformance/lab/fault/fuzz/corpus lane is not implemented yet"
}

run_release_observed_linkage_check() {
  local lane_target_dir="$1"
  local lane_target="$2"
  local lane_profile="$3"
  local linkage_log_path="${4:-}"
  local started_ns finished_ns observed_linkage_ms
  echo_step "Checking strict observed native-linkage constitution (${lane_target}/${lane_profile})"
  started_ns="$(now_epoch_ns)"
  (
    export CARGO_TARGET_DIR="${lane_target_dir}"
    export CARGO_BUILD_TARGET="${lane_target}"
    export FGIT_LINKAGE_PROFILE="${lane_profile}"
    export FGIT_REQUIRE_OBSERVED_LINKAGE=1
    if [[ -n "${linkage_log_path}" ]]; then
      export FGIT_LINKAGE_LOG_PATH="${linkage_log_path}"
    fi
    VERIFY_NATIVE_HOST=''
    VERIFY_TARGET_DIRECTORY=''
    run_constitution
  )
  finished_ns="$(now_epoch_ns)"
  observed_linkage_ms=$(((finished_ns - started_ns) / 1000000))
  printf '{"type":"release_lane_observed_linkage","lane":"release","target_dir":"%s","target":"%s","profile":"%s","observed_linkage_ms":%s}\n' \
    "$(json_escape "${lane_target_dir}")" \
    "$(json_escape "${lane_target}")" \
    "$(json_escape "${lane_profile}")" \
    "${observed_linkage_ms}" >&2
}

run_release() {
  # D14 (license model) is launch-blocking, and it is checked FIRST and on its
  # own. The dormancy refusal below is TEMPORARY: FG-035/FG-091 remove it the
  # day a releasable binary exists. A launch-blocking licensing requirement that
  # rode on that refusal would silently disappear at exactly the moment it
  # starts to matter, so it does not ride on it. See FG-062 and
  # docs/LICENSING_DECISION.md; the gate exits 3 while the decision is deferred.
  echo_step "Checking the D14 license gate"
  "$ROOT/scripts/license_gate.sh"

  # Build in the release lane's own isolated target directory so stale build-
  # script outputs from other projects sharing a caller CARGO_TARGET_DIR cannot
  # poison or mask observed native-linkage checks.
  prepare_native_tools
  local caller_target_dir="${VERIFY_TARGET_DIRECTORY}"
  local lane_target_dir="${FGIT_RELEASE_LANE_TARGET_DIR:-${caller_target_dir}/release-lane-target}"
  mkdir -p "${lane_target_dir}"

  # The runner probe establishes that the L2 attempt-runner vocabulary is wired
  # into repository-owned tooling. When FGIT_RELEASE_TARGETS is unset, the full
  # multi-platform matrix remains a typed exit-3 refusal naming the missing
  # cross-targets. When FGIT_RELEASE_TARGETS is supplied (for example the
  # host-only matrix FGIT_RELEASE_TARGETS=x86_64-unknown-linux-gnu), this lane
  # executes fg release-attempt through fgit-runner obligations, journals the
  # receipt, emits and verifies the root-last signed ReleaseManifest (exit 0),
  # or exits 3 naming any unsupported requested target with no manifest emitted.
  echo_step "Checking DSR release-attempt runner wiring"
  (
    export CARGO_TARGET_DIR="${lane_target_dir}"
    VERIFY_NATIVE_HOST=''
    VERIFY_TARGET_DIRECTORY=''
    run_native_tool fgit-release fgit-release-attempt --release-gate-probe
  )

  local requested_targets="${FGIT_RELEASE_TARGETS:-}"
  if [[ -z "${requested_targets}" ]]; then
    run_release_observed_linkage_check "${lane_target_dir}" "${VERIFY_NATIVE_HOST}" "debug" \
      "${lane_target_dir}/native_linkage.ndjson"
    refuse_dormant "Complete native target matrix unavailable on host (missing targets: aarch64-unknown-linux-gnu, aarch64-apple-darwin, x86_64-apple-darwin); set FGIT_RELEASE_TARGETS=<host-triple> for host-only matrix execution"
  fi

  local -a target_flags=()
  local raw_target=''
  local IFS=','
  for raw_target in ${requested_targets}; do
    if [[ -n "${raw_target}" ]]; then
      target_flags+=(--target "${raw_target}")
    fi
  done
  unset IFS
  if [[ "${#target_flags[@]}" -eq 0 ]]; then
    printf 'verify: FGIT_RELEASE_TARGETS must name at least one target triple\n' >&2
    return 2
  fi

  local release_profile="${FGIT_RELEASE_PROFILE:-debug}"
  local linkage_profile="debug"
  local fg_binary="${FG_BIN:-}"
  if [[ -z "${fg_binary}" || ! -x "${fg_binary}" ]]; then
    echo_step "Building fg for DSR release-attempt execution"
    local -a fg_build_args=(-p fgit-cli --bin fg)
    if [[ "${release_profile}" == "release" ]]; then
      linkage_profile="release"
      fg_build_args+=(--release)
    fi
    fg_binary="$(
      export CARGO_TARGET_DIR="${lane_target_dir}"
      VERIFY_NATIVE_HOST=''
      VERIFY_TARGET_DIRECTORY=''
      prepare_native_tools
      build_native_tools "${fg_build_args[@]}" >&2
      native_binary_path fg "${linkage_profile}"
    )"
    [[ -x "${fg_binary}" ]] || {
      printf 'verify: no returned native executable at %s\n' "${fg_binary}" >&2
      return 1
    }
  fi

  local attempt_root="${FGIT_RELEASE_ATTEMPT_ROOT:-${caller_target_dir}/release-attempt-$$}"
  mkdir -p "${attempt_root}"

  # Run strict observed native-linkage constitution right after the lane build
  # and before any release-attempt target execution, so a failure is cheap.
  run_release_observed_linkage_check "${lane_target_dir}" "${VERIFY_NATIVE_HOST}" "${linkage_profile}" \
    "${attempt_root}/native_linkage.ndjson"

  local release_repo="${FGIT_RELEASE_REPO_ROOT:-$ROOT}"
  local release_commit="${FGIT_RELEASE_COMMIT:-}"
  if [[ -z "${release_commit}" ]]; then
    release_commit="$(git -C "${release_repo}" rev-parse --verify HEAD)" || {
      printf 'verify: cannot resolve HEAD commit in %s\n' "${release_repo}" >&2
      return 2
    }
  fi

  local release_cargo_target="${FGIT_RELEASE_CARGO_TARGET_DIR:-${lane_target_dir}}"
  local key_file="${FGIT_RELEASE_KEY_FILE:-}"
  if [[ -z "${key_file}" ]]; then
    key_file="${attempt_root}/ephemeral-test-release.key"
    if [[ ! -f "${key_file}" ]]; then
      (
        umask 077
        printf 'FGIT_RELEASE_KEY_V1\npurpose=package-release\nepoch=1\nroot-secret=%s\n' \
          "$(printf '%s' "frankengit-verify-release-test-key:${release_commit}" | sha256_stdin)" \
          >"${key_file}"
      )
      chmod 0600 "${key_file}"
    fi
  fi
  local pubkey_file="${attempt_root}/release-verifying.pub"
  local release_bin="${FGIT_RELEASE_BIN:-fg}"
  local -a extra_flags=(--profile "${release_profile}" --bin "${release_bin}")
  if [[ -n "${FGIT_RELEASE_PACKAGE:-}" ]]; then
    extra_flags+=(--package "${FGIT_RELEASE_PACKAGE}")
  elif [[ "${release_bin}" == "fg" ]]; then
    extra_flags+=(--package fgit-cli)
  fi
  if [[ -n "${CARGO_BUILD_JOBS:-}" ]]; then
    extra_flags+=(--jobs "${CARGO_BUILD_JOBS}")
  fi

  echo_step "Executing DSR release-attempt target matrix (${requested_targets})"
  local run_rc=0
  "${fg_binary}" release-attempt run \
    --repo-root "${release_repo}" \
    --attempt-root "${attempt_root}" \
    --source-commit "${release_commit}" \
    --key-file "${key_file}" \
    --cargo-target-dir "${release_cargo_target}" \
    --pubkey-output "${pubkey_file}" \
    "${extra_flags[@]}" \
    "${target_flags[@]}" || run_rc=$?
  if [[ "${run_rc}" -ne 0 ]]; then
    return "${run_rc}"
  fi

  echo_step "Verifying root-last signed ReleaseManifest and staged assets"
  local -a verify_flags=(--profile "${release_profile}" --bin "${release_bin}")
  if [[ -n "${FGIT_RELEASE_PACKAGE:-}" ]]; then
    verify_flags+=(--package "${FGIT_RELEASE_PACKAGE}")
  elif [[ "${release_bin}" == "fg" ]]; then
    verify_flags+=(--package fgit-cli)
  fi
  "${fg_binary}" release-attempt verify \
    --repo-root "${release_repo}" \
    --attempt-root "${attempt_root}" \
    --source-commit "${release_commit}" \
    --pubkey-file "${pubkey_file}" \
    "${verify_flags[@]}" \
    "${target_flags[@]}"
}

run_lane() {
  case "$1" in
    docs) run_docs ;;
    constitution) run_constitution ;;
    fast) run_fast ;;
    e2e) run_e2e ;;
    operator) run_operator ;;
    proof) bash "$ROOT/scripts/e2e/suites/proof/proof_lane.sh" ;;
    upgrade) "${PYTHON_BIN:-python3}" "$ROOT/scripts/verify_upgrade.py" --repo-root "$ROOT" ;;
    perf) run_perf ;;
    full) run_full ;;
    release) run_release ;;
    # Feature lanes: thin dispatch to repository-owned verification scripts so
    # workflow manifests delegate to ./scripts/verify.sh instead of embedding
    # unique correctness invocations (AGENTS.md section 12).
    exact-patch) exec "$ROOT/scripts/verify_exact_patch.sh" ;;
    index-maintenance) exec "$ROOT/scripts/verify_index_maintenance.sh" ;;
    source-symbols) exec "$ROOT/scripts/verify_source_symbols.sh" ;;
    symbol-index) exec "$ROOT/scripts/verify_symbol_index.sh" ;;
    symbol-index-native) exec "$ROOT/scripts/verify_symbol_index.sh" native ;;
    symbol-index-maintenance) exec "$ROOT/scripts/verify_symbol_index.sh" maintenance ;;
    review-protection) exec "$ROOT/scripts/verify_review_protection.sh" ;;
    admission-tests) exec cargo test --locked -p fgit-admission --all-targets --no-fail-fast ;;
    authority-companions)
      run_cargo_with_job_cap test --locked -p fgit-authority-fsqlite --test authority_companions || return
      run_cargo_with_job_cap test --locked -p fgit-node --bin fg-authority-backup --test authority_backup_multihead
      ;;
    authenticated-publication) exec bash "$ROOT/scripts/verify-authenticated-publication.sh" ;;
    native-rebase-check) exec "$ROOT/scripts/verify_native_rebase.sh" check ;;
    native-rebase-test) exec "$ROOT/scripts/verify_native_rebase.sh" test ;;
    pull-request-checks) exec "$ROOT/scripts/verify_pull_request_checks.sh" ;;
    continuous-serve) exec "$ROOT/scripts/verify_continuous_serve.sh" ;;
    tier-a) exec "$ROOT/scripts/verify_tier_a.sh" ;;
    lab-admission) exec bash "$ROOT/scripts/e2e/suites/lab/admission_pct_simulation.sh" ;;
    release-single-node) exec python3 "$ROOT/scripts/verify_release_single_node.py" --repo-root "$ROOT" ;;
    *)
      print_usage
      return 2
      ;;
  esac
}

json_escape() {
  local value="$1"
  local escaped=""
  local character=""
  local ordinal=0
  local index=0

  for ((index = 0; index < ${#value}; index++)); do
    character="${value:index:1}"
    case "${character}" in
      '"') escaped+='\"' ;;
      '\') escaped+='\\' ;;
      $'\b') escaped+='\b' ;;
      $'\f') escaped+='\f' ;;
      $'\n') escaped+='\n' ;;
      $'\r') escaped+='\r' ;;
      $'\t') escaped+='\t' ;;
      *)
        if [[ "${character}" =~ [[:cntrl:]] ]]; then
          printf -v ordinal '%d' "'${character}" || return
          printf -v character '\\u%04x' "${ordinal}" || return
        fi
        escaped+="${character}"
        ;;
    esac
  done
  printf '%s' "${escaped}"
}

json_string_field() {
  local escaped=""
  # A successful outer printf must not hide failure of its encoding helper.
  escaped="$(json_escape "$2")" || return
  printf '"%s":"%s",' "$1" "${escaped}"
}

json_array() {
  local item=""
  local escaped=""
  local separator=""
  local result='['

  for item in "$@"; do
    escaped="$(json_escape "${item}")" || return
    result+="${separator}\"${escaped}\""
    separator=','
  done
  result+=']'
  printf '%s' "${result}"
}

sha256_stdin() {
  local output=""
  local digest=""

  if command -v sha256sum >/dev/null 2>&1; then
    output="$(sha256sum)" || return
  elif command -v shasum >/dev/null 2>&1; then
    output="$(shasum -a 256)" || return
  else
    return 1
  fi
  # Reading a process substitution observes read's status, not the checksum
  # process's status. Wait for a successful producer before accepting its text.
  read -r digest _ <<< "${output}" || return
  [[ "${digest}" =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s\n' "${digest}"
}

sha256_file() {
  local path="$1"
  [[ -f "${path}" ]] || return 1
  sha256_stdin < "${path}"
}

now_epoch_ns() {
  local value=""

  value="$(date +%s%N 2>/dev/null || true)"
  if [[ "${value}" =~ ^[0-9]{19,}$ ]]; then
    printf '%s\n' "${value}"
  else
    value="$(date +%s 2>/dev/null || printf '0')"
    printf '%s000000000\n' "${value}"
  fi
}

tool_version() {
  local tool="$1"

  if command -v "${tool}" >/dev/null 2>&1; then
    "${tool}" -V 2>&1 || printf 'unavailable'
  else
    printf 'unavailable'
  fi
}

capture_source_state() {
  VERIFY_HEAD="$(git rev-parse --verify HEAD 2>/dev/null || printf 'unknown')"
  VERIFY_DIRTY_STATUS="$(git -c color.status=false status --porcelain=v1 --untracked-files=all 2>/dev/null || true)"
  VERIFY_DIRTY=false
  if [[ -n "${VERIFY_DIRTY_STATUS}" ]]; then
    VERIFY_DIRTY=true
  fi
  VERIFY_RUSTC_VERSION="$(tool_version rustc)"
  VERIFY_CARGO_VERSION="$(tool_version cargo)"

  if ! VERIFY_DIRTY_STATUS_SHA256="$(printf '%s' "${VERIFY_DIRTY_STATUS}" | sha256_stdin)"; then
    VERIFY_DIRTY_STATUS_SHA256=''
    artifact_warning 'cannot hash dirty status'
  fi
  if ! VERIFY_DIRTY_DIFF_SHA256="$(git -c color.ui=false diff --binary HEAD 2>/dev/null | sha256_stdin)"; then
    VERIFY_DIRTY_DIFF_SHA256=''
    artifact_warning 'cannot hash dirty diff'
  fi
}

emit_captured_output() {
  local stdout_path="$1"
  local stderr_path="$2"

  # This function runs in a conditional, where errexit cannot catch a failed
  # intermediate copy. Never replace that failure with a later successful write.
  printf 'stdout\0' || return
  cat -- "${stdout_path}" || return
  printf '\0stderr\0' || return
  cat -- "${stderr_path}"
}

artifact_timestamp_utc() {
  local nanoseconds=""
  local seconds=""

  # Do not depend on a particular `date -u` implementation accepting a literal
  # trailing Z alongside %N.  POSIX date does not define %N, so accept it only
  # when it expands to the complete numeric subsecond suffix and otherwise
  # take the portable seconds-resolution path.  LC_ALL and TZ are deliberately
  # set for this command rather than inherited from the lane environment.
  nanoseconds="$(LC_ALL=C TZ=UTC0 date '+%Y%m%dT%H%M%S%N' 2>/dev/null || true)"
  if [[ "${nanoseconds}" =~ ^[0-9]{8}T[0-9]{6}[0-9]{9}$ ]]; then
    printf '%sZ\n' "${nanoseconds}"
    return 0
  fi

  seconds="$(LC_ALL=C TZ=UTC0 date '+%Y%m%dT%H%M%S' 2>/dev/null || true)"
  if [[ "${seconds}" =~ ^[0-9]{8}T[0-9]{6}$ ]]; then
    printf '%sZ\n' "${seconds}"
    return 0
  fi

  return 1
}

write_replay_artifact() {
  local lane_name="$1"
  local command_json="$2"
  local started_ns="$3"
  local finished_ns="$4"
  local lane_exit="$5"
  local stdout_path="$6"
  local stderr_path="$7"
  local artifact_root="${VERIFY_ARTIFACT_DIR:-${ROOT}/evidence/verify}"
  local timestamp=""
  local artifact_path=""
  local output_path=""
  local temporary_artifact_path=""
  local temporary_output_path=""
  local wall_time_ms=0
  local stdout_sha256=""
  local stderr_sha256=""
  local captured_output_sha256=""

  if ! timestamp="$(artifact_timestamp_utc)"; then
    artifact_warning 'cannot format a UTC artifact timestamp'
    return 0
  fi
  artifact_path="${artifact_root}/${timestamp}-${lane_name}.json"
  output_path="${artifact_root}/${timestamp}-${lane_name}.output"
  wall_time_ms=$(((finished_ns - started_ns) / 1000000))

  if ! stdout_sha256="$(sha256_file "${stdout_path}")"; then
    artifact_warning 'cannot hash captured stdout'
    return 0
  fi
  if ! stderr_sha256="$(sha256_file "${stderr_path}")"; then
    artifact_warning 'cannot hash captured stderr'
    return 0
  fi
  if ! mkdir -p "${artifact_root}"; then
    artifact_warning "cannot create ${artifact_root}"
    return 0
  fi
  if [[ -e "${artifact_path}" || -e "${output_path}" ]]; then
    artifact_warning "refusing to overwrite ${artifact_path} or its captured output"
    return 0
  fi
  if ! temporary_output_path="$(mktemp "${artifact_root}/.verify-output.XXXXXXXX")"; then
    artifact_warning "cannot allocate captured output for ${artifact_path}"
    return 0
  fi
  if ! emit_captured_output "${stdout_path}" "${stderr_path}" > "${temporary_output_path}"; then
    artifact_warning "cannot retain captured output for ${artifact_path}"
    rm -f -- "${temporary_output_path}" || true
    return 0
  fi
  if ! captured_output_sha256="$(sha256_file "${temporary_output_path}")"; then
    artifact_warning 'cannot hash retained captured output'
    rm -f -- "${temporary_output_path}" || true
    return 0
  fi
  if ! temporary_artifact_path="$(mktemp "${artifact_root}/.verify-artifact.XXXXXXXX")"; then
    artifact_warning "cannot allocate an artifact in ${artifact_root}"
    rm -f -- "${temporary_output_path}" || true
    return 0
  fi

  # A conditional disables errexit throughout this group. Every field write
  # must contribute to its status; a later write cannot hide a partial JSON.
  if ! {
    printf '{' &&
    json_string_field schema "${VERIFY_ARTIFACT_SCHEMA}" &&
    printf '"schema_version":%s,' "${VERIFY_ARTIFACT_SCHEMA_VERSION}" &&
    json_string_field created_at_utc "${timestamp}" &&
    json_string_field lane "${lane_name}" &&
    printf '"command_argv":%s,' "${command_json}" &&
    json_string_field head "${VERIFY_HEAD}" &&
    printf '"dirty":%s,' "${VERIFY_DIRTY}" &&
    json_string_field dirty_status "${VERIFY_DIRTY_STATUS}" &&
    printf '"dirty_status_sha256":"%s",' "${VERIFY_DIRTY_STATUS_SHA256}" &&
    printf '"dirty_diff_sha256":"%s",' "${VERIFY_DIRTY_DIFF_SHA256}" &&
    json_string_field rustc_version "${VERIFY_RUSTC_VERSION}" &&
    json_string_field cargo_version "${VERIFY_CARGO_VERSION}" &&
    printf '"exit_code":%s,' "${lane_exit}" &&
    printf '"wall_time_ms":%s,' "${wall_time_ms}" &&
    printf '"stdout_sha256":"%s",' "${stdout_sha256}" &&
    printf '"stderr_sha256":"%s",' "${stderr_sha256}" &&
    printf '"captured_output_format":"stdout\\u0000<bytes>\\u0000stderr\\u0000<bytes>",' &&
    json_string_field captured_output_file "${timestamp}-${lane_name}.output" &&
    printf '"captured_output_sha256":"%s"}\n' "${captured_output_sha256}"
  } > "${temporary_artifact_path}"; then
    artifact_warning "cannot write ${artifact_path}"
    rm -f -- "${temporary_artifact_path}" "${temporary_output_path}" || true
    return 0
  fi
  if ! mv -- "${temporary_output_path}" "${output_path}"; then
    artifact_warning "cannot publish captured output for ${artifact_path}"
    rm -f -- "${temporary_artifact_path}" "${temporary_output_path}" || true
    return 0
  fi
  if ! mv -- "${temporary_artifact_path}" "${artifact_path}"; then
    artifact_warning "cannot publish ${artifact_path}"
    rm -f -- "${temporary_artifact_path}" "${output_path}" || true
    return 0
  fi
}

artifact_enabled=true
declare -a command_argv=("$0" "$@")
declare -a lane_args=()
argument=""
for argument in "$@"; do
  if [[ "${argument}" == "--no-artifact" ]]; then
    artifact_enabled=false
  else
    lane_args+=("${argument}")
  fi
done

if [[ "${#lane_args[@]}" -ne 1 ]]; then
  print_usage
  exit 2
fi
lane="${lane_args[0]}"

if [[ "${artifact_enabled}" == false ]]; then
  run_lane "${lane}"
  exit "$?"
fi

capture_source_state
if ! command_json="$(json_array "${command_argv[@]}")"; then
  artifact_warning 'cannot encode command arguments; running lane without an artifact'
  set +e
  (
    set -e
    run_lane "${lane}"
  )
  lane_exit=$?
  set -e
  exit "${lane_exit}"
fi
started_ns="$(now_epoch_ns)"
if ! stdout_path="$(mktemp "${TMPDIR:-/tmp}/frankengit-verify-stdout.XXXXXXXX")"; then
  artifact_warning 'cannot allocate stdout capture; running lane without an artifact'
  set +e
  (
    set -e
    run_lane "${lane}"
  )
  lane_exit=$?
  set -e
  exit "${lane_exit}"
fi
if ! stderr_path="$(mktemp "${TMPDIR:-/tmp}/frankengit-verify-stderr.XXXXXXXX")"; then
  artifact_warning 'cannot allocate stderr capture; running lane without an artifact'
  rm -f -- "${stdout_path}" || true
  set +e
  (
    set -e
    run_lane "${lane}"
  )
  lane_exit=$?
  set -e
  exit "${lane_exit}"
fi

set +e
(
  set -e
  run_lane "${lane}"
) > "${stdout_path}" 2> "${stderr_path}"
lane_exit=$?
set -e
finished_ns="$(now_epoch_ns)"
write_replay_artifact "${lane}" "${command_json}" "${started_ns}" "${finished_ns}" "${lane_exit}" "${stdout_path}" "${stderr_path}"

if ! cat -- "${stdout_path}"; then
  artifact_warning 'cannot replay captured stdout'
fi
if ! cat -- "${stderr_path}" >&2; then
  artifact_warning 'cannot replay captured stderr'
fi
rm -f -- "${stdout_path}" "${stderr_path}" || true
exit "${lane_exit}"
