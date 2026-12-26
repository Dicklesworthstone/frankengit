#!/usr/bin/env bash
# Source before setup. These suites need a real client and server on the
# *same* loopback interface, including Git children launched by Node/Python.
# Keep both in a fresh network namespace. Only the run directory is writable
# on the host. No ambient home, Git configuration or credentials cross over.
set -euo pipefail

oracle_suite() {
  local here repo suite root pin run base name file node bun digest
  local -a command
  here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
  repo=$(cd "$here/../../.." && pwd -P)
  if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    # The fault campaign also has a separate host build phase. Isolate
    # only the product helper that invokes Git.
    [[ ${1:-} == distributed-faults && -n ${FGE_RUN_DIR:-} ]] || exit 64
    shift
    suite="$repo/scripts/e2e/helpers/distributed_fault_matrix.py"
    command=(/usr/bin/python3 -IB "$suite")
  else
    suite=$(realpath -e -- "${BASH_SOURCE[2]}")
    command=(/bin/bash "$suite")
  fi
  if [[ -f /run/fgit-oracle/receipt.tsv && ${GIT_ORACLE_BIN:-} == /run/fgit-oracle/bin/git &&
        $(type -P git) == /run/fgit-oracle/bin/git ]]; then
    digest=$(sha256sum "$GIT_ORACLE_BIN")
    [[ ${digest%% *} == "${FGE_ORACLE_SHA256:?}" ]] || exit 69
    return
  fi

  root=${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}
  FGIT_ORACLE_PIN_MANIFEST="$here/pins.tsv" "$here/oracle.sh" verify git-2.54.0
  pin="$root/installs/git-2.54.0"
  digest=$(sed -n 's/^binary_sha256=//p' "$pin/receipt.tsv")
  [[ $digest =~ ^[0-9a-f]{64}$ ]] || exit 69
  if [[ -n ${FGE_RUN_DIR:-} ]]; then
    run=$FGE_RUN_DIR
    mkdir -p -- "$run"
  else
    base="${FGE_ARTIFACT_ROOT:-$repo/target/e2e-artifacts}/$(basename "$suite" .sh)"
    mkdir -p -- "$base"
    run=$(mktemp -d "$base/run-XXXXXXXX")
  fi
  run=$(cd "$run" && pwd -P)
  [[ $run != / && $repo/ != "$run/"* && $pin/ != "$run/"* ]] || exit 69

  # The single-node checker compares the build identity on the child
  # terminal with the driver's. Forward only its explicit labels across
  # --clearenv. Leave unknown source cleanliness indeterminate.
  # A setting that a suite documents belongs here too: one that is missing is
  # dropped without a word, and the suite runs with its default.
  local -a args=()
  for name in FGE_SEED FGE_SCHEDULE FGE_FAILPOINT FGE_ATTEMPT FGE_KEEP_TEMP \
      FGE_TARGET FGE_PROFILE FGE_RELEASE_PROFILE FGE_FEATURES FGE_REVISION_DIRTY \
      FGE_LADDER_FG_SHA FGIT_PLANT FGIT_STOCK_TRANSPORT_FOCUS FG_SOURCE CARGO_TARGET_DIR \
      FG_BENCH_{AUTHORITY_DECISIONS,CACHE_STATE,CORPUS_COMMITS,CORPUS_FILES,CORPUS_LINES} \
      FG_BENCH_{OPERATION,PYTHON,SAMPLES,SHA256SUM,SOURCE_REVISION,SOURCE_TREE,STALE_BEHIND} \
      FG_E2E_{LARGE_PUSH,REUSE_FETCHES,REUSE_TRACED_FETCHES} \
      FG_E2E_SSH_{CLONE_BYTES,DELTA_BASE_BYTES,DELTA_VERSIONS,PUSH_BYTES} \
      FG_BURST_ROUNDS FG_EXPORT_LARGE_SECONDS FG_HISTORY_LINKS FG_INDEX_KILLS FG_INDEX_STOPS FG_JOB_LONG_SECONDS \
      FG_LARGE_HISTORY FG_OUTAGE_SECONDS FG_TRANSFER_LARGE_MIB FG_WRITERS_ROUNDS \
      FGIT_INSTALLATION_BACKUP_TIMEOUT_SECS FGIT_IQ68J_STATES FGIT_ONE_COMMAND_START_TIMEOUT_SECS \
      FGIT_MANY_REF_{AA_REPEATS,COUNTS,FORMATS,NON_ATOMIC_TWIN,OPERATIONS,TAG_COUNT,TRANSPORTS}; do
    [[ -n $name && -n ${!name:-} ]] && args+=(--setenv "$name" "${!name}")
  done
  if [[ -n ${CARGO_TARGET_DIR:-} && ! $CARGO_TARGET_DIR -ef $repo/target &&
        ${suite##*/} =~ ^(first_push|ssh_transport_security|install_single_node|cross_tenant_structural|cross_tenant_timing|stock_http_receive|perf_baseline)\.sh$ ]]; then
    for file in "$CARGO_TARGET_DIR"/{release,debug}/fg; do
      [[ -n ${FG_BIN:-} || ! -x $file ]] || FG_BIN=$file
    done
    file=$CARGO_TARGET_DIR/release/fgit-benchmark
    [[ -n ${FG_BENCH_DRIVER_BINARY:-} || ! -x $file ]] || FG_BENCH_DRIVER_BINARY=$file
  fi
  if [[ -z ${FG_MCP_BIN:-} && -n ${FG_BIN:-} && -x "$(dirname "$FG_BIN")/fg-mcp" ]]; then
    FG_MCP_BIN="$(dirname "$FG_BIN")/fg-mcp"
  fi
  for name in FG_BIN FG_MCP_BIN OLD_FG_BIN UNSEEN_END_FG_BIN FG_BENCH_FG_BINARY FG_BENCH_DRIVER_BINARY FGE_NODE FGE_CHROME; do
    [[ -n ${!name:-} ]] || continue
    file=$(realpath -ms -- "${!name}")
    if [[ -f $file && -x $file ]]; then
      args+=(--ro-bind "$file" "$file" --setenv "$name" "$file")
    else
      printf 'oracle suite requires an executable %s\n' "$name" >&2
      exit 69
    fi
  done
  if node=$(type -P node); then
    args+=(--ro-bind "$node" /run/bin/node)
  fi
  if bun=$(type -P bun); then
    args+=(--ro-bind "$bun" /run/bin/bun)
  fi
  if [[ -L $repo/web/node_modules ]] && file=$(realpath -e -- "$repo/web/node_modules" 2>/dev/null); then
    args+=(--ro-bind "$file" "$file")
    if [[ -f $(dirname "$file")/package.json ]]; then
      args+=(--ro-bind "$(dirname "$file")/package.json" "$(dirname "$file")/package.json")
      args+=(--setenv FRANKENGIT_WEB_HOME "$(dirname "$(dirname "$file")")")
    fi
  fi
  if [[ -L $repo/web/out ]] && file=$(realpath -e -- "$repo/web/out" 2>/dev/null); then
    args+=(--ro-bind "$file" "$file")
  fi
  # This suite fills up a disk for real, and nothing inside can mount one.
  if [[ ${suite##*/} == index_maintenance_outage.sh ]]; then
    for name in http-sha1 http-sha256 mcp-sha1 mcp-sha256; do
      args+=(--perms 0700 --size 65536 --tmpfs "/run/small/$name")
    done
  fi
  # Some helpers clear GIT_* when constructing a clean client environment.
  # Restore the oracle's configure prefix inside the namespace so even
  # these children can find remote-http and their templates.
  exec bwrap --die-with-parent --unshare-all --new-session --clearenv \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
    --symlink usr/lib64 /lib64 --symlink usr/sbin /sbin \
    --ro-bind /etc/passwd /etc/passwd --ro-bind /etc/group /etc/group \
    --ro-bind /etc/hosts /etc/hosts --ro-bind /etc/services /etc/services \
    --ro-bind /etc/nsswitch.conf /etc/nsswitch.conf --ro-bind-try /etc/alternatives /etc/alternatives \
    --proc /proc --dev /dev --tmpfs /tmp \
    --ro-bind-try /etc/ssh/ssh_config /etc/ssh/ssh_config --dir /etc/ssh/ssh_config.d \
    --ro-bind "$repo" "$repo" --bind "$run" "$run" \
    --ro-bind "$pin" /run/fgit-oracle --ro-bind "$pin/bin/git" /usr/bin/git \
    --symlink /run/fgit-oracle /prefix \
    --setenv PATH /run/fgit-oracle/bin:/run/fgit-oracle/libexec/git-core:/run/bin:/usr/bin:/bin \
    --setenv HOME /tmp --setenv LC_ALL C.UTF-8 --setenv FGE_RUN_DIR "$run" \
    --setenv FGIT_ORACLE_ROOT "$root" --setenv FGE_ORACLE_SHA256 "$digest" \
    --setenv GIT_ORACLE_BIN /run/fgit-oracle/bin/git \
    --setenv GIT_EXEC_PATH /run/fgit-oracle/libexec/git-core \
    --setenv GIT_TEMPLATE_DIR /run/fgit-oracle/share/git-core/templates \
    --setenv GIT_CONFIG_NOSYSTEM 1 --setenv GIT_CONFIG_GLOBAL /dev/null \
    --setenv GIT_ASKPASS /bin/false --setenv GIT_TERMINAL_PROMPT 0 \
    --setenv GIT_HTTP_USER_AGENT 'frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)' \
    "${args[@]}" --chdir "$repo" -- "${command[@]}" "$@"
}
oracle_suite "$@"
