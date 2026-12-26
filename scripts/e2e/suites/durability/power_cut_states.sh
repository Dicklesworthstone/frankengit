#!/usr/bin/env bash
# e2e: frankengit-power-cut-states-suite-i3dqf POSIX power-cut state generator
# and oracle across push, merge, branch deletion, token revocation, approval,
# webhook settlement, outbox compaction, backup, GC, pack publication,
# checkpoint, and first start of an existing store (SHA-1 & SHA-256).
set -euo pipefail
# shellcheck source=../../oracle/suite.sh
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init durability-power-cut-states
fge_kind e2e-binary
fge_context bead frankengit-power-cut-states-suite-i3dqf
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'These states follow from the calls the server made in this run and from what POSIX allows. A disk that lies about a sync, damaged sectors and network file systems are not covered.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "$FG_BIN" && -n "${CARGO_TARGET_DIR:-}" && -x "${CARGO_TARGET_DIR}/debug/fg" ]]; then
    FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
    fge_fail PWR-CUT-001 'FG_BIN must name an executable fg binary'
    exit 1
fi
fge_assert_cmd PWR-CUT-001 'FG_BIN is executable' test -x "$FG_BIN"
fge_assert_cmd PWR-CUT-002 'python3 and pinned git oracle are available' \
    bash -c 'command -v python3 >/dev/null && test -x "$0"' "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

# AC 7: If no tracer is available, record typed unsupported and stop cleanly (never pass blindly).
if [[ "${POWER_CUT_DISABLE_TRACER:-0}" == "1" || "${FGE_FAILPOINT:-}" == "no_tracer" ]] || ! command -v strace >/dev/null 2>&1; then
    fge_unsupported PWR-CUT-TRACER 'strace tracer unavailable; power-cut suite refuses to pass without tracing'
    exit 1
fi
if ! strace -f -e trace=io_uring_setup -e inject=io_uring_setup:error=ENOSYS -o /dev/null /bin/true >/dev/null 2>&1; then
    fge_unsupported PWR-CUT-TRACER 'ptrace/strace blocked in this environment; power-cut suite refuses to pass without tracing'
    exit 1
fi
fge_assert_cmd PWR-CUT-003 'strace tracer with io_uring ENOSYS injection is available' \
    strace -f -e trace=io_uring_setup -e inject=io_uring_setup:error=ENOSYS -o /dev/null /bin/true

# Unit self-tests for trace algebra, pruning, AC 2 planted fault, AC 3 determinism, AC 5-7, AC 9.
fge_assert_cmd PWR-CUT-004 'power_cut_states helper unit tests pass' \
    python3 -IB "$E2E_ROOT/helpers/test_power_cut_states.py" -v

WORK="$(fge_tempdir power-cut-states)"
SHA="$(fge__git_revision "$REPO_ROOT")"
FORMATS="${POWER_CUT_FORMATS:-sha1,sha256}"
SEED="${POWER_CUT_SEED:-20261225}"
MAX_DISK_MIB="${POWER_CUT_MAX_DISK_MIB:-512}"
SHARDS="${POWER_CUT_SHARDS:-git_writes merge_approval auth_startup pack_publication pack_planted_fault checkpoint webhook_backup_gc}"

fge_phase action

COMBINED_NDJSON_REL="power_cut_states.ndjson"
COMBINED_NDJSON="$FGE_ARTIFACT_DIR/$COMBINED_NDJSON_REL"
: > "$COMBINED_NDJSON"

OVERALL_RC=0
IFS=',' read -r -a FORMAT_LIST <<< "$FORMATS"
for FMT in "${FORMAT_LIST[@]}"; do
    for SHARD in $SHARDS; do
        SHARD_TAG="${SHARD}_${FMT}"
        SHARD_WORK="$WORK/$SHARD_TAG"
        SHARD_NDJSON="$FGE_ARTIFACT_DIR/power_cut_${SHARD_TAG}.ndjson"
        SHARD_SUMMARY="$FGE_ARTIFACT_DIR/power_cut_${SHARD_TAG}_summary.json"
        SHARD_RC=0
        SHARD_EXTRA=()
        if [[ "$SHARD" == "pack_checkpoint" ]]; then
            SHARD_EXTRA+=(--plant-missing-pack-sync)
        fi
        fge_capture "power-cut-${SHARD_TAG}" \
            python3 -IB "$E2E_ROOT/helpers/power_cut_states.py" \
            --fg "$FG_BIN" \
            --git "$GIT_ORACLE_BIN" \
            --work "$SHARD_WORK" \
            --ndjson "$SHARD_NDJSON" \
            --summary-json "$SHARD_SUMMARY" \
            --sha "$SHA" \
            --formats "$FMT" \
            --shard "$SHARD" \
            --seed "$SEED" \
            --max-disk-mib "$MAX_DISK_MIB" \
            "${SHARD_EXTRA[@]}" || SHARD_RC=$?

        if [[ -f "$SHARD_NDJSON" ]]; then
            cat "$SHARD_NDJSON" >> "$COMBINED_NDJSON"
            fge_artifact "power_cut_${SHARD_TAG}.ndjson" "power_cut_${SHARD_TAG}_ndjson"
        fi
        if [[ -f "$SHARD_SUMMARY" ]]; then
            fge_artifact "power_cut_${SHARD_TAG}_summary.json" "power_cut_${SHARD_TAG}_summary_json"
        fi
        if [[ "$SHARD_RC" -eq 77 ]]; then
            fge_unsupported "PWR-CUT-SHARD-${SHARD_TAG}" "shard ${SHARD_TAG} reported tracer unsupported"
            OVERALL_RC=1
        else
            fge_assert_exit "PWR-CUT-SHARD-${SHARD_TAG}" 0 "$SHARD_RC" "power-cut shard ${SHARD} passes for ${FMT}"
            if [[ "$SHARD_RC" -ne 0 ]]; then
                OVERALL_RC=1
            fi
        fi
    done
done

# Optional AC 1 before-fg negative control (when BEFORE_FG_BIN is set).
BEFORE_BIN="${BEFORE_FG_BIN:-${OLD_FG_BIN:-}}"
if [[ -n "$BEFORE_BIN" && -x "$BEFORE_BIN" ]]; then
    BEFORE_SHA="${BEFORE_FG_SHA:-0aa6090db}"
    BEFORE_NDJSON="$FGE_ARTIFACT_DIR/power_cut_before_control.ndjson"
    BEFORE_SUMMARY="$FGE_ARTIFACT_DIR/power_cut_before_control_summary.json"
    BEFORE_RC=0
    fge_context before_fg_digest "$(fge_digest_file "$BEFORE_BIN")"
    fge_capture power-cut-before-control \
        python3 -IB "$E2E_ROOT/helpers/power_cut_states.py" \
        --fg "$FG_BIN" \
        --git "$GIT_ORACLE_BIN" \
        --work "$WORK/before_control" \
        --ndjson "$BEFORE_NDJSON" \
        --summary-json "$BEFORE_SUMMARY" \
        --sha "$SHA" \
        --formats "sha1" \
        --shard "before_only" \
        --seed "$SEED" \
        --max-disk-mib "$MAX_DISK_MIB" \
        --before-fg "$BEFORE_BIN" \
        --before-sha "$BEFORE_SHA" || BEFORE_RC=$?
    if [[ -f "$BEFORE_NDJSON" ]]; then
        cat "$BEFORE_NDJSON" >> "$COMBINED_NDJSON"
        fge_artifact "power_cut_before_control.ndjson" power_cut_before_control_ndjson
    fi
    if [[ -f "$BEFORE_SUMMARY" ]]; then
        fge_artifact "power_cut_before_control_summary.json" power_cut_before_control_summary_json
    fi
    fge_assert_exit PWR-CUT-BEFORE 0 "$BEFORE_RC" "before-fg (${BEFORE_SHA}) negative control catches 9kt0k, iq68j, and owayu"
fi

# Verify AC 5 union coverage across shards: all 8 required DELIVER operations covered per format.
fge_assert_cmd PWR-CUT-AC5 'all 8 required DELIVER operations have post-reply power-cut coverage' \
    python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, sys.argv[1])
import power_cut_states as pcs
art = pathlib.Path(sys.argv[2])
formats = [f.strip() for f in sys.argv[3].split(",") if f.strip()]
by_fmt = {f: set() for f in formats}
for p in sorted(art.glob("power_cut_*_summary.json")):
    if "before_control" in p.name:
        continue
    doc = json.loads(p.read_text(encoding="utf-8"))
    for s in doc.get("shards", []):
        if s["format"] in by_fmt:
            by_fmt[s["format"]].update(s.get("post_reply_covered", []))
for f in formats:
    pcs.check_required_operations_covered(by_fmt[f])
print("COVERED:", {k: sorted(v) for k, v in by_fmt.items()})
' "$E2E_ROOT/helpers" "$FGE_ARTIFACT_DIR" "$FORMATS"

fge_artifact "$COMBINED_NDJSON_REL" power_cut_states_ndjson

fge_phase assert
fge_assert_exit PWR-CUT-005 0 "$OVERALL_RC" 'all power-cut shards passed'
fge_assert_file PWR-CUT-006 "$COMBINED_NDJSON" 'combined per-step NDJSON log exists and is non-empty'
