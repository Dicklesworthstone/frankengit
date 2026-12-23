#!/usr/bin/env bash
# Random Git sessions against fg and against the pinned stock Git, side by side,
# over HTTP, SSH and git://, protocols 0, 1 and 2, SHA-1 and SHA-256. Bead:
# frankengit-generated-git-sessions-2zmpv. The rules are in
# scripts/e2e/helpers/generated_sessions.py.
#
# Usage: FG_BIN=/abs/fg generated_sessions.sh [--per-format 300] [--workers N]
#          [--first-seed 1] [--kills 15] [--history-seconds 35]
# A difference prints one line that replays it:
#   generated_sessions.py --fg FG --work NEW_DIR --ndjson LOG replay sha1 ssh '<steps>'
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init transport-generated-sessions
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-generated-git-sessions-2zmpv
fge_context evidence_class differential
SOURCE_SHA="$(fge__git_revision "$REPO_ROOT")"
fge_context git_sha "$SOURCE_SHA"
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Covers the commands in the generator and nothing else. One server process per session on loopback. A killed process is not a power cut.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd GENSESS-001 'FG_BIN names an executable prebuilt fg binary' \
  test -f "$FG_BIN" -a -x "$FG_BIN"
[[ -f "$FG_BIN" && -x "$FG_BIN" ]] || exit 1
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

PER_FORMAT=300
FIRST_SEED=1
KILLS=15
HISTORY_SECONDS=35
WORKERS=$(($(nproc) / 6))
[[ $WORKERS -ge 4 ]] || WORKERS=4
[[ $WORKERS -le 20 ]] || WORKERS=20
while [[ $# -gt 0 ]]; do
  case "$1" in
    --per-format) PER_FORMAT="$2"; shift 2 ;;
    --workers) WORKERS="$2"; shift 2 ;;
    --first-seed) FIRST_SEED="$2"; shift 2 ;;
    --kills) KILLS="$2"; shift 2 ;;
    --history-seconds) HISTORY_SECONDS="$2"; shift 2 ;;
    *) fge_die "unknown option: $1" ;;
  esac
done
fge_context sessions_per_format "$PER_FORMAT"
fge_context workers "$WORKERS"
fge_context first_seed "$FIRST_SEED"

HELPERS="$E2E_ROOT/helpers"
WORK="$(fge_tempdir generated-sessions)"
# The sandbox's own /tmp is memory. The sessions need a few GiB for minutes, and
# the printed line replays a failure, so no session folder has to reach a disk.
SESSIONS="$(mktemp -d /tmp/generated-sessions.XXXXXX)"
fge_context session_storage 'memory (tmpfs of the sandbox)'
RECORDS="$(fge_artifact_path generated_sessions.ndjson)"
HISTORIES="$(fge_artifact_path generated_histories.ndjson)"
sessions() {
  local name="$1"
  shift
  python3 -IB "$HELPERS/generated_sessions.py" --fg "${SESSIONS_FG:-$FG_BIN}" --work "$SESSIONS/$name" \
    --source-sha "$SOURCE_SHA" --workers "$WORKERS" --first-seed "$FIRST_SEED" "$@"
}

fge_phase action
fge_run helper-tests python3 -B "$HELPERS/test_generated_sessions.py" || true
fge_assert_eq GENSESS-002 0 "$FGE_LAST_EXIT" \
  'shrinking, the list of intended differences, the search for hidden refs and the linearizability check work on fixed inputs'

regress=0
fge_capture regressions sessions regressions --ndjson "$RECORDS" regress || regress=$?
fge_assert_exit GENSESS-003 0 "$regress" \
  'the shrunk session of every defect found so far agrees with stock Git, and each intended difference shows'

# Without the list, the sessions that show an intended difference must fail.
: >"$WORK/no-intended-differences.tsv"
grep -v $'\tsame\t' "$HELPERS/generated_sessions_regressions.tsv" >"$WORK/intended-only.tsv"
control=0
fge_capture intended-control sessions control --ndjson "$WORK/control.ndjson" \
  --intended "$WORK/no-intended-differences.tsv" \
  regress --regressions "$WORK/intended-only.tsv" || control=$?
fge_assert_exit GENSESS-004 1 "$control" \
  'an intended difference passes only while its line is in the list'

# An fg that says it hides refs and does not: every session with hidden refs must fail.
HIDDEN="$WORK/hidden.tsv"
grep '^hidden-' "$HELPERS/generated_sessions_regressions.tsv" >"$HIDDEN"
cat >"$WORK/fg-ignores-hiding" <<EOF
#!/usr/bin/env bash
if [[ "\$1" == hidden-refs ]]; then echo '{"committed":true,"committed_policy_epoch":2}'; exit 0; fi
exec $(printf %q "$FG_BIN") "\$@"
EOF
chmod 700 "$WORK/fg-ignores-hiding"
SESSIONS_FG="$WORK/fg-ignores-hiding" fge_capture hidden-control sessions hidden-control \
  --ndjson "$WORK/hidden-control.ndjson" --explain 0 regress --regressions "$HIDDEN" || true
fge_assert_eq GENSESS-009 "$(($(wc -l <"$HIDDEN") * 2))" \
  "$(grep -c '^FAIL hidden-.*an answer of fg shows a hidden ref' "$FGE_LAST_STDOUT_FILE" || true)" \
  'every session with hidden refs fails when fg does not apply the rules'
fge_assert_cmd GENSESS-010 'the search for hidden refs finds the one that stock Git itself names' \
  python3 -IB -c 'import json, sys; rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]; sys.exit(0 if sum(1 for r in rows if r.get("stock_shows") == ["refs/x/y/z"]) == 2 else 1)' "$RECORDS"

campaign=0
fge_capture campaign sessions campaign --ndjson "$RECORDS" \
  campaign --per-format "$PER_FORMAT" || campaign=$?
history=0
fge_capture histories sessions histories --ndjson "$HISTORIES" \
  history --kills "$KILLS" --seconds "$HISTORY_SECONDS" || history=$?

fge_phase assert
fge_assert_exit GENSESS-005 0 "$campaign" \
  'no unexpected difference, no harness error, every kind of step was compared, repeated seeds are equal'
fge_assert_exit GENSESS-006 0 "$history" \
  'with 5 clients and random kills every branch history is linearizable, and a planted loss is found'
fge_assert_eq GENSESS-007 "$((PER_FORMAT * 2))" \
  "$(python3 -IB -c 'import json, sys; print(len({r["seed"] for line in open(sys.argv[1], encoding="utf-8") if line.strip() for r in (json.loads(line),) if isinstance(r.get("seed"), int) and r["seed"] >= 0}))' "$RECORDS")" \
  'every planned session left records'
fge_assert_cmd GENSESS-008 'the logs hold no credential and no repository id' \
  bash -c '! grep -Eq "Bearer|(11){16}|(22){16}|(33){16}" "$@"' _ "$RECORDS" "$HISTORIES"
fge_artifact "$RECORDS" generated-session-steps
fge_artifact "$HISTORIES" generated-histories

fge_phase teardown
