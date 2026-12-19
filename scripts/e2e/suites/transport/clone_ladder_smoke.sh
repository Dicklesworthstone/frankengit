#!/usr/bin/env bash
# e2e: clone-ladder harness smoke (frankengit-epic-zy8q.53).
#
# Keeps the clone-at-size harness exercised in ./scripts/verify.sh e2e with a
# generated repository of a few hundred MiB: the classifier and live-target
# guard unit tests, one rung prepared with `fg import`, the live-target guard
# refusing a run whose storage root is declared live (nothing starts) next to
# the permitted twin, and both stages (stock `git clone --mirror` over loopback
# smart HTTP, and `fg export`) passing with refs, object set and fsck --strict
# checked. The full ladder is scripts/e2e/suites/transport/clone_ladder.sh.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init clone-ladder-smoke
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-epic-zy8q.53
fge_context evidence_class e2e_binary_stock_client
fge_context git_version "$($GIT_ORACLE_BIN --version)"
fge_context non_claim 'One generated repository of a few hundred MiB on loopback; exercises the ladder harness, not the size limit the full ladder measures.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd LADDER-SMOKE-001 'FG_BIN names a prebuilt fg binary' test -x "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'
LADDER="$E2E_ROOT/helpers/clone_ladder.py"
GIT="$GIT_ORACLE_BIN"
WORK="$(fge_tempdir clone-ladder-smoke)"
fge_preserve "$WORK" 'generated repository, rung storage, transcripts and NDJSON records'
export TMPDIR="$WORK"

fge_capture unit python3 "$E2E_ROOT/helpers/test_clone_ladder.py" || true
fge_assert_exit LADDER-SMOKE-002 0 "$FGE_LAST_EXIT" 'classifier, live-target guard and manifest unit tests pass'

fge_capture generate python3 "$LADDER" generate --git "$GIT" --out "$WORK/source.git" \
  --commits 120 --files 3 --file-kib 1024 || true
fge_assert_exit LADDER-SMOKE-003 0 "$FGE_LAST_EXIT" 'a deterministic 120-commit history of three 1 MiB files is generated'
COMMIT="$(tr -d '\n' <"$FGE_LAST_STDOUT_FILE")"

{
  head -n 1 <(grep -v '^#' "$E2E_ROOT/suites/transport/clone_ladder.tsv")
  python3 "$LADDER" describe --git "$GIT" --source-git "$WORK/source.git" --commit "$COMMIT" \
    --rung smoke --repository generated --source generated
} >"$WORK/manifest.tsv"
fge_assert_cmd LADDER-SMOKE-004 'the rung manifest row describes the generated history' \
  grep -q "^smoke	generated	$COMMIT	" "$WORK/manifest.tsv"
printf 'storage\t%s\n' "$WORK/not-the-ladder" >"$WORK/live-elsewhere.tsv"
printf 'storage\t%s\n' "$WORK/ladder/smoke/storage" >"$WORK/live-is-ladder.tsv"

fge_capture prepare python3 "$LADDER" prepare --fg "$FG_BIN" --manifest "$WORK/manifest.tsv" \
  --root "$WORK/ladder" --live-config "$WORK/live-elsewhere.tsv" --git "$GIT" \
  --rung smoke --source-git "$WORK/source.git" || true
fge_assert_exit LADDER-SMOKE-005 0 "$FGE_LAST_EXIT" 'fg import prepares the rung storage root and records how'

run_ladder() {
  python3 "$LADDER" run --fg "$FG_BIN" --fg-sha "${FGE_LADDER_FG_SHA:-unrecorded}" \
    --manifest "$WORK/manifest.tsv" --root "$WORK/ladder" --live-config "$1" --git "$GIT" \
    --out "$WORK/$2.ndjson" --work "$WORK/$2-runs" --clone-timeout 900 --export-timeout 900
}

fge_phase action
fge_capture refused run_ladder "$WORK/live-is-ladder.tsv" refused || true
fge_assert_exit LADDER-SMOKE-006 3 "$FGE_LAST_EXIT" 'a run whose rung storage root is declared live refuses before starting'
fge_assert_contains LADDER-SMOKE-007 "$FGE_LAST_STDERR" 'overlaps live storage root' 'the refusal names the overlapping live root'
fge_assert_cmd LADDER-SMOKE-008 'the refused run started nothing and wrote no record' \
  test ! -e "$WORK/refused-runs" -a ! -e "$WORK/refused.ndjson"

fge_capture permitted run_ladder "$WORK/live-elsewhere.tsv" permitted || true
fge_assert_exit LADDER-SMOKE-009 0 "$FGE_LAST_EXIT" 'the permitted twin runs both stages and every record is a pass'

fge_phase assert
fge_capture records python3 - "$E2E_ROOT/helpers" "$WORK/permitted.ndjson" <<'PY' || true
import json, sys
sys.path.insert(0, sys.argv[1])
import clone_ladder
records = [json.loads(line) for line in open(sys.argv[2])]
stages = sorted(r["stage"] for r in records)
assert stages == ["clone", "export"], stages
for r in records:
    missing = [f for f in clone_ladder.RECORD_FIELDS if f not in r]
    assert not missing, missing
    assert r["outcome"] == "pass", r
    assert r["refs_equal"] is True and r["objects_equal"] is True and r["fsck_result"] == "clean", r
    assert r["bytes_out"] and r["elapsed_ms"] is not None and r["peak_rss_bytes"], r
    assert r["schema"] == clone_ladder.SCHEMA and r["git_version"], r
    print(r["stage"], r["outcome"], r["elapsed_ms"], "ms", r["bytes_out"], "bytes")
PY
fge_assert_exit LADDER-SMOKE-010 0 "$FGE_LAST_EXIT" 'clone and export records carry every log field, equal refs and objects, and a clean fsck'

fge_phase teardown
