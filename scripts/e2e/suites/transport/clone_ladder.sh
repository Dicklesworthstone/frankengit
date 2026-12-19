#!/usr/bin/env bash
# benchmark: clone-at-size ladder (frankengit-epic-zy8q.53).
#
# For every rung of clone_ladder.tsv, runs a stock `git clone --mirror` with
# the pinned Git oracle over loopback smart HTTP against a SEPARATE
# `fg serve-http` process (the public forge's pack flags, recorded per record),
# and `fg export`, on the rung's own storage root. Outcomes: pass, refusal (fg
# logged a typed cause) or failure (timeout, disconnect, mismatch, crash, or a
# refusal whose cause was not logged: cause_unlogged). The gate that reads the
# results counts a refusal as a failure.
#
# This is a benchmark: rungs reach ~182 GiB of expanded history, so the default
# e2e lane does not select it (clone_ladder_smoke.sh keeps the harness itself
# exercised there). Rung storage roots are created beforehand with
#   python3 scripts/e2e/helpers/clone_ladder.py prepare ...
# because rungs above 16,384 MiB cannot be imported in one run; each root
# records how it was made in <root>/<rung>/prepare.json.
#
# Inputs (all required; the lane refuses to guess):
#   FG_BIN                   the fg binary under test (a release build)
#   FGE_LADDER_FG_SHA        the source commit FG_BIN was built from
#   FGE_LADDER_ROOT          directory holding <rung>/storage for every rung
#   FGE_LADDER_LIVE_CONFIG   this host's live storage roots and listeners
#                            ("storage<TAB>/abs" / "listen<TAB>host:port"); a
#                            rung that overlaps one refuses before any start
# Optional: FGE_LADDER_RUNGS (comma list), FGE_LADDER_EVIDENCE (copy the
# NDJSON there, e.g. docs/evidence/clone-ladder-<date>.ndjson).
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init clone-ladder
fge_context helper_runtime python3
fge_kind benchmark
fge_context bead frankengit-epic-zy8q.53
fge_context evidence_class benchmark_release_binary_pinned_oracle
fge_context non_claim 'Loopback only on one host; one run per rung and stage; wall times are this host under its load at that moment, not a throughput claim. Rungs above the 16,384 MiB envelope measure the envelope refusal, not a larger capability.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd LADDER-001 'FG_BIN names a prebuilt fg binary' test -x "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'
for required in FGE_LADDER_FG_SHA FGE_LADDER_ROOT FGE_LADDER_LIVE_CONFIG; do
  [ -n "${!required:-}" ] || fge_die "$required is required"
done
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context fg_sha "$FGE_LADDER_FG_SHA"
fge_capture oracle-verify "$E2E_ROOT/oracle/oracle.sh" verify git-2.54.0 || true
fge_assert_exit LADDER-002 0 "$FGE_LAST_EXIT" 'the pinned Git 2.54.0 oracle verifies'
[[ "$FGE_LAST_EXIT" == 0 ]] || fge_die 'the pinned Git oracle is required'
oracle_install="$(realpath "${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}/installs/git-2.54.0")"
fge_assert_cmd LADDER-003 'the pinned oracle has its HTTP helper' \
  test -x "$oracle_install/libexec/git-core/git-remote-http"
WORK="$(fge_tempdir clone-ladder)"
fge_preserve "$WORK" 'per-rung client/server transcripts, mirrors and exported packs'
OUT="$WORK/clone-ladder.ndjson"
rung_args=()
[ -n "${FGE_LADDER_RUNGS:-}" ] && rung_args=(--rungs "$FGE_LADDER_RUNGS")

fge_phase action
fge_capture ladder python3 "$E2E_ROOT/helpers/clone_ladder.py" run \
  --fg "$FG_BIN" --fg-sha "$FGE_LADDER_FG_SHA" \
  --manifest "$E2E_ROOT/suites/transport/clone_ladder.tsv" \
  --root "$FGE_LADDER_ROOT" --live-config "$FGE_LADDER_LIVE_CONFIG" \
  --git "$oracle_install/bin/git" --git-exec-path "$oracle_install/libexec/git-core" \
  --out "$OUT" --work "$WORK/runs" "${rung_args[@]}" || true
LADDER_RC=$FGE_LAST_EXIT

fge_phase assert
fge_capture coverage python3 - "$E2E_ROOT/helpers" "$OUT" "$E2E_ROOT/suites/transport/clone_ladder.tsv" \
  "${FGE_LADDER_RUNGS:-}" <<'PY' || true
import json, pathlib, sys
helpers, out, manifest, selected = sys.argv[1:5]
sys.path.insert(0, helpers)
import clone_ladder
records = [json.loads(line) for line in open(out)] if pathlib.Path(out).exists() else []
wanted = [r.rung for r in clone_ladder.load_manifest(pathlib.Path(manifest))]
if selected:
    wanted = [r for r in wanted if r in selected.split(",")]
seen = {(r["rung"], r["stage"]) for r in records}
missing = [(r, s) for r in wanted for s in ("clone", "export") if (r, s) not in seen]
absent = [f for r in records for f in clone_ladder.RECORD_FIELDS if f not in r]
for r in records:
    print(r["rung"], r["stage"], r["outcome"], r.get("refusal_cause") or r.get("failure_kind") or "", r.get("elapsed_ms"))
print("MISSING", missing)
print("ABSENT_FIELDS", sorted(set(absent)))
sys.exit(1 if missing or absent else 0)
PY
fge_assert_exit LADDER-004 0 "$FGE_LAST_EXIT" 'every selected rung recorded both stages with every log field'
fge_assert_exit LADDER-005 0 "$LADDER_RC" 'every rung and stage is a pass (a refusal counts as a failure)'
if [ -n "${FGE_LADDER_EVIDENCE:-}" ]; then
  cp "$OUT" "$FGE_LADDER_EVIDENCE"
  fge_context evidence_copy "$FGE_LADDER_EVIDENCE"
fi
fge_context repo_root "$REPO_ROOT"

fge_phase teardown
