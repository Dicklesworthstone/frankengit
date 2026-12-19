#!/usr/bin/env bash
# FG-090: Compatibility ledger generator (executable matrix and generated release claims).
#
# Drives:
# 1. Three-way parity check: docs/GIT_COMPATIBILITY_MATRIX.md (57 target rows) <->
#    registries/compatibility_ledger.tsv <-> crates/fgit-evidence/src/compat_ledger.rs;
# 2. Helper unit tests covering the deterministic status lattice, staleness/profile/revision
#    demotion, FG-055 claim routing, and planted negative controls;
# 3. Real live differential fixture campaign using prebuilt `fg` (`FG_BIN`) and pinned Git
#    to produce actual `e2e.ndjson` verdict artifacts on disk, feed them through the production
#    compatibility-ledger generator, prove honest partial/missing reporting (`GCM-035` archive
#    missing; planned/out-of-scope visible & non-blocking), and prove a seeded live behavior
#    regression demotes its row and blocks its release claim.
#
# Never invokes cargo or compiles inside this e2e-binary suite.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "${E2E_ROOT}/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init release-compat-ledger
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg090-compat-ledger-u9y9
fge_context evidence_class compatibility_ledger_gate
fge_context rust_conformance crates/fgit-evidence/tests/compat_ledger.rs
fge_context non_claim "Consumes live real-fg e2e.ndjson artifacts from five required-v1 differential suites plus a seeded live behavior-regression run, enforces 3-way 57-row parity against docs/GIT_COMPATIBILITY_MATRIX.md and crates/fgit-evidence/src/compat_ledger.rs, and exercises planted structural/optimistic-edit/zero-run/staleness controls. Full Rust FG-055 EvidenceRecord framing tests live in crates/fgit-evidence/tests/compat_ledger.rs rather than spawning nested cargo builds inside this e2e-binary suite."

FG_BIN=${FG_BIN:-}
fge_phase setup
fge_assert_cmd FG-090-PREBUILT 'FG_BIN names an executable prebuilt fg binary' \
  test -n "${FG_BIN}" -a -x "${FG_BIN}"
[[ -f "$FG_BIN" && -x "$FG_BIN" ]] || fge_die 'FG_BIN must name a prebuilt executable'

fge_assert_file FG-090-REGISTRY "${REPO_ROOT}/registries/compatibility_ledger.tsv"
fge_assert_file FG-090-MATRIX "${REPO_ROOT}/docs/GIT_COMPATIBILITY_MATRIX.md"
fge_assert_file FG-090-RUST-SRC "${REPO_ROOT}/crates/fgit-evidence/src/compat_ledger.rs"
fge_assert_file FG-090-RUST-TEST "${REPO_ROOT}/crates/fgit-evidence/tests/compat_ledger.rs"

WORK="$(fge_tempdir release-compat-ledger)"
REPORT="${WORK}/fg090_live_report.json"

fge_phase action
unit_rc=0
fge_capture fg090-unit \
  env PYTHONPATH="${REPO_ROOT}" python3 -B -m unittest \
  scripts/e2e/helpers/test_compat_ledger.py -v || unit_rc=$?
fge_assert_exit FG-090-UNIT-EXIT 0 "${unit_rc}" \
  'compat_ledger.py unit tests (lattice, 57-row parity, planted negatives, exit codes) pass'

live_args=(
  live-campaign
  --repo-root "${REPO_ROOT}"
  --fg-bin "${FG_BIN}"
  --workdir "${WORK}/campaign"
  --report-out "${REPORT}"
)
if [[ -n "${FGIT_ORACLE_ROOT:-}" ]]; then
  live_args+=(--oracle-root "${FGIT_ORACLE_ROOT}")
fi

live_rc=0
fge_capture fg090-live \
  env PYTHONPATH="${REPO_ROOT}" python3 -B \
  "${REPO_ROOT}/scripts/e2e/helpers/compat_ledger.py" "${live_args[@]}" || live_rc=$?
fge_assert_exit FG-090-LIVE-EXIT 0 "${live_rc}" \
  'live FG-090 differential artifact ingestion, seeded regression demotion, and planted negatives pass'
fge_assert_file FG-090-REPORT "${REPORT}"

# Emit context fields and per-gate assertions bound to exact digests and transitions.
eval_out="$(
  python3 -B - "${REPORT}" <<'PY'
import json, shlex, sys
rep = json.load(open(sys.argv[1], encoding="utf-8"))
print("FG_SHA=" + shlex.quote(rep["fg_sha256"]))
print("GIT_VER=" + shlex.quote(rep["git_version"]))
print("TARGET_DIGEST=" + shlex.quote(rep["parity"]["target_row_set_digest"]))
print("PARTIAL_DIGEST=" + shlex.quote(rep["partial_ledger_digest"]))
print("CLEAN_DIGEST=" + shlex.quote(rep["scoped_clean_digest"]))
print("REGRESSED_DIGEST=" + shlex.quote(rep["scoped_regressed_digest"]))
print("ROW_COUNT=" + shlex.quote(str(rep["parity"]["row_count"])))
print("PARTIAL_OK=" + ("1" if all(rep["partial_checks"].values()) else "0"))
print("SCOPED_OK=" + ("1" if all(rep["scoped_checks"].values()) else "0"))
print("NEG_OK=" + ("1" if all(v["caught"] for v in rep["negatives"].values()) else "0"))
print("ALL_OK=" + ("1" if rep["all_passed"] else "0"))
print("PARTIAL_DETAIL=" + shlex.quote(json.dumps(rep["partial_checks"], sort_keys=True)))
print("SCOPED_DETAIL=" + shlex.quote(json.dumps(rep["scoped_checks"], sort_keys=True)))
print("NEG_DETAIL=" + shlex.quote(json.dumps(rep["negatives"], sort_keys=True)))
PY
)"
eval "${eval_out}"

fge_context fg_sha256 "${FG_SHA}"
fge_context git_version "${GIT_VER}"
fge_context release_profile single-node
fge_context target_row_set_digest "${TARGET_DIGEST}"
fge_context generated_partial_digest "${PARTIAL_DIGEST}"
fge_context generated_clean_digest "${CLEAN_DIGEST}"
fge_context generated_regressed_digest "${REGRESSED_DIGEST}"

# Exercise the compiled evaluator on the unchanged logs from the live
# campaign. The full registry stays pinned even for the seeded regression.
# Neither partial selection can legitimately emit release claims.
candidate=$(fge__git_revision "$REPO_ROOT")
fge_assert_eq FG-090-NATIVE-BINARY "$FG_SHA" "$(fge_digest_file "$FG_BIN")" \
  'the native ledger uses the same binary as the producer campaign'
for selection in partial regressed; do
  input="$WORK/native-$selection"
  mkdir "$input"
  for suite in node_first_clone node_first_push node_sha256_repo_roundtrip node_tag_lifecycle transport_smart_http_smoke; do
    slug=scripts_e2e_suites_$suite
    if [[ $selection == regressed && $suite == node_tag_lifecycle ]]; then
      slug=seeded_tag_regression
    fi
    cp "$WORK/campaign/producers/$slug/e2e.ndjson" "$input/$suite.ndjson"
  done
  native_args=(--profile single-node --revision "$candidate" --receipts "$input"
    --registry "$REPO_ROOT/registries/compatibility_ledger.tsv" --out "$WORK/ledger-$selection")
  for operation in generate verify; do
    code=0
    fge_capture "native-$selection-$operation" "$FG_BIN" compat-ledger "$operation" "${native_args[@]}" || code=$?
    fge_assert_exit "FG-090-$selection-$operation" 1 "$code" \
      "native $operation must report blocked rows for the $selection selection"
    fge_assert_contains "FG-090-$selection-$operation-reason" "$FGE_LAST_STDOUT" '"release_gate_blocked"' \
      'a launch failure or a mismatched projection cannot stand in for a blocked release'
  done
done
native_rc=0
fge_capture native-rows python3 -B - "$WORK" "$candidate" <<'PY' || native_rc=$?
import json, pathlib, sys
work, revision = pathlib.Path(sys.argv[1]), sys.argv[2]
for label, tag_status in (("partial", "partial"), ("regressed", "missing")):
    report = json.loads((work / ("ledger-" + label) / "claims.json").read_bytes())
    rows = {r["id"]: r for r in report["rows"]}
    if not (len(rows) == len(report["rows"]) == 57 and report["revision"] == revision
            and report["profile"] == "single-node" and report["blocked"] is True
            and report["claims"] == [] and rows["GCM-026"]["status"] == tag_status
            and rows["GCM-026"]["blocking"] and rows["GCM-009"]["status"] == "partial"
            and rows["GCM-008"]["status"] == "partial" and not rows["GCM-007"]["blocking"]):
        raise SystemExit(f"unexpected native receipt for {label}")
    print(label, report["generated_digest"], rows["GCM-026"])
PY
fge_assert_exit FG-090-NATIVE-ROWS 0 "$native_rc" \
  'the seeded tag failure demotes GCM-026 without changing either object-format control'

fge_phase assert
fge_assert_eq FG-090-ROW-SET-57 '57' "${ROW_COUNT}" \
  'exact 57-row set equality across docs/GIT_COMPATIBILITY_MATRIX.md, registries/compatibility_ledger.tsv, and fgit-evidence'
fge_assert_eq FG-090-PARTIAL-INCOMPLETE '1' "${PARTIAL_OK}" \
  "live partial differential run reports honest partial/missing/non-blocking planned rows: ${PARTIAL_DETAIL}"
fge_assert_eq FG-090-SEEDED-REGRESSION '1' "${SCOPED_OK}" \
  "clean live run promotes FG-055 claims and seeded live tag regression demotes & blocks release: ${SCOPED_DETAIL}"
fge_assert_eq FG-090-PLANTED-NEGATIVES '1' "${NEG_OK}" \
  "planted zero-run, missing-row, planned-promoted, hand-edited optimistic, and stale-revision controls caught: ${NEG_DETAIL}"
fge_assert_eq FG-090-ALL-PASSED '1' "${ALL_OK}" \
  'all FG-090 compatibility-ledger checks and negative controls passed'

fge_preserve "${WORK}" 'FG-090 live differential e2e.ndjson producer artifacts, ledgers, and regression traces'
