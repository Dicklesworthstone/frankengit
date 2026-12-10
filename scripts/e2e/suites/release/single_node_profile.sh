#!/usr/bin/env bash
# e2e: frankengit-epic-zy8q.56 single-node release profile manifest, registry,
# FG-091 owner-graph verification, planted defects, and unchanged full release lane.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init release-single-node-profile
fge_kind e2e-binary
fge_context bead frankengit-epic-zy8q.56
fge_context evidence_class e2e_release_profile_gate
fge_context non_claim 'Verifies single-node profile manifest/registry/graph checks, planted defects, clean all-closed fixture pass, real-repo exit-3 open-owner listing, and unchanged full release refusal; does not claim all 45 kept single-node owners are closed.'

fge_phase setup
WORK="$(fge_tempdir release-single-node-profile)"
fge_assert_cmd SNP-001 'release_profiles.tsv, single-node.tsv, and verify_release_single_node.py exist' \
  test -f "$REPO_ROOT/registries/release_profiles.tsv" \
  -a -f "$REPO_ROOT/scripts/e2e/manifests/single-node.tsv" \
  -a -f "$REPO_ROOT/scripts/verify_release_single_node.py"

fge_phase action
# 1. Run unit + planted-defect + fixture integration test suite.
UNIT_LOG="$WORK/unit.log"
set +e
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s "$REPO_ROOT/scripts" -p 'test_verify_release_single_node.py' -v >"$UNIT_LOG" 2>&1
UNIT_RC=$?
set -e
fge_assert_exit SNP-002 0 "$UNIT_RC" 'manifest/registry parsers, all 5 planted graph defects, missing/unregistered suites, and clean exit-0 fixture pass'

# 2. Run real-repo single-node profile lane (skipping slow cargo docs/constitution rebuild here, exercising license_gate + graph + run_all --profile single-node).
LIC_RC=0
"$REPO_ROOT/scripts/license_gate.sh" >"$WORK/license.out" 2>"$WORK/license.err" || LIC_RC=$?
fge_assert_exit SNP-003 0 "$LIC_RC" 'D14 license gate passes on the repository'

REAL_OUT="$WORK/real.out"
REAL_ERR="$WORK/real.err"
set +e
PYTHONDONTWRITEBYTECODE=1 python3 "$REPO_ROOT/scripts/verify_release_single_node.py" \
  --repo-root "$REPO_ROOT" --skip-prereqs >"$REAL_OUT" 2>"$REAL_ERR"
REAL_RC=$?
set -e
fge_assert_exit SNP-004 3 "$REAL_RC" 'real repository single-node profile lane exits 3 while kept owners remain open'

# 3. Validate all 12 required NDJSON log fields and real-repo owner counts.
LOG_CHECK_RC=0
python3 - "$REAL_OUT" "$REAL_ERR" <<'PY' || LOG_CHECK_RC=$?
import json, sys
out_lines = [l for l in open(sys.argv[1]).read().splitlines() if l.strip()]
err_text = open(sys.argv[2]).read()
rec = json.loads(out_lines[-1])
required = (
    "sha", "profile", "manifest_digest", "owners_expected", "owners_reached",
    "owners_open", "suites_required", "suites_passed", "suites_missing",
    "outcome", "refusal_cause", "elapsed_ms",
)
missing = [k for k in required if k not in rec]
assert not missing, f"missing log fields: {missing}"
assert rec["profile"] == "single-node", rec
assert rec["owners_expected"] == 45, rec
assert rec["owners_reached"] == 45, rec
assert len(rec["owners_open"]) > 0, rec
assert rec["outcome"] == "dormant_open_owners", rec
assert rec["refusal_cause"] == "open_kept_owners", rec
assert "unregistered:[]" in err_text or "unregistered" not in err_text, err_text
for oid in rec["owners_open"]:
    assert oid in err_text, f"open owner {oid} not listed on stderr"
PY
fge_assert_exit SNP-005 0 "$LOG_CHECK_RC" 'real-repo NDJSON record carries all 12 log fields, 45/45 kept owners reached, zero unregistered suites, and every open owner named'

# 4. Verify ./scripts/verify.sh release remains completely unchanged (exits 3 with its exact refusal text).
REL_OUT="$WORK/release.out"
REL_ERR="$WORK/release.err"
set +e
"$REPO_ROOT/scripts/verify.sh" --no-artifact release >"$REL_OUT" 2>"$REL_ERR"
REL_RC=$?
set -e
fge_assert_exit SNP-006 3 "$REL_RC" './scripts/verify.sh release still exits 3'
fge_assert_contains SNP-007 "$(cat "$REL_ERR")" 'No releasable FrankenGit binary or complete native target matrix exists yet' \
  './scripts/verify.sh release retains its exact dormant refusal text'

fge_artifact "$REAL_OUT" single-node-profile-ndjson
fge_artifact "$UNIT_LOG" single-node-profile-unit-log
fge_phase teardown
