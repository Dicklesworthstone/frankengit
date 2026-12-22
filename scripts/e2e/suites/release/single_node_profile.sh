#!/usr/bin/env bash
# e2e: frankengit-epic-zy8q.56 single-node release profile manifest, registry,
# FG-091 owner-graph verification, planted defects, and unchanged full release lane.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init release-single-node-profile
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-epic-zy8q.56
fge_context evidence_class e2e_release_profile_gate
fge_context non_claim 'Checks discovery and graph diagnostics, controlled closed and dormant cases, and the full release refusal. This suite does not authorize a release.'

fge_phase setup
WORK="$(fge_tempdir release-single-node-profile)"
fge_assert_cmd SNP-001 'release_profiles.tsv, single-node.tsv, and verify_release_single_node.py exist' \
  test -f "$REPO_ROOT/registries/release_profiles.tsv" \
  -a -f "$REPO_ROOT/scripts/e2e/manifests/single-node.tsv" \
  -a -f "$REPO_ROOT/scripts/verify_release_single_node.py"

fge_phase action
# 1. Run unit + planted-defect + fixture integration test suite.
fge_capture cargo-host-controls python3 -IB "$E2E_ROOT/selftests/test_cargo_test.py" -v || true
fge_assert_exit SNP-008 0 "$FGE_LAST_EXIT" 'controlled Cargo deliveries preserve complete host results and refuse missing evidence'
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
diagnostic=()
if [[ -n "${FG_BIN:-}" && -x "$FG_BIN" ]]; then
  diagnostic=(--diagnostic-fg "$FG_BIN" --diagnostic-sha256 "$(fge_digest_file "$FG_BIN")")
fi
set +e
PYTHONDONTWRITEBYTECODE=1 python3 "$REPO_ROOT/scripts/verify_release_single_node.py" \
  --repo-root "$REPO_ROOT" --skip-prereqs "${diagnostic[@]}" >"$REAL_OUT" 2>"$REAL_ERR"
REAL_RC=$?
set -e
# Compute the missing set independently. Only an open owner's absent suite
# can explain a structural refusal here. An undeclared sibling always fails.
EXPECTED_RC=$(python3 -B - "$REPO_ROOT" "$REAL_OUT" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts"))
from verify_release_single_node import load_beads_jsonl, parse_manifest
rows = parse_manifest(root / "scripts/e2e/manifests/single-node.tsv")
required = [r for r in rows if r.classification == "required"]
missing = [r for r in required if not (root / r.script_path).is_file()]
rec = json.loads(Path(sys.argv[2]).read_text().splitlines()[-1])
owners = {r.owning_bead for r in required}
beads = load_beads_jsonl(root / ".beads/issues.jsonl")
open_ids = sorted(oid for oid in owners if beads[oid]["status"] != "closed")
if sorted(rec["owners_open"]) != open_ids:
    sys.exit("owner status mismatch")
if rec["suites_missing"] != len(missing) or rec["suites_required"] != len(required):
    sys.exit("manifest count mismatch")
for row in missing:
    if row.owning_bead not in rec["owners_open"]:
        sys.exit(f"missing closed-owner campaign {row.suite_id}")
print(1 if missing else 3 if rec["owners_open"] else 0)
PY
)
fge_assert_exit SNP-004 "$EXPECTED_RC" "$REAL_RC" 'profile exit agrees with required paths and owner status'

# 3. Validate all 12 required NDJSON log fields and real-repo owner counts.
LOG_CHECK_RC=0
python3 - "$REAL_OUT" "$REAL_ERR" "$EXPECTED_RC" <<'PY' || LOG_CHECK_RC=$?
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
assert rec["mode"] == "diagnostic" and rec["release_evidence"] is False, rec
assert rec["owners_expected"] == 45, rec
assert rec["owners_reached"] == 45, rec
assert "unregistered:[]" in err_text or "unregistered" not in err_text, err_text
if sys.argv[3] == "1":
    assert rec["outcome"] == "failed" and rec["refusal_cause"] == "manifest_missing", rec
    assert rec["suites_passed"] == 0 and rec["suites_missing"] > 0, rec
    assert "set mismatch -- missing:[" in err_text, err_text
else:
    assert rec["suites_passed"] == rec["suites_required"] > 0, rec
    if sys.argv[3] == "3":
        assert rec["owners_open"] and rec["outcome"] == "dormant_open_owners", rec
        assert rec["refusal_cause"] == "open_kept_owners", rec
        for oid in rec["owners_open"]:
            assert oid in err_text, f"open owner {oid} not listed on stderr"
    else:
        assert not rec["owners_open"] and rec["outcome"] == "pass", rec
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
