#!/usr/bin/env bash
# FG-071: Cross-tenant isolation and existence-oracle structural campaign
# (normative invariant 17; frankengit-fg071-cross-tenant-oracle-nrpg).
#
# Lives at scripts/e2e/cross_tenant_structural.sh (registered in run_all.sh
# RA_ROOT_CAMPAIGNS and manifests/cross_tenant.tsv). Verifies:
#   1. Unit tests of the FG-071 structural + statistical campaign engine.
#   2. Static structural inspection across all 7 invariant-17 domains
#      (storage, cache, index, context, runner, log, repair).
#   3. Live multi-tenant `fg serve-http --trusted-local --repositories-file`
#      deployment with TWO mutually unauthorized tenants + absent routes +
#      same-tenant authorized controls, checking exact public observable
#      equivalence (status, body SHA-256, byte size class, header order,
#      zero canary leakage across Git, Range, ETag, source/search, issues,
#      pulls, events, outcomes, LFS, UI, and /metrics), concurrent bursts,
#      client disconnect cancellation, and graceful restart.
#   4. Production-seam Rust test suite presence/structure
#      (crates/fgit-node/tests/cross_tenant_oracle_campaign.rs).
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/cross_tenant_structural.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init cross_tenant_structural
fge_kind e2e-binary
fge_context bead "frankengit-fg071-cross-tenant-oracle-nrpg"
fge_context invariant "INV-017"
fge_context proof_class "security"
fge_context git_sha "$(git -C "$REPO_ROOT" rev-parse HEAD)"
fge_context git_version "$(git --version)"
fge_context non_claim "Single-host loopback multi-tenant fg serve-http structural isolation campaign plus 7-domain source seam inspection. Establishes deterministic structural controls and exact public observable equivalence on the tested revision and binary; does not claim electromagnetic, global scheduler, co-resident microarchitectural, Internet-scale, or future-hardware timing noninterference."

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ]; then
  for cand in \
    "$REPO_ROOT/target/debug/fg" \
    "$REPO_ROOT/target/release/fg"; do
    if [ -x "$cand" ]; then
      FG_BIN="$cand"
      break
    fi
  done
fi

fge_assert_cmd FG071-S-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd FG071-S-002 "python3 is available" command -v python3
fge_assert_cmd FG071-S-003 "stock git is available for real multi-tenant seeding" command -v git
fge_assert_cmd FG071-S-004 "7-domain Rust integration test exists" \
  test -f "$REPO_ROOT/crates/fgit-node/tests/cross_tenant_oracle_campaign.rs"

FG_DIGEST="$(fge_digest_file "$FG_BIN")"
fge_context fg_binary "$FG_BIN"
fge_context fg_binary_sha256 "$FG_DIGEST"

WORK="$(fge_tempdir cross-tenant-structural)"
OUT_DIR="$WORK/artifacts"
SUMMARY_JSON="$WORK/structural_stdout.json"
SEED="${FG071_SEED:-2026071}"
fge_context seed "$SEED"

fge_phase action
fge_assert_cmd FG071-S-005 "FG-071 helper unit tests pass" \
  python3 -B "$REPO_ROOT/scripts/e2e/helpers/test_cross_tenant_oracle.py"

set +e
python3 -B "$REPO_ROOT/scripts/e2e/helpers/cross_tenant_oracle.py" structural \
  --repo-root "$REPO_ROOT" \
  --fg-bin "$FG_BIN" \
  --out-dir "$OUT_DIR" \
  --seed "$SEED" >"$SUMMARY_JSON"
STRUCT_RC=$?
set -e

fge_phase assert
fge_assert_eq FG071-S-006 "0" "$STRUCT_RC" "Live multi-tenant structural campaign exited 0"

python3 -B - "$SUMMARY_JSON" <<'PY' >"$WORK/parsed_metrics.env"
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
try:
    data = json.loads(p.read_text(encoding="utf-8"))
    totals = data["totals"]
    print(f"STRUCT_OK={1 if data['ok'] else 0}")
    print(f"STRUCT_PASS={totals['structural_pass']}")
    print(f"STRUCT_FAIL={totals['structural_fail']}")
    print(f"STAT_INCONCLUSIVE={totals['statistical_inconclusive']}")
    print(f"UNSUPPORTED={totals['unsupported']}")
    print(f"SKIPPED={totals['skipped']}")
    print(f"DOMAINS_OK={1 if data['static_seven_domains']['ok'] else 0}")
    print(f"DOMAIN_COUNT={data['static_seven_domains']['domain_count']}")
    print(f"PROBES_SHA256={data['probes_sha256']}")
except Exception as exc:
    print(f"failed to parse structural summary: {exc}", file=sys.stderr)
    print("STRUCT_OK=0\nSTRUCT_PASS=0\nSTRUCT_FAIL=1\nSTAT_INCONCLUSIVE=0\nUNSUPPORTED=0\nSKIPPED=0\nDOMAINS_OK=0\nDOMAIN_COUNT=0\nPROBES_SHA256=missing")
PY
# shellcheck disable=SC1090
source "$WORK/parsed_metrics.env"

fge_context structural_pass "$STRUCT_PASS"
fge_context structural_fail "$STRUCT_FAIL"
fge_context statistical_inconclusive "$STAT_INCONCLUSIVE"
fge_context probes_sha256 "$PROBES_SHA256"

fge_assert_eq FG071-S-007 "1" "$DOMAINS_OK" "All 7 invariant-17 domains passed static seam inspection"
fge_assert_eq FG071-S-008 "7" "$DOMAIN_COUNT" "Exactly 7 required domains audited"
fge_assert_eq FG071-S-009 "0" "$STRUCT_FAIL" "Zero structural failures across multi-tenant equivalence, canary, concurrency, cancel, and restart"
fge_assert_eq FG071-S-010 "0" "$((STAT_INCONCLUSIVE + UNSUPPORTED + SKIPPED))" "Zero inconclusive, unsupported, or skipped totals"
fge_assert_eq FG071-S-011 "1" "$STRUCT_OK" "Overall structural campaign verdict is pass"
fge_assert_cmd FG071-S-012 "Structural probe NDJSON artifact is retained with 0600 permissions" \
  test "$(stat -c %a "$OUT_DIR/structural_probes.ndjson")" = "600"

fge_phase cleanup
if [ -s "$OUT_DIR/structural_summary.json" ]; then
  cp "$OUT_DIR/structural_summary.json" "$FGE_ARTIFACT_DIR/structural_summary.json"
  chmod 0600 "$FGE_ARTIFACT_DIR/structural_summary.json"
  fge_artifact "$FGE_ARTIFACT_DIR/structural_summary.json" json
fi
if [ -s "$OUT_DIR/structural_probes.ndjson" ]; then
  cp "$OUT_DIR/structural_probes.ndjson" "$FGE_ARTIFACT_DIR/structural_probes.ndjson"
  chmod 0600 "$FGE_ARTIFACT_DIR/structural_probes.ndjson"
  fge_artifact "$FGE_ARTIFACT_DIR/structural_probes.ndjson" ndjson
fi
