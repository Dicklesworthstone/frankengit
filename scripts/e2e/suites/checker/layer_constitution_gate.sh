#!/usr/bin/env bash
# e2e: layer-report checks every declared edge. Also check the build DAG.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$ROOT/scripts/e2e/lib.sh}"
fge_init layer-constitution
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg087-layer-checker-m1fv
fge_context evidence_class layer_report_and_build_dag
fge_context non_claim 'Layer policy includes dev dependencies. Acyclicity covers normal and build edges across the declared targets, excluding dev-only edges.'

fge_phase setup
work=$(fge_tempdir layers)
fixtures="$ROOT/tools/registry-check/tests/fixtures/layers"
checker=${FGIT_REGISTRY_CHECK_BIN:-}
if [[ -z "$checker" ]]; then
  # Run against the caller's manifests, including the private planted cases.
  # A remote cargo run cannot see those directories.
  cd "$ROOT"
  # shellcheck source=../../../verify_native_tools.sh
  . "$ROOT/scripts/verify_native_tools.sh"
  checker=$(verified_tool_path fgit-registry-check fgit-registry-check)
fi

# Isolate a cycle that the individual L2 edge rules permit. The original
# engine -> protocol edge remains. Add only the back edge to the second run.
cp -R "$fixtures/clean" "$work/peer"
python3 - "$work/peer/registries/crate_layers.tsv" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
p.write_text(p.read_text().replace("fgit-protocol\tL1\tL0,L1\t", "fgit-protocol\tL2\tL0,L1,L2\t"))
PY
cp -R "$work/peer" "$work/cycle"
printf '\nfgit-engine = { path = "../engine" }\n' >>"$work/cycle/crates/protocol/Cargo.toml"

# Cargo permits a dev dependency back to a consumer, e.g. benchmark fixtures.
# Independently bind every production edge to the real checker's report.
build_dag() {
  python3 - "$1" "$2" <<'PY'
import csv
import sys
import tomllib
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
root, report = map(Path, sys.argv[1:])
rows = list(csv.DictReader(report.read_text().splitlines()[1:], delimiter="\t"))
registered = {r["crate"] for r in rows if r["record"] == "crate"}
allowed = {(r["crate"], r["dependency"]) for r in rows if r["outcome"] == "permitted"}
ws = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]
members = {}
for pattern in ws["members"]:
    for file in root.glob(pattern + "/Cargo.toml"):
        manifest = tomllib.loads(file.read_text())
        members[manifest["package"]["name"]] = manifest
if not allowed or members.keys() != registered:
    sys.exit("missing layer report members or edges")
graph = TopologicalSorter()
for source, manifest in sorted(members.items()):
    for table in [manifest, *manifest.get("target", {}).values()]:
        for group in ("dependencies", "build-dependencies"):
            for key, spec in table.get(group, {}).items():
                if isinstance(spec, dict) and spec.get("workspace"):
                    spec = ws["dependencies"][key]
                dest = spec.get("package", key) if isinstance(spec, dict) else key
                if dest in members:
                    if (source, dest) not in allowed:
                        sys.exit(f"unreported build edge {source} -> {dest}")
                    graph.add(source, dest)
try:
    print(*graph.static_order())
except CycleError as error:
    print("build cycle", *error.args[1], file=sys.stderr)
    sys.exit(2)
PY
}

fge_phase action
check_layers() {
  local label=$1 root=$2 id=$3 expected=$4
  fge_capture "$label" "$checker" layer-report --root "$root" || :
  fge_assert_exit "$id" "$expected" "$FGE_LAST_EXIT" "layer-report for $label"
}
check_dag() {
  local label=$1 root=$2 id=$3 expected=$4
  fge_capture "$label-dag" build_dag "$root" "$FGE_LAST_STDOUT_FILE" || :
  fge_assert_exit "$id" "$expected" "$FGE_LAST_EXIT" "topological order for $label"
}
check_layers workspace "$ROOT" LAYER-001 0
check_dag workspace "$ROOT" LAYER-002 0
check_layers clean "$fixtures/clean" LAYER-003 0
check_dag clean "$fixtures/clean" LAYER-004 0
check_layers upward "$fixtures/upward" LAYER-005 1
fge_assert_contains LAYER-006 "$FGE_LAST_STDOUT" upward_layer_violation 'upward L2 to L3 edge refused'
check_layers siblings "$fixtures/l3_sibling" LAYER-007 1
fge_assert_contains LAYER-008 "$FGE_LAST_STDOUT" l3_sibling_violation 'L3 sibling edge refused'
check_layers peer "$work/peer" LAYER-009 0
check_dag peer "$work/peer" LAYER-010 0
check_layers cycle "$work/cycle" LAYER-011 0
check_dag cycle "$work/cycle" LAYER-012 2
fge_phase assert
fge_assert_contains LAYER-013 "$FGE_LAST_STDERR" 'build cycle' 'permitted peer edges form a forbidden build cycle'
fge_assert_contains LAYER-014 "$FGE_LAST_STDERR" fgit-engine 'cycle names engine'
fge_assert_contains LAYER-015 "$FGE_LAST_STDERR" fgit-protocol 'cycle names protocol'
fge_phase teardown
