#!/usr/bin/env bash
# Independent candidate rehearsal across suite discovery, binary selection,
# and retained target receipts (`frankengit-fxol`).
#
# Drives the real release-owned entry point (`scripts/verify_release_single_node.py`)
# against real native fetch (`scripts/e2e/suites/node/first_clone.sh`) and
# storage (`scripts/e2e/suites/repair/compaction_e2e.sh`) suites with:
#   - NO inherited FG_BIN (ambient FG_BIN poisoned with a wrong decoy binary);
#   - Packaged candidate archive with independently verified digest;
#   - Retained receipts copied outside the temporary driver output and audited
#     by the independent reader (`candidate_rehearsal_reader.py`);
#   - Repeat execution from an unrelated working directory (`/tmp`) and on a
#     second admitted target declaration (`x86_64-unknown-linux-gnu` + `linux`);
#   - Planted incorrect binding (structural failure outranking dormancy!) and
#     planted wrong executable (refused before running any suite);
#   - Explicit no-loop verification proving this rehearsal is NOT part of the
#     single-node release profile discovery set.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/suites/product/candidate_rehearsal.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init product-candidate-rehearsal
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead "frankengit-fxol"
fge_context evidence_class "e2e_binary_candidate_rehearsal"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Independent single-node candidate rehearsal driving real verify_release_single_node.py with real first_clone.sh and compaction_e2e.sh suites using an unpacked candidate archive and zero inherited FG_BIN. Never signs or publishes a candidate. Does not amend the approved release owner set; the clean-VM signed-artifact installation trial (frankengit-epic-zy8q.57) and full C19 release execution remain owed and blocked until every required campaign exists."

fge_phase setup
CANDIDATE_FG="${FG_BIN:-}"
fge_assert_cmd FXOL-001 "Candidate fg executable is provided and executable" \
  test -n "$CANDIDATE_FG" -a -x "$CANDIDATE_FG"
fge_assert_cmd FXOL-002 "python3 is available" command -v python3
fge_assert_cmd FXOL-003 "python3 tarfile stdlib is available for portable candidate packaging" \
  python3 -c "import tarfile"

CANDIDATE_SHA="$(sha256sum "$CANDIDATE_FG" | cut -d' ' -f1)"
fge_context binary_sha256 "$CANDIDATE_SHA"

WORK="$(fge_tempdir product-candidate-rehearsal)"
STAGING_WORK="$(fge_tempdir product-candidate-rehearsal-staging)"
RETAINED_DIR="$WORK/retained-outside-driver"
FIXTURE_DIR="$WORK/rehearsal-fixture"
mkdir -p "$RETAINED_DIR" "$FIXTURE_DIR" "$STAGING_WORK/unpacked"

# 1. Unit test the independent oracle first.
UNIT_LOG="$WORK/reader_unit.log"
set +e
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s "$REPO_ROOT/scripts/e2e/suites/product" \
  -p 'test_candidate_rehearsal_reader.py' -v >"$UNIT_LOG" 2>&1
UNIT_RC=$?
set -e
fge_assert_eq FXOL-004 0 "$UNIT_RC" \
  "independent oracle unit tests pass (equal-count wrong ID, missing terminal, stale tool, duplicate assertion, interrupted cleanup, late retry)"

# 2. Verify no loop from this rehearsal back into the single-node profile!
LIST_OUT="$WORK/single_node_list.txt"
LIST_ERR="$WORK/single_node_list.err"
set +e
"$REPO_ROOT/scripts/e2e/run_all.sh" --profile single-node --list >"$LIST_OUT" 2>"$LIST_ERR"
set -e
NO_LOOP_RC=0
if grep -q "candidate_rehearsal" "$LIST_OUT" "$LIST_ERR"; then
  NO_LOOP_RC=1
fi
fge_assert_eq FXOL-005 0 "$NO_LOOP_RC" \
  "candidate_rehearsal.sh does not loop back into single-node profile discovery"

# 3. Package candidate into a portable tar.gz archive inside STAGING_WORK (never
#    signed/published), unpack bin/fg cleanly into STAGING_WORK/unpacked, and
#    independently verify both archive and extracted executable SHA-256 digests.
#    Keeping large binary staging in STAGING_WORK (separate from WORK where small
#    artifacts are registered) lets lib.sh automatically remove it on exit.
PKG_ARCHIVE="$STAGING_WORK/frankengit-rehearsal-candidate.tar.gz"
UNPACKED_FG="$STAGING_WORK/unpacked/bin/fg"
PACK_INFO="$WORK/package_info.json"
python3 - "$CANDIDATE_FG" "$PKG_ARCHIVE" "$STAGING_WORK/unpacked" "$PACK_INFO" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import sys
import tarfile
import time

src = Path(sys.argv[1])
archive = Path(sys.argv[2])
unpack_root = Path(sys.argv[3])
info_out = Path(sys.argv[4])

t0 = time.monotonic()
with tarfile.open(archive, "w:gz", compresslevel=1) as tf:
    tf.add(src, arcname="bin/fg")
with tarfile.open(archive, "r:gz") as tf:
    tf.extract("bin/fg", path=unpack_root, filter="data")
extracted = unpack_root / "bin/fg"
os.chmod(extracted, 0o755)
elapsed_ms = int((time.monotonic() - t0) * 1000)

with archive.open("rb") as fh:
    pkg_sha = hashlib.file_digest(fh, "sha256").hexdigest()
with extracted.open("rb") as fh:
    unpacked_sha = hashlib.file_digest(fh, "sha256").hexdigest()
info_out.write_text(
    json.dumps({"pkg_sha": pkg_sha, "unpacked_sha": unpacked_sha, "package_ms": elapsed_ms}),
    encoding="utf-8",
)
PY
PKG_SHA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pkg_sha"])' "$PACK_INFO")"
UNPACKED_SHA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["unpacked_sha"])' "$PACK_INFO")"
PACKAGE_MS="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["package_ms"])' "$PACK_INFO")"
fge_assert_eq FXOL-006 "$CANDIDATE_SHA" "$UNPACKED_SHA" \
  "unpacked candidate executable from archive matches original candidate SHA-256"

# Create a poisoned decoy binary for ambient FG_BIN to prove verify_release_single_node.py
# NEVER inherits ambient FG_BIN.
POISON_FG="$WORK/poison-fg"
printf '#!/usr/bin/env bash\necho "POISON_FG_MUST_NEVER_RUN" >&2\nexit 99\n' >"$POISON_FG"
chmod 0755 "$POISON_FG"

# Create a similarly named wrong executable for Planted Defect B.
WRONG_FG_DIR="$WORK/wrong-bin"
mkdir -p "$WRONG_FG_DIR"
WRONG_FG="$WRONG_FG_DIR/fg"
printf '#!/usr/bin/env bash\necho "WRONG_FG" >&2\nexit 0\n' >"$WRONG_FG"
chmod 0755 "$WRONG_FG"

# Build isolated rehearsal manifest, bindings, registry, beads, and run_all wrapper
# targeting ONLY the two real native fetch + storage suites from REPO_ROOT.
fge_phase action
REHEARSAL_DRIVER="$WORK/run_rehearsal.py"
cat >"$REHEARSAL_DRIVER" <<'PY'
import atexit
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

repo_root = Path(os.environ["REPO_ROOT"])
fixture = Path(os.environ["FIXTURE_DIR"])
retained = Path(os.environ["RETAINED_DIR"])
unpacked_fg = Path(os.environ["UNPACKED_FG"])
candidate_sha = os.environ["CANDIDATE_SHA"]
pkg_archive = Path(os.environ["PKG_ARCHIVE"])
pkg_sha = os.environ["PKG_SHA"]
package_ms = int(os.environ["PACKAGE_MS"])
poison_fg = Path(os.environ["POISON_FG"])
wrong_fg = Path(os.environ["WRONG_FG"])

sys.path.insert(0, str(repo_root / "scripts"))
import verify_release_single_node as vrs  # noqa: E402

iso_tmp = tempfile.TemporaryDirectory(prefix="fg-fxol-iso-", dir="/tmp")
atexit.register(iso_tmp.cleanup)
iso = Path(iso_tmp.name)
(iso / "scripts/e2e/suites/node").mkdir(parents=True)
(iso / "scripts/e2e/suites/repair").mkdir(parents=True)
(iso / "scripts/e2e/manifests").mkdir(parents=True)
(iso / "registries").mkdir(parents=True)
(iso / ".beads").mkdir(parents=True)

shutil.copy2(repo_root / "scripts/e2e/lib.sh", iso / "scripts/e2e/lib.sh")
shutil.copy2(repo_root / "scripts/e2e/run_all.sh", iso / "scripts/e2e/run_all.sh")
os.chmod(iso / "scripts/e2e/run_all.sh", 0o755)
for explicit_name in (
    "build_reuse_campaign.sh",
    "security_program.sh",
    "search_generation_campaign.sh",
    "distributed_fault_matrix.sh",
    "cross_tenant_structural.sh",
    "cross_tenant_timing.sh",
):
    dst = iso / "scripts/e2e" / explicit_name
    shutil.copy2(repo_root / "scripts/e2e" / explicit_name, dst)
    os.chmod(dst, 0o755)
shutil.copy2(repo_root / "rust-toolchain.toml", iso / "rust-toolchain.toml")
shutil.copy2(repo_root / "scripts/e2e/suites/node/first_clone.sh", iso / "scripts/e2e/suites/node/first_clone.sh")
shutil.copy2(repo_root / "scripts/e2e/suites/repair/compaction_e2e.sh", iso / "scripts/e2e/suites/repair/compaction_e2e.sh")
os.chmod(iso / "scripts/e2e/suites/node/first_clone.sh", 0o755)
os.chmod(iso / "scripts/e2e/suites/repair/compaction_e2e.sh", 0o755)

# Write focused 2-owner registry, manifest, and bindings matching the exact real suites.
(iso / "registries/release_profiles.tsv").write_text(
    "# franken-registry-v1\n"
    "profile\towner_bead\tdisposition\tnon_claim\n"
    "single-node\tfrankengit-fg028b-e2e-campaign-ld7\tkept\t-\n"
    "single-node\tfrankengit-root-doctrine-x2mv.4.87\tkept\t-\n",
    encoding="utf-8",
)
manifest_path = iso / "scripts/e2e/manifests/single-node.tsv"
manifest_path.write_text(
    "# Rehearsal manifest -- profile: single-node\n"
    "suites-node-first_clone\tfrankengit-fg028b-e2e-campaign-ld7\tg2\tscripts/e2e/suites/node/first_clone.sh\tlinux\trequired\tmechanism\tpass\n"
    "suites-repair-compaction_e2e\tfrankengit-root-doctrine-x2mv.4.87\tg3\tscripts/e2e/suites/repair/compaction_e2e.sh\tlinux\trequired\tmechanism\tpass\n",
    encoding="utf-8",
)
bindings_path = iso / "scripts/e2e/manifests/single-node.bindings.tsv"
bindings_path.write_text(
    "# franken-suite-bindings-v1\n"
    "suite_id\towning_bead\tgate\ttargets\tproof_class\texpected_evidence_kind\tscript_bead\tattribution_kind\tattribution_reason\tconsumer\n"
    "suites-node-first_clone\tfrankengit-fg028b-e2e-campaign-ld7\tg2\tlinux\tmechanism\te2e-binary\t-\tdirect_script_unannotated\t-\t-\n"
    "suites-repair-compaction_e2e\tfrankengit-root-doctrine-x2mv.4.87\tg3\tlinux\tmechanism\te2e-binary\tfrankengit-root-doctrine-x2mv.4.87\tdirect\t-\t-\n",
    encoding="utf-8",
)

# Closed owner graph for Runs 1 & 2, and open owner graph for structural-outranks-dormancy check.
beads_closed = iso / ".beads/issues.jsonl"
beads_closed.write_text(
    "\n".join([
        json.dumps({"id": "frankengit-fg091-release-gate-vem2", "status": "open", "dependencies": [
            {"type": "blocks", "depends_on_id": "frankengit-fg028b-e2e-campaign-ld7"},
            {"type": "blocks", "depends_on_id": "frankengit-root-doctrine-x2mv.4.87"},
        ]}),
        json.dumps({"id": "frankengit-fg028b-e2e-campaign-ld7", "status": "closed", "dependencies": []}),
        json.dumps({"id": "frankengit-root-doctrine-x2mv.4.87", "status": "closed", "dependencies": []}),
    ]) + "\n",
    encoding="utf-8",
)
beads_open = fixture / "issues-open.jsonl"
beads_open.write_text(
    "\n".join([
        json.dumps({"id": "frankengit-fg091-release-gate-vem2", "status": "open", "dependencies": [
            {"type": "blocks", "depends_on_id": "frankengit-fg028b-e2e-campaign-ld7"},
            {"type": "blocks", "depends_on_id": "frankengit-root-doctrine-x2mv.4.87"},
        ]}),
        json.dumps({"id": "frankengit-fg028b-e2e-campaign-ld7", "status": "open", "dependencies": []}),
        json.dumps({"id": "frankengit-root-doctrine-x2mv.4.87", "status": "closed", "dependencies": []}),
    ]) + "\n",
    encoding="utf-8",
)

def run_driver(
    *,
    cwd: Path,
    target: str,
    fg_path: Path,
    fg_sha: str,
    bindings_override: Path | None = None,
    beads_override: Path | None = None,
    tag: str,
) -> tuple[int, dict, Path]:
    # Strip outer FGE_* harness variables so the nested verify_release_single_node
    # runs as a completely clean standalone process with zero inherited harness state.
    env = {k: v for k, v in os.environ.items() if not k.startswith("FGE_")}
    # Poison ambient FG_BIN so any accidental inheritance fails immediately with exit 99!
    env["FG_BIN"] = str(poison_fg)
    env["TMPDIR"] = "/tmp"
    env["TEMP"] = "/tmp"
    env["TMP"] = "/tmp"
    cmd = [
        sys.executable,
        str(repo_root / "scripts/verify_release_single_node.py"),
        "--repo-root", str(iso),
        "--manifest", str(manifest_path),
        "--bindings", str(bindings_override or bindings_path),
        "--beads-jsonl", str(beads_override or beads_closed),
        "--profiles-registry", str(iso / "registries/release_profiles.tsv"),
        "--run-all", str(iso / "scripts/e2e/run_all.sh"),
        "--sha", "0" * 40,
        "--target", target,
        "--skip-prereqs",
        "--diagnostic-fg", str(fg_path),
        "--diagnostic-sha256", fg_sha,
    ]
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=300)
    if "POISON_FG_MUST_NEVER_RUN" in proc.stderr or "POISON_FG_MUST_NEVER_RUN" in proc.stdout:
        raise AssertionError(f"{tag}: driver inherited poisoned ambient FG_BIN!")
    out_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert out_lines, f"{tag}: empty stdout; stderr={proc.stderr}"
    summary_file = retained / f"{tag}-summary.ndjson"
    summary_file.write_text(out_lines[-1] + "\n", encoding="utf-8")
    summary = json.loads(out_lines[-1])
    if proc.returncode != 0:
        sys.stderr.write(f"[{tag} stderr]:\n{proc.stderr}\n")
    return proc.returncode, summary, summary_file

host_target = vrs.detect_host_target()
second_target = "linux" if "linux" in host_target else "macos"
expected_suites = "suites-node-first_clone,suites-repair-compaction_e2e"

def retain_child_logs(summary: dict, tag: str) -> Path:
    dest = retained / f"{tag}-logs"
    dest.mkdir(parents=True, exist_ok=True)
    for entry in summary["campaign"]["suites"]:
        src = Path(entry["log_path"])
        shutil.copy2(src, dest / f"{entry['suite_id']}.e2e.ndjson")
    return dest


# Run 1: Host target triple from repo root with real native fetch + storage suites.
rc1, sum1, sum1_path = run_driver(
    cwd=repo_root,
    target=host_target,
    fg_path=unpacked_fg,
    fg_sha=candidate_sha,
    tag="run1-host-target",
)
assert rc1 == 0 and sum1["outcome"] == "pass", f"Run 1 failed: rc={rc1} summary={sum1}"
r1_src = Path(sum1["campaign"]["receipt"])
r1_retained = retained / "run1-host-target-receipt.ndjson"
shutil.copy2(r1_src, r1_retained)
r1_logs = retain_child_logs(sum1, "run1-host-target")

# Run independent reader on Run 1 retained receipt + retained child logs!
ind1 = subprocess.run(
    [
        sys.executable,
        str(repo_root / "scripts/e2e/suites/product/candidate_rehearsal_reader.py"),
        "--summary", str(sum1_path),
        "--receipt", str(r1_retained),
        "--suite-logs-dir", str(r1_logs),
        "--manifest", str(manifest_path),
        "--expected-fg-sha256", candidate_sha,
        "--expected-target", host_target,
        "--expected-suites", expected_suites,
        "--package", str(pkg_archive),
        "--expected-package-sha256", pkg_sha,
    ],
    capture_output=True,
    text=True,
    check=False,
)
if ind1.returncode != 0:
    raise AssertionError(f"Run 1 independent reader failed (rc={ind1.returncode}):\n{ind1.stderr}\n{ind1.stdout}")

# Run 2: Repeat from unrelated working directory (`/tmp`) AND second admitted target declaration (`linux`)!
rc2, sum2, sum2_path = run_driver(
    cwd=Path("/tmp"),
    target=second_target,
    fg_path=unpacked_fg,
    fg_sha=candidate_sha,
    tag="run2-unrelated-cwd-second-target",
)
assert rc2 == 0 and sum2["outcome"] == "pass", f"Run 2 failed: rc={rc2} summary={sum2}"
r2_src = Path(sum2["campaign"]["receipt"])
r2_retained = retained / "run2-unrelated-cwd-second-target-receipt.ndjson"
shutil.copy2(r2_src, r2_retained)
r2_logs = retain_child_logs(sum2, "run2-unrelated-cwd-second-target")
assert r1_src != r2_src, "Run 1 and Run 2 must produce distinct receipts"

ind2 = subprocess.run(
    [
        sys.executable,
        str(repo_root / "scripts/e2e/suites/product/candidate_rehearsal_reader.py"),
        "--summary", str(sum2_path),
        "--receipt", str(r2_retained),
        "--suite-logs-dir", str(r2_logs),
        "--manifest", str(manifest_path),
        "--expected-fg-sha256", candidate_sha,
        "--expected-target", second_target,
        "--expected-suites", expected_suites,
        "--package", str(pkg_archive),
        "--expected-package-sha256", pkg_sha,
    ],
    capture_output=True,
    text=True,
    check=False,
)
if ind2.returncode != 0:
    raise AssertionError(f"Run 2 independent reader failed (rc={ind2.returncode}):\n{ind2.stderr}\n{ind2.stdout}")

# Planted Defect A: incorrect binding + open owner -> structural failure (exit 1) MUST outrank dormancy (exit 3)!
bad_bindings = fixture / "bad.bindings.tsv"
bad_bindings.write_text(
    bindings_path.read_text(encoding="utf-8").replace("e2e-binary", "cargo-test-wrapper", 1),
    encoding="utf-8",
)
rc_bad_bind, sum_bad_bind, _ = run_driver(
    cwd=repo_root,
    target=host_target,
    fg_path=unpacked_fg,
    fg_sha=candidate_sha,
    bindings_override=bad_bindings,
    beads_override=beads_open,
    tag="planted-bad-binding",
)
assert rc_bad_bind == 1, f"Planted bad binding must exit 1 (outranking dormancy 3), got {rc_bad_bind}: {sum_bad_bind}"
assert sum_bad_bind["outcome"] != "dormant_open_owners", "structural binding failure was masked as dormancy!"
assert sum_bad_bind["suites_passed"] == 0, "bad binding must fail before executing suites"

# Planted Defect B: similarly named wrong executable with mismatched digest -> MUST refuse (exit 1, 0 suites run)!
rc_wrong_fg, sum_wrong_fg, _ = run_driver(
    cwd=repo_root,
    target=host_target,
    fg_path=wrong_fg,
    fg_sha=candidate_sha,
    tag="planted-wrong-executable",
)
assert rc_wrong_fg == 1, f"Planted wrong executable must exit 1, got {rc_wrong_fg}: {sum_wrong_fg}"
assert sum_wrong_fg["suites_passed"] == 0, "wrong executable must refuse before running any suite"

result = {
    "ok": True,
    "bead": "frankengit-fxol",
    "host_target": host_target,
    "second_target": second_target,
    "candidate_sha256": candidate_sha,
    "package_sha256": pkg_sha,
    "package_ms": package_ms,
    "run1_elapsed_ms": sum1.get("elapsed_ms"),
    "run2_elapsed_ms": sum2.get("elapsed_ms"),
    "run1_aborted_attempts": sum1["campaign"].get("aborted_attempts", 0),
    "run2_aborted_attempts": sum2["campaign"].get("aborted_attempts", 0),
    "run1_orphans_total": sum1["campaign"].get("orphans_total", 0),
    "run2_orphans_total": sum2["campaign"].get("orphans_total", 0),
    "run1_independent_reader": json.loads(ind1.stdout),
    "run2_independent_reader": json.loads(ind2.stdout),
    "planted_bad_binding_refusal": {"exit_code": rc_bad_bind, "outcome": sum_bad_bind["outcome"], "refusal_cause": sum_bad_bind["refusal_cause"]},
    "planted_wrong_executable_refusal": {"exit_code": rc_wrong_fg, "outcome": sum_wrong_fg["outcome"], "refusal_cause": sum_wrong_fg["refusal_cause"]},
    "structural_outranks_dormancy": True,
    "poison_ambient_fg_ignored": True,
}
(retained / "rehearsal_summary.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(result))
iso_tmp.cleanup()
PY

DRIVER_LOG="$WORK/rehearsal.log"
set +e
REPO_ROOT="$REPO_ROOT" \
  FIXTURE_DIR="$FIXTURE_DIR" \
  RETAINED_DIR="$RETAINED_DIR" \
  UNPACKED_FG="$UNPACKED_FG" \
  CANDIDATE_SHA="$CANDIDATE_SHA" \
  PKG_ARCHIVE="$PKG_ARCHIVE" \
  PKG_SHA="$PKG_SHA" \
  PACKAGE_MS="$PACKAGE_MS" \
  POISON_FG="$POISON_FG" \
  WRONG_FG="$WRONG_FG" \
  PYTHONDONTWRITEBYTECODE=1 \
python3 "$REHEARSAL_DRIVER" >"$DRIVER_LOG" 2>&1
REHEARSAL_RC=$?
set -e

fge_phase assert
fge_assert_eq FXOL-010 0 "$REHEARSAL_RC" "independent candidate rehearsal driver completed cleanly (see rehearsal.log)"
if [ "$REHEARSAL_RC" -ne 0 ] && [ -f "$DRIVER_LOG" ]; then
  tail -n 60 "$DRIVER_LOG" >&2 || true
fi

SUMMARY_FILE="$RETAINED_DIR/rehearsal_summary.json"
if [ -f "$SUMMARY_FILE" ]; then
  check_rehearsal() {
    python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
k = sys.argv[2]
checks = {
    "run1_ok": d["run1_independent_reader"]["ok"] is True,
    "run2_ok": d["run2_independent_reader"]["ok"] is True and d["host_target"] != d["second_target"],
    "bad_binding": d["planted_bad_binding_refusal"]["exit_code"] == 1 and d["structural_outranks_dormancy"] is True,
    "wrong_exe": d["planted_wrong_executable_refusal"]["exit_code"] == 1 and d["poison_ambient_fg_ignored"] is True,
}
print("true" if checks[k] else "false")
' "$SUMMARY_FILE" "$1"
  }
  fge_assert_eq FXOL-011 true "$(check_rehearsal run1_ok)" \
    "Run 1 (host target triple, real fetch+storage suites) passed independent receipt, candidate, and package digest checks"
  fge_assert_eq FXOL-012 true "$(check_rehearsal run2_ok)" \
    "Run 2 (unrelated /tmp CWD, second admitted target) passed independent receipt checks"
  fge_assert_eq FXOL-013 true "$(check_rehearsal bad_binding)" \
    "planted incorrect binding failed structurally (exit 1) and outranked open-owner dormancy"
  fge_assert_eq FXOL-014 true "$(check_rehearsal wrong_exe)" \
    "planted wrong executable refused before running suites and poisoned ambient FG_BIN was never inherited"
fi

[ -f "$SUMMARY_FILE" ] && fge_artifact "$SUMMARY_FILE" json
[ -f "$UNIT_LOG" ] && fge_artifact "$UNIT_LOG" log
[ -f "$DRIVER_LOG" ] && fge_artifact "$DRIVER_LOG" log
fge_phase teardown
