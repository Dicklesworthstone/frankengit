#!/usr/bin/env bash
# =============================================================================
# frankengit-8j8t: Live Workflow OutputStore Capsule & CheckReceipt E2E Suite
# =============================================================================
# Drives the real prebuilt `fg` binary end-to-end across BOTH SHA-1 and SHA-256:
#   1. Runs `fg workflow run` capturing artifacts and logs, verifying real
#      non-null 64-hex `build_input_capsule_id` & `check_receipt_id` in
#      `job-000-artifacts.json` and `job-000-logs.json` while
#      `cache_reuse_authorized == false`.
#   2. Runs `fg artifact inspect --json` and `fg artifact export` confirming
#      real non-null `build_capsule_sha256` & `check_receipt_sha256` match
#      the provenance manifest and payload bytes match byte-for-byte.
#   3. Verifies private durable `output-store-*/custody.fgos` (0600) and
#      `custody.pin` (0600) exist beneath `--artifact-root`.
#   4. Proves fail-closed refusal on bit-flipped stored blob beside clean twin.
#   5. Proves fail-closed refusal on cross-trust-domain (`fork-pr-untrusted-v1`)
#      inspect/export attempt beside clean same-domain twin.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

fge_init workflow-runner-output-store-capsule
fge_cargo_target
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-8j8t
fge_context suite runner-output-store-capsule
fge_context evidence_class local_exact
fge_context non_claim 'Verifies real fg workflow run + fg artifact inspect/export + FileOutputStore custody, bit-flip tamper refusal, and cross-trust-domain refusal locally in SHA-1 and SHA-256 without claiming remote multi-tenant OS sandboxing.'

main() {
  fge_phase setup
  fge_step setup 'locating prebuilt fg binary and isolated scratch root'
  local fg_bin="${FG_BIN:-${CARGO_TARGET_DIR}/debug/fg}"
  if [[ ! -x "$fg_bin" ]]; then
    fge_capture 'build-fg' cargo build --offline -p fgit-cli --bin fg
    fg_bin="${CARGO_TARGET_DIR}/debug/fg"
  fi
  fge_assert_eq 'CAPSULE-SETUP-001' "1" "$([[ -x "$fg_bin" ]] && echo 1 || echo 0)" \
    'prebuilt fg binary is executable'

  local work
  work="$(fge_tempdir fg-8j8t)"
  chmod 700 "$work"

  local tenant="11111111111111111111111111111111"
  local repo="22222222222222222222222222222222"
  local principal="33333333333333333333333333333333"
  local trust="trusted-workflow-local-owner"
  local fork_trust="fork-pr-untrusted-v1"

  fge_phase action
  for fmt in sha1 sha256; do
    fge_step "action-${fmt}" "running real fg workflow & artifact capsule custody flow (${fmt})"
    local src="$work/${fmt}-src"
    local node="$work/${fmt}-node"
    local runs="$work/${fmt}-runs"
    local store="$work/${fmt}-store"
    mkdir -p "$runs" "$store"
    chmod 700 "$runs" "$store"

    python3 - "$src" "$fmt" <<'PY'
import hashlib, pathlib, sys, zlib

src = pathlib.Path(sys.argv[1])
fmt = sys.argv[2]

def hash_bytes(data: bytes) -> bytes:
    return (hashlib.sha1 if fmt == "sha1" else hashlib.sha256)(data).digest()

def write_obj(kind: str, body: bytes) -> bytes:
    raw = f"{kind} {len(body)}\0".encode() + body
    digest = hash_bytes(raw)
    hex_id = digest.hex()
    p = src / "objects" / hex_id[:2] / hex_id[2:]
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(zlib.compress(raw))
    return digest

(src / "refs/heads").mkdir(parents=True, exist_ok=True)
(src / "HEAD").write_text("ref: refs/heads/main\n")
if fmt == "sha1":
    (src / "config").write_text("[core]\nrepositoryformatversion = 0\nbare = true\n")
else:
    (src / "config").write_text("[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n")

wf = (
    b"name: capsule-e2e\n"
    b"on: workflow_dispatch\n"
    b"jobs:\n"
    b"  build:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - name: emit-artifact\n"
    b"        run: mkdir -p dist; printf 'CAPSULE-E2E-PAYLOAD\\n' > dist/out.txt; printf 'LOG-OK\\n'\n"
)
rotate_wf = (
    b"name: capsule-rotate-e2e\n"
    b"on: workflow_dispatch\n"
    b"jobs:\n"
    b"  j1:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - run: mkdir -p dist; printf 'ROTATE-1\\n' > dist/j1.txt\n"
    b"  j2:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - run: mkdir -p dist; printf 'ROTATE-2\\n' > dist/j2.txt\n"
    b"  j3:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - run: mkdir -p dist; printf 'ROTATE-3\\n' > dist/j3.txt\n"
    b"  j4:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - run: mkdir -p dist; printf 'ROTATE-4\\n' > dist/j4.txt\n"
    b"  j5:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - run: mkdir -p dist; printf 'ROTATE-5\\n' > dist/j5.txt\n"
)
fail_wf = (
    b"name: capsule-fail-e2e\n"
    b"on: workflow_dispatch\n"
    b"jobs:\n"
    b"  failjob:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - run: mkdir -p dist; printf 'FAIL-DIAG-PAYLOAD\\n' > dist/diag.txt; exit 7\n"
)
long_wf = (
    b"name: capsule-long-e2e\n"
    b"on: workflow_dispatch\n"
    b"jobs:\n"
    b"  quick:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - run: printf 'QUICK-OK\\n'\n"
    b"  slow:\n"
    b"    needs: quick\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - run: sleep 4; printf 'SLOW-OK\\n'\n"
)
short_wf = (
    b"name: capsule-short-e2e\n"
    b"on: workflow_dispatch\n"
    b"jobs:\n"
    b"  one:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - run: printf 'SHORT-OK\\n'\n"
)
wf_oid = write_obj("blob", wf)
rotate_wf_oid = write_obj("blob", rotate_wf)
fail_wf_oid = write_obj("blob", fail_wf)
long_wf_oid = write_obj("blob", long_wf)
short_wf_oid = write_obj("blob", short_wf)
wf_tree = (
    b"100644 capsule.yml\0" + wf_oid
    + b"100644 fail.yml\0" + fail_wf_oid
    + b"100644 long.yml\0" + long_wf_oid
    + b"100644 rotate.yml\0" + rotate_wf_oid
    + b"100644 short.yml\0" + short_wf_oid
)
wf_tree_oid = write_obj("tree", wf_tree)
gh_tree = b"40000 workflows\0" + wf_tree_oid
gh_tree_oid = write_obj("tree", gh_tree)
root_tree = b"40000 .github\0" + gh_tree_oid
root_tree_oid = write_obj("tree", root_tree)
commit_body = (
    f"tree {root_tree_oid.hex()}\n"
    f"author E2E <e2e@frankengit.invalid> 1 +0000\n"
    f"committer E2E <e2e@frankengit.invalid> 1 +0000\n\n"
    f"seed capsule workflow\n"
).encode()
tip = write_obj("commit", commit_body).hex()
(src / "refs/heads/main").write_text(tip + "\n")
PY

    "$fg_bin" init "$node" "$tenant" "$repo" "$fmt" >/dev/null
    local imported_json
    imported_json="$("$fg_bin" import "$node" "$tenant" "$repo" "$principal" "${fmt}-import" "$src" --json)"
    local inc
    inc="$(python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["state"]=="committed"; print(d["repository_incarnation_id"])' <<<"$imported_json")"

    local nonce="77777777777777777777777777777777"
    local run_json
    run_json="$("$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --workflow .github/workflows/capsule.yml \
      --run-parent "$runs" \
      --run-id "$nonce" \
      --input .github \
      --object-format "$fmt" \
      --artifact-root "$store" \
      --artifact-logs \
      --artifact .github/workflows/capsule.yml:build:dist/out.txt)"

    local run_dir="$runs/workflow-${nonce}"
    local parsed
    parsed="$(python3 - "$run_json" "$run_dir" "$store" <<'PY'
import json, pathlib, stat, sys

run = json.loads(sys.argv[1])["run"]
assert run["succeeded"] is True and run["workspaces_closed"] is True
run_dir = pathlib.Path(sys.argv[2])
store = pathlib.Path(sys.argv[3])

art_receipt = json.loads((run_dir / "job-000-artifacts.json").read_text())
log_receipt = json.loads((run_dir / "job-000-logs.json").read_text())
am = art_receipt["manifest"]
lm = log_receipt["manifest"]

for label, m in [("artifact", am), ("log", lm)]:
    cap = m["build_input_capsule_id"]
    rec = m["check_receipt_id"]
    assert isinstance(cap, str) and len(cap) == 64 and all(c in "0123456789abcdef" for c in cap), (label, cap)
    assert isinstance(rec, str) and len(rec) == 64 and all(c in "0123456789abcdef" for c in rec), (label, rec)
    assert m["cache_reuse_authorized"] is False
    assert m["job_success_asserted"] is False

assert am["build_input_capsule_id"] == lm["build_input_capsule_id"]

# Verify FileOutputStore journal + anti-rollback pin exist with 0600 mode
os_dirs = [p for p in store.iterdir() if p.is_dir() and p.name.startswith("output-store-")]
assert len(os_dirs) == 1, os_dirs
journal = os_dirs[0] / "custody.fgos"
pin = os_dirs[0] / "custody.pin"
assert journal.is_file() and journal.stat().st_size > 72
assert pin.is_file() and pin.stat().st_size == 48
assert (stat.S_IMODE(journal.stat().st_mode)) == 0o600
assert (stat.S_IMODE(pin.stat().st_mode)) == 0o600

out_id = am["outputs"][0]["artifact_id_sha256"]
print(f"{out_id} {am['build_input_capsule_id']} {am['check_receipt_id']}")
PY
)"
    local out_id cap_id rec_id
    read -r out_id cap_id rec_id <<<"$parsed"

    # 1. Inspect via real `fg artifact inspect` and verify non-null capsule & receipt IDs
    local inspect_json
    inspect_json="$("$fg_bin" artifact inspect "$store" "$tenant" "$repo" "$inc" \
      --trusted-local --trust-domain "$trust" --id "$out_id")"
    local inspect_ok=0
    python3 - "$inspect_json" "$cap_id" "$rec_id" "$out_id" <<'PY' && inspect_ok=1
import json, sys
d = json.loads(sys.argv[1])
assert d["artifact_id"] == sys.argv[4]
assert d["build_capsule_sha256"] == sys.argv[2]
assert d["check_receipt_sha256"] == sys.argv[3]
assert d["payload_verified"] is True
rec = d["check_receipt"]
assert isinstance(rec, dict), d
assert rec["receipt_format"] == "v2_explicit", rec
assert rec["legacy_v1_weaker_statement"] is False, rec
assert rec["sandbox_profile"] == "unsandboxed-trusted-host", rec
assert rec["network_policy"] == "unrestricted", rec
assert rec["is_isolated"] is False, rec
assert rec["satisfies_isolated_policy"] is False, rec
assert rec["usage"]["network_bytes"] == "not_measured", rec
PY
    fge_assert_eq "CAPSULE-${fmt^^}-001" "1" "$inspect_ok" \
      "fg artifact inspect reports non-null matching build_capsule_sha256 & check_receipt_sha256 (${fmt})"

    # 2. Clean export succeeds with exact bytes
    local clean_out="$work/${fmt}-clean-export.txt"
    "$fg_bin" artifact export "$store" "$tenant" "$repo" "$inc" \
      --trusted-local --trust-domain "$trust" --id "$out_id" --output "$clean_out" >/dev/null
    fge_assert_eq "CAPSULE-${fmt^^}-002" "CAPSULE-E2E-PAYLOAD" "$(cat "$clean_out")" \
      "fg artifact export retrieves exact payload bytes (${fmt})"

    # 3. Cross-trust-domain (fork -> trusted) inspection MUST fail closed
    local fork_exit=0
    "$fg_bin" artifact inspect "$store" "$tenant" "$repo" "$inc" \
      --trusted-local --trust-domain "$fork_trust" --id "$out_id" >/dev/null 2>&1 || fork_exit=$?
    fge_assert_ne "CAPSULE-${fmt^^}-003" "0" "$fork_exit" \
      "cross-trust-domain artifact inspect refuses fail-closed (${fmt})"

    # 4. Bit-flipped stored blob MUST fail closed on fg artifact export, then succeed after restore
    local blob_file
    blob_file="$(find "$store" -maxdepth 2 -type f -name "$out_id" | head -n 1)"
    fge_assert_eq "CAPSULE-${fmt^^}-004" "1" "$([[ -f "$blob_file" ]] && echo 1 || echo 0)" \
      "located stored artifact container file (${fmt})"
    cp "$blob_file" "$work/${fmt}-blob.orig"
    python3 - "$blob_file" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[-1] ^= 0x01
p.write_bytes(bytes(b))
PY
    local tamper_exit=0
    local tamper_out="$work/${fmt}-tamper-export.txt"
    "$fg_bin" artifact export "$store" "$tenant" "$repo" "$inc" \
      --trusted-local --trust-domain "$trust" --id "$out_id" --output "$tamper_out" >/dev/null 2>&1 || tamper_exit=$?
    fge_assert_ne "CAPSULE-${fmt^^}-005" "0" "$tamper_exit" \
      "bit-flipped artifact blob fails closed on fg artifact export (${fmt})"

    cp "$work/${fmt}-blob.orig" "$blob_file"
    local restored_out="$work/${fmt}-restored-export.txt"
    "$fg_bin" artifact export "$store" "$tenant" "$repo" "$inc" \
      --trusted-local --trust-domain "$trust" --id "$out_id" --output "$restored_out" >/dev/null
    fge_assert_eq "CAPSULE-${fmt^^}-006" "CAPSULE-E2E-PAYLOAD" "$(cat "$restored_out")" \
      "restored artifact blob succeeds cleanly (${fmt})"

    # 5. Crossing the per-segment entry limit with --output-store-max-entries 2 rotates
    #    seamlessly across custody.seg-NNNNNN + custody.chain, keeps archived receipts
    #    inspectable via fg artifact inspect, and matches its empty-root twin.
    local rot_store="$work/${fmt}-rot-store"
    local twin_store="$work/${fmt}-twin-store"
    mkdir -p "$rot_store" "$twin_store"
    chmod 700 "$rot_store" "$twin_store"
    local rot_nonce="88888888888888888888888888888881"
    local rot_json
    rot_json="$("$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --workflow .github/workflows/rotate.yml \
      --run-parent "$runs" \
      --run-id "$rot_nonce" \
      --input .github \
      --object-format "$fmt" \
      --artifact-root "$rot_store" \
      --artifact-logs \
      --output-store-max-entries 2 \
      --artifact .github/workflows/rotate.yml:j1:dist/j1.txt \
      --artifact .github/workflows/rotate.yml:j2:dist/j2.txt \
      --artifact .github/workflows/rotate.yml:j3:dist/j3.txt \
      --artifact .github/workflows/rotate.yml:j4:dist/j4.txt \
      --artifact .github/workflows/rotate.yml:j5:dist/j5.txt)"

    local rot_ids
    rot_ids="$(python3 - "$rot_json" "$rot_store" <<'PY'
import json, pathlib, stat, sys
run = json.loads(sys.argv[1])["run"]
assert run["succeeded"] is True and run["workspaces_closed"] is True
assert len(run["artifacts"]) == 5
for item in run["artifacts"]:
    assert "output_store_record_missing" not in item, item
store = pathlib.Path(sys.argv[2])
os_dirs = [p for p in store.iterdir() if p.is_dir() and p.name.startswith("output-store-")]
assert len(os_dirs) == 1, os_dirs
d = os_dirs[0]
for name in [
    "custody.fgos",
    "custody.pin",
    "custody.chain",
    "custody.seg-000001.fgos",
    "custody.seg-000001.pin",
    "custody.seg-000002.fgos",
    "custody.seg-000002.pin",
]:
    p = d / name
    assert p.is_file() and stat.S_IMODE(p.stat().st_mode) == 0o600, name
first_id = run["artifacts"][0]["outputs"][0]["artifact_id_sha256"]
last_id = run["artifacts"][4]["outputs"][0]["artifact_id_sha256"]
print(f"{first_id} {last_id}")
PY
)"
    local rot_first_id rot_last_id
    read -r rot_first_id rot_last_id <<<"$rot_ids"
    local rot_inspect_ok=0
    local insp_first insp_last
    insp_first="$("$fg_bin" artifact inspect "$rot_store" "$tenant" "$repo" "$inc" \
      --trusted-local --trust-domain "$trust" --id "$rot_first_id")"
    insp_last="$("$fg_bin" artifact inspect "$rot_store" "$tenant" "$repo" "$inc" \
      --trusted-local --trust-domain "$trust" --id "$rot_last_id")"
    python3 - "$insp_first" "$insp_last" <<'PY' && rot_inspect_ok=1
import json, sys
for raw in sys.argv[1:]:
    d = json.loads(raw)
    assert d["payload_verified"] is True
    assert isinstance(d["check_receipt"], dict) and d["check_receipt"]["outcome"] == "succeeded", d
PY
    fge_assert_eq "CAPSULE-${fmt^^}-007" "1" "$rot_inspect_ok" \
      "5-job workflow crossing --output-store-max-entries 2 rotates cleanly and archived+active receipts remain inspectable (${fmt})"

    local twin_nonce="88888888888888888888888888888882"
    local twin_json
    twin_json="$("$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --workflow .github/workflows/rotate.yml \
      --run-parent "$runs" \
      --run-id "$twin_nonce" \
      --input .github \
      --object-format "$fmt" \
      --artifact-root "$twin_store" \
      --artifact-logs \
      --artifact .github/workflows/rotate.yml:j1:dist/j1.txt \
      --artifact .github/workflows/rotate.yml:j2:dist/j2.txt \
      --artifact .github/workflows/rotate.yml:j3:dist/j3.txt \
      --artifact .github/workflows/rotate.yml:j4:dist/j4.txt \
      --artifact .github/workflows/rotate.yml:j5:dist/j5.txt)"
    local twin_ok=0
    python3 - "$rot_json" "$twin_json" <<'PY' && twin_ok=1
import json, sys
rot = json.loads(sys.argv[1])["run"]
twin = json.loads(sys.argv[2])["run"]
assert twin["succeeded"] is True and len(twin["artifacts"]) == 5
assert [a["outputs"][0]["payload_sha256"] for a in rot["artifacts"]] == [
    a["outputs"][0]["payload_sha256"] for a in twin["artifacts"]
]
PY
    fge_assert_eq "CAPSULE-${fmt^^}-008" "1" "$twin_ok" \
      "empty-root twin succeeds identically with matching output digests (${fmt})"

    # 6. Corrupt output store omits record non-fatally while reuse is off, and
    #    fg artifact quarantine-output-store puts the damaged store aside cleanly.
    local journal_file
    journal_file="$(find "$store" -maxdepth 2 -type f -name "custody.fgos" | head -n 1)"
    python3 - "$journal_file" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[-1] ^= 0xff
p.write_bytes(bytes(b))
PY
    local deg_nonce="88888888888888888888888888888883"
    local deg_json
    deg_json="$("$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --workflow .github/workflows/capsule.yml \
      --run-parent "$runs" \
      --run-id "$deg_nonce" \
      --input .github \
      --object-format "$fmt" \
      --artifact-root "$store" \
      --artifact-logs \
      --artifact .github/workflows/capsule.yml:build:dist/out.txt)"
    local deg_ok=0
    python3 - "$deg_json" "$runs/workflow-${deg_nonce}" <<'PY' && deg_ok=1
import json, pathlib, sys
run = json.loads(sys.argv[1])["run"]
assert run["succeeded"] is True and run["workspaces_closed"] is True
art = run["artifacts"][0]
assert art.get("output_store_record_missing") is True, art
assert "CorruptJournal" in art.get("output_store_omitted_reason", ""), art
rec = json.loads((pathlib.Path(sys.argv[2]) / "job-000-artifacts.json").read_text())
assert rec.get("output_store_record_missing") is True, rec
assert "CorruptJournal" in rec.get("output_store_omitted_reason", ""), rec
PY
    fge_assert_eq "CAPSULE-${fmt^^}-009" "1" "$deg_ok" \
      "corrupt output store omits record non-fatally and reports reason while reuse is off (${fmt})"

    local quar_json
    quar_json="$("$fg_bin" artifact quarantine-output-store "$store" "$tenant" "$repo" "$inc" \
      --trusted-local --trust-domain "$trust")"
    local recov_nonce="88888888888888888888888888888884"
    local recov_json
    recov_json="$("$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --workflow .github/workflows/capsule.yml \
      --run-parent "$runs" \
      --run-id "$recov_nonce" \
      --input .github \
      --object-format "$fmt" \
      --artifact-root "$store" \
      --artifact-logs \
      --artifact .github/workflows/capsule.yml:build:dist/out.txt)"
    local quar_ok=0
    python3 - "$quar_json" "$recov_json" "$store" <<'PY' && quar_ok=1
import json, pathlib, sys
q = json.loads(sys.argv[1])
assert q["disposition"] == "quarantined", q
assert q["evidence_deleted"] is False, q
q_path = pathlib.Path(bytes.fromhex(q["quarantined_directory_hex"]).decode())
assert (q_path / "custody.fgos").is_file()
run = json.loads(sys.argv[2])["run"]
assert run["succeeded"] is True
assert "output_store_record_missing" not in run["artifacts"][0], run["artifacts"][0]
store = pathlib.Path(sys.argv[3])
live_dirs = [p for p in store.iterdir() if p.is_dir() and p.name.startswith("output-store-") and ".quarantined-" not in p.name]
assert len(live_dirs) == 1 and (live_dirs[0] / "custody.fgos").is_file()
PY
    fge_assert_eq "CAPSULE-${fmt^^}-010" "1" "$quar_ok" \
      "fg artifact quarantine-output-store preserves damaged store and subsequent run starts cleanly (${fmt})"

    # 7. Failed job saving an artifact reports outcome=failed (never refused) and saves output.
    local fail_nonce="88888888888888888888888888888885"
    local fail_json=""
    local fail_exit=0
    fail_json="$("$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --workflow .github/workflows/fail.yml \
      --run-parent "$runs" \
      --run-id "$fail_nonce" \
      --input .github \
      --object-format "$fmt" \
      --artifact-root "$store" \
      --artifact-logs \
      --artifact .github/workflows/fail.yml:failjob:dist/diag.txt)" || fail_exit=$?
    local fail_diag_id
    fail_diag_id="$(python3 - "$fail_exit" "$fail_json" <<'PY'
import json, sys
exit_code = int(sys.argv[1])
assert exit_code == 1, exit_code
run = json.loads(sys.argv[2])["run"]
assert run["succeeded"] is False
assert run["execution"]["jobs"][0]["outcome"] == "failed", run["execution"]["jobs"][0]
assert len(run["artifacts"]) == 1, run["artifacts"]
print(run["artifacts"][0]["outputs"][0]["artifact_id_sha256"])
PY
)"
    local fail_export="$work/${fmt}-fail-diag.txt"
    "$fg_bin" artifact export "$store" "$tenant" "$repo" "$inc" \
      --trusted-local --trust-domain "$trust" --id "$fail_diag_id" --output "$fail_export" >/dev/null
    fge_assert_eq "CAPSULE-${fmt^^}-011" "FAIL-DIAG-PAYLOAD" "$(cat "$fail_export")" \
      "failed job with --artifact reports outcome=failed and preserves saved artifact (${fmt})"

    # 8. DEFECT 5 table: while a long run with a finished quick job and sleeping second
    #    job is active on the same artifact root:
    #    - `fg artifact inspect` of an older intact artifact exits 0 and shows check_receipt;
    #    - a second `fg workflow run --artifact-logs` exits 0 with no omitted record;
    #    - permitted twins after the long run finishes also succeed identically.
    local conc_store="$work/${fmt}-conc-store"
    mkdir -p "$conc_store"
    chmod 700 "$conc_store"
    local conc_seed_json
    conc_seed_json="$("$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --workflow .github/workflows/capsule.yml \
      --run-parent "$runs" \
      --run-id "99999999999999999999999999999901" \
      --input .github \
      --object-format "$fmt" \
      --artifact-root "$conc_store" \
      --artifact-logs \
      --artifact .github/workflows/capsule.yml:build:dist/out.txt)"
    local conc_art_id
    conc_art_id="$(python3 - "$conc_seed_json" <<'PY'
import json, sys
run = json.loads(sys.argv[1])["run"]
assert run["succeeded"] is True
print(run["artifacts"][0]["outputs"][0]["artifact_id_sha256"])
PY
)"
    local conc_ok=0
    python3 - "$fg_bin" "$node" "$tenant" "$repo" "$inc" "$trust" "$fmt" "$runs" "$conc_store" "$conc_art_id" <<'PY' && conc_ok=1
import json, subprocess, sys, time

fg, node, tenant, repo, inc, trust, fmt, runs, store, art_id = sys.argv[1:]

def run_wf(run_id, wf_name):
    return subprocess.Popen(
        [
            fg, "workflow", "run", node, tenant, repo, "refs/heads/main",
            "--trusted-local", "--workflow", f".github/workflows/{wf_name}",
            "--run-parent", runs, "--run-id", run_id, "--input", ".github",
            "--object-format", fmt, "--artifact-root", store, "--artifact-logs",
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )

def inspect_art():
    proc = subprocess.run(
        [fg, "artifact", "inspect", store, tenant, repo, inc,
         "--trusted-local", "--trust-domain", trust, "--id", art_id],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
    doc = json.loads(proc.stdout)
    assert isinstance(doc.get("check_receipt"), dict), doc

# Baseline inspect before long run
inspect_art()

# Launch long run (quick job finishes immediately, slow job sleeps 4s)
long_proc = run_wf("99999999999999999999999999999902", "long.yml")
time.sleep(1.5)
assert long_proc.poll() is None, "long run should still be running"

# Row 1: inspect older artifact while long run is sleeping
inspect_art()

# Row 2: second concurrent run while long run is sleeping must not lose its record
short_proc = run_wf("99999999999999999999999999999903", "short.yml")
short_out, short_err = short_proc.communicate(timeout=30)
assert short_proc.returncode == 0, (short_proc.returncode, short_out, short_err)
short_run = json.loads(short_out)["run"]
assert short_run["succeeded"] is True
for log in short_run["artifact_logs"]:
    assert "output_store_record_missing" not in log, log

assert long_proc.poll() is None, "long run should still be working after short run"
long_out, long_err = long_proc.communicate(timeout=30)
assert long_proc.returncode == 0, (long_proc.returncode, long_out, long_err)
long_run = json.loads(long_out)["run"]
assert long_run["succeeded"] is True
for log in long_run["artifact_logs"]:
    assert "output_store_record_missing" not in log, log

# Row 3 (permitted twins after long run ended): inspect & later run succeed identically
inspect_art()
later_proc = run_wf("99999999999999999999999999999904", "short.yml")
later_out, later_err = later_proc.communicate(timeout=30)
assert later_proc.returncode == 0, (later_proc.returncode, later_out, later_err)
later_run = json.loads(later_out)["run"]
assert later_run["succeeded"] is True
for log in later_run["artifact_logs"]:
    assert "output_store_record_missing" not in log, log
PY
    fge_assert_eq "CAPSULE-${fmt^^}-012" "1" "$conc_ok" \
      "concurrent long run never blocks fg artifact inspect or second workflow run, matching post-run twins (${fmt})"

    # 9. DEFECT 6 table: crash cuts A, B, C during segment rotation all recover automatically
    #    without losing records or requiring quarantine, matching the uncut control twin,
    #    while genuine rollback truncation still fails closed.
    local cuts_ok=0
    python3 - "$fg_bin" "$node" "$tenant" "$repo" "$inc" "$trust" "$fmt" "$runs" "$work/${fmt}-cuts" <<'PY' && cuts_ok=1
import json, pathlib, shutil, subprocess, sys

fg, node, tenant, repo, inc, trust, fmt, runs, cut_base_s = sys.argv[1:]
cut_base = pathlib.Path(cut_base_s)
cut_base.mkdir(mode=0o700, parents=True, exist_ok=True)
seq = iter(range(1, 50))

def run_rot(art_dir, wf_name, extra_args=()):
    rid = f"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{next(seq):02x}"
    proc = subprocess.run(
        [
            fg, "workflow", "run", node, tenant, repo, "refs/heads/main",
            "--trusted-local", "--workflow", f".github/workflows/{wf_name}",
            "--run-parent", runs, "--run-id", rid, "--input", ".github",
            "--object-format", fmt, "--artifact-root", str(art_dir),
            "--artifact-logs", "--output-store-max-entries", "1", *extra_args,
        ],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
    return json.loads(proc.stdout)["run"]

whole = cut_base / "whole"
whole.mkdir(mode=0o700)
seed = run_rot(whole, "capsule.yml", ("--artifact", ".github/workflows/capsule.yml:build:dist/out.txt"))
first_art_id = seed["artifacts"][0]["outputs"][0]["artifact_id_sha256"]
before = cut_base / "before"
shutil.copytree(whole, before)
# Trigger rotation into seg-000001 + custody.chain + fresh custody.fgos
run_rot(whole, "short.yml")

def verify_case(label, case_dir):
    # First check read-only inspect of archived artifact works even before next write!
    insp0 = subprocess.run(
        [fg, "artifact", "inspect", str(case_dir), tenant, repo, inc,
         "--trusted-local", "--trust-domain", trust, "--id", first_art_id],
        capture_output=True, text=True, timeout=30,
    )
    assert insp0.returncode == 0, (label, "pre-write inspect", insp0.returncode, insp0.stderr)
    assert isinstance(json.loads(insp0.stdout).get("check_receipt"), dict), (label, insp0.stdout)
    # Next two runs must succeed with zero omissions
    for wf in ("short.yml", "capsule.yml"):
        r = run_rot(case_dir, wf)
        for log in r["artifact_logs"]:
            assert "output_store_record_missing" not in log, (label, wf, log)
    # Post-recovery inspect of archived artifact still shows receipt
    insp1 = subprocess.run(
        [fg, "artifact", "inspect", str(case_dir), tenant, repo, inc,
         "--trusted-local", "--trust-domain", trust, "--id", first_art_id],
        capture_output=True, text=True, timeout=30,
    )
    assert insp1.returncode == 0 and isinstance(json.loads(insp1.stdout).get("check_receipt"), dict), label

# Control: nothing cut
verify_case("control", shutil.copytree(whole, cut_base / "control"))

# Cut A: journal renamed to seg-000001.fgos + seg-000001.pin written, custody.chain NOT yet written
a_dir = next(before.glob("output-store-*"))
shutil.copy2(a_dir / "custody.pin", a_dir / "custody.seg-000001.pin")
(a_dir / "custody.fgos").rename(a_dir / "custody.seg-000001.fgos")
verify_case("cut-A", before)

# Cut B: chain written and new 72-byte header-only journal created, custody.pin still holds old pin
b_root = shutil.copytree(whole, cut_base / "b")
b_dir = next(b_root.glob("output-store-*"))
(b_dir / "custody.fgos").write_bytes((b_dir / "custody.fgos").read_bytes()[:72])
shutil.copy2(b_dir / "custody.seg-000001.pin", b_dir / "custody.pin")
verify_case("cut-B", b_root)

# Cut C: chain written, new journal not yet created, custody.pin still holds old pin
c_root = shutil.copytree(whole, cut_base / "c")
c_dir = next(c_root.glob("output-store-*"))
(c_dir / "custody.fgos").rename(cut_base / "c-set-aside")
shutil.copy2(c_dir / "custody.seg-000001.pin", c_dir / "custody.pin")
verify_case("cut-C", c_root)

# Negative twin: genuine active-journal truncation where custody.pin does NOT match chain tip
neg_root = shutil.copytree(whole, cut_base / "neg")
neg_dir = next(neg_root.glob("output-store-*"))
(neg_dir / "custody.fgos").write_bytes((neg_dir / "custody.fgos").read_bytes()[:72])
neg_run = run_rot(neg_root, "short.yml")
assert neg_run["artifact_logs"][0].get("output_store_record_missing") is True, neg_run
assert "CheckpointMismatch" in neg_run["artifact_logs"][0].get("output_store_omitted_reason", ""), neg_run
PY
    fge_assert_eq "CAPSULE-${fmt^^}-013" "1" "$cuts_ok" \
      "rotation cuts A, B, C recover automatically with preserved receipts while genuine rollback refuses (${fmt})"
  done

  fge_phase teardown
  fge_note summary 'verified live fg workflow run + fg artifact inspect/export/quarantine-output-store + chained segment rotation + empty-root twin + non-fatal damaged store + failed-job artifact custody + concurrent long-run lock freedom + Cut A/B/C rotation recovery across SHA-1 and SHA-256'
}

main "$@"
