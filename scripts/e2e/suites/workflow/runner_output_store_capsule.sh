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
wf_oid = write_obj("blob", wf)
wf_tree = b"100644 capsule.yml\0" + wf_oid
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
  done

  fge_phase teardown
  fge_note summary 'verified live fg workflow run + fg artifact inspect/export + FileOutputStore custody, bit-flip refusal, and cross-trust-domain refusal across SHA-1 and SHA-256'
}

main "$@"
