#!/usr/bin/env bash
# =============================================================================
# frankengit-a2e66: Live Certified FG-095 Workflow DAG Fusion & Normal-Form E2E
# =============================================================================
# Drives the real prebuilt `fg` binary end-to-end across BOTH SHA-1 and SHA-256:
#   1. Imports real SHA-1 and SHA-256 repositories (`fg import-repo`) and runs
#      real `fg workflow run` with `--dag-fusion certified` AND `--dag-fusion off`,
#      proving unknown `--dag-fusion invalid` fails closed with exit 2.
#   2. Executes `fg workflow fuse-dag --dag-fusion certified` on a 9-step FG-095
#      DAG exercising:
#        - guard AST simplification certified via `fgit-policy::egraph_cert`
#        - cascading deterministic duplicate-capsule fusion (`build_b -> build_a`,
#          `lint_b -> lint_a`)
#        - reverse-topological pure unreachable dead-step elimination (`dead_a`,
#          `dead_b`)
#        - non-fusion of `nondeterministic` and cross-`TrustDomain` steps
#        - goal preservation & rewiring (`publish_goal`)
#   3. Proves bit-exact A/A determinism AND input-order permutation confluence
#      (identical `fused_dag_sha256` & `cert_sha256` under shuffled step order).
#   4. Proves instant rollback via `--dag-fusion off` (`fused_dag_sha256 ==
#      orig_dag_sha256`, zero steps eliminated/fused).
#   5. Runs independent `fg workflow verify-fusion` on the clean certificate
#      (exit 0, `verified == true`) and on FIVE planted adversarial unsound
#      mutants (tampered `cert_sha256`, forged `deny -> allow` guard rewrite,
#      cross-`TrustDomain` fusion, `nondeterministic` fusion, live-goal dead
#      elimination), proving EVERY mutant fails closed with non-zero exit.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

fge_init workflow-confluent-normal-form-e2e
fge_cargo_target
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-a2e66
fge_context suite confluent-normal-form-e2e
fge_context evidence_class local_exact
fge_context non_claim 'Verifies real fg workflow run --dag-fusion certified|off, fg workflow fuse-dag, fg workflow verify-fusion, A/A permutation determinism, rollback, and 5 planted unsound-mutant refusals locally across SHA-1 and SHA-256; does not claim distributed multi-node scheduling.'

main() {
  fge_phase setup
  fge_step setup 'locating prebuilt fg binary and isolated private scratch root'
  local fg_bin="${FG_BIN:-${CARGO_TARGET_DIR}/debug/fg}"
  if [[ ! -x "$fg_bin" ]]; then
    fge_capture 'build-fg' cargo build --offline -p fgit-cli --bin fg
    fg_bin="${CARGO_TARGET_DIR}/debug/fg"
  fi
  fge_assert_eq 'A2E66-SETUP-001' "1" "$([[ -x "$fg_bin" ]] && echo 1 || echo 0)" \
    'prebuilt fg binary is executable'

  local work
  work="$(fge_tempdir fg-a2e66)"
  chmod 700 "$work"

  local tenant="11111111111111111111111111111111"
  local repo="22222222222222222222222222222222"

  fge_phase action
  for fmt in sha1 sha256; do
    fge_step "action-${fmt}" "verifying real fg workflow run + certified DAG fusion + mutant refusals (${fmt})"
    local src="$work/${fmt}-src"
    local node="$work/${fmt}-node"
    local runs="$work/${fmt}-runs"
    mkdir -p "$runs"
    chmod 700 "$runs"

    # Build a minimal valid bare Git repository (SHA-1 or SHA-256) with a real workflow file.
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
    (src / "config").write_text(
        "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
    )

wf = (
    b"name: a2e66-e2e\n"
    b"on: [push]\n"
    b"jobs:\n"
    b"  verify:\n"
    b"    runs-on: fgit-trusted-local\n"
    b"    steps:\n"
    b"      - name: ok\n"
    b"        run: echo A2E66-OK\n"
)
wf_oid = write_obj("blob", wf)
wf_dir_oid = write_obj("tree", b"100644 ci.yml\0" + wf_oid)
fg_dir_oid = write_obj("tree", b"40000 workflows\0" + wf_dir_oid)
root_tree_oid = write_obj("tree", b"40000 .frankengit\0" + fg_dir_oid)
commit_body = (
    f"tree {root_tree_oid.hex()}\n"
    "author Tester <tester@example.com> 1700000000 +0000\n"
    "committer Tester <tester@example.com> 1700000000 +0000\n\n"
    "init a2e66 workflow\n"
).encode()
commit_oid = write_obj("commit", commit_body)
(src / "refs/heads/main").write_text(commit_oid.hex() + "\n")
PY

    "$fg_bin" init "$node" "$tenant" "$repo" "$fmt" >/dev/null
    "$fg_bin" import "$node" "$tenant" "$repo" "33333333333333333333333333333333" "import-a2e66-${fmt}" "$src" >/dev/null

    # 1. Real `fg workflow run` with `--dag-fusion certified` AND `--dag-fusion off`
    local run_cert_json="$work/${fmt}-run-cert.json"
    local run_off_json="$work/${fmt}-run-off.json"
    "$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --object-format "$fmt" \
      --workflow .frankengit/workflows/ci.yml \
      --input .frankengit/workflows/ci.yml \
      --run-parent "$runs" \
      --run-id "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01" \
      --dag-fusion certified >"$run_cert_json"

    "$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --object-format "$fmt" \
      --workflow .frankengit/workflows/ci.yml \
      --input .frankengit/workflows/ci.yml \
      --run-parent "$runs" \
      --run-id "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa02" \
      --dag-fusion off >"$run_off_json"

    # Unknown --dag-fusion mode MUST fail closed with non-zero exit
    local bad_mode_exit=0
    "$fg_bin" workflow run "$node" "$tenant" "$repo" refs/heads/main \
      --trusted-local \
      --object-format "$fmt" \
      --workflow .frankengit/workflows/ci.yml \
      --input .frankengit/workflows/ci.yml \
      --run-parent "$runs" \
      --run-id "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa03" \
      --dag-fusion bogus >/dev/null 2>&1 || bad_mode_exit=$?
    fge_assert_ne "A2E66-${fmt^^}-BADMODE" "0" "$bad_mode_exit" \
      "fg workflow run refuses unknown --dag-fusion value (${fmt})"

    # 2. Certified FG-095 DAG fusion + A/A permutation determinism + rollback + 5 planted mutants
    local orig_dag="$work/${fmt}-orig.dag"
    local shuf_dag="$work/${fmt}-shuf.dag"
    local fused_dag="$work/${fmt}-fused.dag"
    local cert_file="$work/${fmt}-cert.tsv"
    local fuse_cert_json="$work/${fmt}-fuse-cert.json"
    local fuse_shuf_json="$work/${fmt}-fuse-shuf.json"
    local fuse_off_json="$work/${fmt}-fuse-off.json"
    local verify_clean_json="$work/${fmt}-verify-clean.json"

    cat >"$orig_dag" <<EOF
# FG-095 canonical workflow DAG (${fmt})
step	build_a	job_a	repo-${fmt}-v1	rust-nightly	/bin/sh	build	trusted-ci	deterministic	pure	-	role(ci)
step	build_b	job_b	repo-${fmt}-v1	rust-nightly	/bin/sh	build	trusted-ci	deterministic	pure	-	and(role(ci),role(ci))
step	lint_a	job_a	repo-${fmt}-v1	rust-nightly	/bin/sh	clippy	trusted-ci	deterministic	pure	build_a	role(ci)
step	lint_b	job_b	repo-${fmt}-v1	rust-nightly	/bin/sh	clippy	trusted-ci	deterministic	pure	build_b	role(ci)
step	dead_a	job_dead	dead-${fmt}	rust-nightly	/bin/sh	noop1	trusted-ci	deterministic	pure	-	allow
step	dead_b	job_dead	dead-${fmt}	rust-nightly	/bin/sh	noop2	trusted-ci	deterministic	pure	dead_a	allow
step	nondet_step	job_nd	repo-${fmt}-v1	rust-nightly	/bin/sh	build	trusted-ci	nondeterministic	pure	-	role(ci)
step	cross_domain_step	job_cd	repo-${fmt}-v1	rust-nightly	/bin/sh	build	untrusted-fork	deterministic	pure	-	role(ci)
step	publish_goal	job_pub	pub-${fmt}	rust-nightly	/bin/sh	publish	trusted-ci	deterministic	effectful	lint_a,lint_b	role(ci)
goal	publish_goal
goal	nondet_step
goal	cross_domain_step
EOF

    # Shuffled input order of the exact same DAG to prove order-independent confluence!
    cat >"$shuf_dag" <<EOF
goal	cross_domain_step
goal	publish_goal
goal	nondet_step
step	publish_goal	job_pub	pub-${fmt}	rust-nightly	/bin/sh	publish	trusted-ci	deterministic	effectful	lint_b,lint_a	role(ci)
step	cross_domain_step	job_cd	repo-${fmt}-v1	rust-nightly	/bin/sh	build	untrusted-fork	deterministic	pure	-	role(ci)
step	dead_b	job_dead	dead-${fmt}	rust-nightly	/bin/sh	noop2	trusted-ci	deterministic	pure	dead_a	allow
step	lint_b	job_b	repo-${fmt}-v1	rust-nightly	/bin/sh	clippy	trusted-ci	deterministic	pure	build_b	role(ci)
step	build_b	job_b	repo-${fmt}-v1	rust-nightly	/bin/sh	build	trusted-ci	deterministic	pure	-	and(role(ci),role(ci))
step	nondet_step	job_nd	repo-${fmt}-v1	rust-nightly	/bin/sh	build	trusted-ci	nondeterministic	pure	-	role(ci)
step	dead_a	job_dead	dead-${fmt}	rust-nightly	/bin/sh	noop1	trusted-ci	deterministic	pure	-	allow
step	lint_a	job_a	repo-${fmt}-v1	rust-nightly	/bin/sh	clippy	trusted-ci	deterministic	pure	build_a	role(ci)
step	build_a	job_a	repo-${fmt}-v1	rust-nightly	/bin/sh	build	trusted-ci	deterministic	pure	-	role(ci)
EOF

    "$fg_bin" workflow fuse-dag --dag "$orig_dag" --dag-fusion certified \
      --write-fused "$fused_dag" --write-cert "$cert_file" >"$fuse_cert_json"
    "$fg_bin" workflow fuse-dag --dag "$shuf_dag" --dag-fusion certified >"$fuse_shuf_json"
    "$fg_bin" workflow fuse-dag --dag "$orig_dag" --dag-fusion off >"$fuse_off_json"
    "$fg_bin" workflow verify-fusion --orig-dag "$orig_dag" --fused-dag "$fused_dag" --cert "$cert_file" >"$verify_clean_json"

    python3 - "$fuse_cert_json" "$fuse_shuf_json" "$fuse_off_json" "$verify_clean_json" <<'PY'
import json, pathlib, sys

c = json.loads(pathlib.Path(sys.argv[1]).read_text())
s = json.loads(pathlib.Path(sys.argv[2]).read_text())
o = json.loads(pathlib.Path(sys.argv[3]).read_text())
v = json.loads(pathlib.Path(sys.argv[4]).read_text())

assert c["mode"] == "certified" and c["status"] == "certified", c
assert c["steps_before"] == 9 and c["steps_after"] == 5, c
assert c["guard_rewrites_certified"] == 1, c
assert c["duplicate_capsules_fused"] == 2, c
assert c["dead_steps_eliminated"] == 2, c
assert c["redirect_map"] == {"build_b": "build_a", "lint_b": "lint_a"}, c
assert set(c["remaining_steps"]) == {
    "build_a",
    "lint_a",
    "nondet_step",
    "cross_domain_step",
    "publish_goal",
}, c
assert set(c["remaining_goals"]) == {"publish_goal", "nondet_step", "cross_domain_step"}, c
assert len(c["cert_sha256"]) == 64, c

# Input-order permutation confluence: identical canonical SHA-256 digests!
assert s["orig_dag_sha256"] == c["orig_dag_sha256"], (s, c)
assert s["fused_dag_sha256"] == c["fused_dag_sha256"], (s, c)
assert s["cert_sha256"] == c["cert_sha256"], (s, c)

# Instant rollback (`--dag-fusion off`): untouched canonical DAG!
assert o["mode"] == "off" and o["status"] == "bypassed_off", o
assert o["orig_dag_sha256"] == c["orig_dag_sha256"], o
assert o["fused_dag_sha256"] == o["orig_dag_sha256"], o
assert o["steps_before"] == 9 and o["steps_after"] == 9, o
assert o["duplicate_capsules_fused"] == 0 and o["dead_steps_eliminated"] == 0, o

# Independent verifier confirms clean certificate!
assert v["verified"] is True, v
assert v["cert_sha256"] == c["cert_sha256"], v
assert v["fused_dag_sha256"] == c["fused_dag_sha256"], v
PY
    fge_assert_eq "A2E66-${fmt^^}-CERT-PASS" "0" "$?" \
      "certified fusion, permutation confluence, rollback off, and clean verify-fusion succeeded (${fmt})"

    # 3. Five planted adversarial unsound mutants MUST ALL fail closed via `fg workflow verify-fusion`
    python3 - "$cert_file" "$orig_dag" "$work" "$fmt" <<'PY'
import pathlib, sys

cert_lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
work = pathlib.Path(sys.argv[3])
fmt = sys.argv[4]

# Mutant 1: tampered cert_sha256
m1 = list(cert_lines)
hdr = m1[0].split("\t")
hdr[8] = ("0" if hdr[8][0] != "0" else "1") + hdr[8][1:]
m1[0] = "\t".join(hdr)
(work / f"{fmt}-m1.tsv").write_text("\n".join(m1) + "\n")

# Mutant 2: forged guard rewrite claiming deny -> allow
m2 = list(cert_lines)
for i, ln in enumerate(m2):
    if ln.startswith("proof_guard\t"):
        cols = ln.split("\t")
        cols[4] = "allow"
        m2[i] = "\t".join(cols)
        break
(work / f"{fmt}-m2.tsv").write_text("\n".join(m2) + "\n")

# Mutant 3: unsound cross-TrustDomain fusion (cross_domain_step -> build_a)
m3 = list(cert_lines)
m3.append("proof_fuse\t" + "0" * 64 + "\t" + "0" * 64 + "\tbuild_a\tcross_domain_step")
(work / f"{fmt}-m3.tsv").write_text("\n".join(m3) + "\n")

# Mutant 4: unsound nondeterministic fusion (nondet_step -> build_a)
m4 = list(cert_lines)
m4.append("proof_fuse\t" + "0" * 64 + "\t" + "0" * 64 + "\tbuild_a\tnondet_step")
(work / f"{fmt}-m4.tsv").write_text("\n".join(m4) + "\n")

# Mutant 5: unsound elimination of live observable goal step (publish_goal)
m5 = list(cert_lines)
m5.append("proof_dead\t" + "0" * 64 + "\t" + "0" * 64 + "\tpublish_goal")
(work / f"{fmt}-m5.tsv").write_text("\n".join(m5) + "\n")
PY

    for m in m1 m2 m3 m4 m5; do
      local m_exit=0
      "$fg_bin" workflow verify-fusion \
        --orig-dag "$orig_dag" \
        --fused-dag "$fused_dag" \
        --cert "$work/${fmt}-${m}.tsv" >/dev/null 2>&1 || m_exit=$?
      fge_assert_ne "A2E66-${fmt^^}-MUTANT-${m^^}" "0" "$m_exit" \
        "planted unsound fusion mutant ${m} rejected fail-closed (${fmt})"
    done
  done

  fge_phase teardown
  fge_note summary 'verified live fg workflow run --dag-fusion certified|off, certified FG-095 DAG fusion, permutation confluence, rollback, and 5 planted unsound-mutant refusals across SHA-1 and SHA-256'
}

main "$@"
