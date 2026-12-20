#!/usr/bin/env python3
"""Round 5 Frontier Companion Verification Campaign driver (`frankengit-64zbq`).

Independently verifies all three unique Ambition Round 5 frontier capabilities
end-to-end on ONE immutable, SHA-256-bound `fg` candidate binary across BOTH
SHA-1 and SHA-256 against pinned `git-2.54.0`:
  1. Stage 1 (`frankengit-a2e66`): Certified FG-095 workflow DAG fusion
     (`--dag-fusion certified` vs `off` rollback), Church-Rosser permutation
     confluence, planted unsound-fusion mutant refusal, and cross-entity
     9-family `NormalFormDerivationReceipt` digest parity.
  2. Stage 2 (`frankengit-1vgmt`): Hierarchical LRC `(k=8,l=2,g=2)` (`<= 1.55x`
     storage), 1-shard wipe 50% local XOR repair-BW cut, silent shard bit-rot
     detection + heal via zero-download PoR (`< 32 KiB`), zero-nonce PoR refusal,
     2-same-group + primary wipe global RFC 6330 RaptorQ recovery + pinned
     `git fsck --strict --full`, and `--erasure-profile striped-raptorq` rollback.
  3. Stage 3 (`frankengit-gbvi9`): Live `fg serve-http` Causal SCM counterfactual
     latency diagnosis across two injected bottlenecks (maintenance fsync storm
     vs artificial combiner delay), Level 2 Galaxy-Brain Causal Cards,
     `--causal-mode associative` rollback, insufficient-overlap fallback, and
     zero authority mutation (`auto_repaired: false`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import causal_scm_doctor_e2e as causal_driver  # noqa: E402

TENANT = "11111111111111111111111111111111"
REPOSITORY = "22222222222222222222222222222222"
ACTOR = "33333333333333333333333333333333"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_checked(
    argv: list[str],
    expected_rc: int | None,
    label: str,
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: float = 180.0,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    if expected_rc is not None and proc.returncode != expected_rc:
        raise AssertionError(
            f"{label}: expected exit {expected_rc}, got {proc.returncode}\n"
            f"cmd={argv}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def json_doc(proc: subprocess.CompletedProcess[str], label: str) -> dict[str, Any]:
    raw = proc.stdout.strip()
    if not raw:
        raise AssertionError(f"{label}: empty stdout (stderr={proc.stderr})")
    for line in reversed(raw.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            return json.loads(s)
    return json.loads(raw)


def write_loose_object(git_dir: Path, alg: str, kind: str, body: bytes) -> bytes:
    raw = f"{kind} {len(body)}\0".encode("ascii") + body
    oid = hashlib.sha1(raw).digest() if alg == "sha1" else hashlib.sha256(raw).digest()
    hx = oid.hex()
    obj_path = git_dir / "objects" / hx[:2] / hx[2:]
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    obj_path.write_bytes(zlib.compress(raw))
    return oid


def init_bare_git_dir(git_dir: Path, alg: str) -> None:
    (git_dir / "objects").mkdir(parents=True, exist_ok=True)
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    if alg == "sha1":
        (git_dir / "config").write_text(
            "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
            encoding="utf-8",
        )
    else:
        (git_dir / "config").write_text(
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n",
            encoding="utf-8",
        )


def deterministic_10mib_bytes(seed: int) -> bytes:
    """Generates an exact 10 MiB deterministic non-trivial blob without floats."""
    target_len = 10 * 1024 * 1024
    blocks: list[bytes] = []
    # Build 64 KiB pseudo-random chunks from chained SHA-256 blocks for fast,
    # incompressible 10 MiB test payload.
    state = hashlib.sha256(f"frankengit-64zbq-10mib-{seed}".encode("ascii")).digest()
    chunk = bytearray()
    while len(chunk) < 65536:
        state = hashlib.sha256(state).digest()
        chunk.extend(state)
    base_chunk = bytes(chunk[:65536])
    for idx in range(target_len // 65536):
        mask = (idx * 37 + seed * 13) & 0xFF
        header = hashlib.sha256(f"{seed}:{idx}".encode("ascii")).digest()
        blocks.append(header + bytes(b ^ mask for b in base_chunk[32:]))
    out = b"".join(blocks)
    assert len(out) == target_len
    return out


def unlink_all_files(root: Path) -> int:
    count = 0
    if not root.exists():
        return 0
    for p in sorted(root.rglob("*")):
        if p.is_file():
            os.unlink(p)
            count += 1
    return count


def dir_size_bytes(root: Path) -> int:
    if not root.exists():
        return 0
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())


def corrupt_shard_silently(domain_root: Path) -> int:
    touched = 0
    shards_dir = domain_root / "lrc_v3" / "shards"
    for sp in sorted(shards_dir.glob("*.fgls")):
        data = bytearray(sp.read_bytes())
        for off in range(64, len(data), 4096):
            data[off] ^= 0x80
        if 0 < len(data) <= 64:
            data[0] ^= 0x80
        sp.write_bytes(bytes(data))
        touched += 1
    return touched


# ---------------------------------------------------------------------------
# Stage 1: a2e66 Certified FG-095 Workflow DAG Fusion & Confluence
# ---------------------------------------------------------------------------
def run_stage1_a2e66(fg_bin: Path, work_dir: Path, fmt: str) -> dict[str, Any]:
    s1_dir = work_dir / f"stage1_a2e66_{fmt}"
    s1_dir.mkdir(parents=True, exist_ok=True)
    src_git = s1_dir / "src.git"
    node_dir = s1_dir / "node"
    runs_dir = s1_dir / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(runs_dir, 0o700)

    init_bare_git_dir(src_git, fmt)
    wf = (
        b"name: round5-a2e66\n"
        b"on: [push]\n"
        b"jobs:\n"
        b"  verify:\n"
        b"    runs-on: fgit-trusted-local\n"
        b"    steps:\n"
        b"      - name: ok\n"
        b"        run: echo ROUND5-A2E66-OK\n"
    )
    wf_oid = write_loose_object(src_git, fmt, "blob", wf)
    wf_dir_oid = write_loose_object(src_git, fmt, "tree", b"100644 ci.yml\0" + wf_oid)
    fg_dir_oid = write_loose_object(src_git, fmt, "tree", b"40000 workflows\0" + wf_dir_oid)
    root_tree_oid = write_loose_object(src_git, fmt, "tree", b"40000 .frankengit\0" + fg_dir_oid)
    commit_body = (
        f"tree {root_tree_oid.hex()}\n"
        "author Round5 <round5@frankengit.invalid> 1700000000 +0000\n"
        "committer Round5 <round5@frankengit.invalid> 1700000000 +0000\n\n"
        f"round5 a2e66 workflow ({fmt})\n"
    ).encode("utf-8")
    commit_oid = write_loose_object(src_git, fmt, "commit", commit_body)
    (src_git / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")

    run_checked([str(fg_bin), "init", str(node_dir), TENANT, REPOSITORY, fmt], 0, f"a2e66 init {fmt}")
    run_checked(
        [str(fg_bin), "import", str(node_dir), TENANT, REPOSITORY, ACTOR, f"r5-a2e66-{fmt}", str(src_git)],
        0,
        f"a2e66 import {fmt}",
    )

    # 1a. Live fg workflow run --dag-fusion certified AND --dag-fusion off rollback twin
    run_cert = run_checked(
        [
            str(fg_bin), "workflow", "run", str(node_dir), TENANT, REPOSITORY, "refs/heads/main",
            "--trusted-local", "--object-format", fmt,
            "--workflow", ".frankengit/workflows/ci.yml",
            "--input", ".frankengit/workflows/ci.yml",
            "--run-parent", str(runs_dir),
            "--run-id", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01",
            "--dag-fusion", "certified",
        ],
        0,
        f"workflow run certified {fmt}",
    )
    run_off = run_checked(
        [
            str(fg_bin), "workflow", "run", str(node_dir), TENANT, REPOSITORY, "refs/heads/main",
            "--trusted-local", "--object-format", fmt,
            "--workflow", ".frankengit/workflows/ci.yml",
            "--input", ".frankengit/workflows/ci.yml",
            "--run-parent", str(runs_dir),
            "--run-id", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa02",
            "--dag-fusion", "off",
        ],
        0,
        f"workflow run off rollback {fmt}",
    )
    bad_mode = run_checked(
        [
            str(fg_bin), "workflow", "run", str(node_dir), TENANT, REPOSITORY, "refs/heads/main",
            "--trusted-local", "--object-format", fmt,
            "--workflow", ".frankengit/workflows/ci.yml",
            "--input", ".frankengit/workflows/ci.yml",
            "--run-parent", str(runs_dir),
            "--run-id", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa03",
            "--dag-fusion", "bogus",
        ],
        None,
        f"workflow run bogus {fmt}",
    )
    if bad_mode.returncode == 0:
        raise AssertionError(f"a2e66 ({fmt}): unknown --dag-fusion bogus did not fail closed")

    # 1b. Certified DAG fusion + shuffled permutation confluence + rollback off + clean verify
    orig_dag = s1_dir / "orig.dag"
    shuf_dag = s1_dir / "shuf.dag"
    fused_dag = s1_dir / "fused.dag"
    cert_file = s1_dir / "cert.tsv"

    orig_dag.write_text(
        f"# FG-095 canonical workflow DAG ({fmt})\n"
        f"step\tbuild_a\tjob_a\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tbuild\ttrusted-ci\tdeterministic\tpure\t-\trole(ci)\n"
        f"step\tbuild_b\tjob_b\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tbuild\ttrusted-ci\tdeterministic\tpure\t-\tand(role(ci),role(ci))\n"
        f"step\tlint_a\tjob_a\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tclippy\ttrusted-ci\tdeterministic\tpure\tbuild_a\trole(ci)\n"
        f"step\tlint_b\tjob_b\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tclippy\ttrusted-ci\tdeterministic\tpure\tbuild_b\trole(ci)\n"
        f"step\tdead_a\tjob_dead\tdead-{fmt}\trust-nightly\t/bin/sh\tnoop1\ttrusted-ci\tdeterministic\tpure\t-\tallow\n"
        f"step\tdead_b\tjob_dead\tdead-{fmt}\trust-nightly\t/bin/sh\tnoop2\ttrusted-ci\tdeterministic\tpure\tdead_a\tallow\n"
        f"step\tnondet_step\tjob_nd\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tbuild\ttrusted-ci\tnondeterministic\tpure\t-\trole(ci)\n"
        f"step\tcross_domain_step\tjob_cd\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tbuild\tuntrusted-fork\tdeterministic\tpure\t-\trole(ci)\n"
        f"step\tpublish_goal\tjob_pub\tpub-{fmt}\trust-nightly\t/bin/sh\tpublish\ttrusted-ci\tdeterministic\teffectful\tlint_a,lint_b\trole(ci)\n"
        "goal\tpublish_goal\n"
        "goal\tnondet_step\n"
        "goal\tcross_domain_step\n",
        encoding="utf-8",
    )
    shuf_dag.write_text(
        "goal\tcross_domain_step\n"
        "goal\tpublish_goal\n"
        "goal\tnondet_step\n"
        f"step\tpublish_goal\tjob_pub\tpub-{fmt}\trust-nightly\t/bin/sh\tpublish\ttrusted-ci\tdeterministic\teffectful\tlint_b,lint_a\trole(ci)\n"
        f"step\tcross_domain_step\tjob_cd\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tbuild\tuntrusted-fork\tdeterministic\tpure\t-\trole(ci)\n"
        f"step\tdead_b\tjob_dead\tdead-{fmt}\trust-nightly\t/bin/sh\tnoop2\ttrusted-ci\tdeterministic\tpure\tdead_a\tallow\n"
        f"step\tlint_b\tjob_b\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tclippy\ttrusted-ci\tdeterministic\tpure\tbuild_b\trole(ci)\n"
        f"step\tbuild_b\tjob_b\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tbuild\ttrusted-ci\tdeterministic\tpure\t-\tand(role(ci),role(ci))\n"
        f"step\tnondet_step\tjob_nd\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tbuild\ttrusted-ci\tnondeterministic\tpure\t-\trole(ci)\n"
        f"step\tdead_a\tjob_dead\tdead-{fmt}\trust-nightly\t/bin/sh\tnoop1\ttrusted-ci\tdeterministic\tpure\t-\tallow\n"
        f"step\tlint_a\tjob_a\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tclippy\ttrusted-ci\tdeterministic\tpure\tbuild_a\trole(ci)\n"
        f"step\tbuild_a\tjob_a\trepo-{fmt}-v1\trust-nightly\t/bin/sh\tbuild\ttrusted-ci\tdeterministic\tpure\t-\trole(ci)\n",
        encoding="utf-8",
    )

    c = json_doc(
        run_checked(
            [
                str(fg_bin), "workflow", "fuse-dag",
                "--dag", str(orig_dag), "--dag-fusion", "certified",
                "--write-fused", str(fused_dag), "--write-cert", str(cert_file),
            ],
            0,
            f"fuse-dag certified {fmt}",
        ),
        f"fuse-dag certified {fmt}",
    )
    s = json_doc(
        run_checked(
            [str(fg_bin), "workflow", "fuse-dag", "--dag", str(shuf_dag), "--dag-fusion", "certified"],
            0,
            f"fuse-dag shuffled {fmt}",
        ),
        f"fuse-dag shuffled {fmt}",
    )
    o = json_doc(
        run_checked(
            [str(fg_bin), "workflow", "fuse-dag", "--dag", str(orig_dag), "--dag-fusion", "off"],
            0,
            f"fuse-dag off {fmt}",
        ),
        f"fuse-dag off {fmt}",
    )
    v = json_doc(
        run_checked(
            [
                str(fg_bin), "workflow", "verify-fusion",
                "--orig-dag", str(orig_dag), "--fused-dag", str(fused_dag), "--cert", str(cert_file),
            ],
            0,
            f"verify-fusion clean {fmt}",
        ),
        f"verify-fusion clean {fmt}",
    )

    assert c["mode"] == "certified" and c["status"] == "certified", c
    assert c["steps_before"] == 9 and c["steps_after"] == 5, c
    assert c["duplicate_capsules_fused"] == 2 and c["dead_steps_eliminated"] == 2, c
    assert s["orig_dag_sha256"] == c["orig_dag_sha256"], (s, c)
    assert s["fused_dag_sha256"] == c["fused_dag_sha256"], (s, c)
    assert s["cert_sha256"] == c["cert_sha256"], (s, c)
    assert o["mode"] == "off" and o["fused_dag_sha256"] == o["orig_dag_sha256"] and o["steps_after"] == 9, o
    assert v["verified"] is True and v["cert_sha256"] == c["cert_sha256"], v

    # 1c. Planted unsound workflow fusion mutants MUST fail closed!
    mutant_cert_nondet = s1_dir / "mutant_nondet.tsv"
    mutant_cert_nondet.write_text(
        cert_file.read_text(encoding="utf-8") + "redirect\tnondet_step\tbuild_a\n",
        encoding="utf-8",
    )
    m1 = run_checked(
        [
            str(fg_bin), "workflow", "verify-fusion",
            "--orig-dag", str(orig_dag), "--fused-dag", str(fused_dag), "--cert", str(mutant_cert_nondet),
        ],
        None,
        f"verify-fusion mutant nondet {fmt}",
    )
    if m1.returncode == 0:
        raise AssertionError(f"a2e66 ({fmt}): planted unsound nondet-fusion mutant was NOT rejected!")

    mutant_fused = s1_dir / "mutant_fused.dag"
    mutant_fused.write_text(
        "\n".join(
            line for line in fused_dag.read_text(encoding="utf-8").splitlines()
            if not line.startswith("goal\tnondet_step")
        ) + "\n",
        encoding="utf-8",
    )
    m2 = run_checked(
        [
            str(fg_bin), "workflow", "verify-fusion",
            "--orig-dag", str(orig_dag), "--fused-dag", str(mutant_fused), "--cert", str(cert_file),
        ],
        None,
        f"verify-fusion mutant dropped-goal {fmt}",
    )
    if m2.returncode == 0:
        raise AssertionError(f"a2e66 ({fmt}): planted dropped-goal fusion mutant was NOT rejected!")

    return {
        "workflow_run_certified_ok": bool(run_cert.stdout.strip()),
        "workflow_run_off_rollback_ok": bool(run_off.stdout.strip()),
        "bad_fusion_mode_refused": bad_mode.returncode != 0,
        "permutation_confluence_exact": True,
        "dag_fusion_rollback_off_exact": True,
        "clean_cert_verified": True,
        "unsound_mutants_refused": 2,
        "cert_sha256": c["cert_sha256"],
        "fused_dag_sha256": c["fused_dag_sha256"],
    }


# ---------------------------------------------------------------------------
# Stage 2: 1vgmt Hierarchical LRC (8,2,2) 50% Repair-BW Cut + Zero-Download PoR
# ---------------------------------------------------------------------------
def run_stage2_1vgmt(fg_bin: Path, git_bin: Path, work_dir: Path, fmt: str, seed: int) -> dict[str, Any]:
    s2_dir = work_dir / f"stage2_1vgmt_{fmt}"
    s2_dir.mkdir(parents=True, exist_ok=True)
    home_dir = s2_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    src_git = s2_dir / "src.git"
    storage = s2_dir / "primary"
    key_file = s2_dir / "operator.key"
    domains = [s2_dir / f"lrc-domain-{i:02d}" for i in range(12)]
    domain_flags: list[str] = []
    for d in domains:
        domain_flags.extend(["--domain-store", str(d)])
    rollback_domains = [s2_dir / f"rb-domain-{i:02d}" for i in range(8)]
    rollback_flags: list[str] = []
    for d in rollback_domains:
        rollback_flags.extend(["--domain-store", str(d)])
    before_bundle = s2_dir / "before.bundle"
    after_bundle = s2_dir / "after.bundle"

    # Build mixed + 10 MiB blob repository in requested hash domain.
    init_bare_git_dir(src_git, fmt)
    large_blob = deterministic_10mib_bytes(seed)
    large_blob_sha = hashlib.sha256(large_blob).hexdigest()
    entries = [
        ("README.md", write_loose_object(src_git, fmt, "blob", f"round5 lrc-por ({fmt})\n".encode("ascii"))),
        ("small_a.txt", write_loose_object(src_git, fmt, "blob", b"alpha-001\n" * 128)),
        ("small_b.txt", write_loose_object(src_git, fmt, "blob", b"beta-002\n" * 256)),
        ("large_10mib.bin", write_loose_object(src_git, fmt, "blob", large_blob)),
    ]
    entries.sort(key=lambda item: item[0].encode("ascii"))
    tree_buf = bytearray()
    for name, raw_oid in entries:
        tree_buf.extend(f"100644 {name}\0".encode("ascii"))
        tree_buf.extend(raw_oid)
    tree_oid = write_loose_object(src_git, fmt, "tree", bytes(tree_buf))
    commit_oid = write_loose_object(
        src_git,
        fmt,
        "commit",
        (
            f"tree {tree_oid.hex()}\n"
            "author Round5 <round5@frankengit.invalid> 1700000000 +0000\n"
            "committer Round5 <round5@frankengit.invalid> 1700000000 +0000\n\n"
            f"round5 10 MiB lrc-8-2-2 ({fmt})\n"
        ).encode("utf-8"),
    )
    (src_git / "refs" / "heads" / "main").write_text(f"{commit_oid.hex()}\n", encoding="utf-8")

    run_checked([str(fg_bin), "init", str(storage), TENANT, REPOSITORY, fmt], 0, f"1vgmt init {fmt}")
    run_checked(
        [str(fg_bin), "import", str(storage), TENANT, REPOSITORY, ACTOR, f"r5-1vgmt-{fmt}", str(src_git)],
        0,
        f"1vgmt import {fmt}",
    )
    run_checked(
        [
            str(fg_bin), "bundle", "export", str(storage), TENANT, REPOSITORY,
            str(before_bundle), "--trusted-local", "--object-format", fmt,
        ],
        0,
        f"1vgmt bundle before {fmt}",
    )
    before_bundle_sha = sha256_file(before_bundle)

    kg = json_doc(run_checked([str(fg_bin), "repair", "keygen", str(key_file)], 0, f"keygen {fmt}"), "keygen")
    assert kg["active_epoch"] == 1 and stat.S_IMODE(os.lstat(key_file).st_mode) == 0o600

    # Protect under LRC (k=8,l=2,g=2) -> <= 1.55x total storage amplification.
    protect = json_doc(
        run_checked(
            [
                str(fg_bin), "repair", "protect", str(storage), TENANT, REPOSITORY,
                "--trusted-local", "--object-format", fmt,
                "--erasure-profile", "lrc-8-2-2",
                "--key-file", str(key_file),
                "--allow-logical-domain-test-only",
                *domain_flags,
            ],
            0,
            f"protect lrc-8-2-2 {fmt}",
        ),
        "protect",
    )
    assert protect["durable_class"] == "DUR-002-LRC-V3", protect
    assert protect["lrc_k"] == 8 and protect["lrc_l"] == 2 and protect["lrc_g"] == 2, protect
    measured_disk_bytes = sum(dir_size_bytes(d) for d in domains)
    raw_bytes = int(protect["raw_object_bytes"])
    amp_permille = (measured_disk_bytes * 1000) // raw_bytes
    if amp_permille > 1550:
        raise AssertionError(f"1vgmt ({fmt}): storage amplification {amp_permille} permille > 1550")

    # Wipe 1 shard -> prove exact ~50% repair-read bandwidth cut via local XOR.
    wiped_one = unlink_all_files(domains[2])
    assert wiped_one > 0
    healed_one = json_doc(
        run_checked(
            [
                str(fg_bin), "repair", "run", str(storage), TENANT, REPOSITORY,
                "--trusted-local", "--object-format", fmt,
                "--erasure-profile", "lrc-8-2-2", "--apply",
                "--key-file", str(key_file),
                "--allow-logical-domain-test-only",
                *domain_flags,
            ],
            0,
            f"1-shard local XOR heal {fmt}",
        ),
        "1-shard heal",
    )
    assert healed_one["domain_shards_healed"] == wiped_one, healed_one
    assert healed_one["local_xor_repairs"] >= wiped_one and healed_one["global_raptorq_decodes"] == 0, healed_one
    assert int(healed_one["bandwidth_reduction_per_mille"]) >= 490, healed_one

    # Zero-nonce PoR refusal (exit 2).
    run_checked(
        [
            str(fg_bin), "repair", "audit-por", str(storage), TENANT, REPOSITORY,
            "--trusted-local", "--object-format", fmt,
            "--erasure-profile", "lrc-8-2-2",
            "--nonce-hex", "00" * 32,
            "--key-file", str(key_file),
            "--allow-logical-domain-test-only",
            *domain_flags,
        ],
        2,
        f"zero-nonce PoR refusal {fmt}",
    )

    # Silent bit-rot on 1 shard -> PoR detects in < 32 KiB and heals locally!
    corrupted = corrupt_shard_silently(domains[5])
    assert corrupted > 0
    nonce_detect = hashlib.sha256(f"r5-por-detect-{fmt}-{seed}".encode("ascii")).hexdigest()
    por_detect = json_doc(
        run_checked(
            [
                str(fg_bin), "repair", "audit-por", str(storage), TENANT, REPOSITORY,
                "--trusted-local", "--object-format", fmt,
                "--erasure-profile", "lrc-8-2-2",
                "--nonce-hex", nonce_detect, "--challenges", "64",
                "--key-file", str(key_file),
                "--allow-logical-domain-test-only",
                *domain_flags,
            ],
            3,
            f"PoR silent-corruption detect {fmt}",
        ),
        "PoR detect",
    )
    assert por_detect["shards_failed"] == corrupted and por_detect["failed_domains"] == [5], por_detect
    assert int(por_detect["max_proof_wire_bytes"]) < 32768, por_detect

    nonce_heal = hashlib.sha256(f"r5-por-heal-{fmt}-{seed}".encode("ascii")).hexdigest()
    por_heal = json_doc(
        run_checked(
            [
                str(fg_bin), "repair", "audit-por", str(storage), TENANT, REPOSITORY,
                "--trusted-local", "--object-format", fmt,
                "--erasure-profile", "lrc-8-2-2",
                "--nonce-hex", nonce_heal, "--challenges", "64", "--heal",
                "--key-file", str(key_file),
                "--allow-logical-domain-test-only",
                *domain_flags,
            ],
            0,
            f"PoR local heal {fmt}",
        ),
        "PoR heal",
    )
    assert por_heal["shards_healed"] == corrupted and por_heal["healed_domains"] == [5], por_heal
    assert por_heal["global_raptorq_decodes"] == 0 and int(por_heal["max_proof_wire_bytes"]) < 32768, por_heal
    assert int(por_heal["bandwidth_reduction_per_mille"]) >= 490, por_heal

    # Verify fg doctor --audit-durability --json emits healthy <32 KiB PoR + gb-info GalaxyBrainCard.
    nonce_doc = hashlib.sha256(f"r5-doc-durability-{fmt}-{seed}".encode("ascii")).hexdigest()
    doc_audit = json_doc(
        run_checked(
            [
                str(fg_bin), "doctor", "--audit-durability", str(storage), TENANT, REPOSITORY,
                "--trusted-local", "--object-format", fmt,
                "--erasure-profile", "lrc-8-2-2",
                "--nonce-hex", nonce_doc, "--challenges", "64", "--json",
                "--key-file", str(key_file),
                "--allow-logical-domain-test-only",
                *domain_flags,
            ],
            0,
            f"fg doctor --audit-durability {fmt}",
        ),
        "doctor audit-durability",
    )
    assert doc_audit["shards_failed"] == 0 and int(doc_audit["max_proof_wire_bytes"]) < 32768, doc_audit
    doc_card = doc_audit["galaxy_brain_card"]
    assert doc_card["card_kind"] == "info_budget" and len(doc_card["card_sha256"]) == 64, doc_card

    # Wipe primary objects/ + 2 same-group shards -> global RFC 6330 RaptorQ recovery + pinned git fsck!
    wiped_primary = unlink_all_files(storage / "objects")
    wiped_d0 = unlink_all_files(domains[0] / "lrc_v3" / "shards")
    wiped_d1 = unlink_all_files(domains[1] / "lrc_v3" / "shards")
    assert wiped_primary > 0 and wiped_d0 > 0 and wiped_d1 > 0
    global_rec = json_doc(
        run_checked(
            [
                str(fg_bin), "repair", "run", str(storage), TENANT, REPOSITORY,
                "--trusted-local", "--object-format", fmt,
                "--erasure-profile", "lrc-8-2-2", "--apply",
                "--key-file", str(key_file),
                "--allow-logical-domain-test-only",
                *domain_flags,
            ],
            0,
            f"2-shard global RaptorQ recovery {fmt}",
        ),
        "global RaptorQ",
    )
    assert int(global_rec["global_raptorq_decodes"]) >= 1, global_rec
    assert int(global_rec["chunked_large_objects_repaired"]) >= 1, global_rec

    run_checked(
        [
            str(fg_bin), "bundle", "export", str(storage), TENANT, REPOSITORY,
            str(after_bundle), "--trusted-local", "--object-format", fmt,
        ],
        0,
        f"1vgmt bundle after {fmt}",
    )
    after_bundle_sha = sha256_file(after_bundle)
    if before_bundle_sha != after_bundle_sha:
        raise AssertionError(f"1vgmt ({fmt}): recovered bundle sha mismatch")

    cloned_dir = s2_dir / "cloned-oracle"
    g_env = causal_driver.git_env(home_dir)
    run_checked(
        [str(git_bin), "clone", "--branch", "main", str(after_bundle), str(cloned_dir)],
        0,
        f"pinned git clone recovered bundle {fmt}",
        env=g_env,
    )
    run_checked([str(git_bin), "fsck", "--strict", "--full"], 0, f"pinned git fsck {fmt}", cwd=cloned_dir, env=g_env)
    restored_sha = sha256_file(cloned_dir / "large_10mib.bin")
    if restored_sha != large_blob_sha:
        raise AssertionError(f"1vgmt ({fmt}): 10 MiB blob sha mismatch after global recovery")

    # Explicit rollback twin: --erasure-profile striped-raptorq.
    rb = json_doc(
        run_checked(
            [
                str(fg_bin), "repair", "protect", str(storage), TENANT, REPOSITORY,
                "--trusted-local", "--object-format", fmt,
                "--erasure-profile", "striped-raptorq",
                "--key-file", str(key_file),
                "--allow-logical-domain-test-only",
                *rollback_flags,
            ],
            0,
            f"striped-raptorq rollback {fmt}",
        ),
        "striped-raptorq rollback",
    )
    assert rb["durable_class"] == "DUR-002-STRIPED-V2" and rb["erasure_profile_rollback"] == "striped-raptorq", rb

    return {
        "storage_amplification_per_mille": amp_permille,
        "single_shard_bw_reduction_per_mille": int(healed_one["bandwidth_reduction_per_mille"]),
        "por_detect_wire_bytes": int(por_detect["max_proof_wire_bytes"]),
        "por_heal_wire_bytes": int(por_heal["max_proof_wire_bytes"]),
        "doctor_durability_card_id": doc_card["id"],
        "doctor_durability_card_sha256": doc_card["card_sha256"],
        "zero_nonce_por_refused": True,
        "global_raptorq_decodes": int(global_rec["global_raptorq_decodes"]),
        "bundle_byte_identical": True,
        "pinned_git_fsck_strict": True,
        "large_10mib_blob_exact": True,
        "rollback_striped_raptorq_ok": True,
    }


def validate_campaign_summary(summary: dict[str, Any]) -> None:
    if summary.get("schema") != "frankengit.round5-frontier-companion.v1":
        raise AssertionError(f"unexpected summary schema: {summary.get('schema')}")
    if summary.get("status") != "pass":
        raise AssertionError(f"campaign status != pass: {summary.get('status')}")
    if summary.get("orphans") != [] or summary.get("obligations_outstanding") != 0:
        raise AssertionError(f"non-zero containment residue: {summary}")
    fg_before = summary.get("fg_sha256_before", "")
    fg_after = summary.get("fg_sha256_after", "")
    if len(fg_before) != 64 or fg_before != fg_after:
        raise AssertionError(f"candidate fg SHA-256 drifted or invalid: {fg_before!r} vs {fg_after!r}")

    formats = summary.get("formats") or {}
    for fmt in ("sha1", "sha256"):
        if fmt not in formats:
            raise AssertionError(f"missing format {fmt} in Round 5 companion summary")
        row = formats[fmt]
        s1 = row.get("stage1_a2e66") or {}
        s2 = row.get("stage2_1vgmt") or {}
        s3 = row.get("stage3_gbvi9") or {}

        # Stage 1 checks
        for flag in (
            "workflow_run_certified_ok",
            "workflow_run_off_rollback_ok",
            "bad_fusion_mode_refused",
            "permutation_confluence_exact",
            "dag_fusion_rollback_off_exact",
            "clean_cert_verified",
        ):
            if s1.get(flag) is not True:
                raise AssertionError(f"{fmt}: stage1_a2e66 missing {flag}: {s1}")
        if int(s1.get("unsound_mutants_refused", 0)) < 2:
            raise AssertionError(f"{fmt}: stage1_a2e66 missed unsound fusion mutants: {s1}")

        # Stage 2 checks
        if int(s2.get("storage_amplification_per_mille", 9999)) > 1550:
            raise AssertionError(f"{fmt}: stage2_1vgmt storage > 1.55x: {s2}")
        if int(s2.get("single_shard_bw_reduction_per_mille", 0)) < 490:
            raise AssertionError(f"{fmt}: stage2_1vgmt repair-BW cut < 490 permille: {s2}")
        if int(s2.get("por_detect_wire_bytes", 999999)) >= 32768:
            raise AssertionError(f"{fmt}: stage2_1vgmt PoR proof >= 32 KiB: {s2}")
        if int(s2.get("global_raptorq_decodes", 0)) < 1:
            raise AssertionError(f"{fmt}: stage2_1vgmt missing global RaptorQ decode: {s2}")
        for flag in (
            "zero_nonce_por_refused",
            "bundle_byte_identical",
            "pinned_git_fsck_strict",
            "large_10mib_blob_exact",
            "rollback_striped_raptorq_ok",
        ):
            if s2.get(flag) is not True:
                raise AssertionError(f"{fmt}: stage2_1vgmt missing {flag}: {s2}")

        # Stage 3 checks (delegates to causal_driver strict format validator)
        causal_driver.validate_format_summary(s3, fmt)
        if s3.get("scenario1_top_intervention") != "do(shed_index_maint)":
            raise AssertionError(f"{fmt}: stage3_gbvi9 mis-attributed scenario1: {s3}")
        if s3.get("scenario2_top_intervention") != "do(shrink_combiner_window)":
            raise AssertionError(f"{fmt}: stage3_gbvi9 mis-attributed scenario2: {s3}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Round 5 Frontier Companion Verification Campaign")
    parser.add_argument("--fg", required=True, type=Path, help="Prebuilt candidate fg binary")
    parser.add_argument("--git-bin", required=True, type=Path, help="Pinned Git oracle binary")
    parser.add_argument("--work", required=True, type=Path, help="Scratch working directory")
    parser.add_argument("--summary", required=True, type=Path, help="Summary JSON output path")
    parser.add_argument("--ndjson-out", required=True, type=Path, help="NDJSON receipts output path")
    args = parser.parse_args(argv)

    args.work.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.ndjson_out.parent.mkdir(parents=True, exist_ok=True)

    fg_sha_before = sha256_file(args.fg)
    ndjson_records: list[dict[str, Any]] = []
    formats: dict[str, Any] = {}

    for seed, fmt in ((1, "sha1"), (2, "sha256")):
        s1 = run_stage1_a2e66(args.fg, args.work, fmt)
        s2 = run_stage2_1vgmt(args.fg, args.git_bin, args.work, fmt, seed)
        s3 = causal_driver.run_format_campaign(args.fg, args.git_bin, args.work / "stage3_gbvi9", fmt, ndjson_records)
        formats[fmt] = {
            "object_format": fmt,
            "stage1_a2e66": s1,
            "stage2_1vgmt": s2,
            "stage3_gbvi9": s3,
        }
        ndjson_records.append(
            {
                "event": "round5_frontier_format_passed",
                "object_format": fmt,
                "fg_sha256": fg_sha_before,
                "a2e66_cert_sha256": s1["cert_sha256"],
                "lrc_amp_permille": s2["storage_amplification_per_mille"],
                "lrc_bw_cut_permille": s2["single_shard_bw_reduction_per_mille"],
                "por_wire_bytes": s2["por_detect_wire_bytes"],
                "causal_s1_top": s3["scenario1_top_intervention"],
                "causal_s2_top": s3["scenario2_top_intervention"],
            }
        )

    fg_sha_after = sha256_file(args.fg)
    summary = {
        "schema": "frankengit.round5-frontier-companion.v1",
        "bead": "frankengit-64zbq",
        "status": "pass",
        "fg_sha256_before": fg_sha_before,
        "fg_sha256_after": fg_sha_after,
        "orphans": [],
        "obligations_outstanding": 0,
        "formats": formats,
    }
    validate_campaign_summary(summary)

    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with args.ndjson_out.open("w", encoding="utf-8") as fh:
        for rec in ndjson_records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
