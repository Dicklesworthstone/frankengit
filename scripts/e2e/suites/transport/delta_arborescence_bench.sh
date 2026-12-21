#!/usr/bin/env bash
# frankengit-szl7:
# Live real-binary E2E and interleaved A/A + A/B benchmark for Depth-Bounded
# Chu-Liu/Edmonds Optimal Delta-Base Selection Arborescence (`--delta-base-mode
# arborescence` vs rollback `--delta-base-mode linear`) across BOTH SHA-1 and
# SHA-256 against real `fg export`, `fg serve-http`, and pinned `git-2.54.0`
# (`git index-pack --strict`, `git fsck --full --strict`, live HTTP clone).
#
# Harness portability (FG-000A-PORT-019): uses pinned scripts/e2e/oracle/ only,
# zero raw host git, zero jq/awk/perl, zero RCH_CARGO_WRAPPER_BYPASS=1.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/oracle/suite.sh
. "${REPOSITORY_ROOT}/scripts/e2e/oracle/suite.sh"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-${REPOSITORY_ROOT}/scripts/e2e/lib.sh}"

fge_init fg-szl7-delta-arborescence-bench
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-szl7
fge_context evidence_class e2e_binary_delta_arborescence_bench
fge_context crates 'fgit-pack,fgit-node,fgit-cli'
fge_context non_claim 'Measured on a deterministic synthetic multi-branch + JSONL-heavy corpus (interleaved A/A and A/B runs) across SHA-1 and SHA-256; real-world pack ratios depend on repository object-similarity structure and cluster memory caps.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
is_regular_executable() {
  test -f "$1" && test -x "$1"
}
fge_assert_cmd 'FG-SZL7-E2E-001' 'FG_BIN names a prebuilt regular executable fg binary' \
  is_regular_executable "${FG_BIN}"
if [[ ! -f "${FG_BIN}" || ! -x "${FG_BIN}" ]]; then
  fge_die 'FG_BIN must name a prebuilt regular executable fg binary'
fi
fge_context fg_digest "$(fge_digest_file "${FG_BIN}")"
fge_context fg_revision "${FG_SOURCE:-unspecified}"

work="$(fge_tempdir delta-arborescence-bench)"
summary="$(fge_artifact_path "evidence/delta-arborescence-summary.ndjson")"
mkdir -p "$(dirname "${summary}")"
driver="${work}/driver.py"

cat >"${driver}" <<'PYEOF'
#!/usr/bin/env python3
"""Real-binary interleaved A/A + A/B E2E driver for frankengit-szl7."""

import argparse
import hashlib
import json
import os
import signal
import subprocess
import tempfile
import time
import zlib
from pathlib import Path

from many_ref_admission import run_command_measured

TENANT = "11" * 16
REPOSITORY = "22" * 16
ACTOR = "33" * 16


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def run_fg(
    fg_bin: str,
    args: list[str],
    expected_code: int | tuple[int, ...],
    label: str,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [fg_bin, *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    allowed = (expected_code,) if isinstance(expected_code, int) else expected_code
    if proc.returncode not in allowed:
        raise RuntimeError(
            f"{label}: expected exit {allowed}, got {proc.returncode}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def write_loose_object(git_dir: Path, alg: str, kind: str, payload: bytes) -> bytes:
    header = f"{kind} {len(payload)}\0".encode("ascii")
    framed = header + payload
    digest = hashlib.sha1(framed).digest() if alg == "sha1" else hashlib.sha256(framed).digest()
    hex_oid = digest.hex()
    obj_path = git_dir / "objects" / hex_oid[:2] / hex_oid[2:]
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    obj_path.write_bytes(zlib.compress(framed, level=1))
    return digest


def build_tree(git_dir: Path, alg: str, entries: list[tuple[str, bytes]]) -> bytes:
    ordered = sorted(entries, key=lambda item: item[0])
    body = bytearray()
    for name, raw_oid in ordered:
        body.extend(f"100644 {name}\0".encode("ascii"))
        body.extend(raw_oid)
    return write_loose_object(git_dir, alg, "tree", bytes(body))


def build_commit(
    git_dir: Path,
    alg: str,
    tree_oid: bytes,
    parent_oids: list[bytes],
    timestamp: int,
    message: str,
) -> bytes:
    lines = [f"tree {tree_oid.hex()}"]
    for p in parent_oids:
        lines.append(f"parent {p.hex()}")
    lines.append(f"author Bench <bench@example.invalid> {timestamp} +0000")
    lines.append(f"committer Bench <bench@example.invalid> {timestamp} +0000")
    lines.append("")
    lines.append(message)
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    return write_loose_object(git_dir, alg, "commit", payload)


def make_ledger(family: int, seed_tag: str, lines: int, corpus: str,
                prefix_note: str = "", suffix_note: str = "") -> bytes:
    chunks: list[bytes] = []
    if prefix_note:
        chunks.append((json.dumps({"event": "branch_header", "note": prefix_note}) + "\n").encode("utf-8"))
    for i in range(lines):
        # High-entropy deterministic payload per line so zlib alone cannot compress away
        # cross-branch duplication, while exact OFS_DELTA copies crush it by >95%!
        h = hashlib.sha256(f"fam-{family}-{seed_tag}-row-{i}".encode("ascii")).hexdigest()
        # Preserve the historical byte stream as a separate control. Leading
        # zeros are illegal in JSON numbers and changing them alters Git IDs.
        seq = f"{i:05d}" if corpus == "legacy" else f"{i:5d}"
        row = f'{{"fam":{family},"seq":{seq},"hash":"{h}","payload":"{h[::-1]}"}}\n'
        chunks.append(row.encode("utf-8"))
    if suffix_note:
        chunks.append((json.dumps({"event": "branch_tail", "note": suffix_note}) + "\n").encode("utf-8"))
    return b"".join(chunks)


def build_multibranch_jsonl_repo(git_dir: Path, alg: str, seed: int, corpus: str) -> dict:
    """Builds a multi-branch JSONL-heavy repo where 8 distinct 128 KiB JSONL ledgers
    have cross-branch shifted variants separated by 44 unrelated filler blobs (>32
    entry linear delta_window), simulating real multi-branch agent-fork histories."""
    (git_dir / "objects").mkdir(parents=True, exist_ok=True)
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    if alg == "sha1":
        cfg = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    else:
        cfg = "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
    (git_dir / "config").write_text(cfg, encoding="utf-8")
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    # 1) Base commit on main with 8 large JSONL ledgers (~110 KiB each, incompressible per-row hashes)
    base_entries: list[tuple[str, bytes]] = []
    for fam in range(8):
        body = make_ledger(fam, f"{alg}-{seed}", lines=650, corpus=corpus)
        if corpus == "jsonl":
            for expected, row in enumerate(body.splitlines()):
                require(json.loads(row)["seq"] == expected, "invalid ledger sequence")
        oid = write_loose_object(git_dir, alg, "blob", body)
        base_entries.append((f"ledger_{fam:02d}.jsonl", oid))
    t_main = build_tree(git_dir, alg, base_entries)
    c_main = build_commit(git_dir, alg, t_main, [], 1700000100, f"base ledgers ({alg})")

    # 2) Intermediate branch with 44 distinct unrelated incompressible blobs to push
    #    linear sliding window (delta_window = 32) past the base ledgers!
    noise_entries = list(base_entries)
    for idx in range(44):
        raw = bytearray()
        for blk in range(64):
            raw.extend(hashlib.sha256(f"noise-{alg}-{seed}-{idx}-{blk}".encode("ascii")).digest())
        oid = write_loose_object(git_dir, alg, "blob", bytes(raw))
        noise_entries.append((f"noise_{idx:02d}.bin", oid))
    t_noise = build_tree(git_dir, alg, noise_entries)
    c_noise = build_commit(git_dir, alg, t_noise, [c_main], 1700000200, "interleaved noise branch")

    # 3) Three feature/agent-fork branches editing the 8 JSONL ledgers with prepended
    #    events (shift-invariant edits!) and appended records at higher recency.
    expected_branch_files: dict[str, str] = {}
    branch_commits: dict[str, bytes] = {"main": c_noise}
    for b_idx, b_name in enumerate(["fork-alpha", "fork-beta", "fork-gamma"]):
        b_entries = list(noise_entries)
        for fam in range(8):
            edited = make_ledger(
                fam,
                f"{alg}-{seed}",
                lines=650,
                corpus=corpus,
                prefix_note=f"{b_name}-prepend-{fam}-{b_idx}",
                suffix_note=f"{b_name}-append-{fam}-{b_idx}",
            )
            oid = write_loose_object(git_dir, alg, "blob", edited)
            fname = f"ledger_{fam:02d}.jsonl"
            b_entries = [(k, v) for (k, v) in b_entries if k != fname]
            b_entries.append((fname, oid))
            if b_name == "fork-alpha" and fam == 0:
                expected_branch_files[fname] = hashlib.sha256(edited).hexdigest()
        tb = build_tree(git_dir, alg, b_entries)
        cb = build_commit(
            git_dir,
            alg,
            tb,
            [c_noise],
            1700000300 + b_idx * 100,
            f"agent fork {b_name} shifted jsonl updates",
        )
        branch_commits[b_name] = cb

    for b_name, cid in branch_commits.items():
        (git_dir / "refs" / "heads" / b_name).write_text(f"{cid.hex()}\n", encoding="utf-8")

    return {
        "branches": {k: v.hex() for k, v in branch_commits.items()},
        "expected_alpha_ledger0_sha256": expected_branch_files["ledger_00.jsonl"],
    }


def run_git(git_bin: str, args: list[str], label: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [git_bin, *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label}: git exited {proc.returncode}\n"
            f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
        )
    return proc


def verify_pack_with_pinned_git(
    git_bin: str, root: Path, alg: str, pack_path: Path, tag: str, branches: dict[str, str]
) -> None:
    repo_dir = root / f"verify-{tag}"
    init_args = ["init", "--bare", str(repo_dir)]
    if alg == "sha256":
        init_args = ["init", "--bare", "--object-format=sha256", str(repo_dir)]
    run_git(git_bin, init_args, f"git init bare ({tag})")
    data = pack_path.read_bytes()
    trailer = data[-hashlib.new(alg).digest_size:].hex()
    pack_dst = repo_dir / "objects" / "pack" / f"pack-{trailer}.pack"
    pack_dst.parent.mkdir(parents=True, exist_ok=True)
    pack_dst.write_bytes(data)
    run_git(git_bin, ["-C", str(repo_dir), "index-pack", "--strict", str(pack_dst)], f"git index-pack --strict ({tag})")
    # fsck in a bare repo with no refs cannot establish which history was
    # exported. Require the closure of every independently computed source tip.
    run_git(git_bin, ["-C", str(repo_dir), "fsck", "--strict", "--full", *branches.values()],
            f"git fsck --strict --full ({tag})")


def run_format(fg_bin: str, git_bin: str, alg: str, seed: int, corpus: str) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"fg-szl7-{alg}-") as td:
        root = Path(td)
        git_src = root / "src.git"
        storage = root / "primary"
        meta = build_multibranch_jsonl_repo(git_src, alg, seed, corpus)

        run_fg(fg_bin, ["init", str(storage), TENANT, REPOSITORY, alg], 0, "fg init")
        run_fg(
            fg_bin,
            ["import", str(storage), TENANT, REPOSITORY, ACTOR, "szl7-seed", str(git_src)],
            0,
            "fg import",
        )

        # 1) Explicit adversarial refusal controls: unknown --delta-base-mode fails closed!
        bad_pack = root / "should-not-exist.pack"
        refused_export = run_fg(
            fg_bin,
            [
                "export",
                str(storage),
                TENANT,
                REPOSITORY,
                str(bad_pack),
                "--pack-compression",
                "adaptive",
                "--delta-base-mode",
                "invalid-topology",
            ],
            2,
            "unknown --delta-base-mode on fg export fails closed",
        )
        require(not bad_pack.exists(), "refused fg export must not create pack file")

        # The positive and negative invocations differ only in the mode.
        # Missing operator flags also return 2, before mode parsing.
        stop_file = root / "http.stop"
        token_value = hashlib.sha256(f"szl7-http-token-{alg}-{seed}".encode("ascii")).hexdigest()
        token_file = root / "http.token"
        token_file.write_text(token_value + "\n", encoding="utf-8")
        os.chmod(token_file, 0o600)
        serve_args = [
            "serve-http", str(storage), TENANT, REPOSITORY, "127.0.0.1:0",
            "--trusted-local", "--token-file", str(token_file), "--principal", ACTOR,
            "--continuous", "--stop-file", str(stop_file),
            "--pack-compression", "adaptive", "--delta-base-mode",
        ]
        refused_http = run_fg(
            fg_bin,
            [*serve_args, "invalid-topology"],
            2,
            "unknown --delta-base-mode on fg serve-http fails closed",
        )
        for refusal in (refused_export, refused_http):
            require("invalid --delta-base-mode" in refusal.stderr and "invalid-topology" in refusal.stderr,
                    f"wrong refusal for {refusal.args[1]}: {refusal.stderr[-1000:]}")

        # 2) Interleaved A/A + A/B benchmark on real `fg export`!
        #    Order: linear_1, arb_1, linear_2, arb_2 (adaptive compression held constant!)
        samples: dict[str, dict] = {}
        for label, mode in [
            ("linear_1", "linear"),
            ("arb_1", "arborescence"),
            ("linear_2", "linear"),
            ("arb_2", "arborescence"),
            ("default", None),
        ]:
            out_pack = root / f"{label}.pack"
            args = [fg_bin, "export", str(storage), TENANT, REPOSITORY, str(out_pack),
                    "--pack-compression", "adaptive"]
            if mode is not None:
                args.extend(["--delta-base-mode", mode])
            proc, seconds, metrics = run_command_measured(args, root, label, timeout=300)
            require(proc.returncode == 0,
                    f"export {label} exited {proc.returncode}: {proc.stderr[-4000:]!r}")
            require(metrics.max_rss_kib and metrics.max_rss_kib > 0, f"missing export RSS for {label}")
            data = out_pack.read_bytes()
            samples[label] = {
                "path": out_pack,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "duration_ms": int(seconds * 1000),
                "peak_rss_kib": metrics.max_rss_kib,
                "cpu_seconds": metrics.cpu_seconds,
            }

        # A/A bit-exact determinism & rollback identity!
        require(samples["default"]["sha256"] == samples["linear_1"]["sha256"],
                "default export differed from explicit linear rollback")
        require(
            samples["linear_1"]["sha256"] == samples["linear_2"]["sha256"],
            f"linear A/A control diverged: {samples['linear_1']} vs {samples['linear_2']}",
        )
        require(
            samples["arb_1"]["sha256"] == samples["arb_2"]["sha256"],
            f"arborescence A/A control diverged: {samples['arb_1']} vs {samples['arb_2']}",
        )

        linear_bytes = samples["linear_1"]["bytes"]
        arb_bytes = samples["arb_1"]["bytes"]
        savings_permille = ((linear_bytes - arb_bytes) * 1000) // linear_bytes

        # 3) Verify BOTH linear rollback and arborescence packs directly with pinned git-2.54.0!
        verify_pack_with_pinned_git(git_bin, root, alg, samples["linear_1"]["path"], "linear", meta["branches"])
        verify_pack_with_pinned_git(git_bin, root, alg, samples["arb_1"]["path"], "arborescence", meta["branches"])

        # 4) Live `fg serve-http --delta-base-mode arborescence` + pinned git-2.54.0 HTTP clone!
        srv_out = root / "http.stdout"
        srv_err = root / "http.stderr"
        with srv_out.open("w", encoding="utf-8") as out_fh, srv_err.open("w", encoding="utf-8") as err_fh:
            srv = subprocess.Popen(
                [fg_bin, *serve_args, "arborescence"],
                stdout=out_fh,
                stderr=err_fh,
                text=True,
            )
            http_url = None
            try:
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline:
                    for line in srv_out.read_text(encoding="utf-8").splitlines():
                        line = line.strip()
                        if line.startswith("{"):
                            doc = json.loads(line)
                            if doc.get("type") == "smart_http_listening":
                                http_url = doc["url"]
                                break
                    if http_url is not None:
                        break
                    if srv.poll() is not None:
                        break
                    time.sleep(0.05)
                require(
                    http_url is not None,
                    f"fg serve-http did not emit smart_http_listening; stderr={srv_err.read_text(encoding='utf-8')[-2000:]}",
                )
                http_clone_dir = root / "http-cloned"
                clone_env = os.environ.copy()
                clone_env["GIT_CONFIG_COUNT"] = "3"
                clone_env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
                clone_env["GIT_CONFIG_VALUE_0"] = f"Authorization: Bearer {token_value}"
                clone_env["GIT_CONFIG_KEY_1"] = "http.proxy"
                clone_env["GIT_CONFIG_VALUE_1"] = ""
                clone_env["GIT_CONFIG_KEY_2"] = "protocol.version"
                clone_env["GIT_CONFIG_VALUE_2"] = "2"
                clone_proc = subprocess.run(
                    [git_bin, "clone", "--branch", "fork-alpha", http_url, str(http_clone_dir)],
                    capture_output=True,
                    text=True,
                    env=clone_env,
                    check=False,
                    timeout=300,
                )
                require(
                    clone_proc.returncode == 0,
                    f"pinned git HTTP clone failed ({clone_proc.returncode}): {clone_proc.stderr}",
                )
                fsck_proc = subprocess.run(
                    [git_bin, "-C", str(http_clone_dir), "fsck", "--strict", "--full"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                require(
                    fsck_proc.returncode == 0,
                    f"pinned git HTTP clone fsck --strict failed ({fsck_proc.returncode}): {fsck_proc.stderr}",
                )
                cloned_ledger = (http_clone_dir / "ledger_00.jsonl").read_bytes()
                for branch, expected in meta["branches"].items():
                    tip = run_git(git_bin, ["-C", str(http_clone_dir), "rev-parse", f"refs/remotes/origin/{branch}"],
                                  f"clone tip {branch}")
                    require(tip.stdout.strip() == expected, f"wrong HTTP clone tip for {branch}")
                cloned_sha = hashlib.sha256(cloned_ledger).hexdigest()
                require(
                    cloned_sha == meta["expected_alpha_ledger0_sha256"],
                    f"HTTP cloned ledger_00.jsonl sha mismatch: {cloned_sha} != {meta['expected_alpha_ledger0_sha256']}",
                )
            finally:
                stop_file.write_text("stop\n", encoding="utf-8")
                try:
                    srv.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    srv.send_signal(signal.SIGTERM)
                    try:
                        srv.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        srv.kill()
                        srv.wait()
                    raise
                require(srv.returncode == 0, f"serve-http shutdown exited {srv.returncode}")

        return {
            "object_format": alg,
            "corpus": corpus,
            "corpus_seed": seed,
            "verified_branch_tips": meta["branches"],
            "default_pack_sha256": samples["default"]["sha256"],
            "linear_pack_bytes": linear_bytes,
            "arborescence_pack_bytes": arb_bytes,
            "savings_permille": savings_permille,
            "linear_aa_sha256_match": True,
            "arborescence_aa_sha256_match": True,
            "linear_pack_sha256": samples["linear_1"]["sha256"],
            "arborescence_pack_sha256": samples["arb_1"]["sha256"],
            "linear_duration_ms": [samples["linear_1"]["duration_ms"], samples["linear_2"]["duration_ms"]],
            "arborescence_duration_ms": [samples["arb_1"]["duration_ms"], samples["arb_2"]["duration_ms"]],
            "child_max_rss_kb": max(row["peak_rss_kib"] for row in samples.values()),
            "export_peak_rss_kib": {k: v["peak_rss_kib"] for k, v in samples.items()},
            "export_cpu_seconds": {k: v["cpu_seconds"] for k, v in samples.items()},
            "oracle_index_pack_and_fsck_strict": True,
            "http_arborescence_clone_verified": True,
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg-bin", required=True)
    parser.add_argument("--git-bin", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    # Retain observations and check correctness across both formats even
    # when one of the measured packs misses the size threshold.
    results = []
    with open(args.summary, "w", encoding="utf-8") as fh:
        for corpus in ("jsonl", "legacy"):
            for alg, seed in (("sha1", 1), ("sha256", 2)):
                row = run_format(args.fg_bin, args.git_bin, alg, seed, corpus)
                fh.write(json.dumps(row, sort_keys=True) + "\n")
                fh.flush()
                results.append(row)
    misses = [
        f"{row['corpus']}/{row['object_format']} linear={row['linear_pack_bytes']}B "
        f"arborescence={row['arborescence_pack_bytes']}B savings={row['savings_permille']} permille"
        for row in results
        if row["arborescence_pack_bytes"] > row["linear_pack_bytes"] or row["savings_permille"] < 100
    ]
    require(not misses, "expected >=10% pack byte reduction for every corpus and format: " + ", ".join(misses))
    print(json.dumps({"ok": True, "formats": results}, sort_keys=True))


if __name__ == "__main__":
    main()
PYEOF

fge_phase action
fge_capture driver_run env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="${REPOSITORY_ROOT}/scripts/e2e/helpers:${REPOSITORY_ROOT}/scripts/e2e:${PYTHONPATH:-}" \
  python3 "${driver}" --fg-bin "${FG_BIN}" --git-bin "${GIT_ORACLE_BIN}" --summary "${summary}" || true
DRIVER_RC=$FGE_LAST_EXIT
if [[ "$DRIVER_RC" -ne 0 && -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
  cat "${FGE_LAST_STDERR_FILE}" >&2
fi
fge_assert_eq 'FG-SZL7-E2E-002' 0 "${DRIVER_RC}" \
  'Interleaved A/A & A/B arborescence vs linear pack benchmark + HTTP clone + pinned git-2.54.0 fsck across SHA-1 & SHA-256'

fge_phase teardown
if [[ "$DRIVER_RC" -eq 0 ]]; then
  fge_note summary "Both object formats met the synthetic JSONL pack reduction threshold. Checked repeated exports, default and linear equivalence, HTTP clone tips, unknown-mode diagnostics and strict pinned Git checks. Peak RSS is measured per export."
fi
