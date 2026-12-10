#!/usr/bin/env python3
"""Orchestrator for the 12-repo delta storage prototype (`frankengit-epic-zy8q.50`).

Reads `scripts/bench/amplification_ladder.tsv` without modifying it, materializes
pinned bare mirrors repacked deterministically with pinned oracle Git 2.54.0,
and runs `fgit-benchmark delta-prototype` across all 12 ladder repositories (plus
a combined `many_small_repositories_set` aggregate summary), verifying read-only
digests before and after and computing ADR-0004 corpus-class medians and decision
threshold results.

Zero destructive shell deletion (`rm` / `shutil.rmtree`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Sequence

DEFAULT_LADDER_TSV = Path("scripts/bench/amplification_ladder.tsv")
DEFAULT_ORACLE_GIT = (
    "/data/ssd/tmp/frankengit-followthrough-artifacts-20261126/oracle/installs/git-2.54.0/bin/git"
)
DEFAULT_ORACLE_EXEC = (
    "/data/ssd/tmp/frankengit-followthrough-artifacts-20261126/oracle/installs/git-2.54.0/libexec/git-core"
)
LOCAL_SEEDS = {
    "frankengit": "/data/projects/frankengit",
    "asupersync": "/data/projects/asupersync",
    "beads_rust": "/data/projects/beads_rust",
}


def load_ladder(tsv_path: Path) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in tsv_path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#") or line.startswith("repo\t"):
            continue
        parts = line.split("\t")
        if len(parts) < 5:
            raise RuntimeError(f"malformed ladder row: {line!r}")
        rows.append(
            {
                "repo": parts[0].strip(),
                "corpus_class": parts[1].strip(),
                "history_kind": parts[2].strip(),
                "pinned_commit": parts[3].strip(),
                "source_url": parts[4].strip(),
            }
        )
    return rows


def git_env(exec_path: str | None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    }
    if exec_path:
        env["GIT_EXEC_PATH"] = exec_path
    return env


def materialize_mirror(
    row: dict[str, str],
    mirror_root: Path,
    git_bin: str,
    exec_path: str | None,
) -> Path:
    repo = row["repo"]
    commit = row["pinned_commit"]
    url = row["source_url"]
    env = git_env(exec_path)
    dest = mirror_root / f"{repo}.git"
    pre_bare = mirror_root / f"{repo}-{commit[:12]}.bare"
    for cand in (pre_bare, dest):
        if (cand / "HEAD").exists():
            head = subprocess.check_output(
                [git_bin, "-C", str(cand), "rev-parse", "refs/heads/main"],
                text=True,
                env=env,
            ).strip()
            if head == commit:
                return cand

    raw = mirror_root / f".raw-{repo}.git"
    if not (raw / "HEAD").exists():
        src = LOCAL_SEEDS.get(repo, url)
        if src != url and not Path(src).exists():
            src = url
        print(f"[clone ] {repo} from {src}", flush=True)
        subprocess.run(
            [git_bin, "clone", "--bare", "--quiet", src, str(raw)],
            check=True,
            env=env,
        )
        chk = subprocess.run(
            [git_bin, "-C", str(raw), "rev-parse", "--verify", f"{commit}^{{commit}}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            check=False,
        )
        if chk.returncode != 0:
            subprocess.run(
                [git_bin, "-C", str(raw), "fetch", "--quiet", url, commit],
                check=True,
                env=env,
            )

    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run([git_bin, "init", "--bare", "--quiet", str(dest)], check=True, env=env)
    subprocess.run(
        [git_bin, "-C", str(dest), "fetch", "--quiet", str(raw), f"{commit}:refs/heads/main"],
        check=True,
        env=env,
    )
    subprocess.run(
        [git_bin, "-C", str(dest), "symbolic-ref", "HEAD", "refs/heads/main"],
        check=True,
        env=env,
    )
    subprocess.run(
        [
            git_bin,
            "-C",
            str(dest),
            "-c",
            "pack.threads=1",
            "-c",
            "pack.packSizeLimit=0",
            "repack",
            "-a",
            "-d",
            "-f",
            "--window=10",
            "--depth=50",
            "-q",
        ],
        check=True,
        env=env,
    )
    return dest


def recursive_digest(root: Path) -> str:
    h = hashlib.sha256()
    files: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.is_file() and not p.is_symlink():
                files.append((str(p.relative_to(root)), p))
    files.sort(key=lambda item: item[0])
    for rel, path in files:
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        data = path.read_bytes()
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)
    return h.hexdigest()


def summarize_ndjson(ndjson_path: Path) -> dict[str, object]:
    rows = [
        json.loads(line)
        for line in ndjson_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    by_key: dict[tuple[str, str], list[dict[str, object]]] = {}
    for r in rows:
        key = (str(r["encoding"]), str(r["params"]))
        by_key.setdefault(key, []).append(r)

    summary: dict[str, object] = {"total_rows": len(rows), "candidates": []}
    for (enc, params), items in by_key.items():
        by_class: dict[str, list[float]] = {}
        for r in items:
            by_class.setdefault(str(r["corpus_class"]), []).append(float(r["a_obj"]))
        class_medians = {
            cls: round(statistics.median(vals), 4) for cls, vals in sorted(by_class.items())
        }
        all_a = [float(r["a_obj"]) for r in items]
        all_p99 = [float(r["reconstruct_ms_p99"]) for r in items]
        all_reuse = [float(r["direct_delta_reuse_pct"]) for r in items]
        mismatches = sum(int(r["oid_mismatches"]) for r in items)
        summary["candidates"].append(  # type: ignore[union-attr]
            {
                "encoding": enc,
                "params": params,
                "repos": len(items),
                "median_a_obj_all": round(statistics.median(all_a), 4),
                "median_a_obj_by_class": class_medians,
                "max_reconstruct_ms_p99": round(max(all_p99), 3),
                "median_reconstruct_ms_p99": round(statistics.median(all_p99), 3),
                "median_direct_delta_reuse_pct": round(statistics.median(all_reuse), 2),
                "total_oid_mismatches": mismatches,
            }
        )
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the 12-repo delta storage prototype (frankengit-epic-zy8q.50)"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_mat = sub.add_parser("materialize", help="Materialize pinned bare ladder mirrors")
    p_mat.add_argument("--ladder", default=str(DEFAULT_LADDER_TSV))
    p_mat.add_argument("--mirror-root", default="/tmp/delta-proto-mirrors")
    p_mat.add_argument("--git", default=DEFAULT_ORACLE_GIT)
    p_mat.add_argument("--git-exec-path", default=DEFAULT_ORACLE_EXEC)
    p_mat.add_argument("--repos", default="", help="Comma-separated repo filter")

    p_run = sub.add_parser("run", help="Run fgit-benchmark delta-prototype across ladder")
    p_run.add_argument("--bench-bin", required=True)
    p_run.add_argument("--ladder", default=str(DEFAULT_LADDER_TSV))
    p_run.add_argument("--mirror-root", default="/tmp/delta-proto-mirrors")
    p_run.add_argument("--git", default=DEFAULT_ORACLE_GIT)
    p_run.add_argument("--git-exec-path", default=DEFAULT_ORACLE_EXEC)
    p_run.add_argument("--sha", required=True)
    p_run.add_argument("--threads", type=int, default=16)
    p_run.add_argument("--aa-passes", type=int, default=2)
    p_run.add_argument("--repos", default="", help="Comma-separated repo filter")
    p_run.add_argument("--out", required=True)
    p_run.add_argument("--summary-out", default="")

    p_sum = sub.add_parser("summarize", help="Summarize NDJSON output by ADR-0004 corpus class")
    p_sum.add_argument("--input", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "summarize":
        print(json.dumps(summarize_ndjson(Path(args.input)), indent=2, sort_keys=True))
        return 0

    rows = load_ladder(Path(args.ladder))
    if args.repos:
        wanted = {r.strip() for r in args.repos.split(",") if r.strip()}
        rows = [r for r in rows if r["repo"] in wanted]
        if not rows:
            raise RuntimeError(f"no matching repos for --repos {args.repos!r}")

    mirror_root = Path(args.mirror_root)
    mirror_root.mkdir(parents=True, exist_ok=True)
    exec_path = args.git_exec_path or None

    if args.cmd == "materialize":
        for row in rows:
            dest = materialize_mirror(row, mirror_root, args.git, exec_path)
            pbytes = sum(p.stat().st_size for p in (dest / "objects" / "pack").glob("*.pack"))
            print(f"[ready ] {row['repo']:14s} commit={row['pinned_commit'][:10]} packed={pbytes}", flush=True)
        return 0

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    all_lines: list[str] = []
    run_scratch = Path("/tmp/delta-proto-runs")
    run_scratch.mkdir(parents=True, exist_ok=True)
    for row in rows:
        repo = row["repo"]
        mirror = materialize_mirror(row, mirror_root, args.git, exec_path)
        before_digest = recursive_digest(mirror)
        repo_out = run_scratch / f"{repo}.delta-proto.ndjson"
        print(f"[bench ] {repo:14s} ({row['corpus_class']}) ...", flush=True)
        cmd = [
            args.bench_bin,
            "delta-prototype",
            "--git-mirror",
            str(mirror),
            "--sha",
            args.sha,
            "--repo",
            repo,
            "--corpus-class",
            row["corpus_class"],
            "--commit",
            row["pinned_commit"],
            "--threads",
            str(args.threads),
            "--aa-passes",
            str(args.aa_passes),
            "--out",
            str(repo_out),
        ]
        subprocess.run(cmd, check=True)
        after_digest = recursive_digest(mirror)
        if before_digest != after_digest:
            raise RuntimeError(
                f"mirror digest changed for {repo}: before={before_digest} after={after_digest}"
            )
        chunk_lines = [
            line for line in repo_out.read_text(encoding="utf-8").splitlines() if line.strip()
        ]
        all_lines.extend(chunk_lines)
        # Flush incrementally so partial progress is immediately inspectable
        out_path.write_text("\n".join(all_lines) + "\n", encoding="utf-8")
        for line in chunk_lines:
            d = json.loads(line)
            if d["encoding"] in ("baseline_whole_fgob", "candidate_a_git_delta", "candidate_b_cdc_blocks", "candidate_c_deflate_only"):
                print(
                    f"         {d['encoding']:24s} {d['params']:38s} a_obj={d['a_obj']:>10}x p99={d['reconstruct_ms_p99']}ms reuse={d['direct_delta_reuse_pct']}%",
                    flush=True,
                )

    summary = summarize_ndjson(out_path)
    if args.summary_out:
        Path(args.summary_out).write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
