#!/usr/bin/env python3
"""Run the offline ADR-0004 encoding comparison on verified ladder inputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
from typing import Sequence

import amplification_ladder as al

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LADDER_TSV = ROOT / "scripts/bench/amplification_ladder.tsv"

BASELINE = ("baseline_whole_fgob", "fgob_uncompressed")
DELTA_DEPTHS = {("candidate_a_git_delta", f"depth={d},window=10,compression={c}"): d
                for d in (10, 50) for c in ("raw", "fgit-deflate")}
# The nine distinct EncodingSpec::all() configurations in the v1 experiment.
CANDIDATES = {
    BASELINE,
    ("candidate_c_deflate_only", "compression=fgit-deflate"),
    *DELTA_DEPTHS,
    *(("candidate_b_cdc_blocks", f"target={t}kib,compression=fgit-deflate") for t in (4, 16, 64)),
}
DEPTHS = ("chain_depth_p50", "chain_depth_p99", "chain_depth_max")
CHUNKS = ("unique_blocks", "total_chunk_refs")


def recursive_digest(root: Path) -> str:
    """Match the native reader's file-name, byte-length and content framing."""
    h = hashlib.sha256()
    files = []

    def fail(error):
        raise error

    for directory, dirs, names in os.walk(root, onerror=fail):
        for name in dirs:
            if (Path(directory) / name).is_symlink():
                raise al.LadderError(f"unexpected directory link in {root}")
        for name in names:
            path = Path(directory) / name
            if not stat.S_ISREG(path.lstat().st_mode):
                raise al.LadderError(f"unexpected non-file in {root}")
            files.append((str(path.relative_to(root)), path))
    for rel, path in sorted(files):
        h.update(rel.encode("utf-8") + b"\x00")
        with path.open("rb") as source:
            h.update(os.fstat(source.fileno()).st_size.to_bytes(8, "big"))
            for chunk in iter(lambda: source.read(1 << 20), b""):
                h.update(chunk)
    return h.hexdigest()


def select_rows(manifest: Path, selection: str) -> list[al.ManifestRow]:
    rows = al.load_manifest(manifest)
    if not selection:
        return rows
    wanted = [name.strip() for name in selection.split(",")]
    unknown = set(wanted) - {row.repo for row in rows}
    if unknown or len(wanted) != len(set(wanted)):
        raise al.LadderError(f"unknown or repeated --repos selection: {selection}")
    return [row for row in rows if row.repo in wanted]


def check_candidates(items, row, sha, passes, objects, expanded, packed):
    """Check a whole native group before publishing even its first row."""
    expected = dict(schema="frankengit.delta-prototype.v1", schema_version=1,
                    repo=row.repo, corpus_class=row.corpus_class, commit=row.pinned_commit,
                    sha=sha, objects=objects, verified_objects=objects, expanded_bytes=expanded,
                    packed_bytes=packed, clone_pack_entries=objects, outcome="pass", oid_mismatches=0,
                    aa_passes=passes, aa_bytes_exact=True)
    if (not isinstance(sha, str) or not sha.strip() or len(items) != len(CANDIDATES)
            or any(type(v) is not int or v <= 0 for v in (passes, objects, packed, expanded)) or passes < 2):
        raise al.LadderError(f"invalid or incomplete delta group for {row.repo}")
    remaining = CANDIDATES.copy()
    for r in items:
        key = (r.get("encoding"), r.get("params"))
        if not all(isinstance(s, str) for s in key) or key not in remaining:
            raise al.LadderError(f"duplicate or unknown encoding for {row.repo}: {key}")
        remaining.remove(key)
        for field, value in expected.items():
            if type(r.get(field)) is not type(value) or r[field] != value:
                raise al.LadderError(f"delta {field} mismatch for {row.repo} {key}")
        for field in ("stored_bytes", "payload_bytes", "index_and_envelope_bytes", "a_obj_ppm",
                      "cold_timed_objects", "direct_delta_reusable_entries", "new_delta_needed_entries",
                      "direct_delta_reuse_ppm", *DEPTHS):
            if type(r.get(field)) is not int or not 0 <= r[field] < 1 << 64:
                raise al.LadderError(f"invalid {field} for {row.repo}")
        depth_limit = DELTA_DEPTHS.get(key, 0)
        if not r["chain_depth_p50"] <= r["chain_depth_p99"] <= r["chain_depth_max"] <= depth_limit:
            raise al.LadderError(f"invalid delta depths for {row.repo}")
        if key[0] == "candidate_b_cdc_blocks":
            if (any(type(r.get(k)) is not int for k in CHUNKS)
                    or not 0 < r["unique_blocks"] <= r["total_chunk_refs"] < 1 << 64):
                raise al.LadderError(f"invalid block counts for {row.repo}")
        elif any(r.get(k) is not None for k in CHUNKS):
            raise al.LadderError(f"unexpected block counts for {row.repo}")
        stored = r["stored_bytes"]
        reused = r["direct_delta_reusable_entries"]
        # The native v1 formatter truncates ppm, then percent to hundredths.
        ppm = stored * 1_000_000 // packed
        reuse_ppm = reused * 1_000_000 // objects
        if (not stored or stored != r["payload_bytes"] + r["index_and_envelope_bytes"]
                or (key == BASELINE and r["payload_bytes"] != expanded)
                or (not depth_limit and reused)
                or type(r.get("a_obj")) not in (int, float)
                or type(r.get("direct_delta_reuse_pct")) not in (int, float)
                or r["a_obj_ppm"] != ppm or r.get("a_obj") != ppm / 1_000_000
                or reused + r["new_delta_needed_entries"] != objects
                or r["direct_delta_reuse_ppm"] != reuse_ppm
                or r.get("direct_delta_reuse_pct") != (reuse_ppm // 100) / 100
                or not 0 < r["cold_timed_objects"] <= objects):
            raise al.LadderError(f"invalid delta accounting for {row.repo} {key}")
        for field, samples in (("encode_ms", "aa_encode_ms_samples"),
                               ("reconstruct_ms_p99", "aa_reconstruct_p99_ms_samples")):
            values = r.get(samples)
            if (type(r.get(field)) not in (int, float) or not isinstance(values, list)
                    or len(values) != passes or values[0] != r[field]
                    or not all(type(v) in (int, float) and 0 <= v < math.inf for v in values)):
                raise al.LadderError(f"invalid {samples} for {row.repo}")


def source_summary(group: list[dict]) -> dict:
    """Keep real storage measurements separate from modeled candidate bytes."""
    row = group[0]
    info = {k: row[k] for k in ("commit", "objects", "expanded_bytes", "packed_bytes")}
    info["source_kind"] = row.get("source_kind", "unrecorded")
    if info["source_kind"] == "unrecorded" and "run_id" not in row:
        return info
    if info["source_kind"] not in ("git-mirror", "fg-root"):
        raise al.LadderError("unknown delta source kind")
    hashes = ["source_sha256", "pack_sha256"]
    if info["source_kind"] == "fg-root":
        hashes.append("fg_sha256")
    for name in hashes:
        if not isinstance(row.get(name), str) or not re.fullmatch("[0-9a-f]{64}", row[name]):
            raise al.LadderError(f"missing delta {name}")
        info[name] = row[name]
    if info["source_kind"] == "fg-root":
        audit = row.get("source_audit")
        objects, total = row.get("live_object_bytes"), row.get("live_total_bytes")
        if (not isinstance(audit, dict) or audit.get("object_graph_verified") is not True
                or type(audit.get("objects_verified")) is not int
                or type(audit.get("payload_bytes_verified")) is not int
                or audit.get("tip") != row["commit"] or audit.get("objects_verified") != row["objects"]
                or audit.get("payload_bytes_verified") != row["expanded_bytes"]
                or not al.is_token(audit.get("snapshot_token")) or not al.is_token(audit.get("selected_closure_root"))
                or type(objects) is not int or type(total) is not int or not 0 < objects <= total):
            raise al.LadderError(f"invalid stored graph receipt for {row['repo']}")
        info.update(source_audit=audit, live_object_bytes=objects, live_total_bytes=total)
    elif any(k in r for r in group for k in ("fg_sha256", "source_audit", "live_object_bytes", "live_total_bytes")):
        raise al.LadderError(f"unexpected root measurements for mirror {row['repo']}")
    if any(type(r.get(k)) is not type(value) or r[k] != value for r in group for k, value in info.items()):
        raise al.LadderError(f"mixed source measurements for {row['repo']}")
    if "source_audit" in info and any(type(r["source_audit"][k]) is not type(value)
                                      for r in group for k, value in info["source_audit"].items()):
        raise al.LadderError(f"mixed audit types for {row['repo']}")
    return info


def run_context(git, version, revision, dirty, bench_sha256, threads):
    return dict(git_provenance=git.identity, git_version=version, bench_sha256=bench_sha256,
                host=al.host_description(), threads=threads, driver_sha=revision, dirty=dirty)


def checked_context(rows: list[dict], selected: int) -> dict:
    """Legacy native rows predate source attribution. Never downgrade a partial receipt."""
    shared = ("run_id", "bench_sha256", "git_provenance", "git_version", "driver_sha", "dirty", "host", "threads")
    fields = (*shared, "run_rows", "selected_repositories", "source_kind", "source_sha256",
              "pack_sha256", "fg_sha256", "source_audit", "live_object_bytes", "live_total_bytes")
    if not any(key in row for row in rows for key in fields):
        return {"run_id": None}
    first = rows[0]
    for key, pattern in (("run_id", "[0-9a-f]{32}"), ("bench_sha256", "[0-9a-f]{64}"),
                         ("driver_sha", "[0-9a-f]{40}(?:[0-9a-f]{24})?")):
        if not isinstance(first.get(key), str) or not re.fullmatch(pattern, first[key]):
            raise al.LadderError(f"missing or invalid delta {key}")
    if (type(first.get("dirty")) is not bool or type(first.get("threads")) is not int or first["threads"] < 1
            or not isinstance(first.get("host"), str) or not first["host"].strip()):
        raise al.LadderError("invalid delta execution context")
    al.check_offline_source(ROOT, first.get("git_provenance"), first.get("git_version"))
    for row in rows:
        if (type(row.get("run_rows")) is not int or row["run_rows"] != len(rows)
                or type(row.get("selected_repositories")) is not int or row["selected_repositories"] != selected
                or any(type(row.get(k)) is not type(first[k]) or row[k] != first[k] for k in shared)):
            raise al.LadderError("incomplete or mixed delta runs")
    return {k: first[k] for k in shared}


def validated_groups(rows: list[dict], sources: dict[str, al.ManifestRow]) -> tuple[dict, dict]:
    groups = {}
    first = rows[0]
    for r in rows:
        if r["repo"] not in sources:
            raise al.LadderError(f"unknown delta repository {r['repo']}")
        groups.setdefault(r["repo"], []).append(r)
    context = checked_context(rows, len(groups))
    for name, group in groups.items():
        base = group[0]
        check_candidates(group, sources[name], first.get("sha"), first.get("aa_passes"),
                         base.get("objects"), base.get("expanded_bytes"), base.get("packed_bytes"))
    return groups, dict(context, sha=first["sha"], sources={name: source_summary(g) for name, g in groups.items()})


def compare_sources(roots: Sequence[Path], mirrors: Sequence[Path], manifest: Path = DEFAULT_LADDER_TSV) -> dict:
    """Match completed runs by repository and encoding, independent of shard and row order."""
    sources = {s.repo: s for s in al.load_manifest(manifest)}
    run_ids = set()
    context = {}

    def collect(paths, kind):
        indexed = {}
        for path in paths:
            rows = al.read_samples(path)
            groups, metadata = validated_groups(rows, sources)
            run_id = metadata.pop("run_id")
            if not run_id or run_id in run_ids:
                raise al.LadderError(f"expected distinct, attributed runs: {path}")
            run_ids.add(run_id)
            provenance = metadata.pop("sources")
            metadata["aa_passes"] = rows[0]["aa_passes"]
            for key, value in metadata.items():
                if context.setdefault(key, value) != value:
                    raise al.LadderError(f"delta {key} mismatch in {path}")
            for name, group in groups.items():
                info = provenance[name]
                if info["source_kind"] != kind or name in indexed:
                    raise al.LadderError(f"expected one {kind} group for {name} in {path}")
                if kind == "fg-root" and context.setdefault("fg_sha256", info["fg_sha256"]) != info["fg_sha256"]:
                    raise al.LadderError(f"mixed graph verifier builds in {path}")
                indexed[name] = {(r["encoding"], r["params"]): r for r in group}
        return indexed

    imported = collect(roots, "fg-root")
    packed = collect(mirrors, "git-mirror")
    if not imported or imported.keys() != packed.keys():
        raise al.LadderError(f"unpaired delta repositories: {sorted(imported.keys() ^ packed.keys())}")
    pairs = {}
    mismatches = []
    candidates = sorted(CANDIDATES - {BASELINE})
    shared = ("commit", "objects", "expanded_bytes", "packed_bytes", "pack_sha256")
    fields = ("stored_bytes", "payload_bytes", "index_and_envelope_bytes",
              "direct_delta_reusable_entries", *DEPTHS, *CHUNKS)
    for name in sorted(imported):
        root, mirror = imported[name], packed[name]
        a, b = root[BASELINE], mirror[BASELINE]
        for field in shared:
            if a[field] != b[field]:
                raise al.LadderError(f"source {field} mismatch for {name}")
        # A mirror models loose FGOB framing. A store can contain batch or
        # compacted segments. Only the eight re-encodings must agree.
        pairs[name] = dict({k: a[k] for k in shared}, root_run_id=a["run_id"], mirror_run_id=b["run_id"],
                           root_sha256=a["source_sha256"], mirror_sha256=b["source_sha256"],
                           source_audit=a["source_audit"], live_object_bytes=a["live_object_bytes"],
                           live_total_bytes=a["live_total_bytes"], root_baseline_bytes=a["stored_bytes"],
                           mirror_baseline_bytes=b["stored_bytes"])
        for key in candidates:
            a, b = root[key], mirror[key]
            changes = {k: dict(root=a[k], mirror=b[k]) for k in fields if a.get(k) != b.get(k)}
            if changes:
                mismatches.append(dict(repo=name, encoding=key[0], params=key[1], differences=changes))
    return dict(context, sources=pairs, comparisons=len(pairs) * len(candidates), mismatches=mismatches)


def summarize_ndjson(ndjson_path: Path, manifest: Path = DEFAULT_LADDER_TSV) -> dict:
    rows = al.read_samples(ndjson_path)
    _, context = validated_groups(rows, {s.repo: s for s in al.load_manifest(manifest)})
    by_key: dict[tuple[str, str], list[dict[str, object]]] = {}
    for r in rows:
        key = (str(r["encoding"]), str(r["params"]))
        by_key.setdefault(key, []).append(r)

    summary: dict = {"total_rows": len(rows), "candidates": [], **context}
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
        summary["candidates"].append(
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


def measure(bench: Path, row: al.ManifestRow, source: Path, packed: int, stats: dict, *,
            sha: str, threads: int, passes: int, timeout: int, fg_bin: Path | None = None) -> list[dict]:
    """Run the read-only engine on either its verified pack or a matching import."""
    before = recursive_digest(source)
    if fg_bin is None:
        args = ["--git-mirror", str(source)]
        evidence = {"source_kind": "git-mirror"}
    else:
        components, audit = al.audited_storage(row, fg_bin, source, stats["objects"],
                                               stats["expanded_bytes"], timeout)
        args = ["--fg-root", str(source), "--packed-bytes", str(packed)]
        evidence = dict(source_kind="fg-root", source_audit=audit, fg_sha256=al.digest(fg_bin),
                        live_object_bytes=components["objects"].apparent_bytes,
                        live_total_bytes=sum(c.apparent_bytes for c in components.values()))

    # With no --out the native driver writes the complete group to stdout.
    # A stale file or concurrent runner can never supply a candidate.
    proc = al.run_native([str(bench), "delta-prototype", *args, "--sha", sha, "--repo", row.repo,
                          "--corpus-class", row.corpus_class, "--commit", row.pinned_commit,
                          "--threads", str(threads), "--aa-passes", str(passes),
                          "--verify-readonly-digest"], timeout=timeout)
    sys.stderr.write(proc.stderr)
    if before != recursive_digest(source):
        raise al.LadderError(f"input changed during delta measurement for {row.repo}")
    if proc.returncode:
        raise al.LadderError(f"delta benchmark failed for {row.repo} (exit {proc.returncode})")
    receipt = f'{{"type":"delta_prototype_readonly_verified","path":"{source}","sha256":"{before}"}}'
    if proc.stderr.splitlines().count(receipt) != 1:
        raise al.LadderError(f"missing matching native read-only digest for {row.repo}")
    items = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    if not all(isinstance(r, dict) for r in items):
        raise al.LadderError(f"invalid delta rows for {row.repo}")
    check_candidates(items, row, sha, passes, stats["objects"], stats["expanded_bytes"], packed)
    return [dict(r, **evidence, source_sha256=before, pack_sha256=stats["pack_sha256"]) for r in items]


def execute(args):
    rows = select_rows(args.ladder, args.repos)
    cache = args.mirror_root
    local = args.local_mirror_dir
    if args.cmd == "run":
        if args.aa_passes < 2 or args.threads < 1 or args.timeout_secs < 1:
            raise al.LadderError("expected at least two A/A passes, positive threads and timeout")
        if bool(args.existing_root) != bool(args.fg_bin):
            raise al.LadderError("use --existing-root and --fg-bin together")
        roots = al.existing_roots(args.existing_root, rows, [args.out, args.summary_out, cache])
        inputs = [args.bench_bin, args.ladder]
        if args.fg_bin:
            inputs.append(args.fg_bin)
        outputs = [args.out] + ([args.summary_out] if args.summary_out else [])
        paths = {p.resolve() for p in inputs}
        mirrors = [local / name for row in rows for name in (row.repo, row.repo + ".git")]
        sources = [(p / ".git" if (p / ".git").is_dir() else p).resolve() for p in mirrors if p.is_dir()]
        for out in outputs:
            al.check_output(out, cache)
            dest = out.resolve()
            if dest in paths or any(dest.is_relative_to(p) for p in sources):
                raise al.LadderError(f"output overlaps another input or output: {out}")
            paths.add(dest)
        identities = {p: al.digest(p) for p in inputs}
        records = []
        run_id = os.urandom(16).hex()
        print(f"[delta] run {run_id}, {len(rows)} repositories", file=sys.stderr, flush=True)

    with tempfile.TemporaryDirectory(prefix="fg-delta-") as sandbox:
        git, version = al.offline_oracle(ROOT, Path(sandbox))
        revision, dirty = git.metadata()
        if args.cmd == "run":
            context = run_context(git, version, revision, dirty, identities[args.bench_bin], args.threads)
        for row in rows:
            mirror, size, stats = al.prepared_source(git, version, row, cache, local, cache)
            print(f"[ready] {row.repo} commit={row.pinned_commit} packed={size} path={mirror}",
                  file=sys.stderr, flush=True)
            if args.cmd == "materialize":
                continue
            store = roots.get(row.repo)
            items = measure(args.bench_bin.resolve(), row, store or mirror, size, stats,
                            sha=args.sha or revision, threads=args.threads, passes=args.aa_passes,
                            timeout=args.timeout_secs, fg_bin=args.fg_bin if store else None)
            records.extend(dict(r, **context) for r in items)
            if row != rows[-1]:
                al.write_snapshot(args.out, records, run_id, len(rows), complete=False)
        if args.cmd == "materialize":
            return
        if git.metadata()[0] != revision or any(al.digest(p) != value for p, value in identities.items()):
            raise al.LadderError("source revision, manifest or executable changed during measurement")

    al.write_snapshot(args.out, records, run_id, len(rows), complete=True)
    summary = summarize_ndjson(args.out, args.ladder)
    if summary.get("run_id") != run_id:
        raise al.LadderError("delta output replaced by another run")
    report = json.dumps(summary, indent=2, sort_keys=True)
    if args.summary_out:
        path = args.summary_out
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent, prefix=".delta-") as tmp:
            pending = Path(tmp) / "summary.json"
            pending.write_text(report + "\n", encoding="utf-8")
            al.check_output(path, cache)
            pending.replace(path)
    print(report)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="cmd", required=True)
    materialize = sub.add_parser("materialize", help="Prepare the selected offline inputs")
    run = sub.add_parser("run", help="Compare the nine candidate encodings")
    summary = sub.add_parser("summarize", help="Recount a completed comparison")
    compare = sub.add_parser("compare-sources", help="Compare identical inputs read from imported roots and mirrors")
    compare.add_argument("--roots", action="extend", nargs="+", required=True, type=Path, metavar="NDJSON")
    compare.add_argument("--mirrors", action="extend", nargs="+", required=True, type=Path, metavar="NDJSON")
    for command in (materialize, run, summary, compare):
        command.add_argument("--ladder", "--manifest", type=Path, default=DEFAULT_LADDER_TSV)
    for command in (materialize, run):
        command.add_argument("--mirror-root", type=Path, default=Path("/tmp/delta-proto-mirrors"))
        command.add_argument("--local-mirror-dir", type=Path, default=Path("/data/projects"))
        command.add_argument("--repos", default="", help="Comma-separated repository names")
    run.add_argument("--bench-bin", type=Path, required=True)
    run.add_argument("--sha", help="Source label for the benchmark (default: driver revision)")
    run.add_argument("--threads", type=int, default=16)
    run.add_argument("--aa-passes", type=int, default=2)
    run.add_argument("--timeout-secs", type=int, default=14400, help="Per-repository native benchmark timeout")
    run.add_argument("--existing-root", action="append", default=[], metavar="REPO=/absolute/path")
    run.add_argument("--fg-bin", type=Path, help="Native graph verifier for --existing-root")
    run.add_argument("--out", "--output", type=Path, required=True)
    run.add_argument("--summary-out", "--summary", type=Path)
    summary.add_argument("--input", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "summarize":
            print(json.dumps(summarize_ndjson(args.input, args.ladder), indent=2, sort_keys=True))
        elif args.cmd == "compare-sources":
            result = compare_sources(args.roots, args.mirrors, args.ladder)
            print(json.dumps(result, indent=2, sort_keys=True))
            if result["mismatches"]:
                return 3
        else:
            execute(args)
    except (al.LadderError, al.Incomplete, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"delta-prototype: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    signal.signal(signal.SIGHUP, signal.default_int_handler)
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("delta-prototype interrupted", file=sys.stderr)
        raise SystemExit(130)
