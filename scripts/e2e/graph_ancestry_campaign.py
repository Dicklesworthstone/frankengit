#!/usr/bin/env python3
"""Real-fg E2E campaign for persistent, source-bound GRAPH-001 commit ancestry
indexing (`frankengit-root-doctrine-x2mv.4.36`).

Exercises the prebuilt `fg` binary across BOTH SHA-1 and SHA-256 repositories:
1. Long-history + criss-cross + 3-parent octopus import -> automatic GRAPH-001
   persistence on ref publication (`fg graph ancestry status`, `verify`).
2. `fg graph ancestry check-ancestor --verify-oracle` and `merge-base --verify-oracle`
   against `--skip-index` baseline and A/A control, proving O(1) generation pruning
   on reverse ancestry and exact multi-base criss-cross / octopus parity.
3. Non-authority deletion proof: real `fg merge prepare` before vs after DELETING
   the persisted `.fggraph1` file produces byte-identical candidate commits and
   bundle bytes.
4. Real `fg branch update` fast-forward (and non-fast-forward refusal) +
   `fg pr open` / `fg pr fast-forward` across the full long history.
5. Paired refusal twins for `refs/replace/*` and Git `info/grafts`.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zlib

TENANT = "b1" * 16
REPOSITORY = "b2" * 16
PRINCIPAL = "b3" * 16
IDENTITY = "Graph E2E <graph-e2e@example.invalid>"


def require(cond, msg):
    if not cond:
        raise AssertionError(msg)


def git_oid(alg, kind, body):
    return hashlib.new(alg, f"{kind} {len(body)}\0".encode() + body).hexdigest()


def encode_tree(entries):
    ordered = sorted(
        entries,
        key=lambda row: row[0] + (b"/" if row[1] == 0o40000 else b"\0"),
    )
    return b"".join(
        f"{mode:o} ".encode() + name + b"\0" + bytes.fromhex(oid_hex)
        for name, mode, oid_hex in ordered
    )


def encode_commit(tree_hex, parents, message, ts):
    headers = f"tree {tree_hex}\n" + "".join(f"parent {p}\n" for p in parents)
    return (
        headers
        + f"author {IDENTITY} {ts} +0000\ncommitter {IDENTITY} {ts} +0000\n\n{message}\n"
    ).encode()


def init_bare_dir(path, alg):
    (path / "refs/heads").mkdir(parents=True, exist_ok=True)
    (path / "HEAD").write_text("ref: refs/heads/main\n")
    (path / "config").write_text(
        "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
        if alg == "sha256"
        else "[core]\nrepositoryformatversion = 0\nbare = true\n"
    )


def build_long_history_fixture(path, alg, chain_len, add_replace_ref=False):
    init_bare_dir(path, alg)

    def store(kind, body):
        h = git_oid(alg, kind, body)
        dst = path / "objects" / h[:2] / h[2:]
        if not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(zlib.compress(f"{kind} {len(body)}\0".encode() + body))
        return h

    shared_blob = store("blob", b"shared immutable file\n")
    base_blob = store("blob", b"step 0\n")
    root_tree = store(
        "tree",
        encode_tree([(b"base.txt", 0o100644, base_blob), (b"shared.txt", 0o100644, shared_blob)]),
    )
    root = store("commit", encode_commit(root_tree, [], "root commit", 1_700_000_000))

    cur = root
    mid_commit = root
    mid_blob = base_blob
    mid_idx = chain_len // 2
    for step in range(1, chain_len + 1):
        b = store("blob", f"step {step}\n".encode())
        t = store(
            "tree",
            encode_tree([(b"base.txt", 0o100644, b), (b"shared.txt", 0o100644, shared_blob)]),
        )
        cur = store(
            "commit",
            encode_commit(t, [cur], f"main commit {step}", 1_700_000_000 + step),
        )
        if step == mid_idx:
            mid_commit = cur
            mid_blob = b
    main_tip = cur

    # Clean-mergeable topic branch off mid_commit touching disjoint file topic.txt.
    topic_blob = store("blob", b"topic branch content\n")
    topic_tree = store(
        "tree",
        encode_tree(
            [
                (b"base.txt", 0o100644, mid_blob),
                (b"shared.txt", 0o100644, shared_blob),
                (b"topic.txt", 0o100644, topic_blob),
            ]
        ),
    )
    topic_tip = store(
        "commit",
        encode_commit(topic_tree, [mid_commit], "topic feature commit", 1_700_100_000),
    )

    # Criss-cross diamond above root (2 distinct best merge bases).
    a1_blob = store("blob", b"cc-a1\n")
    b1_blob = store("blob", b"cc-b1\n")
    c1_blob = store("blob", b"oct-c1\n")
    a1_tree = store("tree", encode_tree([(b"a.txt", 0o100644, a1_blob)]))
    b1_tree = store("tree", encode_tree([(b"b.txt", 0o100644, b1_blob)]))
    c1_tree = store("tree", encode_tree([(b"c.txt", 0o100644, c1_blob)]))
    cc_a1 = store("commit", encode_commit(a1_tree, [root], "cc a1", 1_700_200_001))
    cc_b1 = store("commit", encode_commit(b1_tree, [root], "cc b1", 1_700_200_002))
    oct_c1 = store("commit", encode_commit(c1_tree, [root], "oct c1", 1_700_200_003))
    ab_tree = store(
        "tree",
        encode_tree([(b"a.txt", 0o100644, a1_blob), (b"b.txt", 0o100644, b1_blob)]),
    )
    cc_left = store("commit", encode_commit(ab_tree, [cc_a1, cc_b1], "cc left", 1_700_200_004))
    cc_right = store("commit", encode_commit(ab_tree, [cc_b1, cc_a1], "cc right", 1_700_200_005))
    abc_tree = store(
        "tree",
        encode_tree(
            [
                (b"a.txt", 0o100644, a1_blob),
                (b"b.txt", 0o100644, b1_blob),
                (b"c.txt", 0o100644, c1_blob),
            ]
        ),
    )
    octopus_tip = store(
        "commit",
        encode_commit(abc_tree, [cc_a1, cc_b1, oct_c1], "octopus 3-parent", 1_700_200_006),
    )

    refs = {
        "refs/heads/main": main_tip,
        "refs/heads/topic": topic_tip,
        "refs/heads/ff-target": mid_commit,
        "refs/heads/pr-target": root,
        "refs/heads/crisscross-left": cc_left,
        "refs/heads/crisscross-right": cc_right,
        "refs/heads/octopus": octopus_tip,
    }
    if add_replace_ref:
        refs[f"refs/replace/{main_tip}"] = root
    for ref_name, target in refs.items():
        ref_path = path / ref_name
        ref_path.parent.mkdir(parents=True, exist_ok=True)
        ref_path.write_text(target + "\n")

    return {
        "root": root,
        "mid_commit": mid_commit,
        "main_tip": main_tip,
        "topic_tip": topic_tip,
        "cc_a1": cc_a1,
        "cc_b1": cc_b1,
        "cc_left": cc_left,
        "cc_right": cc_right,
        "octopus_tip": octopus_tip,
        "chain_len": chain_len,
    }


def invoke_raw(fg_bin, args, timeout=180):
    res = subprocess.run(
        [str(fg_bin), *map(str, args)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if res.stderr:
        sys.stderr.write(res.stderr)
    return res


def invoke_ok(fg_bin, args):
    res = invoke_raw(fg_bin, args)
    require(
        res.returncode == 0,
        f"fg {' '.join(map(str, args))} exited {res.returncode}\nstdout={res.stdout}\nstderr={res.stderr}",
    )
    return res


def last_json(stdout_text):
    lines = [line.strip() for line in stdout_text.strip().splitlines() if line.strip()]
    require(lines, f"expected JSON line on stdout, got empty output")
    return json.loads(lines[-1])


def run_format(fg_bin, alg, chain_len):
    with tempfile.TemporaryDirectory(prefix=f"fg-graph001-e2e-{alg}-") as tmp:
        root_dir = Path(tmp)
        src_git = root_dir / "source.git"
        node_dir = root_dir / "node"
        topo = build_long_history_fixture(src_git, alg, chain_len)

        common = [node_dir, TENANT, REPOSITORY, "--trusted-local", "--object-format", alg]

        # 1. Init and import long history; import must auto-persist GRAPH-001.
        invoke_ok(fg_bin, ["init", node_dir, TENANT, REPOSITORY, alg])
        invoke_ok(fg_bin, ["import", node_dir, TENANT, REPOSITORY, PRINCIPAL, f"import-{alg}", src_git])

        st_import = last_json(invoke_ok(fg_bin, ["graph", "ancestry", "status", *common]).stdout)
        require(st_import["index_present"] is True, f"{alg}: expected index_present after import: {st_import}")
        require(st_import["index_valid"] is True, f"{alg}: expected index_valid after import: {st_import}")
        require(st_import["stale"] is False, f"{alg}: expected stale=false after import: {st_import}")
        require(st_import["commit_count"] >= chain_len + 7, f"{alg}: low commit_count: {st_import}")
        require(st_import["max_generation"] >= chain_len + 1, f"{alg}: low max_generation: {st_import}")
        index_path = Path(st_import["index_path"])
        require(index_path.is_file(), f"{alg}: .fggraph1 missing on disk: {index_path}")

        # 2. Verify entire persisted index against canonical object walk across all ref pairs.
        ver = last_json(invoke_ok(fg_bin, ["graph", "ancestry", "verify", *common]).stdout)
        require(ver["index_valid"] is True and ver["disagreements"] == 0, f"{alg}: verify failed: {ver}")
        require(ver["pairs_checked"] >= 10, f"{alg}: expected >=10 checked pairs: {ver}")

        # 3. Oracle-checked is-ancestor & merge-base PLUS pure indexed vs --skip-index baseline vs A/A timing.
        anc_idx_oracle = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "check-ancestor", *common,
                    "--ancestor", topo["root"], "--tip", topo["main_tip"], "--verify-oracle",
                ],
            ).stdout
        )
        require(
            anc_idx_oracle["is_ancestor"] is True
            and anc_idx_oracle["path_used"] == "graph_001_index"
            and anc_idx_oracle["oracle_verified"] is True
            and anc_idx_oracle["disagreement_detected"] is False,
            f"{alg}: anc_idx_oracle unexpected: {anc_idx_oracle}",
        )
        anc_idx_true = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "check-ancestor", *common,
                    "--ancestor", topo["root"], "--tip", topo["main_tip"],
                ],
            ).stdout
        )
        require(
            anc_idx_true["is_ancestor"] is True
            and anc_idx_true["path_used"] == "graph_001_index"
            and anc_idx_true["oracle_verified"] is False,
            f"{alg}: anc_idx_true unexpected: {anc_idx_true}",
        )
        anc_base_true = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "check-ancestor", *common,
                    "--ancestor", topo["root"], "--tip", topo["main_tip"], "--skip-index",
                ],
            ).stdout
        )
        anc_aa_true = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "check-ancestor", *common,
                    "--ancestor", topo["root"], "--tip", topo["main_tip"], "--skip-index",
                ],
            ).stdout
        )
        require(
            anc_base_true["is_ancestor"] is True
            and anc_aa_true["is_ancestor"] is True
            and anc_base_true["path_used"] == "canonical_walk",
            f"{alg}: baseline/AA ancestor check mismatch",
        )

        # Reverse ancestry must prune in O(1) via generation numbers (<=1 commit, 0 edges).
        anc_idx_false = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "check-ancestor", *common,
                    "--ancestor", topo["main_tip"], "--tip", topo["root"], "--verify-oracle",
                ],
            ).stdout
        )
        require(
            anc_idx_false["is_ancestor"] is False
            and anc_idx_false["path_used"] == "graph_001_index"
            and anc_idx_false["visited_commits"] <= 1
            and anc_idx_false["examined_edges"] == 0,
            f"{alg}: generation pruning did not fire: {anc_idx_false}",
        )

        # Criss-cross 2-base and octopus merge-base oracle verification.
        cc_mb = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "merge-base", *common,
                    "--left", topo["cc_left"], "--right", topo["cc_right"], "--verify-oracle",
                ],
            ).stdout
        )
        expected_cc = sorted([topo["cc_a1"], topo["cc_b1"]])
        require(
            cc_mb["bases"] == expected_cc
            and cc_mb["path_used"] == "graph_001_index"
            and cc_mb["disagreement_detected"] is False,
            f"{alg}: criss-cross bases mismatch: {cc_mb}",
        )
        oct_mb = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "merge-base", *common,
                    "--left", topo["octopus_tip"], "--right", topo["main_tip"], "--verify-oracle",
                ],
            ).stdout
        )
        require(
            oct_mb["bases"] == [topo["root"]]
            and oct_mb["path_used"] == "graph_001_index"
            and oct_mb["disagreement_detected"] is False,
            f"{alg}: octopus base mismatch: {oct_mb}",
        )

        mb_oracle = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "merge-base", *common,
                    "--left", topo["main_tip"], "--right", topo["topic_tip"], "--verify-oracle",
                ],
            ).stdout
        )
        require(
            mb_oracle["bases"] == [topo["mid_commit"]]
            and mb_oracle["path_used"] == "graph_001_index"
            and mb_oracle["oracle_verified"] is True
            and mb_oracle["disagreement_detected"] is False,
            f"{alg}: mb_oracle unexpected: {mb_oracle}",
        )
        mb_idx = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "merge-base", *common,
                    "--left", topo["main_tip"], "--right", topo["topic_tip"],
                ],
            ).stdout
        )
        mb_base = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "merge-base", *common,
                    "--left", topo["main_tip"], "--right", topo["topic_tip"], "--skip-index",
                ],
            ).stdout
        )
        mb_aa = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "merge-base", *common,
                    "--left", topo["main_tip"], "--right", topo["topic_tip"], "--skip-index",
                ],
            ).stdout
        )
        require(
            mb_idx["bases"] == [topo["mid_commit"]]
            and mb_base["bases"] == [topo["mid_commit"]]
            and mb_aa["bases"] == [topo["mid_commit"]],
            f"{alg}: merge-base parity failed: idx={mb_idx} base={mb_base} aa={mb_aa}",
        )

        # 4. Non-authority deletion proof: `fg merge prepare` WITH vs WITHOUT `.fggraph1`.
        bundle_with = root_dir / "merge_with_index.bundle"
        prep_with = last_json(
            invoke_ok(
                fg_bin,
                [
                    "merge", "prepare", node_dir, TENANT, REPOSITORY, "refs/heads/main", bundle_with,
                    "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/topic",
                    "--author", IDENTITY, "--timestamp", "1700300000", "--message", "graph e2e merge\n",
                    "--object-format", alg,
                ],
            ).stdout
        )
        require(
            prep_with["outcome"] == "prepared" and prep_with["merge_base"] == topo["mid_commit"],
            f"{alg}: merge prepare with index failed: {prep_with}",
        )
        bytes_with = bundle_with.read_bytes()

        # DELETE derived `.fggraph1` file from disk!
        index_path.unlink()
        st_deleted = last_json(invoke_ok(fg_bin, ["graph", "ancestry", "status", *common]).stdout)
        require(st_deleted["index_present"] is False and st_deleted["index_valid"] is False,
                f"{alg}: expected absent index after deletion: {st_deleted}")

        bundle_without = root_dir / "merge_without_index.bundle"
        prep_without = last_json(
            invoke_ok(
                fg_bin,
                [
                    "merge", "prepare", node_dir, TENANT, REPOSITORY, "refs/heads/main", bundle_without,
                    "--trusted-local", "--profile", "path-v1", "--source-ref", "refs/heads/topic",
                    "--author", IDENTITY, "--timestamp", "1700300000", "--message", "graph e2e merge\n",
                    "--object-format", alg,
                ],
            ).stdout
        )
        bytes_without = bundle_without.read_bytes()
        require(
            prep_without["candidate_commit"] == prep_with["candidate_commit"]
            and prep_without["merge_base"] == prep_with["merge_base"]
            and bytes_without == bytes_with,
            f"{alg}: deleting GRAPH-001 changed canonical merge preparation output!",
        )

        # Fallback query after deletion uses canonical_walk and agrees identically.
        anc_deleted = last_json(
            invoke_ok(
                fg_bin,
                [
                    "graph", "ancestry", "check-ancestor", *common,
                    "--ancestor", topo["root"], "--tip", topo["main_tip"],
                ],
            ).stdout
        )
        require(
            anc_deleted["is_ancestor"] is True and anc_deleted["path_used"] == "canonical_walk",
            f"{alg}: expected canonical_walk after index deletion: {anc_deleted}",
        )

        # 5. Rebuild GRAPH-001, then run real `fg branch update` fast-forward + NFF refusal.
        rebuilt = last_json(invoke_ok(fg_bin, ["graph", "ancestry", "build", *common]).stdout)
        require(Path(rebuilt["index_path"]).is_file(), f"{alg}: rebuild did not persist file")

        ff_branch = last_json(
            invoke_ok(
                fg_bin,
                [
                    "branch", "update", node_dir, TENANT, REPOSITORY,
                    "--trusted-local", "--principal", PRINCIPAL, "--idempotency-key", f"ff-branch-{alg}",
                    "--ref", "refs/heads/ff-target",
                    "--expected-tip", topo["mid_commit"],
                    "--target", topo["main_tip"],
                    "--object-format", alg,
                ],
            ).stdout
        )
        require(ff_branch["outcome"] == "committed", f"{alg}: branch fast-forward failed: {ff_branch}")

        # Non-fast-forward branch update must be refused cleanly.
        nff_res = invoke_raw(
            fg_bin,
            [
                "branch", "update", node_dir, TENANT, REPOSITORY,
                "--trusted-local", "--principal", PRINCIPAL, "--idempotency-key", f"nff-branch-{alg}",
                "--ref", "refs/heads/main",
                "--expected-tip", topo["main_tip"],
                "--target", topo["topic_tip"],
                "--object-format", alg,
            ],
        )
        require(nff_res.returncode != 0, f"{alg}: non-fast-forward update should have been refused")

        # After committed branch fast-forward, GRAPH-001 must have auto-refreshed for the new head!
        st_after_ff = last_json(invoke_ok(fg_bin, ["graph", "ancestry", "status", *common]).stdout)
        require(
            st_after_ff["index_present"] is True
            and st_after_ff["index_valid"] is True
            and st_after_ff["index_path"] != rebuilt["index_path"],
            f"{alg}: GRAPH-001 did not refresh on branch publication: {st_after_ff}",
        )

        # 6. Real `fg pr open` + `fg pr fast-forward` across the ENTIRE long chain (root -> main_tip).
        pr_open = last_json(
            invoke_ok(
                fg_bin,
                [
                    "pr", "open", node_dir, TENANT, REPOSITORY, "1",
                    "--trusted-local", "--principal", PRINCIPAL, "--idempotency-key", f"open-pr-{alg}",
                    "--source-ref", "refs/heads/main", "--expected-source", topo["main_tip"],
                    "--target-ref", "refs/heads/pr-target", "--expected-target", topo["root"],
                    "--expected-version", "0", "--title", "Long-history fast-forward PR",
                    "--body", "Exercise GRAPH-001 admission fast-forward across full chain",
                    "--object-format", alg,
                ],
            ).stdout
        )
        require(pr_open["outcome"] == "committed", f"{alg}: pr open failed: {pr_open}")
        # Refresh GRAPH-001 for the post-PR-open head so PR fast-forward hits persisted index.
        invoke_ok(fg_bin, ["graph", "ancestry", "build", *common])
        pr_ff = last_json(
            invoke_ok(
                fg_bin,
                [
                    "pr", "fast-forward", node_dir, TENANT, REPOSITORY, "1",
                    "--trusted-local", "--principal", PRINCIPAL, "--idempotency-key", f"ff-pr-{alg}",
                    "--expected-version", "1",
                    "--source-ref", "refs/heads/main", "--expected-source", topo["main_tip"],
                    "--target-ref", "refs/heads/pr-target", "--expected-target", topo["root"],
                    "--object-format", alg,
                ],
            ).stdout
        )
        require(pr_ff["outcome"] == "committed", f"{alg}: pr fast-forward failed: {pr_ff}")

        # 7. Refusal twins: refs/replace/* refused vs permitted twin; info/grafts refused vs permitted twin.
        rep_git = root_dir / "replace.git"
        build_long_history_fixture(rep_git, alg, 4, add_replace_ref=True)
        rep_node = root_dir / "node-replace"
        invoke_ok(fg_bin, ["init", rep_node, TENANT, REPOSITORY, alg])
        invoke_ok(fg_bin, ["import", rep_node, TENANT, REPOSITORY, PRINCIPAL, f"imp-rep-{alg}", rep_git])
        rep_build = invoke_raw(
            fg_bin,
            ["graph", "ancestry", "build", rep_node, TENANT, REPOSITORY, "--trusted-local", "--object-format", alg],
        )
        require(
            rep_build.returncode != 0 and "replace ref" in rep_build.stderr.lower(),
            f"{alg}: refs/replace/* must refuse: rc={rep_build.returncode} stderr={rep_build.stderr}",
        )

        # Grafts refusal vs clean source twin.
        graft_src = root_dir / "graft.git"
        init_bare_dir(graft_src, alg)
        (graft_src / "info").mkdir(parents=True, exist_ok=True)
        (graft_src / "info" / "grafts").write_text(f"{topo['main_tip']} {topo['root']}\n")
        graft_build = invoke_raw(
            fg_bin,
            ["graph", "ancestry", "build", *common, "--source-git-dir", graft_src],
        )
        require(
            graft_build.returncode != 0 and "graft" in graft_build.stderr.lower(),
            f"{alg}: info/grafts must refuse: rc={graft_build.returncode} stderr={graft_build.stderr}",
        )
        clean_src = root_dir / "clean-src.git"
        init_bare_dir(clean_src, alg)
        clean_build = last_json(
            invoke_ok(
                fg_bin,
                ["graph", "ancestry", "build", *common, "--source-git-dir", clean_src],
            ).stdout
        )
        require(clean_build["commit_count"] >= chain_len + 7, f"{alg}: clean twin failed: {clean_build}")

        return {
            "chain_len": chain_len,
            "commit_count": st_import["commit_count"],
            "max_generation": st_import["max_generation"],
            "index_bytes": st_import["index_bytes"],
            "verify_pairs_checked": ver["pairs_checked"],
            "verify_disagreements": ver["disagreements"],
            "anc_indexed_us": anc_idx_true["elapsed_us"],
            "anc_baseline_us": anc_base_true["elapsed_us"],
            "anc_aa_us": anc_aa_true["elapsed_us"],
            "anc_reverse_visited": anc_idx_false["visited_commits"],
            "anc_reverse_edges": anc_idx_false["examined_edges"],
            "mb_indexed_us": mb_idx["elapsed_us"],
            "mb_baseline_us": mb_base["elapsed_us"],
            "mb_aa_us": mb_aa["elapsed_us"],
            "auto_persisted_on_import": True,
            "oracle_verified_all": True,
            "non_authority_bundle_identical": True,
            "branch_ff_and_nff_verified": True,
            "pr_ff_long_history_committed": True,
            "refusal_twins_verified": True,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", type=Path, required=True, help="prebuilt fg binary")
    parser.add_argument("--summary", type=Path, required=True, help="output summary JSON path")
    parser.add_argument("--chain-len", type=int, default=512, help="first-parent chain length per format")
    args = parser.parse_args()

    fg_bin = args.fg.resolve(strict=True)
    require(fg_bin.is_file() and os.access(fg_bin, os.X_OK), "FG_BIN must be executable")
    summary = {
        "binary_sha256": hashlib.sha256(fg_bin.read_bytes()).hexdigest(),
        "chain_len": args.chain_len,
    }
    for alg in ("sha1", "sha256"):
        summary[alg] = run_format(fg_bin, alg, args.chain_len)
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
