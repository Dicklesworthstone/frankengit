#!/usr/bin/env python3
"""Compare real fg graph joins against the fixture relations and each other."""

import argparse
import gzip
from hashlib import sha256
from itertools import combinations, permutations
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
from time import monotonic_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_proof_bridge_campaign as agent
from patch_smoke import loose, tree


TENANT, IDENTITY, OWNER, READER, ISSUES = (c * 32 for c in "12345")
ENGINES = ("leapfrog", "pairwise_reference")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key in fg response")
    return obj


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_fields)


def telemetry(doc):
    if "analysis" in doc:
        return doc["analysis"]["coordination_joins"]
    return doc["cycle_analysis"]


def answer(raw, engine):
    """Preserve wire order and every byte outside the two engine counters."""
    doc = decode(raw)
    report = telemetry(doc)
    require(report["join_engine"] == engine and report["fallback_activated"] is False,
            f"wrong join engine or fallback for {engine}")
    require(type(report["seeks"]) is int and report["seeks"] >= 0, "invalid seeks")
    for key in ("join_engine", "seeks"):
        value = report.pop(key)
        token = f'"{key}":{json.dumps(value)},'.encode()
        require(raw.count(token) == 1, f"ambiguous {key} location")
        raw = raw.replace(token, b"", 1)
    require(decode(raw) == doc, "removed a non-telemetry field")
    return raw


def expect_same(actual, expected, case):
    if actual != expected:
        offset = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b),
                      min(len(actual), len(expected)))
        raise AssertionError(f"{case} differs at byte {offset}")


def edge_id(domain, u, v, *parts):
    h = sha256(domain + u.to_bytes(4, "big") + v.to_bytes(4, "big"))
    for part in parts:
        h.update(part)
    return h.hexdigest()[:16]


def witness(*ids):
    require(len(set(ids)) == len(ids), "repeated edge ID in fixture")
    return {"truncated": False, "derivations": [sorted(ids)]}


def diamond_edge_ids(doc):
    # Each small diamond repo contains exactly one source commit. The same
    # ordering cannot be assumed for multi-revision fanout or other node kinds.
    repos = sorted(doc["bound_repositories"], key=lambda r: r["repository_id"])
    positions = {r["repository_id"]: i for i, r in enumerate(repos)}
    generations = [bytes.fromhex(r["graph_generation_id"]) for r in repos]
    ids = {}
    for path in doc["paths"]:
        for edge in path["edges"]:
            src, dst = edge["from"], edge["to"]
            u, v = (positions[node.split(":")[1]] for node in (src, dst))
            ids[src, dst] = edge_id(b"fgit-org-impact-edge-v1\0", u, v,
                                    bytes.fromhex(edge["provenance_digest"]),
                                    generations[u], generations[v])
    return ids


def without_witnesses(raw):
    report = telemetry(decode(raw))
    for group in ("matches", "cycles_3way", "diamonds_4way"):
        for match in report.get(group, []):
            field = json.dumps(match["why_witness"], separators=(",", ":")).encode()
            raw = raw.replace(b',"why_witness":' + field, b"", 1)
    return raw


def check_fanout_proofs(raw, default, expected, manifests):
    """Reconstruct even the edges outside the selected seed's traversal."""
    doc = decode(raw)
    expect_same(without_witnesses(raw), default, "fanout default vs detailed join")
    # This fixture has only commit nodes. All producers sort before the
    # single-head consumers, including those beyond the sink in the wide run.
    bound = doc["bound_repositories"]
    generations = {r["repository_id"]: bytes.fromhex(r["graph_generation_id"]) for r in bound}
    nodes = {(r["repository_id"], r["head_oid"]) for r in bound}
    nodes.update((rid(1), row["root"].rsplit(":", 1)[1]) for row in expected)
    require(len(generations) == len(bound) and len(nodes) == doc["counters"]["total_authorized_nodes"],
            "unexpected fanout node set")
    dense = {key: i for i, key in enumerate(sorted(nodes))}

    def dependency(src, dst):
        _, producer, _, commit = src.split(":")
        _, consumer, _, head = dst.split(":")
        digest = sha256(b"fgit-org-impact-depends-commit-v1\0")
        for value in (consumer, head, manifests[consumer], producer, commit):
            part = bytes.fromhex(value)
            digest.update(len(part).to_bytes(8, "big") + part)
        return edge_id(b"fgit-org-impact-edge-v1\0", dense[producer, commit], dense[consumer, head],
                       digest.digest(), generations[producer], generations[consumer])

    for row, match in zip(expected, telemetry(doc)["diamonds_4way"], strict=True):
        ids = [dependency(row[a], row[b]) for a, b in (
            ("root", "left"), ("root", "right"), ("left", "sink"), ("right", "sink"))]
        require(match == {**row, "why_witness": witness(*ids)},
                f"wrong fanout proof for {row['root']}")


def stats(raw, samples):
    report = telemetry(decode(raw))
    times = sorted(s["wall_ns"] for s in samples if s["engine"] == report["join_engine"])
    return {"raw_sha256": sha256(raw).hexdigest(),
            "seeks": report["seeks"], "why_witness_count": report["why_witness_count"],
            "wall_p95_ns": times[(95 * len(times) - 1) // 100]}


class Campaign:
    def __init__(self, fg, work, fmt, results, archive):
        self.fg = fg
        self.work = work / fmt
        self.work.mkdir(mode=0o700, parents=True)
        self.fmt = fmt
        self.results = results
        self.archive = archive

    def run(self, args, code=0):
        command = [str(self.fg), *map(str, args)]
        child = subprocess.run(command, capture_output=True, timeout=45, check=False)
        require(child.returncode == code,
                f"{args} expected {code}, got {child.returncode}: "
                f"{child.stdout[:400]!r} {child.stderr[:1000]!r}")
        if code == 0:
            require(not child.stderr, f"unexpected stderr for {args}: {child.stderr[:500]!r}")
        return child

    def record_reply(self, case, engine, raw):
        self.archive.write(json.dumps({"case": case, "format": self.fmt, "engine": engine,
                                       "stdout": raw.decode()}).encode() + b"\n")

    def compare(self, case, args, repeats=1):
        replies, samples = {}, []
        # ABBA replays a fixed snapshot and switches back to the default engine.
        for engine in (ENGINES + ENGINES[::-1]) * repeats:
            start = monotonic_ns()
            raw = self.run([*args, "--join-engine", engine]).stdout
            elapsed = monotonic_ns() - start
            if engine in replies:
                expect_same(raw, replies[engine], case + " replay " + engine)
            else:
                replies[engine] = raw
                self.record_reply(case, engine, raw)
            samples.append({"engine": engine, "wall_ns": elapsed})
        a, b = (replies[e] for e in ENGINES)
        common = answer(a, ENGINES[0])
        expect_same(common, answer(b, ENGINES[1]), case + " ordered answer")
        self.results.append({
            "format": self.fmt, "case": case, "raw_equal": a == b,
            "answer_sha256": sha256(common).hexdigest(), "samples": samples,
            "engines": {e: stats(raw, samples) for e, raw in replies.items()},
        })
        return replies

    def check_join_limits(self, args, replies, tuples):
        """Use the measured work for each engine on this exact snapshot."""
        checks = {}
        for engine, raw in replies.items():
            command = [*args, "--join-engine", engine]
            seeks = telemetry(decode(raw))["seeks"]
            require(seeks > 1 and tuples > 1, "need a nontrivial budget boundary")
            refusals = {}
            for flag, metric, limit in (("--max-join-seeks", "seeks", seeks - 1),
                                        ("--max-join-tuples", "output_tuples", tuples - 1)):
                if args[1] == "view":
                    bad = self.run([*command, flag, limit], code=3)
                    detail = bad.stderr.decode().strip()
                    require(not bad.stdout and "resource_budget_exceeded" in detail
                            and f"resource limit exceeded for {metric}:" in detail, detail)
                else:
                    bad = self.run([*command, flag, limit], code=2)
                    refusal = decode(bad.stdout)
                    require(set(refusal) == {"type", "schema_version", "status", "detail"}
                            and refusal["type"] == "graph_org_impact"
                            and refusal["status"] == "refused", f"partial reply: {refusal}")
                    detail = refusal["detail"]
                    require(f"graph join budget exceeded ({metric}:" in detail, detail)
                refusals[metric] = detail
            retry = self.run([*command, "--max-join-seeks", seeks, "--max-join-tuples", tuples])
            expect_same(retry.stdout, raw, f"{engine} exact join limits after refusal")
            checks[engine] = {"seeks": seeks, "tuples": tuples, "refusals": refusals}
        self.results[-1]["join_limits"] = checks

    def check_default_output(self, args, replies):
        for engine, raw in replies.items():
            default = self.run([*args, "--join-engine", engine]).stdout
            require(b'"why_witness":' not in default, "default exposed witness details")
            expect_same(default, without_witnesses(raw), f"{engine} default vs detailed join")

    def leases(self):
        # Use the existing native task fixture for persisted claims. The
        # controls bind one store in both cases so omission classes agree.
        repo = [self.work / "node", agent.TENANT, ISSUES]
        source = self.work / "source"
        agent.build_seed_repo(source, self.fmt)
        self.run(["init", *repo, self.fmt, "--with-agent-revocations"])
        self.run(["import", *repo, agent.OWNER, "seed-leases", source])
        incarnation = decode(self.run(["doctor", *repo, "--json"]).stdout)["repository_incarnation"]
        stores = {}
        for label, sponsor in (("writer", agent.OWNER), ("reader", agent.NON_OWNER)):
            task = agent.run_native_task_and_situation(
                str(self.fg), self.work, repo[0], ISSUES, incarnation, self.fmt, sponsor, label)
            stores[sponsor] = ["--agent-task-dir", task["task_dir"]]
        view = ["graph", "view", *repo, "--trusted-local", "--view", "graph-007",
                "--object-format", self.fmt, "--join-witnesses"]
        both = [*stores[agent.OWNER], *stores[agent.NON_OWNER]]
        admin = self.compare("all-leases", [*view, *both])
        full = decode(admin[ENGINES[0]])
        require(full["analysis"]["task_leases"] == 2, "expected two persisted leases")
        runs = {n["label"] for n in full["nodes"] if n["kind"] == "intent_run"}
        require(len(runs) == 2, "missing distinct intent runs")
        for sponsor, other in ((agent.OWNER, agent.NON_OWNER), (agent.NON_OWNER, agent.OWNER)):
            scoped = [*view, "--principal", sponsor]
            control = self.compare("own-" + sponsor, [*scoped, *stores[sponsor]])
            filtered = self.compare("both-" + sponsor, [*scoped, *both])
            own = decode(control[ENGINES[0]])
            own_runs = {n["label"] for n in own["nodes"] if n["kind"] == "intent_run"}
            require(own["analysis"]["task_leases"] == 1 and len(own_runs) == 1
                    and own_runs < runs, "missing own active task lease")
            for engine in ENGINES:
                hide_private(filtered[engine], control[engine], [other, *(runs - own_runs)])

    def coordination(self):
        repo = [self.work / "issues", TENANT, ISSUES]
        self.run(["init", *repo, self.fmt])
        common = ["--trusted-local", "--object-format", self.fmt]
        view = ["graph", "view", *repo, *common, "--view", "graph-007"]
        versions, edges = {}, set()

        def publish(action, issue, *extra):
            version = versions.get(issue, 0)
            reply = decode(self.run([
                "issue", action, *repo, issue, *common, "--principal", OWNER,
                "--idempotency-key", f"coord-{issue}-{version}",
                "--expected-version", version, *extra,
            ]).stdout)
            require(reply["command_committed"] and reply["node_closed"]
                    and reply["cleanup_error"] is None and reply["number"] == issue,
                    f"issue publication failed: {reply}")
            versions[issue] = version + 1

        def check(case):
            detailed = [*view, "--join-witnesses"]
            raw = self.compare(case, detailed)
            doc = decode(raw[ENGINES[0]])
            require(doc["registry_id"] == "GRAPH-007" and doc["advisory_only"]
                    and doc["authority_grant_forbidden"] and doc["directed"]
                    and doc["authority_class"] == "deterministic_derived", case)
            ids = {int(n["label"].split(":")[1]): n["id"]
                   for n in doc["nodes"] if n["kind"] == "issue"}
            require(ids.keys() == versions.keys(), f"{case} issue population")
            actual = [(e["from"], e["to"]) for e in doc["edges"]
                      if e["relation"] == "cross_references"]
            require(sorted(actual) == sorted((ids[i], ids[j]) for i, j in edges),
                    f"{case} missing or duplicate relationship")
            # Exhaustive directed triples, independent of either join implementation.
            expected = []
            for i, j, k in permutations(versions, 3):
                if ids[i] < min(ids[j], ids[k]) and {(i, j), (j, k), (k, i)} <= edges:
                    proof = witness(*(edge_id(b"fgit-graph007-edge-v1\0", ids[u], ids[v],
                                               b"cross_references")
                                      for u, v in ((i, j), (j, k), (k, i))))
                    expected.append({
                        "pattern": "deadlock_triangle_3way", "nodes": [ids[i], ids[j], ids[k]],
                        "labels": [f"issue:{x}" for x in (i, j, k)],
                        "min_auth_epoch": doc["head_generation"], "witness_count": 3,
                        "why_witness": proof,
                    })
            report = telemetry(doc)
            require(report["matches"] == sorted(expected, key=lambda m: m["nodes"])
                    and report["match_count"] == len(expected)
                    and report["why_witness_count"] == 3 * len(expected),
                    f"{case} triangle oracle: {report} expected {expected}")
            if case == "complete":
                self.check_default_output(view, raw)
                self.check_join_limits(detailed, raw, len(expected))
            return doc

        empty = check("empty")
        require(all(r["seeks"] == 0 for r in self.results[-1]["engines"].values()),
                "empty relation performed seeks")
        for i in range(1, 5):
            publish("open", i, "--title", f"Task {i}", "--body", "Coordination")
        # All orientations on four vertices, including reverse cycles and shared edges.
        for i, j in permutations(versions, 2):
            publish("link", i, "--issue", j)
            edges.add((i, j))
        full = check("complete")
        for engine in ENGINES:
            command = [*view, "--join-engine", engine, "--join-witnesses"]
            for flag, resource_name, count in (
                ("--max-nodes", "graph_nodes", full["node_count"]),
                ("--max-edges", "graph_edges", full["edge_count"]),
            ):
                bad = self.run([*command, flag, count - 1], code=3)
                require(not bad.stdout and b"resource_budget_exceeded" in bad.stderr
                        and resource_name.encode() in bad.stderr, f"not a {resource_name} refusal")
                ok = decode(self.run([*command, flag, count, "--expected-head",
                                      full["snapshot_token"]]).stdout)
                require(ok["authority_head"] == full["authority_head"]
                        and telemetry(ok)["matches"] == telemetry(full)["matches"], flag)
            stale = self.run([*command, "--expected-head", empty["snapshot_token"]], code=3)
            require(not stale.stdout and b"source_snapshot_moved" in stale.stderr,
                    "stale authority head did not refuse")
        for i, j in sorted(edges):
            publish("unlink", i, "--issue", j)
            edges.remove((i, j))
            check(f"unlink-{i}-{j}")
            publish("link", i, "--issue", j)
            edges.add((i, j))
        check("restored")


def rid(number):
    return f"{number:032x}"


def hide_private(raw, absent, markers):
    require(all(marker.encode() not in raw for marker in markers), "private marker disclosed")
    expect_same(raw, absent, "hidden repository vs absent repository")


class Organization(Campaign):
    def identity(self, repositories, private):
        self.ident = [self.work / "identity", TENANT, IDENTITY]
        self.run(["init", *self.ident, self.fmt])
        for number, account, name in ((1, OWNER, "writer"), (2, READER, "reader")):
            self.publish("account create", f"acct-{number}", "--number", number,
                         "--account-principal", account, "--handle", name)
        self.publish("org create", "org", "--number", 1, "--slug", "tests",
                     "--display-name", "Tests", "--owner", OWNER)
        self.publish("org add-member", "member", "--number", 1, "--expected-version", 1,
                     "--member", READER, "--role", "member")
        for n in repositories:
            self.publish("account repo assign", f"own-{n}", "--account", 1,
                         "--repo-id", rid(n), "--route", f"/tests/repo-{n}.git")
            if n != private:
                self.publish("account repo set-visibility", f"public-{n}",
                             "--repo-id", rid(n), "--visibility", "public")

    def publish(self, verb, key, *options):
        self.run([*verb.split(), *self.ident, "--trusted-local", "--object-format", self.fmt,
                  "--principal", OWNER, "--idempotency-key", key, *options])

    def import_repo(self, n, dependencies, label, length=1):
        """Create immutable dependency pins using real loose objects in either Git domain."""
        root = self.work / label
        source = root / "source"
        (source / "refs/heads").mkdir(parents=True)
        (source / "HEAD").write_text("ref: refs/heads/main\n")
        version = "0\n" if self.fmt == "sha1" else "1\n[extensions]\nobjectformat = sha256\n"
        (source / "config").write_text("[core]\nbare = true\nrepositoryformatversion = " + version)
        manifest = {"schema_version": 1, "package": f"repo-{n}", "dependencies": [
            {"kind": "commit", "upstream_repo": rid(up), "commit_oid": oid}
            for up, oid in dependencies
        ]}
        blob = loose(source, self.fmt, "blob", json.dumps(manifest).encode() + b"\n")
        directory = loose(source, self.fmt, "tree", tree([("dependencies.json", "100644", blob)]))
        top = loose(source, self.fmt, "tree", tree([(".frankengit", "40000", directory)]))
        commits = []
        for index in range(length):
            parent = f"parent {commits[-1]}\n" if commits else ""
            body = (f"tree {top}\n{parent}author Test <test@example.invalid> 1 +0000\n"
                    f"committer Test <test@example.invalid> 1 +0000\n\nrepo {n} commit {index}\n")
            commits.append(loose(source, self.fmt, "commit", body.encode()))
        (source / "refs/heads/main").write_text(commits[-1] + "\n")
        repo = [root / "node", TENANT, rid(n)]
        self.run(["init", *repo, self.fmt])
        self.run(["import", *repo, OWNER, f"import-{label}", source])
        self.run(["graph", "ancestry", "build", *repo, "--trusted-local",
                  "--object-format", self.fmt])
        return f"{rid(n)}={repo[0]}:{self.fmt}", commits, blob

    def query(self, repos):
        return ["graph", "org-impact", *self.ident, "--trusted-local", "--org", 1,
                "--principal", READER, "--identity-object-format", self.fmt,
                *(arg for spec in repos for arg in ("--repo", spec))]

    def diamonds(self):
        # 1 -> {2, 3, 4} -> 5. Each pair of branches contributes one diamond.
        private = 4
        self.identity(range(1, 6), private)
        specs, heads = {}, {}

        def provision(n, parents, label):
            spec, commits, _ = self.import_repo(n, [(p, heads[p]) for p in parents], label)
            specs[n], heads[n] = spec, commits[-1]

        def key(n):
            return f"commit:{rid(n)}:{self.fmt}:{heads[n]}"

        provision(1, [], "producer")
        for branch in (2, 3, 4):
            provision(branch, [1], f"branch-{branch}")
        provision(5, [2, 3, 4], "sink")
        seed = ["--seed", key(1)]
        public = self.query([specs[n] for n in (1, 2, 3, 5)])
        all_repos = self.query(specs.values())

        def check(case, query, branches, edge_count):
            raw = self.compare(case, [*query, *seed, "--join-witnesses"])
            doc = decode(raw[ENGINES[0]])
            require(doc["status"] == "completed" and doc["advisory_fence"] == "advisory_only"
                    and doc["seed"] == key(1) and doc["seed_not_disclosable"] is False
                    and doc["counters"]["total_authorized_edges"] == edge_count
                    and all(r["retained_generation"] for r in doc["bound_repositories"]),
                    f"{case} wrong scope, seed or edge count: {doc['counters']}")
            pairs = list(combinations(branches, 2))
            ids = diamond_edge_ids(doc)
            expected = [{"root": key(1), "left": key(i), "right": key(j), "sink": key(5),
                         "why_witness": witness(ids[key(1), key(i)], ids[key(1), key(j)],
                                                ids[key(i), key(5)], ids[key(j), key(5)]),
                         "min_auth_epoch": doc["witness"]["policy_epoch"], "witness_count": 4}
                        for i, j in pairs]
            joins = telemetry(doc)
            require(joins["cycles_3way"] == [] and joins["cycles_3way_count"] == 0
                    and joins["diamonds_4way"] == expected
                    and joins["diamonds_4way_count"] == len(pairs)
                    and joins["why_witness_count"] == len(pairs) * 4,
                    f"{case} diamond oracle: {joins} expected {expected}")
            return raw

        absent = check("absent", public, [2, 3], 4)
        hidden = check("private", all_repos, [2, 3], 4)
        markers = (rid(private), heads[private])
        for engine in ENGINES:
            hide_private(hidden[engine], absent[engine], markers)
        self.publish("account repo grant-collaborator", "grant",
                     "--repo-id", rid(private), "--account", 2, "--permission", "read")
        visible = check("granted", all_repos, [2, 3, 4], 6)
        self.check_default_output([*all_repos, *seed], visible)
        self.check_join_limits([*all_repos, *seed, "--join-witnesses"], visible, 3)
        checkpoint = self.work / "granted.checkpoint"
        paused = decode(self.run([*all_repos, *seed, "--max-edges-per-step", 1,
                                  "--checkpoint-out", checkpoint]).stdout)
        require(paused["status"] == "paused" and paused["visited_edges"] == 1
                and checkpoint.stat().st_size == paused["checkpoint_bytes"], "no live checkpoint")
        self.publish("account repo revoke-collaborator", "revoke",
                     "--repo-id", rid(private), "--account", 2)
        stale = decode(self.run([*all_repos, "--checkpoint-in", checkpoint], code=3).stdout)
        require(stale["status"] == "invalidated"
                and stale["invalidation"]["kind"] == "policy_snapshot_changed"
                and "paths" not in stale and "cycle_analysis" not in stale,
                f"stale checkpoint yielded a result: {stale}")
        revoked = check("revoked", all_repos, [2, 3], 4)
        private_seed = ["--seed", key(private), "--join-witnesses"]
        denied = self.compare("private-seed", [*all_repos, *private_seed])
        unknown = self.compare("absent-seed", [*public, *private_seed])
        for engine in ENGINES:
            hide_private(revoked[engine], absent[engine], markers)
            hide_private(denied[engine], unknown[engine], markers)
            refusal = decode(denied[engine])
            require(refusal["seed_not_disclosable"] and not refusal["paths"]
                    and refusal["counters"]["visited_edges"] == 0, "private seed disclosed")
            # A real authorized answer planted in the restricted channel
            # must fail even if the baseline were contaminated the same way.
            require(all(m.encode() in visible[engine] for m in markers), "missing leak control")
            try:
                hide_private(visible[engine], visible[engine], markers)
            except AssertionError:
                pass
            else:
                raise AssertionError("missed planted disclosure")

        # Rebuild the affected manifest and its downstream pins. Histories are
        # content-addressed, so deleting an upstream link also changes its OID.
        original_specs, original_heads = specs.copy(), heads.copy()
        self.publish("account repo grant-collaborator", "restore",
                     "--repo-id", rid(private), "--account", 2, "--permission", "read")
        check("restored-access", all_repos, [2, 3, 4], 6)
        for i in (2, 3, 4):
            for source, target in ((1, i), (i, 5)):
                specs, heads = original_specs.copy(), original_heads.copy()
                label = f"omit-{source}-{target}"
                if source == 1:
                    provision(i, [], label + "-branch")
                provision(5, [p for p in (2, 3, 4) if p != source], label + "-sink")
                check(label, self.query(specs.values()), [p for p in (2, 3, 4) if p != i], 5)

    def fanout(self):
        # 400 real producer revisions fan out to the same 25 consumer heads.
        # Only two consumers reach the sink. Thus the first pairwise fan-out
        # join has 400 * 25**2 + 2 rows, yet there are only 400 diamonds.
        size, width = 400, 25
        sink = width + 2
        wide = 36
        self.identity(range(1, wide + 3), None)
        source, commits, _ = self.import_repo(1, [], "producer", size)
        specs, parents, manifests = [source], [], {}
        for i in range(2, sink):
            spec, heads, blob = self.import_repo(i, [(1, oid) for oid in commits], f"consumer-{i}")
            specs.append(spec)
            if i in (2, 3):
                parents.append((i, heads[0]))
                manifests[rid(i)] = blob
        last, heads, sink_blob = self.import_repo(sink, parents, "sink")
        manifests[rid(sink)] = sink_blob
        query = [*self.query([*specs, last]), "--seed", f"commit:{rid(1)}:{self.fmt}:{commits[-1]}"]
        raw = self.compare("fanout", query, repeats=5)
        doc = decode(raw[ENGINES[0]])
        report = telemetry(doc)
        expected = [{"root": f"commit:{rid(1)}:{self.fmt}:{oid}",
                     "left": f"commit:{rid(2)}:{self.fmt}:{parents[0][1]}",
                     "right": f"commit:{rid(3)}:{self.fmt}:{parents[1][1]}",
                     "sink": f"commit:{rid(sink)}:{self.fmt}:{heads[0]}",
                     "min_auth_epoch": doc["witness"]["policy_epoch"], "witness_count": 4}
                    for oid in sorted(commits)]
        require(doc["status"] == "completed" and doc["advisory_fence"] == "advisory_only"
                and doc["counters"]["total_authorized_edges"] == size * width + 2
                and report["cycles_3way"] == [] and report["cycles_3way_count"] == 0
                and report["diamonds_4way_count"] == size and report["diamonds_4way"] == expected
                and report["why_witness_count"] == 4 * size, "fanout oracle")
        result = self.results[-1]

        def check_proofs(case, args, defaults):
            # Untimed, on the same snapshot as the default-output samples.
            for engine, default in defaults.items():
                detailed = self.run([*args, "--join-engine", engine, "--join-witnesses"]).stdout
                self.record_reply(case, engine, detailed)
                check_fanout_proofs(detailed, default, expected, manifests)

        check_proofs("fanout-proofs", query, raw)
        self.check_join_limits(query, raw, size)
        result["pairwise_first_join_rows_by_construction"] = size * width**2 + 2
        result["counters"] = doc["counters"]
        lf, ref = (result["engines"][e] for e in ENGINES)
        require(0 < 10 * lf["seeks"] <= ref["seeks"], "fanout seeks missed 10x target")
        result["wall_p95_improved_10x"] = lf["wall_p95_ns"] * 10 <= ref["wall_p95_ns"]
        result["sigterm"] = self.cancel(query)
        expect_same(self.run([*query, "--join-engine", ENGINES[0]]).stdout, raw[ENGINES[0]],
                    "post-SIGTERM replay")

        # The default shared budget is one million seeks. With 36
        # consumers, building and probing the first pairwise intermediate
        # alone costs at least 2 * 400 * 36**2 seeks. No new paths reach
        # the sink. The optimized plan must still return all 400 matches.
        for i in range(sink + 1, wide + 3):
            spec, _, _ = self.import_repo(i, [(1, oid) for oid in commits], f"consumer-{i}")
            specs.append(spec)
        wide_query = [*self.query([*specs, last]), "--seed", doc["seed"]]
        refusal = decode(self.run([*wide_query, "--join-engine", ENGINES[1]], code=2).stdout)
        require(refusal["status"] == "refused"
                and "graph join budget exceeded (seeks:" in refusal["detail"]
                and "paths" not in refusal and "cycle_analysis" not in refusal,
                f"expected a seek budget refusal: {refusal}")
        wide_raw = self.run([*wide_query, "--join-engine", ENGINES[0]]).stdout
        success = decode(wide_raw)
        accepted = telemetry(success)
        for diamond in expected:
            diamond["min_auth_epoch"] = success["witness"]["policy_epoch"]
        require(success["status"] == "completed"
                and success["counters"]["total_authorized_edges"] == size * wide + 2
                and accepted["join_engine"] == ENGINES[0] and not accepted["fallback_activated"]
                and accepted["diamonds_4way"] == expected and accepted["cycles_3way"] == []
                and accepted["why_witness_count"] == size * 4, "wide fanout oracle")
        check_proofs("wide-fanout-proofs", wide_query, {ENGINES[0]: wide_raw})
        result["budget_control"] = {"pairwise_reference": refusal, "leapfrog_seeks": accepted["seeks"],
                                    "edges": success["counters"]["total_authorized_edges"]}

    def cancel(self, query):
        # Observe OS process termination only. fg does not expose an internal
        # obligations receipt on this signal path.
        args = [self.fg, *map(str, query), "--join-engine", "leapfrog", "--repeat", "200"]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True) as child:
            try:
                child.communicate(timeout=0.25)
            except subprocess.TimeoutExpired:
                child.send_signal(signal.SIGTERM)
            else:
                raise AssertionError("query exited before cancellation")
            try:
                out, err = child.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.communicate()
                raise
            require(child.returncode == -signal.SIGTERM and not out and not err,
                    f"unexpected cancellation: {child.returncode} {out[:100]!r} {err[:100]!r}")
            try:
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                return {"exit": child.returncode, "process_group_empty": True}
            raise AssertionError("child process group survived SIGTERM")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args()
    results = []
    fg = args.fg.resolve(strict=True)
    with gzip.open(args.archive, "xb") as archive:
        for fmt in ("sha1", "sha256"):
            for name, suite, method in (("issues", Campaign, Campaign.coordination),
                                        ("leases", Campaign, Campaign.leases),
                                        ("org", Organization, Organization.diamonds),
                                        ("scale", Organization, Organization.fanout)):
                print(fmt, name, flush=True)
                test = suite(fg, args.work / name, fmt, results, archive)
                method(test)
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    rss_bytes = rss if sys.platform == "darwin" else rss * 1024
    require(0 < rss_bytes <= 512 * 1024 * 1024, f"child peak RSS {rss_bytes}")
    args.summary.write_text(json.dumps({"peak_child_rss_bytes": rss_bytes,
                                       "cases": results}, indent=2) + "\n")


if __name__ == "__main__":
    main()
