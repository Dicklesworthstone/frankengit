#!/usr/bin/env python3
"""Stock receive and restart/replay campaign against the real fg binary.

No Rust build and no substitute server. Reuses smart_http_smoke's isolated
configuration, real process lifecycle, token provisioning and drain checks.
Requires --fg; without that executable this campaign cannot claim a pass.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

from smart_http_smoke import (
    Commands, PRINCIPAL, REPOSITORY, SECRETS, TENANT, USER_AGENT, isolated_environment,
    redact, require, seed, server,
)

DISCOVERY = "/info/refs?service=git-receive-pack"
MAX_RESPONSE = 1024 * 1024


def exchange(base: str, target: str, token: str | None, *, body: bytes | None = None,
             key: str | None = None) -> tuple[int, dict[str, str], bytes]:
    endpoint = urllib.parse.urlsplit(base)
    require(endpoint.scheme == "http" and endpoint.hostname == "127.0.0.1",
            "campaign refuses non-loopback HTTP")
    headers = {"Connection": "close", "User-Agent": USER_AGENT}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    if body is not None:
        headers["Content-Type"] = "application/x-git-receive-pack-request"
    connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=30)
    try:
        connection.request("GET" if body is None else "POST", target, body=body, headers=headers)
        response = connection.getresponse()
        payload = response.read(MAX_RESPONSE + 1)
        require(len(payload) <= MAX_RESPONSE, "HTTP response exceeded campaign bound")
        return response.status, {k.lower(): v for k, v in response.getheaders()}, payload
    finally:
        connection.close()


def attempt(base: str, token: str) -> tuple[str, str]:
    route = urllib.parse.urlsplit(base).path
    status, headers, body = exchange(base, route + DISCOVERY, token)
    require(status == 307 and body == b"", "stock discovery did not produce a bodyless redirect")
    require(headers.get("cache-control") == "no-store", "retry discovery was cacheable")
    location = headers.get("location", "")
    match = re.fullmatch(re.escape(route) + r"/\.fgit-receive/([0-9a-f]{64})" + re.escape(DISCOVERY), location)
    require(match is not None, "redirect escaped the repository or changed the receive operation")
    key = "fg-http-v1-" + match[1]
    require(headers.get("idempotency-key") == key, "redirect did not report its exact retry key")
    return location[:-len(DISCOVERY)] + "/git-receive-pack", key


def delete_request(oid: str, fmt: str) -> bytes:
    require(len(oid) == (40 if fmt == "sha1" else 64), "object format and tip disagree")
    capabilities = "report-status delete-refs atomic"
    if fmt == "sha256":
        capabilities += " object-format=sha256"
    command = f"{oid} {'0' * len(oid)} refs/heads/topic\0{capabilities}\n".encode("ascii")
    return f"{len(command) + 4:04x}".encode("ascii") + command + b"0000"


def read_refs(commands: Commands, token: str, url: str) -> dict[str, str]:
    refs = {}
    for line in commands.remote_git(token, 2, "ls-remote", url).splitlines():
        oid, separator, name = line.partition("\t")
        require(bool(separator) and bool(name) and name not in refs,
                "malformed or duplicate advertised ref")
        refs[name] = oid
    return refs


def has_ref(commands: Commands, token: str, url: str, name: str, tip: str) -> bool:
    return read_refs(commands, token, url).get(name) == tip


def mixed_hex(oid: str) -> str:
    # Change just one letter, leaving at least one other letter lowercase.
    mixed = re.sub("[a-f]", lambda m: m[0].upper(), oid, count=1)
    require(oid != mixed != oid.upper(), "fixture has too few hex letters")
    return mixed


def exercise_commit_edges(fg: str, commands: Commands, root: Path, source: Path,
                          initial: str, fmt: str, token: str, url: str) -> tuple[dict[str, str], list[str]]:
    """Compare loose import and authorized receive on identical raw commits."""
    def git(repo: Path, *args: str, data: bytes = b"") -> bytes:
        result = subprocess.run([commands.git, "-C", repo, *args], input=data,
                                env=commands.env, capture_output=True, timeout=commands.timeout)
        require(result.returncode == 0, f"{fmt} {args[0]} failed: {result.stderr[-500:]!r}")
        return result.stdout

    who = "Fixture <fixture@example.invalid> 1700000001 +0000"

    def raw_commit(raw: bytes) -> tuple[str, bytes]:
        oid = git(source, "hash-object", "--literally", "-t", "commit", "-w",
                  "--stdin", data=raw).decode().strip()
        expected = hashlib.new(fmt, f"commit {len(raw)}\0".encode() + raw).hexdigest()
        require(oid == expected, f"{fmt} fixture identity changed")
        return oid, raw

    def commit(headers: str, extension: str = "") -> tuple[str, bytes]:
        return raw_commit(f"{headers}\nauthor {who}\ncommitter {who}\n{extension}\nMerge fixture\n".encode())

    tree = commands.local_git("-C", str(source), "rev-parse", "HEAD^{tree}")
    scope = [str(root / "import"), TENANT, REPOSITORY]
    commands.run([fg, "init", *scope, fmt])
    inspect = [fg, "at", *scope, "latest", "refs"]
    empty = commands.run(inspect)
    before = read_refs(commands, token, url)
    control = "refs/heads/edge-control"
    require(control not in before, "refusal target already exists")
    zero = "0" * len(initial)
    caps = "report-status atomic" + (" object-format=sha256" if fmt == "sha256" else "")

    def submit(oid: str) -> tuple[int, bytes]:
        # An ordinary push can fail inside the client before sending a malformed
        # commit. Name the one object explicitly and use the same authorized RPC
        # for the permitted twin. Its tree and parent already exist on the node.
        pack = git(source, "pack-objects", "--stdout", data=f"{oid}\n".encode())
        command = f"{zero} {oid} {control}\0{caps}\n".encode()
        rpc, _ = attempt(url, token)
        status, _, body = exchange(url, rpc, token,
                                   body=f"{len(command) + 4:04x}".encode() + command + b"0000" + pack)
        return status, body

    valid = f"tree {tree.upper()}\nparent {initial.upper()}"
    invalid = {
        "nonhex": f"tree G{tree[1:]}",
        "duplicate": f"tree {tree}\n{valid}",
        "folded-tree": f"tree {tree.upper()}\n continuation",
        "folded-parent": valid + "\n continuation",
        "missing": f"parent {initial}",
        "short-tree": f"tree {tree[1:]}",
        "long-parent": valid + "A",
        "zero-tree": f"tree {zero}",
        "zero-parent": f"tree {tree}\nparent {zero}",
    }
    malformed = {label: commit(headers)[0] for label, headers in invalid.items()}
    malformed["late-parent"] = commit(f"tree {tree.upper()}", f"parent {initial.upper()}\n")[0]
    for name, prefix in (("tree", f"tree {tree.upper()}"), ("parent", valid)):
        for ending, suffix in (("eof", ""), ("lf", "\n")):
            malformed[f"{name}-{ending}"] = raw_commit((prefix + suffix).encode())[0]
    # Directly write this private loose ref so even invalid objects reach fg.
    ref_file = source / ".git" / control
    for label, oid in malformed.items():
        if label in ("late-parent", "parent-eof"):
            require(git(source, "rev-list", "--parents", "-1", oid).split() == [oid.encode()],
                    f"{fmt} Git unexpectedly followed the {label} edge")
        elif label in ("tree-eof", "tree-lf", "parent-lf"):
            oracle = subprocess.run([commands.git, "-C", source, "rev-list", "--parents", "-1", oid],
                                    env=commands.env, capture_output=True, timeout=commands.timeout)
            reason = b"bad parents in commit" if label == "parent-lf" else b"bogus commit object"
            require(oracle.returncode == 128 and not oracle.stdout and reason in oracle.stderr,
                    f"{fmt} unexpected Git result for {label}: {oracle.stderr[:240]!r}")
        ref_file.write_text(oid + "\n", encoding="ascii")
        refused = subprocess.run([fg, "import", *scope, PRINCIPAL, label, source],
                                 env=commands.env, capture_output=True, text=True, timeout=commands.timeout)
        reason = (f"reachable commit {oid} has no tree edge" if label == "missing" else
                  f"source object {oid} has an invalid native graph: ObjectHeaderInvalid")
        status, reply = submit(oid)
        require(refused.returncode == 2 and reason in refused.stderr,
                f"{fmt} {label} import exit {refused.returncode}, HTTP {status}: {refused.stderr[:400]}")
        require(commands.run(inspect) == empty, f"{fmt} {label} import changed refs")
        require((status, reply) == (400, b"Smart HTTP request refused\n"),
                f"{fmt} {label} unexpected receive reply (HTTP {status})")
        require(read_refs(commands, token, url) == before, f"{fmt} {label} receive changed refs")

    good, control_body = commit(valid)
    require(git(source, "rev-list", "--parents", "-1", good).split() ==
            [good.encode(), initial.encode()], f"{fmt} Git missed the leading parent")
    ref_file.write_text(good + "\n", encoding="ascii")
    status, reply = submit(good)
    require(status == 200 and b"unpack ok\n" in reply and f"ok {control}\n".encode() in reply
            and read_refs(commands, token, url) == {**before, control: good},
            f"{fmt} valid single-commit receive did not publish exactly one ref")

    walk = ("rev-list", "--objects", "--no-object-names")
    base_objects = set(git(source, *walk, initial).splitlines())
    cases = {}
    for label in ("lower", "upper", "mixed-tree", "mixed-parent"):
        # Only this merge reaches its new tree and its second parent.
        blob = git(source, "hash-object", "-w", "--stdin", data=label.encode()).strip()
        root_tree = git(source, "mktree", data=b"100644 blob " + blob + b"\tfile\n").decode().strip()
        side = commands.local_git("-C", str(source), "commit-tree", tree, "-m", label)
        t, p, q = root_tree, initial, side
        if label == "upper":
            t, p, q = t.upper(), p.upper(), q.upper()
        elif label == "mixed-tree":
            t = mixed_hex(t)
        elif label == "mixed-parent":
            q = mixed_hex(q)
        tip, raw = commit(f"tree {t}\nparent {p}\nparent {q}")
        ref = f"refs/heads/{label}"
        commands.local_git("-C", str(source), "update-ref", ref, tip)
        cases[ref] = (tip, raw, root_tree, side, blob)

    def compare(repo: Path, path: str) -> None:
        require(git(repo, "cat-file", "commit", good) == control_body,
                f"{fmt} {path} changed the permitted twin")
        for ref, (tip, raw, root_tree, side, blob) in cases.items():
            context = f"{fmt} {path} {ref}"
            require(git(repo, "cat-file", "commit", tip) == raw, context + " changed commit bytes")
            require(commands.local_git("-C", str(repo), "rev-parse", tip + "^{tree}", tip + "^1",
                                       tip + "^2").splitlines() == [root_tree, initial, side],
                    context + " changed tree or parent order")
            objects = base_objects | {tip.encode(), root_tree.encode(), side.encode(), blob}
            require(set(git(repo, *walk, tip).splitlines()) == objects,
                    context + " changed reachable object set")

    compare(source, "oracle")
    expected = {ref: entry[0] for ref, entry in cases.items()}
    commands.run([fg, "import", *scope, PRINCIPAL, "commit-edges", str(source)])
    imported = commands.run(inspect).splitlines()[1:]
    all_refs = {**expected, control: good, "refs/heads/main": initial}
    require(sorted(line.strip() for line in imported) ==
            sorted(f"{ref} -> {oid}" for ref, oid in all_refs.items()), f"{fmt} import changed refs")
    pack = root / "import.pack"
    commands.run([fg, "export", *scope, str(pack)])
    bare = root / "from-import.git"
    commands.local_git("init", "--bare", f"--object-format={fmt}", str(bare))
    git(bare, "index-pack", "--strict", "--stdin", data=pack.read_bytes())
    compare(bare, "import/export")

    commands.remote_git(token, 2, "-C", str(source), "push", "--atomic", url, *expected)
    require(read_refs(commands, token, url) == {**before, control: good, **expected},
            f"{fmt} stock push changed the wrong refs")
    clone = root / "from-receive.git"
    commands.remote_git(token, 2, "clone", "--mirror", url, str(clone))
    for ref, oid in expected.items():
        require(commands.local_git("-C", str(clone), "rev-parse", ref) == oid,
                f"{fmt} clone changed {ref}")
    commands.local_git("-C", str(clone), "fsck", "--strict")
    compare(clone, "push/clone")
    return expected, list(malformed)


def check_merge_history(fg: str, commands: Commands, root: Path, source: Path,
                        fmt: str, tips: dict[str, str]) -> None:
    """Read both stores after server drain. Each merge joins two unrelated roots."""
    heads = {}
    for store in ("import", "state"):
        # Build explicitly so this comparison also covers servers configured
        # without automatic index refresh after a push.
        scope = [str(root / store), TENANT, REPOSITORY, "--trusted-local", "--object-format", fmt]
        built = json.loads(commands.run([fg, "graph", "ancestry", "build", *scope]))
        heads[store] = built["authority_head"]
    for ref, tip in tips.items():
        lines = commands.local_git("-C", str(source), "rev-list", "--parents", "-1", tip)
        commit, first, second = lines.split()
        require(commit == tip and first != second, f"{fmt} {ref} expected a two-parent merge")
        tree = commands.local_git("-C", str(source), "rev-parse", tip + "^{tree}")
        for store in ("import", "state"):
            args = [fg, "log", str(root / store), TENANT, REPOSITORY, ref,
                    "--trusted-local", "--object-format", fmt]
            dag = json.loads(commands.run(args))
            chain = json.loads(commands.run([*args, "--first-parent", "--expected-head",
                                             dag["snapshot_token"]]))
            context = f"{fmt} {store} {ref}"
            require(dag["snapshot_token"] == heads[store], context + " changed head after graph build")
            # A first-parent-only walk would miss this edge. Its reverse
            # must fail even though both commits belong to the same store.
            for older, newer, expected in ((second, tip, True), (tip, second, False)):
                answer = json.loads(commands.run([
                    fg, "graph", "ancestry", "check-ancestor", str(root / store), TENANT, REPOSITORY,
                    "--trusted-local", "--object-format", fmt, "--ancestor", older, "--tip", newer,
                    "--verify-oracle",
                ]))
                require(answer["authority_head"] == heads[store] and
                        answer["path_used"] == "graph_001_index" and answer["oracle_verified"] and
                        not answer["disagreement_detected"] and answer["is_ancestor"] is expected,
                        context + f" ancestry disagrees for {older} -> {newer}")
            require(dag["complete"] and dag["total_commits"] == 3 and
                    [row["commit"] for row in dag["commits"]] == [tip, *sorted((first, second))],
                    context + " changed topological history")
            require(chain["complete"] and chain["root_reached"] and
                    [row["commit"] for row in chain["commits"]] == [tip, first],
                    context + " changed first-parent history")
            for page in (dag, chain):
                head = page["commits"][0]
                body = bytes.fromhex(head["body_hex"])
                identity = hashlib.new(fmt, f"commit {len(body)}\0".encode() + body).hexdigest()
                require(identity == tip and head["tree"] == tree and head["parents"] == [first, second],
                        context + " changed the original merge or its ordered edges")


def exercise(fg: str, git: str, root: Path, fmt: str, timeout: int) -> dict[str, object]:
    root.mkdir()
    commands = Commands(git, isolated_environment(root / "home"), timeout)
    token = secrets.token_hex(32)
    SECRETS.append(token)
    token_file = root / "token"
    with os.fdopen(os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as output:
        output.write(token + "\n")
    commands.run([fg, "init", str(root / "state"), TENANT, REPOSITORY, fmt])
    source, initial = seed(commands, root, fmt)
    body = delete_request(initial, fmt)
    with server(fg, commands, root, token_file, receive=True) as url:
        # No Idempotency-Key in any stock Git command, including repeated work.
        commands.remote_git(token, 0, "-C", str(source), "push", url, "HEAD:refs/heads/topic")
        require(has_ref(commands, token, url, "refs/heads/topic", initial), "first stock push missing")
        commands.remote_git(token, 1, "-C", str(source), "push", url, ":refs/heads/topic")
        require("refs/heads/topic" not in read_refs(commands, token, url), "stock deletion missing")
        commands.remote_git(token, 2, "-C", str(source), "push", url, "HEAD:refs/heads/topic")
        require(has_ref(commands, token, url, "refs/heads/topic", initial), "identical stock recreation aliased old work")
        rpc, key = attempt(url, token)
        other_rpc, other_key = attempt(url, token)
        require(rpc != other_rpc and key != other_key, "independent discoveries reused an attempt")
        discovery = rpc[:-len("/git-receive-pack")] + DISCOVERY
        require(exchange(url, discovery, None)[0] == 401, "scoped URL authenticated discovery")
        require(exchange(url, discovery, token)[0] == 200, "authenticated scoped discovery failed")
        require(exchange(url, rpc, None, body=body)[0] == 401, "scoped URL authenticated a mutation")
        require(exchange(url, rpc, token, body=body, key="different")[0] == 400,
                "a conflicting header replaced the scoped identity")
        require(has_ref(commands, token, url, "refs/heads/topic", initial), "refusal changed canonical refs")
        status, _, acknowledgement = exchange(url, rpc, token, body=body)
        require(status == 200 and b"ok refs/heads/topic\n" in acknowledgement
                and b"ng refs/heads/topic" not in acknowledgement,
                "scoped native receive did not acknowledge deletion")
        require("refs/heads/topic" not in read_refs(commands, token, url), "acknowledged deletion not visible")

    # Recreate under a NEW discovery, then replay the OLD deletion at its SAME
    # URL. It must recover the old ACK, not delete the newly recreated branch.
    with server(fg, commands, root, token_file, receive=True) as url:
        commands.remote_git(token, 2, "-C", str(source), "push", url, "HEAD:refs/heads/topic")
        require(has_ref(commands, token, url, "refs/heads/topic", initial), "restart recreation failed")
        status, _, replayed = exchange(url, rpc, token, body=body)
        require(status == 200 and replayed == acknowledgement, "restart did not recover the exact terminal reply")
        require(has_ref(commands, token, url, "refs/heads/topic", initial), "old replay deleted newer branch state")
        # Two different ref effects still go through the existing atomic path.
        commands.remote_git(token, 2, "-C", str(source), "push", "--atomic", url,
                            "HEAD:refs/heads/one", "HEAD:refs/heads/two")
        require(all(has_ref(commands, token, url, name, initial)
                    for name in ("refs/heads/one", "refs/heads/two")), "atomic stock push lost an effect")
        clone = root / "clone"
        commands.remote_git(token, 2, "clone", "--branch", "topic", url, str(clone))
        require(commands.local_git("-C", str(clone), "rev-parse", "HEAD") == initial, "clone-back identity differs")
        require((clone / "README").read_bytes() == (source / "README").read_bytes(), "clone-back content differs")
        commands.local_git("-C", str(clone), "fsck", "--strict")
        tips, refusals = exercise_commit_edges(fg, commands, root, source, initial, fmt, token, url)

    check_merge_history(fg, commands, root, source, fmt, tips)
    with server(fg, commands, root, token_file, receive=False) as url:
        route = urllib.parse.urlsplit(url).path
        require(exchange(url, route + DISCOVERY, token)[0] == 403, "readonly service issued a write attempt")
        require(exchange(url, rpc, token, body=body)[0] == 403, "old attempt bypassed readonly policy")
        require(has_ref(commands, token, url, "refs/heads/topic", initial), "readonly refusal changed refs")
    return {"type": "stock_http_receive_passed", "format": fmt, "tip": initial,
            "commit_edges": {"tips": tips, "refusals": refusals},
            "checks": ["stock-create-delete-recreate", "independent-discoveries",
                       "per-request-auth", "conflicting-key-refusal", "native-delete",
                       "restart-replay-preserves-newer-state", "atomic-multiref",
                       "clone-back-fsck", "native-dag-and-first-parent",
                       "indexed-and-walked-second-parent", "readonly-refusal",
                       "all-listeners-drained"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", required=True, type=Path)
    parser.add_argument("--git", default="git")
    parser.add_argument("--format", action="append", choices=("sha1", "sha256"), dest="formats")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--artifact-dir", type=Path, help="new directory; retained on failure")
    args = parser.parse_args()
    require(1 <= args.timeout <= 600, "timeout must be in 1..600")
    fg = args.fg.resolve(strict=True)
    require(fg.is_file() and os.access(fg, os.X_OK), "--fg must name a built executable")
    git = shutil.which(args.git)
    require(git is not None, "Git client not found")
    root = args.artifact_dir
    if root is None:
        root = Path(tempfile.mkdtemp(prefix="fg-stock-http-receive-"))
    else:
        root.mkdir(parents=True, exist_ok=False)
    with fg.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    try:
        commands = Commands(git, isolated_environment(root / "home"), args.timeout)
        print(json.dumps({"type": "stock_http_receive_started", "fg_binary_sha256": digest,
                          "git_version": commands.local_git("--version"), "artifacts": str(root)}), flush=True)
        for fmt in dict.fromkeys(args.formats or ["sha1", "sha256"]):
            print(json.dumps(exercise(str(fg), git, root / fmt, fmt, args.timeout)), flush=True)
        return 0
    except BaseException:
        print(f"stock HTTP receive artifacts retained at {root}", file=sys.stderr)
        raise


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, http.client.HTTPException) as error:
        print(redact(f"stock HTTP receive FAILED: {error}"), file=sys.stderr)
        raise SystemExit(1)
