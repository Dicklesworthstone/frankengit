#!/usr/bin/env python3
"""Exercise the built fg prepare/review/apply path; never simulate authority.

Fixtures and the non-delta pack inspector are independent Python encoders.
The inspector deliberately rejects delta entries: path-v1 emits full objects.
--self-test checks only those helpers, not the Rust implementation or fg.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import zlib

TENANT, REPOSITORY, PRINCIPAL = "a1" * 16, "a2" * 16, "a3" * 16
TARGET, SOURCE = "refs/heads/main", "refs/heads/topic"
IDENTITY = "Test <test@example.invalid>"
KINDS = {1: "commit", 2: "tree", 3: "blob", 4: "tag"}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def oid(algorithm, kind, body):
    return hashlib.new(algorithm, f"{kind} {len(body)}\0".encode() + body).hexdigest()


def tree(entries):
    ordered = sorted(entries, key=lambda row: row[0] + (b"/" if row[1] == 0o40000 else b"\0"))
    require(len({row[0] for row in ordered}) == len(ordered), "duplicate fixture tree name")
    return b"".join(f"{mode:o} ".encode() + name + b"\0" + bytes.fromhex(identity)
                    for name, mode, identity in ordered)


def commit(root, parents, message):
    headers = f"tree {root}\n" + "".join(f"parent {parent}\n" for parent in parents)
    return (headers + f"author {IDENTITY} 1 +0000\ncommitter {IDENTITY} 1 +0000\n\n").encode() + message


def limit_tree(store, layers, contents):
    # Eight layers per branch reaches 129 distinct declarations in just
    # 17 real content merges, below the independent depth and merge caps.
    blob = store("blob", contents)
    branches = []
    for index in range(0, len(layers), 8):
        entry = (b"f" * 127, 0o100644, blob)
        for rules in layers[index:index + 8]:
            subtree = tree([entry, (b".gitattributes", 0o100644, store("blob", rules))])
            entry = (b"sub", 0o40000, store("tree", subtree))
        branches.append((f"dir{index:03}".encode(), 0o40000, entry[2]))
    return store("tree", tree(branches))


def attribute_limits():
    """Metric, refusal label, maximum, exact input and one-unit excess."""
    full = [f"#{i:03}".encode().ljust(65536, b"x") for i in range(16)]
    yield "file_bytes", "attribute file bytes", 65536, full[:1], [full[0] + b"x"]
    yield "total_bytes", "attribute bytes", 1048576, full, full + [b"#"]
    files = [f"#{i}".encode() for i in range(129)]
    yield "files", "attribute files", 128, files[:-1], files
    rule = b"x text\n"
    yield "file_rules", "attribute rules", 1024, [rule * 1024], [rule * 1025]
    rules = [f"#{i}\n".encode() + rule * 1024 for i in range(8)]
    yield "total_rules", "attribute rules", 8192, rules, rules + [rule]
    pattern = b"x" * 1024 + b" text\n"
    yield "pattern_bytes", "attribute pattern bytes", 1024, [pattern], [b"x" + pattern]
    assignments = b"*" + b" text" * 64
    yield "assignments", "attribute assignments", 64, [assignments], [assignments + b" text"]
    # Each visited pattern costs one step plus (basename length + 1)
    # per pattern byte. 256 + 128 * (254 * 128 + 2 * 127) = 2**22.
    # A directory-only rule adds just the single pattern visit.
    work = (b"x" * 128 + b" text\n") * 254 + (b"x" * 127 + b" text\n") * 2
    yield "match_steps", "attribute matching work", 4194304, [work], [work + b"x/ text\n"]


def fixture(path, algorithm, conflict=False, *, case=None, layers=None):
    (path / "refs/heads").mkdir(parents=True)
    (path / "HEAD").write_text(f"ref: {TARGET}\n")
    (path / "config").write_text(
        "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
        if algorithm == "sha256" else "[core]\nrepositoryformatversion = 0\nbare = true\n")
    objects = {}

    def store(kind, body):
        identity = oid(algorithm, kind, body)
        objects[identity] = (kind, body)
        target = path / "objects" / identity[:2] / identity[2:]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(zlib.compress(f"{kind} {len(body)}\0".encode() + body))
        return identity

    if layers is not None:
        kept = None
        roots = [limit_tree(store, layers, contents) for contents in
                 (b"a\nb\nc\n", b"A\nb\nc\n", b"a\nb\nC\n")]
    elif case is None:
        b = store("blob", b"one\ntwo\nthree\nfour\nfive\n")
        o = store("blob", b"ONE\ntwo\nthree\nfour\nfive\n")
        t = store("blob", b"THEIRS\ntwo\nthree\nfour\nfive\n" if conflict else b"one\ntwo\nthree\nfour\nFIVE\n")
        kept = store("blob", b"unchanged sibling\n")
        bt = store("tree", tree([(b"text", 0o100644, b)]))
        ot = store("tree", tree([(b"text", 0o100755, o)]))
        tt = store("tree", tree([(b"text", 0o100644, t)]))
        roots = [store("tree", tree([(b"dir", 0o40000, sub), (b"keep", 0o100644, kept)]))
                 for sub in (bt, ot, tt)]
    else:
        rules, edit = case
        kept = store("blob", b"unchanged sibling\n")
        lines = [f"line {i}\n".encode() for i in range(1, 41)]
        roots = []
        for side in ("base", "ours", "theirs"):
            entries = [(b"keep", 0o100644, kept)]
            if rules:
                selected = b"* text\n" if edit == "changed" and side == "theirs" else rules.encode()
                entries.append((b".gitattributes", 0o100644, store("blob", selected)))
            if side == "theirs":
                entries.append((b"source", 0o100644, store("blob", b"source\n")))
            if not ((side == "base" and edit in ("add", "mode")) or (side == "theirs" and edit == "delete")):
                body = lines.copy()
                if side == "ours":
                    body[0] = b"target\n"
                elif side == "theirs":
                    body[0 if edit == "overlap" else -1] = b"source\n"
                mode = 0o100755 if edit == "mode" and side == "ours" else 0o100644
                entries.append((b"f.txt", mode, store("blob", b"".join(body))))
            roots.append(store("tree", tree(entries)))
    base = store("commit", commit(roots[0], [], b"base\n"))
    target = store("commit", commit(roots[1], [base], b"target\n"))
    source = store("commit", commit(roots[2], [base], b"source\n"))
    (path / TARGET).write_text(target + "\n")
    (path / SOURCE).write_text(source + "\n")
    return {"base": base, "target": target, "source": source, "kept": kept, "objects": objects}


def inspect_bundle(data, algorithm, target, source):
    require(len(data) <= 40 * 1024 * 1024, "unexpected artifact size")
    header, packed = data.split(b"\n\n", 1)
    lines = header.split(b"\n")
    prefix = [b"# v2 git bundle"] if algorithm == "sha1" else [b"# v3 git bundle", b"@object-format=sha256"]
    require(lines[:len(prefix)] == prefix, "wrong bundle format")
    lines = lines[len(prefix):]
    require(len(lines) == 3, "unexpected advertised refs/prerequisites")
    require(lines[:2] == [f"-{target} target".encode(), f"-{source} source".encode()], "missing parent frontier")
    candidate, reference = lines[2].split(b" ", 1)
    candidate = candidate.decode("ascii")
    require(reference == TARGET.encode(), "artifact advertises wrong target")
    width = hashlib.new(algorithm).digest_size
    require(len(packed) >= 12 + width, "truncated pack")
    body, trailer = packed[:-width], packed[-width:]
    require(hashlib.new(algorithm, body).digest() == trailer, "pack checksum mismatch")
    require(body[:8] == b"PACK\0\0\0\x02", "pack version")
    count = int.from_bytes(body[8:12], "big")
    require(0 < count <= 10000, "pack object count")
    objects, cursor, total = {}, 12, 0
    for _ in range(count):
        require(cursor < len(body), "missing object header")
        first = body[cursor]
        cursor += 1
        kind = KINDS.get((first >> 4) & 7)
        require(kind is not None, "path-v1 must not emit delta entries")
        size, shift, byte = first & 15, 4, first
        while byte & 128:
            require(cursor < len(body) and shift < 64, "invalid object size")
            byte = body[cursor]
            cursor += 1
            size |= (byte & 127) << shift
            shift += 7
        require(size <= 32 * 1024 * 1024, "object byte limit")
        decoder = zlib.decompressobj()
        payload = decoder.decompress(body[cursor:], size + 1)
        require(decoder.eof and len(payload) == size and not decoder.unconsumed_tail, "zlib member mismatch")
        consumed = len(body) - cursor - len(decoder.unused_data)
        require(consumed > 0, "zlib made no progress")
        cursor += consumed
        total += size
        require(total <= 32 * 1024 * 1024, "expanded pack limit")
        identity = oid(algorithm, kind, payload)
        require(identity not in objects, "duplicate generated object")
        objects[identity] = (kind, payload)
    require(cursor == len(body), "trailing pack bytes")
    require(candidate in objects and objects[candidate][0] == "commit", "missing candidate commit")
    require(len(candidate) == 2 * width, "candidate hash width")
    return candidate, objects


def synthetic_pack(algorithm, objects):
    packed = bytearray(b"PACK\0\0\0\x02" + len(objects).to_bytes(4, "big"))
    kinds = {name: number for number, name in KINDS.items()}
    for kind, body in objects:
        size = len(body)
        byte = (kinds[kind] << 4) | (size & 15)
        size >>= 4
        packed.append(byte | (128 if size else 0))
        while size:
            byte = size & 127
            size >>= 7
            packed.append(byte | (128 if size else 0))
        packed.extend(zlib.compress(body))
    packed.extend(hashlib.new(algorithm, packed).digest())
    return bytes(packed)


def invoke(binary, arguments, success=True):
    result = subprocess.run([str(binary), *map(str, arguments)], capture_output=True, timeout=180)
    if result.stderr:
        print(result.stderr.decode(errors="replace"), end="", file=__import__("sys").stderr)
    require((result.returncode == 0) == success,
            f"unexpected fg exit {result.returncode}: {result.stdout!r}; {result.stderr!r}")
    return result


def current_state(binary, node):
    prefix = ["at", node, TENANT, REPOSITORY, "latest"]
    refs = invoke(binary, prefix + ["refs"]).stdout
    summary = invoke(binary, prefix).stdout
    generations = re.findall(rb"\(gen (\d+)\)", summary)
    require(len(generations) == 1, "missing authenticated generation")
    return refs, summary, int(generations[0])


def prep_args(node, path, algorithm, message=b"prepared merge\n", *, profile="path-v1"):
    # Since 7cffff1e `merge prepare` takes the repository's object format
    # explicitly (default sha1) and refuses a mismatch.
    selection = [] if profile is None else ["--profile", profile]
    return ["merge", "prepare", node, TENANT, REPOSITORY, TARGET, path,
            "--trusted-local", *selection, "--source-ref", SOURCE,
            "--author", IDENTITY, "--timestamp", "1", "--message", message.decode(),
            "--object-format", algorithm]


def apply_args(node, path, receipt, key, number):
    return ["merge", "apply", node, TENANT, REPOSITORY, TARGET, path,
            "--trusted-local", "--principal", PRINCIPAL, "--idempotency-key", key,
            "--source-ref", SOURCE, "--expected-source", receipt["expected_source"],
            "--expected-target", receipt["expected_target"], "--merge-base", receipt["merge_base"],
            "--expected-commit", receipt["candidate_commit"], "--pull-request", str(number),
            "--expected-version", "0"]


def check_receipt(receipt, history, status):
    require(receipt["type"] == "merge_preparation" and receipt["profile"] == "path-v1", "profile binding")
    require(receipt["outcome"] == status and receipt["published_to_repository"] is False, "preparation claimed publication")
    require(receipt["repository_id"] == REPOSITORY and receipt["node_closed"] is True, "repository/lifecycle binding")
    require(receipt["source_head"], "missing pinned authority head")
    require(receipt["source_reference_hex"] == SOURCE.encode().hex(), "source reference")
    require(receipt["target_reference_hex"] == TARGET.encode().hex(), "target reference")
    if status != "already_up_to_date":
        require(receipt["merge_base"] == history["base"], "wrong selected merge base")
    if status == "prepared":
        require(receipt["bundle_created"] is True, "clean result missing artifact")
        require(receipt["expected_source"] == history["source"], "source-tip drift")
        require(receipt["expected_target"] == history["target"], "target-tip drift")
    else:
        require(receipt["bundle_created"] is False, "non-clean result created artifact")


def run_format(binary, algorithm, conflict=False):
    with tempfile.TemporaryDirectory(prefix=f"fg-prepare-{algorithm}-") as temporary:
        root = Path(temporary)
        node, source = root / "node", root / "source"
        history = fixture(source, algorithm, conflict)
        invoke(binary, ["init", node, TENANT, REPOSITORY, algorithm])
        invoke(binary, ["import", node, TENANT, REPOSITORY, PRINCIPAL, "prepare-import", source])
        before = current_state(binary, node)
        first = root / "first.bundle"
        result = invoke(binary, prep_args(node, first, algorithm), success=not conflict)
        receipt = json.loads(result.stdout)
        check_receipt(receipt, history, "conflicted" if conflict else "prepared")
        require(current_state(binary, node) == before, "preparation changed repository state")
        if conflict:
            require(not first.exists(), "conflicted preparation exposed an artifact")
            require(len(receipt["conflicts"]) == 1, "unexpected conflict count")
            item = receipt["conflicts"][0]
            require(item["path_hex"] == b"dir/text".hex() and item["kind"] == "Content", "wrong conflict evidence")
            print(json.dumps({"type": "merge_preparation_smoke", "format": algorithm, "case": "conflict", "result": "passed"}))
            return
        data = first.read_bytes()
        candidate, objects = inspect_bundle(data, algorithm, history["target"], history["source"])
        require(candidate == receipt["candidate_commit"], "receipt candidate is not the native pack identity")
        require(receipt["object_count"] == len(objects) and receipt["bundle_bytes"] == len(data), "artifact count mismatch")
        text = b"ONE\ntwo\nthree\nfour\nFIVE\n"
        blob = oid(algorithm, "blob", text)
        subtree_bytes = tree([(b"text", 0o100755, blob)])
        subtree = oid(algorithm, "tree", subtree_bytes)
        root_bytes = tree([(b"dir", 0o40000, subtree), (b"keep", 0o100644, history["kept"])])
        expected_root = oid(algorithm, "tree", root_bytes)
        commit_bytes = commit(expected_root, [history["target"], history["source"]], b"prepared merge\n")
        expected_candidate = oid(algorithm, "commit", commit_bytes)
        require(candidate == expected_candidate and receipt["root_tree"] == expected_root, "incorrect merged tree/parents/metadata")
        require(objects == {blob: ("blob", text), subtree: ("tree", subtree_bytes),
                            expected_root: ("tree", root_bytes), candidate: ("commit", commit_bytes)},
                "candidate objects differ from independent exact result")
        require(history["kept"] not in objects, "unchanged sibling was unnecessarily copied")
        repeat = root / "repeat.bundle"
        again = json.loads(invoke(binary, prep_args(node, repeat, algorithm)).stdout)
        require(repeat.read_bytes() == data and again["candidate_commit"] == candidate, "nondeterministic candidate")
        invoke(binary, prep_args(node, first, algorithm), success=False)
        require(first.read_bytes() == data, "existing artifact was replaced")
        competitor = root / "competitor.bundle"
        rival = json.loads(invoke(binary, prep_args(node, competitor, algorithm, b"different reviewed merge\n")).stdout)
        require(rival["candidate_commit"] != candidate, "message not bound into candidate identity")
        args = apply_args(node, first, receipt, "prepared-review", 1)
        accepted = json.loads(invoke(binary, args).stdout)
        require(accepted["outcome"] == "committed" and accepted["published_to_repository"] is True, "merge did not commit")
        require(accepted["candidate_commit"] == candidate and accepted["node_closed"] is True, "publication binding")
        after = current_state(binary, node)
        require(after[2] == before[2] + 1 and candidate.encode() in after[0], "coupled publication generation/ref mismatch")
        require(json.loads(invoke(binary, args).stdout) == accepted, "retry changed terminal result")
        require(current_state(binary, node) == after, "retry advanced authority")
        stale = json.loads(invoke(binary, apply_args(node, competitor, rival, "prepared-rival", 2), success=False).stdout)
        require(stale["outcome"] == "refused" and stale["refusal_code"] == "TargetRefMoved", "stale candidate was not refused")
        refused = current_state(binary, node)
        require(refused[0] == after[0] and refused[2] == after[2] + 1, "stale refusal changed source state")
        noop_path = root / "noop.bundle"
        noop = json.loads(invoke(binary, prep_args(node, noop_path, algorithm)).stdout)
        check_receipt(noop, history, "already_up_to_date")
        require(not noop_path.exists() and noop["expected_target"] == candidate, "no-op created another merge")
        require(current_state(binary, node) == refused, "no-op advanced authority")
        print(json.dumps({"type": "merge_preparation_smoke", "format": algorithm,
                          "case": "prepare_apply_retry", "result": "passed", "candidate": candidate}))


BUILTIN = "builtin-attributes-v1"
ATTRIBUTE_CASES = [
    (rule, "disjoint", None) for rule in (
        "", "* text=auto", "* text=auto eol=lf", "*.sh text eol=lf", "*.png binary",
        "*.lock linguist-generated=true", "docs export-ignore", "*.rs diff=rust",
        "*.psd filter=lfs diff=lfs merge=lfs -text")
] + [
    ("f.txt merge=union", "disjoint", "AttributesRequireDriver"),
    ("* text=auto", "changed", "AttributesRequireDriver"),
    ("f.txt binary", "disjoint", "Binary"),
    ("* text=auto", "overlap", "Content"),
    ("* text=auto", "add", "Content"),
    ("* text=auto", "delete", "ModifyDelete"),
    ("* text=auto", "mode", "Mode"),
]


def expected_attribute_result(algorithm, history, rule, edit, resolved):
    """Reconstruct the tree and candidate without reading the product receipt."""
    middle = b"".join(f"line {n}\n".encode() for n in range(2, 40))
    body = b"target\n" + middle + (b"line 40\n" if resolved else b"source\n")
    entries = [(b"keep", 0o100644, history["kept"]),
               (b"source", 0o100644, oid(algorithm, "blob", b"source\n")),
               (b"f.txt", 0o100755 if edit == "mode" else 0o100644, oid(algorithm, "blob", body))]
    if rule:
        entries.append((b".gitattributes", 0o100644, oid(algorithm, "blob", rule.encode())))
    root = oid(algorithm, "tree", tree(entries))
    return root, oid(algorithm, "commit", commit(root, [history["target"], history["source"]], b"prepared merge\n"))


def executable(path):
    binary = path.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), "fg must be an executable file")
    sha = hashlib.sha256()
    with binary.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
    return binary, sha.hexdigest()


def replay_args(operation, node, path, history, target):
    # path-v1 names the operation grammar. Leave --merge-profile absent so
    # each independent command has to select the default tree comparison.
    rebase = operation == "rebase"
    args = [operation, "prepare", node, TENANT, REPOSITORY, SOURCE if rebase else TARGET, path,
            "--trusted-local", "--profile", "path-v1", "--timestamp", "1", "--expected-source", history["source"]]
    if rebase:
        return args + ["--onto-ref", TARGET, "--expected-onto", target, "--upstream", history["base"],
                       "--committer", IDENTITY]
    return args + ["--source-ref", SOURCE, "--expected-target", target, "--commit", history["source"],
                   "--author", IDENTITY, "--message", "source\n"]


def attribute_steps(current, algorithm, log, revision, inputs):
    def step(name, arguments, expected, *, budget=None, engine=current):
        binary, digest = engine
        # Use only controlled labels and product outcome enums in the log.
        # Never include the command, raw output or repository coordinates.
        started = time.monotonic_ns()
        actual, code = "no_result", None
        try:
            completed = subprocess.run([str(binary), *map(str, arguments)], capture_output=True, timeout=180)
            code = completed.returncode
            if completed.stderr:
                print(completed.stderr.decode(errors="replace").replace(REPOSITORY, "[repository]"),
                      end="", file=__import__("sys").stderr)
            if budget is not None:
                diagnostic = f"merge limit exceeded: {budget} limit reached; merge locally and push\n".encode()
                actual = f"budget: {budget}" if diagnostic in completed.stderr else "unexpected_diagnostic"
                require(not completed.stdout, "budget refusal produced a receipt")
                result = None
            elif expected == "exit_zero":
                actual = "exit_zero" if code == 0 else "exit_nonzero"
                result = None
            else:
                require(bool(completed.stdout), f"{name} returned no receipt (exit {code})")
                result = json.loads(completed.stdout)
                value = result["outcome"]
                actual = value if value in ("committed", "refused", "prepared", "conflicted") else "unknown"
            expected_code = 2 if budget is not None or expected == "conflicted" else 0
            require(code == expected_code and actual == expected, f"{name} unexpected exit or result")
            return result
        finally:
            log.write(json.dumps(dict(sha=revision, fg_sha256=digest, object_format=algorithm,
                step=name, input=inputs, expected=expected,
                actual=actual, exit_code=code, elapsed_ms=(time.monotonic_ns() - started) // 1_000_000)) + "\n")
            log.flush()
    return step


def attribute_limit_cases(current, algorithm, log, revision):
    for name, reason, maximum, exact, excess in attribute_limits():
        for over, layers in enumerate((exact, excess)):
            inputs = dict(limit=name, maximum=maximum, observed=maximum + over)
            step = attribute_steps(current, algorithm, log, revision, inputs)
            with tempfile.TemporaryDirectory(prefix="fg-attribute-limits-") as tmp:
                root = Path(tmp)
                source, node, bundle = root / "source", root / "node", root / "candidate.bundle"
                history = fixture(source, algorithm, layers=layers)
                step("init", ["init", node, TENANT, REPOSITORY, algorithm], "exit_zero")
                step("import", ["import", node, TENANT, REPOSITORY, PRINCIPAL, "attrs-import", source], "exit_zero")
                result = step("prepare-limit", prep_args(node, bundle, algorithm, profile=None),
                              f"budget: {reason}" if over else "prepared", budget=reason if over else None)
                if over:
                    require(not bundle.exists(), f"{name} refusal left a bundle")
                    continue
                # Derive every expected tree from the merged bytes without
                # placing any of those objects in the imported repository.
                expected = limit_tree(lambda kind, body: oid(algorithm, kind, body), layers, b"A\nb\nC\n")
                parents = [history["target"], history["source"]]
                candidate = oid(algorithm, "commit", commit(expected, parents, b"prepared merge\n"))
                actual, _ = inspect_bundle(bundle.read_bytes(), algorithm, *parents)
                require(result["profile"] == BUILTIN and not result["published_to_repository"]
                        and result["root_tree"] == expected and result["candidate_commit"] == candidate == actual,
                        f"{name} changed the merge at the inclusive bound")


def attribute_case(current, algorithm, case, log, revision, previous=None):
    rule, edit, kind = case
    with tempfile.TemporaryDirectory(prefix="fg-attributes-") as tmp:
        root = Path(tmp)
        source, node = root / "source", root / "node"
        history = fixture(source, algorithm, case=(rule, edit))
        step = attribute_steps(current, algorithm, log, revision, {"attributes": rule, "edit": edit})

        # In the upgrade control the first binary owns the entire store until
        # its bundle has been written. Never reopen an upgraded node with it.
        initial = previous if previous and not rule else current
        step("init", ["init", node, TENANT, REPOSITORY, algorithm], "exit_zero", engine=initial)
        step("import", ["import", node, TENANT, REPOSITORY, PRINCIPAL, "attrs-import", source], "exit_zero", engine=initial)
        bundle = root / "default.bundle"

        def command(path, profile=None):
            return prep_args(node, path, algorithm, profile=profile)

        if previous and not rule:
            original = root / "pre-upgrade.bundle"
            retained = step("prepare-before-upgrade", command(original, "path-v1"), "prepared", engine=previous)
            require(retained["profile"] == "path-v1" and not retained["published_to_repository"], "legacy preparation")
            retained_bytes = original.read_bytes()
        expected = "conflicted" if kind else "prepared"
        result = step("prepare-default", command(bundle), expected)
        explicit = root / "explicit.bundle"
        repeated = step("prepare-explicit", command(explicit, BUILTIN), expected)
        if not kind:
            require(result.pop("bundle_path") == str(bundle) and repeated.pop("bundle_path") == str(explicit),
                    "wrong bundle destination")
        require(result["profile"] == BUILTIN and result == repeated, "default and explicit receipts differ")
        require(result["merge_base"] == history["base"] and not result["published_to_repository"], "base or publication")
        if kind:
            require(not bundle.exists() and not explicit.exists(), "stopped preparation emitted a bundle")
            row, = result["conflicts"]
            require(row["path_hex"] == b"f.txt".hex() and row["kind"] == kind, "wrong stopped path or kind")
            if kind == "AttributesRequireDriver":
                note = row["attribute_message"]
                detail = "changed" if edit == "changed" else "line 1 selects unsupported merge=union"
                require("f.txt" in note and ".gitattributes" in note and detail in note, "missing driver evidence")
                return
            args = command(bundle)
            args[1] = "resolve"
            args.extend(["--expected-target", history["target"], "--expected-source", history["source"],
                         "--merge-base", history["base"], "--ours", "f.txt"])
            result = step("resolve", args, "prepared")
            require(result["merge_profile"] == BUILTIN and result["resolutions"][0]["choice"] == "Ours", "wrong choice")
        else:
            require(bundle.read_bytes() == explicit.read_bytes(), "profile changed bundle bytes")
            legacy = root / "legacy.bundle"
            old = step("prepare-path", command(legacy, "path-v1"), "conflicted" if rule else "prepared")
            if rule:
                require(not legacy.exists() and old["conflicts"][0]["kind"] == "AttributesRequireDriver", "legacy drift")
            else:
                require(legacy.read_bytes() == bundle.read_bytes(), "unattributed candidate changed")
                if previous:
                    require(retained_bytes == original.read_bytes() == legacy.read_bytes()
                            and retained["candidate_commit"] == old["candidate_commit"], "legacy upgrade changed candidate")
                    bundle, result = original, retained
                else:
                    bundle, result = legacy, old
        expected_tree, candidate = expected_attribute_result(algorithm, history, rule, edit, bool(kind))
        actual, objects = inspect_bundle(bundle.read_bytes(), algorithm, history["target"], history["source"])
        require(result["root_tree"] == expected_tree and result["candidate_commit"] == candidate == actual
                and candidate in objects, "wrong tree or native commit")

        def replay(operation, parent, tree_id):
            path = root / f"{operation}.bundle"
            row = step(operation, replay_args(operation, node, path, history, parent), "prepared")
            # The source and our explicit replay metadata are byte-identical.
            # Pick and rebase must therefore produce the same one-parent commit.
            expected_id = oid(algorithm, "commit", commit(tree_id, [parent], b"source\n"))
            require(row["merge_profile"] == BUILTIN and row["root_tree"] == tree_id
                    and row["candidate_commit"] == expected_id, f"{operation} comparison changed")
            require(row["published_to_repository"] is False and row["objects_staged"] is False
                    and row["bundle_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest(),
                    f"{operation} artifact or effects")

        exercise_replay = rule == "* text=auto" and edit == "disjoint"
        if exercise_replay:
            replay("cherry-pick", history["target"], expected_tree)
            replay("rebase", history["target"], expected_tree)
        arguments = apply_args(node, bundle, result, "reviewed-attribute-merge", 1)
        accepted = step("apply", arguments, "committed")
        require(accepted["candidate_commit"] == candidate and accepted["published_to_repository"], "wrong publication")
        require(step("retry", arguments, "committed") == accepted, "terminal decision changed")
        if exercise_replay:
            # Undo only the topic patch on the published merge. This must
            # preserve the independent target edit and remove the added file.
            original = history["objects"][history["target"]][1]
            replay("revert", candidate, original.splitlines()[0].split()[1].decode("ascii"))


def self_test():
    for algorithm in ("sha1", "sha256"):
        with tempfile.TemporaryDirectory() as temporary:
            history = fixture(Path(temporary), algorithm)
            payload = commit(oid(algorithm, "tree", b""), [history["target"], history["source"]], b"inspector-only\n")
            candidate = oid(algorithm, "commit", payload)
            prefix = (b"# v2 git bundle\n" if algorithm == "sha1" else b"# v3 git bundle\n@object-format=sha256\n")
            header = prefix + f"-{history['target']} target\n-{history['source']} source\n{candidate} {TARGET}\n\n".encode()
            data = header + synthetic_pack(algorithm, [("commit", payload)])
            require(inspect_bundle(data, algorithm, history["target"], history["source"])[1] == {candidate: ("commit", payload)}, "helper roundtrip")
            for damaged in (data[:-1], data + b"junk", data[:-1] + bytes([data[-1] ^ 1]),
                            data.replace(TARGET.encode(), b"refs/heads/wrong", 1)):
                try:
                    inspect_bundle(damaged, algorithm, history["target"], history["source"])
                except (AssertionError, ValueError, zlib.error):
                    pass
                else:
                    raise AssertionError("damaged bundle accepted")
    print("fixture and inspector self-tests passed; Rust and fg were NOT executed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fg", type=Path, help="path to a real, already-built fg executable")
    parser.add_argument("--self-test", action="store_true", help="test only the independent Python helpers")
    parser.add_argument("--attributes-log", type=Path, help="run the attribute matrix and retain one NDJSON row per fg call")
    parser.add_argument("--previous-fg", type=Path, help="create the original path-v1 bundle with a historical fg")
    parser.add_argument("--revision", help="checkout SHA of the test harness, independent of fg provenance")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if args.fg is None:
        parser.error("--fg is required; missing runtime evidence is not a skipped success")
    current = executable(args.fg)
    binary, digest = current
    if args.previous_fg and not args.attributes_log:
        parser.error("--previous-fg is only valid with --attributes-log")
    if args.attributes_log:
        previous = executable(args.previous_fg) if args.previous_fg else None
        if previous and previous[1] == digest:
            parser.error("upgrade evidence requires two distinct fg binaries")
        if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", args.revision or ""):
            parser.error("--attributes-log requires the exact --revision")
        with args.attributes_log.open("x", encoding="utf-8") as log:
            for algorithm in ("sha1", "sha256"):
                for case in ATTRIBUTE_CASES:
                    attribute_case(current, algorithm, case, log, args.revision, previous)
                attribute_limit_cases(current, algorithm, log, args.revision)
        require(current == executable(args.fg), "fg changed during attribute cases")
        if previous:
            require(previous == executable(args.previous_fg), "previous fg changed during attribute cases")
        return
    print(json.dumps({"type": "binary_under_test", "path": str(binary), "sha256": digest}))
    for algorithm in ("sha1", "sha256"):
        run_format(binary, algorithm)
        run_format(binary, algorithm, conflict=True)


if __name__ == "__main__":
    main()
