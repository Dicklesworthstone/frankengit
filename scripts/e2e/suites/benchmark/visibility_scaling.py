"""Measure externally observed upload visibility cost on private loopback nodes.

Invoked by visibility_scaling.sh after verifying the pinned oracle. All source
and fetched repositories are private, bare, generated test corpora. No user
Git configuration, hooks, remotes, or other protocols participate.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import selectors
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

TENANT = "11" * 16
REPO = "22" * 16
OWNER = "44" * 16
REF = "refs/heads/main"
MERGED_PROFILES = ("merged", "merged-top", "second-parent")
TIMEOUT = 1800


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_selection(entry, label, persist, selected, held, expanded):
    for key in ("elapsed_us", "selected", "held", "expanded_bytes"):
        require(type(entry.get(key)) is int and entry[key] >= 0, f"invalid selection {key}")
    require((entry["selected"], entry["held"], entry["expanded_bytes"]) == (selected, held, expanded),
            "selection disagrees with Git object inventory")
    # The first post-restart client must walk a disk seed. A second
    # independent clone can then use the same proof as a live projection.
    expected = {
        "base-fetch": "tip",
        "fresh-fetch": "walk" if persist else "tip",
        "repeat-fetch": "tip",
        "incremental-fetch": "change",
        "prior-incremental": "change",
        "rollover-incremental": "change",
    }
    require(entry["state"] in ("tip", "change", "walk"), "unexpected selection method")
    if label in expected:
        require(entry["state"] == expected[label], f"unexpected selection path at {label}")


def verify_selection_coverage(fetches, traced, required):
    require(fetches > 0 and (traced == fetches or (not required and traced == 0)),
            "incomplete selection traces")


def executable_digest(path):
    # A whole-file allocation for a debug build can set the inherited
    # child RSS high-water mark before the first Git request.
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def exclude_base_pack(storage, base_digest, incremental_digest):
    """With the private server stopped, keep only the incremental custody."""
    slots = {}
    for slot in storage.glob("received-pack-cache/v1/*/slot-*.rpack"):
        require(slot.resolve() == slot and slot.is_file(), "unexpected cache slot path")
        # Only the small second-parent corpus is eligible. Verify the outer
        # FGRP0001 digest and raw pack independently of the slot name.
        require(134 < slot.stat().st_size <= 8 * 1024 * 1024, "unexpected cache slot size")
        data = slot.read_bytes()
        require(data.startswith(b"FGRP0001") and digest(data[:-32]) == data[-32:].hex(),
                "invalid cache slot")
        length = int.from_bytes(data[62:70], "big")
        require(0 < length <= len(data) - 134, "invalid pack length")
        raw = digest(data[-32-length:-32])
        require(raw == data[70:102].hex() and raw not in slots, "invalid or duplicate cached pack")
        slots[raw] = slot
    require(base_digest != incremental_digest and incremental_digest in slots
            and slots.keys() <= {base_digest, incremental_digest}, "unexpected pre-restart custody")
    if base_digest not in slots:
        return False
    saved = storage.parent / "excluded-base.rpack"
    require(not saved.exists() and not saved.is_symlink(), "already excluded a base pack")
    slots[base_digest].rename(saved)
    return True


def projection(storage):
    paths = list((storage / "derived-index-generations").glob("*.fguv1"))
    require(len(paths) <= 1, "multiple projections for one incarnation")
    if not paths:
        return {}
    stat = paths[0].stat()
    return {"bytes": stat.st_size, "inode": stat.st_ino, "modified_ns": stat.st_mtime_ns}


class Campaign:
    def __init__(self, fg, revision, prefix, work, profile, advance, layout="shared"):
        require(layout in ("shared", "grouped", "alternating", "distinct"),
                "expected shared, grouped, alternating or distinct blob layout")
        self.fg = Path(fg).resolve(strict=True)
        self.git = Path(prefix).resolve(strict=True) / "bin/git"
        self.work = Path(work).resolve(strict=True)
        self.env = {
            "HOME": str(self.work), "PATH": "/usr/bin:/bin", "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "git",
            "GIT_EXEC_PATH": str(self.git.parents[1] / "libexec/git-core"),
        }
        require(advance in ("1", "8"), "unsupported advance")
        strict = os.environ.get("VISIBILITY_REQUIRE_SELECTION", "0")
        require(strict in ("0", "1"), "expected VISIBILITY_REQUIRE_SELECTION=0 or 1")
        cold = os.environ.get("VISIBILITY_COLD_BASE", "ordinary")
        require(cold == "ordinary" or (cold == "absent" and profile == "second-parent"),
                "absent base custody requires the second-parent profile")
        self.info = dict(profile=profile, advance=int(advance), layout=layout, fg_source=revision,
                         cold_base=cold,
                         require_selection=strict == "1",
                         fg_sha256=executable_digest(self.fg), git_sha256=executable_digest(self.git))
        self.out = (self.work / "observations.ndjson").open("x", encoding="utf-8")
        self.step = "client"
        self.checkpoint_mismatches = 0
        self.fetches = 0
        self.selections = 0
        require(self.run(self.git, "--version") == b"git version 2.54.0\n", "unexpected Git version")

    def record(self, event, **fields):
        print(json.dumps(dict(self.info, event=event, **fields), sort_keys=True),
              file=self.out, flush=True)

    def run(self, *args, data=None, trace=None):
        result = subprocess.run(args, input=data, stdout=subprocess.PIPE, cwd=self.work,
                                env={**self.env, **(trace or {})}, timeout=TIMEOUT)
        if result.returncode:
            # fsck reports missing objects on stdout. Keep the actual finding
            # when the private reproduction directory is retired.
            detail = {}
            if "fsck" in args:
                detail["fsck"] = result.stdout[:4096].decode(errors="replace").replace(str(self.work), "<work>")
            self.record("command-failed", stage=self.step, tool=Path(args[0]).name,
                        exit=result.returncode, stdout_sha256=digest(result.stdout), **detail)
            raise RuntimeError(f"{Path(args[0]).name} exited {result.returncode} during {self.step}")
        return result.stdout

    def client(self, repo, *args, data=None, trace=None):
        return self.run(self.git, "-C", repo, *args, data=data, trace=trace)

    def init(self, where, fmt):
        self.run(self.git, "init", "--quiet", "--bare", "--template=", "-b", "main", "--object-format=" + fmt, where)

    def corpus(self, source, fmt, width, depth):
        self.init(source, fmt)
        # Retain the original shared corpus byte for byte. Grouped and
        # alternating use the same two blobs equally often. Only the map
        # from fixed-width filenames to object IDs differs.
        layout = self.info["layout"]
        blobs = {"shared": 1, "grouped": 2, "alternating": 2, "distinct": width}[layout]
        stream = bytearray()
        for mark in range(1, blobs + 1):
            value = "x" if mark == 1 else f"x{mark}"
            stream.extend(f"blob\nmark :{mark}\ndata {len(value)}\n{value}\n".encode())
        # Some campaigns stop at the first advance. The checkpoint case also
        # crosses a cumulative replay boundary after a cold restart.
        checkpoint = self.info["profile"] == "checkpoint"
        merge = self.info["profile"] == "second-parent"
        changes = 16 if checkpoint else self.info["advance"]
        fork, side = blobs + 1, blobs + 2
        for step in range(depth + changes):
            marker = str(step)
            stamp = f"committer Test <fixture@example.invalid> {1700000000+step} +0000\n"
            last_step = step == depth + changes - 1
            if merge and last_step:
                # Fork before the base, even for a single main-line advance.
                # Keep the side history reachable only via the second parent.
                stream.extend((f"commit refs/heads/side\nmark :{side}\n{stamp}data 1\ns\nfrom :{fork}\n"
                               "M 100644 inline marker\ndata 4\nside\n\n").encode())
            stream.extend(f"commit {REF}\n".encode())
            if merge and step == depth - 2:
                stream.extend(f"mark :{fork}\n".encode())
            stream.extend(f"{stamp}data 1\nm\n".encode())
            if merge and last_step:
                stream.extend(f"merge :{side}\n".encode())
            stream.extend(f"M 100644 inline marker\ndata {len(marker)}\n{marker}\n".encode())
            if not step:
                for i in range(width):
                    mark = (i // (width // 2) if layout == "grouped" else i % blobs) + 1
                    stream.extend(f"M 100644 :{mark} file-{i:05}\n".encode())
            stream.extend(b"\n")
        if merge:
            stream.extend(b"reset refs/heads/side\n\n")
        stream.extend(b"done\n")
        self.info.update(input_sha256=digest(stream))
        self.client(source, "fast-import", "--quiet", "--done", data=bytes(stream))
        last = self.client(source, "rev-parse", REF).strip().decode()
        base = self.client(source, "rev-parse", f"{REF}~{changes}").strip().decode()
        tip = last
        if merge:
            _, first, second = self.client(source, "rev-list", "--parents", "-1", tip).decode().split()
            fork_point = self.client(source, "merge-base", first, second)
            require(fork_point == self.client(source, "rev-parse", base + "^"), "side did not diverge")
            unique = self.client(source, "rev-list", "--objects", second, "^" + first).splitlines()
            require(len(unique) == 3 and self.client(source, "show", second + ":marker") == b"side",
                    "expected a unique second-parent commit, tree and marker blob")
            require(self.client(source, "for-each-ref", "--format=%(refname)") == (REF + "\n").encode(),
                    "a side ref would leak the side history into the base import")
            self.info.update(second_parent=second)
        if checkpoint:
            self.info.update(rollover=last, prior=self.client(source, "rev-parse", REF + "^").strip().decode())
            tip = self.client(source, "rev-parse", f"{REF}~{changes-self.info['advance']}").strip().decode()
        # Count real distinct trees, including every edge in each tree.
        trees = self.client(source, "log", "--format=%T", base).splitlines()
        require(len(set(trees)) == len(trees) == depth, "unexpected source depth")
        entries = self.client(source, "ls-tree", "-z", base).split(b"\0")
        require(len(entries) == width + 2 and entries[-1] == b"" and entries[-2].endswith(b"\tmarker"),
                "unexpected tree width or marker")
        ids = []
        for index, entry in enumerate(entries[:-2]):
            meta, name = entry.split(b"\t")
            require(name == f"file-{index:05}".encode() and meta.startswith(b"100644 blob "),
                    "unexpected file name or mode")
            ids.append(meta.split()[2])
        adjacent = sum(a == b for a, b in zip(ids, ids[1:]))
        require(len(set(ids)) == blobs and entries[-2].split()[2] not in ids,
                "unexpected distinct blob count")
        if blobs == 2:
            require(ids.count(ids[0]) == width // 2, "unbalanced two-blob corpus")
        require(adjacent == (0 if layout == "alternating" else width - blobs),
                "unexpected adjacent references")
        self.info.update(fixed_blobs=blobs, adjacent_per_tree=adjacent)
        require(self.client(source, "diff", "--name-only", base, tip) == b"marker\n",
                "advance must change exactly one file")
        self.client(source, "update-ref", REF, base, last)
        self.info.update(base=base, tip=tip, base_tree_edges=depth * (width + 1))
        return base, tip

    def inventory(self, repo, start):
        rows = self.client(repo, "rev-list", "--objects", start).splitlines()
        return digest(b"\n".join(sorted(rows))), len(rows)

    def collect_timings(self, stage):
        # One request at a time and no warmup. Each read consumes the new
        # lines only. Always replay server diagnostics, even for old binaries.
        selection = None
        for line in self.diagnostics:
            sys.stderr.buffer.write(line)
            if not line.startswith(b'{"type":"upload_visibility_'):
                continue
            entry = json.loads(line)
            if entry["type"] == "upload_visibility_reads":
                keys = ("elapsed_us", "body_reads", "blob_headers")
                # Earlier instrumented servers lack both split read times.
                if "walk_us" in entry or "load_us" in entry:
                    keys += ("load_us", "walk_us")
                states = ("complete", "refused", "session_deadline", "database_deadline")
            elif entry["type"] == "upload_visibility_write":
                keys = ("index_us", "encode_us", "encoded_bytes", "file_sync_us", "total_us")
                states = ("replaced", "stopped", "failed")
            elif entry["type"] == "upload_visibility_selection":
                require(selection is None and (stage.endswith("-fetch") or stage.endswith("-incremental")),
                        "duplicate or misplaced pack selection")
                selection = entry
                keys = ("elapsed_us", "selected", "held", "expanded_bytes")
                states = ("walk", "tip", "change")
            else:
                continue
            require(entry["state"] in states, "unexpected visibility event")
            fields = {key: entry[key] for key in keys}
            require(all(type(v) is int and v >= 0 for v in fields.values()), "invalid timing")
            if "walk_us" in fields:
                require(fields["load_us"] + fields["walk_us"] <= fields["elapsed_us"],
                        "graph phases exceed elapsed time")
            if "index_us" in fields:
                require(fields["index_us"] + fields["encode_us"] + fields["file_sync_us"]
                        <= fields["total_us"], "write phases exceed total time")
            self.record(entry["type"], stage=stage, state=entry["state"], **fields)
        return selection

    @contextmanager
    def server_log(self, path):
        # Separate descriptors keep the reader from changing the child's
        # offset. A full pipe must never stall a timed operation.
        with path.open("xb") as sink, path.open("rb") as self.diagnostics:
            try:
                yield sink
            finally:
                self.collect_timings("drain")

    @contextmanager
    def server(self, storage, persist, phase):
        stop = storage.parent / (phase + ".stop")
        flags = ["--continuous", "--stop-file", str(stop), "--receive-principal", OWNER,
                 "--max-in-flight", "1", "--no-upload-visibility-warmup",
                 "--upload-max-graph-edges", "33554432", "--pack-max-expanded-mib", "2048"]
        if not persist:
            flags.append("--no-persistent-upload-visibility")
        command = [self.fg, "serve", storage, TENANT, REPO, "127.0.0.1:0", *flags]
        start = time.monotonic_ns()
        env = {**self.env, "FGIT_TRACE_UPLOAD_VISIBILITY": "1"}
        with self.server_log(storage.parent / (phase + ".stderr")) as log, \
                subprocess.Popen(command, cwd=self.work, env=env, stdout=subprocess.PIPE, stderr=log) as proc:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    require(selector.select(90), "daemon readiness expired")
                ready = json.loads(proc.stdout.readline())
                require(ready["type"] == "git_daemon_listening" and ready["receive_enabled"]
                        and ready["address"].split(":")[0] == "127.0.0.1", "bad loopback readiness")
                self.record("listening", phase=phase, elapsed_ns=time.monotonic_ns()-start)
                yield "git://" + ready["address"] + "/" + REPO + ".git"
            finally:
                drain_start = time.monotonic_ns()
                stop.touch(exist_ok=False)
                try:
                    output = proc.communicate(timeout=90)[0]
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
                    self.record("drain-timeout", phase=phase)
                    raise
                require(proc.returncode == 0, "server failure")
                terminal, summary = output.decode().splitlines()
                receipt = json.loads(terminal)
                require(receipt["type"] == "git_daemon_drained", "missing terminal receipt")
                require(f"accepted={receipt['accepted']}, completed={receipt['completed_transports']}, "
                        f"refused={receipt['refused_transports']}," in summary, "inconsistent drain summary")
                self.record("drain", phase=phase, elapsed_ns=time.monotonic_ns()-drain_start,
                            accepted=receipt["accepted"],
                            completed=receipt["completed_transports"], refused=receipt["refused_transports"])
                require(receipt["accepted"] == receipt["completed_transports"] > 0 and
                        receipt["refused_transports"] == 0, "incomplete drain")

    def prepare(self, storage, source, base, fmt, depth):
        # A single import could carry the whole graph since frankengit-p95tk.
        # The batches stay, so that results remain comparable with older ones.
        self.step = "import"
        self.run(self.fg, "init", storage, TENANT, REPO, fmt)
        first = min(depth, 800)
        initial = self.client(source, "rev-parse", f"{base}~{depth-first}").strip().decode()
        self.client(source, "update-ref", REF, initial, base)
        try:
            self.run(self.fg, "import", storage, TENANT, REPO, OWNER, "visibility-base", source)
        finally:
            self.client(source, "update-ref", REF, base, initial)
        if first < depth:
            self.step = "advance-base"
            with self.server(storage, False, "setup") as target:
                for offset in range(first, depth, 800):
                    end = min(offset+800, depth)
                    head = self.client(source, "rev-parse", f"{base}~{depth-end}").strip().decode()
                    self.client(source, "push", "--quiet", "--no-thin", target, f"{head}:{REF}")
                    self.record("seed-push", through=end, tip_oid=head)
        require(not projection(storage), "preparation warmed the on-disk projection")

    def series(self, root, source, base, tip, fmt, case, controls):
        self.info.update(control=case)
        persist = case != "disabled"
        folder = root / case
        folder.mkdir()
        storage = folder / "storage"
        self.prepare(storage, source, base, fmt, self.info["depth"])
        mirror = folder / "mirror"
        self.init(mirror, fmt)
        checkpoint = self.info["profile"] == "checkpoint"
        branch_tip = self.info.get("second_parent", base)

        def expect_file(label, previous, replace):
            if not persist:
                return
            actual = projection(storage)
            require(actual.get("bytes", 0) > 0, "missing checkpoint")
            changed = previous != actual
            self.record("checkpoint", stage=label, expected_replacement=replace, replaced=changed)
            # Retain every discrepancy and finish the independent inventory
            # and reversal controls before failing the campaign.
            if changed != replace:
                self.checkpoint_mismatches += 1

        selection = None

        def measured(label, repo, *args, trace=None):
            nonlocal selection
            self.step = label
            before = projection(storage)
            start = time.monotonic_ns()
            try:
                result = self.client(repo, *args, trace=trace)
            finally:
                elapsed = time.monotonic_ns() - start
                selection = self.collect_timings(label)
            after = projection(storage)
            self.record("request", stage=label, elapsed_ns=elapsed,
                        projection_bytes=after.get("bytes", 0), file_replaced=after != before,
                        output_sha256=digest(result))
            if not persist:
                require(not after, "disabled persistence created a projection")
            return result

        def refs(label, target, expected, merged=None):
            actual = measured(label, source, "ls-remote", "--refs", target)
            advertised = f"{expected}\t{REF}\n"
            if merged:
                advertised += f"{branch_tip}\t{merged}\n"
            require(actual == advertised.encode(), "advertisement differs from Git")
            if persist:
                require(projection(storage).get("bytes", 0) > 0, "projection absent")

        def fetch(label, target, client, expected, *, held=None):
            if held is not None:
                require(self.client(client, "rev-parse", REF).strip().decode() == held,
                        "client did not retain the expected previous tip")
            pack = folder / (label + ".pack")
            packets = folder / (label + ".packets")
            trace = {"GIT_TRACE_PACKET": str(packets), "GIT_TRACE_PACKFILE": str(pack)}
            # Keep Git's real client maintenance inside this sample. A detached
            # repack can unlink loose objects during the subsequent strict fsck.
            measured(label, client, "-c", "protocol.version=2", "-c", "maintenance.autoDetach=false",
                     "fetch", "--quiet",
                     "--no-tags", target, f"{REF}:{REF}", trace=trace)
            require(self.client(client, "rev-parse", REF).strip().decode() == expected, "tip mismatch")
            # Keep only the synthetic negotiation, excluding timestamps, port
            # numbers, progress and sideband packets from the ordered oracle.
            negotiation = re.findall(
                rb"packet:\s+fetch([<>] (?:want |have |ACK |NAK|done\b|ready\b)[^\n]*)",
                packets.read_bytes())
            wants = [row.split()[2] for row in negotiation if row.startswith(b"> want ")]
            require(wants == [expected.encode()], "missing or unexpected fetch wants")
            haves = [row.split()[2] for row in negotiation if row.startswith(b"> have ")]
            if held is not None:
                require(held.encode() in haves, "previous client tip missing from negotiation")
            else:
                require(not haves, "fresh client advertised unexpected history")
            with pack.open("rb") as stream:
                header = stream.read(12)
                require(len(header) == 12 and header[:4] == b"PACK", "missing raw pack")
                sent = int.from_bytes(header[8:], "big")
                stream.seek(0)
                pack_digest = hashlib.file_digest(stream, "sha256").hexdigest()
            excluded = ["^" + held] if held is not None else []
            missing = self.client(source, "rev-list", "--objects", "--no-object-names", expected, *excluded)
            needed = len(missing.splitlines())
            sizes = self.client(source, "cat-file", "--batch-check=%(objectsize)", data=missing).splitlines()
            require(len(sizes) == needed and all(size.isdigit() for size in sizes), "bad Git object sizes")
            expanded = sum(map(int, sizes))
            require(sent >= needed, "fewer pack entries than missing objects")
            order = digest(b"\n".join(negotiation))
            self.record("wire", stage=label, pack_bytes=pack.stat().st_size, sent=sent, expanded_bytes=expanded,
                        pack_sha256=pack_digest, needed=needed, redundant=sent-needed, negotiation_sha256=order,
                        negotiation_packets=len(negotiation), held_tip=held, requested_tip=expected)
            require(sent == needed, "redundant pack entries for this exact history")
            wire = (order, sent, pack_digest)
            require(controls.setdefault(label, wire) == wire,
                    "negotiation, pack count or pack bytes changed across controls")
            inventory = self.inventory(client, REF)
            require(inventory == self.inventory(source, expected), "object/name inventory mismatch")
            self.fetches += 1
            if selection is not None:
                verify_selection(selection, label, persist, needed, inventory[1]-needed, expanded)
                self.selections += 1
            # Do not accept an identical reachable set with extra unreachable objects.
            count = len(self.client(client, "cat-file", "--batch-all-objects",
                                    "--batch-check=%(objectname)").splitlines())
            require(count == inventory[1], "extra downloaded objects")
            self.client(client, "fsck", "--strict", "--no-dangling")
            self.record("verified", stage=label, objects=count, objects_and_names_sha256=inventory[0])
            return wire

        with self.server(storage, persist, "initial") as target:
            refs("cold", target, base)
            initial = projection(storage)
            refs("hot", target, base)
            base_wire = fetch("base-fetch", target, mirror, base)
            measured("push", source, "push", "--quiet", target, f"{tip}:{REF}")
            refs("after-push", target, tip)
            incremental_wire = fetch("incremental-fetch", target, mirror, tip, held=base)
            # For the fixed corpus the two larger full rungs and the
            # checkpoint rung qualify for either advance. Small histories
            # still replace immediately. Check both sides on disk.
            base_edges = self.info["base_tree_edges"] + 2 * self.info["depth"] - 1
            reuse = base_edges >= 65_536
            expect_file("after-push", initial, not reuse)
            after_push = projection(storage)
        if self.info["cold_base"] == "absent":
            self.step = "exclude-base"
            moved = exclude_base_pack(storage, base_wire[2], incremental_wire[2])
            self.record("base-excluded", moved=moved, base_sha256=base_wire[2],
                        incremental_sha256=incremental_wire[2])
        with self.server(storage, persist, "restart") as target:
            refs("restart", target, tip)
            fresh = folder / "fresh"
            self.init(fresh, fmt)
            tip_wire = fetch("fresh-fetch", target, fresh, tip)
            expect_file("restart", initial if reuse else after_push, False)
            if self.info["profile"] in MERGED_PROFILES:
                # The branch tip is already an ancestor. Adding and then
                # removing its branch changes the advertisement twice but
                # never changes the set of reachable objects.
                merged = "refs/heads/merged"
                measured("create-merged", source, "push", "--quiet", f"--force-with-lease={merged}:",
                         target, f"{branch_tip}:{merged}")
                refs("both-branches", target, tip, merged)
                expect_file("both-branches", initial, False)
                measured("delete-merged", source, "push", "--quiet", f"--force-with-lease={merged}:{branch_tip}",
                         target, f":{merged}")
                refs("merged-removed", target, tip)
                expect_file("merged-removed", initial, False)
                after_delete = projection(storage)
                client = folder / "after-delete"
                self.init(client, fmt)
                require(fetch("merged-fetch", target, client, tip) == tip_wire,
                        "dropping a merged branch changed negotiation or pack bytes")
            if checkpoint:
                second = folder / "second"
                self.init(second, fmt)
                require(fetch("repeat-fetch", target, second, tip) == tip_wire,
                        "repeated fresh fetch changed negotiation or pack bytes")
                # 256 trees of width 257 and 511 commit edges give 66,303
                # edges. Each new tree + commit adds 259. Fifteen commits
                # fit the 4,143 edge allowance, sixteen exceed it by one.
                previous = projection(storage)
                for stage, expected, replace in [
                    ("prior", self.info["prior"], False),
                    ("rollover", self.info["rollover"], True),
                    ("rewind", base, True),
                ]:
                    measured(stage + "-push", source, "push", "--quiet",
                             f"--force-with-lease={REF}:{tip}", target, f"{expected}:{REF}")
                    refs(stage, target, expected)
                    client = folder / stage
                    self.init(client, fmt)
                    fetch(stage + "-fetch", target, client, expected)
                    # Continue the original client's negotiation across the
                    # restart and both sides of the checkpoint boundary.
                    # A rewind has no missing objects for this client.
                    if stage != "rewind":
                        fetch(stage + "-incremental", target, mirror, expected, held=tip)
                    expect_file(stage, previous, replace)
                    tip, previous = expected, projection(storage)
        if self.info["profile"] in MERGED_PROFILES:
            with self.server(storage, persist, "after-delete") as target:
                refs("restart-removed", target, tip)
                expect_file("restart-removed", after_delete, False)
                client = folder / "after-restart"
                self.init(client, fmt)
                require(fetch("restart-removed-fetch", target, client, tip) == tip_wire,
                        "restart after branch removal changed the fetch")
                # Dropping the last path to tip must instead prune it.
                measured("rewind-push", source, "push", "--quiet", f"--force-with-lease={REF}:{tip}",
                         target, f"{base}:{REF}")
                refs("rewind", target, base)
                expect_file("rewind", after_delete, True)
                client = folder / "after-rewind"
                self.init(client, fmt)
                require(fetch("rewind-fetch", target, client, base) == base_wire,
                        "rewind did not restore the original base fetch")

    def campaign(self):
        profile = self.info["profile"]
        require(profile in ("smoke", "full", "top", "checkpoint", *MERGED_PROFILES),
                "expected smoke, full, top, checkpoint, merged, merged-top or second-parent")
        rungs = [(8, 2), (32, 8)] if profile == "smoke" else [(4096, 8), (4096, 256), (4096, 2500)]
        if profile in ("top", "merged-top"):
            rungs = rungs[-1:]
        if profile in ("checkpoint", "merged", "second-parent"):
            rungs = [(256, 256)]
        self.record("begin", rungs=rungs)
        try:
            for width, depth in rungs:
                for fmt in ["sha1", "sha256"]:
                    self.step = "corpus"
                    self.info.update(format=fmt, depth=depth, width=width, control="build")
                    with tempfile.TemporaryDirectory(dir=self.work) as temp:
                        root = Path(temp)
                        source = root / "source"
                        base, tip = self.corpus(source, fmt, width, depth)
                        controls = {}
                        for case in ("enabled", "disabled", "repeat"):
                            self.series(root, source, base, tip, fmt, case, controls)
                    self.record("rung-complete", private_nodes_removed=True)
            self.step = "checkpoint"
            self.record("checkpoint-summary", mismatches=self.checkpoint_mismatches)
            require(self.checkpoint_mismatches == 0, "checkpoint replacement policy differs")
            self.step = "selection"
            self.record("selection-summary", fetches=self.fetches, traced=self.selections)
            # Older control binaries have no selection diagnostics. Never
            # mistake intermittent or missing evidence for a traced run.
            verify_selection_coverage(self.fetches, self.selections, self.info["require_selection"])
        except Exception as error:
            self.record("failed", stage=self.step, cause=type(error).__name__)
            raise
        self.record("complete", max_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
        self.out.close()


if __name__ == "__main__":
    os.umask(0o077)
    Campaign(*sys.argv[1:]).campaign()
