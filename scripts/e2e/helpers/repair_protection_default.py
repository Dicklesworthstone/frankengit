#!/usr/bin/env python3
"""`fg repair protect` protects what the machine allows, and names what it leaves out (frankengit-default-repair-protection-fkbd4).

One repository holds a file of every size class: 300 bytes, 40 KiB, 178 KiB, 1 MiB, 5 MiB
and 50 MiB. It is protected with the real fg, in SHA-1 and SHA-256, on separately
mounted file systems (tmpfs, mounted by bwrap for this run only). Then the main
store and some of the mounts lose everything, and fg restores them.

  one-disk      no option: repair data inside the store. The two files over
                4.125 MiB are named, exit 5; damaged objects come back.
  one-spare     --repair-store on another file system: the same, and all covered
                objects come back after the store lost them.
  three-mounts  three --domain-store folders: everything is covered; each of the
                three may be lost together with the store.
  six-mounts    six folders: any two may be lost.
  same-mount    two of the folders on one file system: refused by name.
  later-push    a push after the protection does not hold up the repair of the
                rest, and exactly its objects are named as lost.
  conversion    from one set of repair data to pieces, killed at many points:
                the old data stays unchanged and usable, and the new layout is
                recorded only when it is complete. With --old-fg an older
                release writes the old data. This store has no file of 50 MiB,
                because older releases protect nothing beside one.
  large-file    a file of 50 MiB does not stop compact and gc.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

TENANT, REPOSITORY, PRINCIPAL = "11" * 16, "22" * 16, "33" * 16
MOUNTS = 6
MOUNT_BYTES = 192 << 20
KILLS = 12
# unlucky.bin has 45 symbols in six folders. Without the second and third folder 51 are left, but the first 45 of them have no
# solution, so the repair has to take a further one (frankengit-vryi7).
SIZES = {"tiny.txt": 300, "medium.bin": 40 << 10, "unlucky.bin": 182_000, "large.bin": 1 << 20, "over.bin": 5 << 20, "huge.bin": 50 << 20}
UNCOVERED = {SIZES["over.bin"], SIZES["huge.bin"]}


def shown(text: str) -> str:
    return re.sub(r"[0-9a-f]{64}|[0-9a-f]{32}(?![0-9a-f])", "<id>", text.strip())[-700:]


def content(name: str, size: int) -> bytes:
    """Bytes that do not compress, the same in every run."""
    parts = [hashlib.sha512(f"{name} {number}".encode()).digest() for number in range(4096)]
    block = b"".join(parts)
    rounds = [number.to_bytes(4, "little") + block[4:] for number in range(size // len(block) + 1)]
    return b"".join(rounds)[:size]


def fingerprint(folder: Path) -> str:
    total = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        total.update(str(path.relative_to(folder)).encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return total.hexdigest()


def disk_bytes(*folders: Path) -> int:
    return sum(p.stat().st_size for folder in folders for p in folder.rglob("*") if p.is_file())


def empty(folder: Path) -> int:
    """What a failed disk leaves: the folder, without its files."""
    files = [p for p in folder.rglob("*") if p.is_file()] if folder.is_dir() else []
    for path in files:
        path.unlink()
    return len(files)


class Checks:
    """The part that runs with the mounted file systems, for one object format."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args, self.name = args, args.inside
        self.area = args.work / self.name
        self.mounts = [self.area / f"mount-{number}" for number in range(MOUNTS)]
        self.rows: list[dict[str, Any]] = []
        self.good = True

    # -- running and recording ------------------------------------------------

    def fg(self, *words: Any, program: str | None = None) -> tuple[int, dict[str, Any], str, float]:
        begun = time.monotonic()
        done = subprocess.run([program or self.args.fg, *(str(w) for w in words)], capture_output=True, text=True, check=False)
        lines = done.stdout.strip().splitlines()
        answer = json.loads(lines[-1]) if lines and lines[-1].startswith("{") else {}
        return done.returncode, answer, done.stderr, time.monotonic() - begun

    def must(self, *words: Any, program: str | None = None) -> dict[str, Any]:
        code, answer, errors, _ = self.fg(*words, program=program)
        if code:
            raise RuntimeError(f"fg {words[0]} {words[1]}: exit {code}: {shown(errors)}")
        return answer

    def check(self, step: str, given: str, expected: Any, actual: Any, code: int | None = None, took: float = 0.0, **more: Any) -> None:
        held = expected == actual
        self.good &= held
        row = {
            "step": step, "object_format": self.name, "input": given, "expected": expected, "actual": actual, "ok": held,
            "exit_code": code, "elapsed_ms": round(took * 1000), "fg_sha256": self.args.fg_sha256, "git_sha": self.args.git_sha, **more,
        }
        self.rows.append(row)
        print(json.dumps(row), flush=True)

    # -- stores ----------------------------------------------------------------

    def where(self, store: Path) -> list[Any]:
        return [store, TENANT, REPOSITORY, "--trusted-local", "--object-format", self.name]

    def store(self, case: str) -> Path:
        """An own copy of the prepared store, with empty mounts."""
        for mount in self.mounts:
            empty(mount)
        target = self.area / case
        shutil.copytree(self.area / "store", target)
        return target

    def export(self, store: Path, name: str) -> str:
        bundle = self.area / f"{name}.bundle"
        code, _, errors, _ = self.fg(
            "bundle", "export", store, TENANT, REPOSITORY, bundle, "--trusted-local", "--object-format", self.name, "--streaming", "--max-blob-mib", "64",
        )
        return f"exit {code}: {shown(errors)}" if code else hashlib.sha256(bundle.read_bytes()).hexdigest()

    def lose(self, store: Path, keep: set[str] = frozenset()) -> int:
        """The main store loses its objects and their descriptions, except `keep`."""
        lost = 0
        for folder in ("objects", "segments", "manifests"):
            for path in [p for p in (store / folder).rglob("*") if p.is_file()]:
                if not any(oid in f"{path.parent.name}{path.name}" or oid in path.name for oid in keep):
                    path.unlink()
                    lost += 1
        return lost

    def intact(self, store: Path) -> int:
        return self.fg("fsck", *self.where(store), "--max-blob-bytes", 64 << 20)[0]

    def folders(self, count: int) -> list[Any]:
        return [word for mount in self.mounts[:count] for word in ("--domain-store", mount)]

    # -- cases -------------------------------------------------------------------

    def imported(self, store: Path, bundle: str) -> None:
        self.must("init", store, TENANT, REPOSITORY, self.name)
        self.must(
            "bundle", "import", store, TENANT, REPOSITORY, self.area / f"{bundle}.bundle", "--trusted-local", "--object-format", self.name,
            "--principal", PRINCIPAL, "--idempotency-key", bundle, "--file-backed", "--max-blob-mib", 64, "--max-expanded-mib", 256,
        )

    def prepare(self) -> None:
        store = self.area / "store"
        self.imported(store, "main")
        self.original = self.export(store, "original")
        kinds = {}
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            fields = line.split()
            kinds[fields[4]] = fields[fields.index("-") + 1]
        devices = {mount.stat().st_dev for mount in [store, *self.mounts]}
        self.check(
            "mounts", f"the store and {MOUNTS} folders", [MOUNTS + 1, ["tmpfs"] * MOUNTS],
            [len(devices), [kinds.get(str(mount), "none") for mount in self.mounts]],
        )

    def covered_only(self, step: str, given: str, store: Path, options: list[Any], place: Path) -> None:
        """One set of repair data: complete except the two large files, which are named."""
        code, answer, errors, took = self.fg("repair", "protect", *self.where(store), *options)
        left_out = answer.get("not_protected", [])
        raw = answer.get("raw_object_bytes", 0)
        self.check(
            f"{step}-protects-and-names", given,
            [5, False, sorted(UNCOVERED), True, True],
            [code, answer.get("protection_complete"), sorted(row["bytes"] for row in left_out),
             bool(left_out) and all(row["oid"] in errors for row in left_out),
             answer.get("objects_protected", 0) + len(left_out) == answer.get("objects_in_closure")],
            code, took, said_before=shown(errors.splitlines()[0]) if errors else "", raw_object_bytes=raw,
            repair_data_bytes=disk_bytes(place), repair_data_per_mille=answer.get("repair_data_per_mille"),
        )
        accepted, _, _, took = self.fg("repair", "protect", *self.where(store), *options, "--allow-oversized-skip")
        self.check(f"{step}-gap-accepted", f"{given} --allow-oversized-skip", 0, accepted, accepted, took)
        self.lost_and_restored(step, given, store, options, {row["oid"] for row in left_out}, 0)

    def lost_and_restored(
        self, step: str, given: str, store: Path, options: list[Any], keep: set[str], mounts: int, dead: tuple[int, ...] = (), original: str | None = None,
    ) -> None:
        inside = "--repair-store" not in options and "--domain-store" not in options
        if inside:
            # The descriptions of the repair data lie in the same store: this helps
            # against damaged files, not against the loss of the disk.
            victims = [p for p in (store / "objects").rglob("*") if p.is_file() and not any(oid in p.parent.name + p.name or oid in p.name for oid in keep)]
            for path in victims:
                body = bytearray(path.read_bytes())
                body[len(body) // 2] ^= 0x55
                path.chmod(0o600)
                path.write_bytes(body)
            lost = len(victims)
        else:
            lost = self.lose(store, keep)
        gone = [empty(self.mounts[number]) for number in dead]
        damaged = self.intact(store)
        code, answer, errors, took = self.fg("repair", "run", *self.where(store), *options, "--apply")
        self.check(
            f"{step}-restored", f"{given}; lost: {lost} files of the store" + (f" and folders {list(dead)} with {gone} files" if dead else ""),
            [True, 0, 0, original or self.original], [damaged != 0, code, self.intact(store), self.export(store, f"restored-{step}")], code, took,
            objects_repaired=answer.get("objects_repaired"), error=shown(errors) if code else "", mounts=mounts,
        )

    def one_disk(self) -> None:
        store = self.store("one-disk")
        self.covered_only("one-disk", "no option", store, [], store / "maintenance" / "raptorq")

    def one_spare(self) -> None:
        store = self.store("one-spare")
        spare = self.mounts[0]
        self.covered_only("one-spare", "--repair-store on another file system", store, ["--repair-store", spare, "--require-distinct-device"], spare)

    def each_object(self, step: str, count: int, spare: int) -> None:
        """Every object by name and size: all folders hold a piece of it, and enough of them its description.
        The repository has five files, two commits and their two trees."""
        names = [{path.name for path in mount.rglob("*.fg*")} for mount in self.mounts[:count]]
        listed = []
        for line in (self.area / "main.objects").read_text().splitlines():
            size, oid = line.split()
            listed.append({
                "oid": oid, "bytes": int(size), "over_4_125_mib": int(size) in UNCOVERED, "layout": f"{count - spare}+{spare}",
                "folders_with_a_piece": [number for number, there in enumerate(names) if any(name.startswith(f"{oid}.c") for name in there)],
                "folders_with_the_description": [number for number, there in enumerate(names) if f"{oid}.fgcm" in there],
            })
        self.check(
            f"{step}-each-object", f"{len(listed)} objects, a piece in each of {count} folders, a description in at least {spare + 1}", [len(SIZES) + 4, []],
            [len(listed), [row["oid"] for row in listed if len(row["folders_with_a_piece"]) != count or len(row["folders_with_the_description"]) <= spare]],
            objects=listed,
        )

    def pieces(self, step: str, count: int, spare: int, losses: list[tuple[int, ...]]) -> None:
        store = self.store(step)
        options = self.folders(count)
        code, _, errors, took = self.fg("--timeout-secs", "1", "repair", "protect", *self.where(store), *options)
        begun = {path: path.stat().st_ino for mount in self.mounts[:count] for path in mount.rglob("*.fg*")}
        self.check(
            f"{step}-out-of-time", f"fg --timeout-secs 1, {count} folders", [2, True, True],
            [code, "time limit of 1 s" in errors, "fg --timeout-secs 4 repair" in errors], code, took, error=shown(errors), files=len(begun),
        )
        code, answer, errors, took = self.fg("repair", "protect", *self.where(store), *options)
        raw = answer.get("raw_object_bytes", 1)
        stored = disk_bytes(*self.mounts[:count])
        files = [path for mount in self.mounts[:count] for path in mount.rglob("*.fg*")]
        kept = [path for path, inode in begun.items() if path.stat().st_ino == inode]
        self.check(
            f"{step}-goes-on", "the same command without the limit", [len(begun), len(files) - len(begun)],
            [len(kept), answer.get("files_written")], code, took,
        )
        self.check(
            f"{step}-protects-all", f"{count} --domain-store folders",
            [0, True, [], [count - spare, spare], True, answer.get("objects_in_closure")],
            [code, answer.get("protection_complete"), answer.get("not_protected"), [answer.get("stripe_k"), answer.get("stripe_m")],
             answer.get("all_distinct_devices"), answer.get("objects_protected")],
            code, took, said_before=shown(errors.splitlines()[0]) if errors else "", raw_object_bytes=raw, repair_data_bytes=stored,
            repair_data_per_mille=answer.get("repair_data_per_mille"), measured_per_mille=stored * 1000 // raw,
        )
        self.each_object(step, count, spare)
        again, repeated, _, took = self.fg("repair", "protect", *self.where(store), *options)
        self.check(f"{step}-again", "the same command once more", [0, 0], [again, repeated.get("files_written")], again, took)
        for dead in losses:
            self.lost_and_restored(f"{step}-without-{'-'.join(map(str, dead))}", f"{count} folders", store, options, set(), count, dead)
        # One folder more than the layout allows: nothing is claimed.
        self.lose(store)
        for number in range(spare + 1):
            empty(self.mounts[number])
        code, answer, _, took = self.fg("repair", "run", *self.where(store), *options, "--apply")
        self.check(
            f"{step}-one-too-many", f"the store and {spare + 1} of {count} folders lost", [3, 0, True],
            [code, answer.get("objects_repaired"), len(answer.get("not_repaired", [])) == answer.get("objects_checked", -1)], code, took,
        )

    def same_mount(self) -> None:
        store = self.store("same-mount")
        beside = [self.mounts[1] / name for name in ("first", "second")]
        for folder in beside:
            folder.mkdir(mode=0o700)
        options = [*self.folders(1), *(word for folder in beside for word in ("--domain-store", folder))]
        code, _, errors, took = self.fg("repair", "protect", *self.where(store), *options)
        written = sum(disk_bytes(mount) for mount in self.mounts[:2])
        self.check("same-mount-refused", "two of three folders on one file system", [2, True, 0], [code, "device" in errors, written], code, took, error=shown(errors))
        code, _, errors, took = self.fg("repair", "protect", *self.where(store), *self.folders(2))
        self.check("two-folders-refused", "two --domain-store folders", [2, True], [code, "--repair-store" in errors], code, took, error=shown(errors))

    def later_push(self) -> None:
        store = self.store("later-push")
        options = self.folders(3)
        self.must("repair", "protect", *self.where(store), *options)
        self.must(
            "bundle", "import", store, TENANT, REPOSITORY, self.area / "later.bundle", "--trusted-local", "--object-format", self.name,
            "--principal", PRINCIPAL, "--idempotency-key", "later",
        )
        later = sorted((self.area / "later.objects").read_text().split())
        code, answer, errors, took = self.fg("repair", "run", *self.where(store), *options)
        self.check(
            "later-push-healthy", "one commit pushed after the protection, nothing lost", [0, len(later), 0, True],
            [code, answer.get("objects_without_repair_data"), answer.get("repairs_refused"), "run it again" in errors], code, took,
        )
        self.lose(store)
        code, answer, _, took = self.fg("repair", "run", *self.where(store), *options, "--apply")
        self.check(
            "later-push-lost", "the store lost everything", [3, later, answer.get("objects_checked", 0) - len(later)],
            [code, sorted(row["oid"] for row in answer.get("not_repaired", [])), answer.get("objects_repaired")], code, took,
        )

    def conversion(self) -> None:
        for mount in self.mounts:
            empty(mount)
        store = self.area / "conversion"
        self.imported(store, "old")
        original = self.export(store, "old-original")
        old = self.mounts[5]
        writer = self.args.old_fg or self.args.fg
        code, _, errors, _ = self.fg(
            "repair", "protect", *self.where(store), "--repair-store", old, "--profile", "multi-tier", "--allow-oversized-skip", program=writer,
        )
        if code:
            # Releases from before that option exit 0 without it.
            self.must("repair", "protect", *self.where(store), "--repair-store", old, "--profile", "multi-tier", program=writer)
        before = fingerprint(old)
        keep = {line.split()[1] for line in (self.area / "old.objects").read_text().splitlines() if int(line.split()[0]) in UNCOVERED}
        active = next(iter(store.rglob("striped_profile.active")), None)
        words = [self.args.fg, "repair", "protect", *map(str, self.where(store)), *map(str, self.folders(3)), "--migrate-from-unstriped"]
        begun = time.monotonic()
        subprocess.run(words, capture_output=True, check=True)
        whole = time.monotonic() - begun
        marker = next(iter(store.rglob("striped_profile.active")))
        self.check("conversion-writes-its-record", "a whole conversion", [None, True, before], [active, marker.is_file(), fingerprint(old)], 0, whole)
        marker.unlink()
        outcomes, broken = {"killed": 0, "finished": 0, "recorded_before_the_kill": 0}, []
        for number in range(KILLS):
            for mount in self.mounts[:3]:
                empty(mount)
            child = subprocess.Popen(words, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                child.wait(whole * (number + 0.5) / KILLS)
            except subprocess.TimeoutExpired:
                child.send_signal(signal.SIGKILL)
                child.wait()
            finished = child.returncode == 0
            outcomes["finished" if finished else "killed"] += 1
            recorded = marker.exists()
            if recorded and not finished:
                # The kill came after the last step: then every piece must be there.
                outcomes["recorded_before_the_kill"] += 1
                code, answer, _, _ = self.fg(*words[1:])
                recorded = code != 0 or answer.get("files_written") != 0
            if recorded != finished or fingerprint(old) != before:
                broken.append(number)
            if marker.exists():
                marker.unlink()
        self.check("conversion-killed", f"{KILLS} kills spread over {whole:.1f} s", [[], True], [broken, outcomes["killed"] >= KILLS // 2], None, 0.0, outcomes=outcomes)
        self.lose(store, keep)
        code, answer, errors, took = self.fg("repair", "run", *self.where(store), "--repair-store", old, "--apply")
        self.check(
            "conversion-old-data-restores", "the store lost everything after the last kill", [0, 0, original],
            [code, self.intact(store), self.export(store, "from-old-data")], code, took, objects_repaired=answer.get("objects_repaired"),
            error=shown(errors) if code else "", old_data_written_by="an older release" if self.args.old_fg else "this fg",
        )
        for mount in self.mounts[:3]:
            empty(mount)
        done = subprocess.run(words, capture_output=True, text=True, check=False)
        answer = json.loads(done.stdout.splitlines()[-1]) if done.returncode == 0 else {}
        # `legacy_unstriped_retained` speaks of repair data inside the store; this
        # old data lies on a spare disk, and only its bytes can show that it stayed.
        self.check(
            "conversion-completed", "the next run", [0, True, False, before],
            [done.returncode, answer.get("migration_activated"), answer.get("legacy_unstriped_retained"), fingerprint(old)], done.returncode,
        )
        self.lost_and_restored("converted", "pieces in three folders", store, self.folders(3), set(), 3, (1,), original)

    def large_file(self) -> None:
        store = self.store("large-file")
        for command in (["compact"], ["compact", "--apply"], ["gc"]):
            code, _, errors, took = self.fg(command[0], *self.where(store), *command[1:])
            self.check(f"large-file-{'-'.join(command).replace('--', '')}", "a file of 50 MiB in the store", 0, code, code, took, error=shown(errors) if code else "")
        self.check("large-file-content", "after compact --apply", self.original, self.export(store, "compacted"))

    def everything(self) -> bool:
        self.prepare()
        cases = {
            "one-disk": self.one_disk,
            "one-spare": self.one_spare,
            "three-mounts": lambda: self.pieces("three-mounts", 3, 1, [(0,), (1,), (2,)]),
            "six-mounts": lambda: self.pieces("six-mounts", 6, 2, [(1, 2), (0, 5), (3, 4)]),
            "same-mount": self.same_mount,
            "later-push": self.later_push,
            "conversion": self.conversion,
            "large-file": self.large_file,
        }
        for name, case in cases.items():
            if self.args.only and name not in self.args.only:
                continue
            try:
                case()
            except (RuntimeError, OSError, subprocess.SubprocessError, ValueError, StopIteration) as error:
                self.check(f"{name}-ran", "the whole case", "no error", shown(f"{type(error).__name__}: {error}"))
        return self.good


def sources(args: argparse.Namespace, name: str) -> Any:
    """The repository, written by the pinned Git, and its bundles."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from oracle.git_capture import GitOracle  # noqa: PLC0415

    oracle = GitOracle(f"repair-protection-{name}")
    oracle.git("init", "-q", "-b", "main", f"--object-format={name}", "source")
    source = oracle.work / "source"
    with (source / ".git" / "config").open("a") as config:
        config.write("[user]\n\tname = a\n\temail = a@example.invalid\n")
    area = args.work / name
    area.mkdir(mode=0o700)

    def objects(*selection: str) -> str:
        listed = oracle.git("rev-list", "--objects", "--no-object-names", *selection, cwd="source")
        return oracle.git("cat-file", "--batch-check=%(objectsize) %(objectname)", cwd="source", input_bytes=listed).decode()

    for file, size in SIZES.items():
        (source / file).write_bytes(content(file, size))
    oracle.git("add", *(file for file in SIZES if file != "huge.bin"), cwd="source")
    oracle.git("commit", "-q", "-m", "what older releases can protect", cwd="source")
    oracle.git("bundle", "create", "old.bundle", "main", cwd="source")
    (area / "old.objects").write_text(objects("main"))
    oracle.git("add", "huge.bin", cwd="source")
    oracle.git("commit", "-q", "-m", "one of every size", cwd="source")
    oracle.git("bundle", "create", "main.bundle", "main", cwd="source")
    oracle.git("checkout", "-q", "--orphan", "later", cwd="source")
    oracle.git("rm", "-rfq", "--cached", ".", cwd="source")
    (source / "later.txt").write_text("pushed after the protection\n")
    oracle.git("add", "later.txt", cwd="source")
    oracle.git("commit", "-q", "-m", "later", cwd="source")
    oracle.git("bundle", "create", "later.bundle", "later", cwd="source")
    (area / "later.objects").write_text("\n".join(line.split()[1] for line in objects("later").splitlines()))
    (area / "main.objects").write_text(objects("main"))
    for bundle in ("old.bundle", "main.bundle", "later.bundle"):
        shutil.copyfile(source / bundle, area / bundle)
    return oracle


def one_format(args: argparse.Namespace, name: str) -> list[dict[str, Any]]:
    oracle = sources(args, name)
    area = args.work / name
    words = ["bwrap", "--die-with-parent", "--dev-bind", "/", "/"]
    for number in range(MOUNTS):
        (area / f"mount-{number}").mkdir(mode=0o700)
        words += ["--perms", "0700", "--size", str(MOUNT_BYTES), "--tmpfs", str(area / f"mount-{number}")]
    words += [sys.executable, "-IB", str(Path(__file__).resolve()), "--inside", name, *args.repeated]
    with (area / "inside.err").open("w") as errors:
        done = subprocess.run(words, stdout=subprocess.PIPE, stderr=errors, text=True, check=False)
    rows = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]

    def note(step: str, given: str, expected: Any, actual: Any) -> None:
        rows.append({
            "step": step, "object_format": name, "input": given, "expected": expected, "actual": actual, "ok": expected == actual,
            "exit_code": None, "elapsed_ms": 0, "fg_sha256": args.fg_sha256, "git_sha": args.git_sha,
        })

    note("inside-ended", "the part with the mounted file systems", 0 if all(row["ok"] for row in rows) else 1, done.returncode)
    # Stock Git reads the bundle that fg wrote from a restored store.
    restored = sorted(path for path in area.glob("restored-*.bundle") if path.name != "restored-converted.bundle")
    if not args.only or restored:
        note("a-store-was-restored", "bundles of restored stores", True, bool(restored))
    if restored:
        shutil.copyfile(restored[-1], oracle.work / "restored.bundle")
        oracle.git("clone", "-q", "--branch", "main", "restored.bundle", "clone")
        oracle.git("fsck", "--strict", "--full", cwd="clone")
        same = {file: (oracle.work / "clone" / file).read_bytes() == content(file, size) for file, size in SIZES.items()}
        note("stock-git-reads-the-restored-store", restored[-1].name, dict.fromkeys(SIZES, True), same)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fg", required=True)
    parser.add_argument("--work", type=Path, required=True, help="a new folder")
    parser.add_argument("--old-fg", help="an older release, which writes the old repair data")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--ndjson", type=Path)
    parser.add_argument("--git-sha", default="unknown")
    parser.add_argument("--only", action="append", help="one case; may be repeated")
    parser.add_argument("--fg-sha256", help=argparse.SUPPRESS)
    parser.add_argument("--inside", choices=("sha1", "sha256"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.umask(0o077)
    if args.inside:
        return 0 if Checks(args).everything() else 1
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, mode=0o700)
    args.fg_sha256 = hashlib.sha256(Path(args.fg).read_bytes()).hexdigest()
    args.repeated = ["--fg", str(Path(args.fg).resolve()), "--work", str(args.work), "--git-sha", args.git_sha, "--fg-sha256", args.fg_sha256]
    if args.old_fg:
        args.repeated += ["--old-fg", str(Path(args.old_fg).resolve())]
    for case in args.only or []:
        args.repeated += ["--only", case]
    with ThreadPoolExecutor(2) as pool:
        rows = [row for part in pool.map(lambda name: one_format(args, name), ("sha1", "sha256")) for row in part]
    failed = [row for row in rows if not row["ok"]]
    if args.ndjson:
        args.ndjson.write_text("".join(json.dumps(row) + "\n" for row in rows))
    summary = {"checks": len(rows), "failed": len(failed), "older_release": bool(args.old_fg), "fg_sha256": args.fg_sha256, "git_sha": args.git_sha}
    if args.summary:
        args.summary.write_text(json.dumps(summary, indent=2) + "\n")
    for row in failed:
        print(json.dumps(row), file=sys.stderr)
    print(json.dumps(summary))
    return 1 if failed or not rows else 0


if __name__ == "__main__":
    sys.exit(main())
