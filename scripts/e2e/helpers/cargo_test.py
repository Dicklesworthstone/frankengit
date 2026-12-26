#!/usr/bin/env python3
"""Build suite targets through Cargo, then run only this build's host tests.

The machine doing the compilation may have neither the loopback services nor
the corpus under test. Keep compiler diagnostics separate from test output.

FGE_TEST_PROGRAMS names a folder of suite_test_programs.py. A target found there
is not built again, after the source, the compiler and the program were checked.

With --bin the target is an ordinary program. It is built or found in the same
way and not started: the suite gets its path and runs it with its own files.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

sys.path[:0] = [str(Path(__file__).resolve().parents[2]), str(Path(__file__).resolve().parent)]
import run_host_integration_test as host
import suite_test_programs as prepared

SUMMARY = re.compile(
    rb"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;"
    rb" \d+ measured; \d+ filtered out; finished in [0-9.]+s\r?$", re.M
)


def selection(args, metadata):
    packages = [p for p in metadata["packages"]
                if p["name"] == args.package and p["id"] in metadata["workspace_members"]]
    host.require(len(packages) == 1, "expected one workspace package")
    package = packages[0]
    wanted = []
    for target in package["targets"]:
        kind, name = target["kind"][0], target["name"]
        if args.all_targets:
            if kind == "custom-build":
                continue
            host.require(kind in ("lib", "test", "bin"), "unsupported --all-targets member")
        elif not ((kind == "lib" and args.lib) or (kind == "test" and name in args.test)
                  or (kind == "bin" and name == args.bin)):
            continue
        wanted.append((kind, name))
    if not args.all_targets:
        host.require(len(wanted) == len(args.test) + int(args.lib) + int(args.bin is not None),
                     "missing or duplicate target")
    host.require(wanted, "no selected test targets")
    return Path(package["manifest_path"]).parent, wanted


def read_receipt(paths):
    records = []
    for path in paths:
        for line in host.read_text(path).splitlines():
            # Non-JSON lines on stderr include RCH progress and compiler diagnostics.
            if not line.lstrip().startswith("{"):
                continue
            row = json.loads(line)
            if row.get("reason") in ("compiler-artifact", "build-finished"):
                records.append(row)
    return records


def project_worker_path(row, directory, native, target, package):
    """Map a raw worker record by its exact native output suffix, never by glob.

    Already projected RCH records have a stronger delivery binding. They go
    directly through the shared validator, without changing a single field.
    """
    if "rch" in row:
        return True
    path = host.absolute_path(row["executable"])
    if path.is_relative_to(target):
        return False
    host.require(str(path) in row["filenames"], "worker executable absent from artifact")
    host.require(".." not in path.parts, "invalid worker executable path")
    if path.parts[-4:-1] == (native, "debug", "deps"):
        suffix = path.parts[-4:]
    else:
        desc = row["target"]
        host.require(desc["kind"] in (["lib"], ["test"], ["bin"])
                     and path.parts[-7:-5] == (native, "debug")
                     and host.build_slot(path.parts[-5:], package, desc["name"]),
                     "foreign worker target")
        suffix = path.parts[-7:]
    manifest = host.absolute_path(row["manifest_path"])
    source = host.absolute_path(row["target"]["src_path"])
    relative = directory.relative_to(host.ROOT) / "Cargo.toml"
    host.require(manifest.parts[-len(relative.parts):] == relative.parts, "foreign worker package")
    host.require(".." not in source.parts and ".." not in manifest.parts, "invalid worker path")
    row["target"]["src_path"] = str(directory / source.relative_to(manifest.parent))
    row["manifest_path"] = str(directory / "Cargo.toml")
    row["executable"] = str(target.joinpath(*suffix))
    row["filenames"] = [row["executable"]]
    return True


class UnconfirmedBuild(subprocess.CalledProcessError):
    """RCH retained ownership for recovery. No replay is safe."""


def prelaunch_refusal(stderr):
    """Match only RCH's confirmed no-start outcomes, never a marker alone."""
    if "unconfirmed" in stderr or "automatic replay is unsafe" in stderr:
        return None
    notices = [line for line in stderr.splitlines() if line.startswith("[RCH]")]
    markers = {line for line in stderr.splitlines() if line.startswith("RCH_EXTERNAL_DEADLINE:")}
    if len(notices) != 1 or len(markers) != 1:
        return None
    marker = re.fullmatch(
        r"RCH_EXTERNAL_DEADLINE:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}_(CPU|DISK)_BUDGET:(.*)",
        markers.pop())
    if not marker or any(line.lstrip().startswith("{") for line in stderr.splitlines()):
        return None
    try:
        data = json.loads(marker[2])
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("started") is not False:
        return None
    if marker[1] == "CPU" and data.get("reason") == "capacity_busy":
        terminal = r"did not start: remote worker CPU admission refused: capacity_busy\b"
    elif marker[1] == "DISK" and data.get("reason") == "admission" and data.get("growth_bytes") == 0:
        terminal = r"stopped \[RCH-E330\]: remote_build_disk_budget_exceeded: admission\b"
    else:
        return None
    match = re.match(r"\[RCH\] remote ([\w.-]+) " + terminal, notices[0])
    return match[1] if match else None


def capture_build(command, dest, env):
    """Only the build can be retried. Run each selected test exactly once."""
    stdout, stderr = dest / "build.stdout", dest / "build.stderr"
    deadline = time.monotonic() + 900
    for attempt, delay in enumerate((1, 10, 30, 60, None), 1):
        with stderr.open("ab") as err:
            offset = err.tell()
            start = time.time_ns()
            try:
                host.capture(command, stdout, env, stderr=err)
                return start
            except subprocess.CalledProcessError as error:
                if error.returncode not in (1, 120) or stdout.stat().st_size:
                    raise
                with stderr.open("rb") as source:
                    source.seek(offset)
                    diagnostics = source.read(65537)
                if len(diagnostics) > 65536:
                    raise
                text = diagnostics.decode(errors="replace")
                if re.search(r"^\[RCH\] remote [\w.-]+ completion unconfirmed;", text, re.M):
                    print("environment: RCH completion unconfirmed, inspect build.stderr before recovery",
                          file=sys.stderr)
                    raise UnconfirmedBuild(error.returncode, error.cmd) from error
                worker = prelaunch_refusal(text) if error.returncode == 120 else None
                if not worker:
                    raise
                message = f"environment: build refused by {worker} before launch (attempt {attempt})"
                if delay is None or time.monotonic() + delay >= deadline:
                    print(message, file=sys.stderr)
                    raise
                print(f"{message}, retrying in {delay}s", file=sys.stderr)
                err.write(f"\n{message}, retrying in {delay}s\n".encode())
        wake = time.monotonic() + delay
        while (remaining := wake - time.monotonic()) > 0:
            if host.STOP_SIGNAL is not None:
                raise host.Cancelled(host.STOP_SIGNAL)
            time.sleep(min(remaining, 0.25))


def find_or_plan(args, dest, scratch):
    """The prepared programs for a request, or what Cargo needs to build them."""
    target = host.absolute_path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    host.require(target != (host.ROOT / "target").resolve(), "expected a private target")
    host.require(os.environ.get("RCH_CARGO_WRAPPER_BYPASS", "").lower() in ("", "0", "false", "no", "off"),
                 "forced local Cargo bypass is not permitted")
    host.capture(["rustc", "-vV"], scratch / "rustc")
    compiler = host.read_text(scratch / "rustc")
    native, = re.findall(r"^host: ([a-zA-Z0-9_]+(?:-[a-zA-Z0-9_]+)+)$", compiler, re.M)
    host.capture(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
                 scratch / "metadata")
    metadata = json.loads(host.read_text(scratch / "metadata"))
    host.require(host.absolute_path(metadata["target_directory"]).resolve() == target,
                 "Cargo changed the private target directory")
    directory, wanted = selection(args, metadata)
    # An ordinary program has no tests of its own that would read its source tree.
    ready = prepared.find(os.environ.get("FGE_TEST_PROGRAMS"), host.ROOT, args.package, wanted, compiler,
                          args.named_tests or args.bin is not None)
    if ready:
        (dest / "build.stdout").write_text("".join(f"prepared {path}\n" for path in ready))
    return ready, directory, wanted, target, native, metadata


def build_program(args, dest, scratch):
    """The path on this computer of one ordinary program of this source."""
    ready, _, _, target, native, _ = find_or_plan(args, dest, scratch)
    if ready:
        return ready[0], "prepared"
    env = os.environ.copy()
    env.pop("RCH_CARGO_JSON_STDOUT", None)
    start = capture_build(["cargo", "build", "--locked", "--target", native,
                           "--message-format=json,json-render-diagnostics", "-p", args.package, "--bin", args.bin],
                          dest, env)
    records = read_receipt([dest / "build.stdout", dest / "build.stderr"])
    finished = [row for row in records if row["reason"] == "build-finished"]
    host.require(len(finished) == 1 and finished[0].get("success") is True,
                 "Cargo did not report one successful completed build")
    rows = [row for row in records if row["reason"] == "compiler-artifact"
            and row["target"]["kind"] == ["bin"] and row["target"]["name"] == args.bin]
    host.require(len(rows) == 1 and rows[0]["profile"]["test"] is False, "expected one program receipt")
    program = target / native / "debug" / args.bin
    reported = host.absolute_path(rows[0]["executable"])
    host.require(reported.parts[-3:] == program.parts[-3:], "Cargo reported another program")
    host.require(program.is_file() and not program.is_symlink() and os.access(program, os.X_OK),
                 "the program did not arrive in the private target")
    # Here Cargo leaves a program alone that is up to date, and says so. On a
    # build machine that says nothing about the file in this target.
    local = reported == program
    host.require(program.stat().st_mtime_ns >= start or (local and rows[0].get("fresh") is True),
                 "stale program, use a fresh private target")
    return program, "local" if local else "remote"


def build(args, dest, scratch):
    ready, directory, wanted, target, native, metadata = find_or_plan(args, dest, scratch)
    if ready:
        return directory, ready, "prepared"
    command = ["cargo", "test", "--locked", "--no-run", "--target", native,
               "--message-format=json,json-render-diagnostics", "-p", args.package]
    env = os.environ.copy()
    if args.all_targets:
        command.append("--all-targets")
    if args.lib:
        command.append("--lib")
    for name in args.test:
        command.extend(["--test", name])
    # RCH projects caller JSON only for explicit integration targets.
    if args.lib or args.all_targets:
        env.pop("RCH_CARGO_JSON_STDOUT", None)
    else:
        env["RCH_CARGO_JSON_STDOUT"] = "1"
    start = capture_build(command, dest, env)
    records = read_receipt([dest / "build.stdout", dest / "build.stderr"])
    return select_programs(args.package, metadata, records, directory, wanted, native, target, start)


def select_programs(package, metadata, records, directory, wanted, native, target, start):
    # In a mixed build the worker can put every test harness in a separate
    # build slot. A binary and an integration test can share a Cargo name.
    remote = False
    projected = {}
    slots = set()
    for row in records:
        desc = row.get("target", {})
        if (row.get("reason") == "compiler-artifact" and row.get("profile", {}).get("test") is True
                and (desc.get("kind", [""])[0], desc.get("name")) in wanted):
            if project_worker_path(row, directory, native, target, package):
                remote = True
                if "rch" not in row:
                    path = Path(row["executable"])
                    if path.parent.name == "out":
                        host.require(path.parent not in slots, "multiple programs in one worker build slot")
                        slots.add(path.parent)
                    projected[desc["kind"][0], desc["name"]] = path

    # Validate *every* requested executable before starting the first test.
    programs = []
    for kind, name in wanted:
        path = host.select_executable(metadata, records, package, name, native, target, kind=kind,
                                      projected_path=projected.get((kind, name)))
        host.require(re.fullmatch(re.escape(name.replace("-", "_")) + r"-[a-f0-9]+", path.name),
                     "unexpected test executable name")
        host.require(path.stat().st_mtime_ns >= start, "stale test executable, use a fresh private target")
        programs.append(path)
    return directory, programs, "remote" if remote else "local"


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def prepare(args, dest, scratch):
    """Bind restarts to the bytes of the first fresh build in this suite."""
    request = [args.package, args.test, args.lib, args.all_targets, os.environ["CARGO_TARGET_DIR"]]
    if args.reuse:
        previous, pin = args.reuse
        receipt = Path(previous) / "program.json"
        host.require(receipt.parent.parent == dest.parent and receipt.stat().st_size < 65536,
                     "invalid restart receipt")
        data = receipt.read_bytes()
        host.require(hashlib.sha256(data).hexdigest() == pin, "changed restart receipt")
        original, directory, machine, executable, expected = json.loads(data)
        host.require(original == request, "restart requested a different target")
        program = host.absolute_path(executable)
        host.require(program.resolve(strict=True) == program and program.is_file()
                     and os.access(program, os.X_OK) and digest(program) == expected,
                     "test program changed since the first run")
        return Path(directory), [program], machine, "-"

    directory, programs, machine = build(args, dest, scratch)
    pin = "-"
    if len(programs) == 1:
        program, = programs
        data = json.dumps([request, str(directory), machine, str(program), digest(program)]).encode()
        (dest / "program.json").write_bytes(data)
        pin = hashlib.sha256(data).hexdigest()
    return directory, programs, machine, pin


def execute(programs, directory, test_args, dest, scratch, counts, locations, inputs=()):
    env = os.environ.copy()
    for entry in inputs:
        name, value = entry.split("=", 1)
        env[name] = value
    with (dest / "combined").open("wb") as log, (dest / "test.stdout").open("wb") as out, \
            (dest / "test.stderr").open("wb") as err:
        for program in programs:
            rc = 0
            cancelled = None
            with (scratch / "stderr").open("wb") as errors:
                # A cancellation before spawn must not replay the prior target's stdout.
                (scratch / "stdout").write_bytes(b"")
                try:
                    host.capture([str(program), *test_args], scratch / "stdout", env,
                                 cwd=directory, stderr=errors)
                except subprocess.CalledProcessError as failure:
                    rc = failure.returncode
                except host.Cancelled as stop:
                    cancelled = stop
            results = []
            for stream, file in (("stdout", out), ("stderr", err)):
                path = scratch / stream
                host.require(path.stat().st_size <= host.MAX_JSON_BYTES, "test stream exceeds 64 MiB")
                data = path.read_bytes()
                for match in SUMMARY.finditer(data):
                    results.append(match.groups())
                    locations.append(f"{stream}@{file.tell() + match.start()}")
                file.write(data)
                log.write(data)
                if data and not data.endswith(b"\n"):
                    log.write(b"\n")
            if cancelled is not None:
                raise cancelled
            if rc < 0:
                return f"signal_{-rc}", rc
            if not results:
                return "no_test_output", rc or 1
            if len(results) != 1:
                return "invalid_test_output", rc or 1
            status, *values = results[0]
            passed, failed, ignored = map(int, values)
            counts[0] += passed
            counts[1] += failed
            counts[2] += ignored
            if not passed and not failed:
                return "no_test_output", rc or 1
            if rc or status != b"ok" or failed:
                return "failed", rc or 1
    return "ok", 0


def main(argv):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--input", action="append", default=[])
    parser.add_argument("--reuse", nargs=2)
    parser.add_argument("--isolate-process-group", action="store_true")
    parser.add_argument("-p", "--package", required=True)
    parser.add_argument("--test", action="append", default=[])
    parser.add_argument("--lib", action="store_true")
    parser.add_argument("--bin")
    parser.add_argument("--all-targets", action="store_true")
    parser.add_argument("--locked", action="store_true")
    parser.add_argument("filter", nargs="?")
    cut = argv.index("--") if "--" in argv else len(argv)
    args = parser.parse_args(argv[:cut])
    test_args = ([args.filter] if args.filter else []) + argv[cut + 1:]
    args.named_tests = bool(test_args) and not test_args[0].startswith("-")
    if args.bin and (args.test or args.lib or args.all_targets or args.input or args.reuse or test_args):
        parser.error("--bin takes no tests and no arguments for the program")
    dest = args.dest
    dest.mkdir(mode=0o700)
    for name in ("combined", "test.stdout", "test.stderr", "build.stdout", "build.stderr"):
        (dest / name).touch(mode=0o600)
    counts, locations = [0, 0, 0], []
    status, rc, machine, pin, run = "environment", 2, "unknown", "-", "none"
    try:
        with tempfile.TemporaryDirectory(prefix="fg-suite-") as tmp:
            scratch = Path(tmp)
            if args.bin:
                program, machine = build_program(args, dest, scratch)
                print("ok", machine, digest(program), program)
                return 0
            directory, programs, machine, pin = prepare(args, dest, scratch)
            if args.isolate_process_group:
                # Only the host execution and its descendants inherit this
                # group. The suite can still find them after reparenting.
                if os.getpgrp() != os.getpid():
                    os.setpgid(0, 0)
                (dest / "test.pgid").write_text(f"{os.getpgrp()}\n")
            run = "local"
            status, rc = execute(programs, directory, test_args, dest, scratch, counts, locations, args.input)
    except host.Cancelled as error:
        status, rc = "cancelled", 128 + error.args[0]
    except subprocess.CalledProcessError as error:
        rc = error.returncode
        if rc not in (103, 120) and not isinstance(error, UnconfirmedBuild):
            status = "build_failed"
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError) as error:
        print(f"host-test: refused: {error}", file=sys.stderr)
    print(status, machine, *counts, ",".join(locations) or "-", run, pin)
    return rc if rc >= 0 else 128 - rc


if __name__ == "__main__":
    signal.signal(signal.SIGINT, host.request_stop)
    signal.signal(signal.SIGTERM, host.request_stop)
    sys.exit(main(sys.argv[1:]))
