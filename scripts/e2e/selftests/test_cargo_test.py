#!/usr/bin/env python3
"""Harness controls only. The simulated Cargo worker never builds product code."""

import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

E2E = Path(__file__).resolve().parents[1]
ROOT = E2E.parents[1]
sys.path.insert(0, str(E2E / "helpers"))
import suite_test_programs as prepared  # noqa: E402

RUSTC = "host: x86_64-unknown-linux-gnu\n"


# A real child process emits libtest-format records on the chosen descriptors.
# It also checks that only the host sees the local corpus and runs in the crate.
CHILD = r'''
import os
from pathlib import Path
import sys
assert Path.cwd().name == "fgit-identity"
assert Path(os.environ["CORPUS"]).read_text() == "caller input"
assert sys.argv[1:] == [word for word in os.environ["TESTS"].split() if word != "--"]
mode = os.environ["MODE"]
if mode == "group":
    assert os.getpgrp() == os.getppid()
stream = sys.stderr if mode == "stderr" else sys.stdout
if mode in ("stderr", "split"):
    print("x" * 20480, file=sys.stderr)
if mode == "empty":
    sys.exit(0)
if mode in ("zero", "ignored"):
    n = int(mode == "ignored")
    print(f"running {n} tests\ntest result: ok. 0 passed; 0 failed; {n} ignored; 0 measured; 1 filtered out; finished in 0.00s")
    sys.exit(0)
if mode == "abort":
    os.abort()
if mode == "exit134":
    sys.exit(134)
print("running 1 test", file=stream)
if mode == "split":
    print("forbidden diagnostic", file=sys.stderr)
failed = os.environ.get("PLANT") == "yes"
print("test chosen ... " + ("FAILED" if failed else "ok"), file=stream)
if mode == "split":
    stream = sys.stderr
if failed:
    print("test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s", file=stream)
else:
    print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s", file=stream)
if mode == "duplicate":
    print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s")
if mode == "bad_exit":
    sys.exit(11)
'''

CARGO = r'''
from pathlib import Path
import json, os, sys
args = sys.argv[1:]
root = Path.cwd()
target = Path(os.environ["CARGO_TARGET_DIR"])
package = root / "crates/fgit-identity"
mode = os.environ["MODE"]
def description(name, kind):
    source = "src/lib.rs" if kind == "lib" else "tests/" + name + ".rs"
    return dict(name=name, kind=[kind], src_path=str(package / source), test=True)
targets = [description(n, "test") for n in ["account_security", "auth_adversarial_recovery"]]
targets.append(description("fgit_identity", "lib"))
if mode in ("slot_all", "slot_wrong_bin"):
    # Same target name as an integration test, different kind and program.
    targets.append(dict(name="account_security", kind=["bin"], src_path=str(package / "src/agent.rs"), test=True))
if "PROGRAM" in os.environ:
    targets.append(dict(name="agent", kind=["bin"], src_path=str(package / "src/agent.rs"), test=True))
manifest = str(package / "Cargo.toml")
if args[0] == "metadata":
    print(json.dumps(dict(target_directory=str(target), workspace_members=["identity"], packages=[
        dict(name="fgit-identity", id="identity", targets=targets, manifest_path=manifest)])))
    sys.exit(0)
assert "--locked" in args and "--manifest-path" not in args
assert args[0] == "build" and "PROGRAM" in os.environ or args[0] == "test" and "--no-run" in args
assert "CORPUS" not in os.environ
assert "chosen" not in args and "--nocapture" not in args
if mode in ("103", "120"):
    sys.exit(int(mode))
if mode.startswith("busy"):
    counter = target / "builds"
    with counter.open("a") as file:
        print("attempt", file=file)
    if counter.read_text().count("attempt") == 1:
        started = mode == "busy-started"
        marker = "RCH_EXTERNAL_DEADLINE:8198a7ff-1fb2-4a59-afe5-dfe7e4b04b70_CPU_BUDGET:"
        print(marker + json.dumps(dict(reason="capacity_busy", started=started)), file=sys.stderr)
        if mode == "busy-uncertain":
            print("[RCH] remote test-worker completion unconfirmed; ownership retained for recovery",
                  file=sys.stderr)
            sys.exit(1)
        if mode == "busy-output":
            print("compiler output")
        print("[RCH] remote test-worker did not start: remote worker CPU admission refused: capacity_busy",
              file=sys.stderr)
        sys.exit(101 if mode == "busy-failed" else 120)
host = args[args.index("--target") + 1]
local = mode in ("local", "local_fresh")
if args[0] == "build":
    assert "RCH_CARGO_JSON_STDOUT" not in os.environ
    assert args[args.index("--bin") + 1] == "agent" and args[args.index("-p") + 1] == "fgit-identity"
    if mode == "failed_build":
        print("error: could not compile", file=sys.stderr)
        sys.exit(101)
    program = target / host / "debug/agent"
    program.parent.mkdir(parents=True, exist_ok=True)
    if mode != "missing":
        program.write_text("#!/bin/sh\necho \"agent $*\"\n")
        program.chmod(0o600 if mode == "not_executable" else 0o700)
    if mode in ("stale", "local_fresh", "remote_fresh"):
        os.utime(program, (1, 1))
    if mode == "link":
        program.rename(program.parent / "elsewhere")
        program.symlink_to("elsewhere")
    reported = str(program if local else Path("/worker/target") / host / "debug" / ("other" if mode == "foreign" else "agent"))
    record = dict(reason="compiler-artifact", target=targets[-1], manifest_path=manifest, filenames=[reported],
                  profile=dict(test=mode == "test_artifact"), executable=reported, fresh=mode.endswith("_fresh"))
    stream = sys.stdout if local else sys.stderr
    print("worker diagnostics", file=sys.stderr)
    for _ in range(2 if mode == "ambiguous" else 1):
        print(json.dumps(record), file=stream)
    if mode != "unfinished":
        print(json.dumps(dict(reason="build-finished", success=True)), file=stream)
    sys.exit(0)
if "--all-targets" in args or "--lib" in args:
    assert "RCH_CARGO_JSON_STDOUT" not in os.environ
else:
    assert os.environ["RCH_CARGO_JSON_STDOUT"] == "1"
stream = sys.stdout if local else sys.stderr
print("worker diagnostics " + "x"*20480, file=sys.stderr)
for desc in targets:
    kind = desc["kind"][0]
    name = desc["name"]
    if not ("--all-targets" in args or name in args or (kind == "lib" and "--lib" in args)):
        continue
    relative = Path(host) / "debug/deps" / (name + "-ab1234")
    mixed = mode in ("slot_mixed", "slot_all", "slot_wrong_bin", "slot_wrong_test", "slot_local_test")
    if mode.startswith("slot") and (kind == "lib" or mode == "slot_test" or mixed):
        # slot_test deliberately reuses the library slot for unrelated programs.
        slot = "40af54a5e1497404"
        if mixed and kind == "test":
            slot = "fd00fa400e22ddc5" if name == "account_security" else "af80d1a9095bc354"
        if kind == "bin":
            slot = "e5458ca0534a62ab"
        package_name = "other" if mode == "slot_package" else "fgit-identity"
        if mode == "slot_short":
            slot = slot[:-1]
        suffix = "0123456789abcdef" if mode == "slot_mismatch" else slot
        if (mode == "slot_wrong_bin" and kind == "bin") or (mode == "slot_wrong_test" and kind == "test"):
            suffix = "40af54a5e1497404"
        component = "wrong" if mode == "slot_output" else "out"
        triple = "other" if mode == "slot_foreign" else host
        relative = Path(triple) / "debug/build" / package_name / slot / component / (name + "-" + suffix)
    executable = target / relative
    if mode.startswith("repeat"):
        assert not executable.exists(), "must reuse the validated executable"
    executable.parent.mkdir(parents=True, exist_ok=True)
    if mode != "missing" and not (mode == "missing_last" and name == "auth_adversarial_recovery"):
        executable.write_text(Path(os.environ["TEST_CHILD"]).read_text())
        executable.chmod(0o700)
        if mode == "stale" or (mode == "slot_stale" and kind == "lib"):
            os.utime(executable, (1, 1))
    reported = str(executable if local else Path("/worker/target") / relative)
    local_slot = kind == "lib" and mode in ("slot_local", "slot_binding")
    if mode == "slot_local_test" and kind == "test":
        local_slot = True
    if local_slot:
        reported = str(executable)
    if mode == "slot_parent" and kind == "lib":
        reported = reported.replace("/target/", "/target/other/../")
    if mode == "foreign":
        reported = "/worker/target/other/debug/deps/" + executable.name
    record = dict(reason="compiler-artifact", target=desc, manifest_path=manifest,
                  filenames=[reported], profile=dict(test=True), executable=reported)
    if mode == "slot_binding" and kind == "lib":
        record["rch"] = {}
    if not local and not local_slot:
        remote = Path("/worker/source/crates/fgit-identity")
        record["manifest_path"] = str(remote / "Cargo.toml")
        desc["src_path"] = str(remote / Path(desc["src_path"]).relative_to(package))
    print(json.dumps(record), file=stream)
    if mode == "ambiguous":
        print(json.dumps(record), file=stream)
if mode != "unfinished":
    print(json.dumps(dict(reason="build-finished", success=True)), file=stream)
if mode == "failed_build":
    sys.exit(101)
'''

SUITE = r'''
set -euo pipefail
ulimit -c 0
. scripts/e2e/lib.sh
fge_init host-test-control
FGE_REPO_ROOT=$PWD
fge_context helper_runtime python3
fge_cargo_target python3 -IB "$FGE_REPO_ROOT/scripts/e2e/helpers/cargo_test.py"
rc=0
if [[ $MODE == repeat* ]]; then
  fge_cargo_test initial "CORPUS=$LOCAL_INPUT" -p fgit-identity "$@" chosen -- --nocapture
  if [[ $MODE == repeat_changed ]]; then
    printf 'extra bytes' >> "$CARGO_TARGET_DIR"/*/debug/deps/account_security-ab1234
  fi
fi
read -ra tests <<< "$TESTS"
fge_cargo_test probe "CORPUS=$LOCAL_INPUT" -p fgit-identity "$@" "${tests[@]}" || rc=$?
printf '%s\n' "$rc" "$FGE_LAST_EXIT" "$FGE_TEST_STATUS" "$FGE_TEST_HOST" "$FGE_TEST_PASSED" \
  "$FGE_TEST_FAILED" "$FGE_TEST_IGNORED" "$FGE_TEST_LOG" > "$CASE_RESULT"
fge_assert_exit CONTROL 0 "$rc" 'controlled child completed'
if [[ $CHECK_ABSENCE == yes ]]; then
  fge_assert_not_contains ABSENT "$(<"$FGE_TEST_LOG")" 'forbidden diagnostic' 'scan both streams'
fi
'''

# A suite that needs a program and runs it with a file of its own.
PROGRAM_SUITE = r'''
set -euo pipefail
. scripts/e2e/lib.sh
fge_init host-program-control
FGE_REPO_ROOT=$PWD
fge_context helper_runtime python3
fge_cargo_target python3 -IB "$FGE_REPO_ROOT/scripts/e2e/helpers/cargo_test.py"
rc=0
fge_cargo_bin probe fgit-identity agent GIVEN_AGENT || rc=$?
said=none
if [[ -n $FGE_CARGO_BIN ]]; then said=$("$FGE_CARGO_BIN" "$LOCAL_INPUT"); fi
printf '%s\n' "$rc" "$FGE_LAST_EXIT" "$FGE_CARGO_BIN" "$said" > "$CASE_RESULT"
fge_assert_cmd CONTROL 'the program is there' test -x "$FGE_CARGO_BIN"
'''


class CargoHarness(unittest.TestCase):
    def run_case(self, mode, *targets, plant=False, expected=0, check_absence=False, programs=None,
                 tests="chosen -- --nocapture"):
        directory = tempfile.TemporaryDirectory(prefix="fg-test control ")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for name, code in (("cargo", CARGO), ("child", CHILD)):
            program = root / name
            program.write_text("#!" + sys.executable + "\n" + code)
            program.chmod(0o700)
        (root / "rustc").write_text("#!/bin/sh\necho 'host: x86_64-unknown-linux-gnu'\n")
        (root / "rustc").chmod(0o700)
        (root / "corpus").write_text("caller input")
        (root / "suite.sh").write_text(SUITE)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("FGE_", "RCH_", "CARGO_"))}
        env.update(PATH=f"{root}:{env['PATH']}", MODE=mode, PLANT="yes" if plant else "no",
                   CARGO_TARGET_DIR=str(root / "target"), CASE_RESULT=str(root / "result"),
                   TEST_CHILD=str(root / "child"), LOCAL_INPUT=str(root / "corpus"),
                   CHECK_ABSENCE="yes" if check_absence else "no", TESTS=tests,
                   FGE_RUN_DIR=str(root / "artifacts"), FGE_KEEP_TEMP="1")
        if programs:
            env["FGE_TEST_PROGRAMS"] = str(programs(root))
        command = ["bash", str(root / "suite.sh"), *(targets or ("--test", "account_security"))]
        run = subprocess.run(command, env=env, cwd=ROOT, capture_output=True, timeout=30)
        self.assertTrue((root / "result").exists(), run.stderr[-1500:])
        rc, last, status, host, passed, failed, ignored, log = (root / "result").read_text().splitlines()
        self.assertEqual(rc, last)
        self.assertEqual(int(rc), expected, run.stderr[-1200:])
        absent_failed = check_absence and mode == "split"
        self.assertEqual(run.returncode == 0, expected == 0 and not absent_failed, run.stderr[-1200:])
        if absent_failed:
            self.assertIn(b"absent: forbidden diagnostic", run.stderr)
        return status, host, (int(passed), int(failed), int(ignored)), Path(log), run.stderr

    def run_program(self, mode, expected=0, programs=None, given=None):
        directory = tempfile.TemporaryDirectory(prefix="fg-program control ")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        (root / "cargo").write_text("#!" + sys.executable + "\n" + CARGO)
        (root / "rustc").write_text(f"#!/bin/sh\nprintf '{RUSTC[:-1]}\\n'\n")
        (root / "child").write_text("#!/bin/sh\necho \"agent $*\"\n")
        for name in ("cargo", "rustc", "child"):
            (root / name).chmod(0o700)
        (root / "suite.sh").write_text(PROGRAM_SUITE)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("FGE_", "RCH_", "CARGO_"))}
        env.update(PATH=f"{root}:{env['PATH']}", MODE=mode, PROGRAM="agent", CARGO_TARGET_DIR=str(root / "target"),
                   CASE_RESULT=str(root / "result"), LOCAL_INPUT=str(root / "a file here"),
                   FGE_RUN_DIR=str(root / "artifacts"), FGE_KEEP_TEMP="1")
        if programs:
            env["FGE_TEST_PROGRAMS"] = str(programs(root))
        if given:
            env["GIVEN_AGENT"] = given(root)
        run = subprocess.run(["bash", str(root / "suite.sh")], env=env, cwd=ROOT, capture_output=True, timeout=30)
        self.assertTrue((root / "result").exists(), run.stderr[-1500:])
        rc, last, program, said = (root / "result").read_text().splitlines()
        self.assertEqual((int(rc), int(last)), (expected, expected), run.stderr[-1500:])
        self.assertEqual(run.returncode == 0, expected == 0, run.stderr[-1500:])
        # Without a program the suite has nothing it could start by mistake.
        self.assertEqual((program == "", said), (expected != 0, "none" if expected else f"agent {root}/a file here"))
        note, = [row["result"]["detail"] for row in map(json.loads, (root / "artifacts/e2e.ndjson").read_text().splitlines())
                 if row["step"] == "probe-result"]
        return dict(word.split("=", 1) for word in note.split()), program, root, run.stderr

    def test_a_program_is_built_anywhere_and_started_here(self):
        for mode, build in (("local", "local"), ("local_fresh", "local"), ("stdout", "remote"), ("busy", "remote")):
            with self.subTest(mode):
                note, program, root, _ = self.run_program(mode)
                self.assertEqual(program, str(root / "target/x86_64-unknown-linux-gnu/debug/agent"))
                self.assertEqual(note, dict(status="ok", build=build, program="agent",
                                            sha256=prepared.digest(Path(program))))

    def test_no_program_after_a_failed_refused_or_doubtful_build(self):
        for mode, rc in (("103", 103), ("120", 120), ("failed_build", 101), ("busy-uncertain", 1), ("missing", 2),
                         ("not_executable", 2), ("link", 2), ("stale", 2), ("remote_fresh", 2), ("foreign", 2),
                         ("ambiguous", 2), ("unfinished", 2), ("test_artifact", 2)):
            with self.subTest(mode):
                note, _, _, _ = self.run_program(mode, expected=rc)
                self.assertEqual((note["status"], note["sha256"]),
                                 ("build_failed" if mode == "failed_build" else "environment", "-"))

    def test_a_prepared_or_named_program_needs_no_build(self):
        # Mode 103 lets every Cargo build fail, so a pass proves that none ran.
        agent = (("bin", "agent"),)
        note, program, root, _ = self.run_program("103", programs=self.prepared_programs(names=agent))
        self.assertEqual((note["build"], program), ("prepared", str(root / "programs/fgit-identity-bin-agent")))
        # The path of its source inside a program does not matter: it has no tests that would look there.
        build_path = self.prepared_programs(lambda _f, data: data["programs"][0].update(build_path=True), names=agent)
        self.assertEqual(self.run_program("103", programs=build_path)[0]["build"], "prepared")
        note, program, root, _ = self.run_program("103", given=lambda root: str(root / "child"))
        self.assertEqual((note["build"], program), ("caller", str(root / "child")))
        # A test program of the same name is something else, so this one is built.
        other = self.prepared_programs(names=(("test", "agent"),))
        self.assertEqual(self.run_program("local", programs=other)[0]["build"], "local")

    def test_a_changed_prepared_or_wrongly_named_program_is_never_replaced_by_a_build(self):
        def changed(folder, _data):
            with (folder / "fgit-identity-bin-agent").open("a") as file:
                file.write("# changed\n")

        note, _, _, errors = self.run_program(
            "local", expected=2, programs=self.prepared_programs(changed, names=(("bin", "agent"),)))
        self.assertEqual(note["status"], "environment")
        # The first one exists and could be started, but only from this folder.
        for given in ("scripts/verify.sh", "/nowhere/agent"):
            with self.subTest(given):
                note, _, _, errors = self.run_program("local", expected=2, given=lambda _root, name=given: name)
                self.assertEqual((note["status"], note["build"]), ("environment", "caller"))
                self.assertIn(b"GIVEN_AGENT must name an executable file by its full path", errors)

    def test_a_program_takes_no_test_options(self):
        for words in (["--test", "account_security"], ["--lib"], ["--all-targets"], ["chosen"], ["--", "chosen"]):
            with self.subTest(words), tempfile.TemporaryDirectory() as folder:
                done = subprocess.run([sys.executable, "-IB", str(E2E / "helpers/cargo_test.py"), f"{folder}/new",
                                       "-p", "fgit-identity", "--bin", "agent", *words],
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual((done.returncode, done.stdout, list(Path(folder).iterdir())), (2, "", []))
                self.assertIn("--bin takes no tests", done.stderr)

    def test_retry_requires_a_confirmed_pre_start_refusal(self):
        status, host, counts, log, _ = self.run_case("busy")
        self.assertEqual((status, host, counts), ("ok", "remote", (1, 0, 0)))
        diagnostics = (log.parent / "build.stderr").read_text()
        self.assertIn("capacity_busy", diagnostics)
        self.assertIn("test-worker", diagnostics)
        self.assertIn("worker diagnostics", diagnostics)
        self.assertNotIn("capacity_busy", log.read_text())
        for mode, rc in (("busy-started", 120), ("busy-output", 120),
                         ("busy-uncertain", 1), ("busy-failed", 101)):
            with self.subTest(mode=mode):
                status, _, counts, log, _ = self.run_case(mode, expected=rc)
                self.assertEqual(counts, (0, 0, 0))
                self.assertEqual(log.read_bytes(), b"")
                self.assertEqual(status, "build_failed" if rc == 101 else "environment")

    def test_disk_prelaunch_requires_matching_terminal_and_no_conflicting_evidence(self):
        classify = runpy.run_path(str(E2E / "helpers/cargo_test.py"))["prelaunch_refusal"]
        marker = ('RCH_EXTERNAL_DEADLINE:cd54391b-d173-487c-8139-964506f8b252_DISK_BUDGET:'
                  '{"reason":"admission","growth_bytes":0,"started":false}\n')
        terminal = ('[RCH] remote node-a stopped [RCH-E330]: '
                    'remote_build_disk_budget_exceeded: admission (growth 0 bytes)\n')
        self.assertEqual(classify(marker * 2 + terminal), "node-a")
        for log in (terminal, marker, marker + terminal + "completion unconfirmed",
                    marker.replace("false", "0") + terminal,
                    marker.replace('bytes":0', 'bytes":1') + terminal,
                    marker + marker.replace("false", "true") + terminal,
                    marker + '{"reason":"compiler-artifact"}\n' + terminal):
            with self.subTest(log=log):
                self.assertIsNone(classify(log))

    def test_only_the_host_test_joins_the_private_process_group(self):
        status, _, counts, log, _ = self.run_case(
            "group", "--test", "account_security", "--isolate-process-group")
        self.assertEqual((status, counts), ("ok", (1, 0, 0)))
        pgid = int((log.parent / "test.pgid").read_text())
        self.assertGreater(pgid, 1)
        with self.assertRaises(ProcessLookupError):
            os.killpg(pgid, 0)

    def test_both_streams_and_negative_checks(self):
        for mode in ("local", "stdout", "stderr", "split"):
            with self.subTest(mode=mode):
                status, host, counts, log, events = self.run_case(mode, check_absence=True)
                self.assertEqual((status, counts), ("ok", (1, 0, 0)))
                self.assertEqual(host, "local" if mode == "local" else "remote")
                self.assertIn("test chosen ... ok", log.read_text())
                self.assertNotIn("worker diagnostics", log.read_text())
                self.assertEqual("forbidden diagnostic" in log.read_text(), mode == "split")
                if mode in ("stderr", "split"):
                    self.assertRegex(events, rb"stderr@20[0-9]{3}")
                status, _, counts, _, _ = self.run_case(mode, plant=True, expected=1)
                self.assertEqual((status, counts), ("failed", (0, 1, 0)))

    def test_zero_duplicate_and_nonzero_are_never_success(self):
        for mode in ("empty", "zero", "ignored", "duplicate", "bad_exit"):
            with self.subTest(mode=mode):
                status, _, counts, _, _ = self.run_case(mode, expected=11 if mode == "bad_exit" else 1)
                self.assertEqual(counts[2], int(mode == "ignored"))
                self.assertEqual(status, {"duplicate": "invalid_test_output",
                                          "bad_exit": "failed"}.get(mode, "no_test_output"))

    def test_no_execution_after_unavailable_or_bad_delivery(self):
        for mode in ("103", "120", "missing", "stale", "foreign", "ambiguous", "unfinished", "failed_build"):
            with self.subTest(mode=mode):
                status, _, counts, log, _ = self.run_case(mode, expected={
                    "103": 103, "120": 120, "failed_build": 101}.get(mode, 2))
                self.assertEqual(counts, (0, 0, 0))
                self.assertEqual(log.read_bytes(), b"")
                self.assertEqual(status, "build_failed" if mode == "failed_build" else "environment")

    def test_multiple_targets_and_library(self):
        both = ("--test", "account_security", "--test", "auth_adversarial_recovery")
        for args, count in ((("--lib",), 1), (("--all-targets",), 3),
                            (("--lib", "--test", "account_security"), 2), (both, 2)):
            with self.subTest(args=args):
                self.assertEqual(self.run_case("stdout", *args)[2], (count, 0, 0))
        status, _, counts, log, _ = self.run_case("missing_last", *both, expected=2)
        self.assertEqual((status, counts, log.read_bytes()), ("environment", (0, 0, 0), b""))

    def test_raw_worker_library_slot_and_standard_test_may_share_a_build(self):
        for mode in ("stdout", "slot"):
            with self.subTest(mode=mode):
                self.assertEqual(self.run_case(mode, "--lib", "--test", "account_security")[:3],
                                 ("ok", "remote", (2, 0, 0)))

    def test_mixed_worker_slots_are_bound_to_each_kind_and_name(self):
        both = ("--test", "account_security", "--test", "auth_adversarial_recovery")
        self.assertEqual(self.run_case("slot_mixed", "--lib", *both)[:3], ("ok", "remote", (3, 0, 0)))
        self.assertEqual(self.run_case("slot_all", "--all-targets")[:3], ("ok", "remote", (4, 0, 0)))

    def test_bad_worker_slots_never_start_even_the_valid_sibling(self):
        for mode in ("slot_package", "slot_short", "slot_mismatch", "slot_output",
                     "slot_foreign", "slot_test", "slot_stale", "slot_local", "slot_binding", "slot_parent",
                     "slot_wrong_bin", "slot_wrong_test", "slot_local_test"):
            with self.subTest(mode=mode):
                status, _, counts, log, _ = self.run_case(mode, "--all-targets", expected=2)
                self.assertEqual((status, counts, log.read_bytes()), ("environment", (0, 0, 0), b""))

    def test_restart_uses_the_same_build_and_refuses_changed_bytes(self):
        self.assertEqual(self.run_case("repeat")[:3], ("ok", "remote", (1, 0, 0)))
        self.assertEqual(self.run_case("repeat_changed", expected=2)[0], "environment")

    def prepared_programs(self, change=None, names=(("test", "account_security"),)):
        """A folder as the build job leaves it, for the source of this checkout."""
        def make(root):
            folder = root / "programs"
            folder.mkdir()
            rows = []
            for kind, name in names:
                file = f"fgit-identity-{kind}-{name}"
                shutil.copy(root / "child", folder / file)
                rows.append(dict(package="fgit-identity", kind=kind, name=name, file=file,
                                 sha256=prepared.digest(folder / file), build_path=False))
            files = dict(self.source)
            data = dict(schema=prepared.SCHEMA, compiler=RUSTC, sources=files, programs=rows,
                        source_digest=prepared.source_digest(files))
            if change:
                change(folder, data)
            (folder / "programs.json").write_text(json.dumps(data))
            return folder
        return make

    @classmethod
    def setUpClass(cls):
        cls.source = prepared.sources(ROOT)

    def test_prepared_programs_run_without_a_build(self):
        # Mode 103 lets every Cargo build fail, so a pass proves that none ran.
        both = (("test", "account_security"), ("lib", "fgit_identity"))
        status, build, counts, log, _ = self.run_case("103", programs=self.prepared_programs())
        self.assertEqual((status, build, counts), ("ok", "prepared", (1, 0, 0)))
        self.assertIn("fgit-identity-test-account_security", (log.parent / "build.stdout").read_text())
        self.assertEqual(self.run_case("103", "--lib", "--test", "account_security",
                                       programs=self.prepared_programs(names=both))[:3], ("ok", "prepared", (2, 0, 0)))
        self.assertEqual(self.run_case("103", plant=True, expected=1, programs=self.prepared_programs())[:3],
                         ("failed", "prepared", (0, 1, 0)))
        self.assertEqual(self.run_case("repeat", programs=self.prepared_programs())[:3], ("ok", "prepared", (1, 0, 0)))

    def test_a_target_that_is_not_prepared_is_built(self):
        other = self.prepared_programs(names=(("test", "auth_adversarial_recovery"),))
        self.assertEqual(self.run_case("local", programs=other)[:3], ("ok", "local", (1, 0, 0)))
        # Same name, other kind.
        binary = self.prepared_programs(names=(("bin", "account_security"),))
        self.assertEqual(self.run_case("local", programs=binary)[:3], ("ok", "local", (1, 0, 0)))

    def test_a_program_with_the_build_path_runs_only_named_tests(self):
        programs = self.prepared_programs(lambda _folder, data: data["programs"][0].update(build_path=True))
        for tests, host in (("chosen -- --nocapture", "prepared"), ("-- chosen --nocapture", "prepared"),
                            ("-- --nocapture", "local"), ("-- --nocapture chosen", "local")):
            with self.subTest(tests):
                self.assertEqual(self.run_case("local", programs=programs, tests=tests)[:3], ("ok", host, (1, 0, 0)))
        # Without that path in it a program may run all its tests.
        self.assertEqual(self.run_case("103", programs=self.prepared_programs(), tests="-- --nocapture")[:3],
                         ("ok", "prepared", (1, 0, 0)))

    def test_prepared_programs_of_another_source_compiler_or_content_never_run(self):
        def source(name, value):
            def change(_folder, data):
                if value is None:
                    del data["sources"][name]
                else:
                    data["sources"][name] = value
                data["source_digest"] = prepared.source_digest(data["sources"])
            return change

        def claim(_folder, data):
            data["sources"]["Cargo.lock"] = "0" * 64

        def content(folder, _data):
            with (folder / "fgit-identity-test-account_security").open("a") as file:
                file.write("# changed\n")

        def link(folder, data):
            path = folder / "fgit-identity-test-account_security"
            path.rename(folder / "elsewhere")
            path.symlink_to("elsewhere")

        def escape(_folder, data):
            data["programs"][0]["file"] = "../child"

        cases = {
            "changed file": (source("Cargo.lock", "0" * 64), b"1 files differ, first ['Cargo.lock']"),
            "file missing here": (source("crates/fgit-identity/src/gone.rs", "0" * 64), b"first ['crates/fgit-identity/src/gone.rs']"),
            "file unknown to the build": (source("Cargo.toml", None), b"first ['Cargo.toml']"),
            "changed source list": (claim, b"the source list was changed"),
            "compiler": (lambda _f, d: d.update(compiler="host: other-host\n"), b"another compiler"),
            "schema": (lambda _f, d: d.update(schema=0), b"unknown schema"),
            "content": (content, b"was changed after the build"),
            "link": (link, b"is missing or not executable"),
            "path": (escape, b"invalid file name"),
            "twice": (lambda _f, d: d["programs"].append(d["programs"][0]), b"listed twice"),
        }
        for name, (change, reason) in cases.items():
            with self.subTest(name):
                # A build would succeed here: refusing must not turn into building.
                status, _, counts, log, events = self.run_case("local", expected=2, programs=self.prepared_programs(change))
                self.assertEqual((status, counts, log.read_bytes()), ("environment", (0, 0, 0), b""))
                self.assertIn(reason, events + b"".join(
                    p.read_bytes() for p in log.parents[2].rglob("*.stderr")))

    def test_the_build_job_finds_inputs_outside_its_source_list(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            target = root / "target"
            target.mkdir()
            with self.assertRaisesRegex(ValueError, "no dependency files"):
                prepared.unlisted_inputs(root, target)
            listed = f"{target}/debug/x: crates/a/src/lib.rs\n\ncrates/a/src/lib.rs:\n{root}/docs/a.md:\n/elsewhere/serde/lib.rs:\n{target}/out/made.rs:\n"
            (target / "a.d").write_text(listed)
            self.assertEqual(prepared.unlisted_inputs(root, target), [])
            (target / "b.d").write_text("crates/a/src/../../../web/my\\ page.html:\n")
            self.assertEqual(prepared.unlisted_inputs(root, target), ["web/my page.html"])

    def test_the_build_job_takes_no_option_for_a_folder(self):
        # `--help` once started a build into a folder of that name.
        for words in ([], ["--help"], ["-h"], ["one", "two"]):
            with self.subTest(words=words), tempfile.TemporaryDirectory() as tree:
                script = Path(tree, "scripts/e2e/helpers/suite_test_programs.py")
                script.parent.mkdir(parents=True)
                shutil.copy(prepared.__file__, script)
                done = subprocess.run([sys.executable, "-B", str(script), *words], env={"PATH": ""},
                                      cwd=tree, capture_output=True, text=True, timeout=30)
                self.assertEqual((done.returncode, done.stdout), (1, ""))
                self.assertIn("usage: suite_test_programs.py", done.stderr)
                self.assertEqual([p.name for p in Path(tree).iterdir()], ["scripts"])

    def test_signal_and_normal_exit_are_distinct(self):
        self.assertEqual(self.run_case("abort", expected=134)[0], "signal_6")
        self.assertEqual(self.run_case("exit134", expected=134)[0], "no_test_output")


if __name__ == "__main__":
    unittest.main()
