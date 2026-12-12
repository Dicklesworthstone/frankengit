#!/usr/bin/env python3
"""Unit tests for scripts/e2e/helpers/clone_ladder.py (frankengit-epic-zy8q.53).

Transcripts are recorded ones where the ladder's history has them:
- REFUSAL_*: frankengit-s1sk's pre-fix control (fg 93158b57a, 2026-12-09), a
  stock clone of this repository answered with HTTP 503, and the server's own
  log line naming the typed cause;
- UNLOGGED_503_*: frankengit-s1sk as filed (fg 62b09bd15), HTTP 503 with no
  upload-pack cause in the server log;
- DISCONNECT_*: frankengit-1tl9 (fg 1dc3bcba tree), the session deadline cut
  the sideband mid-pack.
Every refusal or failure case is paired with a pass of the same rung shape.
"""

import argparse
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clone_ladder as ladder  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]

REFUSAL_CLIENT = ("error: RPC failed; HTTP 503 curl 22 The requested URL returned error: 503\n"
                  "fatal: expected 'packfile'\n")
REFUSAL_SERVER = ('{"type":"authority_retry_summary","schema_version":1}\n'
                  "Smart HTTP upload fetch refused before response: "
                  "Pack(EntryCountLimit { actual: 1000001, limit: 1000000 })\n")
UNLOGGED_503_CLIENT = ("error: RPC failed; HTTP 503 curl 22 The requested URL returned error: 503\n"
                       "fatal: expected 'packfile'\n")
UNLOGGED_503_SERVER = '{"type":"authority_retry_summary","schema_version":1}\n'
DISCONNECT_CLIENT = "fatal: unexpected disconnect while reading sideband packet\nfatal: early EOF\n"
STARTED_REFUSAL_SERVER = ("Smart HTTP upload fetch ended after starting response: "
                          "session deadline exceeded\n")
STARTED_REFUSAL_CLIENT = "remote: session deadline exceeded\nfatal: early EOF\n"


def passing_clone():
    return ladder.classify_clone(0, False, "", UNLOGGED_503_SERVER, True, True, True)


class CloneClassifierTest(unittest.TestCase):
    def test_pass_requires_every_check(self):
        self.assertEqual(passing_clone().outcome, "pass")
        for refs, objects, fsck in [(False, True, True), (True, False, True), (True, True, False)]:
            with self.subTest(refs=refs, objects=objects, fsck=fsck):
                verdict = ladder.classify_clone(0, False, "", "", refs, objects, fsck)
                self.assertEqual((verdict.outcome, verdict.failure_kind),
                                 ("failure", "verification_mismatch"))

    def test_logged_typed_refusal_is_a_refusal_with_its_cause(self):
        verdict = ladder.classify_clone(128, False, REFUSAL_CLIENT, REFUSAL_SERVER, None, None, None)
        self.assertEqual(verdict.outcome, "refusal")
        self.assertEqual(verdict.refusal_cause,
                         "Pack(EntryCountLimit { actual: 1000001, limit: 1000000 })")
        self.assertEqual(passing_clone().outcome, "pass")  # same rung shape, permitted twin

    def test_refusal_after_the_response_started_keeps_its_cause(self):
        verdict = ladder.classify_clone(128, False, STARTED_REFUSAL_CLIENT, STARTED_REFUSAL_SERVER,
                                        None, None, None)
        self.assertEqual((verdict.outcome, verdict.refusal_cause),
                         ("refusal", "session deadline exceeded"))
        self.assertEqual(passing_clone().outcome, "pass")

    def test_503_without_a_logged_cause_is_cause_unlogged(self):
        verdict = ladder.classify_clone(128, False, UNLOGGED_503_CLIENT, UNLOGGED_503_SERVER,
                                        None, None, None)
        self.assertEqual((verdict.outcome, verdict.failure_kind), ("failure", "cause_unlogged"))
        self.assertIsNone(verdict.refusal_cause)
        self.assertEqual(passing_clone().outcome, "pass")

    def test_disconnect_without_a_cause_is_a_disconnect_failure(self):
        verdict = ladder.classify_clone(128, False, DISCONNECT_CLIENT, "", None, None, None)
        self.assertEqual((verdict.outcome, verdict.failure_kind), ("failure", "disconnect"))
        self.assertEqual(passing_clone().outcome, "pass")

    def test_timeout_is_a_failure_even_with_a_logged_cause(self):
        verdict = ladder.classify_clone(None, True, "", REFUSAL_SERVER, None, None, None)
        self.assertEqual((verdict.outcome, verdict.failure_kind), ("failure", "timeout"))


class ExportClassifierTest(unittest.TestCase):
    def passing(self):
        return ladder.classify_export(0, False, "", True, True, True)

    def test_typed_fg_refusal(self):
        stderr = "fg: materialize selected git pack exhausted transfer runtime budget (deadline)\n"
        verdict = ladder.classify_export(2, False, stderr, None, None, None)
        self.assertEqual((verdict.outcome, verdict.refusal_cause),
                         ("refusal", "materialize selected git pack exhausted transfer runtime budget (deadline)"))
        self.assertEqual(self.passing().outcome, "pass")

    def test_crash_signal_and_silent_exit_are_failures(self):
        cases = [(101, "thread 'main' panicked at src/x.rs:1:1\n", "crash"),
                 (-9, "", "signal_9"),
                 (2, "", "cause_unlogged"),
                 (1, "fg: something\n", "cause_unlogged")]
        for code, stderr, kind in cases:
            with self.subTest(code=code):
                verdict = ladder.classify_export(code, False, stderr, None, None, None)
                self.assertEqual((verdict.outcome, verdict.failure_kind), ("failure", kind))
        self.assertEqual(self.passing().outcome, "pass")

    def test_export_mismatch_and_timeout(self):
        self.assertEqual(ladder.classify_export(0, False, "", True, False, True).failure_kind,
                         "verification_mismatch")
        self.assertEqual(ladder.classify_export(None, True, "", None, None, None).failure_kind, "timeout")


class LiveGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fg-ladder-live-")
        self.base = Path(self.tmp.name)
        (self.base / "live" / "storage").mkdir(parents=True)
        (self.base / "ladder" / "r1" / "storage").mkdir(parents=True)
        os.symlink(self.base / "live" / "storage", self.base / "alias")
        config = self.base / "live.tsv"
        config.write_text(f"# live\nstorage\t{self.base / 'live' / 'storage'}\nlisten\t127.0.0.1:8091\n")
        self.live = ladder.load_live([config])

    def tearDown(self):
        self.tmp.cleanup()

    def test_live_root_its_children_parents_and_aliases_refuse(self):
        for candidate in [self.base / "live" / "storage", self.base / "live" / "storage" / "x",
                          self.base / "live", self.base / "alias"]:
            with self.subTest(candidate=candidate):
                with self.assertRaises(ladder.LiveTargetRefusal):
                    ladder.check_not_live(candidate, "127.0.0.1:0", self.live)

    def test_live_listener_refuses_and_a_ladder_root_starts(self):
        with self.assertRaises(ladder.LiveTargetRefusal):
            ladder.check_not_live(self.base / "ladder" / "r1" / "storage", "127.0.0.1:8091", self.live)
        ladder.check_not_live(self.base / "ladder" / "r1" / "storage", "127.0.0.1:0", self.live)

    def test_malformed_live_config_refuses(self):
        bad = self.base / "bad.tsv"
        bad.write_text("storage\trelative/path\n")
        with self.assertRaises(ladder.LadderError):
            ladder.load_live([bad])


class RepoIdsTest(unittest.TestCase):
    def test_preparation_without_ids_uses_the_generated_rung_ids(self):
        ids = ladder.RepoIds.from_preparation({"method": "fg-import"})
        self.assertEqual((ids.tenant, ids.repository, ids.principal),
                         (ladder.TENANT, ladder.REPOSITORY, ladder.PRINCIPAL))
        ids.validate()

    def test_copied_root_ids_are_carried_and_malformed_ids_refuse(self):
        record = {"tenant": "ab" * 16, "repository_id": "cd" * 16, "principal": "ef" * 16}
        ids = ladder.RepoIds.from_preparation(record)
        self.assertEqual(ids.repository, "cd" * 16)
        ids.validate()
        for bad in ["AB" * 16, "ab" * 15, "ab" * 16 + "0", "../" + "a" * 29]:
            with self.subTest(bad=bad):
                with self.assertRaises(ladder.LadderError):
                    ladder.RepoIds(bad, "cd" * 16, "ef" * 16).validate()


class ManifestTest(unittest.TestCase):
    def write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return Path(handle.name)

    HEADER = "\t".join(ladder.MANIFEST_COLUMNS) + "\n"
    ROW = "r1\tfrankengit\t" + "a" * 40 + "\t10\t20\t30\tfg-import\tsrc\n"

    def test_valid_manifest(self):
        rungs = ladder.load_manifest(self.write("# c\n" + self.HEADER + self.ROW))
        self.assertEqual([r.rung for r in rungs], ["r1"])

    def test_invalid_manifests_refuse(self):
        for text in [self.ROW, self.HEADER, self.HEADER + self.ROW.replace("a" * 40, "abc123"),
                     self.HEADER + self.ROW + self.ROW, self.HEADER + self.ROW.replace("fg-import", "rsync")]:
            with self.subTest(text=text[:40]):
                with self.assertRaises(ladder.LadderError):
                    ladder.load_manifest(self.write(text))

    def test_committed_manifest_parses_and_is_ordered_by_size(self):
        rungs = ladder.load_manifest(REPO_ROOT / "scripts/e2e/suites/transport/clone_ladder.tsv")
        sizes = [r.expanded_bytes for r in rungs]
        self.assertEqual(sizes, sorted(sizes))
        self.assertGreaterEqual(len(rungs), 4)
        self.assertLess(sizes[0], 6 * 1024**3)
        self.assertGreater(sizes[-1], 150 * 1024**3)

    def test_every_committed_rung_has_its_forge_flags_and_an_unknown_repository_refuses(self):
        rungs = ladder.load_manifest(REPO_ROOT / "scripts/e2e/suites/transport/clone_ladder.tsv")
        for rung in rungs:
            with self.subTest(rung=rung.rung):
                serve = ladder.serve_flags(rung.repository)
                export = ladder.export_flags(rung.repository)
                self.assertIn("--pack-max-expanded-mib", serve)
                self.assertIn("--pack-max-expanded-mib", export)
                self.assertFalse(any(flag.startswith("--receive-") for flag in serve))
        # The asupersync forge serves a 35.1 MiB blob; its export must read it too.
        for flags in (ladder.serve_flags("asupersync"), ladder.export_flags("asupersync")):
            self.assertEqual(flags[flags.index("--pack-max-blob-mib") + 1], "128")
        for lookup in (ladder.serve_flags, ladder.export_flags):
            with self.assertRaises(ladder.LadderError):
                lookup("not-a-forge")

    def test_export_runs_on_the_forge_session_clock_given_before_the_subcommand(self):
        # fg export runs on the operator command clock (300 s unless fg --timeout-secs);
        # the ladder declares the clock each forge already grants a full served clone.
        for repository, clock in (("frankengit", "900"), ("asupersync", "3600")):
            with self.subTest(repository=repository):
                serve = ladder.serve_flags(repository)
                self.assertEqual(serve[serve.index("--session-timeout-secs") + 1], clock)
                self.assertEqual(ladder.export_command_clock(repository), clock)
                ids = ladder.RepoIds("aa" * 16, "bb" * 16, "cc" * 16)
                argv = ladder.export_argv("fg", Path("/s"), ids, Path("/p.pack"), repository)
                self.assertEqual(argv[:5], ["fg", "--timeout-secs", clock, "export", "/s"])
                self.assertEqual(argv[5:8], ["aa" * 16, "bb" * 16, "/p.pack"])
                self.assertEqual(tuple(argv[8:]), ladder.export_flags(repository))
        with self.assertRaises(ladder.LadderError):
            ladder.export_command_clock("not-a-forge")

    def test_the_smoke_repository_is_declared_with_the_base_flags(self):
        # clone_ladder_smoke.sh describes its rung as repository "generated";
        # without an entry its permitted twin fails as a harness error.
        smoke = (REPO_ROOT / "scripts/e2e/suites/transport/clone_ladder_smoke.sh").read_text()
        self.assertIn(f"--repository {ladder.SMOKE_REPOSITORY} ", smoke)
        self.assertEqual(ladder.serve_flags(ladder.SMOKE_REPOSITORY), ladder.BASE_SERVE_FLAGS)
        self.assertEqual(ladder.export_flags(ladder.SMOKE_REPOSITORY), ladder.export_flags("frankengit"))


class GitEnvironmentTest(unittest.TestCase):
    """The clean git environment keeps the exec path a relocated oracle needs."""

    def test_an_inherited_exec_path_survives_and_an_explicit_one_wins(self):
        home = Path("/nonexistent-home")
        saved = os.environ.get("GIT_EXEC_PATH")
        self.addCleanup(lambda: os.environ.__setitem__("GIT_EXEC_PATH", saved) if saved is not None
                        else os.environ.pop("GIT_EXEC_PATH", None))
        os.environ.pop("GIT_EXEC_PATH", None)
        self.assertNotIn("GIT_EXEC_PATH", ladder.GitClient("git", None, home).env())
        os.environ["GIT_EXEC_PATH"] = "/oracle/libexec/git-core"
        self.assertEqual(ladder.GitClient("git", None, home).env()["GIT_EXEC_PATH"],
                         "/oracle/libexec/git-core")
        self.assertEqual(ladder.GitClient("git", "/explicit", home).env()["GIT_EXEC_PATH"], "/explicit")
        # Everything else stays isolated from the caller.
        os.environ["GIT_DIR"] = "/caller-repo"
        self.addCleanup(os.environ.pop, "GIT_DIR", None)
        self.assertNotIn("GIT_DIR", ladder.GitClient("git", None, home).env())


class MissingRungTest(unittest.TestCase):
    """A rung without prepared storage fails the lane, and the lane still writes
    every stage of every rung (acceptance 2)."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="fg-ladder-missing-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def lane(self, prepared: tuple[str, ...]) -> tuple[int, list[dict]]:
        manifest = self.base / "ladder.tsv"
        rows = "".join(f"{name}\tfrankengit\t{'a' * 40}\t{n}\t{n * 2}\t{n * 3}\tfg-import\tsrc\n"
                       for n, name in ((10, "r1"), (20, "r2")))
        manifest.write_text("\t".join(ladder.MANIFEST_COLUMNS) + "\n" + rows)
        live = self.base / "live.tsv"
        live.write_text(f"storage\t{self.base / 'live-root'}\nlisten\t127.0.0.1:8091\n")
        fg = self.base / "fg"
        fg.write_bytes(b"never executed: no rung reaches a stage")
        root = self.base / "root"
        for name in prepared:
            (root / name / "storage").mkdir(parents=True)
            (root / name / "prepare.json").write_text("{}")
        out = self.base / "out.ndjson"
        args = argparse.Namespace(
            manifest=str(manifest), rungs=None, live_config=[str(live)], root=str(root),
            listen="127.0.0.1:0", stages="clone,export", git="git", git_exec_path=None,
            work=str(self.base / "work"), fg=str(fg), fg_sha="0" * 9, run_id="t", out=str(out))
        code = ladder.command_run(args)
        return code, [json.loads(line) for line in out.read_text().splitlines()]

    def test_a_missing_rung_fails_the_lane_and_every_rung_is_still_written(self):
        code, records = self.lane(prepared=())
        self.assertEqual(code, 1)
        self.assertEqual([(r["rung"], r["stage"]) for r in records],
                         [("r1", "clone"), ("r1", "export"), ("r2", "clone"), ("r2", "export")])
        for record in records:
            self.assertEqual((record["outcome"], record["failure_kind"]),
                             ("failure", "rung_storage_missing"))
            self.assertEqual(record["sha"], "0" * 9)

    def test_only_the_rung_without_storage_is_recorded_as_missing(self):
        # Twin: r2's storage exists, so it is not "missing"; with no source
        # repository behind it, its stages fail for that reason instead.
        code, records = self.lane(prepared=("r2",))
        self.assertEqual(code, 1)
        kinds = {(r["rung"], r["stage"]): r["failure_kind"] for r in records}
        self.assertEqual(kinds, {("r1", "clone"): "rung_storage_missing",
                                 ("r1", "export"): "rung_storage_missing",
                                 ("r2", "clone"): "expected_set_unavailable",
                                 ("r2", "export"): "expected_set_unavailable"})


class AdvertiseRetryTest(unittest.TestCase):
    """The advertise step retries only a logged cold-proof refusal (frankengit-xz5l),
    each time on a new server after a pause."""

    COLD = ("Smart HTTP upload discovery refused before response: verify visible upload-pack "
            "graph exhausted database runtime budget (deadline)\n")
    OTHER = "Smart HTTP upload discovery refused before response: MissingCanonicalObject(...)\n"

    def run_with(self, outcomes):
        """Run advertised_refs against fake listeners; outcomes are (exit, server log line)."""
        tmp = tempfile.TemporaryDirectory(prefix="fg-ladder-advertise-")
        self.addCleanup(tmp.cleanup)
        scratch = Path(tmp.name)
        servers, calls, pauses, stopped = [], [], [], []

        def start_server(fg, storage, run_dir, listen, flags, ids):
            stderr = run_dir / "serve.stderr"
            stderr.write_text("")
            server = ladder.Server.__new__(ladder.Server)
            object.__setattr__(server, "url", "http://127.0.0.1:1/repo.git")
            object.__setattr__(server, "token", "t")
            object.__setattr__(server, "stderr_path", stderr)
            servers.append(server)
            return server

        class FakeGit:
            def run(self, *args, check=True, timeout=None, input_text=None):
                exit_code, line = outcomes[len(calls)]
                calls.append(args)
                with servers[-1].stderr_path.open("a") as log:
                    log.write(line)
                stdout = "aa\trefs/heads/main\n" if exit_code == 0 else ""
                return ladder.subprocess.CompletedProcess(args, exit_code, stdout, "")

        saved = ladder.start_server, ladder.stop_server
        ladder.start_server = start_server
        ladder.stop_server = lambda server: stopped.append(server)
        attempts = []
        try:
            args = type("Args", (), {"fg": "fg"})()
            refs = ladder.advertised_refs(args, scratch, FakeGit(), None, (), attempts,
                                          pause=pauses.append)
        except ladder.LadderError as error:
            refs = error
        finally:
            ladder.start_server, ladder.stop_server = saved
        self.assertEqual(stopped, servers)  # every server started is stopped
        return refs, attempts, len(calls), servers, pauses

    def test_a_cold_refusal_is_retried_on_a_new_server_after_a_pause(self):
        refs, attempts, calls, servers, pauses = self.run_with([(128, self.COLD), (0, "")])
        self.assertEqual(refs, {"refs/heads/main": "aa"})
        self.assertEqual((calls, len(servers)), (2, 2))
        self.assertNotEqual(servers[0].stderr_path, servers[1].stderr_path)
        self.assertEqual(pauses, [ladder.ADVERTISE_RETRY_PAUSE_S])
        self.assertEqual([a["refusal"] for a in attempts], ["database_deadline", None])
        self.assertEqual([a["exit"] for a in attempts], [128, 0])

    def test_a_first_pass_is_one_attempt_without_a_pause(self):
        refs, attempts, calls, servers, pauses = self.run_with([(0, "")])
        self.assertEqual((refs, calls, len(servers), pauses), ({"refs/heads/main": "aa"}, 1, 1, []))
        self.assertIsNone(attempts[0]["refusal"])
        self.assertEqual(attempts[0]["visibility_reads"], [])

    def test_visibility_counters_are_scoped_to_each_listener_and_cannot_authorize_retry(self):
        def event(state, **extra):
            return json.dumps(dict(type="upload_visibility_reads", state=state, elapsed_us=15123,
                                   armed_us=15000, verified_bytes=937, body_reads=3,
                                   blob_headers=4, credited_headers=2) | extra, separators=(",", ":"))

        first = event("database_deadline", unwanted="private")
        later = event("complete", body_reads=9, armed_us=42000)
        log = "\n".join((self.COLD, first, later[:-1], event("complete", body_reads=-1),
                         event("complete", elapsed_us=True), event("unknown")))
        _, attempts, calls, _, _ = self.run_with([(128, log), (0, later)])
        self.assertEqual(calls, 2)
        self.assertEqual(attempts[0]["visibility_reads"], [
            dict(state="database_deadline", elapsed_us=15123, armed_us=15000, verified_bytes=937,
                 body_reads=3, blob_headers=4, credited_headers=2)])
        self.assertEqual(attempts[1]["visibility_reads"][0]["body_reads"], 9)
        refs, _, calls, _, _ = self.run_with([(128, first), (0, later)])
        self.assertIsInstance(refs, ladder.LadderError)
        self.assertEqual(calls, 1)

    def test_any_other_failure_is_not_retried(self):
        refs, attempts, calls, servers, pauses = self.run_with([(128, self.OTHER), (0, "")])
        self.assertIsInstance(refs, ladder.LadderError)
        self.assertEqual((calls, len(servers), pauses, attempts[0]["refusal"]), (1, 1, [], None))

    def test_cold_refusals_stop_after_the_attempt_limit_and_report_every_attempt(self):
        refs, attempts, calls, servers, pauses = self.run_with([(128, self.COLD)] * 4)
        self.assertIsInstance(refs, ladder.LadderError)
        self.assertEqual(calls, ladder.ADVERTISE_ATTEMPTS)
        self.assertEqual(len(pauses), ladder.ADVERTISE_ATTEMPTS - 1)
        self.assertTrue(all(a["refusal"] == "database_deadline" for a in attempts))
        self.assertIn('"refusal": "database_deadline"', str(refs))

if __name__ == "__main__":
    unittest.main()
