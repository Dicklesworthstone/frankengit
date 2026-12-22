#!/usr/bin/env python3
"""Tests for the parts of generated_sessions.py that need no server."""

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generated_sessions as sessions  # noqa: E402

INFINITY = float("inf")


class Shrinking(unittest.TestCase):
    def test_keeps_only_the_steps_that_matter(self) -> None:
        steps = [("commit", number, 0, 0) for number in range(40)]
        needed = {steps[3], steps[17], steps[31]}
        tried = []

        def still_fails(candidates):
            tried.extend(candidates)
            return [needed <= set(candidate) for candidate in candidates]

        self.assertEqual(sessions.shrink(steps, still_fails), (sorted(needed), True))
        self.assertLess(len(tried), 150)

    def test_leaves_a_session_that_only_fails_whole(self) -> None:
        steps = [("commit", number, 0, 0) for number in range(5)]
        self.assertEqual(sessions.shrink(steps, lambda candidates: [False] * len(candidates)), (steps, True))

    def test_stops_at_the_deadline_and_says_so(self) -> None:
        steps = [("commit", number, 0, 0) for number in range(5)]
        self.assertEqual(sessions.shrink(steps, lambda candidates: self.fail("nothing may run after the deadline"), 0.0), (steps, False))


class Generator(unittest.TestCase):
    def test_a_seed_always_gives_the_same_steps(self) -> None:
        self.assertEqual(sessions.steps_of(7, 35), sessions.steps_of(7, 35))
        self.assertNotEqual(sessions.steps_of(7, 35), sessions.steps_of(8, 35))

    def test_every_regression_names_known_steps(self) -> None:
        intended = {rule.name for rule in sessions.intended_list(sessions.INTENDED)}
        for name, _, formats, transport, expected, steps in sessions.table(sessions.REGRESSIONS, 6):
            with self.subTest(name):
                self.assertIn(transport, sessions.TRANSPORTS)
                self.assertTrue(formats == "both" or set(formats.split(",")) <= set(sessions.FORMATS))
                self.assertIn(expected, intended | {"same"})
                self.assertLessEqual({step for step, *_ in json.loads(steps)}, set(sessions.STEPS))


class IntendedDifferences(unittest.TestCase):
    def test_a_rule_covers_its_own_kind_and_no_other(self) -> None:
        rules = sessions.intended_list(sessions.INTENDED)
        self.assertEqual(sessions.judge("fetch of one commit id, protocol 2 | not our ref", "ssh", rules), "unreachable-want")
        for other in ("fetch of one commit id, protocol 0 | not our ref", "clone | not our ref",
                      "fetch of one commit id, protocol 2 | not our ref, HTTP 500", "fetch of one commit id, protocol 2: objects | "):
            self.assertIsNone(sessions.judge(other, "ssh", rules), other)

    def test_one_fault_has_one_name_in_every_session(self) -> None:
        def kind(oid: str, port: int) -> str:
            text = sessions.masked(f"fatal: http://127.0.0.1:{port}/r.git: {oid}: upload-pack: not our ref")
            return sessions.Difference("fetch", [0, ""], [128, text]).kind()

        self.assertEqual(kind("a" * 40, 12000), kind("b" * 40, 13000))

    def test_the_ssh_programs_own_lines_do_not_count(self) -> None:
        refusal = "fatal: remote error: no such thing\n"
        late = "Read from remote host 127.0.0.1: Connection reset by peer\r\nclient_loop: send disconnect: Broken pipe\r\n" + refusal
        self.assertEqual(sessions.masked(late), refusal)


class Linearizability(unittest.TestCase):
    HISTORY = [
        ("ok", "0", "a", 0.0, 1.0),
        ("read", "a", None, 0.5, 1.5),
        ("ok", "a", "b", 2.0, 3.0),
        ("ok", "b", "c", 4.0, 5.0),
        ("read", "c", None, 6.0, 7.0),
    ]

    def test_accepts_a_history_that_fits(self) -> None:
        self.assertTrue(sessions.linearizable(self.HISTORY, "0")[0])

    def test_finds_a_lost_acknowledged_push(self) -> None:
        self.assertFalse(sessions.linearizable(self.HISTORY[:2] + self.HISTORY[3:], "0")[0])

    def test_finds_a_read_that_goes_back_in_time(self) -> None:
        self.assertFalse(sessions.linearizable([*self.HISTORY, ("read", "a", None, 8.0, 9.0)], "0")[0])

    def test_a_cut_off_push_took_effect_or_did_not(self) -> None:
        cut = ("unknown", "c", "d", 8.0, INFINITY)
        for seen in ("c", "d"):
            read = ("read", seen, None, 9.0, 10.0)
            self.assertTrue(sessions.linearizable([*self.HISTORY, cut, read], "0")[0], seen)
        self.assertFalse(sessions.linearizable([*self.HISTORY, cut, ("read", "e", None, 9.0, 10.0)], "0")[0])


if __name__ == "__main__":
    unittest.main()
