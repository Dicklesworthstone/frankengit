"""Regression for the visibility campaign's executable measurements."""
import hashlib
from pathlib import Path
import tempfile
import tracemalloc
import unittest

if __package__:
    from .visibility_scaling import executable_digest, verify_selection, verify_selection_coverage
else:
    from visibility_scaling import executable_digest, verify_selection, verify_selection_coverage


class SelectionTests(unittest.TestCase):
    def test_only_uninstrumented_controls_can_omit_every_trace(self):
        verify_selection_coverage(54, 0, False)
        for strict in (False, True):
            verify_selection_coverage(54, 54, strict)
            for observed in (1, 53, 55):
                with self.assertRaises(ValueError):
                    verify_selection_coverage(54, observed, strict)
        with self.assertRaises(ValueError):
            verify_selection_coverage(54, 0, True)
        with self.assertRaises(ValueError):
            verify_selection_coverage(0, 0, True)

    def test_must_match_independent_client_inventory_and_restart_path(self):
        ordinary = dict(state="walk", elapsed_us=10, selected=13, held=0, expanded_bytes=78761)
        verify_selection(ordinary, "fresh-fetch", True, 13, 0, 78761)
        reused = dict(ordinary, state="tip")
        verify_selection(reused, "fresh-fetch", False, 13, 0, 78761)
        verify_selection(reused, "repeat-fetch", True, 13, 0, 78761)
        for wrong in [dict(selected=12), dict(held=1), dict(expanded_bytes=78760),
                      dict(elapsed_us=-1), dict(elapsed_us=True), dict(state="tip")]:
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                verify_selection({**ordinary, **wrong}, "fresh-fetch", True, 13, 0, 78761)
        with self.assertRaises(ValueError):
            verify_selection(ordinary, "repeat-fetch", True, 13, 0, 78761)

    def test_advance_requires_the_exact_previous_closure(self):
        change = dict(state="change", elapsed_us=0, selected=2, held=11, expanded_bytes=221)
        for label in ("incremental-fetch", "prior-incremental", "rollover-incremental"):
            verify_selection(change, label, True, 2, 11, 221)
            with self.assertRaises(ValueError):
                verify_selection(dict(change, state="walk"), label, True, 2, 11, 221)
            with self.assertRaises(ValueError):
                verify_selection(change, label, True, 2, 10, 221)


class ExecutableDigestTests(unittest.TestCase):
    def test_hashes_the_tail_without_allocating_the_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "binary"
            chunk = bytes(range(256)) * 256
            expected = hashlib.sha256()
            with path.open("xb") as stream:
                for part in [chunk] * 128 + [b"\0tail\xff"]:
                    stream.write(part)
                    expected.update(part)

            tracemalloc.start()
            try:
                actual = executable_digest(path)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(actual, expected.hexdigest())
            self.assertLess(peak, 2 * 1024 * 1024)  # The input is over 8 MiB.


if __name__ == "__main__":
    unittest.main()
