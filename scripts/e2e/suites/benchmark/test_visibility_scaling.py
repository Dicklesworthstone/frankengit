"""Regression for the visibility campaign's executable measurements."""
import hashlib
from pathlib import Path
import tempfile
import tracemalloc
import unittest

if __package__:
    from .visibility_scaling import exclude_base_pack, executable_digest, verify_selection, verify_selection_coverage
else:
    from visibility_scaling import exclude_base_pack, executable_digest, verify_selection, verify_selection_coverage


class ColdBaseTests(unittest.TestCase):
    @staticmethod
    def slot(storage, name, pack):
        # Only exercise fault injection here. The real cache writer and
        # parser run in the pinned second-parent campaign.
        path = storage / "received-pack-cache/v1/generated" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = b"FGRP0001" + bytes(54) + len(pack).to_bytes(8, "big") + hashlib.sha256(pack).digest() + pack
        path.write_bytes(raw + hashlib.sha256(raw).digest())
        return path

    def test_only_the_exact_base_is_set_aside_regardless_of_slot_number(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Path(tmp) / "storage"
            increment = self.slot(storage, "slot-00.rpack", b"increment")
            base = self.slot(storage, "slot-01.rpack", b"base")
            before = increment.read_bytes()
            original = base.read_bytes()
            args = [hashlib.sha256(x).hexdigest() for x in (b"base", b"increment")]
            self.assertTrue(exclude_base_pack(storage, *args))
            self.assertFalse(base.exists())
            self.assertEqual((storage.parent / "excluded-base.rpack").read_bytes(), original)
            self.assertEqual(increment.read_bytes(), before)
            self.assertFalse(exclude_base_pack(storage, *args))

    def test_missing_increment_unrecognized_or_damaged_records_stop_before_moving_the_base(self):
        for variant in ("absent", "other", "damaged", "duplicate", "symlink"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                storage = Path(tmp) / "storage"
                base = self.slot(storage, "slot-00.rpack", b"base")
                before = base.read_bytes()
                if variant != "absent":
                    extra = self.slot(storage, "slot-01.rpack", b"other" if variant == "other" else b"increment")
                    if variant == "damaged":
                        extra.write_bytes(extra.read_bytes()[:-1])
                    if variant == "duplicate":
                        self.slot(storage, "slot-02.rpack", b"base")
                    if variant == "symlink":
                        extra.with_name("slot-02.rpack").symlink_to(extra)
                with self.assertRaises(ValueError):
                    exclude_base_pack(storage, hashlib.sha256(b"base").hexdigest(),
                                      hashlib.sha256(b"increment").hexdigest())
                self.assertEqual(base.read_bytes(), before)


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
