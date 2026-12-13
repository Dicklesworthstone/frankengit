"""Regression for the visibility campaign's executable measurements."""
import hashlib
from pathlib import Path
import tempfile
import tracemalloc
import unittest

if __package__:
    from .visibility_scaling import executable_digest
else:
    from visibility_scaling import executable_digest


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
