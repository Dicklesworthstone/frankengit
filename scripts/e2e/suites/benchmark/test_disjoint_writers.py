"""Negative controls for the DISJOINT-001 evidence reader."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

if __package__:
    from .disjoint_writers import check_history, check_placement, created_refs, parse_batch
else:
    from disjoint_writers import check_history, check_placement, created_refs, parse_batch


def evidence(position, *sequences):
    header = f"evidence at {position} ({len(sequences)} decisions):\n"
    lines = [f"  seq={seq} tx=frankengit/ref-txn/v2/v1.0/alg:2/{seq:064x}"
             f" outcome=committed principal={'44'*16} auth=operator_assertion policy_profile=evaluated_ref_v1_1\n"
             for seq in sequences]
    return (header + "".join(lines)).encode()


class WriterEvidenceTests(unittest.TestCase):
    def test_bulk_receive_requires_one_segment_and_no_loose_or_staged_copies(self):
        rows = []
        with TemporaryDirectory() as tmp:
            node = Path(tmp)
            (node / "staging").mkdir()
            loose = node / "objects" / "namespace" / "0001"
            loose.mkdir(parents=True)
            seed = {f"{n:040x}" for n in range(3)}
            for oid in seed:
                (loose / oid).write_bytes(b"seed")
            objects = seed | {f"{n:040x}" for n in range(3, 69)}

            def read():
                check_placement(node, seed, objects, "multi-ref", lambda **row: rows.append(row))

            with self.assertRaises(AssertionError):
                read()
            segments = node / "segments" / "namespace"
            segments.mkdir(parents=True)
            (segments / ("a" * 64 + ".seg")).write_bytes(b"segment")
            read()
            self.assertEqual(rows[-1]["segment_bytes"], 7)
            for residue in (loose / f"{3:040x}", node / "staging" / "tmp.stage",
                            segments / ("b" * 64 + ".seg")):
                with self.subTest(residue=residue):
                    residue.write_bytes(b"extra")
                    with self.assertRaises(AssertionError):
                        read()
                    residue.unlink()

    def test_every_created_ref_has_the_requested_source_and_destination(self):
        refs = ["refs/heads/a", "refs/heads/b"]
        a = b"*\trefs/heads/a:refs/heads/a\t[new branch]\n"
        b = b"*\trefs/heads/b:refs/heads/b\t[new branch]\n"
        self.assertTrue(created_refs(b"To target\n" + b + a + b"Done\n", refs))
        for bad in (a, a + a, b + a + b, a + b.replace(b"b:", b"a:"),
                    a + b.replace(b"/b\t", b"/a\t"), a + b.replace(b"*", b"!")):
            self.assertFalse(created_refs(bad, refs))

    def test_exact_position_sequence_commit_and_actor(self):
        raw = evidence("latest", 2, 3)
        self.assertEqual(len(parse_batch(raw, "latest", 3)), 2)
        for old, replacement in ((b"latest", b"decision:3"), (b"2 decisions", b"1 decisions"),
                                 (b"seq=2", b"seq=3"), (b"seq=3", b"seq=4"),
                                 (b"committed", b"refused"), (b"principal=4", b"principal=3"),
                                 (b"operator_assertion", b"historical_unrecorded"),
                                 (b"evaluated_ref_v1_1", b"evaluated_ref_v1_1 refusal=Other")):
            with self.subTest(field=old), self.assertRaises(AssertionError):
                parse_batch(raw.replace(old, replacement), "latest", 3)

    def test_batch_boundaries_seed_and_unique_ids_across_heads(self):
        heads = {"latest": evidence("latest", 3, 4),
                 "decision:2": evidence("decision:2", 2), "decision:1": evidence("decision:1", 1)}
        events = []

        def read(mapping, mode="parallel"):
            check_history(lambda *args: mapping[args[-2]], "fg", "node", 3, mode,
                          lambda **row: events.append(row))

        read(heads)
        self.assertEqual(events[-1]["push_batch_sizes"], [1, 2])
        self.assertEqual(events[-1]["unique_transactions"], 4)
        with self.assertRaises(AssertionError):
            read(heads, "serial")
        with self.assertRaises(AssertionError):
            read(heads, "multi-ref")
        with self.assertRaises(AssertionError):
            read({**heads, "decision:2": heads["decision:2"].replace(b"0002 outcome", b"0003 outcome")})
        with self.assertRaises(AssertionError):
            read({**heads, "decision:2": evidence("decision:2", 1, 2)})
        singletons = {**heads, "latest": evidence("latest", 4), "decision:3": evidence("decision:3", 3)}
        read(singletons, "serial")
        with self.assertRaises(AssertionError):
            read(singletons, "multi-ref")

    def test_single_session_publishes_full_chunks_then_the_remainder(self):
        def read(sizes):
            end = sum(sizes) + 1
            heads = {}
            for size in reversed([1] + sizes):
                position = "latest" if not heads else f"decision:{end}"
                heads[position] = evidence(position, *range(end - size + 1, end + 1))
                end -= size
            check_history(lambda *args: heads[args[-2]], "fg", "node", sum(sizes), "multi-ref",
                          lambda **row: None)

        for good in ([1], [63], [64], [64, 1], [64, 64], [64, 64, 1]):
            read(good)
        for bad in ([65], [1, 64], [32, 32], [64, 1, 64]):
            with self.subTest(sizes=bad), self.assertRaises(AssertionError):
                read(bad)


if __name__ == "__main__":
    unittest.main()
