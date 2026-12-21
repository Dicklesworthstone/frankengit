#!/usr/bin/env python3
"""Unit tests for scripts/e2e/suites/benchmark/perf_targets.py (x2mv.4.63)."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from fractions import Fraction
from pathlib import Path
from unittest.mock import patch

import independent_replay as replay
import perf_targets as pt
import perf_transport as transport


REPO_ROOT = Path(__file__).resolve().parents[4]


class PerfTargetsUnitTests(unittest.TestCase):
    def forge_pages(self, fmt="sha1"):
        issues = pt.expected_perf007_issues(128, pt.PRINCIPAL_HEX)
        width = 40 if fmt == "sha1" else 64
        prs = pt.expected_perf007_prs([("writer", "a" * width)] * 26, 26, "b" * width, pt.PRINCIPAL_HEX)
        fixture = pt.ForgeFixture("31" * 16, fmt, issues, prs)
        pulls = []
        for pr in prs:
            row = {k: pr[k] for k in ("number", "version", "kind", "state", "last_action", "opened_by")}
            pulls.append(dict(row, data={k: v for k, v in pr.items() if k not in row}))
        pages = []
        for rows, key, name, scope in (
            (issues, "issues", "issue_page", "repository_issues"),
            (pulls, "pull_requests", "pull_request_page", "native_prs_and_merge_receipts"),
        ):
            for start in range(0, len(rows), 25):
                window = rows[start:start + 25]
                more = start + 25 < len(rows)
                pages.append(dict(
                    type=name, scope=scope, schema_version=1, node_closed=True,
                    source_head="frankengit/authority-head/v1/v1.0/alg:2/" + "1" * 64,
                    snapshot_token="alg:2:" + "1" * 64, tenant_id=pt.TENANT_HEX,
                    repository_id=fixture.repo_id, object_format=fmt, after=start,
                    count=len(window), limit=25, has_more=more, next_after=start + 25 if more else None,
                    **{key: window},
                ))
        return fixture, deepcopy(pages)

    def read_pages(self, fixture, pages, before=None):
        responses = [(0, json.dumps(p), "", i + 1) for i, p in enumerate(pages)]
        with patch.object(pt, "run_cmd", side_effect=responses) as run:
            observation = pt.read_forge(Path("fg"), Path("node"), fixture, before=before)
        return observation, [args.args[0] for args in run.call_args_list]

    def test_forge_follows_exact_windows_pinned_across_surfaces_and_restore(self):
        for fmt in ("sha1", "sha256"):
            fixture, pages = self.forge_pages(fmt)
            before, calls = self.read_pages(fixture, pages)
            self.assertEqual(before["issue_page_ms"], [1, 2, 3, 4, 5, 6])
            self.assertEqual(before["pr_page_ms"], [7, 8])
            self.assertNotIn("--expected-head", calls[0])
            self.assertEqual([int(c[c.index("--after") + 1]) for c in calls], [0, 25, 50, 75, 100, 125, 0, 25])
            after, restored = self.read_pages(fixture, pages, before)
            self.assertEqual(after, before)
            for cmd in calls[1:] + restored:
                self.assertEqual(cmd[cmd.index("--expected-head") + 1], before["snapshot_token"])
                self.assertEqual(cmd[cmd.index("--object-format") + 1], fmt)

    def test_forge_rejects_cursor_order_and_head_faults(self):
        fixture, pages = self.forge_pages()
        for idx, field, value in (
            (0, "next_after", 26), (1, "after", 0), (5, "has_more", True),
            (6, "has_more", 1), (7, "next_after", 25), (0, "snapshot_token", ""),
            (6, "source_head", "other"), (2, "issues", pages[1]["issues"]),
            (6, "pull_requests", pages[6]["pull_requests"][::-1]),
        ):
            altered = deepcopy(pages)
            altered[idx][field] = value
            with self.subTest(idx=idx, field=field), self.assertRaises(transport.Incomplete):
                self.read_pages(fixture, altered)
        del pages[-1]["next_after"]
        with self.assertRaises(transport.Incomplete):
            self.read_pages(fixture, pages)

    def test_restore_refuses_missing_issue_or_changed_unprojected_pr_field(self):
        fixture, pages = self.forge_pages("sha256")
        before, _ = self.read_pages(fixture, pages)
        missing = deepcopy(pages)
        missing[5]["issues"].pop()
        missing[5]["count"] -= 1
        with self.assertRaisesRegex(transport.Incomplete, "issue_page"):
            self.read_pages(fixture, missing, before)
        pages[-1]["pull_requests"][0]["data"]["labels"] = ["changed"]
        with self.assertRaisesRegex(transport.Incomplete, "pr.*snapshot"):
            self.read_pages(fixture, pages, before)

    def test_direct_clone_bypasses_meter_and_validates_exact_checkout(self):
        client = Path("fresh")
        with patch.object(transport, "PinnedGit") as git, patch.object(pt, "verify_client") as verify, \
                patch.object(transport, "CloneMeter", side_effect=AssertionError("proxied")):
            git.run.return_value = (0, "", "", 17)
            verify.return_value = {"fsck_ms": 400}
            result = pt.direct_clone(git, client, "http://127.0.0.1:9/", "tip", {"oid"}, {})
            self.assertEqual(result["clone_ms"], 17)
            self.assertEqual(git.run.call_args.args[0], ["clone", "--quiet", "http://127.0.0.1:9/", "fresh"])
            self.assertTrue(git.run.call_args.kwargs["authenticated"])
            verify.assert_called_once_with(git, client, "tip", {"oid"}, tags={})

    def test_genesis_pins_match_context_packet_identity_without_measurement_fields(self):
        replies = []
        for kind in ("index", "symbol_index"):
            doc = dict(type=kind + "_activation", source_commit="tip", root_tree="tree",
                       index_number=1, index_token=kind, snapshot_token="head",
                       repository_transaction_created=False)
            replies.append((0, json.dumps(doc), "", 3))
        with patch.object(pt, "run_cmd", side_effect=replies):
            result = pt.activate_indexes(Path("fg"), Path("store"), "repo", "tip", "tree")
        self.assertEqual(result["index"], {"index_number": 1, "index_token": "index"})
        self.assertEqual(result["symbol-index"], {"index_number": 1, "index_token": "symbol_index"})
        self.assertEqual(result["lag_ms"], 6)

    def test_refresh_uses_both_pins_and_refuses_stale_or_full_rebuild_receipts(self):
        def receipt(name, token, **fields):
            doc = dict(type=name, source_commit="new", root_tree="tree", index_number=2,
                       index_token=token, snapshot_token="head", repository_transaction_created=False,
                       **fields)
            return (0, json.dumps(doc), "", 5)

        cold = {"index": {"index_number": 1, "index_token": "old-lex"},
                "symbol-index": {"index_number": 1, "index_token": "old-sym"}, "snapshot_token": "old"}
        docs = [receipt("index_refresh", "lex", reused_documents=3, rebuilt_documents=1),
                receipt("symbol_index_refresh", "sym", reused_files=2, source_blobs_read=1)]
        with patch.object(pt, "run_cmd", side_effect=docs) as run:
            warm = pt.activate_indexes(Path("fg"), Path("store"), "repo", "new", "tree", cold)
        self.assertEqual(warm["lag_ms"], 10)
        self.assertEqual(warm["index"], {"index_number": 2, "index_token": "lex"})
        self.assertEqual(warm["measurements"]["index"]["reused_documents"], 3)
        self.assertEqual(warm["measurements"]["symbol-index"]["elapsed_ms"], 5)
        self.assertEqual([c.args[0][-2:] for c in run.call_args_list],
                         [["refresh", "old-lex"], ["refresh", "old-sym"]])
        for i, key, value in ((0, "index_number", 1), (0, "index_token", "old-lex"),
                              (1, "source_commit", "old"), (0, "reused_documents", 0),
                              (1, "reused_files", False), (1, "snapshot_token", "drift"),
                              (1, "repository_transaction_created", True)):
            bad = docs.copy()
            bad[i] = (0, json.dumps({**json.loads(bad[i][1]), key: value}), "", 5)
            with self.subTest(key=key), patch.object(pt, "run_cmd", side_effect=bad), \
                    self.assertRaises(transport.Incomplete):
                pt.activate_indexes(Path("fg"), Path("store"), "repo", "new", "tree", cold)

    def test_specified_miss_enforcement_and_smoke_provenance(self):
        row = pt.load_performance_targets(REPO_ROOT / "registries/performance_targets.tsv")[0]
        row = replace(row, status="specified")
        missed = pt.RowMeasurement(row, "ms", [10**8], [10**8], True, "exact")
        hw = dict(os="linux", arch="x86_64", nvme_observed=True, cpu_model="x", ram_gib=64)
        for strict, state in ((False, "advisory_specified"), (True, "enforced_active")):
            args = Namespace(smoke=True, strict_thresholds=strict, fg="fg")
            report, _ = pt.prepare_report(args, [missed], "abc", False, "0" * 64, {}, "", {}, hw)
            self.assertIs(report["gzl_smoke_mode"], True)
            self.assertEqual(report["threshold_enforcement_state"], state)
            self.assertEqual(report["active_threshold_failures"], int(strict))
            self.assertEqual(report["specified_threshold_exceeded"], int(not strict))
            self.assertEqual(report["rows"][0]["verdict"], "THRESHOLD_EXCEEDED")

    def test_byte_thresholds_use_exact_order_statistics_and_never_round_down_a_miss(self):
        rows = {r.row_id: r for r in pt.load_performance_targets(REPO_ROOT / "registries/performance_targets.tsv")}
        for name, limit in (("PERF-002", 160), ("PERF-010", 500)):
            for denominator in (10000, 10**18):
                exact = denominator * limit // 100
                for offset in (-1, 0, 1):
                    ratio = pt.byte_percent(exact + offset, denominator)
                    stats = pt.summarize_samples([pt.byte_percent(limit - 1, 100),
                                                  pt.byte_percent(limit + 1, 100), ratio])
                    self.assertEqual(stats["p50"], Fraction(100 * (exact + offset), denominator))
                    self.assertEqual(pt.evaluate_threshold(rows[name], stats, {})[0], offset <= 0)
                    self.assertIsInstance(json.loads(json.dumps(stats, default=pt.json_percent))["p50"],
                                          (float, int))
        for bad in (0, -1, 2**64, True, 1.5):
            with self.assertRaises(transport.Incomplete):
                pt.byte_percent(1, bad)
            with self.assertRaises(transport.Incomplete):
                pt.byte_percent(bad, 1)

    def test_egress_uses_the_replayed_clone_and_rejects_a_changed_request(self):
        requests = [dict(method="GET", protocol="version=2", request_bytes=0, request_sha256="a"*64,
                         request_encoding="identity"),
                    dict(method="POST", protocol="version=2", request_bytes=48, request_sha256="b"*64,
                         request_encoding="gzip")]
        served = dict(http_bytes=16001, requests_detail=requests)
        paired = dict(http_bytes=10000, requests_detail=requests)
        natural = dict(http_bytes=12000, requests_detail=[requests[0], dict(requests[1], request_bytes=55)])
        observation = dict(fg=served, upstream=natural, upstream_same_requests=paired)
        self.assertEqual(pt.paired_upload_percent(observation), Fraction(16001, 100))
        for altered in ([], requests[:1], requests[::-1], natural["requests_detail"],
                        [requests[0], dict(requests[1], request_sha256="c"*64)],
                        [requests[0], dict(requests[1], request_encoding="identity")],
                        [requests[0], dict(requests[1], protocol="version=1")]):
            paired["requests_detail"] = altered
            with self.assertRaises(transport.Incomplete):
                pt.paired_upload_percent(observation)

    def test_both_histories_use_the_recorded_bytes_and_regular_file_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = {name: f"// {name}\n".encode() for name in pt.CORPUS_FILES}
            digests = {name: hashlib.sha256(data).hexdigest() for name, data in sources.items()}
            for name, data in sources.items():
                source = root / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(data)
                source.chmod(0o755)
            snapshot = pt.capture_corpus(root, digests)
            for fmt in ("sha1", "sha256"):
                dst = root / fmt
                pt.seed_corpus(snapshot, dst)
                for name, data in sources.items():
                    self.assertEqual((dst / name).read_bytes(), data)
                    self.assertEqual(stat.S_IMODE((dst / name).stat().st_mode), 0o644)
                    (root / name).write_bytes(b"// changed between histories\n")
            with self.assertRaises(FileExistsError):
                pt.seed_corpus(snapshot, dst)
            with self.assertRaisesRegex(transport.Incomplete, "corpus input"):
                pt.capture_corpus(root, digests)

    def test_corpus_capture_requires_recorded_digest_and_bounded_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            name = pt.CORPUS_FILES[0]
            path = root / name
            path.parent.mkdir(parents=True)
            path.write_bytes(b"input")
            with self.assertRaisesRegex(transport.Incomplete, "corpus input"):
                pt.capture_corpus(root, {})
            data = b"x" * pt.MAX_CORPUS_FILE_BYTES
            path.write_bytes(data)
            digests = {name: hashlib.sha256(data).hexdigest()}
            for other in pt.CORPUS_FILES[1:]:
                (root / other).write_bytes(b"input")
                digests[other] = hashlib.sha256(b"input").hexdigest()
            self.assertEqual(pt.capture_corpus(root, digests)[0], (name, data))
            data += b"x"
            path.write_bytes(data)
            with self.assertRaisesRegex(transport.Incomplete, "too large"):
                pt.capture_corpus(root, {name: hashlib.sha256(data).hexdigest()})

    def test_corpus_ref_parity_includes_both_symbolic_heads_and_all_names(self):
        for width in (40, 64):
            tip = "a" * width
            head = f"HEAD\t{tip}\trefs/heads/main\n"
            main = f"refs/heads/main\t{tip}\t\n"
            remote_head = f"refs/remotes/origin/HEAD\t{tip}\trefs/remotes/origin/main\n"
            remote = f"refs/remotes/origin/main\t{tip}\t\n"
            tag = f"refs/tags/alias\t{tip}\t\n"
            source = head + main
            clone = source + remote_head + remote
            pt.check_corpus_refs(source, tip, cloned=False)
            pt.check_corpus_refs(clone, tip, cloned=True)
            for cloned, listing in ((False, source), (True, clone)):
                for changed in (listing + tag, listing + main, listing.replace(main, tag),
                                listing.replace(head, ""), listing.replace(head, f"HEAD\t{tip}\t\n"),
                                listing.replace(head, head.replace("main", "other")),
                                listing.replace(main, main.replace(tip, "b" * width))):
                    with self.subTest(changed=changed), self.assertRaises(transport.Incomplete):
                        pt.check_corpus_refs(changed, tip, cloned=cloned)
            for changed in (source, clone.replace(remote_head, ""),
                            clone.replace(remote_head, remote_head.replace("origin/main", "origin/other")),
                            clone.replace(remote, remote.replace(tip, "b" * width))):
                with self.subTest(changed=changed), self.assertRaises(transport.Incomplete):
                    pt.check_corpus_refs(changed, tip, cloned=True)

    def test_fetch_updates_only_remote_tracking_refs_and_requires_exact_objects(self):
        for width in (40, 64):
            base, tip, tree, other = (c * width for c in "abcd")
            refs = (f"HEAD\t{base}\trefs/heads/main\nrefs/heads/main\t{base}\t\n"
                    f"refs/remotes/origin/HEAD\t{tip}\trefs/remotes/origin/main\n"
                    f"refs/remotes/origin/main\t{tip}\t\n")
            expected = {base, tip, tree}
            pt.check_client_history(refs, expected.copy(), tip, expected, local_tip=base)
            for changed in (refs.replace(tip, base), refs.replace(base, tip),
                            refs + f"refs/remotes/origin/additional\t{other}\t\n",
                            refs.replace("origin/HEAD", "origin/alias"),
                            refs.replace("origin/main\n", "origin/other\n")):
                with self.subTest(changed=changed), self.assertRaisesRegex(transport.Incomplete, "refs"):
                    pt.check_client_history(changed, expected, tip, expected, local_tip=base)
            for wrong in ({base, tip}, expected | {other}, {base, tip, other}):
                with self.subTest(wrong=wrong), self.assertRaisesRegex(transport.Incomplete, "objects"):
                    pt.check_client_history(refs, wrong, tip, expected, local_tip=base)

    def test_restored_clone_binds_main_writer_tips_and_reachable_objects(self):
        tip, a, b, tree = (c * 40 for c in "abcd")
        writers = {"agent-lane-1": b, "agent-lane-0": a}
        oids = {tip, a, b, tree}
        head = f"HEAD\t{tip}\trefs/heads/main\nrefs/heads/main\t{tip}\t\n"
        remote = f"refs/remotes/origin/HEAD\t{tip}\trefs/remotes/origin/main\n"
        first = f"refs/remotes/origin/agent-lane-0\t{a}\t\n"
        second = f"refs/remotes/origin/agent-lane-1\t{b}\t\n"
        main = f"refs/remotes/origin/main\t{tip}\t\n"
        listing = head + remote + first + second + main
        pt.check_restored_clone(listing, oids.copy(), tip, writers, oids)
        swapped = listing.replace(first, first.replace(a, b)).replace(second, second.replace(b, a))
        for changed in (swapped, listing.replace(first, ""), listing + main,
                        listing + f"refs/remotes/origin/other\t{tip}\t\n",
                        listing.replace(remote, remote.replace("origin/main", "origin/agent-lane-1"))):
            with self.subTest(refs=changed), self.assertRaisesRegex(transport.Incomplete, "restored.*refs"):
                pt.check_restored_clone(changed, oids, tip, writers, oids)
        for changed in (oids - {tree}, oids | {"e"*40}, (oids - {tree}) | {"e"*40}):
            with self.subTest(oids=changed), self.assertRaisesRegex(transport.Incomplete, "restored.*objects"):
                pt.check_restored_clone(listing, changed, tip, writers, oids)

    def test_restore_requires_matching_archive_and_closed_native_receipts(self):
        common = dict(schema_version=1, tenant_id=pt.TENANT_HEX, repository_id="repo", object_format="sha1",
                      complete=True, object_graph_verified=True, node_closed=True)
        archive = dict(common, incarnation_id="inc", sha256="a"*64, head_generation=42, objects=181,
                       references=5, payload_bytes=12345, original_payload_commitments_verified=True,
                       scope="authority_and_selected_git_objects")
        receipts = [
            dict(archive, type="repository_source_backup_export", bytes=70000, source_head_revalidated=True),
            dict(archive, type="repository_source_backup_verify", archive_bytes=70000, verification_instance=910,
                 authority_import_verified=True, scratch_removed=True, destination_authority_published=False),
            dict(archive, type="repository_source_backup_restore", archive_bytes=70000, destination_instance=960,
                 reopened_and_verified=True, already_published=False, routing_published=False),
            dict(common, type="repository_fsck", scope="authority_selected_objects", authority_generation=42,
                 objects_verified=181, payload_bytes_verified=12345, references_checked=5,
                 head_revalidated=True, repository_changed=False),
        ]
        expected = dict(repo_id="repo", incarnation="inc", archive_sha="a"*64, archive_bytes=70000,
                        objects=181, refs=5, verify_instance=910, restore_instance=960)
        pt.check_restore_receipts(*receipts, **expected)
        for i, receipt in enumerate(receipts):
            for field in receipt:
                altered = receipts.copy()
                altered[i] = receipt.copy()
                del altered[i][field]
                with self.subTest(stage=i, missing=field), self.assertRaises(transport.Incomplete):
                    pt.check_restore_receipts(*altered, **expected)
        for i, field, value in ((0, "head_generation", True), (1, "verification_instance", 911),
                                (2, "sha256", "b"*64), (2, "incarnation_id", "other"), (2, "node_closed", 1),
                                (3, "objects_verified", 182), (3, "authority_generation", 43)):
            altered = receipts.copy()
            altered[i] = receipts[i] | {field: value}
            with self.subTest(stage=i, field=field), self.assertRaises(transport.Incomplete):
                pt.check_restore_receipts(*altered, **expected)

    def test_interrupt_with_partial_request_reaps_listener_and_preserves_original_error(self):
        with socket.socket() as client:
            with self.assertRaisesRegex(InterruptedError, "owner stopped"):
                with transport.CloneMeter(lambda *_: self.fail("request was incomplete")) as meter:
                    client.connect(meter.listener.getsockname())
                    client.sendall(b"GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\n")
                    with meter.active:
                        self.assertTrue(meter.active.wait_for(lambda: meter.client is not None, timeout=2))
                    start = time.monotonic()
                    raise InterruptedError("owner stopped")
            self.assertLess(time.monotonic() - start, 2)
            self.assertFalse(meter.thread.is_alive())
            self.assertEqual(meter.messages, [])

    def test_server_shutdown_requires_one_balanced_drain_receipt(self):
        valid = dict(type="smart_http_drained", schema_version=1, accepted=3,
                     completed_transports=3, refused_transports=0)
        line = json.dumps(valid).encode() + b"\n"
        self.assertEqual(pt.listener_drain(line, 3), valid)
        refused = dict(valid, completed_transports=2, refused_transports=1)
        self.assertEqual(pt.listener_drain(json.dumps(refused).encode(), None), refused)
        for invalid in (b"", line + line, b"{}", b"null", b"{",
                        *(json.dumps(value).encode() for value in (
                            refused, dict(valid, accepted=4), dict(valid, accepted=2),
                            dict(valid, completed_transports=4, refused_transports=-1),
                            dict(valid, refused_transports=False), dict(valid, schema_version=2)))):
            with self.assertRaises(transport.Incomplete):
                pt.listener_drain(invalid, 3)
        with self.assertRaises(transport.Incomplete):
            pt.listener_drain(line, 2)

    def test_continuous_partial_response_cannot_extend_clone_deadline(self):
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"
        with socket.create_server(("127.0.0.1", 0)) as server, ThreadPoolExecutor(1) as worker:
            server.settimeout(2)
            url = f"http://127.0.0.1:{server.getsockname()[1]}/repo.git"
            exchange = transport.fg_response(url, "test")

            def serve(slow):
                with server.accept()[0] as client:
                    client.settimeout(2)
                    with client.makefile("rb") as reader:
                        while reader.readline() not in (b"", b"\r\n"):
                            pass
                    if not slow:
                        client.sendall(response)
                        return
                    for _ in range(100):
                        try:
                            client.sendall(b"x")
                        except (BrokenPipeError, ConnectionResetError):
                            return
                        time.sleep(0.01)
                    self.fail("slow writer finished without a deadline")

            args = ("GET", "/info/refs?service=git-upload-pack", b"", "version=2")
            normal = worker.submit(serve, False)
            self.assertEqual(exchange(*args), response)
            normal.result(timeout=2)
            slow = worker.submit(serve, True)
            with patch.object(transport, "EXCHANGE_TIMEOUT", 0.3):
                with self.assertRaisesRegex(transport.Incomplete, "deadline"):
                    exchange(*args)
            slow.result(timeout=2)

    def test_cancelled_client_drains_without_a_sample(self):
        def unreachable(*args):
            self.fail("incomplete request must not reach either Git service")

        with self.assertRaisesRegex(transport.Incomplete, "short clone request"):
            with transport.CloneMeter(unreachable) as meter:
                with socket.create_connection(meter.listener.getsockname(), timeout=2) as conn:
                    conn.sendall(b"POST /repo.git/git-upload-pack HTTP/1.1\r\nContent-Length: 50\r\n\r\npart")
                    conn.shutdown(socket.SHUT_WR)
                    self.assertEqual(conn.recv(1), b"")
        self.assertFalse(meter.thread.is_alive())
        self.assertFalse(meter.messages)

    def test_refuses_stale_client_destination_before_network(self):
        with tempfile.TemporaryDirectory() as dst:
            with self.assertRaisesRegex(transport.Incomplete, "not fresh"):
                pt.clone_observation(None, Path(dst), None, None, set())

    def test_replay_requires_complete_ordered_request_sequence(self):
        def unreachable(*args):
            self.fail("wrong method must not reach backend")

        with self.assertRaisesRegex(transport.Incomplete, "different clone request sequence"):
            with transport.CloneMeter(unreachable, replay=[("POST", "/git-upload-pack", "", b"")]) as meter:
                with socket.create_connection(meter.listener.getsockname(), timeout=2) as conn:
                    conn.sendall(b"GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\r\n")
                    self.assertEqual(conn.recv(1), b"")

    def test_gzip_fetch_replay_preserves_wire_body_and_classifies_decoded_command(self):
        body = b"0012command=fetch\n0001" + b"004ahave " + b"1"*64 + b"\n0000"
        compressed = gzip.compress(body, mtime=0)
        seen = []
        sequence = []

        def exchange(method, suffix, data, protocol, encoding):
            seen.append((method, suffix, data, protocol, encoding))
            return b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n0008NAK\n0000"

        def send(meter, method, fields=b"", payload=b""):
            path = b"/info/refs?service=git-upload-pack" if method == b"GET" else b"/git-upload-pack"
            with socket.create_connection(meter.listener.getsockname(), timeout=2) as client:
                client.sendall(method + b" /repo.git" + path + b" HTTP/1.1\r\nGit-Protocol: version=2\r\n"
                               + fields + b"Content-Length: " + str(len(payload)).encode() + b"\r\n\r\n" + payload)
                with client.makefile("rb") as reader:
                    self.assertTrue(reader.read().endswith(b"0008NAK\n0000"))

        with transport.CloneMeter(exchange, measure_fetch=True, record=sequence) as first:
            send(first, b"GET")
            send(first, b"POST", b"Content-Encoding: gzip\r\n", compressed)
        with transport.CloneMeter(exchange, measure_fetch=True, replay=sequence) as second:
            send(second, b"GET")
            send(second, b"POST", payload=body)
        self.assertEqual(first.messages, second.messages)
        self.assertEqual(seen[:2], seen[2:])
        self.assertEqual(seen[-1], ("POST", "/git-upload-pack", compressed, "version=2", "gzip"))
        message = second.messages[-1]
        self.assertEqual(message["request_encoding"], "gzip")
        self.assertEqual(message["request_bytes"], len(compressed))
        self.assertEqual(message["request_sha256"], hashlib.sha256(compressed).hexdigest())
        self.assertEqual(message["fetch"]["ack_count"], 0)

    def test_meter_refuses_bad_encodings_before_forwarding(self):
        valid = gzip.compress(b"0012command=fetch\n00010000", mtime=0)
        header = b"Content-Encoding: gzip\r\n"
        for fields, payload in ((b"Content-Encoding: br\r\n", valid), (header*2, valid),
                                (header, valid[:-1]), (header, valid*2), (header, b"invalid"),
                                (header, gzip.compress(b"x" * (2**20 + 1)))):
            with self.assertRaises(transport.Incomplete):
                with transport.CloneMeter(lambda *_: self.fail("invalid request forwarded")) as meter:
                    with socket.create_connection(meter.listener.getsockname(), timeout=2) as client:
                        client.sendall(b"POST /repo.git/git-upload-pack HTTP/1.1\r\n" + fields
                                       + b"Content-Length: " + str(len(payload)).encode() + b"\r\n\r\n" + payload)
                        self.assertEqual(client.recv(1), b"")
            self.assertFalse(meter.messages)

    def test_missing_pin_and_custom_override_refuse_before_any_candidate_command(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            report = root / "report"
            samples = root / "samples"
            for custom, other in (("", ""), ("/usr/bin/git", ""), ("", "/usr/bin/git")):
                report.write_text('{"oracle_failures":0}')
                samples.write_text("stale data")
                with patch.dict(os.environ, FGIT_ORACLE_ROOT=str(root / "absent"),
                                GIT_ORACLE_BIN=custom, FGIT_GIT_ORACLE_BIN=other):
                    rc = pt.main(["--repo-root", str(REPO_ROOT), "--fg", __file__,
                                  "--out-json", str(report), "--out-ndjson", str(samples)])
                self.assertEqual(rc, 1)
                result = json.loads(report.read_text())
                self.assertEqual(result["rows_measured"], 0)
                self.assertEqual(result["oracle_failures"], 10)
                self.assertEqual(result["rows"], [json.loads(s) for s in samples.read_text().splitlines()])
                self.assertEqual(result["samples_sha256"], hashlib.sha256(samples.read_bytes()).hexdigest())
                self.assertTrue(all(r["verdict"] == "INCOMPLETE" for r in result["rows"]))
                self.assertIn("custom Git" if custom or other else "pin verification", result["rows"][0]["reason"])

    def test_multiple_responses_count_actual_framing_and_repeated_requests(self):
        header = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"
        chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        direct = header + b"PACK"
        framed = chunked + b"2\r\nPA\r\n2\r\nCK\r\n0\r\n\r\n"
        a = transport.response_counts(direct)
        b = transport.response_counts(framed)
        self.assertEqual(a["body_bytes"], b["body_bytes"])
        self.assertEqual(b["transfer_framing_bytes"], 15)
        self.assertNotEqual(a["http_bytes"], b["http_bytes"])
        totals = transport.response_totals([a, b, b])
        self.assertEqual(totals["requests"], 3)
        self.assertEqual(totals["body_bytes"], 12)
        self.assertEqual(totals["http_bytes"], len(direct) + 2 * len(framed))
        self.assertEqual(totals["header_bytes"], len(header) + 2 * len(chunked))

    def test_fetch_accounting_separates_acknowledgments_from_sideband_pack_bytes(self):
        def pkt(data):
            return f"{len(data)+4:04x}".encode() + data

        def measured(data):
            header = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(data)).encode() + b"\r\n\r\n"
            return transport.response_counts(header + data, v2_fetch=True)["fetch"]

        header = b"PACK" + bytes.fromhex("0000000200000000")
        pack = header + hashlib.sha1(header).digest()
        ack = pkt(b"ACK " + b"a" * 40 + b"\n")
        round_only = measured(pkt(b"acknowledgments\n") + ack + b"0000")
        self.assertIsNone(round_only["pack_objects"])
        self.assertIsNone(round_only["pack_sha256"])
        self.assertEqual((round_only["ack_bytes"], round_only["pack_bytes"]), (len(ack), 0))
        prefix = pkt(b"acknowledgments\n") + ack + pkt(b"ready\n") + b"0001"
        body = pkt(b"packfile\n") + pkt(b"\x01" + pack[:3]) + pkt(b"\x01" + pack[3:]) + b"0000"
        base, more = measured(body), measured(prefix + body)
        self.assertEqual(base["ack_count"], 0)
        self.assertEqual((more["ack_count"], more["ack_bytes"]), (1, len(ack)))
        for result, length in [(base, len(body)), (more, len(prefix + body))]:
            self.assertEqual(result["pack_bytes"], len(pack))
            self.assertEqual(result["pack_sha256"], hashlib.sha256(pack).hexdigest())
            self.assertEqual(result["pack_objects"], 0)
            self.assertEqual(result["pack_bytes"] + result["ack_bytes"] + result["other_bytes"], length)
        # Identical packs may arrive under different packet and progress
        # framing. Two valid empty packs can also have exactly the same size.
        def unsplit(payload):
            return measured(pkt(b"packfile\n") + pkt(b"\x02progress\n") + pkt(b"\x01" + payload) + b"0000")

        self.assertEqual(unsplit(pack)["pack_sha256"], base["pack_sha256"])
        v3 = b"PACK" + bytes.fromhex("0000000300000000")
        alternate = unsplit(v3 + hashlib.sha1(v3).digest())
        self.assertEqual(alternate["pack_bytes"], base["pack_bytes"])
        self.assertEqual(alternate["pack_objects"], base["pack_objects"])
        self.assertNotEqual(alternate["pack_sha256"], base["pack_sha256"])
        data = prefix + body
        chunks = b"".join(f"{len(part):x}\r\n".encode() + part + b"\r\n" for part in (data[:7], data[7:]))
        framed = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks + b"0\r\n\r\n"
        self.assertEqual(transport.response_counts(framed, v2_fetch=True)["fetch"], more)
        for bad in (body[:-1], b"ffff" + body, body + b"0000", body.replace(b"PAC", b"BAD"),
                    pkt(b"packfile\n") + pkt(b"\x01" + header) + b"0000",
                    pkt(b"packfile\n") + pkt(b"\x03failure") + b"0000", b"00zz", b"0003"):
            with self.subTest(bad=bad), self.assertRaises(transport.Incomplete):
                measured(bad)

    def test_incomplete_ambiguous_or_unbounded_response_never_earns_credit(self):
        for response in [b"Content-Length: 4\r\n\r\nPAC",
                         b"Content-Length: 1\r\n\r\nPACK",
                         b"Content-Length: 0\r\nContent-Length: 0\r\n\r\n",
                         b"Transfer-Encoding: chunked\r\n\r\n4\r\nPACK\r\n",
                         b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
                         b"Content-Length: 18446744073709551616\r\n\r\n"]:
            with self.subTest(response=response), self.assertRaises(transport.Incomplete):
                transport.response_counts(b"HTTP/1.1 200 OK\r\n" + response)
        with self.assertRaises(transport.Incomplete):
            transport.response_totals([])
        with self.assertRaises(transport.Incomplete):
            transport.checked_add(2**64 - 1, 1)

    def test_pack_is_not_an_objects_directory_fallback_and_blocks_are_separate(self):
        with tempfile.TemporaryDirectory() as root:
            objects = Path(root)
            large = objects / "loose"
            with large.open("wb") as out:
                out.truncate(409600)
            self.assertIsNone(transport.pack_bytes(objects))
            (objects / "pack").mkdir()
            (objects / "pack/a.pack").write_bytes(b"packet")
            self.assertEqual(transport.pack_bytes(objects), 6)
            sizes = transport.storage_counts(objects)
            self.assertEqual(sizes["logical_bytes"], 409606)
            self.assertEqual(sizes["allocated_bytes"], sum(
                p.stat().st_blocks * 512 for p in (large, objects / "pack/a.pack")))

    def test_pack_cost_never_reports_a_partial_scan_or_counts_aliases_twice(self):
        with tempfile.TemporaryDirectory() as root:
            objects = Path(root)
            pack = objects / "pack"
            pack.mkdir()
            (pack / "a.idx").write_bytes(b"index")
            self.assertIsNone(transport.pack_bytes(objects))
            (pack / "a.pack").write_bytes(b"abcdef")
            (pack / "b.pack").write_bytes(b"xyz")
            os.link(pack / "a.pack", pack / "alias.pack")
            self.assertEqual(transport.pack_bytes(objects), 9)
            with patch.object(Path, "iterdir", side_effect=PermissionError):
                with self.assertRaises(transport.Incomplete):
                    transport.pack_bytes(objects)

            # Exercise the actual addition without allocating exabytes.
            lstat = Path.lstat

            def large_pack(path):
                st = lstat(path)
                if path.name in ("a.pack", "alias.pack"):
                    fields = list(st)
                    fields[stat.ST_SIZE] = 2**64 - 2
                    return os.stat_result(fields)
                return st

            with patch.object(Path, "lstat", large_pack):
                with self.assertRaisesRegex(transport.Incomplete, "overflow"):
                    transport.pack_bytes(objects)

    def test_malformed_pack_entries_are_not_loose_only_clones(self):
        for kind in ("directory", "symlink", "dangling", "empty", "non-directory", "linked-directory"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as root:
                objects = Path(root)
                pack = objects / "pack"
                if kind == "non-directory":
                    pack.touch()
                elif kind == "linked-directory":
                    pack.symlink_to(objects)
                else:
                    pack.mkdir()
                    (pack / "good.pack").write_bytes(b"abc")
                    entry = pack / "bad.pack"
                    if kind == "directory":
                        entry.mkdir()
                    elif kind == "empty":
                        entry.touch()
                    else:
                        entry.symlink_to("good.pack" if kind == "symlink" else "absent.pack")
                with self.assertRaises(transport.Incomplete):
                    transport.pack_bytes(objects)

    def test_store_components_reconcile_without_a_second_count_of_linked_bytes(self):
        with tempfile.TemporaryDirectory() as root:
            store = Path(root)
            segment = store / "segments/abcd/data.seg"
            segment.parent.mkdir(parents=True)
            segment.write_bytes(b"segment")
            (store / "authority.fsqlite-wal").write_bytes(b"wal")
            (store / "received-pack-cache").mkdir()
            cache = store / "received-pack-cache/slot.rpack"
            cache.write_bytes(b"cached")
            totals = pt.measured_store(store)
            self.assertEqual(totals["logical_bytes"], 16)
            parts = totals["components"]
            self.assertEqual(parts["objects"]["logical_bytes"], 7)
            self.assertEqual(parts["authority_db"]["logical_bytes"], 3)
            self.assertEqual(parts["received_pack_cache"]["logical_bytes"], 6)
            self.assertEqual(parts["maintenance"]["logical_bytes"], 0)
            self.assertEqual(parts["objects"]["allocated_bytes"], segment.stat().st_blocks * 512)
            os.link(segment, cache.with_name("alias"))
            self.assertEqual(transport.storage_counts(store)["logical_bytes"], 16)
            with self.assertRaisesRegex(transport.Incomplete, "reconcile"):
                pt.measured_store(store)

    def test_store_reports_one_allocation_snapshot_during_writeback(self):
        with tempfile.TemporaryDirectory() as root:
            store = Path(root)
            data = store / "authority.fsqlite"
            data.write_bytes(b"pages")
            original = os.lstat
            before = original(data)
            first = True

            def delayed_allocation(path, *args, **kwargs):
                nonlocal first
                st = original(path, *args, **kwargs)
                if path == data and first:
                    first = False
                    return os.stat_result(st, dict(st_blocks=before.st_blocks + 8,
                                                   st_mtime_ns=st.st_mtime_ns, st_ctime_ns=st.st_ctime_ns))
                return st

            with patch.object(os, "lstat", delayed_allocation):
                totals = pt.measured_store(store)
            self.assertEqual(totals["logical_bytes"], 5)
            self.assertEqual(totals["allocated_bytes"], (before.st_blocks + 8) * 512)
            self.assertEqual(totals["components"]["authority_db"]["allocated_bytes"],
                             totals["allocated_bytes"])

    def test_store_rejects_same_size_replacement_during_accounting(self):
        with tempfile.TemporaryDirectory() as root:
            store = Path(root)
            data = store / "authority.fsqlite"
            data.write_bytes(b"pages")
            original = os.lstat
            first = True

            def replace_after_read(path, *args, **kwargs):
                nonlocal first
                st = original(path, *args, **kwargs)
                if path == data and first:
                    first = False
                    replacement = store / "replacement"
                    replacement.write_bytes(b"other")
                    replacement.replace(data)
                return st

            with patch.object(os, "lstat", replace_after_read), self.assertRaisesRegex(
                    transport.Incomplete, "reconcile"):
                pt.measured_store(store)

    def test_restored_store_charges_resume_files_separately_from_pack_cache(self):
        with tempfile.TemporaryDirectory() as root:
            store = Path(root)
            intent = store / ".restore-intent"
            intent.write_bytes(b"FGRES001" + bytes(40))
            lock = store / ".restore-lock"
            lock.touch()
            fresh = pt.measured_store(store)
            retained = fresh["components"]["maintenance"]
            allocated = (intent.stat().st_blocks + lock.stat().st_blocks) * 512
            self.assertEqual(retained, dict(logical_bytes=48, regular_inodes=2, allocated_bytes=allocated))
            cache = store / "received-pack-cache"
            cache.mkdir()
            (cache / "slot.rpack").write_bytes(b"pack")
            served = pt.measured_store(store)
            self.assertEqual(served["components"]["maintenance"], retained)
            self.assertEqual(served["logical_bytes"] - fresh["logical_bytes"], 4)
            self.assertEqual(served["components"]["received_pack_cache"]["logical_bytes"], 4)
            (store / ".restore-lock.tmp").touch()
            with self.assertRaisesRegex(transport.Incomplete, "unclassified"):
                pt.measured_store(store)

    def test_store_rejects_unaccounted_paths_and_links(self):
        for kind in ("directory", "file", "symlink"):
            with tempfile.TemporaryDirectory() as root:
                store = Path(root)
                data = store / "authority.fsqlite"
                data.write_bytes(b"pages")
                unknown = store / "unexpected"
                if kind == "directory":
                    unknown.mkdir()
                elif kind == "file":
                    unknown.write_bytes(b"hidden")
                else:
                    unknown.symlink_to(data)
                with self.assertRaises(transport.Incomplete):
                    pt.measured_store(store)

    def test_storage_control_allows_allocation_drift_only(self):
        with tempfile.TemporaryDirectory() as root:
            store = Path(root)
            (store / "authority.fsqlite").write_bytes(b"pages")
            (store / "segments").mkdir()
            segment = store / "segments/a.seg"
            segment.write_bytes(b"object data")
            first = pt.measured_store(store)
            later = deepcopy(first)
            self.assertFalse(pt.allocation_changed(first, later))
            later["allocated_bytes"] += 4096
            later["components"]["objects"]["allocated_bytes"] += 4096
            self.assertTrue(pt.allocation_changed(first, later))
            # Identical total bytes and inode count, different component costs.
            segment.write_bytes(b"object")
            (store / "authority.fsqlite").write_bytes(b"pages data")
            with self.assertRaisesRegex(transport.Incomplete, "logical"):
                pt.allocation_changed(first, pt.measured_store(store))
            baseline = transport.storage_counts(store)
            (store / "segments/b.seg").touch()
            with self.assertRaisesRegex(transport.Incomplete, "logical"):
                pt.allocation_changed(baseline, transport.storage_counts(store))

    def test_git_baseline_excludes_duplicate_loose_copies_and_unrelated_files(self):
        with tempfile.TemporaryDirectory() as root:
            objects = Path(root)
            pack = objects / "pack" / ("pack-" + "a" * 40)
            pack.parent.mkdir()
            for ext in (".pack", ".idx", ".rev"):
                pack.with_suffix(ext).write_bytes(b"data")
            (objects / "info").mkdir()
            (objects / "info/packs").write_bytes(b"pack list")
            pt.check_baseline_files(objects)
            for extra in ("aa/" + "a" * 38, "info/unrelated", "pack/extra.idx"):
                unexpected = objects / extra
                unexpected.parent.mkdir(exist_ok=True)
                unexpected.write_bytes(b"outside packed baseline")
                with self.subTest(extra=extra), self.assertRaises(transport.Incomplete):
                    pt.check_baseline_files(objects)
                unexpected.unlink()

    def test_storage_baseline_must_cover_exactly_the_reachable_objects(self):
        a, b, extra = "a" * 40, "b" * 40, "c" * 40
        listing = f"{a} 123\n{b} 0\n"
        self.assertEqual(pt.packed_payload_bytes(listing, {a, b}), 123)
        for bad in (listing + f"{extra} 3\n", listing.replace(a, extra), f"{a} 123\n",
                    listing + f"{a} 123\n", listing.replace("123", "-1"),
                    listing.replace("123", str(2**64)), listing.replace("123", "12 3")):
            with self.subTest(bad=bad), self.assertRaises(transport.Incomplete):
                pt.packed_payload_bytes(bad, {a, b})

    def test_measured_import_requires_the_same_native_closure_before_push(self):
        receipt = dict(type="repository_fsck", schema_version=1, scope="authority_selected_objects",
                       tenant_id=pt.TENANT_HEX, repository_id="repo", object_format="sha1",
                       objects_verified=151, payload_bytes_verified=264694, references_checked=1,
                       complete=True, object_graph_verified=True, head_revalidated=True,
                       repository_changed=False, node_closed=True)
        pt.check_import_integrity(receipt, "repo", 151, 264694)
        for field, wrong in (("objects_verified", 150), ("payload_bytes_verified", 264693),
                             ("repository_id", "other"), ("references_checked", True),
                             ("object_format", "sha256"), ("object_graph_verified", False),
                             ("complete", 1), ("head_revalidated", False),
                             ("repository_changed", True), ("node_closed", False)):
            with self.subTest(field=field), self.assertRaises(transport.Incomplete):
                pt.check_import_integrity(receipt | {field: wrong}, "repo", 151, 264694)

    def test_post_push_audit_requires_the_correct_hash_domain_and_full_graph(self):
        for fmt, refs in (("sha1", 5), ("sha256", 1)):
            receipt = dict(type="repository_fsck", schema_version=1, scope="authority_selected_objects",
                           tenant_id=pt.TENANT_HEX, repository_id="pushed", object_format=fmt,
                           objects_verified=201, payload_bytes_verified=280001, references_checked=refs,
                           complete=True, object_graph_verified=True, head_revalidated=True,
                           repository_changed=False, node_closed=True)
            pt.check_fsck(receipt, "push", "pushed", 201, 280001, refs, object_format=fmt)
            for wrong in ({"object_format": "sha1" if fmt == "sha256" else "sha256"},
                          {"objects_verified": 200}, {"references_checked": refs + 1},
                          {"payload_bytes_verified": 280002}, {"node_closed": False},
                          {"object_graph_verified": False}, {"complete": 1}):
                with self.subTest(wrong=wrong), self.assertRaises(transport.Incomplete):
                    pt.check_fsck(receipt | wrong, "push", "pushed", 201, 280001, refs, object_format=fmt)

    def test_prediction_must_describe_the_measured_corpus(self):
        estimate = dict(schema="frankengit.estimate.v1", schema_version=1, object_format="sha1",
                        objects={"count": 151, "expanded_bytes": 264694, "envelope_bytes": 45769},
                        packed_bytes=59424, commits=24, model_version="fg-estimate-structural-v2",
                        totals=dict(without_index=721819, with_index=858436),
                        components=dict(objects=310463, authority_db=347419, derived_index=136617, other=63937))
        prediction = pt.storage_prediction(estimate, 151, 59424, 24, 264694)
        self.assertEqual(prediction["components"], estimate["components"])
        self.assertEqual(prediction["totals"], estimate["totals"])
        for change in (dict(schema="unknown"), dict(schema_version=True), dict(object_format="sha256"),
                       dict(objects=None), dict(objects={"count": 150}), dict(packed_bytes=67986),
                       dict(objects={"count": 151, "expanded_bytes": 264695}),
                       dict(commits=12), dict(components={}), dict(components=dict(estimate["components"], other=-1)),
                       dict(model_version=""), dict(totals={}), dict(totals=dict(estimate["totals"], with_index=True)),
                       dict(totals=dict(estimate["totals"], without_index=721818)),
                       dict(totals=dict(estimate["totals"], with_index=858437)),
                       dict(objects=dict(estimate["objects"], envelope_bytes=45770))):
            with self.assertRaises(transport.Incomplete):
                pt.storage_prediction(estimate | change, 151, 59424, 24, 264694)

    def test_helper_substitution_or_missing_build_refuses(self):
        with tempfile.TemporaryDirectory() as root:
            name = Path(root) / "git-remote-http"
            built = Path(root) / "built"
            for p in (name, built):
                p.write_bytes(b"original")
                p.chmod(0o700)
            transport.compare_tool(name, built)
            name.write_bytes(b"different")
            with self.assertRaises(transport.Incomplete):
                transport.compare_tool(name, built)
            with self.assertRaises(transport.Incomplete):
                transport.compare_tool(name, Path(root) / "absent")

    def test_deadline_drains_the_executing_process(self):
        with tempfile.TemporaryDirectory() as root:
            pid = Path(root) / "pid"
            with self.assertRaises(subprocess.TimeoutExpired):
                transport.capture([sys.executable, "-c",
                    "import os,sys,time,pathlib; pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)",
                    str(pid)], timeout=1)
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)

    def test_output_overlaps_refused_before_even_a_failure_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fg = root / "candidate"
            registry = root / pt.REGISTRY
            registry.parent.mkdir()
            oracle = root / "oracle"
            oracle.mkdir()
            data = b"existing data"
            report, samples = root / "report", root / "samples"
            for path in (fg, registry, report, samples):
                path.write_bytes(data)
            alias = root / "alias"
            alias.symlink_to(fg)
            link = root / "link"
            os.link(registry, link)
            sub = root / "dir"
            sub.mkdir()
            parent_alias = root / "via"
            parent_alias.symlink_to(root, target_is_directory=True)
            before = sorted(root.rglob("*"))
            for left, right in ((fg, samples), (report, registry), (alias, samples), (report, link),
                                (report, report), (report, parent_alias / report.name),
                                (root / "future", root / "future" / "child"), (sub, samples),
                                (report, oracle / "tool"), (root / pt.CORPUS_FILES[0], samples)):
                with self.subTest(outputs=(left, right)), patch.dict(os.environ, FGIT_ORACLE_ROOT=str(oracle)):
                    self.assertEqual(pt.main(["--repo-root", str(root), "--fg", str(fg),
                                              "--out-json", str(left), "--out-ndjson", str(right)]), 1)
                    self.assertEqual(sorted(root.rglob("*")), before)
                    for path in (fg, registry, report, samples):
                        self.assertEqual(path.read_bytes(), data)

    def test_report_is_published_last_and_detects_interrupted_sample_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report, samples = root / "reports" / "report", root / "data" / "samples"
            args = Namespace(out_json=report, out_ndjson=samples, fg=root / "fg", repo_root=root)
            pt.publish_report(args, {"rows_measured": 1}, '{"id":"first"}\n')
            first = report.read_bytes()
            self.assertEqual(json.loads(first)["samples_sha256"], hashlib.sha256(samples.read_bytes()).hexdigest())
            replace_path = Path.replace

            def interrupt(path, dest):
                if dest == report:
                    raise KeyboardInterrupt
                return replace_path(path, dest)

            with patch.object(Path, "replace", interrupt), self.assertRaises(KeyboardInterrupt):
                pt.publish_report(args, {"rows_measured": 1}, '{"id":"second"}\n')
            self.assertEqual(report.read_bytes(), first)
            self.assertNotEqual(json.loads(first)["samples_sha256"], hashlib.sha256(samples.read_bytes()).hexdigest())
            pt.publish_report(args, {"rows_measured": 1}, '{"id":"second"}\n')
            self.assertEqual(json.loads(report.read_bytes())["samples_sha256"], hashlib.sha256(samples.read_bytes()).hexdigest())
            self.assertEqual(list(report.parent.iterdir()), [report])
            self.assertEqual(list(samples.parent.iterdir()), [samples])

            def compete(path, dest):
                replace_path(path, dest)
                if dest == report:
                    samples.write_bytes(b"other run\n")

            with patch.object(Path, "replace", compete), self.assertRaisesRegex(pt.ladder.LadderError, "replaced"):
                pt.publish_report(args, {"rows_measured": 1}, '{"id":"third"}\n')
            self.assertEqual(samples.read_bytes(), b"other run\n")

    def test_missing_or_invalid_registry_replaces_both_previous_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            registry = root / "registries/performance_targets.tsv"
            for name in pt.input_digests(REPO_ROOT):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if path != registry:
                    path.write_bytes(b"unused")
            report, samples = root / "report", root / "samples"
            for data in (None, b"not a registry\n", b"\xff"):
                with self.subTest(data=data):
                    if data is not None:
                        registry.write_bytes(data)
                    report.write_text('{"oracle_failures":0}')
                    samples.write_text("stale sample")
                    rc = pt.main(["--repo-root", str(root), "--fg", __file__,
                                  "--out-json", str(report), "--out-ndjson", str(samples)])
                    self.assertEqual(rc, 1)
                    result = json.loads(report.read_text())
                    self.assertEqual((result["rows_measured"], result["oracle_failures"]), (0, 10))
                    self.assertEqual(result["rows"], [json.loads(s) for s in samples.read_text().splitlines()])
                    self.assertEqual([r["id"] for r in result["rows"]], [f"PERF-{i:03}" for i in range(1, 11)])
                    self.assertTrue(all(r["verdict"] == "INCOMPLETE" and not r["oracle_ok"]
                                        and r["threshold_ok"] is None for r in result["rows"]))

    def test_registry_must_match_the_recorded_bytes_and_cover_the_workload(self):
        data = (REPO_ROOT / "registries/performance_targets.tsv").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            registry = Path(tmp) / "targets.tsv"
            registry.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            self.assertEqual(len(pt.load_performance_targets(registry, expected_sha256=digest)), 10)
            registry.write_bytes(data + b"\n")
            with self.assertRaisesRegex(transport.Incomplete, "registry"):
                pt.load_performance_targets(registry, expected_sha256=digest)
            registry.write_bytes(data.replace(b"PERF-010\t", b"PERF-011\t"))
            with self.assertRaisesRegex(transport.Incomplete, "workload"):
                pt.load_performance_targets(registry)

    def test_registry_cannot_relabel_an_executed_workload_or_raise_its_claim(self):
        lines = (REPO_ROOT / pt.REGISTRY).read_text().splitlines()
        with tempfile.TemporaryDirectory() as tmp:
            registry = Path(tmp) / "targets.tsv"

            def change(target, field, value):
                i = next(i for i, line in enumerate(lines) if line.startswith(target + "\t"))
                cells = lines[i].split("\t")
                cells[pt.REQUIRED_COLUMNS.index(field)] = value
                registry.write_text("\n".join([*lines[:i], "\t".join(cells), *lines[i+1:]]) + "\n")
                return pt.load_performance_targets(registry, expected_sha256=transport.digest(registry))

            for target, field, value in (
                ("PERF-002", "object_format", "sha256"),
                ("PERF-005", "object_format", "sha1"),
                ("PERF-002", "hot_cold_state", "warm"),
                ("PERF-003", "hot_cold_state", "cold"),
                ("PERF-002", "corpus", "dogfood_fgit_graph_64commits_sha1"),
                ("PERF-010", "corpus", "dogfood_fgit_graph_12commits_sha1"),
                ("PERF-002", "workload", "stock_git_fetch_1commit_over_smart_http"),
                ("PERF-002", "metric", "fetch_incremental_latency_ms"),
                ("PERF-002", "claim_class", "CLAIM-005"),
                ("PERF-002", "owning_suite", "scripts/e2e/suites/storage/delta_prototype_smoke.sh"),
                ("PERF-002", "status", "actve"),
            ):
                with self.subTest(target=target, field=field), self.assertRaisesRegex(transport.Incomplete, field):
                    change(target, field, value)
            for field, value in (("threshold", "<= 165 pct"), ("status", "active"), ("percentile", "p99")):
                rows = change("PERF-002", field, value)
                self.assertEqual(getattr(next(r for r in rows if r.row_id == "PERF-002"), field), value)

    def test_script_digest_must_describe_the_running_driver_and_imports(self):
        original = pt.input_digests(REPO_ROOT)
        pt.check_driver_inputs(original)
        for name in ("scripts/bench/amplification_ladder.py", "scripts/e2e/oracle/oracle.sh",
                     "scripts/e2e/suites/benchmark/perf_targets.py",
                     "scripts/e2e/suites/benchmark/perf_transport.py"):
            with self.subTest(name=name), self.assertRaisesRegex(transport.Incomplete, "driver"):
                pt.check_driver_inputs({**original, name: hashlib.sha256(b"other revision").hexdigest()})

    def test_concurrent_rate_preserves_one_nanosecond_miss_and_both_bounds(self):
        rows = {r.row_id: r for r in pt.load_performance_targets(REPO_ROOT / pt.REGISTRY)}
        writer = replace(rows["PERF-006"], threshold=">= 12 pushes/min and p99 <= 15000 ms")
        for offset in (-1, 0, 1):
            rate = pt.writer_rate(4, 20_000_000_000 + offset)
            for p99 in (15_000, 15_001):
                result, _ = pt.evaluate_threshold(writer, {"p99": p99}, {"accepted_pushes_per_min": rate})
                self.assertEqual(result, offset <= 0 and p99 <= 15_000)
        for bad in (0, -1, True, 1.5):
            with self.assertRaises(transport.Incomplete):
                pt.writer_rate(4, bad)
            with self.assertRaises(transport.Incomplete):
                pt.writer_rate(bad, 1)
        for name, percentile in (("PERF-006", "p99"), ("PERF-008", "p95")):
            with self.assertRaises(transport.Incomplete):
                pt.evaluate_threshold(replace(rows[name], threshold="<= 15000 ms"), {percentile: 1}, {})

    def test_replay_rejects_duplicate_targets_swapped_samples_and_altered_observations(self):
        rows = pt.load_performance_targets(REPO_ROOT / pt.REGISTRY)
        observations = [
            pt.RowMeasurement(row, pt.WORKLOADS[row.row_id].unit, [i], [i + 1], False, "no credit",
                              {"iteration": i})
            for i, row in enumerate(rows, 1)
        ]
        args = Namespace(smoke=True, strict_thresholds=False, fg="fg")
        report, raw = pt.prepare_report(args, observations, "control", False, "0" * 64, {}, "", {},
                                        {"os": "linux", "arch": "x86_64", "nvme_observed": False})
        samples = [json.loads(line) for line in raw.splitlines()]
        replay.check_sample_rows(report, samples)
        duplicate = deepcopy(report)
        duplicate["rows"][1] = duplicate["rows"][0]
        with self.assertRaisesRegex(AssertionError, "duplicate"):
            replay.check_sample_rows(duplicate, samples)
        with self.assertRaisesRegex(AssertionError, "identity"):
            replay.check_sample_rows(report, samples[::-1])
        tampered = deepcopy(report)
        tampered["e_process_aa_failures"] = 1
        with self.assertRaisesRegex(AssertionError, "failure count"):
            replay.check_sample_rows(tampered, samples)
        for field, value in (("raw_samples_a1", [True]), ("raw_samples_a2", [0]),
                             ("extra", {}), ("timing_credit_allowed", True), ("oracle_ok", 0)):
            mutated = deepcopy(samples)
            mutated[0][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                replay.check_sample_rows(report, mutated)

    def test_smoke_samples_identify_the_measured_hash_and_population(self):
        rows = {r.row_id: r for r in pt.load_performance_targets(REPO_ROOT / pt.REGISTRY)}
        expected = {
            "PERF-002": "dogfood_fgit_graph_12commits_sha1",
            "PERF-005": "dogfood_fgit_graph_12commits_sha256",
            "PERF-007": "synthetic_forge_16_issues_2_prs_bounded_under_16384_state_entries",
        }
        observations = [pt.RowMeasurement(rows[k], pt.WORKLOADS[k].unit, [1], [1], True, "control")
                        for k in expected]
        args = Namespace(smoke=True, strict_thresholds=False, fg="fg")
        report, raw = pt.prepare_report(args, observations, "control", False, "0"*64, {}, "", {},
                                        {"os": "linux", "arch": "x86_64", "nvme_observed": False})
        for row, line in zip(report["rows"], raw.splitlines(), strict=True):
            sample = json.loads(line)
            target = rows[row["id"]]
            self.assertEqual(row["corpus"], target.corpus)
            self.assertEqual(row["measured_corpus"], expected[row["id"]])
            self.assertEqual(sample["verdict"], "DIAGNOSTIC")
            for name in ("measured_corpus", "hot_cold_state", "object_format"):
                self.assertEqual(sample[name], row[name])

    def test_live_registry_loads_and_covers_minimum_rows(self) -> None:
        rows = pt.load_performance_targets(REPO_ROOT / "registries/performance_targets.tsv")
        self.assertGreaterEqual(len(rows), 10)
        ids = [r.row_id for r in rows]
        self.assertEqual(ids, sorted(ids))
        self.assertTrue(any(r.object_format == "sha256" for r in rows))
        self.assertTrue(
            any(
                "writer_throughput" in r.metric
                and r.owner_bead == "frankengit-root-doctrine-x2mv.4.9"
                for r in rows
            )
        )
        for r in rows:
            self.assertEqual(r.claim_class, "CLAIM-006")

    def test_rejects_inflated_claim_class(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "performance_targets.tsv"
            bad.write_text(
                "# franken-registry-v1\n"
                + "\t".join(pt.REQUIRED_COLUMNS)
                + "\n"
                + "\t".join(
                    [
                        "PERF-001",
                        "clone_latency_ms",
                        "clone",
                        "corpus",
                        "sha1",
                        "linux_x86_64",
                        "cold",
                        "p95",
                        "<= 5000 ms",
                        "CLAIM-001",
                        "git fsck",
                        "frankengit-root-doctrine-x2mv.4.63",
                        "scripts/e2e/suites/benchmark/perf_targets.sh",
                        "specified",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "exceeds benchmark/SLO ceiling"):
                pt.load_performance_targets(bad)

    def test_percentiles_and_aa_noise_math(self) -> None:
        stats = pt.summarize_samples([100, 200, 300, 400, 500])
        self.assertEqual(stats["min"], 100)
        self.assertEqual(stats["p50"], 300)
        self.assertEqual(stats["p95"], 500)
        self.assertEqual(stats["p99"], 500)
        self.assertEqual(stats["max"], 500)
        aa = pt.compute_aa_noise([100, 110, 120], [105, 115, 125])
        self.assertEqual(aa["spread_p50"], 5)

    def test_single_and_compound_threshold_evaluation(self) -> None:
        def make_row(threshold: str, percentile: str = "p95") -> pt.TargetRow:
            return pt.TargetRow(
                row_id="PERF-999",
                metric="test",
                workload="w",
                corpus="c",
                object_format="sha1",
                hardware_class="hw",
                hot_cold_state="warm",
                percentile=percentile,
                threshold=threshold,
                claim_class="CLAIM-006",
                equivalence_oracle="oracle",
                owner_bead="frankengit-root-doctrine-x2mv.4.63",
                owning_suite="scripts/e2e/suites/benchmark/perf_targets.sh",
                status="specified",
            )

        ok, _ = pt.evaluate_threshold(make_row("<= 5000 ms", "p95"), {"p95": 4200}, {})
        self.assertTrue(ok)
        bad, _ = pt.evaluate_threshold(make_row("<= 5000 ms", "p95"), {"p95": 5200}, {})
        self.assertFalse(bad)
        with self.assertRaisesRegex(transport.Incomplete, "percentile"):
            pt.evaluate_threshold(make_row("<= 5000 ms", "p98"), {"p50": 1, "p99": 6000}, {})
        ratio = next(r for r in pt.load_performance_targets(REPO_ROOT / pt.REGISTRY) if r.row_id == "PERF-002")
        with self.assertRaisesRegex(transport.Incomplete, "unit"):
            pt.evaluate_threshold(replace(ratio, threshold="<= 160 ms"), {"p50": 100}, {})

        w_row = make_row(">= 12 pushes/min and p99 <= 15000 ms", "p99")
        with self.assertRaises(transport.Incomplete):
            pt.evaluate_threshold(w_row, {"p99": 3000}, {})
        self.assertTrue(pt.evaluate_threshold(w_row, {"p99": 3000}, {"accepted_pushes_per_min": 40})[0])
        self.assertFalse(pt.evaluate_threshold(w_row, {"p99": 3000}, {"accepted_pushes_per_min": 5})[0])
        self.assertFalse(pt.evaluate_threshold(w_row, {"p99": 20000}, {"accepted_pushes_per_min": 40})[0])

        s_row = make_row("<= 2500 ms index lag and <= 1000 ms query", "p95")
        with self.assertRaises(transport.Incomplete):
            pt.evaluate_threshold(s_row, {"p95": 400}, {})
        with self.assertRaises(transport.Incomplete):
            pt.evaluate_threshold(replace(s_row, percentile="p50"), {"p50": 1, "p95": 400},
                                  {"index_freshness_lag_p95_ms": 900})
        self.assertTrue(pt.evaluate_threshold(s_row, {"p95": 400}, {"index_freshness_lag_p95_ms": 900})[0])
        self.assertFalse(pt.evaluate_threshold(s_row, {"p95": 400}, {"index_freshness_lag_p95_ms": 3000})[0])

    def test_perf001_ref_parity_catches_swapped_refs_wrong_default_duplicates_tags_and_substitutions(self) -> None:
        for width in (40, 64):
            main_oid, rel_oid, tag_oid, extra_oid = (c * width for c in "abcd")
            oids = {main_oid, rel_oid, tag_oid}
            source = (
                f"HEAD\t{main_oid}\trefs/heads/main\n"
                f"refs/heads/main\t{main_oid}\t\n"
                f"refs/heads/release\t{rel_oid}\t\n"
                f"refs/tags/v0-base\t{tag_oid}\t\n"
            )
            advertised = (
                f"ref: refs/heads/main\tHEAD\n"
                f"{main_oid}\tHEAD\n"
                f"{main_oid}\trefs/heads/main\n"
                f"{rel_oid}\trefs/heads/release\n"
                f"{tag_oid}\trefs/tags/v0-base\n"
            )
            cloned = (
                f"HEAD\t{main_oid}\trefs/heads/main\n"
                f"refs/heads/main\t{main_oid}\t\n"
                f"refs/remotes/origin/HEAD\t{main_oid}\trefs/remotes/origin/main\n"
                f"refs/remotes/origin/main\t{main_oid}\t\n"
                f"refs/remotes/origin/release\t{rel_oid}\t\n"
                f"refs/tags/v0-base\t{tag_oid}\t\n"
            )
            # Permitted twin: exact parity across source, advertised, upstream advertised, cloned, and OIDs.
            self.assertEqual(
                pt.verify_perf001_ref_parity(
                    source, advertised, cloned, oids, oids.copy(),
                    oid_width=width, upstream_advertised_listing=advertised,
                ),
                [],
            )

            # 1. Identical OID set with swapped refs (main <-> release in advertised or cloned).
            swapped_adv = (
                f"ref: refs/heads/main\tHEAD\n"
                f"{rel_oid}\tHEAD\n"
                f"{rel_oid}\trefs/heads/main\n"
                f"{main_oid}\trefs/heads/release\n"
                f"{tag_oid}\trefs/tags/v0-base\n"
            )
            swapped_clone = cloned.replace(
                f"refs/remotes/origin/main\t{main_oid}\t\nrefs/remotes/origin/release\t{rel_oid}\t\n",
                f"refs/remotes/origin/main\t{rel_oid}\t\nrefs/remotes/origin/release\t{main_oid}\t\n",
            )
            # 2. Wrong default branch (HEAD symref or origin/HEAD points to release, or detached HEAD).
            wrong_default_adv = advertised.replace("ref: refs/heads/main\tHEAD", "ref: refs/heads/release\tHEAD")
            wrong_default_clone = cloned.replace("refs/remotes/origin/main", "refs/remotes/origin/release")
            detached_clone = cloned.replace(f"HEAD\t{main_oid}\trefs/heads/main", f"HEAD\t{main_oid}\t")
            # 3. Duplicates in advertised or cloned listings.
            dup_adv = advertised + f"{tag_oid}\trefs/tags/v0-base\n"
            dup_clone = cloned + f"refs/tags/v0-base\t{tag_oid}\t\n"
            # 4. Equal-count missing/extra tag substitution.
            sub_adv = advertised.replace("refs/tags/v0-base", "refs/tags/v0-other")
            sub_clone = cloned.replace("refs/tags/v0-base", "refs/tags/v0-other")
            # 5. Tag wrongly mapped under remote tracking namespace.
            mismapped_tag = cloned.replace("refs/tags/v0-base", "refs/remotes/origin/v0-base")

            for label, adv_case, clone_case, oid_case in (
                ("swapped_advertised", swapped_adv, cloned, oids),
                ("swapped_cloned", advertised, swapped_clone, oids),
                ("wrong_default_advertised", wrong_default_adv, cloned, oids),
                ("wrong_default_cloned", advertised, wrong_default_clone, oids),
                ("detached_head_cloned", advertised, detached_clone, oids),
                ("duplicate_advertised", dup_adv, cloned, oids),
                ("duplicate_cloned", advertised, dup_clone, oids),
                ("substituted_tag_advertised", sub_adv, cloned, oids),
                ("substituted_tag_cloned", advertised, sub_clone, oids),
                ("mismapped_tag", advertised, mismapped_tag, oids),
                ("missing_oid", advertised, cloned, oids - {tag_oid}),
                ("extra_oid", advertised, cloned, oids | {extra_oid}),
            ):
                with self.subTest(width=width, case=label):
                    errs = pt.verify_perf001_ref_parity(
                        source, adv_case, clone_case, oids, oid_case,
                        oid_width=width, upstream_advertised_listing=advertised,
                    )
                    self.assertTrue(errs, f"expected discrepancy for {label}")

    def test_perf007_catches_order_duplicates_substitutions_and_unrelated_limit_errors(self) -> None:
        repo_id = "72000000000000000000000000000001"
        tip = "a" * 40
        branches = [("agent-lane-0", "b" * 40), ("agent-lane-1", "c" * 40)]
        exp_issues = pt.expected_perf007_issues(4, pt.PRINCIPAL_HEX)
        exp_prs = pt.expected_perf007_prs(branches, 2, tip, pt.PRINCIPAL_HEX)

        issue_page = {
            "type": "issue_page",
            "schema_version": 1,
            "scope": "repository_issues",
            "tenant_id": pt.TENANT_HEX,
            "repository_id": repo_id,
            "object_format": "sha1",
            "after": 0,
            "limit": 100,
            "count": 4,
            "has_more": False,
            "next_after": None,
            "node_closed": True,
            "issues": deepcopy(exp_issues),
        }
        pr_page = {
            "type": "pull_request_page",
            "schema_version": 1,
            "scope": "native_prs_and_merge_receipts",
            "tenant_id": pt.TENANT_HEX,
            "repository_id": repo_id,
            "object_format": "sha1",
            "after": 0,
            "limit": 100,
            "count": 2,
            "has_more": False,
            "next_after": None,
            "node_closed": True,
            "pull_requests": [
                {
                    "number": pr["number"],
                    "version": pr["version"],
                    "kind": pr["kind"],
                    "state": pr["state"],
                    "last_action": pr["last_action"],
                    "opened_by": pr["opened_by"],
                    "data": {
                        "title": pr["title"],
                        "body": pr["body"],
                        "source_reference_hex": pr["source_reference_hex"],
                        "source_tip": pr["source_tip"],
                        "target_reference_hex": pr["target_reference_hex"],
                        "target_tip": pr["target_tip"],
                    },
                }
                for pr in exp_prs
            ],
        }
        # Permitted twins.
        self.assertEqual(
            pt.verify_perf007_issue_page(
                issue_page, exp_issues, tenant_id=pt.TENANT_HEX, repo_id=repo_id, object_format="sha1"
            ),
            [],
        )
        self.assertEqual(
            pt.verify_perf007_pr_page(
                pr_page, exp_prs, tenant_id=pt.TENANT_HEX, repo_id=repo_id, object_format="sha1"
            ),
            [],
        )
        self.assertEqual(pt.verify_perf007_limit_refusal("issue list", 2, "", "fg: --limit must be 1..100\n"), [])
        self.assertEqual(pt.verify_perf007_limit_refusal("pr list", 2, "", "fg: --limit must be 1..100\n"), [])

        # Failure twins on issue page: reversed, permuted, duplicate, equal-count substitution, version/state drift.
        reversed_issues = deepcopy(issue_page)
        reversed_issues["issues"].reverse()
        permuted_issues = deepcopy(issue_page)
        permuted_issues["issues"][1], permuted_issues["issues"][2] = (
            permuted_issues["issues"][2], permuted_issues["issues"][1]
        )
        dup_issues = deepcopy(issue_page)
        dup_issues["issues"][1] = deepcopy(dup_issues["issues"][0])
        sub_issues = deepcopy(issue_page)
        sub_issues["issues"][-1]["number"] = 99
        wrong_ver = deepcopy(issue_page)
        wrong_ver["issues"][0]["version"] = 2
        wrong_state = deepcopy(issue_page)
        wrong_state["issues"][0]["state"] = "closed"
        wrong_limit = deepcopy(issue_page)
        wrong_limit["limit"] = 50
        for label, bad_doc in (
            ("reversed", reversed_issues),
            ("permuted", permuted_issues),
            ("duplicate", dup_issues),
            ("equal_count_substitution", sub_issues),
            ("wrong_version", wrong_ver),
            ("wrong_state", wrong_state),
            ("wrong_limit", wrong_limit),
        ):
            with self.subTest(surface="issue", case=label):
                self.assertTrue(
                    pt.verify_perf007_issue_page(
                        bad_doc, exp_issues, tenant_id=pt.TENANT_HEX, repo_id=repo_id, object_format="sha1"
                    )
                )

        # Failure twins on PR page: reversed, duplicate, equal-count substitution, wrong source_tip/state/version.
        rev_prs = deepcopy(pr_page)
        rev_prs["pull_requests"].reverse()
        dup_prs = deepcopy(pr_page)
        dup_prs["pull_requests"][1] = deepcopy(dup_prs["pull_requests"][0])
        sub_prs = deepcopy(pr_page)
        sub_prs["pull_requests"][1]["number"] = 9
        bad_tip_prs = deepcopy(pr_page)
        bad_tip_prs["pull_requests"][0]["data"]["source_tip"] = "f" * 40
        bad_state_prs = deepcopy(pr_page)
        bad_state_prs["pull_requests"][0]["state"] = "merged"
        for label, bad_doc in (
            ("reversed", rev_prs),
            ("duplicate", dup_prs),
            ("equal_count_substitution", sub_prs),
            ("wrong_tip", bad_tip_prs),
            ("wrong_state", bad_state_prs),
        ):
            with self.subTest(surface="pr", case=label):
                self.assertTrue(
                    pt.verify_perf007_pr_page(
                        bad_doc, exp_prs, tenant_id=pt.TENANT_HEX, repo_id=repo_id, object_format="sha1"
                    )
                )

        # Failure twins on --limit 101 refusal: exit 101 panic, exit 0, unrelated exit 2, stdout leakage.
        for label, rc, out, err in (
            ("accepted_zero", 0, "{}", ""),
            ("rust_panic_101", 101, "", "thread 'main' panicked"),
            ("unrelated_error_rc1", 1, "", "storage error"),
            ("wrong_reason_rc2", 2, "", "fg: unknown flag --limit"),
            ("unexpected_stdout", 2, '{"issues":[]}\n', "fg: --limit must be 1..100\n"),
        ):
            with self.subTest(refusal_case=label):
                self.assertTrue(pt.verify_perf007_limit_refusal("issue list", rc, out, err))

    def test_perf008_catches_offsets_utf8_char_vs_byte_stale_gen_wrong_repeats_and_empty_files(self) -> None:
        repo_id = "72000000000000000000000000000001"
        commit = "1" * 40
        root_tree = "2" * 40
        blob_oid = "3" * 40
        raw_path = b"crates/fgit-graph/src/lib.rs"
        # Prefix contains multi-byte UTF-8 so char offset != byte offset!
        text = "// caf\u00e9 \u2014 r\u00e9sum\u00e9 \u2014 \u65e5\u672c\u8a9e\npub struct GraphGenerationId(u64);\n"
        blob_bytes = text.encode("utf-8")
        term = b"GraphGenerationId"
        byte_off = blob_bytes.index(term)
        char_off = text.index("GraphGenerationId")
        self.assertNotEqual(byte_off, char_off)
        lex_gen = {"index_token": "alg:2:" + "a" * 64, "index_number": 1}
        sym_gen = {"index_token": "alg:2:" + "b" * 64, "index_number": 1}
        blobs = {raw_path: (blob_oid, blob_bytes)}

        valid_doc = {
            "type": "source_context_initial",
            "schema_version": 1,
            "read_only": True,
            "transaction_created": False,
            "source_material_untrusted": True,
            "returned_files": 1,
            "retrieval": {
                "type": "source_search_initial",
                "tenant_id": pt.TENANT_HEX,
                "repository_id": repo_id,
                "object_format": "sha1",
                "ref": "refs/heads/main",
                "source_commit": commit,
                "root_tree": root_tree,
                "generation_vector": {"lexical": lex_gen, "symbols": sym_gen},
                "content": {
                    "index_token": lex_gen["index_token"],
                    "index_number": lex_gen["index_number"],
                    "source_commit": commit,
                    "root_tree": root_tree,
                    "hits": [
                        {
                            "path_hex": raw_path.hex(),
                            "blob": blob_oid,
                            "content_bytes": len(blob_bytes),
                            "spans": [{"query_index": 0, "byte_offset": byte_off, "byte_length": len(term)}],
                        }
                    ],
                },
                "path": {
                    "index_token": lex_gen["index_token"],
                    "index_number": lex_gen["index_number"],
                    "source_commit": commit,
                    "root_tree": root_tree,
                    "hits": [],
                },
                "symbols": {
                    "state": "available",
                    "result": {
                        "index_token": sym_gen["index_token"],
                        "index_number": sym_gen["index_number"],
                        "source_commit": commit,
                        "root_tree": root_tree,
                        "matches": [
                            {
                                "path_hex": raw_path.hex(),
                                "blob": blob_oid,
                                "byte_offset": byte_off,
                                "match_length": len(term),
                                "excerpt_offset": byte_off,
                                "excerpt_hex": term.hex(),
                            }
                        ],
                    },
                },
            },
            "files": [
                {
                    "path_hex": raw_path.hex(),
                    "blob": blob_oid,
                    "source_bytes": len(blob_bytes),
                    "position_domain": "source-blob-bytes",
                    "anchors": [
                        {
                            "channel": "content",
                            "byte_offset": byte_off,
                            "byte_length": len(term),
                            "position_domain": "source-blob-bytes",
                        },
                        {
                            "channel": "symbol",
                            "byte_offset": byte_off,
                            "byte_length": len(term),
                            "position_domain": "source-blob-bytes",
                        },
                    ],
                    "excerpts": [
                        {
                            "byte_offset": 0,
                            "position_domain": "source-blob-bytes",
                            "untrusted_bytes_hex": blob_bytes.hex(),
                        }
                    ],
                }
            ],
        }
        valid_text = json.dumps(valid_doc, sort_keys=True) + "\n"
        common = dict(
            expected_tenant=pt.TENANT_HEX,
            expected_repo=repo_id,
            expected_format="sha1",
            expected_ref="refs/heads/main",
            expected_commit=commit,
            expected_root_tree=root_tree,
            expected_lex_gen=lex_gen,
            expected_sym_gen=sym_gen,
            expected_blobs=blobs,
            expected_term_bytes=term,
        )
        # Permitted twin (initial + byte-identical repeat).
        self.assertEqual(pt.verify_perf008_context_packet(valid_text, None, **common), [])
        self.assertEqual(pt.verify_perf008_context_packet(valid_text, valid_text, **common), [])

        def mutate(fn):
            doc = deepcopy(valid_doc)
            fn(doc)
            return json.dumps(doc, sort_keys=True) + "\n"

        bad_cases = {
            "empty_file_dict": mutate(lambda d: d.__setitem__("files", [{}])),
            "negative_anchor_offset": mutate(lambda d: d["files"][0]["anchors"][0].__setitem__("byte_offset", -1)),
            "oob_anchor_offset": mutate(lambda d: d["files"][0]["anchors"][0].__setitem__("byte_offset", len(blob_bytes))),
            "utf8_char_offset_not_byte": mutate(lambda d: d["files"][0]["anchors"][0].__setitem__("byte_offset", char_off)),
            "utf8_char_length_source_bytes": mutate(lambda d: d["files"][0].__setitem__("source_bytes", len(text))),
            "mutated_excerpt_byte": mutate(
                lambda d: d["files"][0]["excerpts"][0].__setitem__("untrusted_bytes_hex", (b"X" + blob_bytes[1:]).hex())
            ),
            "anchor_uncovered_by_excerpt": mutate(
                lambda d: d["files"][0]["excerpts"][0].__setitem__("untrusted_bytes_hex", blob_bytes[:4].hex())
            ),
            "wrong_blob_oid": mutate(lambda d: d["files"][0].__setitem__("blob", "9" * 40)),
            "stale_lexical_generation": mutate(
                lambda d: d["retrieval"]["generation_vector"]["lexical"].__setitem__("index_number", 99)
            ),
            "stale_symbol_generation": mutate(
                lambda d: d["retrieval"]["generation_vector"]["symbols"].__setitem__("index_token", "alg:2:" + "f" * 64)
            ),
            "stale_inner_content_gen": mutate(lambda d: d["retrieval"]["content"].__setitem__("index_number", 2)),
            "stale_inner_symbol_gen": mutate(lambda d: d["retrieval"]["symbols"]["result"].__setitem__("index_number", 2)),
            "utf8_char_offset_in_hit": mutate(
                lambda d: d["retrieval"]["content"]["hits"][0]["spans"][0].__setitem__("byte_offset", char_off)
            ),
            "negative_symbol_match_offset": mutate(
                lambda d: d["retrieval"]["symbols"]["result"]["matches"][0].__setitem__("byte_offset", -1)
            ),
            "zero_retrieval_channel_matches": mutate(
                lambda d: (
                    d["retrieval"]["content"].__setitem__("hits", []),
                    d["retrieval"]["symbols"]["result"].__setitem__("matches", []),
                )
            ),
        }
        for label, bad_text in bad_cases.items():
            with self.subTest(case=label):
                # Must fail on first observation AND on a consistently wrong repeat!
                self.assertTrue(pt.verify_perf008_context_packet(bad_text, None, **common))
                self.assertTrue(pt.verify_perf008_context_packet(bad_text, bad_text, **common))

        # Non-identical repeat (even when both packets are individually valid) must fail.
        self.assertTrue(pt.verify_perf008_context_packet(valid_text + " ", valid_text, **common))

    def test_failed_oracle_emits_bounded_discrepancies_and_never_affirmative_detail(self) -> None:
        rows = {r.row_id: r for r in pt.load_performance_targets(REPO_ROOT / pt.REGISTRY)}
        many = [f"secret={pt.TOKEN_HEX} err {i} " + ("x" * 300) for i in range(30)]
        bounded = pt.bound_discrepancies(many)
        self.assertEqual(len(bounded), pt.MAX_ORACLE_DISCREPANCIES)
        self.assertTrue(all(pt.TOKEN_HEX not in line for line in bounded))
        self.assertTrue(all(len(line) <= pt.MAX_DISCREPANCY_CHARS for line in bounded))
        self.assertIn("more discrepancies omitted", bounded[-1])

        observations = [
            pt.RowMeasurement(
                rows["PERF-001"],
                pt.WORKLOADS["PERF-001"].unit,
                [10],
                [10],
                False,
                "Fresh client and server, fsck, exact installed refs",
                {"discrepancies": ["advertised vs source: ref refs/heads/main mismatch"]},
            ),
            pt.RowMeasurement(
                rows["PERF-007"],
                pt.WORKLOADS["PERF-007"].unit,
                [10],
                [10],
                True,
                "ordered issues + PRs verified",
            ),
        ]
        args = Namespace(smoke=False, strict_thresholds=False, fg="fg")
        report, _ = pt.prepare_report(
            args, observations, "deadbeef", False, "0" * 64, {}, "", {},
            {"os": "linux", "arch": "x86_64", "nvme_observed": True, "cpu_model": "x", "ram_gib": 64},
        )
        self.assertEqual(report["oracle_failures"], 1)
        p1, p7 = report["rows"]
        self.assertEqual(p1["verdict"], "ORACLE_FAIL")
        self.assertIsNone(p1["threshold_ok"])
        self.assertTrue(p1["oracle_detail"].startswith("equivalence failed"))
        self.assertNotIn("exact installed refs", p1["oracle_detail"])
        self.assertEqual(p7["verdict"], "PASS")
        self.assertEqual(p7["limits"], [])


class IndependentSemanticAndCostReplayTests(unittest.TestCase):
    """frankengit-gzlq: single-field mutations preserving lengths/totals/timing must fail closed."""

    @staticmethod
    def _pkt(payload: bytes) -> bytes:
        return f"{len(payload) + 4:04x}".encode() + payload

    def _valid_v2_fetch_body(self) -> tuple[bytes, bytes]:
        pack = b"PACK" + (2).to_bytes(4, "big") + (1).to_bytes(4, "big") + b"\x00" * 20
        oid = b"a" * 40
        body = (
            self._pkt(b"acknowledgments\n")
            + self._pkt(b"ACK " + oid + b" ready\n")
            + b"0001"
            + self._pkt(b"packfile\n")
            + self._pkt(b"\x01" + pack[:16])
            + self._pkt(b"\x01" + pack[16:])
            + b"0000"
        )
        return body, pack

    def test_fetch_counts_rejects_duplicate_packets_and_changed_wire_framing(self) -> None:
        valid_body, pack = self._valid_v2_fetch_body()
        ok = transport.fetch_counts(valid_body)
        self.assertEqual(ok["ack_count"], 1)
        self.assertEqual(ok["pack_bytes"], len(pack))
        self.assertEqual(ok["pack_packets"], 2)
        self.assertEqual(ok["pack_objects"], 1)

        oid = b"a" * 40
        bad_cases: dict[str, bytes] = {
            "duplicate_ack_packet": (
                self._pkt(b"acknowledgments\n")
                + self._pkt(b"ACK " + oid + b" ready\n")
                + self._pkt(b"ACK " + oid + b" ready\n")
                + b"0001"
                + self._pkt(b"packfile\n")
                + self._pkt(b"\x01" + pack)
                + b"0000"
            ),
            "duplicate_section_header": (
                self._pkt(b"acknowledgments\n")
                + self._pkt(b"acknowledgments\n")
                + b"0001"
                + self._pkt(b"packfile\n")
                + self._pkt(b"\x01" + pack)
                + b"0000"
            ),
            "duplicate_delimiter": (
                self._pkt(b"acknowledgments\n")
                + b"0001"
                + b"0001"
                + self._pkt(b"packfile\n")
                + self._pkt(b"\x01" + pack)
                + b"0000"
            ),
            "empty_sideband1_packet": (
                self._pkt(b"packfile\n")
                + self._pkt(b"\x01")
                + self._pkt(b"\x01" + pack)
                + b"0000"
            ),
            "uppercase_wire_framing_hex": (
                b"000Dpackfile\n"
                + self._pkt(b"\x01" + pack)
                + b"0000"
            ),
            "unexpected_pre_packfile_packet": (
                self._pkt(b"forged-section\n")
                + self._pkt(b"packfile\n")
                + self._pkt(b"\x01" + pack)
                + b"0000"
            ),
            "invalid_pack_version": (
                self._pkt(b"packfile\n")
                + self._pkt(b"\x01" + b"PACK" + (99).to_bytes(4, "big") + (1).to_bytes(4, "big") + b"\x00" * 20)
                + b"0000"
            ),
            "delimiter_inside_packfile": (
                self._pkt(b"packfile\n")
                + self._pkt(b"\x01" + pack[:16])
                + b"0001"
                + self._pkt(b"\x01" + pack[16:])
                + b"0000"
            ),
            "sideband_error_channel3": (
                self._pkt(b"packfile\n")
                + self._pkt(b"\x03fatal: corrupted\n")
                + b"0000"
            ),
            "trailing_bytes_after_flush": valid_body + b"0000",
        }
        for label, bad_body in bad_cases.items():
            with self.subTest(case=label), self.assertRaises(transport.Incomplete):
                transport.fetch_counts(bad_body)

    def test_compare_tool_rejects_altered_helper_same_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            installed = root / "git-remote-http"
            built = root / "built-git-remote-http"
            installed.write_bytes(b"#!/bin/sh\necho ok\n")
            built.write_bytes(b"#!/bin/sh\necho ok\n")
            installed.chmod(0o700)
            built.chmod(0o700)
            self.assertEqual(len(transport.compare_tool(installed, built)), 64)

            # Mutate 1 byte while preserving exact file size.
            installed.write_bytes(b"#!/bin/sh\necho OK\n")
            installed.chmod(0o700)
            with self.assertRaises(transport.Incomplete):
                transport.compare_tool(installed, built)

    def test_partial_samples_and_failed_oracle_refuse_credit_and_withhold_timing_claims(self) -> None:
        rows = {r.row_id: r for r in pt.load_performance_targets(REPO_ROOT / pt.REGISTRY)}
        hw = {"os": "linux", "arch": "x86_64", "nvme_observed": True, "cpu_model": "x", "ram_gib": 64, "cpu_cores": 8}
        args = Namespace(smoke=False, strict_thresholds=False, fg="fg")

        observations = [
            pt.RowMeasurement(rows["PERF-001"], pt.WORKLOADS["PERF-001"].unit, [10, 11], [10], True, "unbalanced A2"),
            pt.RowMeasurement(rows["PERF-002"], pt.WORKLOADS["PERF-002"].unit, [100], [], True, "empty A2"),
            pt.RowMeasurement(rows["PERF-007"], pt.WORKLOADS["PERF-007"].unit, [12, 13], [12, 14], True, "clean twin"),
            pt.RowMeasurement(rows["PERF-008"], pt.WORKLOADS["PERF-008"].unit, [20, 21], [20, 22], False, "swapped span"),
        ]
        report, ndjson = pt.prepare_report(args, observations, "deadbeef", False, "0" * 64, {}, "", {}, hw)
        by_id = {row["id"]: row for row in report["rows"]}

        # Row-specific refusal: PERF-001 and PERF-002 are INCOMPLETE, PERF-008 is ORACLE_FAIL, PERF-007 stays PASS.
        self.assertEqual(report["oracle_failures"], 3)
        self.assertEqual(by_id["PERF-001"]["verdict"], "INCOMPLETE")
        self.assertFalse(by_id["PERF-001"]["timing_credit_allowed"])
        self.assertIsNone(by_id["PERF-001"]["threshold_ok"])
        self.assertEqual(by_id["PERF-002"]["verdict"], "INCOMPLETE")
        self.assertFalse(by_id["PERF-002"]["timing_credit_allowed"])
        self.assertEqual(by_id["PERF-008"]["verdict"], "ORACLE_FAIL")
        self.assertFalse(by_id["PERF-008"]["timing_credit_allowed"])
        self.assertEqual(by_id["PERF-007"]["verdict"], "PASS")
        self.assertTrue(by_id["PERF-007"]["timing_credit_allowed"])

        # NDJSON rows preserve timing_credit_allowed and evidence_class distinctly.
        ndjson_by_id = {json.loads(line)["row_id"]: json.loads(line) for line in ndjson.splitlines()}
        self.assertFalse(ndjson_by_id["PERF-001"]["timing_credit_allowed"])
        self.assertTrue(ndjson_by_id["PERF-007"]["timing_credit_allowed"])
        self.assertEqual(ndjson_by_id["PERF-007"]["evidence_class"], "benchmark_qualified")

        # Printed report MUST withhold timing claims for every failed/incomplete row.
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            pt.print_report(report)
        rendered = buf.getvalue()
        for row_id in ("PERF-001", "PERF-002", "PERF-008"):
            line = next(ln for ln in rendered.splitlines() if f"  {row_id} " in ln)
            self.assertIn("timing=WITHHELD(no_credit)", line)
            self.assertNotIn("p50=", line)
        p7_line = next(ln for ln in rendered.splitlines() if "  PERF-007 " in ln)
        self.assertIn("p50=", p7_line)

    def test_single_field_same_length_mutations_across_perf001_007_008(self) -> None:
        # PERF-001: swapped refs preserving exact ref count and hex length.
        oid_a, oid_b = "1" * 40, "2" * 40
        src_raw = f"HEAD\t{oid_a}\trefs/heads/main\nrefs/heads/main\t{oid_a}\t\nrefs/tags/v1\t{oid_b}\t\n"
        adv_ok = f"ref: refs/heads/main\tHEAD\n{oid_a}\tHEAD\n{oid_a}\trefs/heads/main\n{oid_b}\trefs/tags/v1\n"
        clone_ok = (
            f"HEAD\t{oid_a}\trefs/heads/main\n"
            f"refs/heads/main\t{oid_a}\t\n"
            f"refs/remotes/origin/HEAD\t{oid_a}\trefs/remotes/origin/main\n"
            f"refs/remotes/origin/main\t{oid_a}\t\n"
            f"refs/tags/v1\t{oid_b}\t\n"
        )
        adv_swapped = f"ref: refs/heads/main\tHEAD\n{oid_b}\tHEAD\n{oid_b}\trefs/heads/main\n{oid_a}\trefs/tags/v1\n"
        clone_swapped = (
            f"HEAD\t{oid_b}\trefs/heads/main\n"
            f"refs/heads/main\t{oid_b}\t\n"
            f"refs/remotes/origin/HEAD\t{oid_b}\trefs/remotes/origin/main\n"
            f"refs/remotes/origin/main\t{oid_b}\t\n"
            f"refs/tags/v1\t{oid_a}\t\n"
        )
        self.assertEqual(
            pt.verify_perf001_ref_parity(src_raw, adv_ok, clone_ok, {oid_a, oid_b}, {oid_a, oid_b}, oid_width=40, local_head_oid=oid_a),
            [],
        )
        self.assertTrue(
            pt.verify_perf001_ref_parity(src_raw, adv_swapped, clone_swapped, {oid_a, oid_b}, {oid_a, oid_b}, oid_width=40, local_head_oid=oid_b)
        )

        # PERF-007: same-count reordered issue pages preserving exact length + unrelated exit-2 refusal on limit 101.
        tenant_id, repo_id = "11" * 16, "22" * 16
        expected_issues = [
            {"number": 1, "version": 1, "state": "open", "title": "issue-001"},
            {"number": 2, "version": 1, "state": "open", "title": "issue-002"},
        ]
        reordered_issues = list(reversed(expected_issues))
        base_env = {
            "type": "issue_page",
            "schema_version": 1,
            "scope": "repository_issues",
            "tenant_id": tenant_id,
            "repository_id": repo_id,
            "object_format": "sha1",
            "after": 0,
            "limit": 100,
            "count": 2,
            "has_more": False,
            "next_after": None,
            "node_closed": True,
        }
        self.assertEqual(
            pt.verify_perf007_issue_page(
                {**base_env, "issues": expected_issues},
                expected_issues,
                tenant_id=tenant_id,
                repo_id=repo_id,
                object_format="sha1",
            ),
            [],
        )
        self.assertTrue(
            pt.verify_perf007_issue_page(
                {**base_env, "issues": reordered_issues},
                expected_issues,
                tenant_id=tenant_id,
                repo_id=repo_id,
                object_format="sha1",
            )
        )
        self.assertEqual(pt.verify_perf007_limit_refusal("issues", 2, "", "fg: --limit must be 1..100"), [])
        self.assertTrue(pt.verify_perf007_limit_refusal("issues", 2, "", "fg: storage root not found"))

    def test_e_process_matches_native_predictable_integer_bets(self):
        # Independently recorded fgit-benchmark controls. A bet that is twice
        # the configured cap incorrectly fires at step 27 on alternating ties.
        for candidate, verdict, step, wealth, ratio in (
            ([200, 100] * 20, "admitted", None, 37_000_359, 73_725_668),
            ([115] * 40, "regression_detected", 24, 107_055_959, 2_353_832),
            ([120, 80] * 20, "admitted", None, 350_524, 425_997),
        ):
            with self.subTest(candidate=candidate[:2]):
                result = pt._exact_integer_e_process_eval([(100, item) for item in candidate])
                self.assertEqual((result["verdict"], result["alarm_step"], result["wealth_ppm"],
                                  result["ratio_wealth_ppm"]), (verdict, step, wealth, ratio))

    def test_control_alarm_withholds_credit_without_changing_oracle_or_fixed_threshold(self):
        rows = pt.load_performance_targets(REPO_ROOT / pt.REGISTRY)
        hw = dict(os="linux", arch="x86_64", cpu_model="control", ram_gib=32, nvme_observed=True)
        for strict in (False, True):
            args = Namespace(smoke=False, strict_thresholds=strict, fg="fg")
            for count, candidate, alarm in ((40, 115, True), (40, 100, False), (4, 115, False)):
                measurement = pt.RowMeasurement(rows[0], "ms", [100] * count, [candidate] * count, True, "control")
                report, raw = pt.prepare_report(args, [measurement], "control", False, "0" * 64, {}, "", {}, hw)
                row = report["rows"][0]
                sample = json.loads(raw)
                self.assertTrue(row["threshold_ok"])
                self.assertTrue(row["oracle_ok"])
                self.assertEqual(report["active_threshold_failures"], 0)
                self.assertEqual(report["oracle_failures"], 0)
                self.assertEqual(report["e_process_aa_failures"], int(alarm))
                self.assertEqual(pt.campaign_exit_code(report), int(alarm))
                for item in (row, sample):
                    self.assertIs(item["timing_credit_allowed"], not alarm)
                    self.assertEqual(item["verdict"], "UNSTABLE_CONTROL" if alarm else "PASS")
                    self.assertEqual(item["e_process_aa_gate"], report["e_process_aa_gates"]["PERF-001"])

    def test_requested_evaluator_cannot_disappear_or_be_replaced_by_the_mirror(self):
        row = dict(id="PERF-001", unit="ms", object_format="sha1", threshold="<= 5000 ms",
                   raw_samples_a1=[100] * 8, raw_samples_a2=[101] * 8)
        with tempfile.TemporaryDirectory() as tmp:
            for binary in (Path(tmp) / "absent", Path(sys.executable)):
                for evaluate in (pt.compute_e_process_aa_gates, pt.compute_cvar_dro_tail_gates):
                    with self.subTest(binary=binary, evaluate=evaluate.__name__), self.assertRaises(transport.Incomplete):
                        evaluate([row], fgit_benchmark_bin=binary, git_sha="a" * 40)
            outputs = Namespace(fg=Path("fg"), repo_root=REPO_ROOT, fgit_benchmark=Path(tmp) / "benchmark",
                                out_json=Path(tmp) / "benchmark", out_ndjson=Path(tmp) / "samples")
            with self.assertRaisesRegex(pt.ladder.LadderError, "overlap"):
                pt.check_outputs(outputs)

    def test_native_gate_identity_uses_verified_corpus_tip_for_different_hash_domain(self):
        row = dict(id="PERF-005", object_format="sha256", extra={"source_tip": "b" * 64})
        self.assertEqual(pt._gate_identity(row, "c" * 40), ("sha256", "b" * 64))
        self.assertEqual(pt._gate_identity(row, "c" * 64), ("sha256", "c" * 64))
        for invalid in (None, "", "a" * 40, "0" * 64, "g" * 64):
            row["extra"]["source_tip"] = invalid
            with self.assertRaises(transport.Incomplete):
                pt._gate_identity(row, "c" * 40)

    def test_replay_binds_restore_phases_and_storage_components_to_each_pass(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "authority.fsqlite").write_bytes(b"pages")
            store = pt.measured_store(Path(root))
        restores = [{"pass": n, "iteration": 0, "export_ms": 1, "verify_ms": 2, "restore_ms": n,
                     "rto_ms": 3 + n, "storage_at_close": store, "storage_after_readback": store}
                    for n in (1, 2)]
        footprints = [{"pass": n, "fg_store": store, "after_import": store,
                       "packed_git_objects": {"logical_bytes": 4 * n}} for n in (1, 2)]
        replay.check_restore_samples(restores, [4], [5])
        replay.check_storage_samples(footprints, [125.0], [62.5])
        with self.assertRaisesRegex(AssertionError, "restore"):
            replay.check_restore_samples(restores, [5], [4])
        with self.assertRaisesRegex(AssertionError, "storage"):
            replay.check_storage_samples(footprints, [62.5], [125.0])
        restores[0]["verify_ms"] += 1
        with self.assertRaisesRegex(AssertionError, "restore"):
            replay.check_restore_samples(restores, [4], [5])
        for field in ("allocated_bytes", "logical_bytes", "regular_inodes"):
            altered = deepcopy(footprints)
            altered[0]["fg_store"]["components"]["authority_db"][field] += 1
            with self.subTest(field=field), self.assertRaisesRegex(AssertionError, "component"):
                replay.check_storage_samples(altered, [125.0], [62.5])

    def test_replay_preserves_microseconds_in_fractional_milliseconds(self):
        targets = pt.load_performance_targets(REPO_ROOT / pt.REGISTRY)
        observations = [pt.RowMeasurement(row, pt.WORKLOADS[row.row_id].unit, [1] * 24,
                                          [Fraction(1001, 1000)] * 24,
                                          row.row_id == "PERF-001", "control") for row in targets]
        args = Namespace(smoke=True, strict_thresholds=False, fg="fg")
        report, raw = pt.prepare_report(args, observations, "control", False, "0" * 64, {}, "", {}, {"os": "control"})
        self.assertEqual(report["e_process_aa_failures"], 1)
        parsed = json.loads(json.dumps(report, default=pt.json_percent))
        samples = [json.loads(line) for line in raw.splitlines()]
        replay.check_sample_rows(parsed, samples)
        for bad in (True, "1", -1):
            parsed["rows"][0]["raw_samples_a1"][0] = samples[0]["raw_samples_a1"][0] = bad
            with self.subTest(bad=bad), self.assertRaisesRegex(AssertionError, "latency"):
                replay.check_sample_rows(parsed, samples)

    def test_replay_refuses_an_alarm_changed_in_both_report_and_samples(self):
        targets = pt.load_performance_targets(REPO_ROOT / pt.REGISTRY)
        observations = [pt.RowMeasurement(row, pt.WORKLOADS[row.row_id].unit, [100] * 40, [115] * 40,
                                          row.row_id == "PERF-001", "control") for row in targets]
        args = Namespace(smoke=True, strict_thresholds=False, fg="fg")
        report, raw = pt.prepare_report(args, observations, "control", False, "0" * 64, {}, "", {}, {"os": "control"})
        samples = [json.loads(line) for line in raw.splitlines()]
        replay.check_sample_rows(report, samples)
        for field, value in (("unit", "pct"), ("object_format", "sha256"), ("oracle_ok", 1)):
            altered, records = deepcopy(report), deepcopy(samples)
            altered["rows"][0][field] = records[0][field] = value
            if field == "unit":
                altered["rows"][0]["e_process_aa_gate"] = records[0]["e_process_aa_gate"] = None
                altered["e_process_aa_gates"] = {}
                altered["e_process_aa_failures"] = 0
            with self.subTest(field=field), self.assertRaisesRegex(AssertionError, "eligibility"):
                replay.check_sample_rows(altered, records)
        for digest in ("broken", "c" * 64):
            altered = dict(report, fgit_benchmark_sha256=digest)
            with self.subTest(digest=digest), self.assertRaisesRegex(AssertionError, "evaluator"):
                replay.check_sample_rows(altered, samples)
        report["e_process_aa_gates"]["PERF-001"]["alarm_step"] = 1
        samples[0]["e_process_aa_gate"]["alarm_step"] = 1
        with self.assertRaisesRegex(AssertionError, "raw pairs"):
            replay.check_sample_rows(report, samples)

    def test_control_excludes_ineligible_and_non_latency_observations(self):
        rec = dict(id="PERF-001", unit="ms", raw_samples_a1=[100] * 40, raw_samples_a2=[120] * 40)
        for change in ({"unit": "pct"}, {"oracle_ok": False}):
            self.assertEqual(pt.compute_e_process_aa_gates([{**rec, **change}]), {})

    def test_e_process_aa_gates_admit_aa_alarm_regression_and_fallback_low_n(self) -> None:
        # 1. Interleaved A/A pairs stay well below 100_000_000 ppm (alpha = 0.01) and admit.
        aa_a1 = [100 + (i % 5) for i in range(32)]
        aa_a2 = [100 + ((i + 1) % 5) for i in range(32)]
        # 2. Planted +20% shift triggers fail-closed regression_detected with wealth_ppm >= 100_000_000.
        reg_a1 = [100] * 40
        reg_a2 = [120] * 40
        # 3. Insufficient support (< 8 pairs) deterministically triggers fallback.
        few_a1 = [100, 101, 102, 103]
        few_a2 = [120, 121, 122, 123]
        gates = pt.compute_e_process_aa_gates([
            {"id": "PERF-001", "unit": "ms", "object_format": "sha1", "raw_samples_a1": aa_a1, "raw_samples_a2": aa_a2},
            {"id": "PERF-005", "unit": "ms", "object_format": "sha256", "raw_samples_a1": reg_a1, "raw_samples_a2": reg_a2},
            {"id": "PERF-007", "unit": "ms", "object_format": "sha1", "raw_samples_a1": few_a1, "raw_samples_a2": few_a2},
        ])
        self.assertEqual(gates["PERF-001"]["verdict"], "admitted")
        self.assertLess(gates["PERF-001"]["wealth_ppm"], 100_000_000)
        self.assertEqual(gates["PERF-005"]["verdict"], "regression_detected")
        self.assertGreaterEqual(gates["PERF-005"]["wealth_ppm"], 100_000_000)
        self.assertIsNotNone(gates["PERF-005"]["alarm_step"])
        self.assertEqual(gates["PERF-007"]["verdict"], "insufficient_support_fallback")
        self.assertEqual(gates["PERF-007"]["fallback_reason"], "evidence_gap")

    def test_cvar_dro_tail_gates_catch_rare_spike_fallback_and_rollback(self) -> None:
        # 1. Clean 100-sample distribution well under budget -> admitted under cvar-dro.
        clean_a1 = [10] * 50
        clean_a2 = [10] * 50
        # 2. Planted 1% rare-tail cliff (99 @ 10ms + 1 @ 8000ms): p50=p95=p99=10ms green,
        #    but CVaR_0.99 = 8_000_000 us -> MUST fail closed under cvar-dro while fixed-p99 admits!
        spike_a1 = [10] * 50
        spike_a2 = [10] * 49 + [8000]
        # 3. Low sample count (< 20) triggers deterministic conservative max + eps fallback.
        low_a1 = [10, 12, 11]
        low_a2 = [10, 11, 13]
        rows = [
            {
                "id": "PERF-001",
                "unit": "ms",
                "object_format": "sha1",
                "threshold": "<= 2000 ms",
                "raw_samples_a1": clean_a1,
                "raw_samples_a2": clean_a2,
            },
            {
                "id": "PERF-005",
                "unit": "ms",
                "object_format": "sha256",
                "threshold": "<= 1000 ms",
                "raw_samples_a1": spike_a1,
                "raw_samples_a2": spike_a2,
            },
            {
                "id": "PERF-004",
                "unit": "ms",
                "object_format": "sha1",
                "threshold": "<= 1000 ms",
                "raw_samples_a1": low_a1,
                "raw_samples_a2": low_a2,
            },
        ]
        dro_gates = pt.compute_cvar_dro_tail_gates(rows, tail_gate_mode="cvar-dro")
        self.assertEqual(dro_gates["PERF-001"]["verdict"], "admitted")
        self.assertEqual(dro_gates["PERF-005"]["verdict"], "refused_tail_budget_exceeded")
        self.assertFalse(dro_gates["PERF-005"]["admitted"])
        self.assertEqual(dro_gates["PERF-005"]["tail_risk_card"]["p50_us"], 10_000)
        self.assertEqual(dro_gates["PERF-005"]["tail_risk_card"]["p95_us"], 10_000)
        self.assertEqual(dro_gates["PERF-005"]["tail_risk_card"]["p99_us"], 10_000)
        self.assertEqual(dro_gates["PERF-005"]["tail_risk_card"]["cvar_99_us"], 8_000_000)
        self.assertGreater(
            dro_gates["PERF-005"]["tail_risk_card"]["cvar_dro_us"],
            dro_gates["PERF-005"]["tail_risk_card"]["cvar_99_us"],
        )
        self.assertEqual(dro_gates["PERF-004"]["verdict"], "fallback_admitted")
        self.assertEqual(
            dro_gates["PERF-004"]["tail_risk_card"]["fallback_reason"],
            "insufficient_tail_support_fallback",
        )

        # Explicit --tail-gate fixed-p99 rollback admits the same 1% spike because p99 == 10ms!
        p99_gates = pt.compute_cvar_dro_tail_gates(rows, tail_gate_mode="fixed-p99")
        self.assertEqual(p99_gates["PERF-005"]["verdict"], "fallback_admitted")
        self.assertTrue(p99_gates["PERF-005"]["admitted"])
        self.assertEqual(
            p99_gates["PERF-005"]["tail_risk_card"]["fallback_reason"],
            "rollback_fixed_p99",
        )


if __name__ == "__main__":
    unittest.main()
