#!/usr/bin/env python3
"""Unit and staging-listener tests for scripts/bench/push_hosted_topology.py
(`frankengit-epic-zy8q.55`)."""

from __future__ import annotations

import copy
import http.client
import http.server
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import push_hosted_topology as pht  # noqa: E402


def sample_targets() -> list[pht.SyntheticTarget]:
    return [
        pht.SyntheticTarget(
            account_synthetic_id="synth-acct-a",
            tenant_id="11" * 16,
            repository_id="a1" * 16,
            route_path="/synth-acct-a/bench.git",
            listener_id="acct-synth-acct-a",
        ),
        pht.SyntheticTarget(
            account_synthetic_id="synth-acct-b",
            tenant_id="22" * 16,
            repository_id="b2" * 16,
            route_path="/synth-acct-b/bench.git",
            listener_id="acct-synth-acct-b",
        ),
    ]


def sample_ceilings_doc() -> dict:
    path_stats = {
        "sustained_accepted_per_min": 36.5,
        "p50_ms": 42.0,
        "p99_ms": 98.5,
        "refusal_onset_per_min": None,
        "throttle_onset_per_min": None,
        "samples_count": 8,
        "oracle_ok": True,
    }
    return {
        "schema": pht.CEILINGS_SCHEMA,
        "schema_version": pht.CEILINGS_SCHEMA_VERSION,
        "bead": "frankengit-epic-zy8q.55",
        "sha": "a" * 40,
        "fg_sha256": "b" * 64,
        "topology_profile": "staging_loopback_proxy",
        "synthetic_accounts": ["synth-acct-a", "synth-acct-b"],
        "accounts": {
            "synth-acct-a": {
                "listener": "acct-synth-acct-a",
                "paths": {"direct": dict(path_stats), "ingress": dict(path_stats)},
            },
            "synth-acct-b": {
                "listener": "acct-synth-acct-b",
                "paths": {"direct": dict(path_stats), "ingress": dict(path_stats)},
            },
        },
        "listeners": {
            "acct-synth-acct-a": {"sustained_accepted_per_min": 36.5},
            "acct-synth-acct-b": {"sustained_accepted_per_min": 36.5},
        },
        "isolation": {
            "victim_account": "synth-acct-a",
            "neighbor_account": "synth-acct-b",
            "aa_pass_1_p99_ms": 80.0,
            "aa_pass_2_p99_ms": 85.0,
            "aa_noise_band_ms": 5.0,
            "neighbor_under_load_p99_ms": 88.0,
            "within_aa_noise_band": True,
        },
        "non_claim": "Staging loopback proxy observation only; not production Cloudflare Worker+Tunnel.",
    }


class TestSyntheticSetGuard(unittest.TestCase):
    """AC4: foreign tenant/account/route refused paired with a synthetic twin accepted."""

    def test_accepts_declared_synthetic_and_refuses_foreign_twins(self) -> None:
        guard = pht.SyntheticSetGuard(sample_targets())

        # Permitted synthetic twin.
        accepted = guard.assert_allowed(
            account_synthetic_id="synth-acct-a",
            tenant_id="11" * 16,
            repository_id="a1" * 16,
            target_url="http://127.0.0.1:41001/synth-acct-a/bench.git",
        )
        self.assertEqual(accepted.listener_id, "acct-synth-acct-a")

        # Foreign tenant ID paired with otherwise identical synthetic request -> REFUSED.
        with self.assertRaises(pht.SyntheticSetGuardError) as ctx_tenant:
            guard.assert_allowed(
                account_synthetic_id="synth-acct-a",
                tenant_id="99" * 16,
                repository_id="a1" * 16,
                target_url="http://127.0.0.1:41001/synth-acct-a/bench.git",
            )
        self.assertEqual(ctx_tenant.exception.code, "foreign_tenant_refused")

        # Cross-account tenant swap (acct-a with acct-b's tenant_id) -> REFUSED.
        with self.assertRaises(pht.SyntheticSetGuardError) as ctx_swap:
            guard.assert_allowed(
                account_synthetic_id="synth-acct-a",
                tenant_id="22" * 16,
                repository_id="a1" * 16,
                target_url="http://127.0.0.1:41001/synth-acct-a/bench.git",
            )
        self.assertEqual(ctx_swap.exception.code, "foreign_tenant_refused")

        # Foreign customer account name -> REFUSED.
        with self.assertRaises(pht.SyntheticSetGuardError) as ctx_acct:
            guard.assert_allowed(
                account_synthetic_id="acme-prod",
                tenant_id="11" * 16,
                repository_id="a1" * 16,
                target_url="http://127.0.0.1:41001/acme-prod/bench.git",
            )
        self.assertEqual(ctx_acct.exception.code, "foreign_account_refused")

        # Foreign repository ID -> REFUSED.
        with self.assertRaises(pht.SyntheticSetGuardError) as ctx_repo:
            guard.assert_allowed(
                account_synthetic_id="synth-acct-a",
                tenant_id="11" * 16,
                repository_id="ff" * 16,
                target_url="http://127.0.0.1:41001/synth-acct-a/bench.git",
            )
        self.assertEqual(ctx_repo.exception.code, "foreign_repository_refused")

        # Foreign URL route path -> REFUSED.
        with self.assertRaises(pht.SyntheticSetGuardError) as ctx_route:
            guard.assert_allowed(
                account_synthetic_id="synth-acct-a",
                tenant_id="11" * 16,
                repository_id="a1" * 16,
                target_url="http://127.0.0.1:41001/customer/real-repo.git",
            )
        self.assertEqual(ctx_route.exception.code, "foreign_route_refused")

    def test_constructor_refuses_non_synthetic_prefix_and_empty_set(self) -> None:
        with self.assertRaises(pht.SyntheticSetGuardError) as ctx_empty:
            pht.SyntheticSetGuard([])
        self.assertEqual(ctx_empty.exception.code, "empty_synthetic_set")

        bad = pht.SyntheticTarget(
            account_synthetic_id="prod-tenant",
            tenant_id="11" * 16,
            repository_id="a1" * 16,
            route_path="/prod-tenant/bench.git",
            listener_id="l1",
        )
        with self.assertRaises(pht.SyntheticSetGuardError) as ctx_bad:
            pht.SyntheticSetGuard([bad])
        self.assertEqual(ctx_bad.exception.code, "invalid_synthetic_account_id")


class TestCeilingsArtifactSchema(unittest.TestCase):
    def test_valid_artifact_passes_and_mutations_fail_closed(self) -> None:
        base = sample_ceilings_doc()
        pht.validate_ceilings_artifact(base)

        # Bad commit SHA
        d1 = copy.deepcopy(base)
        d1["sha"] = "not-a-sha"
        with self.assertRaises(pht.CeilingsSchemaError) as c1:
            pht.validate_ceilings_artifact(d1)
        self.assertEqual(c1.exception.code, "invalid_sha")

        # Missing ingress path
        d2 = copy.deepcopy(base)
        del d2["accounts"]["synth-acct-a"]["paths"]["ingress"]
        with self.assertRaises(pht.CeilingsSchemaError) as c2:
            pht.validate_ceilings_artifact(d2)
        self.assertEqual(c2.exception.code, "missing_path_measurement")

        # Foreign non-synthetic account in ceilings artifact
        d3 = copy.deepcopy(base)
        d3["accounts"]["real-customer"] = d3["accounts"].pop("synth-acct-b")
        with self.assertRaises(pht.CeilingsSchemaError) as c3:
            pht.validate_ceilings_artifact(d3)
        self.assertEqual(c3.exception.code, "foreign_account_in_artifact")

        # Missing isolation noise band comparison
        d4 = copy.deepcopy(base)
        del d4["isolation"]["within_aa_noise_band"]
        with self.assertRaises(pht.CeilingsSchemaError) as c4:
            pht.validate_ceilings_artifact(d4)
        self.assertEqual(c4.exception.code, "missing_isolation_field")

        # Leaked Bearer token caught
        d5 = copy.deepcopy(base)
        d5["non_claim"] = "leaked Bearer abcdef123456"
        with self.assertRaises(pht.CeilingsSchemaError) as c5:
            pht.validate_ceilings_artifact(d5)
        self.assertEqual(c5.exception.code, "credential_leak_in_artifact")


class TestStagingIngressProxy(unittest.TestCase):
    def test_forwards_matching_route_and_rejects_unknown_route(self) -> None:
        seen: list[tuple[str, str, bytes]] = []

        class Upstream(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                seen.append((self.path, self.headers.get("X-FrankenGit-Staging-Ingress", ""), body))
                resp = b"ok-upstream"
                self.send_response(200)
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        t = threading.Thread(target=upstream.serve_forever, daemon=True)
        t.start()
        proxy = pht.StagingIngressProxy(
            {"/synth-acct-a/bench.git": ("127.0.0.1", upstream.server_address[1])}
        )
        try:
            conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
            conn.request("POST", "/synth-acct-a/bench.git/git-receive-pack", body=b"payload-123")
            r1 = conn.getresponse()
            b1 = r1.read()
            conn.close()
            self.assertEqual(r1.status, 200)
            self.assertEqual(b1, b"ok-upstream")
            self.assertEqual(seen[0], ("/synth-acct-a/bench.git/git-receive-pack", "loopback-proxy-v1", b"payload-123"))

            conn2 = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
            conn2.request("GET", "/foreign-account/repo.git/info/refs")
            r2 = conn2.getresponse()
            _ = r2.read()
            conn2.close()
            self.assertEqual(r2.status, 404)
        finally:
            proxy.close()
            upstream.shutdown()
            upstream.server_close()
            t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
