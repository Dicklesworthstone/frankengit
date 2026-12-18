#!/usr/bin/env python3
"""Unit tests for debt reconciliation (duplicate completion, late cancellation,
mixed units) and cohort regression detection (`frankengit-rqe2`)."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cold_under_load as cul  # noqa: E402


def sample_passing_report() -> dict:
    def one_format(fmt: str) -> dict:
        dist = cul.summarize_samples_us([410, 425, 430, 440, 490])
        residency_single = {
            "routes": 3,
            "resident_routes": 1,
            "dormant_routes": 2,
            "peak_in_flight_opens": 1,
            "total_opens": 1,
            "cold_wakes": 1,
            "warm_reuses": 8,
            "evictions": 0,
        }
        residency_evicted = {
            "routes": 3,
            "resident_routes": 0,
            "dormant_routes": 3,
            "peak_in_flight_opens": 1,
            "total_opens": 1,
            "cold_wakes": 1,
            "warm_reuses": 3,
            "evictions": 1,
            "evicted_routes": 1,
        }
        doc_ok = {
            "pool_conserved": True,
            "slots_available": 32,
            "slots_total": 32,
            "outstanding": 0,
            "queued": 0,
            "fg_completed": 6,
            "repair_completed": 1,
            "checkpoint_completed": 1,
            "outbox_completed": 1,
            "refused": 0,
            "unsettled_drops": 0,
            "max_wait_ticks": 0,
        }
        return {
            "hash_format": fmt,
            "namespaces": ["ns-alpha/target", "ns-beta/bystander-1", "ns-gamma/bystander-2"],
            "aa_controls": {
                "aa_warm_a": {"latency_distribution": dist, "rss_kib": 12000, "open_fds": 14, "bystander_open_fds": 0},
                "aa_warm_b": {"latency_distribution": dist, "rss_kib": 12000, "open_fds": 14, "bystander_open_fds": 0},
                "aa_cold_a": {
                    "latency_distribution": dist,
                    "wake_us": 900,
                    "idle_open_fds_before": 7,
                    "evicted_open_fds": 7,
                    "bystander_open_fds": 0,
                    "residency": residency_evicted,
                },
                "aa_cold_b": {
                    "latency_distribution": dist,
                    "wake_us": 920,
                    "idle_open_fds_before": 7,
                    "evicted_open_fds": 7,
                    "bystander_open_fds": 0,
                    "residency": residency_evicted,
                },
            },
            "aa_comparison": {
                "idle_descriptors_aa_cold_a": 7,
                "idle_descriptors_aa_cold_b": 7,
                "evicted_descriptors_aa_cold_a": 7,
                "evicted_descriptors_aa_cold_b": 7,
                "wake_us_aa_cold_a": 900,
                "wake_us_aa_cold_b": 920,
                "quiescence_ms_aa_cold_a": 40,
                "quiescence_ms_aa_cold_b": 42,
                "dormant_bytes_total": 28345,
                "storage_price_per_gb_month": "unknown",
            },
            "debt_reconciliation": {
                "pool_conserved": True,
                "active_leases": 0,
                "queued_waiters": 0,
            },
            "cohorts": {
                "idle": {
                    "dormant_bytes": {"ns-alpha/target": 12345, "ns-beta/bystander-1": 8000, "ns-gamma/bystander-2": 8000},
                    "rss_kib": 10240,
                    "open_fds": 12,
                    "repo_open_fds": 0,
                    "bystander_open_fds": 0,
                    "permanent_repo_workers": 0,
                    "worktrees_required": False,
                    "quiescence_ms": 15,
                    "drain_clean": True,
                    "leaked_children": 0,
                    "residency": {"routes": 3, "resident_routes": 0, "dormant_routes": 3, "total_opens": 0, "cold_wakes": 0},
                },
                "warm": {
                    "latency_distribution": dist,
                    "fg_expected": 6,
                    "fg_succeeded": 6,
                    "retries": 0,
                    "rss_kib": 14000,
                    "open_fds": 18,
                    "bystander_open_fds": 0,
                    "quiescence_ms": 20,
                    "drain_clean": True,
                    "leaked_children": 0,
                    "residency": residency_single,
                    "doctor_joint_budget": doc_ok,
                },
                "cold_under_maintenance": {
                    "latency_distribution": dist,
                    "wake_us": 1500,
                    "fg_expected": 6,
                    "fg_succeeded": 6,
                    "retries": 1,
                    "repaired_blob_verified": True,
                    "webhook_deliveries_received": 1,
                    "rss_kib": 16000,
                    "open_fds": 19,
                    "bystander_open_fds": 0,
                    "quiescence_ms": 25,
                    "drain_clean": True,
                    "leaked_children": 0,
                    "residency": residency_single,
                    "doctor_joint_budget": doc_ok,
                },
                "overloaded": {
                    "latency_distribution": dist,
                    "fg_expected": 6,
                    "fg_succeeded": 6,
                    "retries": 2,
                    "overload_burst": {
                        "attempted": 10,
                        "succeeded": 7,
                        "refused_bounded": 3,
                        "completed_or_refused": 10,
                        "unexpected_errors": 0,
                        "server_refused_transports": 3,
                    },
                    "rss_kib": 17000,
                    "open_fds": 20,
                    "bystander_open_fds": 0,
                    "quiescence_ms": 30,
                    "drain_clean": True,
                    "leaked_children": 0,
                    "residency": residency_single,
                    "doctor_joint_budget": doc_ok,
                },
            },
            "restart_and_clean_replay": {
                "refs_match_clean_replay": True,
                "issues_match_clean_replay": True,
                "outcomes_match_clean_replay": True,
                "pinned_git_clone_verified": True,
                "repaired_blob_matches_source": True,
                "export_pack_verified": True,
                "bystanders_untouched": True,
            },
        }

    return {
        "schema": "frankengit.e2e.v1",
        "bead": "frankengit-rqe2",
        "source_sha": "deadbeef" * 5,
        "formats": {"sha1": one_format("sha1"), "sha256": one_format("sha256")},
    }


class TestDebtReconciliation(unittest.TestCase):
    def test_duplicate_completion_is_idempotent_and_rejects_conflict(self) -> None:
        rec = cul.DebtReconciler(
            capacity={"mib": 16, "cpu_ms": 2000, "slots": 4, "objects": 1000},
            floors={
                "foreground": {"mib": 8, "cpu_ms": 1000, "slots": 2, "objects": 500},
                "repair": {"mib": 2, "cpu_ms": 250, "slots": 1, "objects": 100},
                "checkpoint": {"mib": 2, "cpu_ms": 250, "slots": 1, "objects": 100},
            },
        )
        rec.apply(
            {
                "event": "admitted",
                "lease_id": "L-1",
                "service_class": "checkpoint",
                "tick": 1,
                "requested": {"kib": 2048, "cpu_us": 250_000, "slots": 1, "objects": 10},
            }
        )
        # First completion uses MiB + ms; duplicate replay uses KiB + us for exact same quantity!
        rec.apply(
            {
                "event": "completed",
                "lease_id": "L-1",
                "service_class": "checkpoint",
                "tick": 3,
                "consumed": {"mib": 2, "cpu_ms": 250, "slots": 1, "objects": 10},
            }
        )
        rec.apply(
            {
                "event": "completed",
                "lease_id": "L-1",
                "service_class": "checkpoint",
                "tick": 4,
                "consumed": {"kib": 2048, "cpu_us": 250_000, "slots": 1, "objects": 10},
            }
        )
        snap = rec.summary()
        self.assertTrue(snap["pool_conserved"])
        self.assertEqual(snap["duplicate_completions_ignored"], 1)
        self.assertEqual(snap["per_class"]["checkpoint"]["completed"], 1)
        self.assertEqual(snap["active_leases"], 0)
        self.assertEqual(snap["available"], snap["capacity"])

        # Conflicting duplicate completion (changed consumed quantity or service class) MUST fail closed.
        with self.assertRaises(cul.DebtReconciliationError) as ctx1:
            rec.apply(
                {
                    "event": "completed",
                    "lease_id": "L-1",
                    "service_class": "checkpoint",
                    "tick": 5,
                    "consumed": {"kib": 2049, "cpu_us": 250_000, "slots": 1, "objects": 10},
                }
            )
        self.assertEqual(ctx1.exception.code, "conflicting_duplicate_completion")

        with self.assertRaises(cul.DebtReconciliationError) as ctx2:
            rec.apply(
                {
                    "event": "completed",
                    "lease_id": "L-1",
                    "service_class": "repair",
                    "tick": 5,
                    "consumed": {"mib": 2, "cpu_ms": 250, "slots": 1, "objects": 10},
                }
            )
        self.assertEqual(ctx2.exception.code, "conflicting_duplicate_completion")

    def test_late_cancellation_after_dispatch_and_after_settlement(self) -> None:
        rec = cul.DebtReconciler(capacity={"bytes": 10_000, "slots": 2, "ticks": 100})
        # Queued -> admitted -> late waiter_cancelled(was_dispatched=True) BEFORE claim releases capacity.
        rec.apply(
            {
                "event": "queued",
                "lease_id": "W-1",
                "service_class": "repair",
                "tick": 1,
                "requested": {"bytes": 4_000, "slots": 1, "ticks": 10},
            }
        )
        rec.apply(
            {
                "event": "admitted",
                "lease_id": "W-1",
                "service_class": "repair",
                "tick": 4,
                "requested": {"bytes": 4_000, "slots": 1, "ticks": 10},
            }
        )
        self.assertEqual(rec.outstanding_by_dimension()["slots"], 1)
        rec.apply(
            {
                "event": "waiter_cancelled",
                "lease_id": "W-1",
                "service_class": "repair",
                "tick": 5,
                "was_dispatched": True,
            }
        )
        self.assertEqual(rec.outstanding_by_dimension()["slots"], 0)
        self.assertEqual(rec.dispatched_then_cancelled, 1)

        # Second lease settles cleanly; late cancellation arriving AFTER settlement is safely ignored.
        rec.apply(
            {
                "event": "admitted",
                "lease_id": "W-2",
                "service_class": "outbox",
                "tick": 6,
                "requested": {"bytes": 2_000, "slots": 1, "ticks": 5},
            }
        )
        rec.apply(
            {
                "event": "completed",
                "lease_id": "W-2",
                "service_class": "outbox",
                "tick": 9,
                "consumed": {"bytes": 2_000, "slots": 1, "ticks": 3},
            }
        )
        rec.apply(
            {
                "event": "waiter_cancelled",
                "lease_id": "W-2",
                "service_class": "outbox",
                "tick": 12,
                "was_dispatched": True,
            }
        )
        snap = rec.summary()
        self.assertTrue(snap["pool_conserved"])
        self.assertEqual(snap["active_leases"], 0)
        self.assertEqual(snap["late_cancellations_ignored"], 1)
        self.assertEqual(snap["per_class"]["outbox"]["completed"], 1)
        self.assertEqual(snap["per_class"]["outbox"]["cancelled_waiters"], 0)
        self.assertEqual(snap["per_class"]["repair"]["cancelled_waiters"], 1)
        self.assertEqual(snap["per_class"]["repair"]["max_debt_age_ticks"], 3)

    def test_mixed_units_exact_conversion_and_refusal_of_dimension_mismatch(self) -> None:
        vec = cul.normalize_vector(
            {
                "memory": (4, "kib"),
                "cpu": (2, "ticks"),
                "slots": (3, "slots"),
                "objects": (42, "objects"),
            },
            expected_dimensions={
                "memory": "bytes",
                "cpu": "time_us",
                "slots": "slots",
                "objects": "objects",
            },
        )
        self.assertEqual(vec, {"bytes": 4096, "time_us": 10_000, "slots": 3, "objects": 42})

        # Cross-dimension confusion (bytes supplied where slots expected) MUST fail closed.
        with self.assertRaises(cul.DebtReconciliationError) as ctx_dim:
            cul.normalize_vector(
                {"slots": (4, "kib")},
                expected_dimensions={"slots": "slots"},
            )
        self.assertEqual(ctx_dim.exception.code, "incompatible_unit_dimension")

        # Ambiguous duplicate dimension (bytes + kib together) MUST fail closed.
        with self.assertRaises(cul.DebtReconciliationError) as ctx_dup:
            cul.normalize_vector({"bytes": 1024, "kib": 1})
        self.assertEqual(ctx_dup.exception.code, "ambiguous_duplicate_dimension")

        # Floats, booleans, negatives, and unknown units MUST fail closed.
        for bad_val, bad_unit, expected_code in [
            (1.5, "mib", "non_integer_quantity"),
            (True, "slots", "non_integer_quantity"),
            (-1, "bytes", "negative_quantity"),
            (1, "parsecs", "unknown_unit"),
        ]:
            with self.assertRaises(cul.DebtReconciliationError) as ctx_bad:
                cul.normalize_quantity(bad_val, bad_unit)
            self.assertEqual(ctx_bad.exception.code, expected_code)

        # Mixed-unit overflow past capacity MUST trigger conservation_violation even when slots remain free!
        rec = cul.DebtReconciler(capacity={"kib": 8, "slots": 10})
        rec.apply(
            {
                "event": "admitted",
                "lease_id": "M-1",
                "service_class": "foreground",
                "tick": 1,
                "requested": {"bytes": 6144, "slots": 1},
            }
        )
        with self.assertRaises(cul.DebtReconciliationError) as ctx_cons:
            rec.apply(
                {
                    "event": "admitted",
                    "lease_id": "M-2",
                    "service_class": "repair",
                    "tick": 2,
                    "requested": {"kib": 3, "slots": 1},
                }
            )
        self.assertEqual(ctx_cons.exception.code, "conservation_violation")


class TestCohortEvaluator(unittest.TestCase):
    def test_clean_report_passes_and_planted_regressions_are_caught_without_budget_changes(self) -> None:
        base = sample_passing_report()
        ok = cul.evaluate_campaign(base, forbidden_literals=["supersecret-token-xyz"])
        self.assertEqual(ok["verdict"], "PASS", ok)

        # Planted regression 1: bystander namespace woke during cold_under_maintenance.
        r1 = copy.deepcopy(base)
        r1["formats"]["sha256"]["cohorts"]["cold_under_maintenance"]["bystander_open_fds"] = 1
        res1 = cul.evaluate_campaign(r1)
        self.assertEqual(res1["verdict"], "FAIL")
        self.assertTrue(any("bystander_woken_fds" in f for f in res1["failures"]), res1)

        # Planted regression 2: second repository woke (cold_wakes == 2 / resident_routes == 2).
        r2 = copy.deepcopy(base)
        r2["formats"]["sha1"]["cohorts"]["warm"]["residency"]["cold_wakes"] = 2
        r2["formats"]["sha1"]["cohorts"]["warm"]["residency"]["resident_routes"] = 2
        res2 = cul.evaluate_campaign(r2)
        self.assertEqual(res2["verdict"], "FAIL")
        self.assertTrue(any("single_repo_wake_violated" in f for f in res2["failures"]), res2)

        # Planted regression 2b: open concurrency bound exceeded under overload.
        r2b = copy.deepcopy(base)
        r2b["formats"]["sha256"]["cohorts"]["overloaded"]["residency"]["peak_in_flight_opens"] = 2
        res2b = cul.evaluate_campaign(r2b)
        self.assertEqual(res2b["verdict"], "FAIL")
        self.assertTrue(any("open_concurrency_bound_exceeded" in f for f in res2b["failures"]), res2b)

        # Planted regression 2c: evicted A/A cold control failed to reclaim FDs.
        r2c = copy.deepcopy(base)
        r2c["formats"]["sha1"]["aa_controls"]["aa_cold_a"]["evicted_open_fds"] = 20
        res2c = cul.evaluate_campaign(r2c)
        self.assertEqual(res2c["verdict"], "FAIL")
        self.assertTrue(any("evicted_fds_not_reclaimed" in f for f in res2c["failures"]), res2c)

        # Planted regression 3: control-path starvation under overload.
        r3 = copy.deepcopy(base)
        r3["formats"]["sha1"]["cohorts"]["overloaded"]["fg_succeeded"] = 5
        res3 = cul.evaluate_campaign(r3)
        self.assertEqual(res3["verdict"], "FAIL")
        self.assertTrue(any("control_path_starvation" in f for f in res3["failures"]), res3)

        # Planted regression 4: outstanding obligation leaked after maintenance.
        r4 = copy.deepcopy(base)
        r4["formats"]["sha256"]["cohorts"]["cold_under_maintenance"]["doctor_joint_budget"]["outstanding"] = 1
        res4 = cul.evaluate_campaign(r4)
        self.assertEqual(res4["verdict"], "FAIL")
        self.assertTrue(any("outstanding_obligations_nonzero" in f for f in res4["failures"]), res4)

        # Planted regression 5: outcome drift vs clean replay after restart.
        r5 = copy.deepcopy(base)
        r5["formats"]["sha256"]["restart_and_clean_replay"]["refs_match_clean_replay"] = False
        res5 = cul.evaluate_campaign(r5)
        self.assertEqual(res5["verdict"], "FAIL")
        self.assertTrue(any("refs_match_clean_replay" in f for f in res5["failures"]), res5)

        # Planted regression 6: secret or private path leaked into emitted JSON.
        r6 = copy.deepcopy(base)
        r6["formats"]["sha1"]["non_claim_leak"] = "/data/projects/secret-token-xyz"
        res6 = cul.evaluate_campaign(r6, forbidden_literals=["secret-token-xyz"])
        self.assertEqual(res6["verdict"], "FAIL")
        self.assertTrue(any("redaction_leak:private_path_prefix:/data/" in f for f in res6["failures"]), res6)
        self.assertTrue(any("redaction_leak:secret_or_private_literal" in f for f in res6["failures"]), res6)


if __name__ == "__main__":
    unittest.main()
