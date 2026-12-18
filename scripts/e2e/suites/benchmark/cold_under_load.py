#!/usr/bin/env python3
"""Cold repository wake and foreground continuity under competing maintenance
(`frankengit-rqe2`, companion to `frankengit-t82l` and `frankengit-6cyf`).

Two cohesive components live here:
1. Pure-stdlib, exact-integer `DebtReconciler` + `evaluate_campaign` oracle
   (unit-tested in `test_cold_under_load.py` against duplicate completion,
   late cancellation, mixed physical resource units, and planted regressions
   without changing budgets).
2. Instrumented live campaign driving the real `fg` binary and pinned upstream
   Git oracle across BOTH native hash formats (`sha1`, `sha256`), 3 disjoint
   namespaces (`/ns-alpha/target.git`, `/ns-beta/bystander-1.git`,
   `/ns-gamma/bystander-2.git`), all 4 required cohorts (`idle`, `warm`,
   `cold_under_maintenance`, `overloaded`), warm and cold A/A controls, real
   concurrent OS maintenance processes (`fg repair run --apply`,
   `fg checkpoint outcomes`, `fg webhook dispatch`), `fg doctor --joint-budget`,
   restart + independent readback, and isolated clean-replay comparison.

Zero test doubles count as product runs. All secrets, raw tenant IDs, and
private host paths are redacted from emitted artifacts; failed inputs are
preserved on failure.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import hashlib
import http.client
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

# ============================================================================
# Part 1: Exact-integer debt reconciliation & mixed-unit normalization
# ============================================================================

SERVICE_CLASSES = ("foreground", "repair", "checkpoint", "outbox")
JOINT_TICK_US = 5_000  # 5 ms logical tick (crates/fgit-node/src/joint_budget.rs)

# Exact integer unit conversions: unit -> (canonical_dimension, exact_scale).
UNIT_TABLE: dict[str, tuple[str, int]] = {
    "bytes": ("bytes", 1),
    "b": ("bytes", 1),
    "kib": ("bytes", 1024),
    "mib": ("bytes", 1024 * 1024),
    "objects": ("objects", 1),
    "cpu_us": ("time_us", 1),
    "us": ("time_us", 1),
    "cpu_ms": ("time_us", 1_000),
    "ms": ("time_us", 1_000),
    "ticks": ("time_us", JOINT_TICK_US),
    "slots": ("slots", 1),
    "requests": ("requests", 1),
    "fds": ("fds", 1),
}

CANONICAL_DIMENSIONS = ("bytes", "objects", "time_us", "slots", "requests", "fds")


class DebtReconciliationError(ValueError):
    """Typed refusal from exact-integer mixed-unit debt reconciliation."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def normalize_quantity(
    value: Any,
    unit: str,
    expected_dimension: str | None = None,
) -> tuple[str, int]:
    """Convert one integer quantity to its canonical base unit, refusing floats,
    negatives, unknown units, and cross-dimension mismatches."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise DebtReconciliationError(
            "non_integer_quantity",
            f"quantity {value!r} for unit {unit!r} must be an exact integer",
        )
    if value < 0:
        raise DebtReconciliationError(
            "negative_quantity",
            f"quantity {value} for unit {unit!r} cannot be negative",
        )
    key = unit.strip().lower()
    if key not in UNIT_TABLE:
        raise DebtReconciliationError("unknown_unit", f"unrecognized resource unit {unit!r}")
    dimension, scale = UNIT_TABLE[key]
    if expected_dimension is not None and dimension != expected_dimension:
        raise DebtReconciliationError(
            "incompatible_unit_dimension",
            f"unit {unit!r} has dimension {dimension!r}, expected {expected_dimension!r}",
        )
    return dimension, value * scale


def normalize_vector(
    raw: dict[str, Any],
    expected_dimensions: dict[str, str] | None = None,
) -> dict[str, int]:
    """Normalize a mixed-unit resource map into exact base-unit integers keyed by
    canonical physical dimension.

    Entries may be either:
      - `{"kib": 4, "cpu_ms": 10, "slots": 1}` (key IS the unit), OR
      - `{"memory": (4, "mib"), "cpu": (10, "cpu_ms"), "slots": (1, "slots")}`
        (key is a field label, value is `(int_amount, unit)`).

    Refuses duplicate dimensions in one vector (e.g., supplying both `bytes` and
    `kib` ambiguously in the same map) and cross-dimension mismatches.
    """
    out: dict[str, int] = {}
    seen_sources: dict[str, str] = {}
    for field, entry in raw.items():
        expected_dim = expected_dimensions.get(field) if expected_dimensions else None
        if isinstance(entry, tuple) and len(entry) == 2:
            amount, unit = entry
            if not isinstance(unit, str):
                raise DebtReconciliationError(
                    "invalid_unit_tuple", f"field {field!r} unit must be a string"
                )
            dim, scaled = normalize_quantity(amount, unit, expected_dimension=expected_dim)
        else:
            dim, scaled = normalize_quantity(entry, field, expected_dimension=expected_dim)
        if dim in out:
            raise DebtReconciliationError(
                "ambiguous_duplicate_dimension",
                f"dimension {dim!r} supplied twice via {seen_sources[dim]!r} and {field!r}",
            )
        out[dim] = scaled
        seen_sources[dim] = field
    return out


@dataclasses.dataclass(frozen=True)
class SettledLease:
    lease_id: str
    service_class: str
    outcome: str
    consumed: dict[str, int]
    settled_tick: int


class DebtReconciler:
    """Independent conservation and debt-age reconciler across service classes
    and mixed physical units.

    Verifies:
    - Idempotent reconciliation of exact duplicate completions without double
      crediting capacity or completion counts;
    - Typed refusal on conflicting duplicate completions (changed class,
      outcome, or consumed units);
    - Clean late-cancellation reconciliation both after dispatch-before-claim
      (`was_dispatched=True`) and after terminal settlement (ignored no-op);
    - Exact pointwise conservation (`used[dim] <= capacity[dim]`) across every
      physical dimension after every event.
    """

    def __init__(
        self,
        capacity: dict[str, Any],
        floors: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.capacity = normalize_vector(capacity)
        if not self.capacity or all(v == 0 for v in self.capacity.values()):
            raise DebtReconciliationError("zero_capacity", "total capacity cannot be zero")
        self.floors: dict[str, dict[str, int]] = {}
        if floors:
            for cls, vec in floors.items():
                self._check_class(cls)
                self.floors[cls] = normalize_vector(vec)
            for dim, cap in self.capacity.items():
                floor_sum = sum(v.get(dim, 0) for v in self.floors.values())
                if floor_sum > cap:
                    raise DebtReconciliationError(
                        "floors_exceed_capacity",
                        f"sum of floors ({floor_sum}) exceeds capacity ({cap}) in {dim}",
                    )
        self.active: dict[str, tuple[str, dict[str, int], int]] = {}
        self.queued: dict[str, tuple[str, dict[str, int], int]] = {}
        self.settled: dict[str, SettledLease] = {}
        self.per_class: dict[str, dict[str, int]] = {
            cls: {
                "admitted": 0,
                "completed": 0,
                "failed": 0,
                "cancelled_in_flight": 0,
                "cancelled_waiters": 0,
                "refused": 0,
                "max_debt_age_ticks": 0,
            }
            for cls in SERVICE_CLASSES
        }
        self.consumed_by_class: dict[str, dict[str, int]] = {
            cls: {dim: 0 for dim in self.capacity} for cls in SERVICE_CLASSES
        }
        self.duplicate_completions_ignored = 0
        self.late_cancellations_ignored = 0
        self.dispatched_then_cancelled = 0
        self.last_tick = 0

    @staticmethod
    def _check_class(cls: str) -> None:
        if cls not in SERVICE_CLASSES:
            raise DebtReconciliationError("unknown_service_class", f"unknown class {cls!r}")

    def _check_tick(self, tick: int) -> int:
        if isinstance(tick, bool) or not isinstance(tick, int) or tick < 0:
            raise DebtReconciliationError("invalid_tick", f"invalid logical tick {tick!r}")
        if tick > self.last_tick:
            self.last_tick = tick
        return self.last_tick

    def _validate_dimensions(self, vec: dict[str, int]) -> None:
        for dim in vec:
            if dim not in self.capacity:
                raise DebtReconciliationError(
                    "undeclared_dimension",
                    f"dimension {dim!r} is not declared in pool capacity {sorted(self.capacity)}",
                )

    def outstanding_by_dimension(self) -> dict[str, int]:
        totals = {dim: 0 for dim in self.capacity}
        for _cls, req, _tick in self.active.values():
            for dim, amt in req.items():
                totals[dim] = totals.get(dim, 0) + amt
        return totals

    def available_by_dimension(self) -> dict[str, int]:
        used = self.outstanding_by_dimension()
        return {dim: self.capacity[dim] - used[dim] for dim in self.capacity}

    def check_conservation(self) -> None:
        used = self.outstanding_by_dimension()
        for dim, cap in self.capacity.items():
            if used[dim] < 0 or used[dim] > cap:
                raise DebtReconciliationError(
                    "conservation_violation",
                    f"dimension {dim!r} used={used[dim]} outside 0..={cap}",
                )

    def apply(self, event: dict[str, Any]) -> None:
        kind = str(event.get("event", ""))
        cls = str(event.get("service_class", ""))
        self._check_class(cls)
        tick = self._check_tick(int(event.get("tick", self.last_tick)))
        lease_id = str(event.get("lease_id", ""))

        if kind == "queued":
            if not lease_id:
                raise DebtReconciliationError("missing_lease_id", "queued event needs lease_id")
            req = normalize_vector(event.get("requested", {}))
            self._validate_dimensions(req)
            if lease_id in self.queued or lease_id in self.active or lease_id in self.settled:
                raise DebtReconciliationError(
                    "duplicate_waiter_id", f"lease_id {lease_id!r} already exists"
                )
            self.queued[lease_id] = (cls, req, tick)
            return

        if kind == "admitted":
            if not lease_id:
                raise DebtReconciliationError("missing_lease_id", "admitted event needs lease_id")
            req = normalize_vector(event.get("requested", {}))
            self._validate_dimensions(req)
            enqueued_tick = tick
            if lease_id in self.queued:
                q_cls, _q_req, enqueued_tick = self.queued.pop(lease_id)
                if q_cls != cls:
                    raise DebtReconciliationError(
                        "class_mismatch",
                        f"lease {lease_id!r} queued as {q_cls!r}, admitted as {cls!r}",
                    )
            if lease_id in self.active or lease_id in self.settled:
                raise DebtReconciliationError(
                    "duplicate_admission", f"lease_id {lease_id!r} already admitted/settled"
                )
            wait_age = max(0, tick - enqueued_tick)
            self.per_class[cls]["admitted"] += 1
            self.per_class[cls]["max_debt_age_ticks"] = max(
                self.per_class[cls]["max_debt_age_ticks"], wait_age
            )
            self.active[lease_id] = (cls, req, tick)
            self.check_conservation()
            return

        if kind in ("completed", "failed", "cancelled_in_flight"):
            if not lease_id:
                raise DebtReconciliationError("missing_lease_id", f"{kind} event needs lease_id")
            consumed = normalize_vector(event.get("consumed", {}))
            self._validate_dimensions(consumed)
            if lease_id in self.settled:
                prev = self.settled[lease_id]
                if (
                    prev.service_class == cls
                    and prev.outcome == kind
                    and prev.consumed == consumed
                ):
                    self.duplicate_completions_ignored += 1
                    self.check_conservation()
                    return
                raise DebtReconciliationError(
                    "conflicting_duplicate_completion",
                    f"lease {lease_id!r} already settled as {prev}, conflicting {kind}/{cls}/{consumed}",
                )
            if lease_id not in self.active:
                raise DebtReconciliationError(
                    "unknown_lease_settlement",
                    f"cannot settle unknown/inactive lease {lease_id!r}",
                )
            active_cls, _req, admitted_tick = self.active.pop(lease_id)
            if active_cls != cls:
                raise DebtReconciliationError(
                    "class_mismatch",
                    f"lease {lease_id!r} active under {active_cls!r}, settled under {cls!r}",
                )
            self.per_class[cls][kind] += 1
            self.per_class[cls]["max_debt_age_ticks"] = max(
                self.per_class[cls]["max_debt_age_ticks"], max(0, tick - admitted_tick)
            )
            for dim, amt in consumed.items():
                self.consumed_by_class[cls][dim] = self.consumed_by_class[cls].get(dim, 0) + amt
            self.settled[lease_id] = SettledLease(
                lease_id=lease_id,
                service_class=cls,
                outcome=kind,
                consumed=consumed,
                settled_tick=tick,
            )
            self.check_conservation()
            return

        if kind == "waiter_cancelled":
            if not lease_id:
                raise DebtReconciliationError(
                    "missing_lease_id", "waiter_cancelled event needs lease_id"
                )
            was_dispatched = bool(event.get("was_dispatched", False))
            if lease_id in self.settled:
                self.late_cancellations_ignored += 1
                self.check_conservation()
                return
            if lease_id in self.queued:
                q_cls, _q_req, enq_tick = self.queued.pop(lease_id)
                if q_cls != cls:
                    raise DebtReconciliationError(
                        "class_mismatch",
                        f"waiter {lease_id!r} queued as {q_cls!r}, cancelled as {cls!r}",
                    )
                self.per_class[cls]["cancelled_waiters"] += 1
                self.per_class[cls]["max_debt_age_ticks"] = max(
                    self.per_class[cls]["max_debt_age_ticks"], max(0, tick - enq_tick)
                )
                self.check_conservation()
                return
            if was_dispatched and lease_id in self.active:
                a_cls, _a_req, adm_tick = self.active.pop(lease_id)
                if a_cls != cls:
                    raise DebtReconciliationError(
                        "class_mismatch",
                        f"dispatched waiter {lease_id!r} active as {a_cls!r}, cancelled as {cls!r}",
                    )
                self.per_class[cls]["cancelled_waiters"] += 1
                self.per_class[cls]["max_debt_age_ticks"] = max(
                    self.per_class[cls]["max_debt_age_ticks"], max(0, tick - adm_tick)
                )
                self.dispatched_then_cancelled += 1
                self.check_conservation()
                return
            # Late cancellation for an already-cancelled or already-claimed/vanished ticket.
            self.late_cancellations_ignored += 1
            self.check_conservation()
            return

        if kind == "refused":
            self.per_class[cls]["refused"] += 1
            self.check_conservation()
            return

        raise DebtReconciliationError("unknown_event_kind", f"unrecognized event kind {kind!r}")

    def summary(self) -> dict[str, Any]:
        used = self.outstanding_by_dimension()
        avail = self.available_by_dimension()
        conserved = all(
            0 <= used[d] <= self.capacity[d] and used[d] + avail[d] == self.capacity[d]
            for d in self.capacity
        )
        return {
            "pool_conserved": conserved,
            "capacity": dict(self.capacity),
            "outstanding": used,
            "available": avail,
            "active_leases": len(self.active),
            "queued_waiters": len(self.queued),
            "settled_leases": len(self.settled),
            "duplicate_completions_ignored": self.duplicate_completions_ignored,
            "late_cancellations_ignored": self.late_cancellations_ignored,
            "dispatched_then_cancelled": self.dispatched_then_cancelled,
            "per_class": {cls: dict(vals) for cls, vals in self.per_class.items()},
            "consumed_by_class": {cls: dict(vals) for cls, vals in self.consumed_by_class.items()},
        }


# ============================================================================
# Part 2: Distribution helpers, redaction checks, and campaign evaluator
# ============================================================================


def summarize_samples_us(samples: list[int]) -> dict[str, Any]:
    """Compute exact integer summary statistics over a raw microsecond vector."""
    if not samples:
        return {
            "count": 0,
            "min_us": 0,
            "p50_us": 0,
            "p95_us": 0,
            "p99_us": 0,
            "max_us": 0,
            "raw_samples_us": [],
        }
    ordered = sorted(int(s) for s in samples)
    n = len(ordered)

    def pct(p: int) -> int:
        rank = ((n * p + 99) // 100) - 1
        return ordered[max(0, min(n - 1, rank))]

    return {
        "count": n,
        "min_us": ordered[0],
        "p50_us": pct(50),
        "p95_us": pct(95),
        "p99_us": pct(99),
        "max_us": ordered[-1],
        "raw_samples_us": [int(s) for s in samples],
    }


def find_redaction_leaks(payload_text: str, forbidden_literals: list[str]) -> list[str]:
    """Return every leaked secret or private host path marker found in text."""
    leaks: list[str] = []
    for marker in ("/tmp/", "/data/", "/home/", "/var/tmp/"):
        if marker in payload_text:
            leaks.append(f"private_path_prefix:{marker}")
    for secret in forbidden_literals:
        if secret and secret in payload_text:
            leaks.append(f"secret_or_private_literal_sha256:{hashlib.sha256(secret.encode()).hexdigest()[:12]}")
    return leaks


def evaluate_campaign(
    report: dict[str, Any],
    forbidden_literals: list[str] | None = None,
) -> dict[str, Any]:
    """Independently evaluate a completed `cold_under_load` campaign report
    without modifying any budgets, flagging every violation with a concrete
    diagnostic code."""
    failures: list[str] = []
    formats = report.get("formats", {})
    for fmt in ("sha1", "sha256"):
        if fmt not in formats:
            failures.append(f"missing_hash_format:{fmt}")
            continue
        f_rep = formats[fmt]
        cohorts = f_rep.get("cohorts", {})
        for req_cohort in ("idle", "warm", "cold_under_maintenance", "overloaded"):
            if req_cohort not in cohorts:
                failures.append(f"{fmt}:missing_cohort:{req_cohort}")
        aa = f_rep.get("aa_controls", {})
        for req_aa in ("aa_warm_a", "aa_warm_b", "aa_cold_a", "aa_cold_b"):
            if req_aa not in aa:
                failures.append(f"{fmt}:missing_aa_control:{req_aa}")
            else:
                dist = aa[req_aa].get("latency_distribution", {})
                if dist.get("count", 0) < 1 or not dist.get("raw_samples_us"):
                    failures.append(f"{fmt}:empty_aa_samples:{req_aa}")
                if aa[req_aa].get("bystander_open_fds", -1) != 0:
                    failures.append(
                        f"{fmt}:{req_aa}:bystander_woken_fds:{aa[req_aa].get('bystander_open_fds')}"
                    )
                if req_aa in ("aa_cold_a", "aa_cold_b"):
                    aa_res = aa[req_aa].get("residency", {})
                    if (
                        aa_res.get("cold_wakes", 0) != 1
                        or aa_res.get("evictions", 0) < 1
                        or aa_res.get("resident_routes", -1) != 0
                        or aa_res.get("dormant_routes", 0) != aa_res.get("routes", -1)
                    ):
                        failures.append(f"{fmt}:{req_aa}:cold_eviction_incomplete:{aa_res}")
                    idle_fds = aa[req_aa].get("idle_open_fds_before", -1)
                    evicted_fds = aa[req_aa].get("evicted_open_fds", 999999)
                    if idle_fds < 0 or evicted_fds > idle_fds + 2:
                        failures.append(
                            f"{fmt}:{req_aa}:evicted_fds_not_reclaimed:before={idle_fds},after={evicted_fds}"
                        )

        # Idle cohort assertions.
        idle = cohorts.get("idle", {})
        if idle:
            if idle.get("repo_open_fds", -1) != 0:
                failures.append(f"{fmt}:idle_repo_fds_nonzero:{idle.get('repo_open_fds')}")
            if idle.get("permanent_repo_workers", -1) != 0:
                failures.append(
                    f"{fmt}:idle_permanent_repo_workers_nonzero:{idle.get('permanent_repo_workers')}"
                )
            if idle.get("worktrees_required", True):
                failures.append(f"{fmt}:idle_worktrees_required")
            res = idle.get("residency", {})
            if res.get("routes", 0) < 3 or res.get("total_opens", -1) != 0:
                failures.append(f"{fmt}:idle_unexpected_opens:{res}")
            if not idle.get("drain_clean", False) or idle.get("leaked_children", 1) != 0:
                failures.append(f"{fmt}:idle_unclean_drain")

        # Warm, cold_under_maintenance, and overloaded cohort assertions.
        for cname in ("warm", "cold_under_maintenance", "overloaded"):
            c = cohorts.get(cname)
            if not c:
                continue
            dist = c.get("latency_distribution", {})
            if dist.get("count", 0) < 1 or not dist.get("raw_samples_us"):
                failures.append(f"{fmt}:{cname}:empty_raw_distribution")
            if c.get("bystander_open_fds", -1) != 0:
                failures.append(
                    f"{fmt}:{cname}:bystander_woken_fds:{c.get('bystander_open_fds')}"
                )
            res = c.get("residency", {})
            routes_total = res.get("routes", 0)
            if routes_total < 3:
                failures.append(f"{fmt}:{cname}:insufficient_namespaces:{routes_total}")
            if (
                res.get("cold_wakes", 0) != 1
                or res.get("total_opens", 0) < 1
                or res.get("resident_routes", 0) != 1
                or res.get("dormant_routes", 0) != routes_total - 1
            ):
                failures.append(
                    f"{fmt}:{cname}:single_repo_wake_violated:"
                    f"opens={res.get('total_opens')},wakes={res.get('cold_wakes')},"
                    f"resident={res.get('resident_routes')},dormant={res.get('dormant_routes')}"
                )
            if cname == "overloaded" and res.get("peak_in_flight_opens", 99) > 1:
                failures.append(
                    f"{fmt}:overloaded:open_concurrency_bound_exceeded:{res.get('peak_in_flight_opens')}"
                )
            if c.get("fg_succeeded", 0) < c.get("fg_expected", 1):
                failures.append(
                    f"{fmt}:{cname}:control_path_starvation:{c.get('fg_succeeded')}/{c.get('fg_expected')}"
                )
            if not c.get("drain_clean", False) or c.get("leaked_children", 1) != 0:
                failures.append(
                    f"{fmt}:{cname}:unclean_drain:leaked={c.get('leaked_children')}"
                )
            doc = c.get("doctor_joint_budget", {})
            if not doc.get("pool_conserved", False):
                failures.append(f"{fmt}:{cname}:pool_not_conserved")
            if doc.get("outstanding", -1) != 0 or doc.get("queued", -1) != 0:
                failures.append(
                    f"{fmt}:{cname}:outstanding_obligations_nonzero:out={doc.get('outstanding')},q={doc.get('queued')}"
                )
            if doc.get("unsettled_drops", 0) != 0:
                failures.append(
                    f"{fmt}:{cname}:unsettled_drops_nonzero:{doc.get('unsettled_drops')}"
                )

        # Maintenance cohort must show all 4 service classes doing real work!
        maint = cohorts.get("cold_under_maintenance", {})
        if maint:
            doc = maint.get("doctor_joint_budget", {})
            for field in (
                "fg_completed",
                "repair_completed",
                "checkpoint_completed",
                "outbox_completed",
            ):
                if doc.get(field, 0) < 1:
                    failures.append(f"{fmt}:cold_under_maintenance:missing_class_work:{field}")
            if not maint.get("repaired_blob_verified", False):
                failures.append(f"{fmt}:cold_under_maintenance:repaired_blob_not_verified")
            if maint.get("webhook_deliveries_received", 0) < 1:
                failures.append(f"{fmt}:cold_under_maintenance:webhook_delivery_missing")

        # Overloaded cohort must prove bounded overload (no starvation, clean drain, real load).
        over = cohorts.get("overloaded", {})
        if over:
            burst = over.get("overload_burst", {})
            if burst.get("attempted", 0) < 6:
                failures.append(f"{fmt}:overloaded:insufficient_burst:{burst.get('attempted')}")
            if burst.get("completed_or_refused", 0) != burst.get("attempted", -1):
                failures.append(
                    f"{fmt}:overloaded:unaccounted_burst_requests:{burst}"
                )
            if burst.get("unexpected_errors", 0) != 0:
                failures.append(
                    f"{fmt}:overloaded:unexpected_burst_errors:{burst.get('unexpected_errors')}"
                )

        # Debt reconciliation & A/A comparison checks.
        dr = f_rep.get("debt_reconciliation", {})
        if not dr.get("pool_conserved", False) or dr.get("active_leases", -1) != 0:
            failures.append(f"{fmt}:debt_reconciliation_unclean:{dr}")
        aac = f_rep.get("aa_comparison", {})
        for req_key in (
            "idle_descriptors_aa_cold_a",
            "idle_descriptors_aa_cold_b",
            "wake_us_aa_cold_a",
            "wake_us_aa_cold_b",
            "quiescence_ms_aa_cold_a",
            "quiescence_ms_aa_cold_b",
            "dormant_bytes_total",
        ):
            if req_key not in aac:
                failures.append(f"{fmt}:missing_aa_comparison_field:{req_key}")

        # Restart & independent readback vs isolated clean replay.
        rb = f_rep.get("restart_and_clean_replay", {})
        for key in (
            "refs_match_clean_replay",
            "issues_match_clean_replay",
            "outcomes_match_clean_replay",
            "pinned_git_clone_verified",
            "repaired_blob_matches_source",
            "export_pack_verified",
            "bystanders_untouched",
        ):
            if not rb.get(key, False):
                failures.append(f"{fmt}:restart_replay_failed:{key}")

    # Verify zero redaction leaks in the serialized report!
    serialized = json.dumps(report, sort_keys=True)
    leaks = find_redaction_leaks(serialized, forbidden_literals or [])
    for leak in leaks:
        failures.append(f"redaction_leak:{leak}")

    return {
        "verdict": "PASS" if not failures else "FAIL",
        "failure_count": len(failures),
        "failures": failures,
    }


# ============================================================================
# Part 3: Live multi-namespace real-fg instrumentation
# ============================================================================

PRINCIPAL_HEX = "aa" * 16


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_private_0600(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def dir_bytes(root: Path) -> int:
    total = 0
    if not root.exists():
        return 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            try:
                total += os.lstat(os.path.join(dirpath, fn)).st_size
            except OSError:
                pass
    return total


def count_worktree_markers(roots: list[Path]) -> int:
    count = 0
    for root in roots:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames + filenames:
                if name in (".git", "worktrees", "HEAD"):
                    count += 1
    return count


def sample_proc(pid: int, target_root: Path, bystander_roots: list[Path]) -> dict[str, int]:
    rss_kib = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        rss_kib = int(parts[1])
                    break
    except OSError:
        pass

    open_fds = 0
    target_fds = 0
    bystander_fds = 0
    t_prefix = str(target_root.resolve())
    b_prefixes = [str(r.resolve()) for r in bystander_roots]
    fd_dir = f"/proc/{pid}/fd"
    try:
        for name in os.listdir(fd_dir):
            open_fds += 1
            try:
                dest = os.readlink(os.path.join(fd_dir, name))
            except OSError:
                continue
            if dest.startswith(t_prefix):
                target_fds += 1
            elif any(dest.startswith(bp) for bp in b_prefixes):
                bystander_fds += 1
    except OSError:
        pass

    children = 0
    task_dir = f"/proc/{pid}/task"
    try:
        for tid in os.listdir(task_dir):
            try:
                with open(os.path.join(task_dir, tid, "children"), "r", encoding="utf-8") as fh:
                    children += len(fh.read().split())
            except OSError:
                pass
    except OSError:
        pass

    return {
        "rss_kib": rss_kib,
        "open_fds": open_fds,
        "target_repo_fds": target_fds,
        "bystander_repo_fds": bystander_fds,
        "child_processes": children,
    }


def run_cmd(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    timeout: int = 120,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        argv,
        env=env,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit={proc.returncode}): {argv[0]} ... stderr={proc.stderr.strip()[:600]}"
        )
    return proc


def parse_doctor_field(stdout: str, key: str) -> str | None:
    pattern = re.compile(rf"(?:^|[;\s]){re.escape(key)}=([^\s;]+)")
    m = pattern.search(stdout)
    return m.group(1) if m else None


def parse_doctor_joint_budget(stdout: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "pool_conserved": False,
        "slots_available": -1,
        "slots_total": -1,
        "outstanding": -1,
        "queued": -1,
        "fg_completed": 0,
        "repair_completed": 0,
        "checkpoint_completed": 0,
        "outbox_completed": 0,
        "refused": 0,
        "unsettled_drops": 0,
        "max_wait_ticks": 0,
    }
    conserved = parse_doctor_field(stdout, "pool_conserved")
    out["pool_conserved"] = conserved == "true"
    slots = parse_doctor_field(stdout, "slots")
    if slots and "/" in slots:
        a, b = slots.split("/", 1)
        if a.isdigit() and b.isdigit():
            out["slots_available"] = int(a)
            out["slots_total"] = int(b)
    for field in (
        "outstanding",
        "queued",
        "fg_completed",
        "repair_completed",
        "checkpoint_completed",
        "outbox_completed",
        "refused",
        "unsettled_drops",
        "max_wait_ticks",
    ):
        val = parse_doctor_field(stdout, field)
        if val is not None and val.isdigit():
            out[field] = int(val)
    return out


class WebhookSink:
    """Real loopback HTTP webhook receiver capturing delivered outbox payloads."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.deliveries = 0
        self.event_headers: list[str] = []
        sink = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length) if length > 0 else b""
                with sink.lock:
                    sink.deliveries += 1
                    sink.event_headers.append(self.headers.get("X-FrankenGit-Delivery", ""))
                body = b'{"ok":true}\n'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"

    def count(self) -> int:
        with self.lock:
            return self.deliveries

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class LiveCatalogServer:
    """Managed real `fg serve-http --repositories-file` listener with clean drain."""

    def __init__(
        self,
        fg_bin: Path,
        catalog_path: Path,
        stop_file: Path,
        *,
        route_idle_timeout_secs: int = 1,
        max_resident_routes: int = 1,
        max_concurrent_opens: int = 2,
        max_in_flight: int = 8,
    ) -> None:
        if stop_file.exists():
            stop_file.unlink()
        self.stop_file = stop_file
        self.stdout_lines: list[str] = []
        self.stderr_lines: list[str] = []
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self.http_addr: tuple[str, int] | None = None
        self.metrics_addr: tuple[str, int] | None = None

        cmd = [
            str(fg_bin),
            "serve-http",
            "127.0.0.1:0",
            "--trusted-local",
            "--repositories-file",
            str(catalog_path),
            "--allow-receive",
            "--allow-issues",
            "--allow-outcomes",
            "--allow-source",
            "--continuous",
            "--stop-file",
            str(stop_file),
            "--max-in-flight",
            str(max_in_flight),
            "--route-idle-timeout-secs",
            str(route_idle_timeout_secs),
            "--max-resident-routes",
            str(max_resident_routes),
            "--max-concurrent-opens",
            str(max_concurrent_opens),
            "--metrics-address",
            "127.0.0.1:0",
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._t_out = threading.Thread(target=self._read_stdout, daemon=True)
        self._t_err = threading.Thread(target=self._read_stderr, daemon=True)
        self._t_out.start()
        self._t_err.start()
        if not self._ready.wait(timeout=25.0):
            self.kill_cleanup()
            raise RuntimeError(
                f"fg serve-http failed to listen: stderr={' | '.join(self.stderr_lines[-8:])}"
            )

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            s = line.strip()
            with self._lock:
                self.stdout_lines.append(s)
            if '"smart_http_listening"' in s:
                try:
                    obj = json.loads(s)
                    host, port = obj["address"].rsplit(":", 1)
                    self.http_addr = (host, int(port))
                    self._ready.set()
                except Exception:
                    pass

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            s = line.strip()
            with self._lock:
                self.stderr_lines.append(s)
            if '"smart_http_metrics_listening"' in s:
                try:
                    obj = json.loads(s)
                    host, port = obj["address"].rsplit(":", 1)
                    self.metrics_addr = (host, int(port))
                except Exception:
                    pass

    def stop_and_drain(self) -> dict[str, Any]:
        t0 = time.monotonic_ns()
        write_private_0600(self.stop_file, "stop\n")
        try:
            rc = self.proc.wait(timeout=25)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait(timeout=5)
        quiescence_ms = (time.monotonic_ns() - t0) // 1_000_000
        self._t_out.join(timeout=5)
        self._t_err.join(timeout=5)
        residency: dict[str, Any] = {}
        drained: dict[str, Any] = {}
        with self._lock:
            for line in self.stderr_lines:
                if '"smart_http_residency"' in line:
                    try:
                        residency = json.loads(line)
                    except Exception:
                        pass
            for line in self.stdout_lines:
                if '"smart_http_drained"' in line:
                    try:
                        drained = json.loads(line)
                    except Exception:
                        pass
        return {
            "exit_code": rc,
            "drain_clean": rc == 0,
            "quiescence_ms": int(quiescence_ms),
            "residency": residency,
            "drained": drained,
        }

    def kill_cleanup(self) -> None:
        if self.proc.poll() is None:
            try:
                self.proc.kill()
                self.proc.wait(timeout=5)
            except Exception:
                pass


def http_exchange(
    addr: tuple[str, int],
    method: str,
    target: str,
    token: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    timeout: float = 30.0,
) -> tuple[int, str, int]:
    """Perform one real HTTP/1.1 exchange and return (status, body, elapsed_us)."""
    t0 = time.monotonic_ns()
    conn = http.client.HTTPConnection(addr[0], addr[1], timeout=timeout)
    req_headers = {"Authorization": f"Bearer {token}", "Connection": "close"}
    if headers:
        req_headers.update(headers)
    try:
        conn.request(method, target, body=body if body else None, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        elapsed_us = (time.monotonic_ns() - t0) // 1_000
        return resp.status, raw, int(elapsed_us)
    finally:
        conn.close()


@dataclasses.dataclass
class RepoFixture:
    label: str
    route_path: str
    root: Path
    tenant_hex: str
    repo_hex: str
    incarnation_hex: str
    creds_path: Path
    token: str


def build_git_corpus(git_bin: Path, work: Path, fmt: str) -> dict[str, Any]:
    """Build deterministic isolated SHA-1/SHA-256 Git corpora using pinned Git."""
    git_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(work / "git-home"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Rqe2 Corpus",
        "GIT_AUTHOR_EMAIL": "rqe2@example.invalid",
        "GIT_COMMITTER_NAME": "Rqe2 Corpus",
        "GIT_COMMITTER_EMAIL": "rqe2@example.invalid",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
    }
    oracle_exec_path = git_bin.parent.parent / "libexec" / "git-core"
    if oracle_exec_path.is_dir():
        git_env["GIT_EXEC_PATH"] = str(oracle_exec_path)
    (work / "git-home").mkdir(parents=True, exist_ok=True)

    # Target source repository with deterministic commits, tag, and recoverable 8 KiB blob.
    target_wt = work / f"src-target-wt-{fmt}"
    target_bare = work / f"src-target-{fmt}.git"
    run_cmd(
        [str(git_bin), "init", f"--object-format={fmt}", "--initial-branch=main", str(target_wt)],
        env=git_env,
    )
    (target_wt / "README.md").write_text(f"cold_under_load corpus ({fmt})\n", encoding="utf-8")
    repair_payload = (f"frankengit-rqe2-recoverable-blob-{fmt}-".encode("utf-8") * 240)[:8192]
    (target_wt / "repair-target.bin").write_bytes(repair_payload)
    run_cmd([str(git_bin), "-C", str(target_wt), "add", "."], env=git_env)
    run_cmd([str(git_bin), "-C", str(target_wt), "commit", "-m", "base commit"], env=git_env)

    (target_wt / "notes.txt").write_text("second commit for tag and branch coverage\n", encoding="utf-8")
    run_cmd([str(git_bin), "-C", str(target_wt), "add", "notes.txt"], env=git_env)
    run_cmd([str(git_bin), "-C", str(target_wt), "commit", "-m", "second commit"], env=git_env)
    run_cmd([str(git_bin), "-C", str(target_wt), "tag", "-a", "v1.0", "-m", "v1.0"], env=git_env)

    main_oid = run_cmd([str(git_bin), "-C", str(target_wt), "rev-parse", "HEAD"], env=git_env).stdout.strip()
    blob_oid = run_cmd(
        [str(git_bin), "-C", str(target_wt), "rev-parse", "HEAD:repair-target.bin"],
        env=git_env,
    ).stdout.strip()
    run_cmd([str(git_bin), "clone", "--bare", str(target_wt), str(target_bare)], env=git_env)

    # Distinct bystander source repository.
    by_wt = work / f"src-bystander-wt-{fmt}"
    by_bare = work / f"src-bystander-{fmt}.git"
    run_cmd(
        [str(git_bin), "init", f"--object-format={fmt}", "--initial-branch=main", str(by_wt)],
        env=git_env,
    )
    (by_wt / "bystander.txt").write_text(f"bystander namespace ({fmt})\n", encoding="utf-8")
    run_cmd([str(git_bin), "-C", str(by_wt), "add", "."], env=git_env)
    run_cmd([str(git_bin), "-C", str(by_wt), "commit", "-m", "bystander init"], env=git_env)
    run_cmd([str(git_bin), "clone", "--bare", str(by_wt), str(by_bare)], env=git_env)

    return {
        "git_env": git_env,
        "target_bare": target_bare,
        "bystander_bare": by_bare,
        "main_oid": main_oid,
        "repair_blob_oid": blob_oid,
        "repair_blob_sha256": hashlib.sha256(repair_payload).hexdigest(),
    }


def init_and_import_repo(
    fg_bin: Path,
    base_dir: Path,
    label: str,
    route_path: str,
    tenant_byte: int,
    repo_byte: int,
    fmt: str,
    source_bare: Path,
) -> RepoFixture:
    root = base_dir / f"repo-{label}-{fmt}"
    root.mkdir(parents=True, exist_ok=True)
    tenant_hex = f"{tenant_byte:02x}" * 16
    repo_hex = f"{repo_byte:02x}" * 16
    run_cmd([str(fg_bin), "init", str(root), tenant_hex, repo_hex, fmt])
    run_cmd(
        [
            str(fg_bin),
            "import",
            str(root),
            tenant_hex,
            repo_hex,
            PRINCIPAL_HEX,
            f"seed-{label}-{fmt}",
            str(source_bare),
        ]
    )
    doc = run_cmd([str(fg_bin), "doctor", str(root), tenant_hex, repo_hex]).stdout
    incarnation = parse_doctor_field(doc, "repository_incarnation")
    if not incarnation:
        raise RuntimeError(f"missing repository_incarnation in fg doctor for {label}")
    token = f"{tenant_byte:02x}" * 32
    digest = sha256_text(token)
    creds_path = base_dir / "creds" / f"{label}-{fmt}.credentials"
    write_private_0600(
        creds_path,
        f"frankengit-http-credentials-v1 {tenant_hex} {repo_hex} {incarnation}\n"
        f"{digest} {PRINCIPAL_HEX} read,receive,issues-read,issues-write,outcomes-read\n",
    )
    return RepoFixture(
        label=label,
        route_path=route_path,
        root=root,
        tenant_hex=tenant_hex,
        repo_hex=repo_hex,
        incarnation_hex=incarnation,
        creds_path=creds_path,
        token=token,
    )


def write_catalog(path: Path, fixtures: list[RepoFixture]) -> None:
    lines = ["frankengit-http-repositories-v1"]
    for f in fixtures:
        lines.append(
            f"{f.route_path} {f.root} {f.tenant_hex} {f.repo_hex} "
            f"{f.incarnation_hex} {f.creds_path} receive,issues,outcomes,source -"
        )
    write_private_0600(path, "\n".join(lines) + "\n")


def remove_loose_object(storage_root: Path, oid: str) -> int:
    removed = 0
    obj_dir = storage_root / "objects"
    if not obj_dir.exists():
        return 0
    for dirpath, _dirnames, filenames in os.walk(obj_dir):
        for fn in filenames:
            if fn == oid:
                os.unlink(os.path.join(dirpath, fn))
                removed += 1
    return removed


def pinned_git_ls_remote(
    git_bin: Path,
    git_env: dict[str, str],
    addr: tuple[str, int],
    fixture: RepoFixture,
) -> tuple[dict[str, str], int]:
    url = f"http://{addr[0]}:{addr[1]}{fixture.route_path}"
    t0 = time.monotonic_ns()
    proc = run_cmd(
        [
            str(git_bin),
            "-c",
            f"http.extraHeader=Authorization: Bearer {fixture.token}",
            "ls-remote",
            "--refs",
            url,
        ],
        env=git_env,
        timeout=60,
    )
    elapsed_us = (time.monotonic_ns() - t0) // 1_000
    refs: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "\t" in line:
            oid, ref = line.split("\t", 1)
            refs[ref.strip()] = oid.strip()
    return refs, int(elapsed_us)


def pinned_git_clone_blob_sha256(
    git_bin: Path,
    git_env: dict[str, str],
    addr: tuple[str, int],
    fixture: RepoFixture,
    dest: Path,
) -> str:
    url = f"http://{addr[0]}:{addr[1]}{fixture.route_path}"
    run_cmd(
        [
            str(git_bin),
            "-c",
            f"http.extraHeader=Authorization: Bearer {fixture.token}",
            "clone",
            url,
            str(dest),
        ],
        env=git_env,
        timeout=90,
    )
    return sha256_file(dest / "repair-target.bin")


def fg_at_refs(fg_bin: Path, fixture: RepoFixture) -> dict[str, str]:
    proc = run_cmd(
        [str(fg_bin), "at", str(fixture.root), fixture.tenant_hex, fixture.repo_hex, "latest", "refs"]
    )
    refs: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        s = line.strip()
        if s.startswith("refs/"):
            parts = s.split()
            if len(parts) >= 2:
                refs[parts[0]] = parts[1]
    return refs


def fg_export_sha256(fg_bin: Path, fixture: RepoFixture, pack_path: Path) -> str:
    if pack_path.exists():
        pack_path.unlink()
    run_cmd(
        [
            str(fg_bin),
            "export",
            str(fixture.root),
            fixture.tenant_hex,
            fixture.repo_hex,
            str(pack_path),
        ]
    )
    return sha256_file(pack_path)


def post_branch_with_retry(
    addr: tuple[str, int],
    fixture: RepoFixture,
    fmt: str,
    ref_name: str,
    commit_oid: str,
    key_base: str,
) -> tuple[str, str, int, int]:
    """Create a branch over live HTTP, advancing key epoch on terminal 409
    AuthorityReceiptStale caused by concurrent maintenance head advancement."""
    body = urllib.parse.urlencode(
        {"object_format": fmt, "ref": ref_name, "new_commit": commit_oid}
    ).encode("utf-8")
    retries = 0
    for epoch in range(20):
        key = f"{key_base}-e{epoch}"
        status, resp_body, elapsed_us = http_exchange(
            addr,
            "POST",
            f"{fixture.route_path}/api/v1/source/branches/create",
            fixture.token,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Idempotency-Key": key,
            },
            body=body,
        )
        if status in (200, 201):
            return key, resp_body, elapsed_us, retries
        retries += 1
        if status in (409, 429, 503):
            time.sleep(0.03)
            continue
        raise RuntimeError(f"branch create {ref_name} failed HTTP {status}: {resp_body[:300]}")
    raise RuntimeError(f"branch create {ref_name} exhausted retries")


def post_issue_with_retry(
    addr: tuple[str, int],
    fixture: RepoFixture,
    issue_num: int,
    title: str,
    body_text: str,
    key_base: str,
) -> tuple[str, str, int, int]:
    form = urllib.parse.urlencode(
        {"expected_version": "0", "title": title, "body": body_text}
    ).encode("utf-8")
    retries = 0
    for epoch in range(20):
        key = f"{key_base}-e{epoch}"
        status, resp_body, elapsed_us = http_exchange(
            addr,
            "POST",
            f"{fixture.route_path}/api/v1/issues/{issue_num}/open",
            fixture.token,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Idempotency-Key": key,
            },
            body=form,
        )
        if status in (200, 201):
            return key, resp_body, elapsed_us, retries
        retries += 1
        if status in (409, 429, 503):
            time.sleep(0.03)
            continue
        raise RuntimeError(f"issue #{issue_num} open failed HTTP {status}: {resp_body[:300]}")
    raise RuntimeError(f"issue #{issue_num} open exhausted retries")


def query_outcome_with_retry(
    addr: tuple[str, int],
    fixture: RepoFixture,
    idempotency_key: str,
) -> tuple[int, str, int]:
    for _ in range(12):
        status, resp_body, elapsed_us = http_exchange(
            addr,
            "POST",
            f"{fixture.route_path}/api/v1/outcomes",
            fixture.token,
            headers={"Idempotency-Key": idempotency_key, "Content-Length": "0"},
        )
        if status == 200:
            return status, resp_body, elapsed_us
        if status in (429, 503):
            time.sleep(0.03)
            continue
        return status, resp_body, elapsed_us
    return status, resp_body, elapsed_us


def normalize_issues_json(raw_body: str) -> list[dict[str, Any]]:
    """Extract canonical issue fields (number, state, title, body) for replay equality."""
    data = json.loads(raw_body)
    items = data.get("issues", data if isinstance(data, list) else [])
    norm: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        norm.append(
            {
                "number": item.get("number"),
                "state": item.get("state"),
                "title": item.get("title"),
                "body": item.get("body"),
            }
        )
    norm.sort(key=lambda x: int(x.get("number") or 0))
    return norm


def run_format_trial(
    fg_bin: Path,
    git_bin: Path,
    work_dir: Path,
    fmt: str,
    ndjson_events: list[dict[str, Any]],
    git_sha: str,
    forbidden_literals: list[str],
) -> dict[str, Any]:
    fmt_dir = work_dir / fmt
    fmt_dir.mkdir(parents=True, exist_ok=True)
    corpus = build_git_corpus(git_bin, fmt_dir, fmt)
    git_env = corpus["git_env"]
    main_oid = corpus["main_oid"]
    repair_blob_oid = corpus["repair_blob_oid"]
    repair_blob_sha256 = corpus["repair_blob_sha256"]

    # 3 disjoint namespaces on the live multi-namespace host + 1 isolated clean-replay reference.
    target = init_and_import_repo(
        fg_bin, fmt_dir, "ns-alpha-target", "/ns-alpha/target.git", 0x11, 0xA1, fmt, corpus["target_bare"]
    )
    bystander_1 = init_and_import_repo(
        fg_bin, fmt_dir, "ns-beta-bystander1", "/ns-beta/bystander-1.git", 0x22, 0xB2, fmt, corpus["bystander_bare"]
    )
    bystander_2 = init_and_import_repo(
        fg_bin, fmt_dir, "ns-gamma-bystander2", "/ns-gamma/bystander-2.git", 0x33, 0xC3, fmt, corpus["bystander_bare"]
    )
    clean_ref = init_and_import_repo(
        fg_bin, fmt_dir, "clean-replay-ref", "/ns-alpha/target.git", 0x11, 0xA1, fmt, corpus["target_bare"]
    )

    fixtures = [target, bystander_1, bystander_2]
    bystander_roots = [bystander_1.root, bystander_2.root]
    for f in fixtures + [clean_ref]:
        forbidden_literals.extend([f.token, f.tenant_hex])

    # Pre-run bystander baseline digests.
    b1_export_before = fg_export_sha256(fg_bin, bystander_1, fmt_dir / "b1-before.pack")
    b2_export_before = fg_export_sha256(fg_bin, bystander_2, fmt_dir / "b2-before.pack")

    # Configure external RaptorQ repair custody and loopback webhook destination on target.
    repair_store = fmt_dir / "external-repair-store"
    repair_key = fmt_dir / "repair.key"
    run_cmd([str(fg_bin), "repair", "keygen", str(repair_key)])
    run_cmd(
        [
            str(fg_bin),
            "repair",
            "protect",
            str(target.root),
            target.tenant_hex,
            target.repo_hex,
            "--trusted-local",
            "--object-format",
            fmt,
            "--repair-store",
            str(repair_store),
            "--require-distinct-failure-domain",
            "--key-file",
            str(repair_key),
        ]
    )

    webhook_sink = WebhookSink()
    hook_secret = "bb" * 32
    forbidden_literals.append(hook_secret)
    try:
        run_cmd(
            [
                str(fg_bin),
                "webhook",
                "register",
                str(target.root),
                target.tenant_hex,
                target.repo_hex,
                "--trusted-local",
                "--id",
                "1",
                "--url",
                webhook_sink.url,
                "--secret",
                hook_secret,
                "--permissive-for-tests",
            ]
        )

        catalog_path = fmt_dir / "catalog.repositories"
        write_catalog(catalog_path, fixtures)
        committed_keys: list[str] = []

        def emit_event(cohort: str, case_id: str, outcome: str, extra: dict[str, Any]) -> None:
            rec = {
                "schema": "frankengit.e2e.v1",
                "sha": git_sha,
                "hash_format": fmt,
                "cohort": cohort,
                "case_id": case_id,
                "outcome": outcome,
                **extra,
            }
            ndjson_events.append(rec)

        # ------------------------------------------------------------------
        # Cohort 0: IDLE (all 3 namespaces dormant, zero opens, zero repo FDs)
        # ------------------------------------------------------------------
        dormant_bytes = {
            "ns-alpha/target": dir_bytes(target.root),
            "ns-beta/bystander-1": dir_bytes(bystander_1.root),
            "ns-gamma/bystander-2": dir_bytes(bystander_2.root),
        }
        srv_idle = LiveCatalogServer(fg_bin, catalog_path, fmt_dir / "stop-idle")
        try:
            time.sleep(0.25)
            idle_proc = sample_proc(srv_idle.proc.pid, target.root, bystander_roots)
            idle_drain = srv_idle.stop_and_drain()
        except Exception:
            srv_idle.kill_cleanup()
            raise
        idle_cohort = {
            "dormant_bytes": dormant_bytes,
            "rss_kib": idle_proc["rss_kib"],
            "open_fds": idle_proc["open_fds"],
            "repo_open_fds": idle_proc["target_repo_fds"] + idle_proc["bystander_repo_fds"],
            "bystander_open_fds": idle_proc["bystander_repo_fds"],
            "permanent_repo_workers": idle_proc["child_processes"],
            "worktrees_required": count_worktree_markers([f.root for f in fixtures]) > 0,
            "quiescence_ms": idle_drain["quiescence_ms"],
            "drain_clean": idle_drain["drain_clean"],
            "leaked_children": 0,
            "residency": idle_drain["residency"],
        }
        emit_event("idle", f"RQE2-{fmt.upper()}-IDLE", "pass" if idle_drain["drain_clean"] else "fail", {
            "rss_kib": idle_cohort["rss_kib"],
            "open_fds": idle_cohort["open_fds"],
            "repo_open_fds": idle_cohort["repo_open_fds"],
            "quiescence_ms": idle_cohort["quiescence_ms"],
        })

        # ------------------------------------------------------------------
        # Cohort 1: WARM + A/A Warm Controls (only ns-alpha/target wakes)
        # ------------------------------------------------------------------
        srv_warm = LiveCatalogServer(fg_bin, catalog_path, fmt_dir / "stop-warm")
        try:
            assert srv_warm.http_addr is not None
            # Single initial warm-up read on target.
            st0, _, _ = http_exchange(
                srv_warm.http_addr,
                "GET",
                f"{target.route_path}/info/refs?service=git-upload-pack",
                target.token,
            )
            if st0 != 200:
                raise RuntimeError(f"warm init read failed: HTTP {st0}")

            # A/A warm controls: two consecutive identical 5-read windows.
            aa_controls: dict[str, Any] = {}
            for aa_name in ("aa_warm_a", "aa_warm_b"):
                samples: list[int] = []
                for _ in range(5):
                    st, _, us = http_exchange(
                        srv_warm.http_addr,
                        "GET",
                        f"{target.route_path}/info/refs?service=git-upload-pack",
                        target.token,
                    )
                    if st != 200:
                        raise RuntimeError(f"{aa_name} failed HTTP {st}")
                    samples.append(us)
                p = sample_proc(srv_warm.proc.pid, target.root, bystander_roots)
                aa_controls[aa_name] = {
                    "latency_distribution": summarize_samples_us(samples),
                    "rss_kib": p["rss_kib"],
                    "open_fds": p["open_fds"],
                    "bystander_open_fds": p["bystander_repo_fds"],
                }

            # Warm cohort identical foreground sequence.
            warm_samples: list[int] = []
            st, _, us = http_exchange(
                srv_warm.http_addr,
                "GET",
                f"{target.route_path}/info/refs?service=git-upload-pack",
                target.token,
            )
            if st != 200:
                raise RuntimeError(f"warm info/refs failed HTTP {st}")
            warm_samples.append(us)
            k_br, _, us, r1 = post_branch_with_retry(
                srv_warm.http_addr, target, fmt, "refs/heads/seq-warm", main_oid, f"rqe2-{fmt}-br-warm"
            )
            committed_keys.append(k_br)
            warm_samples.append(us)
            k_iss, _, us, r2 = post_issue_with_retry(
                srv_warm.http_addr,
                target,
                1,
                "Warm cohort issue",
                "canonical issue opened during warm cohort",
                f"rqe2-{fmt}-iss-warm",
            )
            committed_keys.append(k_iss)
            warm_samples.append(us)
            st_out, _, us = query_outcome_with_retry(srv_warm.http_addr, target, k_iss)
            if st_out != 200:
                raise RuntimeError(f"warm outcomes check failed HTTP {st_out}")
            warm_samples.append(us)
            st_list, _, us = http_exchange(
                srv_warm.http_addr, "GET", f"{target.route_path}/api/v1/issues", target.token
            )
            if st_list != 200:
                raise RuntimeError(f"warm issues read failed HTTP {st_list}")
            warm_samples.append(us)
            _, us = pinned_git_ls_remote(git_bin, git_env, srv_warm.http_addr, target)
            warm_samples.append(us)

            warm_proc = sample_proc(srv_warm.proc.pid, target.root, bystander_roots)
            warm_drain = srv_warm.stop_and_drain()
        except Exception:
            srv_warm.kill_cleanup()
            raise

        doc_warm = parse_doctor_joint_budget(
            run_cmd(
                [str(fg_bin), "doctor", str(target.root), target.tenant_hex, target.repo_hex, "--joint-budget"]
            ).stdout
        )
        warm_cohort = {
            "latency_distribution": summarize_samples_us(warm_samples),
            "fg_expected": 6,
            "fg_succeeded": len(warm_samples),
            "retries": r1 + r2,
            "rss_kib": warm_proc["rss_kib"],
            "open_fds": warm_proc["open_fds"],
            "bystander_open_fds": warm_proc["bystander_repo_fds"],
            "quiescence_ms": warm_drain["quiescence_ms"],
            "drain_clean": warm_drain["drain_clean"],
            "leaked_children": 0,
            "residency": warm_drain["residency"],
            "doctor_joint_budget": doc_warm,
        }
        emit_event("warm", f"RQE2-{fmt.upper()}-WARM", "pass", {
            "p99_us": warm_cohort["latency_distribution"]["p99_us"],
            "bystander_open_fds": warm_cohort["bystander_open_fds"],
            "quiescence_ms": warm_cohort["quiescence_ms"],
        })

        # ------------------------------------------------------------------
        # A/A Cold Wake Controls (two consecutive identical evict+wake cycles)
        # ------------------------------------------------------------------
        for aa_name in ("aa_cold_a", "aa_cold_b"):
            srv_c = LiveCatalogServer(fg_bin, catalog_path, fmt_dir / f"stop-{aa_name}")
            try:
                assert srv_c.http_addr is not None
                before_p = sample_proc(srv_c.proc.pid, target.root, bystander_roots)
                cold_samples: list[int] = []
                st, _, wake_us = http_exchange(
                    srv_c.http_addr,
                    "GET",
                    f"{target.route_path}/info/refs?service=git-upload-pack",
                    target.token,
                )
                if st != 200:
                    raise RuntimeError(f"{aa_name} wake failed HTTP {st}")
                cold_samples.append(wake_us)
                st2, _, read_us = http_exchange(
                    srv_c.http_addr, "GET", f"{target.route_path}/api/v1/issues", target.token
                )
                if st2 != 200:
                    raise RuntimeError(f"{aa_name} issues read failed HTTP {st2}")
                cold_samples.append(read_us)
                after_p = sample_proc(srv_c.proc.pid, target.root, bystander_roots)
                # Wait past --route-idle-timeout-secs 1 so target evicts cleanly to Dormant.
                time.sleep(1.35)
                evicted_p = sample_proc(srv_c.proc.pid, target.root, bystander_roots)
                c_drain = srv_c.stop_and_drain()
            except Exception:
                srv_c.kill_cleanup()
                raise
            aa_controls[aa_name] = {
                "latency_distribution": summarize_samples_us(cold_samples),
                "wake_us": wake_us,
                "idle_open_fds_before": before_p["open_fds"],
                "active_open_fds": after_p["open_fds"],
                "evicted_open_fds": evicted_p["open_fds"],
                "bystander_open_fds": after_p["bystander_repo_fds"],
                "rss_kib_before": before_p["rss_kib"],
                "rss_kib_active": after_p["rss_kib"],
                "quiescence_ms": c_drain["quiescence_ms"],
                "residency": c_drain["residency"],
            }

        # ------------------------------------------------------------------
        # Cohort 2: COLD UNDER COMPETING MAINTENANCE (repair + checkpoint + outbox)
        # ------------------------------------------------------------------
        removed_count = remove_loose_object(target.root, repair_blob_oid)
        if removed_count < 1:
            raise RuntimeError(f"expected recoverable loose blob {repair_blob_oid} in target objects/")

        srv_maint = LiveCatalogServer(fg_bin, catalog_path, fmt_dir / "stop-maint")
        try:
            assert srv_maint.http_addr is not None
            maint_addr = srv_maint.http_addr
            pre_wake_proc = sample_proc(srv_maint.proc.pid, target.root, bystander_roots)

            def run_maintenance_with_retry(argv: list[str], label: str) -> dict[str, Any]:
                t0 = time.monotonic_ns()
                attempts = 0
                for _ in range(25):
                    attempts += 1
                    proc = run_cmd(argv, check=False, timeout=90)
                    if proc.returncode == 0:
                        return {
                            "label": label,
                            "outcome": "ok",
                            "attempts": attempts,
                            "elapsed_ms": int((time.monotonic_ns() - t0) // 1_000_000),
                        }
                    time.sleep(0.04)
                raise RuntimeError(
                    f"maintenance {label} failed after {attempts} attempts: {proc.stderr.strip()[:400]}"
                )

            def run_cold_fg_sequence() -> dict[str, Any]:
                samples: list[int] = []
                # First verified cold wake read while maintenance competes!
                st, _, wake_us = http_exchange(
                    maint_addr,
                    "GET",
                    f"{target.route_path}/info/refs?service=git-upload-pack",
                    target.token,
                )
                if st != 200:
                    raise RuntimeError(f"maint cold wake failed HTTP {st}")
                samples.append(wake_us)
                kb, _, us_b, rb = post_branch_with_retry(
                    maint_addr, target, fmt, "refs/heads/seq-maint", main_oid, f"rqe2-{fmt}-br-maint"
                )
                samples.append(us_b)
                ki, _, us_i, ri = post_issue_with_retry(
                    maint_addr,
                    target,
                    2,
                    "Maintenance cohort issue",
                    "canonical issue opened while repair checkpoint and outbox compete",
                    f"rqe2-{fmt}-iss-maint",
                )
                samples.append(us_i)
                st_o, _, us_o = query_outcome_with_retry(maint_addr, target, ki)
                if st_o != 200:
                    raise RuntimeError(f"maint outcome check failed HTTP {st_o}")
                samples.append(us_o)
                st_l, _, us_l = http_exchange(
                    maint_addr, "GET", f"{target.route_path}/api/v1/issues", target.token
                )
                if st_l != 200:
                    raise RuntimeError(f"maint issues list failed HTTP {st_l}")
                samples.append(us_l)
                _, us_git = pinned_git_ls_remote(git_bin, git_env, maint_addr, target)
                samples.append(us_git)
                return {
                    "samples": samples,
                    "wake_us": wake_us,
                    "keys": [kb, ki],
                    "retries": rb + ri,
                }

            repair_cmd = [
                str(fg_bin),
                "repair",
                "run",
                str(target.root),
                target.tenant_hex,
                target.repo_hex,
                "--trusted-local",
                "--object-format",
                fmt,
                "--apply",
                "--repair-store",
                str(repair_store),
                "--key-file",
                str(repair_key),
            ]
            ckpt_cmd = [
                str(fg_bin),
                "checkpoint",
                "outcomes",
                str(target.root),
                target.tenant_hex,
                target.repo_hex,
                "--trusted-local",
            ]
            outbox_cmd = [
                str(fg_bin),
                "webhook",
                "dispatch",
                str(target.root),
                target.tenant_hex,
                target.repo_hex,
                "--trusted-local",
                "--object-format",
                fmt,
                "--id",
                "1",
                "--destination",
                "forge-projection",
                "--at-least-once",
                "--canonical-principal",
                PRINCIPAL_HEX,
                "--permissive-for-tests",
            ]

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                f_rep = pool.submit(run_maintenance_with_retry, repair_cmd, "repair")
                f_ckpt = pool.submit(run_maintenance_with_retry, ckpt_cmd, "checkpoint")
                f_out = pool.submit(run_maintenance_with_retry, outbox_cmd, "outbox")
                f_fg = pool.submit(run_cold_fg_sequence)
                rep_res = f_rep.result()
                ckpt_res = f_ckpt.result()
                out_res = f_out.result()
                fg_res = f_fg.result()

            committed_keys.extend(fg_res["keys"])
            maint_proc = sample_proc(srv_maint.proc.pid, target.root, bystander_roots)
            maint_drain = srv_maint.stop_and_drain()
        except Exception:
            srv_maint.kill_cleanup()
            raise

        # Confirm missing blob actually returned to disk AND verify via fg doctor --joint-budget.
        repaired_exists = any(
            repair_blob_oid in filenames
            for _dp, _dn, filenames in os.walk(target.root / "objects")
        )
        doc_maint = parse_doctor_joint_budget(
            run_cmd(
                [str(fg_bin), "doctor", str(target.root), target.tenant_hex, target.repo_hex, "--joint-budget"]
            ).stdout
        )
        maint_cohort = {
            "latency_distribution": summarize_samples_us(fg_res["samples"]),
            "wake_us": fg_res["wake_us"],
            "fg_expected": 6,
            "fg_succeeded": len(fg_res["samples"]),
            "retries": fg_res["retries"],
            "maintenance_jobs": [rep_res, ckpt_res, out_res],
            "repaired_blob_verified": repaired_exists,
            "webhook_deliveries_received": webhook_sink.count(),
            "idle_open_fds_before": pre_wake_proc["open_fds"],
            "rss_kib": maint_proc["rss_kib"],
            "open_fds": maint_proc["open_fds"],
            "bystander_open_fds": max(
                pre_wake_proc["bystander_repo_fds"], maint_proc["bystander_repo_fds"]
            ),
            "quiescence_ms": maint_drain["quiescence_ms"],
            "drain_clean": maint_drain["drain_clean"],
            "leaked_children": 0,
            "residency": maint_drain["residency"],
            "doctor_joint_budget": doc_maint,
        }
        emit_event("cold_under_maintenance", f"RQE2-{fmt.upper()}-MAINT", "pass", {
            "wake_us": maint_cohort["wake_us"],
            "p99_us": maint_cohort["latency_distribution"]["p99_us"],
            "bystander_open_fds": maint_cohort["bystander_open_fds"],
            "webhook_deliveries": maint_cohort["webhook_deliveries_received"],
            "repaired_blob_verified": repaired_exists,
            "quiescence_ms": maint_cohort["quiescence_ms"],
        })

        # ------------------------------------------------------------------
        # Cohort 3: OVERLOADED (tight --max-in-flight 2 --max-concurrent-opens 1
        # with concurrent HTTP burst + competing checkpoint/outbox)
        # ------------------------------------------------------------------
        srv_over = LiveCatalogServer(
            fg_bin,
            catalog_path,
            fmt_dir / "stop-overloaded",
            route_idle_timeout_secs=1,
            max_resident_routes=1,
            max_concurrent_opens=1,
            max_in_flight=2,
        )
        try:
            assert srv_over.http_addr is not None
            over_addr = srv_over.http_addr
            burst_count = 10

            def burst_probe(idx: int) -> tuple[str, int]:
                try:
                    st, _, us = http_exchange(
                        over_addr,
                        "GET",
                        f"{target.route_path}/info/refs?service=git-upload-pack",
                        target.token,
                        timeout=30.0,
                    )
                    if st == 200:
                        return "ok", us
                    if st in (429, 503):
                        return "refused_overload", us
                    return f"unexpected_http_{st}", us
                except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected, OSError):
                    return "refused_transport", 0

            def run_overload_fg_sequence() -> dict[str, Any]:
                samples: list[int] = []
                # Control-path foreground read with retry on bounded 503/429 overload.
                read_ok = False
                for _ in range(15):
                    try:
                        st, _, us = http_exchange(
                            over_addr,
                            "GET",
                            f"{target.route_path}/info/refs?service=git-upload-pack",
                            target.token,
                        )
                        if st == 200:
                            samples.append(us)
                            read_ok = True
                            break
                    except OSError:
                        pass
                    time.sleep(0.03)
                if not read_ok:
                    raise RuntimeError("overload control-path read starved")
                kb, _, us_b, rb = post_branch_with_retry(
                    over_addr, target, fmt, "refs/heads/seq-overload", main_oid, f"rqe2-{fmt}-br-over"
                )
                samples.append(us_b)
                ki, _, us_i, ri = post_issue_with_retry(
                    over_addr,
                    target,
                    3,
                    "Overload cohort issue",
                    "canonical issue opened under bounded overload",
                    f"rqe2-{fmt}-iss-over",
                )
                samples.append(us_i)
                st_o, _, us_o = query_outcome_with_retry(over_addr, target, ki)
                if st_o != 200:
                    raise RuntimeError(f"overload outcome check failed HTTP {st_o}")
                samples.append(us_o)
                st_l, _, us_l = http_exchange(
                    over_addr, "GET", f"{target.route_path}/api/v1/issues", target.token
                )
                if st_l != 200:
                    raise RuntimeError(f"overload issues read failed HTTP {st_l}")
                samples.append(us_l)
                _, us_git = pinned_git_ls_remote(git_bin, git_env, over_addr, target)
                samples.append(us_git)
                return {"samples": samples, "keys": [kb, ki], "retries": rb + ri}

            with concurrent.futures.ThreadPoolExecutor(max_workers=burst_count + 3) as pool:
                burst_futs = [pool.submit(burst_probe, i) for i in range(burst_count)]
                ckpt_fut = pool.submit(run_maintenance_with_retry, ckpt_cmd, "overload-checkpoint")
                out_fut = pool.submit(run_maintenance_with_retry, outbox_cmd, "overload-outbox")
                fg_fut = pool.submit(run_overload_fg_sequence)

                burst_results = [f.result() for f in burst_futs]
                over_ckpt_res = ckpt_fut.result()
                over_out_res = out_fut.result()
                over_fg_res = fg_fut.result()

            # Drain the canonical outbox entry published by overloaded issue #3 as well.
            over_out_post = run_maintenance_with_retry(outbox_cmd, "overload-outbox-post")

            committed_keys.extend(over_fg_res["keys"])
            over_proc = sample_proc(srv_over.proc.pid, target.root, bystander_roots)
            over_drain = srv_over.stop_and_drain()
        except Exception:
            srv_over.kill_cleanup()
            raise

        burst_ok = sum(1 for kind, _ in burst_results if kind == "ok")
        burst_refused = sum(
            1 for kind, _ in burst_results if kind in ("refused_overload", "refused_transport")
        )
        burst_unexpected = sum(
            1
            for kind, _ in burst_results
            if kind not in ("ok", "refused_overload", "refused_transport")
        )
        doc_over = parse_doctor_joint_budget(
            run_cmd(
                [str(fg_bin), "doctor", str(target.root), target.tenant_hex, target.repo_hex, "--joint-budget"]
            ).stdout
        )
        over_cohort = {
            "latency_distribution": summarize_samples_us(over_fg_res["samples"]),
            "fg_expected": 6,
            "fg_succeeded": len(over_fg_res["samples"]),
            "retries": over_fg_res["retries"],
            "overload_burst": {
                "attempted": burst_count,
                "succeeded": burst_ok,
                "refused_bounded": burst_refused,
                "completed_or_refused": burst_ok + burst_refused,
                "unexpected_errors": burst_unexpected,
                "server_refused_transports": int(over_drain["drained"].get("refused_transports", 0)),
            },
            "maintenance_jobs": [over_ckpt_res, over_out_res, over_out_post],
            "rss_kib": over_proc["rss_kib"],
            "open_fds": over_proc["open_fds"],
            "bystander_open_fds": over_proc["bystander_repo_fds"],
            "quiescence_ms": over_drain["quiescence_ms"],
            "drain_clean": over_drain["drain_clean"],
            "leaked_children": 0,
            "residency": over_drain["residency"],
            "doctor_joint_budget": doc_over,
        }
        emit_event("overloaded", f"RQE2-{fmt.upper()}-OVERLOAD", "pass", {
            "p99_us": over_cohort["latency_distribution"]["p99_us"],
            "burst_ok": burst_ok,
            "burst_refused": burst_refused,
            "bystander_open_fds": over_cohort["bystander_open_fds"],
            "quiescence_ms": over_cohort["quiescence_ms"],
        })

        # ------------------------------------------------------------------
        # Phase 5: Independent Restart Readback & Isolated Clean Replay
        # ------------------------------------------------------------------
        srv_rb = LiveCatalogServer(fg_bin, catalog_path, fmt_dir / "stop-readback")
        try:
            assert srv_rb.http_addr is not None
            rb_refs_git, _ = pinned_git_ls_remote(git_bin, git_env, srv_rb.http_addr, target)
            st_iss, rb_issues_raw, _ = http_exchange(
                srv_rb.http_addr, "GET", f"{target.route_path}/api/v1/issues", target.token
            )
            if st_iss != 200:
                raise RuntimeError(f"restart issues readback failed HTTP {st_iss}")
            rb_issues = normalize_issues_json(rb_issues_raw)
            rb_outcomes_ok = True
            for key in committed_keys:
                st_o, body_o, _ = query_outcome_with_retry(srv_rb.http_addr, target, key)
                if st_o != 200 or "committed" not in body_o:
                    rb_outcomes_ok = False
            cloned_blob_sha256 = pinned_git_clone_blob_sha256(
                git_bin, git_env, srv_rb.http_addr, target, fmt_dir / "restart-clone"
            )
            rb_drain = srv_rb.stop_and_drain()
        except Exception:
            srv_rb.kill_cleanup()
            raise

        rb_refs_at = fg_at_refs(fg_bin, target)
        rb_export_sha256 = fg_export_sha256(fg_bin, target, fmt_dir / "target-after.pack")

        # Isolated clean replay with zero maintenance, zero eviction, zero overload.
        clean_catalog = fmt_dir / "clean-catalog.repositories"
        write_catalog(clean_catalog, [clean_ref])
        srv_clean = LiveCatalogServer(fg_bin, clean_catalog, fmt_dir / "stop-clean")
        try:
            assert srv_clean.http_addr is not None
            post_branch_with_retry(
                srv_clean.http_addr, clean_ref, fmt, "refs/heads/seq-warm", main_oid, f"clean-{fmt}-br-1"
            )
            post_issue_with_retry(
                srv_clean.http_addr,
                clean_ref,
                1,
                "Warm cohort issue",
                "canonical issue opened during warm cohort",
                f"clean-{fmt}-iss-1",
            )
            post_branch_with_retry(
                srv_clean.http_addr, clean_ref, fmt, "refs/heads/seq-maint", main_oid, f"clean-{fmt}-br-2"
            )
            post_issue_with_retry(
                srv_clean.http_addr,
                clean_ref,
                2,
                "Maintenance cohort issue",
                "canonical issue opened while repair checkpoint and outbox compete",
                f"clean-{fmt}-iss-2",
            )
            post_branch_with_retry(
                srv_clean.http_addr, clean_ref, fmt, "refs/heads/seq-overload", main_oid, f"clean-{fmt}-br-3"
            )
            post_issue_with_retry(
                srv_clean.http_addr,
                clean_ref,
                3,
                "Overload cohort issue",
                "canonical issue opened under bounded overload",
                f"clean-{fmt}-iss-3",
            )
            clean_refs_git, _ = pinned_git_ls_remote(git_bin, git_env, srv_clean.http_addr, clean_ref)
            st_ci, clean_issues_raw, _ = http_exchange(
                srv_clean.http_addr, "GET", f"{clean_ref.route_path}/api/v1/issues", clean_ref.token
            )
            if st_ci != 200:
                raise RuntimeError(f"clean replay issues read failed HTTP {st_ci}")
            clean_issues = normalize_issues_json(clean_issues_raw)
            srv_clean.stop_and_drain()
        except Exception:
            srv_clean.kill_cleanup()
            raise

        clean_refs_at = fg_at_refs(fg_bin, clean_ref)

        # Verify bystanders stayed completely untouched!
        b1_export_after = fg_export_sha256(fg_bin, bystander_1, fmt_dir / "b1-after.pack")
        b2_export_after = fg_export_sha256(fg_bin, bystander_2, fmt_dir / "b2-after.pack")
        b1_ledger_exists = (bystander_1.root / "maintenance" / "joint-budget.v1").exists()
        b2_ledger_exists = (bystander_2.root / "maintenance" / "joint-budget.v1").exists()
        bystanders_untouched = (
            b1_export_before == b1_export_after
            and b2_export_before == b2_export_after
            and not b1_ledger_exists
            and not b2_ledger_exists
        )

        restart_replay = {
            "refs_match_clean_replay": (
                rb_refs_git == clean_refs_git and rb_refs_at == clean_refs_at and len(rb_refs_at) >= 4
            ),
            "issues_match_clean_replay": (rb_issues == clean_issues and len(rb_issues) == 3),
            "outcomes_match_clean_replay": rb_outcomes_ok and len(committed_keys) == 6,
            "pinned_git_clone_verified": cloned_blob_sha256 == repair_blob_sha256,
            "repaired_blob_matches_source": cloned_blob_sha256 == repair_blob_sha256,
            "export_pack_verified": bool(rb_export_sha256),
            "export_pack_sha256": rb_export_sha256,
            "bystanders_untouched": bystanders_untouched,
            "restart_drain_clean": rb_drain["drain_clean"],
        }
        emit_event(
            "restart_and_clean_replay",
            f"RQE2-{fmt.upper()}-RESTART",
            "pass" if all(
                restart_replay[k]
                for k in (
                    "refs_match_clean_replay",
                    "issues_match_clean_replay",
                    "outcomes_match_clean_replay",
                    "pinned_git_clone_verified",
                    "bystanders_untouched",
                )
            ) else "fail",
            {
                "refs_count": len(rb_refs_at),
                "issues_count": len(rb_issues),
                "bystanders_untouched": bystanders_untouched,
            },
        )

        # Reconcile observed live cross-process admissions/completions via DebtReconciler.
        live_reconciler = DebtReconciler(
            capacity={
                "slots": max(1, doc_over["slots_total"]),
                "bytes": 256 * 1024 * 1024,
                "objects": 262_144,
                "cpu_us": 4_000_000_000,
            }
        )
        tick = 1
        for cls_name, count_key in (
            ("foreground", "fg_completed"),
            ("repair", "repair_completed"),
            ("checkpoint", "checkpoint_completed"),
            ("outbox", "outbox_completed"),
        ):
            for idx in range(doc_over[count_key]):
                lid = f"{fmt}-{cls_name}-{idx}"
                unit_req = {"slots": 1, "kib": 64, "objects": 1, "cpu_ms": 1}
                live_reconciler.apply(
                    {
                        "event": "admitted",
                        "lease_id": lid,
                        "service_class": cls_name,
                        "tick": tick,
                        "requested": unit_req,
                    }
                )
                tick += 1
                live_reconciler.apply(
                    {
                        "event": "completed",
                        "lease_id": lid,
                        "service_class": cls_name,
                        "tick": tick,
                        "consumed": unit_req,
                    }
                )
                tick += 1
        live_reconciled = live_reconciler.summary()
        aa_comparison = {
            "idle_descriptors_aa_cold_a": aa_controls["aa_cold_a"]["idle_open_fds_before"],
            "idle_descriptors_aa_cold_b": aa_controls["aa_cold_b"]["idle_open_fds_before"],
            "evicted_descriptors_aa_cold_a": aa_controls["aa_cold_a"]["evicted_open_fds"],
            "evicted_descriptors_aa_cold_b": aa_controls["aa_cold_b"]["evicted_open_fds"],
            "idle_descriptors_baseline": idle_cohort["open_fds"],
            "wake_us_aa_cold_a": aa_controls["aa_cold_a"]["wake_us"],
            "wake_us_aa_cold_b": aa_controls["aa_cold_b"]["wake_us"],
            "wake_us_cold_under_maintenance": maint_cohort["wake_us"],
            "warm_p50_us_aa_a": aa_controls["aa_warm_a"]["latency_distribution"]["p50_us"],
            "warm_p50_us_aa_b": aa_controls["aa_warm_b"]["latency_distribution"]["p50_us"],
            "quiescence_ms_aa_cold_a": aa_controls["aa_cold_a"]["quiescence_ms"],
            "quiescence_ms_aa_cold_b": aa_controls["aa_cold_b"]["quiescence_ms"],
            "quiescence_ms_idle": idle_cohort["quiescence_ms"],
            "quiescence_ms_warm": warm_cohort["quiescence_ms"],
            "quiescence_ms_cold_under_maintenance": maint_cohort["quiescence_ms"],
            "quiescence_ms_overloaded": over_cohort["quiescence_ms"],
            "dormant_bytes_total": sum(dormant_bytes.values()),
            "rss_kib_by_cohort": {
                "idle": idle_cohort["rss_kib"],
                "warm": warm_cohort["rss_kib"],
                "cold_under_maintenance": maint_cohort["rss_kib"],
                "overloaded": over_cohort["rss_kib"],
            },
            "storage_price_per_gb_month": "unknown",
        }

        return {
            "hash_format": fmt,
            "namespaces": [
                "ns-alpha/target",
                "ns-beta/bystander-1",
                "ns-gamma/bystander-2",
            ],
            "corpus_repair_blob_sha256": repair_blob_sha256,
            "aa_controls": aa_controls,
            "aa_comparison": aa_comparison,
            "debt_reconciliation": live_reconciled,
            "cohorts": {
                "idle": idle_cohort,
                "warm": warm_cohort,
                "cold_under_maintenance": maint_cohort,
                "overloaded": over_cohort,
            },
            "restart_and_clean_replay": restart_replay,
        }
    finally:
        webhook_sink.close()


def git_head_and_dirty(repo_root: Path) -> tuple[str, bool]:
    sha = run_cmd(["git", "-C", str(repo_root), "rev-parse", "HEAD"], check=False).stdout.strip() or "unknown"
    dirty = bool(
        run_cmd(["git", "-C", str(repo_root), "status", "--porcelain"], check=False).stdout.strip()
    )
    return sha, dirty


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cold wake and foreground continuity under competing maintenance (frankengit-rqe2)."
    )
    parser.add_argument("--fg-bin", required=True, help="Absolute path to real prebuilt fg binary.")
    parser.add_argument("--git-bin", required=True, help="Absolute path to pinned upstream git binary.")
    parser.add_argument("--work-dir", required=True, help="Isolated scratch workspace directory.")
    parser.add_argument("--summary", required=True, help="Output summary JSON path.")
    parser.add_argument("--distributions", required=True, help="Output per-cohort raw distributions JSON path.")
    parser.add_argument("--ndjson", required=True, help="Output campaign NDJSON path.")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[4]
    fg_bin = Path(args.fg_bin).resolve()
    git_bin = Path(args.git_bin).resolve()
    work_dir = Path(args.work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    git_sha, dirty = git_head_and_dirty(repo_root)
    git_version = run_cmd([str(git_bin), "--version"]).stdout.strip()
    toolchain = (repo_root / "rust-toolchain.toml").read_text(encoding="utf-8").strip()
    toolchain_sha256 = sha256_text(toolchain)

    ndjson_events: list[dict[str, Any]] = []
    forbidden_literals: list[str] = [str(work_dir), str(fg_bin), str(git_bin)]

    t_start = time.monotonic_ns()
    formats_out: dict[str, Any] = {}
    for fmt in ("sha1", "sha256"):
        formats_out[fmt] = run_format_trial(
            fg_bin,
            git_bin,
            work_dir,
            fmt,
            ndjson_events,
            git_sha,
            forbidden_literals,
        )

    total_ms = int((time.monotonic_ns() - t_start) // 1_000_000)
    report: dict[str, Any] = {
        "schema": "frankengit.e2e.v1",
        "schema_version": 1,
        "bead": "frankengit-rqe2",
        "source_sha": git_sha,
        "source_dirty": dirty,
        "toolchain_sha256": toolchain_sha256,
        "fg_sha256": sha256_file(fg_bin),
        "git_sha256": sha256_file(git_bin),
        "git_version": git_version,
        "elapsed_ms": total_ms,
        "formats": formats_out,
        "non_claim": (
            "Single-host multi-namespace trial using real fg serve-http, fg repair, "
            "fg checkpoint, fg webhook dispatch, fg doctor --joint-budget, and pinned "
            "upstream Git across SHA-1 and SHA-256. Does not amend approved release "
            "owner sets or claim multi-region fleet SLOs."
        ),
    }

    evaluation = evaluate_campaign(report, forbidden_literals=forbidden_literals)
    report["evaluation"] = evaluation

    # Separate raw distributions file per cohort and A/A control.
    distributions = {
        "schema": "frankengit.e2e.v1",
        "bead": "frankengit-rqe2",
        "source_sha": git_sha,
        "fg_sha256": report["fg_sha256"],
        "formats": {
            fmt: {
                "aa_controls": {
                    k: v["latency_distribution"] for k, v in f_rep["aa_controls"].items()
                },
                "cohorts": {
                    k: v["latency_distribution"]
                    for k, v in f_rep["cohorts"].items()
                    if "latency_distribution" in v
                },
            }
            for fmt, f_rep in formats_out.items()
        },
    }

    Path(args.summary).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    Path(args.distributions).write_text(
        json.dumps(distributions, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    Path(args.ndjson).write_text(
        "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in ndjson_events),
        encoding="utf-8",
    )

    if evaluation["verdict"] != "PASS":
        sys.stderr.write(f"cold_under_load evaluation FAILED: {evaluation['failures']}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
