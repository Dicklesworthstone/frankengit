//! Joint foreground/repair/checkpoint/outbox budget coordination for [`OneNode`]
//! (Plan A4, O2, O5; `frankengit-6cyf`).
//!
//! Binds [`fgit_resource::JointBudgetController`] onto `OneNode`'s Asupersync
//! runtime (`NodeRuntime`) without introducing any second executor, truth
//! store, or independent retry budget. Waiters sleep cooperatively on
//! `asupersync::time::sleep` while honoring request cancellation, attached
//! `fgit-runtime` budget deadlines, and each class's declared `max_wait_ticks`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_resource::{
    Grade, JointBudgetController, JointBudgetPermit, JointBudgetProfile, JointBudgetRefusal,
    JointBudgetSnapshot, LeakDisposition, RegionCloseOutcome, RegionId, ResourceVector,
    ServiceClass,
};

use crate::{NodeRequestContext, OneNode, PackContextCheckpoint, checkpoint_pack_context};

/// Logical tick step used when translating Asupersync cooperative wait loops
/// into deterministic controller ticks (`5 ms` per logical tick).
const JOINT_WAIT_TICK_DURATION: Duration = Duration::from_millis(5);

/// Shared node-scoped joint budget owner.
#[derive(Debug)]
pub(crate) struct NodeJointBudget {
    profile: JointBudgetProfile,
    controller: JointBudgetController,
    logical_tick: AtomicU64,
}

impl NodeJointBudget {
    pub(crate) fn new(profile: JointBudgetProfile) -> Self {
        Self {
            profile,
            controller: JointBudgetController::new(
                RegionId::new(1),
                LeakDisposition::RecordAndContinue,
                profile,
            ),
            logical_tick: AtomicU64::new(1),
        }
    }

    pub(crate) fn current_tick(&self) -> u64 {
        self.logical_tick.load(Ordering::Acquire)
    }

    pub(crate) fn advance_tick(&self) -> u64 {
        self.logical_tick
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    pub(crate) fn controller(&self) -> &JointBudgetController {
        &self.controller
    }

    pub(crate) fn snapshot(&self) -> JointBudgetSnapshot {
        self.controller
            .snapshot(self.current_tick())
            .unwrap_or_else(|_| {
                JointBudgetController::new(
                    RegionId::new(1),
                    LeakDisposition::RecordAndContinue,
                    self.profile,
                )
                .snapshot(0)
                .expect("fresh fallback snapshot")
            })
    }

    pub(crate) fn close(&self) -> Result<RegionCloseOutcome, JointBudgetRefusal> {
        self.controller.close(self.current_tick())
    }
}

/// Async-cancellation-safe RAII wrapper over [`JointBudgetPermit`].
///
/// Explicitly call [`Self::complete`] or [`Self::fail`] on normal return paths.
/// If the owning future is cancelled/dropped mid-await before settlement,
/// `Drop` settles the permit as `Cancelled` so concurrency capacity returns
/// immediately to queued waiters with zero stranded grants.
#[must_use = "settle the scoped joint budget permit via complete() or fail()"]
pub struct ScopedJointPermit<'a> {
    owner: &'a NodeJointBudget,
    permit: Option<JointBudgetPermit>,
}

impl<'a> ScopedJointPermit<'a> {
    fn new(owner: &'a NodeJointBudget, permit: JointBudgetPermit) -> Self {
        Self {
            owner,
            permit: Some(permit),
        }
    }

    /// Reserved conserved resource vector held by this permit.
    #[must_use]
    pub fn amount(&self) -> ResourceVector {
        self.permit
            .as_ref()
            .map_or(ResourceVector::ZERO, JointBudgetPermit::amount)
    }

    /// Logical wait ticks spent before admission.
    #[must_use]
    pub fn wait_ticks(&self) -> u64 {
        self.permit
            .as_ref()
            .map_or(0, |p| p.admitted_tick().saturating_sub(p.enqueued_tick()))
    }

    /// Settles the permit as completed once, returning concurrency capacity and
    /// waking queued waiters immediately.
    pub fn complete(mut self, actual_consumed: ResourceVector) {
        if let Some(permit) = self.permit.take() {
            let tick = self.owner.current_tick();
            permit.settle_completed(actual_consumed, tick);
        }
    }

    /// Settles the permit as completed charging its full admitted vector.
    pub fn complete_full(self) {
        let amount = self.amount();
        self.complete(amount);
    }

    /// Settles the permit as failed once, returning concurrency capacity and
    /// waking queued waiters immediately.
    pub fn fail(mut self, actual_consumed: ResourceVector) {
        if let Some(permit) = self.permit.take() {
            let tick = self.owner.current_tick();
            permit.settle_failed(actual_consumed, tick);
        }
    }

    /// Settles the permit as cancelled once, returning concurrency capacity and
    /// waking queued waiters immediately.
    pub fn cancel(mut self, actual_consumed: ResourceVector) {
        if let Some(permit) = self.permit.take() {
            let tick = self.owner.current_tick();
            permit.settle_cancelled(actual_consumed, tick);
        }
    }
}

impl Drop for ScopedJointPermit<'_> {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            let tick = self.owner.current_tick();
            permit.settle_cancelled(ResourceVector::ZERO, tick);
        }
    }
}

/// Conservative cost vector for one foreground ref-admission decision batch.
#[must_use]
pub(crate) fn foreground_branch_cost(
    command_count: usize,
    profile: &JointBudgetProfile,
) -> ResourceVector {
    let floor = profile.policy(ServiceClass::Foreground).service_floor;
    let count = u64::try_from(command_count.max(1)).unwrap_or(u64::MAX);
    let desired_bytes = count.saturating_mul(4 * 1024).min(16 * 1024 * 1024);
    let desired_cpu = count.saturating_mul(5_000).min(20_000_000);
    let bytes = if floor.get(Grade::Bytes) > 0 {
        desired_bytes.min(floor.get(Grade::Bytes)).max(1)
    } else {
        desired_bytes
    };
    let cpu = if floor.get(Grade::CpuMicros) > 0 {
        desired_cpu.min(floor.get(Grade::CpuMicros)).max(1)
    } else {
        desired_cpu
    };
    let objects = if floor.get(Grade::Objects) > 0 {
        count.min(floor.get(Grade::Objects)).max(1)
    } else {
        count
    };
    ResourceVector::from_grades(&[
        (Grade::Bytes, bytes),
        (Grade::Objects, objects),
        (Grade::CpuMicros, cpu),
        (Grade::FailureDomainSlots, 1),
    ])
}

/// Conservative cost vector for one bounded scrub/repair walk, bounded by the
/// class's declared service floor when non-zero so tight test profiles remain
/// admissible without weakening slot or conservation limits.
#[must_use]
pub(crate) fn repair_walk_cost(max_targets: u16, profile: &JointBudgetProfile) -> ResourceVector {
    let repair_floor = profile.policy(ServiceClass::Repair).service_floor;
    let targets = u64::from(max_targets.max(1));
    let desired_bytes = targets.saturating_mul(64 * 1024).min(16 * 1024 * 1024);
    let desired_cpu = targets.saturating_mul(1_000_000).min(200_000_000);
    let bytes = if repair_floor.get(Grade::Bytes) > 0 {
        desired_bytes.min(repair_floor.get(Grade::Bytes)).max(1)
    } else {
        desired_bytes
    };
    let cpu = if repair_floor.get(Grade::CpuMicros) > 0 {
        desired_cpu.min(repair_floor.get(Grade::CpuMicros)).max(1)
    } else {
        desired_cpu
    };
    let objects = if repair_floor.get(Grade::Objects) > 0 {
        targets.min(repair_floor.get(Grade::Objects)).max(1)
    } else {
        targets
    };
    ResourceVector::from_grades(&[
        (Grade::Bytes, bytes),
        (Grade::Objects, objects),
        (Grade::CpuMicros, cpu),
        (Grade::FailureDomainSlots, 1),
    ])
}

/// Conservative cost vector for one outcome or full-closure repository checkpoint.
#[must_use]
pub(crate) fn checkpoint_cost(
    estimated_objects: usize,
    profile: &JointBudgetProfile,
) -> ResourceVector {
    let floor = profile.policy(ServiceClass::Checkpoint).service_floor;
    let objs = u64::try_from(estimated_objects.max(1)).unwrap_or(1);
    let desired_bytes = objs
        .saturating_mul(8 * 1024)
        .clamp(64 * 1024, 8 * 1024 * 1024);
    let desired_cpu = objs.saturating_mul(10_000).clamp(500_000, 100_000_000);
    let bytes = if floor.get(Grade::Bytes) > 0 {
        desired_bytes.min(floor.get(Grade::Bytes)).max(1)
    } else {
        desired_bytes
    };
    let cpu = if floor.get(Grade::CpuMicros) > 0 {
        desired_cpu.min(floor.get(Grade::CpuMicros)).max(1)
    } else {
        desired_cpu
    };
    let objects = if floor.get(Grade::Objects) > 0 {
        objs.min(floor.get(Grade::Objects)).max(1)
    } else {
        objs
    };
    ResourceVector::from_grades(&[
        (Grade::Bytes, bytes),
        (Grade::Objects, objects),
        (Grade::CpuMicros, cpu),
        (Grade::FailureDomainSlots, 1),
    ])
}

/// Conservative cost vector for one durable forge outbox delivery/dispatch pass.
#[must_use]
pub(crate) fn outbox_drain_cost(work_units: usize, profile: &JointBudgetProfile) -> ResourceVector {
    let floor = profile.policy(ServiceClass::Outbox).service_floor;
    let units = u64::try_from(work_units.max(1)).unwrap_or(1);
    let desired_bytes = units
        .saturating_mul(16 * 1024)
        .clamp(32 * 1024, 4 * 1024 * 1024);
    let desired_cpu = units.saturating_mul(250_000).clamp(250_000, 50_000_000);
    let bytes = if floor.get(Grade::Bytes) > 0 {
        desired_bytes.min(floor.get(Grade::Bytes)).max(1)
    } else {
        desired_bytes
    };
    let cpu = if floor.get(Grade::CpuMicros) > 0 {
        desired_cpu.min(floor.get(Grade::CpuMicros)).max(1)
    } else {
        desired_cpu
    };
    let objects = if floor.get(Grade::Objects) > 0 {
        units.min(floor.get(Grade::Objects)).max(1)
    } else {
        units
    };
    ResourceVector::from_grades(&[
        (Grade::Bytes, bytes),
        (Grade::Objects, objects),
        (Grade::CpuMicros, cpu),
        (Grade::FailureDomainSlots, 1),
    ])
}

impl OneNode {
    /// Returns a point-in-time O2 diagnostics snapshot of this node's joint
    /// foreground/repair/checkpoint/outbox budget controller.
    #[must_use]
    pub fn joint_budget_diagnostics(&self) -> JointBudgetSnapshot {
        self.joint_budget.snapshot()
    }

    /// Returns the validated [`JointBudgetProfile`] enforced by this node.
    #[must_use]
    pub fn joint_budget_profile(&self) -> JointBudgetProfile {
        self.service_config.joint_budget_profile
    }

    /// Attempts immediate non-blocking joint-budget admission for `class`.
    /// Useful for overload tests and callers that require immediate refusal
    /// rather than bounded cooperative waiting.
    pub fn try_acquire_joint_permit(
        &self,
        class: ServiceClass,
        requested: ResourceVector,
    ) -> Result<ScopedJointPermit<'_>, JointBudgetRefusal> {
        let tick = self.joint_budget.current_tick();
        let permit = self
            .joint_budget
            .controller()
            .try_admit(class, requested, tick)?;
        Ok(ScopedJointPermit::new(&self.joint_budget, permit))
    }

    /// Cooperatively acquires a [`ScopedJointPermit`] under this node's shared
    /// [`JointBudgetController`] using Asupersync timers (`asupersync::time::sleep`).
    ///
    /// - Refuses structurally impossible vectors and full queues immediately
    ///   before any work or sleep.
    /// - Honors `request.is_live()` and attached `fgit-runtime` budget deadlines
    ///   on every wake step, cancelling the waiter cleanly with zero stranded grants.
    /// - Bounds maximum wait by the class's declared `max_wait_ticks` (plus one
    ///   escalation grace window of `max_wait_ticks`) so sustained overload
    ///   always terminates with a typed [`JointBudgetRefusal`] rather than hanging.
    pub async fn acquire_joint_budget_permit_in(
        &self,
        request: &NodeRequestContext,
        class: ServiceClass,
        requested: ResourceVector,
    ) -> Result<ScopedJointPermit<'_>, JointBudgetRefusal> {
        if !request.is_live()
            || !matches!(
                checkpoint_pack_context(request.authority()),
                PackContextCheckpoint::Live
            )
        {
            return Err(JointBudgetRefusal::Cancelled { class });
        }
        let start_tick = self.joint_budget.current_tick();
        let ticket = match self
            .joint_budget
            .controller()
            .try_admit_or_enqueue(class, requested, start_tick)?
        {
            Ok(permit) => return Ok(ScopedJointPermit::new(&self.joint_budget, permit)),
            Err(ticket) => ticket,
        };
        // Bounded cooperative wait: allow up to 2x `max_wait_ticks` (at least 1)
        // so starvation escalation gets a full window to preempt peers under
        // feasible load, while sustained overload fails closed cleanly.
        let policy = self.service_config.joint_budget_profile.policy(class);
        let max_wait_steps = policy.max_wait_ticks.saturating_mul(2).max(1);

        // Guard ensures if the caller future is dropped mid-sleep, the waiter
        // ticket (and any dispatched-but-unclaimed ready permit!) is cancelled
        // immediately so no grant ever strands!
        struct WaiterDropGuard<'a> {
            owner: &'a NodeJointBudget,
            ticket: Option<fgit_resource::WaiterTicket>,
        }
        impl Drop for WaiterDropGuard<'_> {
            fn drop(&mut self) {
                if let Some(ticket) = self.ticket.take() {
                    let tick = self.owner.current_tick();
                    let _ = self.owner.controller().cancel_waiter(ticket, tick);
                }
            }
        }
        let mut guard = WaiterDropGuard {
            owner: &self.joint_budget,
            ticket: Some(ticket),
        };

        for step in 0..=max_wait_steps {
            let now_tick = if step == 0 {
                start_tick
            } else {
                self.joint_budget.advance_tick()
            };
            let _ = self.joint_budget.controller().dispatch_ready(now_tick);
            if let Some(permit) = self.joint_budget.controller().take_granted(ticket)? {
                guard.ticket = None;
                return Ok(ScopedJointPermit::new(&self.joint_budget, permit));
            }
            if !request.is_live()
                || !matches!(
                    checkpoint_pack_context(request.authority()),
                    PackContextCheckpoint::Live
                )
            {
                guard.ticket = None;
                let _ = self
                    .joint_budget
                    .controller()
                    .cancel_waiter(ticket, now_tick);
                return Err(JointBudgetRefusal::Cancelled { class });
            }
            if step == max_wait_steps {
                break;
            }
            let now = self.runtime.now();
            let sleep_dur = if let Some(deadline) = request
                .authority()
                .attached_native_cx()
                .and_then(|native| native.budget().deadline)
            {
                if now >= deadline {
                    guard.ticket = None;
                    let _ = self
                        .joint_budget
                        .controller()
                        .cancel_waiter(ticket, now_tick);
                    return Err(JointBudgetRefusal::Cancelled { class });
                }
                let remaining = Duration::from_nanos(deadline.duration_since(now));
                JOINT_WAIT_TICK_DURATION.min(remaining)
            } else {
                JOINT_WAIT_TICK_DURATION
            };
            if sleep_dur.is_zero() {
                guard.ticket = None;
                let _ = self
                    .joint_budget
                    .controller()
                    .cancel_waiter(ticket, now_tick);
                return Err(JointBudgetRefusal::Cancelled { class });
            }
            asupersync::time::sleep(now, sleep_dur).await;
        }

        // Timed out waiting under sustained overload: expire the waiter
        // atomically under the controller lock (recording a refusal, not a
        // cancellation) and surface the exact typed capacity/floor refusal!
        let end_tick = self.joint_budget.current_tick();
        guard.ticket = None;
        match self
            .joint_budget
            .controller()
            .timeout_waiter(ticket, end_tick)?
        {
            Ok(permit) => Ok(ScopedJointPermit::new(&self.joint_budget, permit)),
            Err(refusal) => Err(refusal),
        }
    }
}
