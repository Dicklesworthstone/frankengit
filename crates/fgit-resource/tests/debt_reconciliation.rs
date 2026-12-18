#![forbid(unsafe_code)]
//! Unit tests for joint-budget debt reconciliation against duplicate
//! completion, late cancellation, and mixed physical resource units
//! (`frankengit-rqe2`).

use std::collections::BTreeMap;

use fgit_resource::{
    ClassBudgetPolicy, DispatchReason, GRADE_COUNT, Grade, GrantTraceEvent, JointBudgetController,
    JointBudgetProfile, JointBudgetRefusal, LeakDisposition, PermitSettlement, RegionId,
    ResourceVector, SERVICE_CLASS_COUNT, ServiceClass, WaiterTicket,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReconcileError {
    ConflictingDuplicateCompletion { ticket: u64 },
    UnknownTicketCompletion { ticket: u64 },
    ConservationViolation { grade: Grade },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SettledRecord {
    class: ServiceClass,
    outcome: PermitSettlement,
    consumed: ResourceVector,
}

/// Independent trace-level debt reconciler that tracks reservations, grants,
/// settlements, duplicate completions, and late cancellations across all ten
/// physical [`Grade`] dimensions without touching controller internals.
struct DebtReconciler {
    capacity: ResourceVector,
    active: BTreeMap<u64, (ServiceClass, ResourceVector)>,
    settled: BTreeMap<u64, SettledRecord>,
    queued: BTreeMap<u64, (ServiceClass, ResourceVector)>,
    completed_by_class: [u64; SERVICE_CLASS_COUNT],
    cancelled_waiters_by_class: [u64; SERVICE_CLASS_COUNT],
    duplicate_completions_ignored: u64,
    late_cancellations_ignored: u64,
    dispatched_then_cancelled: u64,
}

impl DebtReconciler {
    const fn new(capacity: ResourceVector) -> Self {
        Self {
            capacity,
            active: BTreeMap::new(),
            settled: BTreeMap::new(),
            queued: BTreeMap::new(),
            completed_by_class: [0; SERVICE_CLASS_COUNT],
            cancelled_waiters_by_class: [0; SERVICE_CLASS_COUNT],
            duplicate_completions_ignored: 0,
            late_cancellations_ignored: 0,
            dispatched_then_cancelled: 0,
        }
    }

    fn record_queued(&mut self, ticket: WaiterTicket, class: ServiceClass, req: ResourceVector) {
        self.queued.insert(ticket.get(), (class, req));
    }

    fn record_admitted(
        &mut self,
        ticket: WaiterTicket,
        class: ServiceClass,
        req: ResourceVector,
    ) -> Result<(), ReconcileError> {
        let _ = self.queued.remove(&ticket.get());
        self.active.insert(ticket.get(), (class, req));
        self.check_conservation()
    }

    fn record_settlement(
        &mut self,
        ticket: WaiterTicket,
        class: ServiceClass,
        outcome: PermitSettlement,
        consumed: ResourceVector,
    ) -> Result<(), ReconcileError> {
        let id = ticket.get();
        if let Some(prev) = self.settled.get(&id) {
            if prev.class == class && prev.outcome == outcome && prev.consumed == consumed {
                self.duplicate_completions_ignored =
                    self.duplicate_completions_ignored.saturating_add(1);
                return self.check_conservation();
            }
            return Err(ReconcileError::ConflictingDuplicateCompletion { ticket: id });
        }
        let Some((active_class, _)) = self.active.remove(&id) else {
            return Err(ReconcileError::UnknownTicketCompletion { ticket: id });
        };
        if active_class != class {
            return Err(ReconcileError::ConflictingDuplicateCompletion { ticket: id });
        }
        if outcome == PermitSettlement::Completed {
            self.completed_by_class[class.index()] =
                self.completed_by_class[class.index()].saturating_add(1);
        }
        self.settled.insert(
            id,
            SettledRecord {
                class,
                outcome,
                consumed,
            },
        );
        self.check_conservation()
    }

    fn record_cancel_waiter(
        &mut self,
        ticket: WaiterTicket,
        class: ServiceClass,
        was_dispatched: bool,
    ) -> Result<(), ReconcileError> {
        let id = ticket.get();
        if self.settled.contains_key(&id) {
            self.late_cancellations_ignored = self.late_cancellations_ignored.saturating_add(1);
            return self.check_conservation();
        }
        let removed_queued = self.queued.remove(&id).is_some();
        let removed_active = if was_dispatched {
            self.active.remove(&id).is_some()
        } else {
            false
        };
        if removed_queued || removed_active {
            self.cancelled_waiters_by_class[class.index()] =
                self.cancelled_waiters_by_class[class.index()].saturating_add(1);
            if removed_active {
                self.dispatched_then_cancelled = self.dispatched_then_cancelled.saturating_add(1);
            }
        } else {
            self.late_cancellations_ignored = self.late_cancellations_ignored.saturating_add(1);
        }
        self.check_conservation()
    }

    fn outstanding_total(&self) -> [u64; GRADE_COUNT] {
        let mut sums = [0_u64; GRADE_COUNT];
        for (_, req) in self.active.values() {
            for (idx, grade) in Grade::ALL.iter().copied().enumerate() {
                sums[idx] = sums[idx].saturating_add(req.get(grade));
            }
        }
        sums
    }

    fn check_conservation(&self) -> Result<(), ReconcileError> {
        let sums = self.outstanding_total();
        for (idx, grade) in Grade::ALL.iter().copied().enumerate() {
            if sums[idx] > self.capacity.get(grade) {
                return Err(ReconcileError::ConservationViolation { grade });
            }
        }
        Ok(())
    }
}

fn mixed_unit_profile() -> JointBudgetProfile {
    let total = ResourceVector::from_grades(&[
        (Grade::Bytes, 10_000),
        (Grade::Objects, 1_000),
        (Grade::CpuMicros, 10_000),
        (Grade::MemoryBytes, 20_000),
        (Grade::FileDescriptors, 400),
        (Grade::FailureDomainSlots, 10),
    ]);
    let mk = |bytes, objs, cpu, mem_b, fds, slots, max_wait| ClassBudgetPolicy {
        service_floor: ResourceVector::from_grades(&[
            (Grade::Bytes, bytes),
            (Grade::Objects, objs),
            (Grade::CpuMicros, cpu),
            (Grade::MemoryBytes, mem_b),
            (Grade::FileDescriptors, fds),
            (Grade::FailureDomainSlots, slots),
        ]),
        max_request: ResourceVector::ZERO,
        max_wait_ticks: max_wait,
        max_queued: 16,
    };
    JointBudgetProfile::new(
        total,
        mk(4_000, 400, 4_000, 8_000, 160, 4, 2),
        mk(1_000, 100, 1_000, 2_000, 40, 1, 6),
        mk(1_000, 100, 1_000, 2_000, 40, 1, 6),
        mk(1_000, 100, 1_000, 2_000, 40, 1, 6),
    )
    .expect("valid mixed-unit profile")
}

#[test]
fn duplicate_completion_reconciliation_is_idempotent_and_rejects_conflict() {
    let profile = mixed_unit_profile();
    let controller =
        JointBudgetController::new(RegionId::new(901), LeakDisposition::FailFast, profile);
    controller.set_trace_limit(256).expect("enable trace");
    let mut reconciler = DebtReconciler::new(profile.total_capacity());

    let req = ResourceVector::from_grades(&[
        (Grade::Bytes, 2_000),
        (Grade::Objects, 50),
        (Grade::CpuMicros, 1_500),
        (Grade::FailureDomainSlots, 1),
    ]);
    let permit = controller
        .try_admit(ServiceClass::Checkpoint, req, 1)
        .expect("admit checkpoint permit");
    let ticket = permit.ticket();
    reconciler
        .record_admitted(ticket, ServiceClass::Checkpoint, req)
        .expect("record admission");

    permit.settle_completed(req, 2);
    reconciler
        .record_settlement(
            ticket,
            ServiceClass::Checkpoint,
            PermitSettlement::Completed,
            req,
        )
        .expect("initial settlement");

    // Replaying the exact same completion must be idempotent and never double-credit.
    reconciler
        .record_settlement(
            ticket,
            ServiceClass::Checkpoint,
            PermitSettlement::Completed,
            req,
        )
        .expect("duplicate identical completion ignored idempotently");
    assert_eq!(reconciler.duplicate_completions_ignored, 1);
    assert_eq!(
        reconciler.completed_by_class[ServiceClass::Checkpoint.index()],
        1
    );
    assert_eq!(reconciler.outstanding_total(), [0; GRADE_COUNT]);

    // A conflicting duplicate completion (wrong class or altered consumed units) fails closed.
    let altered = ResourceVector::from_grades(&[(Grade::Bytes, 2_001)]);
    assert_eq!(
        reconciler.record_settlement(
            ticket,
            ServiceClass::Checkpoint,
            PermitSettlement::Completed,
            altered,
        ),
        Err(ReconcileError::ConflictingDuplicateCompletion {
            ticket: ticket.get(),
        })
    );
    assert_eq!(
        reconciler.record_settlement(
            ticket,
            ServiceClass::Repair,
            PermitSettlement::Completed,
            req
        ),
        Err(ReconcileError::ConflictingDuplicateCompletion {
            ticket: ticket.get(),
        })
    );

    let snap = controller.snapshot(3).expect("snapshot");
    assert!(snap.pool_conserved);
    assert_eq!(snap.total_outstanding_permits, 0);
    assert_eq!(snap.class(ServiceClass::Checkpoint).total_completed, 1);
    assert!(controller.close(4).expect("close").is_quiescent());
}

#[test]
fn late_cancellation_after_dispatch_and_after_settlement_preserves_conservation() {
    let profile = mixed_unit_profile();
    let controller =
        JointBudgetController::new(RegionId::new(902), LeakDisposition::FailFast, profile);
    controller.set_trace_limit(256).expect("enable trace");
    let mut reconciler = DebtReconciler::new(profile.total_capacity());

    let unit_req = ResourceVector::from_grades(&[
        (Grade::Bytes, 1_000),
        (Grade::Objects, 50),
        (Grade::CpuMicros, 1_000),
        (Grade::FailureDomainSlots, 1),
    ]);

    // Saturate Repair floor (1) + shared headroom (3) = 4 slots.
    let mut held = Vec::new();
    for tick in 1..=4_u64 {
        let p = controller
            .try_admit(ServiceClass::Repair, unit_req, tick)
            .expect("admit repair");
        reconciler
            .record_admitted(p.ticket(), ServiceClass::Repair, unit_req)
            .expect("reconcile admit");
        held.push(p);
    }

    // Enqueue two Repair waiters while saturated.
    let w1 = controller
        .try_admit_or_enqueue(ServiceClass::Repair, unit_req, 5)
        .expect("enqueue w1")
        .expect_err("w1 must queue");
    let w2 = controller
        .try_admit_or_enqueue(ServiceClass::Repair, unit_req, 5)
        .expect("enqueue w2")
        .expect_err("w2 must queue");
    reconciler.record_queued(w1, ServiceClass::Repair, unit_req);
    reconciler.record_queued(w2, ServiceClass::Repair, unit_req);

    // Release one held permit -> w1 is dispatched into `ready` (unclaimed).
    let finished = held.pop().expect("held");
    let finished_ticket = finished.ticket();
    finished.settle_completed(unit_req, 6);
    reconciler
        .record_settlement(
            finished_ticket,
            ServiceClass::Repair,
            PermitSettlement::Completed,
            unit_req,
        )
        .expect("settle finished");

    // Verify w1 was dispatched into `ready` before late cancellation hits.
    let dispatched = controller.dispatch_ready(6).expect("dispatch_ready");
    assert!(dispatched.is_empty(), "settlement already dispatched w1");
    let snap_before_cancel = controller.snapshot(6).expect("snap before cancel");
    assert_eq!(
        snap_before_cancel
            .class(ServiceClass::Repair)
            .ready_unclaimed_permits,
        1
    );
    reconciler
        .record_admitted(w1, ServiceClass::Repair, unit_req)
        .expect("w1 moved to ready active");

    // Late cancellation of w1 AFTER dispatch (before claim) MUST release w1's
    // grant and immediately wake w2 without leaking capacity!
    assert!(
        controller
            .cancel_waiter(w1, 7)
            .expect("late cancel after dispatch")
    );
    reconciler
        .record_cancel_waiter(w1, ServiceClass::Repair, true)
        .expect("reconcile dispatched cancel");

    let w2_permit = controller
        .take_granted(w2)
        .expect("take_granted w2")
        .expect("w2 must be woken by w1 late cancellation");
    assert!(matches!(
        w2_permit.reason(),
        DispatchReason::BackgroundRotation { .. } | DispatchReason::StarvationEscalated { .. }
    ));
    reconciler
        .record_admitted(w2, ServiceClass::Repair, unit_req)
        .expect("w2 admitted");

    // Settle w2, then fire a SECOND late cancellation after settlement!
    w2_permit.settle_completed(unit_req, 8);
    reconciler
        .record_settlement(
            w2,
            ServiceClass::Repair,
            PermitSettlement::Completed,
            unit_req,
        )
        .expect("settle w2");
    assert!(
        !controller
            .cancel_waiter(w2, 9)
            .expect("late cancel after settlement returns false")
    );
    reconciler
        .record_cancel_waiter(w2, ServiceClass::Repair, true)
        .expect("late cancel after settlement ignored");

    // Also verify late cancel on an already-settled immediate permit is a no-op.
    assert!(
        !controller
            .cancel_waiter(finished_ticket, 9)
            .expect("late cancel on settled immediate permit")
    );
    reconciler
        .record_cancel_waiter(finished_ticket, ServiceClass::Repair, false)
        .expect("reconcile late cancel on finished");

    for p in held {
        let tid = p.ticket();
        p.settle_completed(unit_req, 10);
        reconciler
            .record_settlement(
                tid,
                ServiceClass::Repair,
                PermitSettlement::Completed,
                unit_req,
            )
            .expect("settle remaining");
    }

    assert_eq!(reconciler.dispatched_then_cancelled, 1);
    assert_eq!(reconciler.late_cancellations_ignored, 2);
    assert_eq!(reconciler.outstanding_total(), [0; GRADE_COUNT]);

    let trace = controller.trace_events().expect("trace");
    assert!(
        trace.iter().any(|ev| matches!(
            *ev,
            GrantTraceEvent::WaiterCancelled {
                ticket,
                was_dispatched: true,
                ..
            } if ticket == w1
        )),
        "controller trace must record was_dispatched=true for w1 late cancellation"
    );

    let snap = controller.snapshot(11).expect("final snap");
    assert!(snap.pool_conserved);
    assert_eq!(snap.total_outstanding_permits, 0);
    assert_eq!(snap.total_queued_waiters, 0);
    assert_eq!(snap.class(ServiceClass::Repair).total_completed, 5);
    assert_eq!(snap.class(ServiceClass::Repair).total_cancelled_waiters, 1);
    assert_eq!(snap.class(ServiceClass::Repair).unsettled_drops, 0);
    assert!(controller.close(12).expect("close").is_quiescent());
}

#[test]
fn mixed_units_bottleneck_in_bytes_or_cpu_protects_foreground_despite_slot_surplus() {
    let profile = mixed_unit_profile();
    let controller =
        JointBudgetController::new(RegionId::new(903), LeakDisposition::FailFast, profile);

    // Repair asks for 1 slot + 4,000 bytes (consumes its 1,000 byte floor + all 3,000 shared byte headroom),
    // leaving 9/10 FailureDomainSlots free!
    let byte_heavy_repair = ResourceVector::from_grades(&[
        (Grade::Bytes, 4_000),
        (Grade::Objects, 10),
        (Grade::CpuMicros, 100),
        (Grade::MemoryBytes, 1_000),
        (Grade::FileDescriptors, 10),
        (Grade::FailureDomainSlots, 1),
    ]);
    let p_rep = controller
        .try_admit(ServiceClass::Repair, byte_heavy_repair, 1)
        .expect("first byte-heavy repair fits floor + shared headroom");

    // Second Repair requesting even 1 byte MUST refuse with FloorProtected in Grade::Bytes,
    // even though FailureDomainSlots has 9 free slots and CpuMicros has 9,900 free!
    let tiny_byte_repair =
        ResourceVector::from_grades(&[(Grade::Bytes, 1), (Grade::FailureDomainSlots, 1)]);
    let err_bytes = controller
        .try_admit(ServiceClass::Repair, tiny_byte_repair, 2)
        .expect_err("bytes floor protection must trigger despite slot surplus");
    assert!(matches!(
        err_bytes,
        JointBudgetRefusal::FloorProtected {
            class: ServiceClass::Repair,
            grade: Grade::Bytes,
            ..
        }
    ));

    // Meanwhile Checkpoint asks for 1,000 bytes + 4,000 CpuMicros (consumes its 1,000 CpuMicros floor
    // + all 3,000 shared CpuMicros headroom) while staying inside its own 1,000 byte floor -> ADMITTED!
    let cpu_heavy_ckpt = ResourceVector::from_grades(&[
        (Grade::Bytes, 1_000),
        (Grade::CpuMicros, 4_000),
        (Grade::FailureDomainSlots, 1),
    ]);
    let p_ckpt = controller
        .try_admit(ServiceClass::Checkpoint, cpu_heavy_ckpt, 3)
        .expect("checkpoint within own byte floor and cpu headroom succeeds");

    // Now Outbox asking for 1,001 CpuMicros refuses in Grade::CpuMicros (its floor is 1,000, shared CPU headroom is 0),
    // while Outbox asking for 1,000 CpuMicros + 1,000 Bytes + 1 Slot SUCCEEDS!
    let over_cpu_outbox = ResourceVector::from_grades(&[
        (Grade::Bytes, 1_000),
        (Grade::CpuMicros, 1_001),
        (Grade::FailureDomainSlots, 1),
    ]);
    assert!(matches!(
        controller.try_admit(ServiceClass::Outbox, over_cpu_outbox, 4),
        Err(JointBudgetRefusal::FloorProtected {
            class: ServiceClass::Outbox,
            grade: Grade::CpuMicros,
            ..
        })
    ));
    let exact_outbox = ResourceVector::from_grades(&[
        (Grade::Bytes, 1_000),
        (Grade::CpuMicros, 1_000),
        (Grade::FailureDomainSlots, 1),
    ]);
    let p_out = controller
        .try_admit(ServiceClass::Outbox, exact_outbox, 4)
        .expect("outbox within its exact mixed-unit floor succeeds");

    // Foreground MUST still claim 100% of its full mixed-unit floor (4,000 bytes, 4,000 cpu_us, 4 slots)!
    let full_fg = ResourceVector::from_grades(&[
        (Grade::Bytes, 4_000),
        (Grade::Objects, 400),
        (Grade::CpuMicros, 4_000),
        (Grade::MemoryBytes, 8_000),
        (Grade::FileDescriptors, 160),
        (Grade::FailureDomainSlots, 4),
    ]);
    let p_fg = controller
        .try_admit(ServiceClass::Foreground, full_fg, 5)
        .expect("foreground full mixed-unit floor must remain 100% protected");

    let snap_full = controller.snapshot(5).expect("snap full");
    assert!(snap_full.pool_conserved);
    assert_eq!(snap_full.available_capacity.get(Grade::Bytes), 0);
    assert_eq!(snap_full.available_capacity.get(Grade::CpuMicros), 900);
    assert_eq!(
        snap_full.available_capacity.get(Grade::FailureDomainSlots),
        3
    );

    p_fg.settle_completed(full_fg, 6);
    p_out.settle_completed(exact_outbox, 6);
    p_ckpt.settle_completed(cpu_heavy_ckpt, 6);
    p_rep.settle_completed(byte_heavy_repair, 6);

    let final_snap = controller.snapshot(7).expect("final snap");
    assert!(final_snap.pool_conserved);
    assert_eq!(final_snap.available_capacity, profile.total_capacity());
    assert!(controller.close(8).expect("close").is_quiescent());
}
