#![forbid(unsafe_code)]
//! Deterministic scalar-oracle equivalence and invariant verification for
//! [`JointBudgetController`] (`frankengit-6cyf`).
//!
//! Compares the exact step-by-step grant trace of [`JointBudgetController`]
//! against an independent conservative scalar reference oracle across:
//! - impossible profile and request vectors (refused before touching the pool),
//! - exact tie-breaking (identical ticks, identical overshoots, rotation ties),
//! - multi-dimensional saturation across all 10 resource grades,
//! - waiter cancellation (both while queued AND raced after dispatch before claim),
//! - in-flight completion, failure, and cancellation settlements,
//! - single-controller flood vs joint-controller starvation control,
//! - conservation (`sum(grants) <= capacity` per grade, `available + granted == capacity`)
//!   and quiescence with zero stranded grants at region close.

use std::collections::{BTreeMap, VecDeque};

use fgit_resource::{
    BACKGROUND_CLASS_COUNT, ClassBudgetPolicy, DispatchReason, GRADE_COUNT, Grade,
    JointBudgetController, JointBudgetPermit, JointBudgetProfile, JointBudgetRefusal,
    LeakDisposition, RegionCloseOutcome, RegionId, ResourceVector, SERVICE_CLASS_COUNT,
    ServiceClass, WaiterTicket,
};

/// Independent conservative scalar reference oracle operating purely on raw
/// `[u64; GRADE_COUNT]` arrays and direct textbook floor-sum arithmetic.
struct ScalarOracle {
    cap: [u64; GRADE_COUNT],
    floors: [[u64; GRADE_COUNT]; SERVICE_CLASS_COUNT],
    max_req: [[u64; GRADE_COUNT]; SERVICE_CLASS_COUNT],
    max_wait: [u64; SERVICE_CLASS_COUNT],
    max_queued: [u16; SERVICE_CLASS_COUNT],
    used: [[u64; GRADE_COUNT]; SERVICE_CLASS_COUNT],
    queues: [VecDeque<(u64, [u64; GRADE_COUNT], u64)>; SERVICE_CLASS_COUNT],
    ready: BTreeMap<u64, (usize, [u64; GRADE_COUNT])>,
    active: BTreeMap<u64, (usize, [u64; GRADE_COUNT])>,
    next_ticket: u64,
    bg_cursor: usize,
    last_tick: u64,
}

fn to_arr(v: ResourceVector) -> [u64; GRADE_COUNT] {
    std::array::from_fn(|i| v.get(Grade::ALL[i]))
}

impl ScalarOracle {
    fn new(profile: &JointBudgetProfile) -> Self {
        Self {
            cap: to_arr(profile.total_capacity()),
            floors: std::array::from_fn(|c| {
                to_arr(profile.policy(ServiceClass::ALL[c]).service_floor)
            }),
            max_req: std::array::from_fn(|c| {
                to_arr(profile.policy(ServiceClass::ALL[c]).max_request)
            }),
            max_wait: std::array::from_fn(|c| profile.policy(ServiceClass::ALL[c]).max_wait_ticks),
            max_queued: std::array::from_fn(|c| profile.policy(ServiceClass::ALL[c]).max_queued),
            used: [[0; GRADE_COUNT]; SERVICE_CLASS_COUNT],
            queues: std::array::from_fn(|_| VecDeque::new()),
            ready: BTreeMap::new(),
            active: BTreeMap::new(),
            next_ticket: 1,
            bg_cursor: 0,
            last_tick: 0,
        }
    }

    fn total_used(&self, g: usize) -> u64 {
        self.used.iter().map(|u| u[g]).sum()
    }

    fn available(&self, g: usize) -> u64 {
        self.cap[g] - self.total_used(g)
    }

    fn is_valid_request(&self, c: usize, req: [u64; GRADE_COUNT]) -> bool {
        if req.iter().all(|&x| x == 0) {
            return false;
        }
        for g in 0..GRADE_COUNT {
            if req[g] == 0 {
                continue;
            }
            if self.max_req[c][g] > 0 && req[g] > self.max_req[c][g] {
                return false;
            }
            let other_floors: u64 = (0..SERVICE_CLASS_COUNT)
                .filter(|&j| j != c)
                .map(|j| self.floors[j][g])
                .sum();
            if req[g] > self.cap[g].saturating_sub(other_floors) {
                return false;
            }
        }
        true
    }

    fn can_admit(&self, c: usize, req: [u64; GRADE_COUNT]) -> bool {
        for g in 0..GRADE_COUNT {
            let avail = self.available(g);
            if req[g] > avail {
                return false;
            }
            let sibling_rem: u64 = (0..SERVICE_CLASS_COUNT)
                .filter(|&j| j != c)
                .map(|j| self.floors[j][g].saturating_sub(self.used[j][g]))
                .sum();
            if req[g].saturating_add(sibling_rem) > avail {
                return false;
            }
        }
        true
    }

    fn enqueue(&mut self, c: usize, req: [u64; GRADE_COUNT], tick: u64) -> Option<u64> {
        self.last_tick = self.last_tick.max(tick);
        if !self.is_valid_request(c, req) {
            return None;
        }
        if self.queues[c].len() >= usize::from(self.max_queued[c]) {
            return None;
        }
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.queues[c].push_back((ticket, req, self.last_tick));
        Some(ticket)
    }

    fn dispatch(&mut self, tick: u64) -> Vec<(u64, ServiceClass, DispatchReason)> {
        self.last_tick = self.last_tick.max(tick);
        let now = self.last_tick;
        let mut out = Vec::new();
        loop {
            let mut chosen: Option<(usize, DispatchReason)> = None;
            // 1. Check escalated admissible heads.
            let mut best_esc: Option<(u64, bool, usize, u64, usize, u64, u64)> = None;
            for c in 0..SERVICE_CLASS_COUNT {
                let Some(&(ticket, req, enq)) = self.queues[c].front() else {
                    continue;
                };
                if !self.can_admit(c, req) {
                    continue;
                }
                let age = now.saturating_sub(enq);
                let bound = self.max_wait[c];
                if age >= bound {
                    let overshoot = age - bound;
                    let is_fg = c == 0;
                    let rot_rank = if c == 0 {
                        0
                    } else {
                        ((c - 1) + BACKGROUND_CLASS_COUNT - self.bg_cursor) % BACKGROUND_CLASS_COUNT
                    };
                    let key = (overshoot, is_fg, usize::MAX - rot_rank, u64::MAX - ticket);
                    let better = match best_esc {
                        None => true,
                        Some((bo, bf, br, bt, _, _, _)) => key > (bo, bf, br, bt),
                    };
                    if better {
                        best_esc = Some((key.0, key.1, key.2, key.3, c, age, bound));
                    }
                }
            }
            if let Some((_, _, _, _, c, age_ticks, max_wait_ticks)) = best_esc {
                chosen = Some((
                    c,
                    DispatchReason::StarvationEscalated {
                        age_ticks,
                        max_wait_ticks,
                    },
                ));
            } else if let Some(&(_, req, _)) = self.queues[0].front()
                && self.can_admit(0, req)
            {
                chosen = Some((0, DispatchReason::ForegroundPriority));
            } else {
                for off in 0..BACKGROUND_CLASS_COUNT {
                    let slot = (self.bg_cursor + off) % BACKGROUND_CLASS_COUNT;
                    let c = slot + 1;
                    if let Some(&(_, req, _)) = self.queues[c].front()
                        && self.can_admit(c, req)
                    {
                        chosen = Some((c, DispatchReason::BackgroundRotation { slot }));
                        break;
                    }
                }
            }

            let Some((c, reason)) = chosen else {
                break;
            };
            let (ticket, req, _) = self.queues[c].pop_front().expect("head present");
            for g in 0..GRADE_COUNT {
                self.used[c][g] += req[g];
            }
            if c > 0 {
                self.bg_cursor = ((c - 1) + 1) % BACKGROUND_CLASS_COUNT;
            }
            self.ready.insert(ticket, (c, req));
            out.push((ticket, ServiceClass::ALL[c], reason));
        }
        out
    }

    fn take(&mut self, ticket: u64) -> bool {
        if let Some(entry) = self.ready.remove(&ticket) {
            self.active.insert(ticket, entry);
            true
        } else {
            false
        }
    }

    fn settle(&mut self, ticket: u64, tick: u64) -> Vec<(u64, ServiceClass, DispatchReason)> {
        self.last_tick = self.last_tick.max(tick);
        if let Some((c, req)) = self.active.remove(&ticket) {
            for g in 0..GRADE_COUNT {
                self.used[c][g] -= req[g];
            }
        }
        self.dispatch(self.last_tick)
    }

    fn cancel_waiter(&mut self, ticket: u64, tick: u64) -> bool {
        self.last_tick = self.last_tick.max(tick);
        for c in 0..SERVICE_CLASS_COUNT {
            if let Some(pos) = self.queues[c].iter().position(|(t, _, _)| *t == ticket) {
                self.queues[c].remove(pos);
                let _ = self.dispatch(self.last_tick);
                return true;
            }
        }
        if let Some((c, req)) = self.ready.remove(&ticket) {
            for g in 0..GRADE_COUNT {
                self.used[c][g] -= req[g];
            }
            let _ = self.dispatch(self.last_tick);
            return true;
        }
        false
    }

    fn assert_invariants(&self, snap: &fgit_resource::JointBudgetSnapshot) {
        assert!(snap.pool_conserved, "ObligationLedger must stay conserved");
        for g in 0..GRADE_COUNT {
            let grade = Grade::ALL[g];
            let sum_used: u64 = self.used.iter().map(|u| u[g]).sum();
            assert!(
                sum_used <= self.cap[g],
                "sum(grants) must never exceed total capacity in grade {grade}"
            );
            assert_eq!(
                snap.granted_capacity.get(grade),
                sum_used,
                "ledger granted must equal scalar oracle sum in grade {grade}"
            );
            assert_eq!(
                snap.available_capacity.get(grade),
                self.cap[g] - sum_used,
                "ledger available must equal cap - sum(grants) in grade {grade}"
            );
            // Key theorem: available capacity ALWAYS covers every class's unclaimed floor!
            let total_unclaimed_floors: u64 = (0..SERVICE_CLASS_COUNT)
                .map(|c| self.floors[c][g].saturating_sub(self.used[c][g]))
                .sum();
            assert!(
                self.available(g) >= total_unclaimed_floors,
                "unclaimed service floors violated in grade {grade}: avail={} < floors={}",
                self.available(g),
                total_unclaimed_floors
            );
        }
    }
}

fn vec_bcs(bytes: u64, cpu: u64, slots: u64) -> ResourceVector {
    ResourceVector::from_grades(&[
        (Grade::Bytes, bytes),
        (Grade::CpuMicros, cpu),
        (Grade::FailureDomainSlots, slots),
    ])
}

fn sample_profile() -> JointBudgetProfile {
    JointBudgetProfile::new(
        vec_bcs(1_000, 1_000, 10),
        ClassBudgetPolicy {
            service_floor: vec_bcs(400, 400, 4),
            max_request: vec_bcs(550, 550, 7),
            max_wait_ticks: 2,
            max_queued: 8,
        },
        ClassBudgetPolicy {
            service_floor: vec_bcs(150, 150, 1),
            max_request: vec_bcs(300, 300, 4),
            max_wait_ticks: 4,
            max_queued: 8,
        },
        ClassBudgetPolicy {
            service_floor: vec_bcs(150, 150, 1),
            max_request: vec_bcs(300, 300, 4),
            max_wait_ticks: 4,
            max_queued: 8,
        },
        ClassBudgetPolicy {
            service_floor: vec_bcs(150, 150, 1),
            max_request: vec_bcs(300, 300, 4),
            max_wait_ticks: 4,
            max_queued: 8,
        },
    )
    .expect("valid sample profile")
}

#[test]
fn impossible_profiles_and_requests_refuse_before_touching_pool() {
    let base_policy = ClassBudgetPolicy {
        service_floor: vec_bcs(100, 100, 1),
        max_request: ResourceVector::ZERO,
        max_wait_ticks: 4,
        max_queued: 4,
    };
    // 1. Zero total capacity refuses.
    assert_eq!(
        JointBudgetProfile::new(
            ResourceVector::ZERO,
            base_policy,
            base_policy,
            base_policy,
            base_policy,
        ),
        Err(JointBudgetRefusal::ZeroTotalCapacity)
    );

    // 2. Sum of floors exceeding capacity in any single grade refuses.
    assert!(matches!(
        JointBudgetProfile::new(
            vec_bcs(400, 400, 3), // slots sum is 4 > 3!
            base_policy,
            base_policy,
            base_policy,
            base_policy,
        ),
        Err(JointBudgetRefusal::FloorsExceedCapacity {
            grade: Grade::FailureDomainSlots,
            capacity: 3,
            required_floors: 4,
        })
    ));

    // 3. Zero queue capacity refuses.
    let mut zero_q = base_policy;
    zero_q.max_queued = 0;
    assert_eq!(
        JointBudgetProfile::new(
            vec_bcs(500, 500, 5),
            zero_q,
            base_policy,
            base_policy,
            base_policy,
        ),
        Err(JointBudgetRefusal::ZeroQueueCapacity {
            class: ServiceClass::Foreground,
        })
    );

    // 4. Class ceiling below floor refuses.
    let mut bad_ceil = base_policy;
    bad_ceil.max_request = vec_bcs(50, 100, 1);
    assert!(matches!(
        JointBudgetProfile::new(
            vec_bcs(500, 500, 5),
            base_policy,
            bad_ceil,
            base_policy,
            base_policy,
        ),
        Err(JointBudgetRefusal::FloorExceedsMaxRequest {
            class: ServiceClass::Repair,
            grade: Grade::Bytes,
            floor: 100,
            ceiling: 50,
        })
    ));

    // 5. Impossible single requests (zero, > class ceiling, > total - sibling floors) refuse cleanly.
    let profile = sample_profile();
    let controller =
        JointBudgetController::new(RegionId::new(10), LeakDisposition::FailFast, profile);
    assert_eq!(
        controller
            .try_admit(ServiceClass::Foreground, ResourceVector::ZERO, 1)
            .unwrap_err(),
        JointBudgetRefusal::ZeroRequest {
            class: ServiceClass::Foreground,
        }
    );
    assert!(matches!(
        controller.try_admit(ServiceClass::Repair, vec_bcs(301, 100, 1), 1),
        Err(JointBudgetRefusal::ExceedsClassRequestCeiling {
            class: ServiceClass::Repair,
            grade: Grade::Bytes,
            requested: 301,
            ceiling: 300,
        })
    ));
    // Undeclared grade (MemoryBytes capacity is 0!) must refuse as impossible!
    assert!(matches!(
        controller.enqueue(
            ServiceClass::Outbox,
            ResourceVector::single(Grade::MemoryBytes, 1),
            1,
        ),
        Err(JointBudgetRefusal::ImpossibleForProfile {
            class: ServiceClass::Outbox,
            grade: Grade::MemoryBytes,
            requested: 1,
            max_admissible: 0,
        })
    ));
    let snap = controller.snapshot(1).expect("snapshot");
    assert_eq!(snap.granted_capacity, ResourceVector::ZERO);
    assert_eq!(snap.total_queued_waiters, 0);
    assert!(snap.pool_conserved);
    assert!(controller.close(2).expect("close").is_quiescent());
}

#[test]
fn deterministic_multi_class_simulation_matches_conservative_scalar_oracle_exactly() {
    let profile = sample_profile();
    let controller =
        JointBudgetController::new(RegionId::new(42), LeakDisposition::FailFast, profile);
    controller.set_trace_limit(4096).expect("enable trace");
    let mut oracle = ScalarOracle::new(&profile);
    let mut active_permits: BTreeMap<WaiterTicket, JointBudgetPermit> = BTreeMap::new();
    let mut queued_tickets: Vec<WaiterTicket> = Vec::new();

    // Deterministic xorshift64 PRNG driving 400 mixed events across ties,
    // saturation, headroom bursts, cancellations (queued + post-dispatch!), and settlements.
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    for step in 1..=400_u64 {
        let tick = step / 2; // intentionally creates exact same-tick ties!
        let op = next_u64() % 10;
        match op {
            0..=4 => {
                // Enqueue a request for one of the 4 classes (including occasional impossible asks).
                let c_idx = (next_u64() as usize) % SERVICE_CLASS_COUNT;
                let class = ServiceClass::ALL[c_idx];
                let bytes = match next_u64() % 5 {
                    0 => 50,
                    1 => 150,
                    2 => 250,
                    3 => 300,
                    _ => 420, // hits class ceiling for background (350), legal for foreground (600)
                };
                let cpu = 50 + (next_u64() % 250);
                let slots = 1 + (next_u64() % 3);
                let req = vec_bcs(bytes, cpu, slots);

                let c_res = controller.enqueue(class, req, tick);
                let o_res = oracle.enqueue(c_idx, to_arr(req), tick);
                assert_eq!(
                    c_res.ok().map(WaiterTicket::get),
                    o_res,
                    "enqueue verdict diverged from scalar oracle at step {step}"
                );
                if let Ok(ticket) = c_res {
                    queued_tickets.push(ticket);
                }

                // Dispatch ready waiters at this tick and compare exact ordered grant list!
                let c_disp = controller.dispatch_ready(tick).expect("dispatch");
                let o_disp = oracle.dispatch(tick);
                let c_norm: Vec<(u64, ServiceClass, DispatchReason)> =
                    c_disp.iter().map(|&(t, c, r)| (t.get(), c, r)).collect();
                assert_eq!(
                    c_norm, o_disp,
                    "dispatch grant trace diverged from scalar oracle at step {step} tick {tick}"
                );

                // Leave ~25% of dispatched tickets unclaimed for 1 step to test
                // dispatch-then-cancel races without stranding grants!
                for (ticket, _, _) in c_disp {
                    if next_u64() % 4 != 0 {
                        let taken = controller.take_granted(ticket).expect("take");
                        let o_taken = oracle.take(ticket.get());
                        assert_eq!(taken.is_some(), o_taken);
                        if let Some(permit) = taken {
                            active_permits.insert(ticket, permit);
                        }
                    }
                }
            }
            5..=7 => {
                // Settle one active permit (completed, failed, or cancelled) -> triggers dispatch!
                if let Some((&ticket, _)) = active_permits.iter().next() {
                    let permit = active_permits.remove(&ticket).expect("permit");
                    let actual = permit.amount();
                    match next_u64() % 3 {
                        0 => permit.settle_completed(actual, tick),
                        1 => permit.settle_failed(ResourceVector::ZERO, tick),
                        _ => permit.settle_cancelled(ResourceVector::ZERO, tick),
                    }
                    let o_disp = oracle.settle(ticket.get(), tick);
                    // Claim any newly dispatched ready permits in both oracle & controller.
                    for (t_id, _, _) in o_disp {
                        if next_u64() % 3 != 0 {
                            let w_ticket = queued_tickets
                                .iter()
                                .copied()
                                .find(|t| t.get() == t_id)
                                .expect("dispatched ticket was previously enqueued");
                            let taken = controller.take_granted(w_ticket).expect("take");
                            assert!(taken.is_some(), "controller must match oracle ready permit");
                            assert!(oracle.take(t_id));
                            active_permits.insert(w_ticket, taken.unwrap());
                        }
                    }
                }
            }
            _ => {
                // Cancel a queued OR dispatched-but-unclaimed waiter!
                if !queued_tickets.is_empty() {
                    let idx = (next_u64() as usize) % queued_tickets.len();
                    let ticket = queued_tickets.swap_remove(idx);
                    if !active_permits.contains_key(&ticket) {
                        let c_can = controller.cancel_waiter(ticket, tick).expect("cancel");
                        let o_can = oracle.cancel_waiter(ticket.get(), tick);
                        assert_eq!(
                            c_can, o_can,
                            "cancel_waiter diverged at step {step} ticket {ticket}"
                        );
                    }
                }
            }
        }

        let snap = controller.snapshot(tick).expect("snapshot");
        oracle.assert_invariants(&snap);
    }

    // Drain every remaining active permit and verify exact quiescence with ZERO stranded grants!
    let final_tick = 500;
    while let Some((_, permit)) = active_permits.pop_first() {
        permit.settle_completed(ResourceVector::ZERO, final_tick);
    }
    let close_outcome = controller.close(final_tick).expect("close controller");
    assert!(
        close_outcome.is_quiescent(),
        "expected quiescent close with zero stranded grants, got {close_outcome:?}"
    );
    let final_snap = controller.snapshot(final_tick).expect("final snapshot");
    assert!(final_snap.closed);
    assert_eq!(final_snap.total_outstanding_permits, 0);
    assert_eq!(final_snap.total_queued_waiters, 0);
    assert_eq!(final_snap.granted_capacity, ResourceVector::ZERO);
}

#[test]
fn ties_starvation_escalation_and_background_rotation_are_deterministic() {
    // Tight capacity: 100 bytes total, floors = (40, 20, 20, 20) -> 0 shared headroom.
    // Waiters from Repair, Checkpoint, and Outbox arrive at the SAME tick while
    // capacity is saturated, then free up one slot at a time.
    let profile = JointBudgetProfile::new(
        ResourceVector::from_grades(&[(Grade::Bytes, 120), (Grade::FailureDomainSlots, 4)]),
        ClassBudgetPolicy {
            service_floor: ResourceVector::from_grades(&[
                (Grade::Bytes, 40),
                (Grade::FailureDomainSlots, 1),
            ]),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 2,
            max_queued: 8,
        },
        ClassBudgetPolicy {
            service_floor: ResourceVector::from_grades(&[
                (Grade::Bytes, 20),
                (Grade::FailureDomainSlots, 1),
            ]),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 5,
            max_queued: 8,
        },
        ClassBudgetPolicy {
            service_floor: ResourceVector::from_grades(&[
                (Grade::Bytes, 20),
                (Grade::FailureDomainSlots, 1),
            ]),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 3, // tighter age bound than Repair!
            max_queued: 8,
        },
        ClassBudgetPolicy {
            service_floor: ResourceVector::from_grades(&[
                (Grade::Bytes, 20),
                (Grade::FailureDomainSlots, 1),
            ]),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 5,
            max_queued: 8,
        },
    )
    .expect("valid profile");

    let controller =
        JointBudgetController::new(RegionId::new(7), LeakDisposition::FailFast, profile);

    // 1. Occupy all 4 slots (1 per class) plus the 20-byte shared headroom via Foreground (60B).
    let fg_hold = controller
        .try_admit(
            ServiceClass::Foreground,
            ResourceVector::from_grades(&[(Grade::Bytes, 60), (Grade::FailureDomainSlots, 1)]),
            0,
        )
        .expect("fg occupies floor + headroom");
    let rep_hold = controller
        .try_admit(
            ServiceClass::Repair,
            ResourceVector::from_grades(&[(Grade::Bytes, 20), (Grade::FailureDomainSlots, 1)]),
            0,
        )
        .expect("repair occupies floor");
    let chk_hold = controller
        .try_admit(
            ServiceClass::Checkpoint,
            ResourceVector::from_grades(&[(Grade::Bytes, 20), (Grade::FailureDomainSlots, 1)]),
            0,
        )
        .expect("checkpoint occupies floor");
    let out_hold = controller
        .try_admit(
            ServiceClass::Outbox,
            ResourceVector::from_grades(&[(Grade::Bytes, 20), (Grade::FailureDomainSlots, 1)]),
            0,
        )
        .expect("outbox occupies floor");

    // 2. While saturated, enqueue Repair, Checkpoint, and Outbox at tick 0 (exact tie!).
    let t_rep = controller
        .enqueue(
            ServiceClass::Repair,
            ResourceVector::from_grades(&[(Grade::Bytes, 20), (Grade::FailureDomainSlots, 1)]),
            0,
        )
        .expect("enqueue repair");
    let t_chk = controller
        .enqueue(
            ServiceClass::Checkpoint,
            ResourceVector::from_grades(&[(Grade::Bytes, 20), (Grade::FailureDomainSlots, 1)]),
            0,
        )
        .expect("enqueue checkpoint");
    let t_out = controller
        .enqueue(
            ServiceClass::Outbox,
            ResourceVector::from_grades(&[(Grade::Bytes, 20), (Grade::FailureDomainSlots, 1)]),
            0,
        )
        .expect("enqueue outbox");

    // Also enqueue a Foreground request at tick 2 (age = 1 at tick 3 -> NOT escalated!).
    let t_fg = controller
        .enqueue(
            ServiceClass::Foreground,
            ResourceVector::from_grades(&[(Grade::Bytes, 20), (Grade::FailureDomainSlots, 1)]),
            2,
        )
        .expect("enqueue foreground");

    // 3. At tick 3, Checkpoint reaches its age bound (`age = 3 >= max_wait_ticks = 3`)!
    // Release `chk_hold` + `fg_hold`? No — release ONLY `chk_hold` (20B, 1 slot) and `fg_hold`
    // separately: first release `rep_hold` (20B, 1 slot) so BOTH Repair (20B, age=3 < 5)
    // and Checkpoint (20B, age=3 >= 3, ESCALATED) are waiting — wait: Repair's floor is freed,
    // so only Repair can take Repair's floor, while releasing `fg_hold` (60B, 1 slot) frees the
    // 20B shared headroom? Better: release `chk_hold` AND `fg_hold` together -> check Checkpoint
    // escalates ahead of non-escalated Foreground!
    // Actually release `fg_hold` (60B, 1 slot) at tick 3:
    // After freeing `fg_hold`, available = (60B, 1 slot); unclaimed floors = Foreground(40B, 1 slot)!
    // So ONLY Foreground can use that 1 slot (protecting Foreground's floor!).
    fg_hold.settle_completed(ResourceVector::ZERO, 3);
    let fg_granted = controller
        .take_granted(t_fg)
        .expect("take fg")
        .expect("foreground floor protected: fg waiter admitted immediately when fg slot freed");
    assert_eq!(fg_granted.reason(), DispatchReason::ForegroundPriority);

    // Now free `chk_hold` at tick 4 (Checkpoint age = 4 >= 3 -> StarvationEscalated!).
    chk_hold.settle_completed(ResourceVector::ZERO, 4);
    let chk_granted = controller
        .take_granted(t_chk)
        .expect("take chk")
        .expect("checkpoint admitted");
    assert_eq!(
        chk_granted.reason(),
        DispatchReason::StarvationEscalated {
            age_ticks: 4,
            max_wait_ticks: 3,
        }
    );

    // Free `rep_hold` and `out_hold` at tick 4 (age 4 < 5 -> normal BackgroundRotation!).
    rep_hold.settle_completed(ResourceVector::ZERO, 4);
    let rep_granted = controller
        .take_granted(t_rep)
        .expect("take rep")
        .expect("repair admitted");
    assert_eq!(
        rep_granted.reason(),
        DispatchReason::BackgroundRotation { slot: 0 }
    );
    out_hold.settle_completed(ResourceVector::ZERO, 4);
    let out_granted = controller
        .take_granted(t_out)
        .expect("take out")
        .expect("outbox admitted");
    assert_eq!(
        out_granted.reason(),
        DispatchReason::BackgroundRotation { slot: 2 }
    );

    let snap = controller.snapshot(4).expect("snap");
    assert_eq!(snap.class(ServiceClass::Checkpoint).total_escalations, 1);
    assert_eq!(snap.class(ServiceClass::Foreground).total_admitted, 2);

    fg_granted.settle_completed(ResourceVector::ZERO, 5);
    chk_granted.settle_completed(ResourceVector::ZERO, 5);
    rep_granted.settle_completed(ResourceVector::ZERO, 5);
    out_granted.settle_completed(ResourceVector::ZERO, 5);
    assert!(controller.close(6).expect("close").is_quiescent());
}

#[test]
fn foreground_floor_protects_foreground_under_sustained_background_flood() {
    // 10 slots total: Foreground floor = 4, Repair = 2, Checkpoint = 2, Outbox = 1, headroom = 1.
    let profile = JointBudgetProfile::new(
        vec_bcs(1_000, 1_000, 10),
        ClassBudgetPolicy {
            service_floor: vec_bcs(400, 400, 4),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 1,
            max_queued: 16,
        },
        ClassBudgetPolicy {
            service_floor: vec_bcs(200, 200, 2),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 4,
            max_queued: 16,
        },
        ClassBudgetPolicy {
            service_floor: vec_bcs(200, 200, 2),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 4,
            max_queued: 16,
        },
        ClassBudgetPolicy {
            service_floor: vec_bcs(100, 100, 1),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 4,
            max_queued: 16,
        },
    )
    .expect("valid profile");

    let controller =
        JointBudgetController::new(RegionId::new(99), LeakDisposition::FailFast, profile);

    // Flood Repair until it saturates its floor (2) + shared headroom (1) = 3 permits.
    let mut bg_permits = Vec::new();
    for i in 0..3 {
        bg_permits.push(
            controller
                .try_admit(ServiceClass::Repair, vec_bcs(100, 100, 1), i)
                .expect("repair uses floor + headroom"),
        );
    }
    // 4th Repair attempt MUST be refused with FloorProtected (cannot touch Foreground/Checkpoint/Outbox floors!).
    assert!(matches!(
        controller.try_admit(ServiceClass::Repair, vec_bcs(100, 100, 1), 3),
        Err(JointBudgetRefusal::FloorProtected {
            class: ServiceClass::Repair,
            ..
        })
    ));

    // Even under maximum Repair saturation, Checkpoint, Outbox, AND all 4 Foreground
    // requests STILL succeed immediately at wait_ticks == 0!
    let chk1 = controller
        .try_admit(ServiceClass::Checkpoint, vec_bcs(100, 100, 1), 3)
        .expect("checkpoint floor unaffected by repair flood");
    let chk2 = controller
        .try_admit(ServiceClass::Checkpoint, vec_bcs(100, 100, 1), 3)
        .expect("checkpoint second floor slot");
    let out1 = controller
        .try_admit(ServiceClass::Outbox, vec_bcs(100, 100, 1), 3)
        .expect("outbox floor unaffected by repair flood");
    let mut fg_permits = Vec::new();
    for _ in 0..4 {
        fg_permits.push(
            controller
                .try_admit(ServiceClass::Foreground, vec_bcs(100, 100, 1), 3)
                .expect("foreground floor 100% protected"),
        );
    }
    // Now 10/10 slots are held: next Foreground attempt fails with CapacityExhausted (typed!).
    assert!(matches!(
        controller.try_admit(ServiceClass::Foreground, vec_bcs(100, 100, 1), 3),
        Err(JointBudgetRefusal::CapacityExhausted {
            class: ServiceClass::Foreground,
            ..
        })
    ));

    let snap = controller.snapshot(3).expect("snap");
    assert!(snap.pool_conserved);
    assert_eq!(snap.total_outstanding_permits, 10);
    assert_eq!(snap.available_capacity, ResourceVector::ZERO);
    assert_eq!(
        snap.class(ServiceClass::Foreground).max_observed_wait_ticks,
        0
    );
    assert_eq!(snap.class(ServiceClass::Repair).total_refused, 1);

    for p in bg_permits.into_iter().chain(fg_permits) {
        p.settle_completed(vec_bcs(100, 100, 1), 4);
    }
    chk1.settle_completed(vec_bcs(100, 100, 1), 4);
    chk2.settle_completed(vec_bcs(100, 100, 1), 4);
    out1.settle_completed(vec_bcs(100, 100, 1), 4);
    assert!(controller.close(5).expect("close").is_quiescent());
}

#[test]
fn dropping_unsettled_permit_records_typed_leak_and_blocks_quiescence() {
    let profile = sample_profile();
    let controller = JointBudgetController::new(
        RegionId::new(123),
        LeakDisposition::RecordAndContinue,
        profile,
    );
    let leaked = controller
        .try_admit(ServiceClass::Outbox, vec_bcs(100, 100, 1), 1)
        .expect("admit outbox");
    drop(leaked);

    let snap = controller.snapshot(2).expect("snap");
    assert!(snap.pool_conserved, "leak still reclaims budget in ledger");
    assert_eq!(snap.class(ServiceClass::Outbox).unsettled_drops, 1);
    assert_eq!(snap.class(ServiceClass::Outbox).active_permits, 0);

    let outcome = controller.close(3).expect("close");
    assert!(
        matches!(outcome, RegionCloseOutcome::ContainmentFailure(_)),
        "dropped permit must leave a typed containment failure on region close"
    );
}

#[test]
fn try_admit_or_enqueue_and_timeout_waiter_distinguish_refusal_from_cancel() {
    let profile = sample_profile();
    let controller =
        JointBudgetController::new(RegionId::new(124), LeakDisposition::FailFast, profile);

    // Saturate Repair's floor + headroom (3 slots out of 10; Foreground=4, Checkpoint=2, Outbox=1 floors).
    let mut held = Vec::new();
    for _ in 0..3 {
        let p = controller
            .try_admit_or_enqueue(ServiceClass::Repair, vec_bcs(100, 100, 1), 1)
            .expect("admit")
            .expect("immediate repair permit");
        held.push(p);
    }

    // 4th Repair request queues atomically with ZERO spurious refusal increment!
    let queued_t1 = controller
        .try_admit_or_enqueue(ServiceClass::Repair, vec_bcs(100, 100, 1), 1)
        .expect("enqueue")
        .expect_err("must queue cleanly rather than refuse");
    assert_eq!(
        controller
            .snapshot(1)
            .expect("snap")
            .class(ServiceClass::Repair)
            .total_refused,
        0,
        "queueing under load must not bump total_refused"
    );

    // Expiring queued_t1 via timeout_waiter records a REFUSAL (FloorProtected), NOT a cancel!
    let expired = controller
        .timeout_waiter(queued_t1, 10)
        .expect("timeout_waiter");
    assert!(matches!(
        expired,
        Err(JointBudgetRefusal::FloorProtected {
            class: ServiceClass::Repair,
            ..
        })
    ));
    let snap = controller.snapshot(10).expect("snap");
    assert_eq!(snap.class(ServiceClass::Repair).total_refused, 1);
    assert_eq!(snap.class(ServiceClass::Repair).total_cancelled_waiters, 0);
    assert_eq!(snap.total_queued_waiters, 0);

    // Enqueue another waiter, release 1 held permit, and prove timeout_waiter
    // claims the freshly ready permit rather than wasting it!
    let queued_t2 = controller
        .try_admit_or_enqueue(ServiceClass::Repair, vec_bcs(100, 100, 1), 11)
        .expect("enqueue t2")
        .expect_err("must queue t2");
    held.pop()
        .expect("held")
        .settle_completed(vec_bcs(100, 100, 1), 12);
    let rescued = controller
        .timeout_waiter(queued_t2, 12)
        .expect("timeout_waiter")
        .expect("freshly dispatched permit must be returned rather than refused");
    rescued.settle_completed(vec_bcs(100, 100, 1), 13);
    for p in held {
        p.settle_completed(vec_bcs(100, 100, 1), 13);
    }
    let final_snap = controller.snapshot(13).expect("snap");
    assert!(final_snap.pool_conserved);
    assert_eq!(final_snap.total_outstanding_permits, 0);
    assert_eq!(final_snap.class(ServiceClass::Repair).total_refused, 1);
    assert!(controller.close(14).expect("close").is_quiescent());
}
