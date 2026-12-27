//! Joint multi-controller resource budgeting, service floors, and debt tracking
//! (Plan A4, O2, O5; `frankengit-6cyf`).
//!
//! Foreground service, repair, checkpoint, and durable outbox drain share ONE
//! finite [`ObligationLedger`]. Each [`ServiceClass`] declares a multi-grade
//! `service_floor`, an optional per-request ceiling, a deterministic starvation
//! age bound (`max_wait_ticks`), and a bounded queue cap (`max_queued`).
//!
//! # Mathematical invariants
//!
//! Let $C$ be `total_capacity`, $F_k$ be class $k$'s declared `service_floor`
//! with $\sum_k F_k \le C$ pointwise across every [`Grade`], $U_k$ be class
//! $k$'s currently outstanding grants, and $A = C - \sum_k U_k$ be available
//! capacity in the shared [`ObligationLedger`].
//!
//! A request $q$ for class $k$ is admissible if and only if
//!
//! $$q + \sum_{j \ne k} \max(0, F_j - U_j) \le A$$
//!
//! pointwise in every grade. By induction on every grant and settlement:
//!
//! 1. **Conservation:** $A + \sum_k U_k = C$ always holds inside the shared
//!    [`ObligationLedger`].
//! 2. **Service-floor guarantee:** In every reachable state,
//!    $A \ge \sum_j \max(0, F_j - U_j)$, so every class $m$ can always claim up
//!    to its full remaining floor $F_m - U_m$ regardless of what the other
//!    three classes hold.
//! 3. **Work-conserving burst:** Any class may burst into idle shared headroom
//!    $H = C - \sum_j F_j \ge 0$ without ever crossing another class's floor.
//! 4. **Zero-clock determinism:** The core scheduler never observes wall-clock
//!    time; callers pass monotonic logical ticks so unit tests compare exact
//!    grant traces against an independent conservative scalar oracle.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use crate::algebra::{BudgetGrant, Grade, ResourceError, ResourceVector};
use crate::custody::{LeakDisposition, ObligationLedger, RegionCloseOutcome};
use crate::ids::RegionId;

/// Number of closed service classes governed by [`JointBudgetController`].
pub const SERVICE_CLASS_COUNT: usize = 4;

/// Number of background controller classes competing beside foreground work.
pub const BACKGROUND_CLASS_COUNT: usize = 3;

/// Closed set of service classes sharing one finite repository budget (Plan A4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceClass {
    /// Latency-sensitive user/agent repository operations (ref admissions, verified reads).
    Foreground = 0,
    /// Authority-governed scrub and RaptorQ placement repair.
    Repair = 1,
    /// Authority-bound outcome and full-closure repository checkpoints.
    Checkpoint = 2,
    /// Durable canonical forge outbox delivery and dispatch.
    Outbox = 3,
}

impl ServiceClass {
    /// Every service class in canonical declaration order.
    pub const ALL: [Self; SERVICE_CLASS_COUNT] = [
        Self::Foreground,
        Self::Repair,
        Self::Checkpoint,
        Self::Outbox,
    ];

    /// Background controller classes rotated fairly when non-escalated.
    pub const BACKGROUND: [Self; BACKGROUND_CLASS_COUNT] =
        [Self::Repair, Self::Checkpoint, Self::Outbox];

    const fn _every_class_is_listed(value: Self) {
        match value {
            Self::Foreground | Self::Repair | Self::Checkpoint | Self::Outbox => (),
        }
    }

    /// Stable array index matching declaration order.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Background rotation slot (`0..3`), or `None` for [`Self::Foreground`].
    #[must_use]
    pub const fn background_slot(self) -> Option<usize> {
        match self {
            Self::Foreground => None,
            Self::Repair => Some(0),
            Self::Checkpoint => Some(1),
            Self::Outbox => Some(2),
        }
    }

    /// Stable lowercase class name used in diagnostics and receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Foreground => "foreground",
            Self::Repair => "repair",
            Self::Checkpoint => "checkpoint",
            Self::Outbox => "outbox",
        }
    }

    /// Parses a canonical lowercase class name.
    #[must_use]
    pub fn from_str_name(name: &str) -> Option<Self> {
        match name {
            "foreground" => Some(Self::Foreground),
            "repair" => Some(Self::Repair),
            "checkpoint" => Some(Self::Checkpoint),
            "outbox" => Some(Self::Outbox),
            _ => None,
        }
    }
}

impl fmt::Display for ServiceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Monotonic ticket identifying one queued or admitted joint-budget request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WaiterTicket(u64);

impl WaiterTicket {
    /// Raw monotonic ticket ordinal (starts at 1).
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for WaiterTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ticket#{}", self.0)
    }
}

/// Declared floor, per-request ceiling, starvation age bound, and queue bound
/// for one [`ServiceClass`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassBudgetPolicy {
    /// Guaranteed resource floor protected from every other class.
    pub service_floor: ResourceVector,
    /// Optional per-request ceiling (`0` in a grade means bounded only by
    /// profile admissibility `total_capacity - sum(other_floors)`).
    pub max_request: ResourceVector,
    /// Logical tick age at which a waiting request enters deterministic
    /// starvation escalation.
    pub max_wait_ticks: u64,
    /// Hard upper bound on queued waiters for this class (bounds queue memory).
    pub max_queued: u16,
}

/// Validated joint budget profile shared by all four service classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JointBudgetProfile {
    total_capacity: ResourceVector,
    classes: [ClassBudgetPolicy; SERVICE_CLASS_COUNT],
}

impl JointBudgetProfile {
    /// Validates and constructs a joint budget profile, refusing impossible
    /// capacities, overflowing floor sums, floors exceeding total capacity,
    /// zero queue bounds, or unservable per-class ceilings before any work.
    pub fn new(
        total_capacity: ResourceVector,
        foreground: ClassBudgetPolicy,
        repair: ClassBudgetPolicy,
        checkpoint: ClassBudgetPolicy,
        outbox: ClassBudgetPolicy,
    ) -> Result<Self, JointBudgetRefusal> {
        if total_capacity == ResourceVector::ZERO {
            return Err(JointBudgetRefusal::ZeroTotalCapacity);
        }
        let classes = [foreground, repair, checkpoint, outbox];

        let mut floor_sum = ResourceVector::ZERO;
        for policy in &classes {
            floor_sum = floor_sum.combine(&policy.service_floor).map_err(|err| {
                let grade = resource_error_grade(err);
                JointBudgetRefusal::CapacityOverflow { grade }
            })?;
        }
        if let Some(ResourceError::Conservation {
            grade,
            available,
            requested,
        }) = total_capacity.first_deficit(&floor_sum)
        {
            return Err(JointBudgetRefusal::FloorsExceedCapacity {
                grade,
                capacity: available,
                required_floors: requested,
            });
        }

        for class in ServiceClass::ALL {
            let policy = classes[class.index()];
            if policy.max_queued == 0 {
                return Err(JointBudgetRefusal::ZeroQueueCapacity { class });
            }
            let other_floors = other_floors_sum(&classes, class)?;
            for grade in Grade::ALL {
                let cap = total_capacity.get(grade);
                let other = other_floors.get(grade);
                let max_admissible = cap.saturating_sub(other);
                let ceiling = policy.max_request.get(grade);
                if ceiling > 0 {
                    let floor = policy.service_floor.get(grade);
                    if ceiling < floor {
                        return Err(JointBudgetRefusal::FloorExceedsMaxRequest {
                            class,
                            grade,
                            floor,
                            ceiling,
                        });
                    }
                    if ceiling > max_admissible {
                        return Err(JointBudgetRefusal::ImpossibleClassCeiling {
                            class,
                            grade,
                            ceiling,
                            max_admissible,
                        });
                    }
                }
            }
        }

        Ok(Self {
            total_capacity,
            classes,
        })
    }

    /// Default single-node profile with explicit floors across `Bytes`,
    /// `Objects`, `CpuMicros`, and `FailureDomainSlots`, leaving shared burst
    /// headroom while ensuring foreground work and every background controller
    /// hold non-zero protected capacity.
    #[must_use]
    pub fn default_node_profile() -> Self {
        let total_capacity = ResourceVector::from_grades(&[
            (Grade::Bytes, 256 * 1024 * 1024),
            (Grade::Objects, 262_144),
            (Grade::CpuMicros, 4_000_000_000),
            (Grade::FailureDomainSlots, 32),
        ]);
        let foreground = ClassBudgetPolicy {
            service_floor: ResourceVector::from_grades(&[
                (Grade::Bytes, 128 * 1024 * 1024),
                (Grade::Objects, 131_072),
                (Grade::CpuMicros, 2_000_000_000),
                (Grade::FailureDomainSlots, 16),
            ]),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 4,
            max_queued: 256,
        };
        let repair = ClassBudgetPolicy {
            service_floor: ResourceVector::from_grades(&[
                (Grade::Bytes, 32 * 1024 * 1024),
                (Grade::Objects, 32_768),
                (Grade::CpuMicros, 500_000_000),
                (Grade::FailureDomainSlots, 4),
            ]),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 16,
            max_queued: 64,
        };
        let checkpoint = ClassBudgetPolicy {
            service_floor: ResourceVector::from_grades(&[
                (Grade::Bytes, 32 * 1024 * 1024),
                (Grade::Objects, 32_768),
                (Grade::CpuMicros, 500_000_000),
                (Grade::FailureDomainSlots, 4),
            ]),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 16,
            max_queued: 64,
        };
        let outbox = ClassBudgetPolicy {
            service_floor: ResourceVector::from_grades(&[
                (Grade::Bytes, 32 * 1024 * 1024),
                (Grade::Objects, 32_768),
                (Grade::CpuMicros, 500_000_000),
                (Grade::FailureDomainSlots, 4),
            ]),
            max_request: ResourceVector::ZERO,
            max_wait_ticks: 16,
            max_queued: 128,
        };
        Self::new(total_capacity, foreground, repair, checkpoint, outbox)
            .expect("default joint budget profile satisfies floor conservation")
    }

    /// Total finite capacity across all classes.
    #[must_use]
    pub const fn total_capacity(&self) -> ResourceVector {
        self.total_capacity
    }

    /// Declared policy for one [`ServiceClass`].
    #[must_use]
    pub const fn policy(&self, class: ServiceClass) -> ClassBudgetPolicy {
        self.classes[class.index()]
    }

    /// Shared burst headroom above the sum of all four service floors.
    #[must_use]
    pub fn shared_headroom(&self) -> ResourceVector {
        let mut pairs = Vec::with_capacity(Grade::ALL.len());
        for grade in Grade::ALL {
            let floor_sum: u64 = self
                .classes
                .iter()
                .map(|c| c.service_floor.get(grade))
                .sum();
            let headroom = self.total_capacity.get(grade).saturating_sub(floor_sum);
            if headroom > 0 {
                pairs.push((grade, headroom));
            }
        }
        ResourceVector::from_grades(&pairs)
    }

    /// Validates whether `requested` can ever be admitted for `class` under
    /// this profile, refusing zero or structurally impossible vectors before
    /// touching the pool or waiter queues.
    pub fn validate_request(
        &self,
        class: ServiceClass,
        requested: ResourceVector,
    ) -> Result<(), JointBudgetRefusal> {
        if requested == ResourceVector::ZERO {
            return Err(JointBudgetRefusal::ZeroRequest { class });
        }
        let policy = self.policy(class);
        let other_floors = other_floors_sum(&self.classes, class)?;
        for grade in Grade::ALL {
            let ask = requested.get(grade);
            if ask == 0 {
                continue;
            }
            let ceiling = policy.max_request.get(grade);
            if ceiling > 0 && ask > ceiling {
                return Err(JointBudgetRefusal::ExceedsClassRequestCeiling {
                    class,
                    grade,
                    requested: ask,
                    ceiling,
                });
            }
            let cap = self.total_capacity.get(grade);
            let max_admissible = cap.saturating_sub(other_floors.get(grade));
            if ask > max_admissible {
                return Err(JointBudgetRefusal::ImpossibleForProfile {
                    class,
                    grade,
                    requested: ask,
                    max_admissible,
                });
            }
        }
        Ok(())
    }
}

/// Typed refusal emitted before work when a profile, request, queue, floor,
/// or capacity bound cannot be satisfied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JointBudgetRefusal {
    /// Profile declared zero total capacity in every grade.
    ZeroTotalCapacity,
    /// A request carried zero across every resource grade.
    ZeroRequest { class: ServiceClass },
    /// A class declared zero queue capacity.
    ZeroQueueCapacity { class: ServiceClass },
    /// Summing floor or reservation vectors overflowed `u64` in `grade`.
    CapacityOverflow { grade: Grade },
    /// Sum of declared service floors exceeded total capacity in `grade`.
    FloorsExceedCapacity {
        grade: Grade,
        capacity: u64,
        required_floors: u64,
    },
    /// A class's declared `max_request` ceiling was smaller than its own floor.
    FloorExceedsMaxRequest {
        class: ServiceClass,
        grade: Grade,
        floor: u64,
        ceiling: u64,
    },
    /// A class's declared `max_request` could never fit alongside sibling floors.
    ImpossibleClassCeiling {
        class: ServiceClass,
        grade: Grade,
        ceiling: u64,
        max_admissible: u64,
    },
    /// Single request exceeded its class's declared per-request ceiling.
    ExceedsClassRequestCeiling {
        class: ServiceClass,
        grade: Grade,
        requested: u64,
        ceiling: u64,
    },
    /// Single request can never fit without crossing sibling service floors.
    ImpossibleForProfile {
        class: ServiceClass,
        grade: Grade,
        requested: u64,
        max_admissible: u64,
    },
    /// Class waiter queue reached its declared bounded capacity.
    QueueFull {
        class: ServiceClass,
        queued: u16,
        max_queued: u16,
    },
    /// Capacity exists in the pool, but granting would cross sibling floors.
    FloorProtected {
        class: ServiceClass,
        grade: Grade,
        available: u64,
        required_with_other_floors: u64,
    },
    /// Available capacity in the shared pool is currently below `requested`.
    CapacityExhausted {
        class: ServiceClass,
        grade: Grade,
        available: u64,
        requested: u64,
    },
    /// A background class already uses its service floor and foreground work is under pressure.
    /// More would be a burst into shared headroom, where foreground work comes first.
    BurstDeferred { class: ServiceClass },
    /// The request itself would fit, but an earlier one of the same class still waits and goes first.
    BehindEarlierRequest { class: ServiceClass },
    /// Caller cancelled while waiting for or draining this permit.
    Cancelled { class: ServiceClass },
    /// Controller has already closed for shutdown.
    Closed,
    /// Internal synchronization lock was poisoned.
    LedgerPoisoned,
    /// Underlying resource-algebra refusal from [`ObligationLedger`].
    Resource(ResourceError),
}

impl JointBudgetRefusal {
    /// True when the refusal is a transient overload/contention condition that
    /// may succeed after in-flight permits settle, rather than a permanent
    /// structural error.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::QueueFull { .. }
                | Self::FloorProtected { .. }
                | Self::CapacityExhausted { .. }
                | Self::BurstDeferred { .. }
                | Self::BehindEarlierRequest { .. }
        )
    }
}

impl fmt::Display for JointBudgetRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ZeroTotalCapacity => f.write_str("joint budget total capacity cannot be zero"),
            Self::ZeroRequest { class } => {
                write!(f, "joint budget request for {class} cannot be zero")
            }
            Self::ZeroQueueCapacity { class } => {
                write!(f, "joint budget queue capacity for {class} cannot be zero")
            }
            Self::CapacityOverflow { grade } => {
                write!(f, "joint budget overflowed grade {grade}")
            }
            Self::FloorsExceedCapacity {
                grade,
                capacity,
                required_floors,
            } => write!(
                f,
                "joint budget floors ({required_floors}) exceed total capacity ({capacity}) in grade {grade}"
            ),
            Self::FloorExceedsMaxRequest {
                class,
                grade,
                floor,
                ceiling,
            } => write!(
                f,
                "{class} floor ({floor}) exceeds max_request ({ceiling}) in grade {grade}"
            ),
            Self::ImpossibleClassCeiling {
                class,
                grade,
                ceiling,
                max_admissible,
            } => write!(
                f,
                "{class} max_request ({ceiling}) exceeds admissible capacity ({max_admissible}) in grade {grade}"
            ),
            Self::ExceedsClassRequestCeiling {
                class,
                grade,
                requested,
                ceiling,
            } => write!(
                f,
                "{class} request ({requested}) exceeds class ceiling ({ceiling}) in grade {grade}"
            ),
            Self::ImpossibleForProfile {
                class,
                grade,
                requested,
                max_admissible,
            } => write!(
                f,
                "{class} request ({requested}) exceeds profile admissible capacity ({max_admissible}) in grade {grade}"
            ),
            Self::QueueFull {
                class,
                queued,
                max_queued,
            } => write!(f, "{class} joint budget queue full ({queued}/{max_queued})"),
            Self::FloorProtected {
                class,
                grade,
                available,
                required_with_other_floors,
            } => write!(
                f,
                "{class} request deferred: grade {grade} available={available} cannot cover request+sibling floors={required_with_other_floors}"
            ),
            Self::CapacityExhausted {
                class,
                grade,
                available,
                requested,
            } => write!(
                f,
                "{class} capacity exhausted in grade {grade}: available={available}, requested={requested}"
            ),
            Self::BurstDeferred { class } => write!(
                f,
                "{class} request deferred: {class} already uses its guaranteed share, and foreground work is under pressure"
            ),
            Self::BehindEarlierRequest { class } => write!(
                f,
                "{class} request deferred: an earlier {class} request is waiting and goes first"
            ),
            Self::Cancelled { class } => write!(f, "{class} joint budget wait cancelled"),
            Self::Closed => f.write_str(
                "joint budget controller is closed (if maintenance/joint-budget.v1 is corrupt or unreadable, run `fg doctor <storage-root> <tenant-id-hex> <repository-id-hex> --repair-joint-budget`)",
            ),
            Self::LedgerPoisoned => f.write_str("joint budget controller lock poisoned"),
            Self::Resource(err) => write!(f, "joint budget resource error: {err}"),
        }
    }
}

impl std::error::Error for JointBudgetRefusal {}

/// Why one request was selected for admission at its dispatch tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchReason {
    /// Admitted immediately without waiting because capacity and sibling floors allowed it.
    Immediate,
    /// Selected ahead of non-escalated background waiters to protect foreground service.
    ForegroundPriority,
    /// Selected by deterministic round-robin rotation across background controllers.
    BackgroundRotation { slot: usize },
    /// Selected ahead of non-escalated waiters because queue age reached `max_wait_ticks`.
    StarvationEscalated { age_ticks: u64, max_wait_ticks: u64 },
}

/// Terminal disposition recorded when an active permit settles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermitSettlement {
    /// Work finished cleanly; actual consumed resources recorded in diagnostics.
    Completed,
    /// Work failed with a typed error; concurrency grant returned cleanly.
    Failed,
    /// Work cancelled and drained cleanly; concurrency grant returned cleanly.
    Cancelled,
}

/// Deterministic trace event recorded when tracing is enabled for oracle checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantTraceEvent {
    Admitted {
        ticket: WaiterTicket,
        class: ServiceClass,
        tick: u64,
        wait_ticks: u64,
        reason: DispatchReason,
    },
    Queued {
        ticket: WaiterTicket,
        class: ServiceClass,
        tick: u64,
    },
    Settled {
        ticket: WaiterTicket,
        class: ServiceClass,
        tick: u64,
        outcome: PermitSettlement,
    },
    WaiterCancelled {
        ticket: WaiterTicket,
        class: ServiceClass,
        tick: u64,
        was_dispatched: bool,
    },
    Refused {
        class: ServiceClass,
        tick: u64,
        reason: JointBudgetRefusal,
    },
}

/// Per-class observability snapshot (Plan O2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassDiagnostics {
    pub class: ServiceClass,
    pub service_floor: ResourceVector,
    pub max_wait_ticks: u64,
    pub max_queued: u16,
    pub outstanding_grants: ResourceVector,
    pub active_permits: u32,
    pub queued_waiters: u32,
    pub ready_unclaimed_permits: u32,
    pub oldest_waiter_age_ticks: u64,
    pub max_observed_wait_ticks: u64,
    pub total_admitted: u64,
    pub total_completed: u64,
    pub total_failed: u64,
    pub total_cancelled_waiters: u64,
    pub total_cancelled_in_flight: u64,
    pub total_refused: u64,
    pub total_escalations: u64,
    pub unsettled_drops: u64,
    pub total_consumed: ResourceVector,
}

/// Complete point-in-time diagnostics snapshot across all four service classes
/// and the underlying shared [`ObligationLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JointBudgetSnapshot {
    pub current_tick: u64,
    pub total_capacity: ResourceVector,
    pub available_capacity: ResourceVector,
    pub granted_capacity: ResourceVector,
    pub pool_conserved: bool,
    pub total_outstanding_permits: u32,
    pub total_queued_waiters: u32,
    pub closed: bool,
    pub classes: [ClassDiagnostics; SERVICE_CLASS_COUNT],
}

impl JointBudgetSnapshot {
    /// Returns diagnostics for one [`ServiceClass`].
    #[must_use]
    pub const fn class(&self, class: ServiceClass) -> ClassDiagnostics {
        self.classes[class.index()]
    }

    /// Returns the maximum oldest waiter age across all four classes.
    #[must_use]
    pub fn max_oldest_waiter_age_ticks(&self) -> u64 {
        self.classes
            .iter()
            .map(|c| c.oldest_waiter_age_ticks)
            .max()
            .unwrap_or(0)
    }

    /// Returns the peak observed admission wait across all four classes.
    #[must_use]
    pub fn max_observed_wait_ticks(&self) -> u64 {
        self.classes
            .iter()
            .map(|c| c.max_observed_wait_ticks)
            .max()
            .unwrap_or(0)
    }

    /// Returns total unsettled drops observed across all four service classes.
    #[must_use]
    pub fn total_unsettled_drops(&self) -> u64 {
        self.classes
            .iter()
            .map(|c| c.unsettled_drops)
            .fold(0_u64, u64::saturating_add)
    }
}

#[derive(Clone, Copy, Debug)]
struct QueuedWaiter {
    ticket: WaiterTicket,
    requested: ResourceVector,
    enqueued_tick: u64,
}

struct DispatchedPermit {
    class: ServiceClass,
    requested: ResourceVector,
    enqueued_tick: u64,
    admitted_tick: u64,
    reason: DispatchReason,
    grant: BudgetGrant,
}

#[derive(Default)]
struct ClassCounters {
    in_flight: ResourceVector,
    active_permits: u32,
    max_observed_wait_ticks: u64,
    total_admitted: u64,
    total_completed: u64,
    total_failed: u64,
    total_cancelled_waiters: u64,
    total_cancelled_in_flight: u64,
    total_refused: u64,
    total_escalations: u64,
    unsettled_drops: u64,
    total_consumed: ResourceVector,
}

struct SchedulerState {
    profile: JointBudgetProfile,
    ledger: Option<ObligationLedger>,
    next_ticket: u64,
    bg_cursor: usize,
    last_tick: u64,
    closed: bool,
    counters: [ClassCounters; SERVICE_CLASS_COUNT],
    queues: [VecDeque<QueuedWaiter>; SERVICE_CLASS_COUNT],
    ready: BTreeMap<WaiterTicket, DispatchedPermit>,
    trace_limit: usize,
    trace: Vec<GrantTraceEvent>,
}

impl SchedulerState {
    fn record_trace(&mut self, event: GrantTraceEvent) {
        if self.trace_limit > 0 && self.trace.len() < self.trace_limit {
            self.trace.push(event);
        }
    }

    const fn note_tick(&mut self, now_tick: u64) -> u64 {
        if now_tick > self.last_tick {
            self.last_tick = now_tick;
        }
        self.last_tick
    }

    const fn next_ticket(&mut self) -> WaiterTicket {
        let id = self.next_ticket;
        self.next_ticket = self.next_ticket.saturating_add(1);
        WaiterTicket(id)
    }

    fn available(&self) -> Result<ResourceVector, JointBudgetRefusal> {
        let ledger = self.ledger.as_ref().ok_or(JointBudgetRefusal::Closed)?;
        Ok(ledger.snapshot().available())
    }

    /// Computes $\sum_{j \ne \text{class}} \max(0, F_j - U_j)$ pointwise across
    /// every [`Grade`].
    fn sibling_unclaimed_floors(
        &self,
        class: ServiceClass,
    ) -> Result<ResourceVector, JointBudgetRefusal> {
        let mut pairs = Vec::with_capacity(Grade::ALL.len());
        for grade in Grade::ALL {
            let mut sum = 0_u64;
            for other in ServiceClass::ALL {
                if other == class {
                    continue;
                }
                let floor = self.profile.policy(other).service_floor.get(grade);
                let used = self.counters[other.index()].in_flight.get(grade);
                let remaining = floor.saturating_sub(used);
                sum = sum
                    .checked_add(remaining)
                    .ok_or(JointBudgetRefusal::CapacityOverflow { grade })?;
            }
            if sum > 0 {
                pairs.push((grade, sum));
            }
        }
        Ok(ResourceVector::from_grades(&pairs))
    }

    fn check_admissible(
        &self,
        class: ServiceClass,
        requested: ResourceVector,
    ) -> Result<(), JointBudgetRefusal> {
        let available = self.available()?;
        // First report direct pool exhaustion so callers distinguish true
        // global exhaustion from sibling-floor protection.
        if let Some(ResourceError::Conservation {
            grade,
            available: avail,
            requested: ask,
        }) = available.first_deficit(&requested)
        {
            return Err(JointBudgetRefusal::CapacityExhausted {
                class,
                grade,
                available: avail,
                requested: ask,
            });
        }
        let sibling_floors = self.sibling_unclaimed_floors(class)?;
        let required_with_floors = requested.combine(&sibling_floors).map_err(|err| {
            JointBudgetRefusal::CapacityOverflow {
                grade: resource_error_grade(err),
            }
        })?;
        if let Some(ResourceError::Conservation {
            grade,
            available: avail,
            requested: required_with_other_floors,
        }) = available.first_deficit(&required_with_floors)
        {
            return Err(JointBudgetRefusal::FloorProtected {
                class,
                grade,
                available: avail,
                required_with_other_floors,
            });
        }
        Ok(())
    }

    fn admit_grant_locked(
        &mut self,
        ticket: WaiterTicket,
        class: ServiceClass,
        requested: ResourceVector,
        enqueued_tick: u64,
        admitted_tick: u64,
        reason: DispatchReason,
    ) -> Result<BudgetGrant, JointBudgetRefusal> {
        let ledger = self.ledger.as_ref().ok_or(JointBudgetRefusal::Closed)?;
        let grant = ledger
            .grant(requested)
            .map_err(JointBudgetRefusal::Resource)?;
        let counter = &mut self.counters[class.index()];
        counter.in_flight = counter.in_flight.combine(&requested).map_err(|err| {
            JointBudgetRefusal::CapacityOverflow {
                grade: resource_error_grade(err),
            }
        })?;
        counter.active_permits = counter.active_permits.saturating_add(1);
        counter.total_admitted = counter.total_admitted.saturating_add(1);
        let wait_ticks = admitted_tick.saturating_sub(enqueued_tick);
        counter.max_observed_wait_ticks = counter.max_observed_wait_ticks.max(wait_ticks);
        if matches!(reason, DispatchReason::StarvationEscalated { .. }) {
            counter.total_escalations = counter.total_escalations.saturating_add(1);
        }
        self.record_trace(GrantTraceEvent::Admitted {
            ticket,
            class,
            tick: admitted_tick,
            wait_ticks,
            reason,
        });
        Ok(grant)
    }

    fn subtract_in_flight(&mut self, class: ServiceClass, amount: ResourceVector) {
        let counter = &mut self.counters[class.index()];
        let (_, remainder) = counter
            .in_flight
            .split(&amount)
            .unwrap_or((ResourceVector::ZERO, ResourceVector::ZERO));
        counter.in_flight = remainder;
        counter.active_permits = counter.active_permits.saturating_sub(1);
    }

    const fn rotation_rank(&self, class: ServiceClass) -> usize {
        match class.background_slot() {
            None => 0,
            Some(slot) => (slot + BACKGROUND_CLASS_COUNT - self.bg_cursor) % BACKGROUND_CLASS_COUNT,
        }
    }

    fn pick_next_admissible(&self, now_tick: u64) -> Option<(ServiceClass, DispatchReason)> {
        let mut best_escalated: Option<(u64, bool, usize, u64, ServiceClass, u64, u64)> = None;
        for class in ServiceClass::ALL {
            let Some(head) = self.queues[class.index()].front() else {
                continue;
            };
            if self.check_admissible(class, head.requested).is_err() {
                continue;
            }
            let age = now_tick.saturating_sub(head.enqueued_tick);
            let bound = self.profile.policy(class).max_wait_ticks;
            if age >= bound {
                let overshoot = age.saturating_sub(bound);
                let is_fg = class == ServiceClass::Foreground;
                let rot_rank = self.rotation_rank(class);
                let candidate_key = (
                    overshoot,
                    is_fg,
                    usize::MAX - rot_rank,
                    u64::MAX - head.ticket.get(),
                );
                let replace = match best_escalated {
                    None => true,
                    Some((bo, bf, br, bt, _, _, _)) => candidate_key > (bo, bf, br, bt),
                };
                if replace {
                    best_escalated = Some((
                        candidate_key.0,
                        candidate_key.1,
                        candidate_key.2,
                        candidate_key.3,
                        class,
                        age,
                        bound,
                    ));
                }
            }
        }
        if let Some((_, _, _, _, class, age_ticks, max_wait_ticks)) = best_escalated {
            return Some((
                class,
                DispatchReason::StarvationEscalated {
                    age_ticks,
                    max_wait_ticks,
                },
            ));
        }

        // Non-escalated: Foreground always wins when its head is admissible.
        if let Some(fg_head) = self.queues[ServiceClass::Foreground.index()].front()
            && self
                .check_admissible(ServiceClass::Foreground, fg_head.requested)
                .is_ok()
        {
            return Some((ServiceClass::Foreground, DispatchReason::ForegroundPriority));
        }

        // Otherwise rotate fairly across background controllers starting at `bg_cursor`.
        for offset in 0..BACKGROUND_CLASS_COUNT {
            let slot = (self.bg_cursor + offset) % BACKGROUND_CLASS_COUNT;
            let class = ServiceClass::BACKGROUND[slot];
            let Some(head) = self.queues[class.index()].front() else {
                continue;
            };
            if self.check_admissible(class, head.requested).is_ok() {
                return Some((class, DispatchReason::BackgroundRotation { slot }));
            }
        }
        None
    }

    fn dispatch_ready_locked(
        &mut self,
        now_tick: u64,
    ) -> Vec<(WaiterTicket, ServiceClass, DispatchReason)> {
        if self.closed {
            return Vec::new();
        }
        let now_tick = self.note_tick(now_tick);
        let mut dispatched = Vec::new();
        while let Some((class, reason)) = self.pick_next_admissible(now_tick) {
            let Some(waiter) = self.queues[class.index()].pop_front() else {
                break;
            };
            match self.admit_grant_locked(
                waiter.ticket,
                class,
                waiter.requested,
                waiter.enqueued_tick,
                now_tick,
                reason,
            ) {
                Ok(grant) => {
                    if let Some(slot) = class.background_slot() {
                        self.bg_cursor = (slot + 1) % BACKGROUND_CLASS_COUNT;
                    }
                    self.ready.insert(
                        waiter.ticket,
                        DispatchedPermit {
                            class,
                            requested: waiter.requested,
                            enqueued_tick: waiter.enqueued_tick,
                            admitted_tick: now_tick,
                            reason,
                            grant,
                        },
                    );
                    dispatched.push((waiter.ticket, class, reason));
                }
                Err(_) => {
                    // Should be unreachable because `pick_next_admissible` checked
                    // admissibility under the same lock, but restore FIFO order fail-closed.
                    self.queues[class.index()].push_front(waiter);
                    break;
                }
            }
        }
        dispatched
    }

    fn settle_locked(
        &mut self,
        ticket: WaiterTicket,
        class: ServiceClass,
        requested: ResourceVector,
        actual_consumed: ResourceVector,
        outcome: PermitSettlement,
        now_tick: u64,
        grant: BudgetGrant,
    ) {
        let now_tick = self.note_tick(now_tick);
        let _released = grant.release();
        self.subtract_in_flight(class, requested);
        let counter = &mut self.counters[class.index()];
        match outcome {
            PermitSettlement::Completed => {
                counter.total_completed = counter.total_completed.saturating_add(1);
                counter.total_consumed =
                    saturating_combine(counter.total_consumed, actual_consumed);
            }
            PermitSettlement::Failed => {
                counter.total_failed = counter.total_failed.saturating_add(1);
                counter.total_consumed =
                    saturating_combine(counter.total_consumed, actual_consumed);
            }
            PermitSettlement::Cancelled => {
                counter.total_cancelled_in_flight =
                    counter.total_cancelled_in_flight.saturating_add(1);
                counter.total_consumed =
                    saturating_combine(counter.total_consumed, actual_consumed);
            }
        }
        self.record_trace(GrantTraceEvent::Settled {
            ticket,
            class,
            tick: now_tick,
            outcome,
        });
        let _ = self.dispatch_ready_locked(now_tick);
    }

    fn snapshot_locked(&self, now_tick: u64) -> JointBudgetSnapshot {
        let now_tick = now_tick.max(self.last_tick);
        let (available_capacity, granted_capacity, pool_conserved) = match self.ledger.as_ref() {
            Some(ledger) => {
                let snap = ledger.snapshot();
                (snap.available(), snap.granted(), snap.is_conserved())
            }
            None => (ResourceVector::ZERO, ResourceVector::ZERO, true),
        };
        let mut total_outstanding_permits = 0_u32;
        let mut total_queued_waiters = 0_u32;
        let classes = std::array::from_fn(|idx| {
            let class = ServiceClass::ALL[idx];
            let policy = self.profile.policy(class);
            let counter = &self.counters[idx];
            let queue = &self.queues[idx];
            let oldest_waiter_age_ticks = queue
                .front()
                .map_or(0, |head| now_tick.saturating_sub(head.enqueued_tick));
            let ready_unclaimed_permits = u32::try_from(
                self.ready
                    .values()
                    .filter(|entry| entry.class == class)
                    .count(),
            )
            .unwrap_or(u32::MAX);
            let queued_waiters = u32::try_from(queue.len()).unwrap_or(u32::MAX);
            total_outstanding_permits =
                total_outstanding_permits.saturating_add(counter.active_permits);
            total_queued_waiters = total_queued_waiters.saturating_add(queued_waiters);
            ClassDiagnostics {
                class,
                service_floor: policy.service_floor,
                max_wait_ticks: policy.max_wait_ticks,
                max_queued: policy.max_queued,
                outstanding_grants: counter.in_flight,
                active_permits: counter.active_permits,
                queued_waiters,
                ready_unclaimed_permits,
                oldest_waiter_age_ticks,
                max_observed_wait_ticks: counter
                    .max_observed_wait_ticks
                    .max(oldest_waiter_age_ticks),
                total_admitted: counter.total_admitted,
                total_completed: counter.total_completed,
                total_failed: counter.total_failed,
                total_cancelled_waiters: counter.total_cancelled_waiters,
                total_cancelled_in_flight: counter.total_cancelled_in_flight,
                total_refused: counter.total_refused,
                total_escalations: counter.total_escalations,
                unsettled_drops: counter.unsettled_drops,
                total_consumed: counter.total_consumed,
            }
        });
        JointBudgetSnapshot {
            current_tick: now_tick,
            total_capacity: self.profile.total_capacity,
            available_capacity,
            granted_capacity,
            pool_conserved,
            total_outstanding_permits,
            total_queued_waiters,
            closed: self.closed,
            classes,
        }
    }
}

/// Thread-safe joint service-floor and debt controller backed by ONE shared
/// [`ObligationLedger`].
#[derive(Clone)]
pub struct JointBudgetController {
    inner: Arc<Mutex<SchedulerState>>,
}

impl fmt::Debug for JointBudgetController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner.lock() {
            Ok(state) => f
                .debug_struct("JointBudgetController")
                .field("total_capacity", &state.profile.total_capacity)
                .field("closed", &state.closed)
                .field("ready_unclaimed", &state.ready.len())
                .finish(),
            Err(_) => f.write_str("JointBudgetController(<poisoned>)"),
        }
    }
}

impl JointBudgetController {
    /// Creates a joint controller owning one conserved [`ObligationLedger`].
    #[must_use]
    pub fn new(
        region: RegionId,
        disposition: LeakDisposition,
        profile: JointBudgetProfile,
    ) -> Self {
        let ledger = ObligationLedger::root(region, disposition, profile.total_capacity);
        Self {
            inner: Arc::new(Mutex::new(SchedulerState {
                profile,
                ledger: Some(ledger),
                next_ticket: 1,
                bg_cursor: 0,
                last_tick: 0,
                closed: false,
                counters: std::array::from_fn(|_| ClassCounters::default()),
                queues: std::array::from_fn(|_| VecDeque::new()),
                ready: BTreeMap::new(),
                trace_limit: 0,
                trace: Vec::new(),
            })),
        }
    }

    /// Enables bounded deterministic trace recording (for oracle verification
    /// and diagnostics audits). Zero disables tracing.
    pub fn set_trace_limit(&self, limit: usize) -> Result<(), JointBudgetRefusal> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        state.trace_limit = limit;
        if state.trace.len() > limit {
            state.trace.truncate(limit);
        }
        Ok(())
    }

    /// Returns a copy of all recorded [`GrantTraceEvent`]s.
    pub fn trace_events(&self) -> Result<Vec<GrantTraceEvent>, JointBudgetRefusal> {
        let state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        Ok(state.trace.clone())
    }

    /// Returns the validated [`JointBudgetProfile`].
    pub fn profile(&self) -> Result<JointBudgetProfile, JointBudgetRefusal> {
        let state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        Ok(state.profile)
    }

    /// Attempts immediate non-blocking admission for `class`.
    ///
    /// Preserves intra-class FIFO order: if `class` already has queued waiters,
    /// an immediate call will not jump ahead of them and returns
    /// [`JointBudgetRefusal::FloorProtected`] or [`JointBudgetRefusal::CapacityExhausted`].
    pub fn try_admit(
        &self,
        class: ServiceClass,
        requested: ResourceVector,
        now_tick: u64,
    ) -> Result<JointBudgetPermit, JointBudgetRefusal> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        let now_tick = state.note_tick(now_tick);
        if state.closed {
            return Err(JointBudgetRefusal::Closed);
        }
        if let Err(err) = state.profile.validate_request(class, requested) {
            state.counters[class.index()].total_refused = state.counters[class.index()]
                .total_refused
                .saturating_add(1);
            state.record_trace(GrantTraceEvent::Refused {
                class,
                tick: now_tick,
                reason: err,
            });
            return Err(err);
        }
        // Drain any already-admissible queued waiters (including escalated
        // waiters and earlier same-class waiters) before evaluating an
        // immediate arrival so new arrivals never leapfrog runnable debt.
        let _ = state.dispatch_ready_locked(now_tick);
        if !state.queues[class.index()].is_empty() {
            let err = state
                .check_admissible(class, requested)
                .err()
                .unwrap_or_else(|| {
                    let g = first_nonzero_grade(requested);
                    JointBudgetRefusal::FloorProtected {
                        class,
                        grade: g,
                        available: state.available().map_or(0, |a| a.get(g)),
                        required_with_other_floors: requested.get(g),
                    }
                });
            state.counters[class.index()].total_refused = state.counters[class.index()]
                .total_refused
                .saturating_add(1);
            state.record_trace(GrantTraceEvent::Refused {
                class,
                tick: now_tick,
                reason: err,
            });
            return Err(err);
        }
        if let Err(err) = state.check_admissible(class, requested) {
            state.counters[class.index()].total_refused = state.counters[class.index()]
                .total_refused
                .saturating_add(1);
            state.record_trace(GrantTraceEvent::Refused {
                class,
                tick: now_tick,
                reason: err,
            });
            return Err(err);
        }
        let ticket = state.next_ticket();
        let grant = state.admit_grant_locked(
            ticket,
            class,
            requested,
            now_tick,
            now_tick,
            DispatchReason::Immediate,
        )?;
        Ok(JointBudgetPermit {
            controller: Arc::clone(&self.inner),
            ticket,
            class,
            requested,
            enqueued_tick: now_tick,
            admitted_tick: now_tick,
            reason: DispatchReason::Immediate,
            grant: Some(grant),
        })
    }

    /// Enqueues a request into `class`'s bounded FIFO waiter lane, refusing
    /// impossible vectors and full queues before inserting anything.
    pub fn enqueue(
        &self,
        class: ServiceClass,
        requested: ResourceVector,
        now_tick: u64,
    ) -> Result<WaiterTicket, JointBudgetRefusal> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        let now_tick = state.note_tick(now_tick);
        if state.closed {
            return Err(JointBudgetRefusal::Closed);
        }
        if let Err(err) = state.profile.validate_request(class, requested) {
            state.counters[class.index()].total_refused = state.counters[class.index()]
                .total_refused
                .saturating_add(1);
            state.record_trace(GrantTraceEvent::Refused {
                class,
                tick: now_tick,
                reason: err,
            });
            return Err(err);
        }
        let max_queued = state.profile.policy(class).max_queued;
        let queued = state.queues[class.index()].len();
        if queued >= usize::from(max_queued) {
            let err = JointBudgetRefusal::QueueFull {
                class,
                queued: u16::try_from(queued).unwrap_or(u16::MAX),
                max_queued,
            };
            state.counters[class.index()].total_refused = state.counters[class.index()]
                .total_refused
                .saturating_add(1);
            state.record_trace(GrantTraceEvent::Refused {
                class,
                tick: now_tick,
                reason: err,
            });
            return Err(err);
        }
        let ticket = state.next_ticket();
        state.queues[class.index()].push_back(QueuedWaiter {
            ticket,
            requested,
            enqueued_tick: now_tick,
        });
        state.record_trace(GrantTraceEvent::Queued {
            ticket,
            class,
            tick: now_tick,
        });
        Ok(ticket)
    }

    /// Atomically admits `requested` for `class` immediately when no earlier
    /// same-class waiter exists and capacity/floors admit it, OR enqueues the
    /// waiter without recording a spurious refusal counter increment.
    ///
    /// Returns `Ok(Ok(permit))` on immediate admission, `Ok(Err(ticket))` when
    /// queued, or `Err(refusal)` for structural/closed/`QueueFull` refusals.
    pub fn try_admit_or_enqueue(
        &self,
        class: ServiceClass,
        requested: ResourceVector,
        now_tick: u64,
    ) -> Result<Result<JointBudgetPermit, WaiterTicket>, JointBudgetRefusal> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        let now_tick = state.note_tick(now_tick);
        if state.closed {
            return Err(JointBudgetRefusal::Closed);
        }
        if let Err(err) = state.profile.validate_request(class, requested) {
            state.counters[class.index()].total_refused = state.counters[class.index()]
                .total_refused
                .saturating_add(1);
            state.record_trace(GrantTraceEvent::Refused {
                class,
                tick: now_tick,
                reason: err,
            });
            return Err(err);
        }
        let _ = state.dispatch_ready_locked(now_tick);
        if state.queues[class.index()].is_empty()
            && state.check_admissible(class, requested).is_ok()
        {
            let ticket = state.next_ticket();
            let grant = state.admit_grant_locked(
                ticket,
                class,
                requested,
                now_tick,
                now_tick,
                DispatchReason::Immediate,
            )?;
            return Ok(Ok(JointBudgetPermit {
                controller: Arc::clone(&self.inner),
                ticket,
                class,
                requested,
                enqueued_tick: now_tick,
                admitted_tick: now_tick,
                reason: DispatchReason::Immediate,
                grant: Some(grant),
            }));
        }
        let max_queued = state.profile.policy(class).max_queued;
        let queued = state.queues[class.index()].len();
        if queued >= usize::from(max_queued) {
            let err = JointBudgetRefusal::QueueFull {
                class,
                queued: u16::try_from(queued).unwrap_or(u16::MAX),
                max_queued,
            };
            state.counters[class.index()].total_refused = state.counters[class.index()]
                .total_refused
                .saturating_add(1);
            state.record_trace(GrantTraceEvent::Refused {
                class,
                tick: now_tick,
                reason: err,
            });
            return Err(err);
        }
        let ticket = state.next_ticket();
        state.queues[class.index()].push_back(QueuedWaiter {
            ticket,
            requested,
            enqueued_tick: now_tick,
        });
        state.record_trace(GrantTraceEvent::Queued {
            ticket,
            class,
            tick: now_tick,
        });
        Ok(Err(ticket))
    }

    /// Expires a queued waiter that reached its bounded wait horizon under
    /// sustained overload, recording an exact refusal (NOT a caller cancellation).
    ///
    /// If the waiter became admissible right as the deadline fired, returns
    /// `Ok(Ok(permit))` so no freshly dispatched grant is wasted.
    pub fn timeout_waiter(
        &self,
        ticket: WaiterTicket,
        now_tick: u64,
    ) -> Result<Result<JointBudgetPermit, JointBudgetRefusal>, JointBudgetRefusal> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        let now_tick = state.note_tick(now_tick);
        if !state.closed {
            let _ = state.dispatch_ready_locked(now_tick);
        }
        if let Some(entry) = state.ready.remove(&ticket) {
            return Ok(Ok(JointBudgetPermit {
                controller: Arc::clone(&self.inner),
                ticket,
                class: entry.class,
                requested: entry.requested,
                enqueued_tick: entry.enqueued_tick,
                admitted_tick: entry.admitted_tick,
                reason: entry.reason,
                grant: Some(entry.grant),
            }));
        }
        for class in ServiceClass::ALL {
            if let Some(pos) = state.queues[class.index()]
                .iter()
                .position(|w| w.ticket == ticket)
            {
                let waiter = state.queues[class.index()]
                    .remove(pos)
                    .expect("waiter position verified");
                let reason = match state.check_admissible(class, waiter.requested) {
                    Err(err) => err,
                    Ok(()) => {
                        let grade = first_nonzero_grade(waiter.requested);
                        let available = state
                            .ledger
                            .as_ref()
                            .map_or(0, |l| l.snapshot().available().get(grade));
                        JointBudgetRefusal::CapacityExhausted {
                            class,
                            grade,
                            available,
                            requested: waiter.requested.get(grade),
                        }
                    }
                };
                state.counters[class.index()].total_refused = state.counters[class.index()]
                    .total_refused
                    .saturating_add(1);
                state.record_trace(GrantTraceEvent::Refused {
                    class,
                    tick: now_tick,
                    reason,
                });
                return Ok(Err(reason));
            }
        }
        Ok(Err(JointBudgetRefusal::Closed))
    }

    /// Deterministically dispatches all currently admissible queued waiters in
    /// exact priority, escalation, and background rotation order.
    pub fn dispatch_ready(
        &self,
        now_tick: u64,
    ) -> Result<Vec<(WaiterTicket, ServiceClass, DispatchReason)>, JointBudgetRefusal> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        if state.closed {
            return Err(JointBudgetRefusal::Closed);
        }
        Ok(state.dispatch_ready_locked(now_tick))
    }

    /// Claims a previously dispatched [`JointBudgetPermit`] for `ticket`.
    pub fn take_granted(
        &self,
        ticket: WaiterTicket,
    ) -> Result<Option<JointBudgetPermit>, JointBudgetRefusal> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        Ok(state.ready.remove(&ticket).map(|entry| JointBudgetPermit {
            controller: Arc::clone(&self.inner),
            ticket,
            class: entry.class,
            requested: entry.requested,
            enqueued_tick: entry.enqueued_tick,
            admitted_tick: entry.admitted_tick,
            reason: entry.reason,
            grant: Some(entry.grant),
        }))
    }

    /// Cancels a queued OR already-dispatched-but-unclaimed waiter cleanly,
    /// releasing any unclaimed grant immediately and waking the next waiter so
    /// no grant can ever strand on a dispatch/cancel race.
    pub fn cancel_waiter(
        &self,
        ticket: WaiterTicket,
        now_tick: u64,
    ) -> Result<bool, JointBudgetRefusal> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        let now_tick = state.note_tick(now_tick);
        for class in ServiceClass::ALL {
            if let Some(pos) = state.queues[class.index()]
                .iter()
                .position(|w| w.ticket == ticket)
            {
                state.queues[class.index()].remove(pos);
                state.counters[class.index()].total_cancelled_waiters = state.counters
                    [class.index()]
                .total_cancelled_waiters
                .saturating_add(1);
                state.record_trace(GrantTraceEvent::WaiterCancelled {
                    ticket,
                    class,
                    tick: now_tick,
                    was_dispatched: false,
                });
                let _ = state.dispatch_ready_locked(now_tick);
                return Ok(true);
            }
        }
        if let Some(entry) = state.ready.remove(&ticket) {
            let _released = entry.grant.release();
            state.subtract_in_flight(entry.class, entry.requested);
            state.counters[entry.class.index()].total_cancelled_waiters = state.counters
                [entry.class.index()]
            .total_cancelled_waiters
            .saturating_add(1);
            state.record_trace(GrantTraceEvent::WaiterCancelled {
                ticket,
                class: entry.class,
                tick: now_tick,
                was_dispatched: true,
            });
            let _ = state.dispatch_ready_locked(now_tick);
            return Ok(true);
        }
        Ok(false)
    }

    /// Captures a consistent point-in-time O2 diagnostics snapshot across all
    /// four classes and the shared [`ObligationLedger`].
    pub fn snapshot(&self, now_tick: u64) -> Result<JointBudgetSnapshot, JointBudgetRefusal> {
        let state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        Ok(state.snapshot_locked(now_tick))
    }

    /// Drains queued/unclaimed waiters and closes the underlying
    /// [`ObligationLedger`], returning [`RegionCloseOutcome::Quiescent`] iff
    /// zero active permits or leaks remain.
    pub fn close(&self, now_tick: u64) -> Result<RegionCloseOutcome, JointBudgetRefusal> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| JointBudgetRefusal::LedgerPoisoned)?;
        let now_tick = state.note_tick(now_tick);
        if state.closed {
            return Err(JointBudgetRefusal::Closed);
        }
        state.closed = true;

        // Cancel remaining queued waiters cleanly before closing the ledger.
        for class in ServiceClass::ALL {
            while let Some(waiter) = state.queues[class.index()].pop_front() {
                state.counters[class.index()].total_cancelled_waiters = state.counters
                    [class.index()]
                .total_cancelled_waiters
                .saturating_add(1);
                state.record_trace(GrantTraceEvent::WaiterCancelled {
                    ticket: waiter.ticket,
                    class,
                    tick: now_tick,
                    was_dispatched: false,
                });
            }
        }
        // Release any dispatched-but-unclaimed ready permits cleanly.
        let ready = std::mem::take(&mut state.ready);
        for (ticket, entry) in ready {
            let _released = entry.grant.release();
            state.subtract_in_flight(entry.class, entry.requested);
            state.counters[entry.class.index()].total_cancelled_waiters = state.counters
                [entry.class.index()]
            .total_cancelled_waiters
            .saturating_add(1);
            state.record_trace(GrantTraceEvent::WaiterCancelled {
                ticket,
                class: entry.class,
                tick: now_tick,
                was_dispatched: true,
            });
        }
        let ledger = state.ledger.take().ok_or(JointBudgetRefusal::Closed)?;
        Ok(ledger.close())
    }
}

/// Owned, conserved permit for one admitted operation under [`JointBudgetController`].
///
/// Must be settled exactly once via [`Self::settle_completed`],
/// [`Self::settle_failed`], or [`Self::settle_cancelled`]. Dropping an
/// unsettled permit decrements controller in-flight counters while letting the
/// inner [`BudgetGrant`] record a typed [`crate::LeakRecord`] on the ledger.
#[must_use = "joint budget permits must be settled once via settle_completed, settle_failed, or settle_cancelled"]
pub struct JointBudgetPermit {
    controller: Arc<Mutex<SchedulerState>>,
    ticket: WaiterTicket,
    class: ServiceClass,
    requested: ResourceVector,
    enqueued_tick: u64,
    admitted_tick: u64,
    reason: DispatchReason,
    grant: Option<BudgetGrant>,
}

impl fmt::Debug for JointBudgetPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JointBudgetPermit")
            .field("ticket", &self.ticket)
            .field("class", &self.class)
            .field("requested", &self.requested)
            .field("enqueued_tick", &self.enqueued_tick)
            .field("admitted_tick", &self.admitted_tick)
            .field("reason", &self.reason)
            .field("settled", &self.grant.is_none())
            .finish_non_exhaustive()
    }
}

impl JointBudgetPermit {
    /// Monotonic ticket assigned to this admitted permit.
    #[must_use]
    pub const fn ticket(&self) -> WaiterTicket {
        self.ticket
    }

    /// Service class owning this permit.
    #[must_use]
    pub const fn class(&self) -> ServiceClass {
        self.class
    }

    /// Exact conserved resource amount reserved by this permit.
    #[must_use]
    pub const fn amount(&self) -> ResourceVector {
        self.requested
    }

    /// Tick when this request entered the controller.
    #[must_use]
    pub const fn enqueued_tick(&self) -> u64 {
        self.enqueued_tick
    }

    /// Tick when this permit was granted.
    #[must_use]
    pub const fn admitted_tick(&self) -> u64 {
        self.admitted_tick
    }

    /// Why this permit was selected.
    #[must_use]
    pub const fn reason(&self) -> DispatchReason {
        self.reason
    }

    /// Settles the permit as completed, returning its concurrency grant once
    /// and recording `actual_consumed` in per-class diagnostics.
    pub fn settle_completed(mut self, actual_consumed: ResourceVector, now_tick: u64) {
        if let Some(grant) = self.grant.take()
            && let Ok(mut state) = self.controller.lock()
        {
            state.settle_locked(
                self.ticket,
                self.class,
                self.requested,
                actual_consumed,
                PermitSettlement::Completed,
                now_tick,
                grant,
            );
        }
    }

    /// Settles the permit after a typed operation failure, returning its
    /// concurrency grant once.
    pub fn settle_failed(mut self, actual_consumed: ResourceVector, now_tick: u64) {
        if let Some(grant) = self.grant.take()
            && let Ok(mut state) = self.controller.lock()
        {
            state.settle_locked(
                self.ticket,
                self.class,
                self.requested,
                actual_consumed,
                PermitSettlement::Failed,
                now_tick,
                grant,
            );
        }
    }

    /// Settles the permit after cooperative cancellation and drain, returning
    /// its concurrency grant once.
    pub fn settle_cancelled(mut self, actual_consumed: ResourceVector, now_tick: u64) {
        if let Some(grant) = self.grant.take()
            && let Ok(mut state) = self.controller.lock()
        {
            state.settle_locked(
                self.ticket,
                self.class,
                self.requested,
                actual_consumed,
                PermitSettlement::Cancelled,
                now_tick,
                grant,
            );
        }
    }
}

impl Drop for JointBudgetPermit {
    fn drop(&mut self) {
        if let Some(grant) = self.grant.take() {
            // Decrement scheduler in-flight bookkeeping so invariants stay true,
            // then explicitly drop `grant` WITHOUT calling `release()` so the
            // underlying ObligationLedger records a typed LeakRecord (never silent).
            if let Ok(mut state) = self.controller.lock() {
                state.subtract_in_flight(self.class, self.requested);
                state.counters[self.class.index()].unsettled_drops = state.counters
                    [self.class.index()]
                .unsettled_drops
                .saturating_add(1);
            }
            drop(grant);
        }
    }
}

fn other_floors_sum(
    classes: &[ClassBudgetPolicy; SERVICE_CLASS_COUNT],
    exclude: ServiceClass,
) -> Result<ResourceVector, JointBudgetRefusal> {
    let mut sum = ResourceVector::ZERO;
    for other in ServiceClass::ALL {
        if other == exclude {
            continue;
        }
        sum = sum
            .combine(&classes[other.index()].service_floor)
            .map_err(|err| JointBudgetRefusal::CapacityOverflow {
                grade: resource_error_grade(err),
            })?;
    }
    Ok(sum)
}

fn first_nonzero_grade(v: ResourceVector) -> Grade {
    for grade in Grade::ALL {
        if v.get(grade) > 0 {
            return grade;
        }
    }
    Grade::Bytes
}

const fn resource_error_grade(err: ResourceError) -> Grade {
    match err {
        ResourceError::Conservation { grade, .. } | ResourceError::Overflow { grade, .. } => grade,
    }
}

fn saturating_combine(a: ResourceVector, b: ResourceVector) -> ResourceVector {
    let mut pairs = Vec::with_capacity(Grade::ALL.len());
    for grade in Grade::ALL {
        let sum = a.get(grade).saturating_add(b.get(grade));
        if sum > 0 {
            pairs.push((grade, sum));
        }
    }
    ResourceVector::from_grades(&pairs)
}
