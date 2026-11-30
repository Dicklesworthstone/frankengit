//! Proof-carrying effect lifecycle for current descendant-head revocations.
//!
//! [`crate::descendant_revocation`] proves that a canonical revocation
//! generation is selected by a current authority head which descends from an
//! Intent Run's exact historical basis.  This module keeps that proof attached
//! after the read.  It deliberately exposes no `into_inner` conversion:
//!
//! ```text
//! current-head revocation receipt
//!     -> request authorization
//!     -> live grant
//!     -> outbox reservation
//!     -> fresh dispatch authorization
//!     -> reconciliation or escalation
//!     -> terminal settlement
//! ```
//!
//! The broker owns the complete [`crate::IntentRun`] beside the ordinary
//! revocation-checked broker.  That ownership is load-bearing: an
//! ancestry-bound authorization must be evaluated against the exact run the
//! budget and journal serve, not against a run a caller resupplies after the
//! broker opens.
//!
//! Cleanup operations remain available without a fresh authorization because
//! they reduce outstanding responsibility.  Every pre-terminal refusal either
//! retains the live typed obligation or states that the resource transition
//! already settled and only the journal mirror failed.

use core::fmt;

use fgit_resource::{
    DownstreamChannel, ReconcilePlan, RegionCloseOutcome, RegionId, ReleaseReceipt, ResourceVector,
    SettledObligation, TerminalFailureReason,
    kinds::{DispatchAbortReason, DownstreamAck, OutboxDispatch, OutboxEffectPermit},
};
use fgit_types::PrincipalId;

use crate::{
    AgentInstanceId, AuthorizedOutboxDispatchRefused, AuthorizedOutboxReservationRefused,
    Capability, CapabilityEffectAuthorization, CapabilityEffectAuthorizationRefusal,
    CurrentAuthorityCapabilityEffectAuthorization, CurrentAuthorityCapabilityRevocationReceipt,
    EffectGrant, EffectId, EffectJournalEntry, EffectRecord, EffectRequest, IntentRun,
    IntentRunCommitment, LogicalTime, RevocationAuthorizedDeferredOutboxEffect,
    RevocationAuthorizedEffectGrant, RevocationAuthorizedEscalatedOutboxEffect,
    RevocationAuthorizedEscalationResolutionRefused, RevocationAuthorizedExternalEffectOutcome,
    RevocationAuthorizedOutboxEffect, RevocationAuthorizedReconciliationRefused,
    RevocationAuthorizedSettledOutboxEffect, RevocationCheckedEffectBroker,
    RevocationCheckedEffectRefusal, RunId, VerifiedCapabilityChain,
};

/// Why a current-authority high-value request could not become a live grant.
#[derive(Debug)]
pub enum CurrentAuthorityRevocationCheckedEffectRefusal {
    /// The ancestry-bound revocation receipt refused the exact request.
    Authorization(CapabilityEffectAuthorizationRefusal),
    /// The ordinary checked broker refused after the same authorization check.
    Broker(RevocationCheckedEffectRefusal),
}

impl fmt::Display for CurrentAuthorityRevocationCheckedEffectRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authorization(source) => {
                write!(
                    formatter,
                    "current-authority effect authorization refused: {source}"
                )
            }
            Self::Broker(source) => {
                write!(
                    formatter,
                    "current-authority effect broker refused: {source}"
                )
            }
        }
    }
}

impl core::error::Error for CurrentAuthorityRevocationCheckedEffectRefusal {}

impl From<CapabilityEffectAuthorizationRefusal> for CurrentAuthorityRevocationCheckedEffectRefusal {
    fn from(value: CapabilityEffectAuthorizationRefusal) -> Self {
        Self::Authorization(value)
    }
}

impl From<RevocationCheckedEffectRefusal> for CurrentAuthorityRevocationCheckedEffectRefusal {
    fn from(value: RevocationCheckedEffectRefusal) -> Self {
        Self::Broker(value)
    }
}

/// Production-facing broker whose high-value path retains exact current-head
/// ancestry evidence through the complete external-effect lifecycle.
#[derive(Debug)]
pub struct CurrentAuthorityRevocationCheckedEffectBroker {
    pub(crate) run: IntentRun,
    run_commitment: IntentRunCommitment,
    pub(crate) inner: RevocationCheckedEffectBroker,
    authorizations: Vec<CurrentAuthorityCapabilityEffectAuthorization>,
    pub(crate) dispatch_authorizations: Vec<CurrentAuthorityCapabilityEffectAuthorization>,
}

impl CurrentAuthorityRevocationCheckedEffectBroker {
    /// Opens the checked facade with a fresh, exact-run durable responsibility log.
    /// Recovery is read-only and cannot reopen an issuing broker.
    pub fn open_with_journal(
        run: IntentRun,
        region: RegionId,
        agent_instance_id: AgentInstanceId,
        sink: Box<dyn crate::effect_journal::EffectJournalSink>,
    ) -> Result<Self, RevocationCheckedEffectRefusal> {
        let run_commitment = run.commitment()?;
        let inner = RevocationCheckedEffectBroker::open_with_journal(
            run.clone(),
            region,
            agent_instance_id,
            sink,
        )?;
        Ok(Self {
            run,
            run_commitment,
            inner,
            authorizations: Vec::new(),
            dispatch_authorizations: Vec::new(),
        })
    }

    /// Exact acknowledged tail; ambiguity refuses instead of exposing an old prefix.
    pub fn durable_position(
        &self,
    ) -> Result<Option<crate::effect_journal::EffectJournalPosition>, crate::EffectJournalRefusal>
    {
        self.inner.durable_position()
    }

    /// Opens one broker over an exact complete Intent Run.
    ///
    /// The run is retained beside the ordinary checked broker so every later
    /// ancestry-bound authorization uses the same machine-enforced scope,
    /// expiry, authority receipt, and budget identity that admission and the
    /// journal use.
    pub fn open(
        run: IntentRun,
        region: RegionId,
        agent_instance_id: AgentInstanceId,
    ) -> Result<Self, RevocationCheckedEffectRefusal> {
        let run_commitment = run.commitment()?;
        let inner = RevocationCheckedEffectBroker::open(run.clone(), region, agent_instance_id)?;
        Ok(Self {
            run,
            run_commitment,
            inner,
            authorizations: Vec::new(),
            dispatch_authorizations: Vec::new(),
        })
    }

    /// Reserves a durable candidate-only native workspace attempt.
    ///
    /// This typed path cannot prepare publication, execute a process, or
    /// perform any operation behind the high-value revocation gate.
    pub fn reserve_workspace_effect(
        &mut self,
        capability: &Capability,
        now: LogicalTime,
        request: crate::workspace_effect::WorkspaceEffectRequest,
    ) -> Result<
        crate::workspace_effect::ReservedWorkspaceEffect,
        crate::workspace_effect::WorkspaceEffectRefusal,
    > {
        self.inner
            .reserve_workspace_effect(capability, now, request)
    }

    /// Requests an operation outside the revocation-gated set.
    pub fn request_low_risk(
        &mut self,
        capability: &Capability,
        now: LogicalTime,
        request: &EffectRequest,
    ) -> Result<EffectGrant, RevocationCheckedEffectRefusal> {
        self.inner.request_low_risk(capability, now, request)
    }

    /// Requests one high-value effect while retaining current-head ancestry
    /// evidence in the returned grant and append-only evidence ledger.
    ///
    /// The outer authorization runs first, so a stale or newly revoked
    /// capability cannot move broker budget.  The ordinary broker is then
    /// called with the exact inner receipt and reaches the same pure
    /// [`crate::CapabilityEffectAuthorization`] decision core.  The
    /// ancestry-bound proof is appended only after that broker accepts.
    pub fn request_high_value(
        &mut self,
        chain: &VerifiedCapabilityChain,
        revocations: &CurrentAuthorityCapabilityRevocationReceipt,
        now: LogicalTime,
        request: &EffectRequest,
    ) -> Result<
        CurrentAuthorityRevocationAuthorizedEffectGrant,
        CurrentAuthorityRevocationCheckedEffectRefusal,
    > {
        let authorization = CurrentAuthorityCapabilityEffectAuthorization::authorize(
            &self.run,
            chain,
            revocations,
            now,
            request,
        )?;
        let grant = self
            .inner
            .request_high_value(chain, revocations.admitted(), now, request)?;
        self.authorizations.push(authorization);
        Ok(CurrentAuthorityRevocationAuthorizedEffectGrant {
            authorization,
            grant,
        })
    }

    /// Aborts a low-risk grant before it becomes a typed obligation.
    pub fn abort_low_risk(
        &mut self,
        grant: EffectGrant,
    ) -> Result<ReleaseReceipt, RevocationCheckedEffectRefusal> {
        self.inner.abort_low_risk(grant)
    }

    /// Aborts a current-authority grant before it becomes a typed obligation.
    ///
    /// No new revocation read is required: abort only releases responsibility.
    pub fn abort_high_value(
        &mut self,
        grant: CurrentAuthorityRevocationAuthorizedEffectGrant,
    ) -> Result<ReleaseReceipt, RevocationCheckedEffectRefusal> {
        self.inner.abort_high_value(grant.grant)
    }

    /// Converts a current-authority external grant into a proof-carrying outbox
    /// reservation.
    pub fn reserve_authorized_outbox(
        &mut self,
        grant: CurrentAuthorityRevocationAuthorizedEffectGrant,
        dispatch: OutboxDispatch,
    ) -> Result<
        CurrentAuthorityRevocationAuthorizedOutboxEffect,
        CurrentAuthorityOutboxReservationRefused,
    > {
        let CurrentAuthorityRevocationAuthorizedEffectGrant {
            authorization,
            grant,
        } = grant;
        match self.inner.reserve_authorized_outbox(grant, dispatch) {
            Ok(outbox) => Ok(CurrentAuthorityRevocationAuthorizedOutboxEffect {
                initial_authorization: authorization,
                outbox,
            }),
            Err(source) => Err(CurrentAuthorityOutboxReservationRefused {
                authorization,
                source,
            }),
        }
    }

    /// Dispatches a proof-carrying outbox effect after a fresh current-head
    /// authorization at the irreversible boundary.
    ///
    /// The complete run must match initial acceptance; the ordinary core also
    /// requires the reservation to belong to this broker's actual ledger.
    /// The same exact request, chain, and inner receipt are passed to the
    /// ordinary dispatch core after the ancestry-bound authorization succeeds.
    /// The resulting generic proof-carrying deferred effect remains intact
    /// beneath the current-head proof; no raw deferred obligation is exposed.
    ///
    /// The current-head dispatch proof is appended exactly when the inner
    /// broker appends its generic proof: on success and on the commit-refusal
    /// branch, but not on pre-dispatch authorization or relationship refusals.
    pub fn dispatch_authorized_outbox(
        &mut self,
        effect: CurrentAuthorityRevocationAuthorizedOutboxEffect,
        chain: &VerifiedCapabilityChain,
        revocations: &CurrentAuthorityCapabilityRevocationReceipt,
        now: LogicalTime,
        attempt: u32,
        actual: &ResourceVector,
    ) -> Result<
        CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect,
        CurrentAuthorityOutboxDispatchRefused,
    > {
        let expected = effect.outbox.initial_authorization().run_commitment();
        if self.run_commitment != expected {
            return Err(
                CurrentAuthorityOutboxDispatchRefused::RunCommitmentChanged {
                    effect: Box::new(effect),
                    expected,
                    observed: self.run_commitment,
                },
            );
        }
        let request = effect.request();
        let dispatch_authorization = match CurrentAuthorityCapabilityEffectAuthorization::authorize(
            &self.run,
            chain,
            revocations,
            now,
            &request,
        ) {
            Ok(authorization) => authorization,
            Err(source) => {
                return Err(CurrentAuthorityOutboxDispatchRefused::Authorization {
                    effect: Box::new(effect),
                    source,
                });
            }
        };
        let CurrentAuthorityRevocationAuthorizedOutboxEffect {
            initial_authorization,
            outbox,
        } = effect;
        match self.inner.dispatch_authorized_outbox(
            outbox,
            chain,
            revocations.admitted(),
            now,
            attempt,
            actual,
        ) {
            Ok(deferred) => {
                self.dispatch_authorizations.push(dispatch_authorization);
                let request = deferred.request();
                Ok(CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect {
                    initial_authorization,
                    dispatch_authorization,
                    request,
                    deferred,
                })
            }
            Err(source) => {
                if matches!(&source, AuthorizedOutboxDispatchRefused::Commit { .. }) {
                    self.dispatch_authorizations.push(dispatch_authorization);
                }
                Err(CurrentAuthorityOutboxDispatchRefused::Dispatch {
                    initial_authorization,
                    dispatch_authorization,
                    source,
                })
            }
        }
    }

    /// Complete machine identity of the retained run.
    #[must_use]
    pub const fn run_commitment(&self) -> IntentRunCommitment {
        self.run_commitment
    }

    /// Coordination identity of the retained run.
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.run.run_id()
    }

    /// Accepted effect records in request order.
    #[must_use]
    pub fn records(&self) -> Vec<EffectRecord> {
        self.inner.records()
    }

    /// Accepted ancestry-bound request authorizations in acceptance order.
    #[must_use]
    pub fn authorizations(&self) -> &[CurrentAuthorityCapabilityEffectAuthorization] {
        &self.authorizations
    }

    /// Accepted ancestry-bound dispatch authorizations in attempt order.
    #[must_use]
    pub fn dispatch_authorizations(&self) -> &[CurrentAuthorityCapabilityEffectAuthorization] {
        &self.dispatch_authorizations
    }

    /// Generic request authorizations retained by the ordinary checked broker.
    ///
    /// Exposed separately so an audit cannot accidentally compare an
    /// ancestry-bound identity to its inner exact-position authorization as
    /// though they were the same evidence type.
    #[must_use]
    pub fn generic_authorizations(&self) -> &[CapabilityEffectAuthorization] {
        self.inner.authorizations()
    }

    /// Generic dispatch authorizations retained by the ordinary checked broker.
    #[must_use]
    pub fn generic_dispatch_authorizations(&self) -> &[CapabilityEffectAuthorization] {
        self.inner.dispatch_authorizations()
    }

    /// Append-only broker journal without a mutable raw broker handle.
    #[must_use]
    pub fn journal(&self) -> Vec<EffectJournalEntry> {
        self.inner.journal()
    }

    /// Closes the owned region and reports quiescence or containment failure.
    pub fn close(self) -> RegionCloseOutcome {
        self.inner.close()
    }
}

/// A live high-value grant carrying the current-head authorization that admitted
/// it.
#[must_use = "a current-authority effect grant still owns a broker budget reservation"]
#[derive(Debug)]
pub struct CurrentAuthorityRevocationAuthorizedEffectGrant {
    authorization: CurrentAuthorityCapabilityEffectAuthorization,
    grant: RevocationAuthorizedEffectGrant,
}

impl CurrentAuthorityRevocationAuthorizedEffectGrant {
    pub(crate) fn into_grant(self) -> RevocationAuthorizedEffectGrant {
        self.grant
    }

    /// Ancestry-bound request-time authorization.
    #[must_use]
    pub const fn authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.authorization
    }

    /// Exact broker record created by the same request.
    #[must_use]
    pub const fn record(&self) -> &EffectRecord {
        self.grant.record()
    }
}

/// Reservation failure retaining the ancestry-bound request authorization and,
/// when no resource reservation occurred, a recoverable live grant.
#[must_use]
#[derive(Debug)]
pub struct CurrentAuthorityOutboxReservationRefused {
    authorization: CurrentAuthorityCapabilityEffectAuthorization,
    source: AuthorizedOutboxReservationRefused,
}

impl CurrentAuthorityOutboxReservationRefused {
    /// Request-time authorization that preceded the reservation attempt.
    #[must_use]
    pub const fn authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.authorization
    }

    /// Ordinary typed reservation refusal.
    #[must_use]
    pub const fn source(&self) -> &AuthorizedOutboxReservationRefused {
        &self.source
    }

    /// Recovers the live proof-carrying grant when the ordinary refusal retained
    /// one.
    #[must_use]
    pub fn into_authorized_grant(self) -> Option<CurrentAuthorityRevocationAuthorizedEffectGrant> {
        self.source.into_authorized_grant().map(|grant| {
            CurrentAuthorityRevocationAuthorizedEffectGrant {
                authorization: self.authorization,
                grant,
            }
        })
    }
}

impl fmt::Display for CurrentAuthorityOutboxReservationRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "current-authority outbox reservation refused: {}",
            self.source
        )
    }
}

impl core::error::Error for CurrentAuthorityOutboxReservationRefused {}

/// Live outbox reservation carrying its ancestry-bound request authorization.
#[must_use = "a current-authority outbox effect must be aborted or freshly authorized for dispatch"]
#[derive(Debug)]
pub struct CurrentAuthorityRevocationAuthorizedOutboxEffect {
    initial_authorization: CurrentAuthorityCapabilityEffectAuthorization,
    outbox: RevocationAuthorizedOutboxEffect,
}

impl CurrentAuthorityRevocationAuthorizedOutboxEffect {
    /// Current-head authorization used at request acceptance.
    #[must_use]
    pub const fn initial_authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.initial_authorization
    }

    /// Exact effect identity.
    #[must_use]
    pub const fn effect_id(&self) -> EffectId {
        self.outbox.effect_id()
    }

    /// Exact request that must receive a fresh authorization before dispatch.
    #[must_use]
    pub const fn request(&self) -> EffectRequest {
        self.outbox.request()
    }

    /// Aborts before any downstream effect.  Later revocation cannot block
    /// cleanup.
    pub fn abort_unused(
        self,
        reason: DispatchAbortReason,
    ) -> Result<SettledObligation<OutboxEffectPermit>, crate::EffectJournalRefusal> {
        self.outbox.abort_unused(reason)
    }
}

/// Dispatch failure retaining enough proof and obligation state for exact
/// cleanup or reconciliation.
#[must_use]
#[derive(Debug)]
pub enum CurrentAuthorityOutboxDispatchRefused {
    /// The dispatching broker serves a different complete machine-enforced run.
    RunCommitmentChanged {
        /// Still-live reservation retaining both original proof layers.
        effect: Box<CurrentAuthorityRevocationAuthorizedOutboxEffect>,
        /// Complete run that authorized initial acceptance.
        expected: IntentRunCommitment,
        /// Complete run served by the dispatching broker.
        observed: IntentRunCommitment,
    },
    /// The fresh current-head authorization failed before dispatch was attempted.
    Authorization {
        /// Still-live proof-carrying reservation.
        effect: Box<CurrentAuthorityRevocationAuthorizedOutboxEffect>,
        /// Exact authorization refusal.
        source: CapabilityEffectAuthorizationRefusal,
    },
    /// The ordinary dispatch core refused.  Its typed value determines whether
    /// the obligation remains reserved or already committed.
    Dispatch {
        /// Request-time current-head authorization.
        initial_authorization: CurrentAuthorityCapabilityEffectAuthorization,
        /// Fresh current-head authorization computed for this dispatch attempt.
        dispatch_authorization: CurrentAuthorityCapabilityEffectAuthorization,
        /// Ordinary typed dispatch refusal retaining the live obligation.
        source: AuthorizedOutboxDispatchRefused,
    },
}

impl CurrentAuthorityOutboxDispatchRefused {
    /// Recovers the still-reserved effect when no dispatch committed.
    #[must_use]
    pub fn into_reserved(self) -> Option<CurrentAuthorityRevocationAuthorizedOutboxEffect> {
        match self {
            Self::RunCommitmentChanged { effect, .. } | Self::Authorization { effect, .. } => {
                Some(*effect)
            }
            Self::Dispatch {
                initial_authorization,
                source,
                ..
            } => source.into_reserved().map(|outbox| {
                CurrentAuthorityRevocationAuthorizedOutboxEffect {
                    initial_authorization,
                    outbox,
                }
            }),
        }
    }

    /// Recovers a committed proof-carrying effect when dispatch occurred before
    /// the ordinary journal mirror refused.
    #[must_use]
    pub fn into_deferred(self) -> Option<CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect> {
        match self {
            Self::Dispatch {
                initial_authorization,
                dispatch_authorization,
                source,
            } => source.into_deferred().map(|deferred| {
                let request = deferred.request();
                CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect {
                    initial_authorization,
                    dispatch_authorization,
                    request,
                    deferred,
                }
            }),
            Self::RunCommitmentChanged { .. } | Self::Authorization { .. } => None,
        }
    }
}

impl fmt::Display for CurrentAuthorityOutboxDispatchRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RunCommitmentChanged {
                expected, observed, ..
            } => write!(
                formatter,
                "current-authority dispatch run {observed} differs from accepted run {expected}"
            ),
            Self::Authorization { source, .. } => write!(
                formatter,
                "current-authority dispatch authorization refused: {source}"
            ),
            Self::Dispatch { source, .. } => write!(
                formatter,
                "current-authority dispatch transition refused: {source}"
            ),
        }
    }
}

impl core::error::Error for CurrentAuthorityOutboxDispatchRefused {}

/// Committed external effect retaining both ancestry-bound authorizations and
/// the complete generic proof-carrying committed effect beneath them.
#[must_use = "a current-authority deferred effect must be reconciled or escalated"]
#[derive(Debug)]
pub struct CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect {
    initial_authorization: CurrentAuthorityCapabilityEffectAuthorization,
    dispatch_authorization: CurrentAuthorityCapabilityEffectAuthorization,
    request: EffectRequest,
    deferred: RevocationAuthorizedDeferredOutboxEffect,
}

impl CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect {
    /// Request-time current-head authorization.
    #[must_use]
    pub const fn initial_authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.initial_authorization
    }

    /// Fresh authorization used at the irreversible dispatch boundary.
    #[must_use]
    pub const fn dispatch_authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.dispatch_authorization
    }

    /// Exact dispatched request.
    #[must_use]
    pub const fn request(&self) -> EffectRequest {
        self.request
    }

    /// Generic request-time and dispatch-time proof layer retained beneath the
    /// current-head ancestry proof.
    #[must_use]
    pub const fn generic(&self) -> &RevocationAuthorizedDeferredOutboxEffect {
        &self.deferred
    }

    /// Reconciles the committed effect while retaining current-head and generic
    /// authorization identities in every result.
    pub fn reconcile<C, E>(
        self,
        plan: &mut ReconcilePlan,
        channel: &mut C,
        owner: PrincipalId,
        acknowledgement: E,
        output_commitments: Vec<[u8; 32]>,
    ) -> Result<CurrentAuthorityExternalEffectOutcome, CurrentAuthorityReconciliationRefused>
    where
        C: DownstreamChannel,
        E: FnOnce(u32) -> DownstreamAck,
    {
        let Self {
            initial_authorization,
            dispatch_authorization,
            request,
            deferred,
        } = self;
        match deferred.reconcile(plan, channel, owner, acknowledgement, output_commitments) {
            Ok(RevocationAuthorizedExternalEffectOutcome::Acknowledged(settled)) => {
                Ok(CurrentAuthorityExternalEffectOutcome::Acknowledged(
                    CurrentAuthoritySettledOutboxEffect {
                        initial_authorization,
                        dispatch_authorization,
                        request,
                        settled,
                    },
                ))
            }
            Ok(RevocationAuthorizedExternalEffectOutcome::TerminallyFailed(settled)) => {
                Ok(CurrentAuthorityExternalEffectOutcome::TerminallyFailed(
                    CurrentAuthoritySettledOutboxEffect {
                        initial_authorization,
                        dispatch_authorization,
                        request,
                        settled,
                    },
                ))
            }
            Ok(RevocationAuthorizedExternalEffectOutcome::Escalated(effect)) => {
                Ok(CurrentAuthorityExternalEffectOutcome::Escalated(
                    CurrentAuthorityEscalatedOutboxEffect {
                        initial_authorization,
                        dispatch_authorization,
                        request,
                        effect,
                    },
                ))
            }
            Err(RevocationAuthorizedReconciliationRefused::AfterEscalation { effect, source }) => {
                Err(CurrentAuthorityReconciliationRefused::AfterEscalation {
                    effect: Box::new(CurrentAuthorityEscalatedOutboxEffect {
                        initial_authorization,
                        dispatch_authorization,
                        request,
                        effect: *effect,
                    }),
                    source,
                })
            }
            Err(RevocationAuthorizedReconciliationRefused::BeforeSettlement { effect, source }) => {
                Err(CurrentAuthorityReconciliationRefused::BeforeSettlement {
                    effect: Box::new(Self {
                        initial_authorization,
                        dispatch_authorization,
                        request,
                        deferred: *effect,
                    }),
                    source,
                })
            }
            Err(RevocationAuthorizedReconciliationRefused::WrongPlan { effect }) => {
                Err(CurrentAuthorityReconciliationRefused::WrongPlan {
                    effect: Box::new(Self {
                        initial_authorization,
                        dispatch_authorization,
                        request,
                        deferred: *effect,
                    }),
                })
            }
            Err(source @ RevocationAuthorizedReconciliationRefused::AfterSettlement { .. }) => {
                Err(CurrentAuthorityReconciliationRefused::AfterSettlement {
                    initial_authorization,
                    dispatch_authorization,
                    request,
                    source,
                })
            }
        }
    }
}

/// Reconciliation refusal preserving both proof layers and the live effect
/// whenever the obligation remains outstanding.
#[must_use]
#[derive(Debug)]
pub enum CurrentAuthorityReconciliationRefused {
    /// Escalation retained a live named-owner obligation despite a failed append.
    AfterEscalation {
        /// Proof-carrying named-owner obligation.
        effect: Box<CurrentAuthorityEscalatedOutboxEffect>,
        /// Durable journal refusal.
        source: crate::EffectJournalRefusal,
    },
    /// Persistence stopped before downstream I/O; all proof layers and debt remain owned.
    BeforeSettlement {
        /// Still-owned effect.
        effect: Box<CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect>,
        /// Durable journal refusal.
        source: crate::EffectJournalRefusal,
    },
    /// The plan names another downstream key or idempotency contract.
    WrongPlan {
        /// Still-owned proof-carrying deferred effect.
        effect: Box<CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect>,
    },
    /// The resource obligation settled, but the generic broker journal could
    /// not mirror the terminal transition.
    AfterSettlement {
        /// Request-time current-head authorization.
        initial_authorization: CurrentAuthorityCapabilityEffectAuthorization,
        /// Dispatch-time current-head authorization.
        dispatch_authorization: CurrentAuthorityCapabilityEffectAuthorization,
        /// Exact reconciled request.
        request: EffectRequest,
        /// Complete generic proof-preserving refusal evidence.
        source: RevocationAuthorizedReconciliationRefused,
    },
}

impl CurrentAuthorityReconciliationRefused {
    /// Recovers the deferred effect on the wrong-plan path.
    #[must_use]
    pub fn into_effect(self) -> Option<CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect> {
        match self {
            Self::WrongPlan { effect } | Self::BeforeSettlement { effect, .. } => Some(*effect),
            Self::AfterSettlement { .. } | Self::AfterEscalation { .. } => None,
        }
    }
    /// Recovers proof-carrying escalation debt after its persistence failed.
    #[must_use]
    pub fn into_escalated(self) -> Option<CurrentAuthorityEscalatedOutboxEffect> {
        match self {
            Self::AfterEscalation { effect, .. } => Some(*effect),
            _ => None,
        }
    }
}

impl fmt::Display for CurrentAuthorityReconciliationRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AfterEscalation { source, .. } => write!(
                formatter,
                "escalation retained debt after journal failure: {source}"
            ),
            Self::BeforeSettlement { source, .. } => write!(
                formatter,
                "durable journal stopped downstream reconciliation: {source}"
            ),
            Self::WrongPlan { .. } => formatter.write_str(
                "current-authority reconciliation plan does not match the deferred effect",
            ),
            Self::AfterSettlement { source, .. } => write!(
                formatter,
                "current-authority effect settled but journal mirroring failed: {source}"
            ),
        }
    }
}

impl core::error::Error for CurrentAuthorityReconciliationRefused {}

/// Terminal or escalated external-effect outcome retaining current-head and
/// generic authorization identities.
#[must_use]
#[derive(Debug)]
pub enum CurrentAuthorityExternalEffectOutcome {
    /// Downstream acknowledgement settled the effect.
    Acknowledged(CurrentAuthoritySettledOutboxEffect),
    /// The downstream proved permanent failure.
    TerminallyFailed(CurrentAuthoritySettledOutboxEffect),
    /// Automation stopped with a named owner and a live escalated obligation.
    Escalated(CurrentAuthorityEscalatedOutboxEffect),
}

/// Settled external effect retaining both current-head authorizations and the
/// complete generic proof-preserving terminal value.
#[derive(Debug)]
pub struct CurrentAuthoritySettledOutboxEffect {
    initial_authorization: CurrentAuthorityCapabilityEffectAuthorization,
    dispatch_authorization: CurrentAuthorityCapabilityEffectAuthorization,
    request: EffectRequest,
    settled: RevocationAuthorizedSettledOutboxEffect,
}

impl CurrentAuthoritySettledOutboxEffect {
    /// Request-time current-head authorization.
    #[must_use]
    pub const fn initial_authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.initial_authorization
    }

    /// Dispatch-time current-head authorization.
    #[must_use]
    pub const fn dispatch_authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.dispatch_authorization
    }

    /// Exact terminal request.
    #[must_use]
    pub const fn request(&self) -> EffectRequest {
        self.request
    }

    /// Generic proof-preserving terminal value.
    #[must_use]
    pub const fn generic(&self) -> &RevocationAuthorizedSettledOutboxEffect {
        &self.settled
    }

    /// Shared terminal obligation evidence.
    #[must_use]
    pub const fn settled(&self) -> &SettledObligation<OutboxEffectPermit> {
        self.settled.settled()
    }
}

/// Escalated external effect retaining both proof layers while a named owner
/// holds responsibility.
#[must_use = "an escalated current-authority effect must be resolved or reported at close"]
#[derive(Debug)]
pub struct CurrentAuthorityEscalatedOutboxEffect {
    initial_authorization: CurrentAuthorityCapabilityEffectAuthorization,
    dispatch_authorization: CurrentAuthorityCapabilityEffectAuthorization,
    request: EffectRequest,
    effect: RevocationAuthorizedEscalatedOutboxEffect,
}

impl CurrentAuthorityEscalatedOutboxEffect {
    /// Request-time current-head authorization.
    #[must_use]
    pub const fn initial_authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.initial_authorization
    }

    /// Dispatch-time current-head authorization.
    #[must_use]
    pub const fn dispatch_authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.dispatch_authorization
    }

    /// Exact escalated request.
    #[must_use]
    pub const fn request(&self) -> EffectRequest {
        self.request
    }

    /// Generic proof-preserving escalated value.
    #[must_use]
    pub const fn generic(&self) -> &RevocationAuthorizedEscalatedOutboxEffect {
        &self.effect
    }

    /// Records a late acknowledgement while retaining both proof layers.
    pub fn resolve_acknowledged(
        self,
        acknowledgement: DownstreamAck,
        output_commitments: Vec<[u8; 32]>,
    ) -> Result<CurrentAuthoritySettledOutboxEffect, CurrentAuthorityEscalationResolutionRefused>
    {
        let Self {
            initial_authorization,
            dispatch_authorization,
            request,
            effect,
        } = self;
        match effect.resolve_acknowledged(acknowledgement, output_commitments) {
            Ok(settled) => Ok(CurrentAuthoritySettledOutboxEffect {
                initial_authorization,
                dispatch_authorization,
                request,
                settled,
            }),
            Err(source) => Err(CurrentAuthorityEscalationResolutionRefused {
                initial_authorization,
                dispatch_authorization,
                request,
                source,
            }),
        }
    }

    /// Records a named owner's permanent-failure decision while retaining both
    /// proof layers.
    pub fn resolve_failed(
        self,
        reason: TerminalFailureReason,
        output_commitments: Vec<[u8; 32]>,
    ) -> Result<CurrentAuthoritySettledOutboxEffect, CurrentAuthorityEscalationResolutionRefused>
    {
        let Self {
            initial_authorization,
            dispatch_authorization,
            request,
            effect,
        } = self;
        match effect.resolve_failed(reason, output_commitments) {
            Ok(settled) => Ok(CurrentAuthoritySettledOutboxEffect {
                initial_authorization,
                dispatch_authorization,
                request,
                settled,
            }),
            Err(source) => Err(CurrentAuthorityEscalationResolutionRefused {
                initial_authorization,
                dispatch_authorization,
                request,
                source,
            }),
        }
    }
}

/// Post-settlement generic journal refusal retaining both current-head
/// authorization identities for audit and repair.
#[must_use]
#[derive(Debug)]
pub struct CurrentAuthorityEscalationResolutionRefused {
    initial_authorization: CurrentAuthorityCapabilityEffectAuthorization,
    dispatch_authorization: CurrentAuthorityCapabilityEffectAuthorization,
    request: EffectRequest,
    source: RevocationAuthorizedEscalationResolutionRefused,
}

impl CurrentAuthorityEscalationResolutionRefused {
    /// Request-time current-head authorization.
    #[must_use]
    pub const fn initial_authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.initial_authorization
    }

    /// Dispatch-time current-head authorization.
    #[must_use]
    pub const fn dispatch_authorization(&self) -> CurrentAuthorityCapabilityEffectAuthorization {
        self.dispatch_authorization
    }

    /// Exact settled request.
    #[must_use]
    pub const fn request(&self) -> EffectRequest {
        self.request
    }

    /// Generic proof-preserving refusal evidence.
    #[must_use]
    pub const fn source(&self) -> &RevocationAuthorizedEscalationResolutionRefused {
        &self.source
    }
}

impl fmt::Display for CurrentAuthorityEscalationResolutionRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "current-authority escalated effect settled but journal mirroring failed: {}",
            self.source
        )
    }
}

impl core::error::Error for CurrentAuthorityEscalationResolutionRefused {}
