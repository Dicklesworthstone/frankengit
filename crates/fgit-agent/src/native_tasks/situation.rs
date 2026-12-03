//! Read-only native task and original-run responsibility observation.
//!
//! The selected effect history must be independently anchored in full. Absence
//! is unknown responsibility, never an empty inventory. The host must select
//! the actual native run's journal and preserve its custody while collecting.
//! This view grants no claim, capability, budget, dispatch, or publication.

use fgit_crypto::sha256_digest;
use fgit_resource::{Grade, GradeDisposition};

use super::{NativeTaskRefusal, NativeTaskStore, NativeTaskView};
use crate::effect_journal::{EffectJournalPosition, RecoveredEffectJournal};
use crate::{
    AgentSituationReceipt, IntentRun, RunReconciliationReport, SituationComponent,
    SituationComponentKind, SituationOmissionReason,
};

pub const SITUATION_PROFILE: &str = "native-task-situation-v1";

/// The original run's observed claim and responsibility state.
/// A matching live claim is evidence only, never native work eligibility:
/// the host's permanent attempt slot cannot be reopened by this observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeTaskSituationReadiness {
    ObligationsUnavailable,
    ObligationsUnsettled,
    RunExpired,
    TaskUnclaimed,
    ClaimOwnedByAnotherRun,
    ClaimExpired,
    BudgetUnavailable,
    BudgetAlreadySpent,
    CurrentClaimObserved,
}

impl NativeTaskSituationReadiness {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ObligationsUnavailable => "obligations_unavailable",
            Self::ObligationsUnsettled => "obligations_unsettled",
            Self::RunExpired => "run_expired",
            Self::TaskUnclaimed => "task_unclaimed",
            Self::ClaimOwnedByAnotherRun => "claim_owned_by_another_run",
            Self::ClaimExpired => "claim_expired",
            Self::BudgetUnavailable => "budget_unavailable",
            Self::BudgetAlreadySpent => "budget_already_spent",
            Self::CurrentClaimObserved => "current_claim_observed",
        }
    }
}

/// Actual locked task state and an explicitly complete-or-unknown debt view.
/// All other control-plane components remain explicit omissions.
#[derive(Clone, Debug)]
pub struct NativeTaskSituation {
    view: NativeTaskView,
    receipt: AgentSituationReceipt,
    reconciliation: Option<RunReconciliationReport>,
    effect_position: Option<EffectJournalPosition>,
    readiness: NativeTaskSituationReadiness,
}

impl NativeTaskSituation {
    #[must_use]
    pub const fn view(&self) -> &NativeTaskView {
        &self.view
    }

    #[must_use]
    pub const fn receipt(&self) -> &AgentSituationReceipt {
        &self.receipt
    }

    #[must_use]
    pub const fn reconciliation(&self) -> Option<&RunReconciliationReport> {
        self.reconciliation.as_ref()
    }

    #[must_use]
    pub const fn effect_position(&self) -> Option<EffectJournalPosition> {
        self.effect_position
    }

    #[must_use]
    pub const fn readiness(&self) -> NativeTaskSituationReadiness {
        self.readiness
    }
}

impl NativeTaskStore<'_> {
    /// Observe the real journal without changing its bytes or claim history.
    ///
    /// A supplied effect journal must bind the complete original run and carry
    /// an independently retained exact final-position anchor. The obligations
    /// generation commits that position and run, so merely advancing observation
    /// time does not invalidate otherwise unchanged responsibility evidence.
    ///
    /// Missing debt, unresolved effects, expiry, another owner, and prior spend
    /// remain explicit. Even a matching live claim with no debt does not prove
    /// that the native host can execute work: an empty or aborted history can
    /// already occupy its permanent attempt slot. This reader therefore creates
    /// no work frontier or control pulse and never replenishes the run's budget.
    pub fn collect_situation(
        &mut self,
        run: &IntentRun,
        obligations: Option<&RecoveredEffectJournal>,
    ) -> Result<NativeTaskSituation, NativeTaskRefusal> {
        let authority = run
            .authority_read_receipt()
            .ok_or(NativeTaskRefusal::Binding)?;
        if authority != &self.authority {
            return Err(NativeTaskRefusal::Binding);
        }
        let commitment = run.commitment().map_err(|_| NativeTaskRefusal::Binding)?;
        let view = self.view()?;
        let at = view.snapshot.observed_at();
        let reconciliation = obligations
            .map(|journal| {
                journal.reconciliation_report(run, at).map_err(|_| {
                    NativeTaskRefusal::Control("complete anchored original-run effect inventory")
                })
            })
            .transpose()?;
        let effect_position = obligations.map(RecoveredEffectJournal::position);
        let components = SituationComponentKind::ALL.map(|kind| match kind {
            SituationComponentKind::TaskProjection => SituationComponent::observed(
                kind,
                authority.authority_head_id(),
                *view.snapshot.generation(),
            ),
            SituationComponentKind::Obligations => match effect_position {
                Some(position) => {
                    let mut bytes = b"frankengit/native-task-obligations/v1\0".to_vec();
                    bytes.extend_from_slice(commitment.as_bytes());
                    bytes.extend_from_slice(&position.entries.to_be_bytes());
                    bytes.extend_from_slice(&position.bytes.to_be_bytes());
                    bytes.extend_from_slice(&position.digest);
                    SituationComponent::observed(
                        kind,
                        authority.authority_head_id(),
                        sha256_digest(&bytes),
                    )
                }
                None => SituationComponent::omitted(
                    kind,
                    SituationOmissionReason::NotAvailable,
                    omission(kind, b"independent-effect-tail-unavailable"),
                ),
            },
            _ => SituationComponent::omitted(
                kind,
                SituationOmissionReason::NotConfigured,
                omission(kind, b"not-configured"),
            ),
        });
        let receipt =
            AgentSituationReceipt::build(authority.clone(), Some(run), None, at, components)
                .map_err(|_| NativeTaskRefusal::Control("native task situation"))?;
        let readiness = readiness(&view, run, reconciliation.as_ref())?;
        // Retain the store's cancellation and path-identity checks through the
        // complete bounded observation, without appending a transition.
        self.reload()?;
        (self.clock)()?;
        if self.position != view.position {
            return Err(NativeTaskRefusal::Generation);
        }
        Ok(NativeTaskSituation {
            view,
            receipt,
            reconciliation,
            effect_position,
            readiness,
        })
    }
}

fn omission(kind: SituationComponentKind, reason: &[u8]) -> [u8; 32] {
    let mut bytes = b"frankengit/native-task-situation-omission/v1\0".to_vec();
    bytes.extend_from_slice(kind.label().as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(reason);
    sha256_digest(&bytes)
}

fn readiness(
    view: &NativeTaskView,
    run: &IntentRun,
    reconciliation: Option<&RunReconciliationReport>,
) -> Result<NativeTaskSituationReadiness, NativeTaskRefusal> {
    use NativeTaskSituationReadiness as R;
    let Some(debt) = reconciliation else {
        return Ok(R::ObligationsUnavailable);
    };
    if debt.has_unsettled_effects() {
        return Ok(R::ObligationsUnsettled);
    }
    let at = view.snapshot.observed_at();
    if !run.is_open_at(at) {
        return Ok(R::RunExpired);
    }
    let Some(lease) = view.snapshot.lease() else {
        return Ok(R::TaskUnclaimed);
    };
    let commitment = run.commitment().map_err(|_| NativeTaskRefusal::Binding)?;
    if lease.assignee() != run.run_id()
        || lease.run_commitment() != commitment
        || view.snapshot.assignment().run_id() != Some(run.run_id())
        || view.snapshot.assignment().run_commitment() != Some(commitment)
    {
        return Ok(R::ClaimOwnedByAnotherRun);
    }
    if at >= lease.expires_at() {
        return Ok(R::ClaimExpired);
    }
    if run.resource_budget().get(Grade::Bytes) == 0
        || run.resource_budget().get(Grade::CpuMicros) == 0
    {
        return Ok(R::BudgetUnavailable);
    }
    if !debt
        .cumulative_budget_consumed()
        .mask(GradeDisposition::Consumable)
        .is_zero()
    {
        return Ok(R::BudgetAlreadySpent);
    }
    Ok(R::CurrentClaimObserved)
}
