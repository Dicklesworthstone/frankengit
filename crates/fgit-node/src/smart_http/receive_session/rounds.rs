//! One push, checked again whenever another writer replaced the head first
//! (normative contract section 5.2, frankengit-2i710).
//!
//! A push is checked against one authority head: which objects are reachable
//! there and which refs are visible. A second server on the same store can
//! replace that head before the push is published. The push did nothing wrong,
//! so it is not refused for it. The same quarantined pack and the same sealed
//! request are checked at the new head and published there; the client sends
//! nothing twice, every transaction keeps its identity, and commands that are
//! already decided keep their decision.
//!
//! A push with a credential is published only at the head at which that
//! credential was last checked. Revoking a token replaces the head without
//! changing a ref or an object, so such a push does not pass over a foreign head
//! for having the same refs: the credential is asked again. The check of the
//! pack itself is kept when nothing that it used has changed.
//!
//! HTTP, SSH and raw Git share this loop. The caller owns the client's bytes,
//! the writer admission and the answer, and holds the writer admission for all
//! rounds, so only another process can overtake a push.
//!
//! Rounds are bounded by `maximum` and by the processing deadline. A push that
//! loses every round is answered with [`InterruptedSession::is_overtaken`]:
//! nothing was stored for its undecided commands, and it can be sent again.

use std::cell::Cell;

use fgit_admission::policy_bridge::receive_session::InterruptedSession;
use fgit_admission::{AdmissionResult, BasisBoundValidatedReceive, CommandOutcome};
use fgit_git_object::ParseLimits;
use fgit_pack::PackLimits;
use fgit_types::{DecisionOutcome, RefusalCode};
use fgit_wire::receive::{ReceiveCommandStatus, ReceiveError, ReceiveQuarantine};
use fgit_wire::smart_http::rpc::RpcError;

use super::super::{NodeSmartHttpRefusal, drive_request_while, verdict};
use crate::capacity_quota::{CapacityReservationGuard, StoredBytesBreakdown};
use crate::receive_staging::ReceiveStaging;
use crate::{
    GitDaemonReceiveProcessingDeadline, LoopbackReceiveSession, MaterializedAdmission,
    NodeAdmissionViewRefusal, NodeRequestContext, OneNode, ProductionReceiveQuarantineHandoff,
};

/// Whether the credential of a running push still grants what it granted when
/// the request arrived.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reauthorization {
    Unchanged,
    /// Revoked, expired, narrowed, or now another principal's.
    Withdrawn,
    /// The credential source could not answer. That is no permission.
    Unavailable,
}

/// Asks the transport's credential source again. `None` where the transport
/// authenticates nobody (raw Git) or the caller vouches for the session.
pub(crate) type StillAuthorized<'a> = &'a mut dyn FnMut() -> Reauthorization;

/// What the checks and the authority said about one push.
#[derive(Debug)]
pub(in crate::smart_http) enum Settled {
    /// Every command has its canonical outcome.
    Decided(AdmissionResult),
    /// The check itself refused the push at the head of the last round.
    Refused {
        error: ReceiveError,
        /// Present when an earlier round decided some of the commands.
        interrupted: Option<Box<InterruptedSession>>,
    },
}

/// The statuses of the commands that `session` decided, in wire order. They
/// go through [`AdmissionResult`], the one route from admission to a report.
pub(in crate::smart_http) fn decided_statuses(
    session: Option<&InterruptedSession>,
) -> Vec<ReceiveCommandStatus> {
    session
        .and_then(|interrupted| {
            Some(AdmissionResult {
                session: interrupted.session()?.clone(),
                commands: interrupted.completed_commands().to_vec(),
            })
        })
        .map(|decided| decided.command_statuses())
        .unwrap_or_default()
}

/// One check of a quarantined request at the head of `selected`. Every round,
/// and every check made ahead while a push waits for the writer, needs its own
/// handoff: a proof holds only at the basis it was made for.
pub(in crate::smart_http) fn check_at<'node>(
    node: &'node OneNode,
    selected: &MaterializedAdmission,
    pack_limits: PackLimits,
    staging: &'node ReceiveStaging,
) -> Result<ProductionReceiveQuarantineHandoff<'node>, RefusalCode> {
    let validator = node
        .production_quarantine_validator(
            selected,
            pack_limits,
            ParseLimits {
                tree_reference_bytes: node.object_format.digest_len(),
                ..ParseLimits::default()
            },
        )?
        .with_receive_blob_ceiling()
        .with_receive_staging(staging);
    Ok(ProductionReceiveQuarantineHandoff::new(
        validator,
        selected.basis().clone(),
    ))
}

/// Everything one push keeps while it is checked and published.
pub(in crate::smart_http) struct Rounds<'a> {
    pub(in crate::smart_http) node: &'a OneNode,
    pub(in crate::smart_http) session: &'a LoopbackReceiveSession,
    pub(in crate::smart_http) quarantine: &'a ReceiveQuarantine,
    pub(in crate::smart_http) pack_limits: &'a PackLimits,
    pub(in crate::smart_http) staging: &'a ReceiveStaging,
    pub(in crate::smart_http) input_bytes: u64,
    pub(in crate::smart_http) processing: &'a GitDaemonReceiveProcessingDeadline,
    pub(in crate::smart_http) capacity: Option<CapacityReservationGuard>,
    /// The most rounds, the first one included.
    pub(in crate::smart_http) maximum: usize,
    /// Set while a command may have an outcome that this push does not know.
    pub(in crate::smart_http) outcome_open: &'a Cell<bool>,
}

/// How one round ended without settling the push.
enum Unsettled {
    /// Another writer replaced the head that this round had checked. The
    /// check comes back for the case that its result still holds.
    Overtaken(Box<InterruptedSession>, Box<BasisBoundValidatedReceive>),
    /// The credential could not be checked at the new head.
    Unverified,
    Failed(NodeSmartHttpRefusal),
}

fn failed(error: impl Into<NodeSmartHttpRefusal>) -> Unsettled {
    Unsettled::Failed(error.into())
}

impl Rounds<'_> {
    /// Checks and publishes until the push is settled or a bound is reached.
    ///
    /// `admit` publishes a checked push and may run once per round. An error
    /// keeps the commands that earlier rounds decided, if there are any.
    pub(in crate::smart_http) fn run<F>(
        mut self,
        live: &mut dyn FnMut() -> bool,
        mut still_authorized: Option<StillAuthorized<'_>>,
        mut admit: F,
    ) -> Result<Settled, NodeSmartHttpRefusal>
    where
        F: FnMut(
            &NodeRequestContext,
            &LoopbackReceiveSession,
            &BasisBoundValidatedReceive,
            Option<&ReceiveStaging>,
            &mut dyn FnMut() -> bool,
        ) -> Result<AdmissionResult, NodeSmartHttpRefusal>,
    {
        let mut rounds = 1..self.maximum;
        let mut staged_bytes = None;
        let mut overtaken: Option<Box<InterruptedSession>> = None;
        let mut checked: Option<Box<BasisBoundValidatedReceive>> = None;
        let settled = loop {
            // The credential was checked when the request arrived. Only a new
            // head can say otherwise, so only a further round asks again.
            let again = overtaken.is_some();
            match self.round(
                again,
                checked.take(),
                &mut staged_bytes,
                live,
                &mut still_authorized,
                &mut admit,
            ) {
                Ok(Settled::Refused { error, .. }) => {
                    break match overtaken.filter(|earlier| !nothing_decided(earlier)) {
                        // A failure of the check says nothing about the
                        // commands, and must not hide the decided ones.
                        Some(earlier) if !is_verdict(&error) => {
                            Err(NodeSmartHttpRefusal::ReceiveInterrupted(earlier))
                        }
                        interrupted => Ok(Settled::Refused { error, interrupted }),
                    };
                }
                Ok(decided) => break Ok(decided),
                Err(Unsettled::Overtaken(session, proof)) => {
                    if rounds.next().is_none() || !live() {
                        break Err(NodeSmartHttpRefusal::ReceiveInterrupted(session));
                    }
                    overtaken = Some(session);
                    checked = Some(proof);
                }
                Err(Unsettled::Unverified) => {
                    break Err(match overtaken {
                        Some(earlier) => NodeSmartHttpRefusal::ReceiveInterrupted(earlier),
                        None => NodeSmartHttpRefusal::AuthorizationWithdrawn,
                    });
                }
                Err(Unsettled::Failed(error)) => {
                    break Err(match overtaken {
                        // An interrupted admission names its own decisions.
                        Some(earlier)
                            if !nothing_decided(&earlier)
                                && !matches!(
                                    error,
                                    NodeSmartHttpRefusal::ReceiveInterrupted(_)
                                ) =>
                        {
                            NodeSmartHttpRefusal::ReceiveInterrupted(earlier)
                        }
                        _ => error,
                    });
                }
            }
        };
        self.settle_capacity(&settled, staged_bytes.unwrap_or(0));
        settled
    }

    fn round<F>(
        &mut self,
        again: bool,
        earlier: Option<Box<BasisBoundValidatedReceive>>,
        staged_bytes: &mut Option<u64>,
        live: &mut dyn FnMut() -> bool,
        still_authorized: &mut Option<StillAuthorized<'_>>,
        admit: &mut F,
    ) -> Result<Settled, Unsettled>
    where
        F: FnMut(
            &NodeRequestContext,
            &LoopbackReceiveSession,
            &BasisBoundValidatedReceive,
            Option<&ReceiveStaging>,
            &mut dyn FnMut() -> bool,
        ) -> Result<AdmissionResult, NodeSmartHttpRefusal>,
    {
        let request = NodeRequestContext {
            authority: self
                .node
                .receive_admission_authority_context(self.input_bytes, self.processing.deadline()),
        };
        let processing = self.processing;
        let unexpired = || !processing.expired();
        let selected = drive_request_while(
            self.node,
            &request,
            self.node
                .materialize_admission_while_in(&request, &unexpired),
            &mut || live(),
        )
        .map_err(|error| failed(NodeAdmissionViewRefusal::from(error)))?;
        if !live() {
            return Err(failed(RpcError::Cancelled));
        }
        // Asked after the head is selected. A withdrawal that this repository
        // records later replaces the head, so this round cannot publish.
        if again && let Some(ask) = still_authorized {
            match ask() {
                Reauthorization::Unchanged => {}
                Reauthorization::Withdrawn => {
                    return Err(Unsettled::Failed(
                        NodeSmartHttpRefusal::AuthorizationWithdrawn,
                    ));
                }
                Reauthorization::Unavailable => return Err(Unsettled::Unverified),
            }
        }
        let mut handoff = check_at(self.node, &selected, self.pack_limits.clone(), self.staging)
            .map_err(|code| failed(ReceiveError::AuthoritativeRefusal(code)))?;
        let validated = match earlier.and_then(|proof| handoff.rebind(*proof)) {
            Some(proof) => proof,
            None => {
                #[cfg(test)]
                tests::FULL_CHECKS.set(tests::FULL_CHECKS.get() + 1);
                if let Err(error) = self.quarantine.offer(&mut handoff, &mut || live()) {
                    return Ok(Settled::Refused {
                        error,
                        interrupted: None,
                    });
                }
                handoff
                    .into_validated_receive()
                    .map_err(failed)?
                    .returning_a_moved_basis()
            }
        };
        let validated = if still_authorized.is_some() {
            validated.requiring_exact_publication_basis()
        } else {
            validated
        };
        if !live() {
            return Err(failed(RpcError::Cancelled));
        }
        // The exact staged bytes refine the reservation before anything is
        // linked or published (`frankengit-epic-zy8q.38`). An earlier round may
        // have placed them already; they still count for this push.
        let staged = self.staging.staged_physical_bytes();
        if staged_bytes.is_none_or(|counted| staged > counted) {
            if let Some(guard) = self.capacity.as_mut() {
                guard
                    .refine_after_quarantine(staged)
                    .map_err(|error| failed(OneNode::map_capacity_error(error)))?;
            }
            *staged_bytes = Some(staged);
        }
        #[cfg(test)]
        self.node
            .runtime
            .block_on(crate::tests::rival_publication::publish_next(self.node));
        self.outcome_open.set(true);
        match admit(&request, self.session, &validated, Some(self.staging), live) {
            Ok(outcome) => Ok(Settled::Decided(outcome)),
            Err(NodeSmartHttpRefusal::ReceiveInterrupted(session)) if session.is_overtaken() => {
                self.outcome_open.set(!nothing_decided(&session));
                Err(Unsettled::Overtaken(session, Box::new(validated)))
            }
            Err(error) => Err(Unsettled::Failed(error)),
        }
    }

    /// Books the stored bytes once any command of the push is committed.
    fn settle_capacity(
        &mut self,
        settled: &Result<Settled, NodeSmartHttpRefusal>,
        objects_bytes: u64,
    ) {
        let decided: &[CommandOutcome] = match settled {
            Ok(Settled::Decided(outcome)) => &outcome.commands,
            Ok(Settled::Refused {
                interrupted: Some(session),
                ..
            })
            | Err(NodeSmartHttpRefusal::ReceiveInterrupted(session)) => {
                session.completed_commands()
            }
            Ok(Settled::Refused { .. }) | Err(_) => &[],
        };
        let Some(guard) = self.capacity.take() else {
            return;
        };
        if decided
            .iter()
            .any(|command| matches!(command.terminal.outcome, DecisionOutcome::Committed { .. }))
        {
            let _ = guard.commit(StoredBytesBreakdown {
                objects_bytes,
                ..Default::default()
            });
        } else {
            guard.release();
        }
    }
}

/// An overtaken push without a decided command: nothing of it is stored.
pub(crate) fn nothing_decided(session: &InterruptedSession) -> bool {
    session.is_overtaken() && session.completed_commands().is_empty()
}

const fn is_verdict(error: &ReceiveError) -> bool {
    match error {
        ReceiveError::AuthoritativeRefusal(code) => {
            verdict::command_verdict_phrase(*code).is_some()
        }
        _ => false,
    }
}

#[cfg(test)]
pub(crate) mod tests;
