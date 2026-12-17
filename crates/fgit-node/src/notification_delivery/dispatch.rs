//! Canonical outbox-settled outbound notification dispatcher (`NB-09`).
//!
//! Wires [`NotificationDispatchTransport`] into [`OneNode::dispatch_forge_outbox_in`]
//! so every outbound notification obligation:
//! 1. Reads CURRENT canonical `HiddenRefPolicy` and recipient preferences from
//!    repository authority BEFORE any payload is rendered;
//! 2. Suppresses hidden-ref disclosures fail-closed with zero network contact;
//! 3. Delivers authorized SMTP/email or HMAC-signed HTTP push digests with
//!    deterministic idempotency keys;
//! 4. Retries transient failures under canonical `DispatchRoute` backoff and
//!    settles terminal delivery receipts + dead-letter diagnostics through the
//!    repository outbox.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_admission::merge::native::dispatch::{DispatchResult, DispatchRoute, DispatchTransport};
use fgit_admission::merge::native::notifications::read_source_for_kind_at;
use fgit_admission::merge::native::settlement::DeliveryRequest;
use fgit_crypto::DigestAlgorithm;
use fgit_forge::event::notification::{
    NotificationMode, NotificationTarget, NotificationTargetKind,
};
use fgit_forge::notification_delivery::{
    NotificationChannel, NotificationDeadLetterEntry, NotificationRedactionContext,
    NotificationRouteId, NotificationRouteRegistration, NotificationSuppressionReason,
    OutboundEvaluation, RecipientThreadPreference, evaluate_outbound_notification,
    render_push_digest_payload, render_smtp_rfc5322_message,
};
use fgit_forge::webhook::SsrfPolicy;
use fgit_resource::settlement::{DeliveryVerdict, ProbeVerdict};
use fgit_types::{AsciiSlug, Digest, DigestBytes, PrincipalId, RefName, RefusalCode};
use fsqlite_types::cx::Cx;

use super::push_digest::deliver_push_digest;
use super::smtp::deliver_smtp_authenticated;
use super::store::NotificationDeadLetterQueue;
use crate::{LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode};

/// Configuration for one canonical notification dispatch invocation.
#[derive(Clone, Debug)]
pub struct NotificationDispatchConfig {
    pub ssrf_policy: SsrfPolicy,
    pub attempt_timeout: Duration,
    pub send_allowance: u32,
}

impl Default for NotificationDispatchConfig {
    fn default() -> Self {
        Self {
            ssrf_policy: SsrfPolicy::STRICT,
            attempt_timeout: Duration::from_secs(5),
            send_allowance: 16,
        }
    }
}

/// Per-route observation captured during one dispatch invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationRouteObservation {
    pub route_id: NotificationRouteId,
    pub recipient: PrincipalId,
    pub channel_kind: &'static str,
    pub attempt: u32,
    pub suppressed: Option<NotificationSuppressionReason>,
    pub verdict: DeliveryVerdict,
    pub evidence: String,
}

/// Complete result of dispatching one canonical outbox obligation across
/// configured outbound notification routes.
#[derive(Debug)]
pub struct NotificationDispatchReport {
    pub dispatch: DispatchResult,
    pub observations: Vec<NotificationRouteObservation>,
}

struct NotificationDispatchTransport<'a, C> {
    node: &'a OneNode,
    request: &'a NodeRequestContext,
    destination: AsciiSlug,
    definitions: Vec<DispatchRoute>,
    routes: Vec<NotificationRouteRegistration>,
    only_route: Option<NotificationRouteId>,
    dead_letters: NotificationDeadLetterQueue,
    ssrf_policy: SsrfPolicy,
    timeout: Duration,
    clock_millis: &'a C,
    observations: Vec<NotificationRouteObservation>,
}

impl<C> NotificationDispatchTransport<'_, C> {
    fn find_route(&self, id: u64) -> Option<&NotificationRouteRegistration> {
        self.routes.iter().find(|r| r.id.0 == id)
    }
}

impl<C> DispatchTransport<Cx> for NotificationDispatchTransport<'_, C>
where
    C: Fn() -> Result<u64, RefusalCode> + Sync,
{
    fn destination(&self) -> AsciiSlug {
        self.destination
    }

    fn routes(&self) -> &[DispatchRoute] {
        &self.definitions
    }

    fn can_deliver(&self, route: u64) -> bool {
        self.only_route.is_none_or(|selected| selected.0 == route)
    }

    async fn deliver<'a>(
        &'a mut self,
        _cx: &'a Cx,
        route_id: u64,
        delivery_request: &'a DeliveryRequest<'_>,
        attempt: u32,
        checkpoint: &'a (dyn Fn() -> Result<(), RefusalCode> + Sync),
    ) -> Result<(DeliveryVerdict, Vec<u8>), RefusalCode> {
        checkpoint()?;
        let route = self
            .find_route(route_id)
            .ok_or(RefusalCode::PublicationPolicyRefused)?
            .clone();
        let now_ms = (self.clock_millis)()?;
        let now_secs = now_ms / 1_000;

        // 1. Evaluate CURRENT canonical hidden-ref policy + recipient preferences
        //    strictly BEFORE rendering any email or push-digest payload.
        //    Box::pin keeps the combined async state machine compact on 2 MiB stacks.
        let evaluation = Box::pin(self.node.evaluate_notification_for_route_in(
            self.request,
            &route,
            delivery_request,
            checkpoint,
        ))
        .await?;

        let bundle = match evaluation {
            OutboundEvaluation::Suppressed {
                reason,
                evidence_tag,
            } => {
                let verdict = match reason {
                    NotificationSuppressionReason::HiddenRefRedacted => {
                        self.dead_letters
                            .try_push(NotificationDeadLetterEntry {
                                delivery_id: delivery_request.key,
                                route_id: route.id,
                                recipient: route.recipient,
                                channel_kind: route.channel.kind_name().to_owned(),
                                target_redacted: route.channel.redacted_target(),
                                payload_root: delivery_request.payload_root,
                                attempts: attempt,
                                terminal_reason: "hidden_ref_redacted".to_owned(),
                                failed_at_unix_secs: now_secs,
                            })
                            .map_err(|_| RefusalCode::DurabilityProfileUnavailable)?;
                        DeliveryVerdict::PermanentRejection
                    }
                    _ => DeliveryVerdict::Accepted,
                };
                self.observations.push(NotificationRouteObservation {
                    route_id: route.id,
                    recipient: route.recipient,
                    channel_kind: route.channel.kind_name(),
                    attempt,
                    suppressed: Some(reason),
                    verdict,
                    evidence: evidence_tag.to_owned(),
                });
                return Ok((verdict, evidence_tag.as_bytes().to_vec()));
            }
            OutboundEvaluation::Deliver(bundle) => bundle,
        };

        // 2. Render strictly from the post-redaction AuthorizedNotificationBundle
        //    and deliver over the configured authenticated channel.
        let (verdict, evidence_bytes) = match &route.channel {
            NotificationChannel::SmtpEmail(cfg) => {
                let rendered = render_smtp_rfc5322_message(&bundle, cfg, route.mode)
                    .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
                deliver_smtp_authenticated(
                    cfg,
                    &rendered,
                    self.ssrf_policy,
                    self.timeout,
                    checkpoint,
                )?
            }
            NotificationChannel::PushDigestHttp(cfg) => {
                let rendered = render_push_digest_payload(&bundle, cfg, now_secs)
                    .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
                deliver_push_digest(
                    cfg,
                    &bundle,
                    &rendered,
                    attempt,
                    self.ssrf_policy,
                    self.timeout,
                    checkpoint,
                )?
            }
        };

        // 3. Record diagnostic dead letter on terminal rejection or final-attempt
        //    transient exhaustion (canonical settlement happens in dispatch_outbox_async).
        let is_exhausted_transient = verdict == DeliveryVerdict::TransientFailure
            && attempt >= route.retry_schedule.max_attempts;
        if verdict == DeliveryVerdict::PermanentRejection || is_exhausted_transient {
            let reason = String::from_utf8_lossy(&evidence_bytes).into_owned();
            self.dead_letters
                .try_push(NotificationDeadLetterEntry {
                    delivery_id: delivery_request.key,
                    route_id: route.id,
                    recipient: route.recipient,
                    channel_kind: route.channel.kind_name().to_owned(),
                    target_redacted: route.channel.redacted_target(),
                    payload_root: delivery_request.payload_root,
                    attempts: attempt,
                    terminal_reason: reason,
                    failed_at_unix_secs: now_secs,
                })
                .map_err(|_| RefusalCode::DurabilityProfileUnavailable)?;
        }

        self.observations.push(NotificationRouteObservation {
            route_id: route.id,
            recipient: route.recipient,
            channel_kind: route.channel.kind_name(),
            attempt,
            suppressed: None,
            verdict,
            evidence: String::from_utf8_lossy(&evidence_bytes).into_owned(),
        });
        Ok((verdict, evidence_bytes))
    }

    fn probe<'a>(
        &'a mut self,
        _cx: &'a Cx,
        _route_id: u64,
        _request: &'a DeliveryRequest<'_>,
        checkpoint: &'a (dyn Fn() -> Result<(), RefusalCode> + Sync),
    ) -> impl std::future::Future<Output = Result<(ProbeVerdict, Vec<u8>), RefusalCode>> + 'a {
        std::future::poll_fn(move |_| {
            std::task::Poll::Ready(checkpoint().map(|()| {
                (
                    ProbeVerdict::Unknown,
                    b"non-probing notification transport: recovered send outcome unknown".to_vec(),
                )
            }))
        })
    }
}

impl OneNode {
    /// Evaluates current canonical hidden-ref policy and recipient preferences
    /// for one authority-selected outbox delivery request BEFORE any payload rendering.
    pub async fn evaluate_notification_for_route_in(
        &self,
        request: &NodeRequestContext,
        route: &NotificationRouteRegistration,
        delivery_request: &DeliveryRequest<'_>,
        checkpoint: &(dyn Fn() -> Result<(), RefusalCode> + Sync),
    ) -> Result<OutboundEvaluation, RefusalCode> {
        checkpoint()?;
        let selected = Box::pin(self.materialize_admission_in(request))
            .await
            .map_err(materialization_refusal_code)?;
        let basis = selected.basis();
        let hidden_refs = &selected.snapshot().hidden_refs;
        let cancelled = || checkpoint().is_err();

        let mut threads = BTreeMap::new();
        let mut pr_disclosure_refs = BTreeMap::new();
        for kind in [
            NotificationTargetKind::Issue,
            NotificationTargetKind::Discussion,
            NotificationTargetKind::PullRequest,
        ] {
            checkpoint()?;
            let snapshot = Box::pin(read_source_for_kind_at(
                &self.authority,
                request.authority(),
                basis,
                route.recipient,
                kind,
                &cancelled,
            ))
            .await
            .map_err(admission_refusal_code)?;
            for thread in snapshot.threads {
                let target = thread.subject.target();
                let refs_cell = RefCell::new(Vec::<RefName>::new());
                let _ = thread.subject.permits_disclosure(|r| {
                    refs_cell.borrow_mut().push(r.clone());
                    true
                });
                let disclosure_refs = refs_cell.into_inner();
                if let NotificationTarget::PullRequest(pr_num) = target {
                    pr_disclosure_refs.insert(pr_num, disclosure_refs.clone());
                }
                let mode = thread
                    .preference
                    .as_ref()
                    .map_or(NotificationMode::Participating, |p| p.mode);
                let read_through = thread.preference.as_ref().and_then(|p| p.read_through);
                threads.insert(
                    target,
                    RecipientThreadPreference {
                        target,
                        mode,
                        read_through,
                        latest_version: Some(thread.subject.version()),
                        is_author: thread.subject.opened_by() == route.recipient,
                        is_participant: thread.participated,
                        is_assignee: thread.subject.assigned_to(route.recipient),
                        title: thread.subject.title().to_owned(),
                        disclosure_refs,
                    },
                );
            }
        }

        let ctx = NotificationRedactionContext {
            repository_id: self.repository_id,
            source_head: basis.id(),
            recipient: route.recipient,
            route_id: route.id,
            threads: &threads,
            pull_request_disclosure_refs: &pr_disclosure_refs,
        };
        Ok(evaluate_outbound_notification(
            &ctx,
            delivery_request.key,
            delivery_request.destination,
            delivery_request.payload_root,
            delivery_request.events,
            |r| hidden_refs.hides(r),
        ))
    }

    /// Dispatches one canonical outbox obligation across explicit active
    /// outbound notification routes, evaluating current hidden-ref redaction
    /// and recipient preferences before rendering and settling receipts canonically.
    pub async fn dispatch_notification_outbox_in<N>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        key: AsciiSlug,
        destination: AsciiSlug,
        routes: Vec<NotificationRouteRegistration>,
        config: NotificationDispatchConfig,
        limits: AdmissionLimits,
        now_millis: &N,
    ) -> Result<NotificationDispatchReport, NodeReceiveTransportRefusal>
    where
        N: Fn() -> Result<u64, RefusalCode> + Sync,
    {
        self.dispatch_notification_outbox_filtered_in(
            request,
            session,
            key,
            destination,
            routes,
            None,
            config,
            limits,
            now_millis,
        )
        .await
    }

    /// Submit the complete active route set, optionally scheduling fresh sends
    /// for just one member. Unscheduled members keep their canonical state.
    /// Recovery of uncertain sends and final settlement still cover the plan.
    pub async fn dispatch_notification_outbox_filtered_in<N>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        key: AsciiSlug,
        destination: AsciiSlug,
        routes: Vec<NotificationRouteRegistration>,
        only_route: Option<NotificationRouteId>,
        config: NotificationDispatchConfig,
        limits: AdmissionLimits,
        now_millis: &N,
    ) -> Result<NotificationDispatchReport, NodeReceiveTransportRefusal>
    where
        N: Fn() -> Result<u64, RefusalCode> + Sync,
    {
        if routes.is_empty() || routes.len() > fgit_admission::merge::native::dispatch::MAX_ROUTES {
            return Err(NodeReceiveTransportRefusal::Admission(Box::new(
                fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::PublicationPolicyRefused,
                ),
            )));
        }
        let mut ordered = routes;
        ordered.sort_by_key(|r| r.id);
        if ordered.windows(2).any(|pair| pair[0].id == pair[1].id)
            || only_route.is_some_and(|id| !ordered.iter().any(|route| route.id == id))
        {
            return Err(NodeReceiveTransportRefusal::Admission(Box::new(
                fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::PublicationPolicyRefused,
                ),
            )));
        }
        let incarnation = self.repository_incarnation_id();
        let mut definitions = Vec::with_capacity(ordered.len());
        for route in &ordered {
            if !route.active || route.validate().is_err() {
                return Err(NodeReceiveTransportRefusal::Admission(Box::new(
                    fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::PublicationPolicyRefused,
                    ),
                )));
            }
            // Use the same policy for the immutable plan and the live socket
            // checks. Never adopt an unbound pre-upgrade digest on a retry.
            let scope = route.non_secret_binding(incarnation.as_bytes());
            let binding_raw = match &route.channel {
                NotificationChannel::PushDigestHttp(_) => {
                    crate::webhook::canonical_http_route_binding(&scope, config.ssrf_policy)
                }
                NotificationChannel::SmtpEmail(_) => {
                    crate::webhook::canonical_smtp_route_binding(&scope, config.ssrf_policy)
                }
            };
            let binding_bytes = DigestBytes::try_new(&binding_raw).map_err(|_| {
                NodeReceiveTransportRefusal::Admission(Box::new(
                    fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::EvidenceInvalid,
                    ),
                ))
            })?;
            definitions.push(DispatchRoute {
                id: route.id.0,
                binding: Digest::new(DigestAlgorithm::Sha256.id(), binding_bytes),
                max_attempts: route.retry_schedule.max_attempts,
                initial_delay_millis: route
                    .retry_schedule
                    .initial_delay
                    .as_nanos()
                    .div_ceil(1_000_000) as u64,
                max_delay_millis: route
                    .retry_schedule
                    .max_delay
                    .as_nanos()
                    .div_ceil(1_000_000) as u64,
            });
        }
        let dead_letters = self
            .notification_route_store()
            .map_err(|_| {
                NodeReceiveTransportRefusal::Admission(Box::new(
                    fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::DurabilityProfileUnavailable,
                    ),
                ))
            })?
            .dead_letters();

        let mut transport = NotificationDispatchTransport {
            node: self,
            request,
            destination,
            definitions,
            routes: ordered,
            only_route,
            dead_letters,
            ssrf_policy: config.ssrf_policy,
            timeout: config.attempt_timeout,
            clock_millis: now_millis,
            observations: Vec::new(),
        };

        let dispatch = Box::pin(self.dispatch_forge_outbox_in(
            request,
            session,
            key,
            &mut transport,
            config.send_allowance,
            limits,
            now_millis,
        ))
        .await?;

        Ok(NotificationDispatchReport {
            dispatch,
            observations: transport.observations,
        })
    }
}

/// Wall-clock unix milliseconds helper for default dispatch callers.
pub fn current_unix_millis() -> Result<u64, RefusalCode> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
    u64::try_from(dur.as_millis()).map_err(|_| RefusalCode::ResourceBudgetExceeded)
}

fn admission_refusal_code(error: fgit_admission::AdmissionError) -> RefusalCode {
    match error.into_projection_unavailable(RefusalCode::EvidenceInvalid) {
        fgit_admission::ProjectionFailure::Unavailable(code)
        | fgit_admission::ProjectionFailure::Refuse(code) => code,
    }
}

fn materialization_refusal_code(error: crate::AdmissionMaterializationRefusal) -> RefusalCode {
    match error {
        crate::AdmissionMaterializationRefusal::Delivery(inner) => admission_refusal_code(*inner),
        crate::AdmissionMaterializationRefusal::Cancelled => RefusalCode::CancellationInProgress,
        crate::AdmissionMaterializationRefusal::CanonicalRoot(code) => code,
        crate::AdmissionMaterializationRefusal::Resource(_)
        | crate::AdmissionMaterializationRefusal::CacheGrant(_)
        | crate::AdmissionMaterializationRefusal::CacheContainment => {
            RefusalCode::ResourceBudgetExceeded
        }
        crate::AdmissionMaterializationRefusal::ExactBasisMismatch
        | crate::AdmissionMaterializationRefusal::RepositoryMismatch { .. } => {
            RefusalCode::AuthorityReceiptStale
        }
        crate::AdmissionMaterializationRefusal::UnboundHeadLayout { .. }
        | crate::AdmissionMaterializationRefusal::CheckpointTransition(_) => {
            RefusalCode::EvidenceInvalid
        }
        crate::AdmissionMaterializationRefusal::CanonicalFrame(_) => {
            RefusalCode::CanonicalFramingInvalid
        }
        _ => RefusalCode::EvidenceMissing,
    }
}
