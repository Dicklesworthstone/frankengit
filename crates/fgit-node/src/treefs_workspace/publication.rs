//! Native publication of a reviewed workspace candidate.
//!
//! A bundle is untrusted transport, never authority. The caller independently
//! names the branch, expected old commit and reviewed new commit. This adapter
//! binds the envelope to those expectations, then uses production quarantine.
//! The shared quarantine helper publishes nothing: a merge must continue into
//! coupled forge admission, never through the ordinary source-only publisher.

#[path = "bundle_review.rs"]
mod bundle_review;
#[path = "rebase_apply.rs"]
mod rebase_apply;
pub use bundle_review::BundleInspectionRefusal;

use super::{NodeWorkspaceRefusal, workspace_request_live};
use crate::VerifiedFabricPackSource;
use crate::agent_credentials::{SourcePublicationProof, SourcePublicationRequest};
use crate::quarantine_validator::ProductionReceiveQuarantineHandoff;
use crate::receive_staging::ReceiveStaging;
use crate::{LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode};
use fgit_admission::evidence::AdmissionAuthentication;
use fgit_admission::{
    AdmissionContext, AdmissionLimits, AdmissionResult, BasisBoundValidatedReceive, CommandOutcome,
    SessionMapping,
};
use fgit_authority::{
    ExpectedOld, IdempotencyKey, MAX_IDEMPOTENCY_KEY_BYTES, OutcomeLookup, ProposedNew,
    RECEIVE_ADMISSION_SCHEMA, RefCommand, SealAttempt, SemanticRequest,
};
use fgit_git_object::{
    AcceptanceProfile, ObjectType, ParseLimits, ParsedObject, parse_object_body,
};
use fgit_object_fabric::ObjectKind;
use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, PrincipalId, RefName};
use fgit_wire::receive::{ReceiveContext, ReceiveLimits, ReceivePack, SignedPushProfile};
use fgit_wire::{Capabilities, GitObjectFormat, Packet, encode_packets};
use std::cell::Cell;

const MAX_BUNDLE_BYTES: usize = 128 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_PREREQUISITES: usize = 64;
const MAX_CANDIDATE_BYTES: usize = 2 * 1024 * 1024;

const fn invalid(reason: &'static str) -> NodeWorkspaceRefusal {
    NodeWorkspaceRefusal::InvalidWorkspaceCandidate(reason)
}

pub(super) fn receive_error(error: impl Into<NodeReceiveTransportRefusal>) -> NodeWorkspaceRefusal {
    NodeWorkspaceRefusal::WorkspacePublication(Box::new(error.into()))
}

/// Header parsing never claims that the pack or its prerequisites are verified.
struct CandidateEnvelope<'a> {
    format: GitHashAlgorithm,
    prerequisites: Vec<GitOid>,
    candidate: GitOid,
    reference: RefName,
    pack: &'a [u8],
}

impl<'a> CandidateEnvelope<'a> {
    /// The original workspace contract stays exactly one prerequisite.
    fn parse(input: &'a [u8]) -> Result<Self, NodeWorkspaceRefusal> {
        Self::parse_bounded(input, 1)
    }

    fn parse_bounded(
        input: &'a [u8],
        maximum_prerequisites: usize,
    ) -> Result<Self, NodeWorkspaceRefusal> {
        Self::parse_profile(input, maximum_prerequisites, false)
    }

    // Only the explicit rebase profile accepts an entirely dropped series
    // whose advertised tip is exactly its one prerequisite. Workspace/merge
    // profiles retain their original, stricter envelope contract.
    fn parse_profile(
        input: &'a [u8],
        maximum_prerequisites: usize,
        allow_prerequisite_tip: bool,
    ) -> Result<Self, NodeWorkspaceRefusal> {
        if maximum_prerequisites == 0 || maximum_prerequisites > MAX_PREREQUISITES {
            return Err(invalid("invalid bundle prerequisite limit"));
        }
        if input.len() > MAX_BUNDLE_BYTES {
            return Err(invalid("bundle exceeds the 128 MiB input limit"));
        }
        let mut offset = 0;
        let format = match header_line(input, &mut offset)? {
            b"# v2 git bundle" => GitHashAlgorithm::Sha1,
            b"# v3 git bundle" => match header_line(input, &mut offset)? {
                b"@object-format=sha1" => GitHashAlgorithm::Sha1,
                b"@object-format=sha256" => GitHashAlgorithm::Sha256,
                _ => {
                    return Err(invalid(
                        "v3 requires exactly one supported object-format capability",
                    ));
                }
            },
            _ => return Err(invalid("expected a Git bundle v2 or v3 signature")),
        };
        let mut prerequisites = Vec::new();
        let mut record = header_line(input, &mut offset)?;
        while let Some(prerequisite) = record.strip_prefix(b"-") {
            if prerequisites.len() == maximum_prerequisites {
                return Err(invalid("bundle exceeds its prerequisite count limit"));
            }
            let (id, _comment) = split_oid(prerequisite, format)?;
            // Comments have no semantic meaning; identities must be unique.
            if prerequisites.contains(&id) {
                return Err(invalid("duplicate bundle prerequisite"));
            }
            prerequisites
                .try_reserve(1)
                .map_err(|_| invalid("bundle prerequisite allocation refused"))?;
            prerequisites.push(id);
            record = header_line(input, &mut offset)?;
        }
        if prerequisites.is_empty() {
            return Err(invalid("at least one prerequisite commit is required"));
        }
        let (candidate, name) = split_oid(record, format)?;
        let reference =
            RefName::try_new(name).map_err(|_| invalid("invalid candidate reference"))?;
        if !reference.as_bytes().starts_with(b"refs/heads/") {
            return Err(invalid("candidate publication requires a branch reference"));
        }
        if !header_line(input, &mut offset)?.is_empty() {
            return Err(invalid("only one advertised branch is supported"));
        }
        if !allow_prerequisite_tip && prerequisites.contains(&candidate) {
            return Err(invalid("candidate cannot also be a prerequisite"));
        }
        let pack = &input[offset..];
        if pack.is_empty() {
            return Err(invalid("bundle has no pack"));
        }
        Ok(Self {
            format,
            prerequisites,
            candidate,
            reference,
            pack,
        })
    }

    fn bind(
        &self,
        format: GitHashAlgorithm,
        reference: &RefName,
        base: GitOid,
        candidate: GitOid,
    ) -> Result<(), NodeWorkspaceRefusal> {
        if self.format != format || base.algorithm() != format || candidate.algorithm() != format {
            return Err(NodeWorkspaceRefusal::ObjectFormatMismatch);
        }
        if &self.reference != reference {
            return Err(invalid(
                "bundle branch differs from the explicitly requested branch",
            ));
        }
        if !self.prerequisites.contains(&base) {
            return Err(invalid(
                "bundle prerequisites omit the expected target-before commit",
            ));
        }
        if self.candidate != candidate {
            return Err(invalid(
                "bundle tip differs from the reviewed candidate commit",
            ));
        }
        Ok(())
    }
}

fn header_line<'a>(input: &'a [u8], offset: &mut usize) -> Result<&'a [u8], NodeWorkspaceRefusal> {
    let end = input.len().min(MAX_HEADER_BYTES);
    let remaining = input
        .get(*offset..end)
        .ok_or_else(|| invalid("bundle header exceeds its byte limit"))?;
    let length = remaining
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| invalid("unterminated or oversized bundle header"))?;
    let line = &remaining[..length];
    *offset += length + 1;
    Ok(line)
}

fn split_oid(
    line: &[u8],
    format: GitHashAlgorithm,
) -> Result<(GitOid, &[u8]), NodeWorkspaceRefusal> {
    let width = format.digest_len() * 2;
    if line.get(width) != Some(&b' ') {
        return Err(invalid("malformed bundle object record"));
    }
    let text = std::str::from_utf8(&line[..width])
        .map_err(|_| invalid("bundle object ID is not hexadecimal"))?;
    let oid = GitOid::from_hex(format, text)
        .map_err(|_| invalid("bundle object ID is not canonical native hexadecimal"))?;
    if oid.is_zero() {
        return Err(invalid("zero is not a candidate or prerequisite object ID"));
    }
    Ok((oid, &line[width + 1..]))
}

impl OneNode {
    /// Publish one independently reviewed, single-parent workspace candidate.
    ///
    /// The local owner authorizes `principal_id`; it is never read from bundle
    /// bytes. The exactly-one-prerequisite workspace profile is unchanged even
    /// though the common merge intake helper supports a bounded frontier.
    /// The exact expected-old condition survives into canonical admission, so
    /// retries can recover their original decision after the ref has moved,
    /// serving has stopped, or intake quota has been exhausted. Recovery binds
    /// the header and sealed request; it does not revalidate a transport pack
    /// or grant a fresh bundle-verification receipt. New operations still pass
    /// every current gate, production quarantine and single-parent validation.
    /// New objects remain in private synced custody through these checks and
    /// are placed only when admission prepares a commit.
    /// Staging is not publication and an infrastructure error is not evidence
    /// of non-commit.
    pub async fn apply_workspace_bundle_durable_in(
        &self,
        request: &NodeRequestContext,
        principal_id: PrincipalId,
        idempotency_key: &[u8],
        reference: &RefName,
        expected_base: GitOid,
        expected_candidate: GitOid,
        input: &[u8],
    ) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
        let _stage_guard = self.pipeline_budget.begin_stage(
            crate::pipeline_budget::PipelineKind::ReceivePackPush,
            "fsqlite",
        );
        self.apply_workspace_bundle_with_authentication_in(
            request,
            principal_id,
            idempotency_key,
            reference,
            expected_base,
            expected_candidate,
            input,
            AdmissionAuthentication::OperatorAssertion,
        )
        .await
    }

    /// Carry verified transport facts through the same bounded candidate and
    /// immutable retry checks as the public operator entry point.
    pub(crate) async fn apply_workspace_bundle_with_authentication_in(
        &self,
        request: &NodeRequestContext,
        principal_id: PrincipalId,
        idempotency_key: &[u8],
        reference: &RefName,
        expected_base: GitOid,
        expected_candidate: GitOid,
        input: &[u8],
        authentication: AdmissionAuthentication,
    ) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
        self.apply_workspace_bundle_profile_in(
            request,
            principal_id,
            idempotency_key,
            reference,
            expected_base,
            expected_candidate,
            input,
            authentication,
            None,
        )
        .await
    }

    /// Apply one exact single-parent candidate under an independently issued
    /// sponsored source-publication grant. The request owns the agent, sponsor,
    /// original key and deadline; no public attribution is accepted as authority.
    /// Current ref/path scope and ordinary branch protections are evaluated at
    /// every deciding basis. This does not grant branch creation, Git receive,
    /// review, merge, or publication of a multi-commit bundle.
    pub async fn apply_agent_workspace_bundle_in(
        &self,
        request: &NodeRequestContext,
        publication: &SourcePublicationRequest<'_>,
        reference: &RefName,
        expected_base: GitOid,
        expected_candidate: GitOid,
        input: &[u8],
    ) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
        publication.check_context(self, request)?;
        publication.check_input(input.len())?;
        let operation = self.apply_workspace_bundle_profile_in(
            request,
            publication.principal(),
            publication.key().as_bytes(),
            reference,
            expected_base,
            expected_candidate,
            input,
            publication.authentication(),
            Some(publication),
        );
        publication.drive_in(self, request, operation).await
    }

    async fn apply_workspace_bundle_profile_in(
        &self,
        request: &NodeRequestContext,
        principal_id: PrincipalId,
        idempotency_key: &[u8],
        reference: &RefName,
        expected_base: GitOid,
        expected_candidate: GitOid,
        input: &[u8],
        authentication: AdmissionAuthentication,
        publication: Option<&SourcePublicationRequest<'_>>,
    ) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
        if idempotency_key.len() > MAX_IDEMPOTENCY_KEY_BYTES {
            return Err(invalid("invalid bounded idempotency key"));
        }
        let key = IdempotencyKey::new(idempotency_key.to_vec())
            .map_err(|_| invalid("invalid bounded idempotency key"))?;
        // Header binding is independent of mutable policy and object retention.
        // A recovered terminal result confirms the sealed ref operation, not
        // the integrity or provenance of a newly supplied transport encoding.
        let envelope = CandidateEnvelope::parse(input)?;
        envelope.bind(
            self.object_format,
            reference,
            expected_base,
            expected_candidate,
        )?;
        if let Some(result) = self
            .recover_source_publication_in(
                request,
                principal_id,
                &key,
                reference,
                expected_base,
                expected_candidate,
            )
            .await?
        {
            return Ok(result);
        }
        self.receive_publication_admitted().map_err(receive_error)?;
        self.push_quota
            .evaluate(&principal_id)
            .map_err(receive_error)?;
        let mut capacity_guard = self
            .reserve_capacity_before_quarantine_for_principal_in(
                request,
                principal_id,
                &authentication,
                u64::try_from(input.len()).unwrap_or(u64::MAX),
            )
            .await
            .map_err(receive_error)?;
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        if let Some(publication) = publication {
            publication.check_context(self, request)?;
        }
        let staging = ReceiveStaging::default();
        let (validated, parse_limits) = self
            .quarantine_bound_envelope_in(
                request,
                reference,
                expected_base,
                &envelope,
                &[],
                Some(&staging),
            )
            .await?;
        // Candidate-specific validation reads this request's private custody.
        // A rejected shape or stale ref never needs permanent object placement.
        let quarantine_object_limit = parse_limits.max_object_bytes;
        {
            let exhaustion = Cell::new(None);
            let source = VerifiedFabricPackSource {
                fabric: &self.fabric,
                object_format: self.object_format,
                maximum_object_bytes: quarantine_object_limit.min(MAX_CANDIDATE_BYTES),
                database_context: request.authority(),
                database_exhaustion: &exhaustion,
                session_is_live: None,
            }
            .with_staging(&staging);
            let candidate = source.read_object(&expected_candidate);
            if !workspace_request_live(request) || exhaustion.get().is_some() {
                return Err(NodeWorkspaceRefusal::Cancelled {
                    exhaustion: exhaustion.get(),
                });
            }
            let (kind, body) =
                candidate.map_err(|_| invalid("candidate bytes could not be verified"))?;
            if kind != ObjectType::Commit {
                return Err(invalid("candidate must identify a commit"));
            }
            check_candidate_commit(&body, expected_base, parse_limits)?;
        }
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        let staged_delta_bytes = staging.staged_physical_bytes();
        if let Some(guard) = capacity_guard.as_mut() {
            guard
                .refine_after_quarantine(staged_delta_bytes)
                .map_err(Self::map_capacity_error)
                .map_err(receive_error)?;
        }
        let scoped = if let Some(publication) = publication {
            publication.check_context(self, request)?;
            // The verifier reads actual canonical and privately staged Git
            // bytes. Neither a patch summary nor a caller path list can select
            // the scoped source-publication exception.
            let paths = {
                use fgit_admission::merge::native::objects::MergeObjectLimits;
                use fgit_admission::merge::native::protection::path_reviews::verify_source_paths;
                let exhaustion = Cell::new(None);
                let limits = MergeObjectLimits {
                    max_object_bytes: quarantine_object_limit
                        .min(MergeObjectLimits::default().max_object_bytes),
                    ..MergeObjectLimits::default()
                };
                let live = || publication.check_context(self, request).is_ok();
                let source = VerifiedFabricPackSource {
                    fabric: &self.fabric,
                    object_format: self.object_format,
                    maximum_object_bytes: limits.max_object_bytes,
                    database_context: request.authority(),
                    database_exhaustion: &exhaustion,
                    session_is_live: Some(&live),
                }
                .with_staging(&staging);
                let verified = verify_source_paths(
                    &source,
                    expected_base,
                    expected_candidate,
                    limits,
                    &mut || live(),
                );
                publication.check_context(self, request)?;
                if exhaustion.get().is_some() {
                    return Err(NodeWorkspaceRefusal::Cancelled {
                        exhaustion: exhaustion.get(),
                    });
                }
                verified.map_err(|failure| {
                    let (fgit_admission::ProjectionFailure::Refuse(code)
                    | fgit_admission::ProjectionFailure::Unavailable(code)) = failure;
                    receive_error(NodeReceiveTransportRefusal::Admission(Box::new(
                        fgit_admission::AdmissionError::AsyncProjectionUnavailable(code),
                    )))
                })?
            };
            Some(publication.bind_paths(reference, paths))
        } else {
            None
        };
        let result = self
            .publish_reviewed_candidate_in(
                request,
                crate::AuthenticatedReceiveSession::new(principal_id, key)
                    .with_authentication(authentication),
                scoped.as_ref(),
                reference,
                expected_base,
                &envelope,
                &staging,
                validated,
            )
            .await?;
        self.settle_object_and_forge_capacity_guard_in(
            request,
            capacity_guard,
            Self::first_committed_rcr_id(&result),
            staged_delta_bytes,
            0,
        )
        .await;
        Ok(result)
    }

    /// Publish a reviewed candidate that is `validated` and held in `staging`.
    ///
    /// Another transaction may be published first. The same envelope is then
    /// checked again at the newer head, destination and prerequisites included,
    /// and is never refused for having lost (section 5.2 of the normative
    /// contract, frankengit-dbez4). What the caller read from the candidate's
    /// own commits still holds, because their names commit to their bytes. That
    /// includes the changed paths of an agent's `scoped` publication; admission
    /// checks the agent's grant against them at every head. If every round is
    /// lost, nothing is decided and [`NodeWorkspaceRefusal::is_overtaken`]
    /// tells the caller so.
    async fn publish_reviewed_candidate_in(
        &self,
        request: &NodeRequestContext,
        authenticated: crate::AuthenticatedReceiveSession,
        scoped: Option<&SourcePublicationProof>,
        reference: &RefName,
        expected_old: GitOid,
        envelope: &CandidateEnvelope<'_>,
        staging: &ReceiveStaging,
        mut validated: BasisBoundValidatedReceive,
    ) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
        let principal_id = authenticated.principal_id();
        let key = authenticated.client_idempotency_key().clone();
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id,
            idempotency_key: key.clone(),
            object_format: self.object_format,
        };
        let session = LoopbackReceiveSession::Authenticated(authenticated);
        let limits = AdmissionLimits::default();
        let mut rounds = 1..limits.max_cas_replans;
        let error = loop {
            validated = validated.returning_a_moved_basis();
            #[cfg(test)]
            crate::tests::rival_publication::publish_next(self).await;
            let admitted = if let Some(proof) = scoped {
                Box::pin(self.admit_basis_bound_scoped_source_receive_in(
                    request,
                    &context,
                    &validated,
                    Some(staging),
                    proof,
                    limits,
                ))
                .await
                .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)))
            } else {
                Box::pin(self.admit_basis_bound_loopback_receive_publishing_in(
                    request,
                    &session,
                    &validated,
                    limits,
                    Some(staging),
                ))
                .await
            };
            let error = match admitted.map_err(receive_error) {
                Ok(result) => return Ok(result),
                Err(error) => error,
            };
            if !error.is_overtaken() || rounds.next().is_none() {
                break error;
            }
            #[cfg(test)]
            crate::tests::rival_publication::publish_before_checks(self).await;
            validated = match self
                .quarantine_bound_envelope_in(
                    request,
                    reference,
                    expected_old,
                    envelope,
                    &[],
                    Some(staging),
                )
                .await
            {
                Ok((newer, _)) => newer,
                // Without the newer head the last answer stands.
                Err(NodeWorkspaceRefusal::Authority(_)) => break error,
                Err(refused) => break refused,
            };
        };
        // The same request, sent twice, may have been decided during these
        // checks. That decision is the answer, not what they found since.
        if workspace_request_live(request)
            && let Ok(Some(result)) = self
                .recover_source_publication_in(
                    request,
                    principal_id,
                    &key,
                    reference,
                    expected_old,
                    envelope.candidate,
                )
                .await
        {
            return Ok(result);
        }
        Err(error)
    }

    /// Observe the original terminal outcome of one reviewed workspace update.
    ///
    /// This is an explicitly authorized local-owner read. The caller supplies
    /// the original principal, key, branch, base and candidate independently;
    /// neither local artifact bytes nor a current branch tip select them.
    /// The exact same semantic request as ordinary workspace admission derives
    /// the transaction. Its authenticated outcome and original immutable seal
    /// must agree before a terminal result is returned.
    ///
    /// No bundle, candidate objects, serving state or current policy is needed
    /// to recover an existing decision. This method never binds a key, creates
    /// a seal, stages objects, admits a transaction or executes a workflow.
    /// `None` means no terminal outcome was established for these selectors; it
    /// is not evidence of non-commit and never authorizes another submission.
    pub async fn recover_workspace_bundle_publication_in(
        &self,
        request: &NodeRequestContext,
        principal_id: PrincipalId,
        idempotency_key: &[u8],
        reference: &RefName,
        expected_base: GitOid,
        expected_candidate: GitOid,
    ) -> Result<Option<AdmissionResult>, NodeWorkspaceRefusal> {
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        if expected_base.algorithm() != self.object_format
            || expected_candidate.algorithm() != self.object_format
        {
            return Err(NodeWorkspaceRefusal::ObjectFormatMismatch);
        }
        if !reference.as_bytes().starts_with(b"refs/heads/")
            || expected_base.is_zero()
            || expected_candidate.is_zero()
            || expected_base == expected_candidate
        {
            return Err(invalid("invalid original workspace publication selectors"));
        }
        if idempotency_key.len() > MAX_IDEMPOTENCY_KEY_BYTES {
            return Err(invalid("invalid bounded idempotency key"));
        }
        let key = IdempotencyKey::new(idempotency_key.to_vec())
            .map_err(|_| invalid("invalid bounded idempotency key"))?;
        let attempt = self.source_publication_attempt(
            principal_id,
            &key,
            reference,
            expected_base,
            expected_candidate,
        )?;
        let failure =
            |error| receive_error(NodeReceiveTransportRefusal::Admission(Box::new(error)));
        let (tx_id, expected_seal) = attempt.derive().map_err(|error| failure(error.into()))?;
        let outcome = self
            .resolve_outcome_checkpointed_in(request, tx_id)
            .await
            .map_err(|error| failure(error.into()))?;
        let OutcomeLookup::Decided(terminal) = outcome else {
            return Ok(None);
        };
        let stored = fgit_authority::read_seal_async(
            &self.authority,
            request.authority(),
            self.tenant_id,
            self.repository_id,
            tx_id,
        )
        .await
        .map_err(|error| failure(error.into()))?;
        if stored.as_ref() != Some(&expected_seal) {
            return Err(invalid(
                "original workspace publication seal is unavailable or differs",
            ));
        }
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        Ok(Some(AdmissionResult {
            session: SessionMapping {
                atomic: true,
                tx_ids: vec![tx_id],
            },
            commands: vec![CommandOutcome { tx_id, terminal }],
        }))
    }

    // Both submitting retries and passive observation must derive the same
    // ordinary request. Agent/check provenance cannot split its identity.
    fn source_publication_attempt(
        &self,
        principal_id: PrincipalId,
        key: &IdempotencyKey,
        reference: &RefName,
        expected_old: GitOid,
        candidate: GitOid,
    ) -> Result<SealAttempt, NodeWorkspaceRefusal> {
        let semantic = SemanticRequest::build(
            RECEIVE_ADMISSION_SCHEMA,
            self.object_format,
            true,
            vec![RefCommand {
                name: reference.clone(),
                expected_old: ExpectedOld::Exactly(expected_old),
                proposed_new: ProposedNew::Update(candidate),
                force: false,
            }],
            vec![],
            vec![],
        )
        .map_err(|_| invalid("invalid source publication request"))?;
        Ok(SealAttempt {
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            authenticated_principal_id: principal_id,
            idempotency_key: key.clone(),
            request: semantic,
        })
    }

    /// Recover only the canonical single-ref receive decision. Shared by
    /// reviewed source-only publication adapters, never coupled forge effects.
    /// An unresolved attempt acquires no seal here: normal admission remains
    /// responsible for validation, sealing and publication of new work.
    pub(super) async fn recover_source_publication_in(
        &self,
        request: &NodeRequestContext,
        principal_id: PrincipalId,
        key: &IdempotencyKey,
        reference: &RefName,
        expected_old: GitOid,
        candidate: GitOid,
    ) -> Result<Option<AdmissionResult>, NodeWorkspaceRefusal> {
        let attempt =
            self.source_publication_attempt(principal_id, key, reference, expected_old, candidate)?;
        let failure =
            |error| receive_error(NodeReceiveTransportRefusal::Admission(Box::new(error)));
        let (tx_id, _) = attempt.derive().map_err(|error| failure(error.into()))?;
        let outcome = self
            .resolve_outcome_checkpointed_in(request, tx_id)
            .await
            .map_err(|error| failure(error.into()))?;
        let OutcomeLookup::Decided(terminal) = outcome else {
            return Ok(None);
        };
        fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
            .await
            .map_err(|error| failure(error.into()))?;
        Ok(Some(AdmissionResult {
            session: SessionMapping {
                atomic: true,
                tx_ids: vec![tx_id],
            },
            commands: vec![CommandOutcome { tx_id, terminal }],
        }))
    }

    /// Quarantine verified bundle objects WITHOUT admitting its source request.
    /// Production bundle publishers retain private custody in `staging` until
    /// native admission has prepared every coupled effect. `None` is reserved
    /// for existing-object adapters that explicitly own earlier placement.
    /// Callers enforce authentication, intake policy and quota before entering.
    /// Every prerequisite (up to 64) must be an authority-selected commit, and
    /// the reviewed target-before commit must be among them. Ordinary Git merge
    /// bundles can list both target and common-base boundary commits.
    ///
    /// Additional named refs are disclosure guards, not freshness checks.
    /// Exact old/source conditions belong inside canonical admission so a
    /// terminal retry still recovers after the repository advances.
    pub(super) async fn quarantine_reviewed_bundle_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_base: GitOid,
        expected_candidate: GitOid,
        input: &[u8],
        additional_visible_refs: &[RefName],
        staging: Option<&ReceiveStaging>,
    ) -> Result<(BasisBoundValidatedReceive, ParseLimits), NodeWorkspaceRefusal> {
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        let envelope = CandidateEnvelope::parse_bounded(input, MAX_PREREQUISITES)?;
        envelope.bind(
            self.object_format,
            reference,
            expected_base,
            expected_candidate,
        )?;
        self.quarantine_bound_envelope_in(
            request,
            reference,
            expected_base,
            &envelope,
            additional_visible_refs,
            staging,
        )
        .await
    }

    // `expected_old` is the ref lease, not necessarily a pack prerequisite.
    // They coincide for workspace/merge input but differ for rebase: the
    // source ref is leased while onto is the bundle's prerequisite. Checked
    // agent creation passes the wire's zero lease through the bounded helper;
    // its independently verified history parent remains a real prerequisite.
    async fn quarantine_bound_envelope_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_old: GitOid,
        envelope: &CandidateEnvelope<'_>,
        additional_visible_refs: &[RefName],
        staging: Option<&ReceiveStaging>,
    ) -> Result<(BasisBoundValidatedReceive, ParseLimits), NodeWorkspaceRefusal> {
        self.quarantine_bound_envelope_with_bounds_in(
            request,
            reference,
            expected_old,
            envelope,
            additional_visible_refs,
            staging,
            None,
        )
        .await
    }

    async fn quarantine_bound_envelope_with_bounds_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_old: GitOid,
        envelope: &CandidateEnvelope<'_>,
        additional_visible_refs: &[RefName],
        staging: Option<&ReceiveStaging>,
        pack_bounds: Option<(u32, usize)>,
    ) -> Result<(BasisBoundValidatedReceive, ParseLimits), NodeWorkspaceRefusal> {
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeWorkspaceRefusal::Authority(Box::new(error)))?;
        if materialized
            .snapshot()
            .hidden_refs
            .hides(reference.as_bytes())
            || additional_visible_refs
                .iter()
                .any(|name| materialized.snapshot().hidden_refs.hides(name.as_bytes()))
        {
            return Err(NodeWorkspaceRefusal::RefUnavailable);
        }
        for prerequisite in &envelope.prerequisites {
            if !workspace_request_live(request) {
                return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
            }
            if !materialized
                .selected_closure()
                .closure()
                .objects()
                .contains(prerequisite)
            {
                return Err(invalid(
                    "prerequisite is outside the authority-selected history",
                ));
            }
            let object = self
                .read_git_object(*prerequisite)
                .map_err(|error| NodeWorkspaceRefusal::WorkspaceCandidateRead(Box::new(error)))?;
            if object.envelope().object_kind() != ObjectKind::Commit {
                return Err(invalid("prerequisite must identify a commit"));
            }
        }
        let mut limits = ReceiveLimits::default();
        limits.pack.max_input_bytes = MAX_BUNDLE_BYTES;
        limits.pack.max_total_expanded_bytes = MAX_BUNDLE_BYTES;
        if let Some((objects, expanded_bytes)) = pack_bounds {
            limits.pack.max_entries = limits.pack.max_entries.min(objects);
            limits.pack.max_total_expanded_bytes =
                limits.pack.max_total_expanded_bytes.min(expanded_bytes);
            limits.pack.max_object_bytes = limits.pack.max_object_bytes.min(expanded_bytes);
        }
        limits.pack.max_object_bytes = limits
            .pack
            .max_object_bytes
            .min(usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX));
        let parse_limits = ParseLimits {
            max_object_bytes: limits.pack.max_object_bytes,
            tree_reference_bytes: self.object_format.digest_len(),
            ..ParseLimits::default()
        };
        let capabilities = format!(
            "report-status atomic object-format={}",
            self.object_format.as_str()
        );
        let advertised = Capabilities::parse_v1(capabilities.as_bytes(), &limits.wire)
            .map_err(|_| invalid("could not construct receive capabilities"))?;
        let wire_format = match self.object_format {
            GitHashAlgorithm::Sha1 => GitObjectFormat::Sha1,
            GitHashAlgorithm::Sha256 => GitObjectFormat::Sha256,
        };
        let mut command = format!("{expected_old} {} ", envelope.candidate).into_bytes();
        command.extend_from_slice(reference.as_bytes());
        command.push(0);
        command.extend_from_slice(capabilities.as_bytes());
        let prefix = encode_packets(&[Packet::Data(command), Packet::Flush], &limits.wire)
            .map_err(|_| invalid("could not encode the bounded ref command"))?;
        let validator = self
            .production_quarantine_validator(
                &materialized,
                limits.pack.clone(),
                parse_limits.clone(),
            )
            .map_err(|code| {
                receive_error(fgit_wire::receive::ReceiveError::AuthoritativeRefusal(code))
            })?
            .for_reviewed_candidate();
        let validator = match staging {
            Some(staging) => validator.with_receive_staging(staging),
            None => validator,
        };
        let context =
            ReceiveContext::new(wire_format, advertised, limits, SignedPushProfile::Refuse)
                .map_err(receive_error)?;
        let mut receive = ReceivePack::new(context).map_err(receive_error)?;
        receive.push_bytes(&prefix).map_err(receive_error)?;
        receive.push_bytes(envelope.pack).map_err(receive_error)?;
        let mut handoff =
            ProductionReceiveQuarantineHandoff::new(validator, materialized.basis().clone());
        let mut live = || workspace_request_live(request);
        receive
            .finish_with_handoff(&mut handoff, &mut live)
            .map_err(receive_error)?;
        let validated = handoff.into_validated_receive().map_err(receive_error)?;
        drop(receive);
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        Ok((validated, parse_limits))
    }

    /// Checked-agent intake retains exactly the same production quarantine and
    /// private staging custody as ordinary workspace publication. In addition,
    /// actual verified commit/export bodies must match the ECC-bound inputs.
    pub(crate) async fn quarantine_agent_ref_transaction_in<A: fgit_crypto::GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        transaction: &fgit_agent::AgentRefTransaction<A>,
        export: &fgit_treefs::ExportPlan<A>,
        input: &[u8],
        candidate_body_sha256: &[u8; 32],
        staging: &ReceiveStaging,
    ) -> Result<BasisBoundValidatedReceive, NodeWorkspaceRefusal> {
        use fgit_crypto::NativeObjectIdentity;

        let semantic = transaction.semantic_request();
        let [command] = semantic.ref_commands() else {
            return Err(invalid(
                "checked agent publication requires exactly one ref command",
            ));
        };
        let ProposedNew::Update(candidate) = &command.proposed_new else {
            return Err(invalid(
                "checked agent publication requires a branch creation or update",
            ));
        };
        let expected = SemanticRequest::build(
            RECEIVE_ADMISSION_SCHEMA,
            self.object_format,
            true,
            vec![command.clone()],
            Vec::new(),
            Vec::new(),
        )
        .map_err(|_| invalid("invalid checked agent semantic request"))?;
        if semantic != &expected || command.force {
            return Err(invalid(
                "checked agent request differs from ordinary atomic receive",
            ));
        }
        let envelope = CandidateEnvelope::parse(input)?;
        let [prerequisite] = envelope.prerequisites.as_slice() else {
            return Err(invalid(
                "checked agent publication requires one history parent",
            ));
        };
        // The candidate's sealed identity and separately approved body bind its
        // sole parent. Creating a branch does not manufacture an old ref value:
        // absence is encoded as the ordinary receive zero, while its nonzero
        // history parent must still belong to the selected canonical closure.
        let (base, expected_old) = match command.expected_old {
            ExpectedOld::Exactly(base) => (base, base),
            ExpectedOld::Absent => (
                *prerequisite,
                match self.object_format {
                    GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::ZERO),
                    GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::ZERO),
                },
            ),
            ExpectedOld::Unspecified => {
                return Err(invalid(
                    "checked agent publication requires an exact ref expectation",
                ));
            }
        };
        envelope.bind(self.object_format, &command.name, base, *candidate)?;
        let object_limit = u32::try_from(export.object_count())
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or_else(|| invalid("checked agent object budget overflow"))?;
        let expanded_limit = export
            .objects()
            .try_fold(MAX_CANDIDATE_BYTES, |total, object| {
                total
                    .checked_add(object.body().len())
                    .ok_or_else(|| invalid("checked agent byte budget overflow"))
            })?;
        let (validated, parse_limits) = self
            .quarantine_bound_envelope_with_bounds_in(
                request,
                &command.name,
                expected_old,
                &envelope,
                &[],
                Some(staging),
                Some((object_limit, expanded_limit)),
            )
            .await?;
        if validated.validation_basis() != transaction.authority_read_receipt().authority_head_id()
        {
            return Err(invalid("checked agent publication authority basis moved"));
        }
        // The generated receive is atomic and has no options or extensions;
        // compare its actual command as well as the prepared semantic request.
        let received = validated.request();
        if !received.has_capability(b"atomic")
            || !received.push_options.is_empty()
            || received.certificate.is_some()
            || received.commands.len() != 1
            || received.commands[0].old != expected_old
            || received.commands[0].new != *candidate
            || received.commands[0].ref_name.as_slice() != command.name.as_bytes()
        {
            return Err(invalid(
                "checked agent receive changed its sealed semantics",
            ));
        }
        let exhaustion = Cell::new(None);
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes: parse_limits.max_object_bytes,
            database_context: request.authority(),
            database_exhaustion: &exhaustion,
            session_is_live: None,
        }
        .with_staging(staging);
        let read = |oid: &GitOid| {
            if !workspace_request_live(request) {
                return Err(NodeWorkspaceRefusal::Cancelled {
                    exhaustion: exhaustion.get(),
                });
            }
            let object = source
                .read_object(oid)
                .map_err(|_| invalid("checked publication object bytes could not be verified"))?;
            if !workspace_request_live(request) || exhaustion.get().is_some() {
                return Err(NodeWorkspaceRefusal::Cancelled {
                    exhaustion: exhaustion.get(),
                });
            }
            Ok(object)
        };
        let (kind, candidate_body) = read(candidate)?;
        if kind != ObjectType::Commit
            || fgit_crypto::sha256_digest(&candidate_body) != *candidate_body_sha256
        {
            return Err(invalid(
                "candidate body differs from independent host approval",
            ));
        }
        check_candidate_commit(&candidate_body, base, parse_limits.clone())?;
        let candidate_tree = checked_agent_commit_tree(
            &candidate_body,
            self.object_format,
            parse_limits.clone(),
            AcceptanceProfile::StrictCreate,
        )?;
        let receipt = transaction.proposal().receipt();
        if candidate_tree != receipt.proposed_tree_oid.erase()
            || candidate_tree != export.root_tree().erase()
        {
            return Err(invalid(
                "candidate commit does not name the checked export tree",
            ));
        }
        let (kind, base_body) = read(&base)?;
        if kind != ObjectType::Commit
            || checked_agent_commit_tree(
                &base_body,
                self.object_format,
                parse_limits,
                AcceptanceProfile::GitCompatibleImport,
            )? != receipt.base_tree_oid.erase()
        {
            return Err(invalid(
                "workspace base tree differs from the actual parent commit",
            ));
        }
        for object in export.objects() {
            let (kind, body) = read(&object.oid().erase())?;
            if kind != object.kind() || body != object.body() {
                return Err(invalid(
                    "verified object custody differs from the checked export",
                ));
            }
        }
        Ok(validated.requiring_exact_publication_basis())
    }
}

fn checked_agent_commit_tree(
    body: &[u8],
    format: GitHashAlgorithm,
    mut limits: ParseLimits,
    profile: AcceptanceProfile,
) -> Result<GitOid, NodeWorkspaceRefusal> {
    limits.max_object_bytes = limits.max_object_bytes.min(MAX_CANDIDATE_BYTES);
    let ParsedObject::Commit(commit) =
        parse_object_body(ObjectType::Commit, body, profile, &limits)
            .map_err(|_| invalid("invalid bounded publication commit"))?
    else {
        return Err(invalid("publication object must be a commit"));
    };
    commit
        .tree_reference()
        .and_then(|bytes| match profile {
            AcceptanceProfile::GitCompatibleImport => {
                crate::loose_import::graph::parse_commit_oid_hex(format, bytes)
            }
            AcceptanceProfile::StrictCreate => std::str::from_utf8(bytes)
                .ok()
                .and_then(|text| GitOid::from_hex(format, text).ok()),
        })
        .ok_or_else(|| invalid("publication commit has no valid tree"))
}

fn check_candidate_commit(
    body: &[u8],
    expected_base: GitOid,
    mut limits: ParseLimits,
) -> Result<(), NodeWorkspaceRefusal> {
    limits.max_object_bytes = limits.max_object_bytes.min(MAX_CANDIDATE_BYTES);
    let ParsedObject::Commit(commit) = parse_object_body(
        ObjectType::Commit,
        body,
        AcceptanceProfile::StrictCreate,
        &limits,
    )
    .map_err(|_| invalid("candidate is not a bounded strict Git commit"))?
    else {
        return Err(invalid("candidate must identify a commit"));
    };
    let mut parents = commit.parent_references();
    let parent = parents
        .next()
        .ok_or_else(|| invalid("candidate must have exactly one parent"))?;
    let parent = std::str::from_utf8(parent)
        .ok()
        .and_then(|text| GitOid::from_hex(expected_base.algorithm(), text).ok());
    if parent != Some(expected_base) || parents.next().is_some() {
        return Err(invalid(
            "candidate must have exactly the expected base as its sole parent",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(format: GitHashAlgorithm, digit: char) -> GitOid {
        GitOid::from_hex(format, &digit.to_string().repeat(format.digest_len() * 2)).unwrap()
    }

    fn bundle(format: GitHashAlgorithm) -> Vec<u8> {
        format!("# v3 git bundle\n@object-format={}\n-{} arbitrary prerequisite comment\n{} refs/heads/main\n\nPACK",
            format.as_str(), oid(format, '1'), oid(format, '2')).into_bytes()
    }

    #[test]
    fn envelope_binds_all_explicit_expectations_in_both_native_formats() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let bytes = bundle(format);
            let envelope = CandidateEnvelope::parse(&bytes).unwrap();
            let reference = RefName::try_new(b"refs/heads/main").unwrap();
            assert_eq!(envelope.pack, b"PACK");
            assert!(
                envelope
                    .bind(format, &reference, oid(format, '1'), oid(format, '2'))
                    .is_ok()
            );
            assert!(
                envelope
                    .bind(format, &reference, oid(format, '3'), oid(format, '2'))
                    .is_err()
            );
            assert!(
                envelope
                    .bind(format, &reference, oid(format, '1'), oid(format, '3'))
                    .is_err()
            );
            assert!(
                envelope
                    .bind(
                        format,
                        &RefName::try_new(b"refs/heads/other").unwrap(),
                        oid(format, '1'),
                        oid(format, '2')
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn capabilities_extra_refs_missing_delimiter_and_zero_ids_fail_closed() {
        let valid = String::from_utf8(bundle(GitHashAlgorithm::Sha1)).unwrap();
        for bad in [
            valid.replace("@object-format=sha1", "@filter=blob:none"),
            valid.replace(
                "@object-format=sha1",
                "@object-format=sha1\n@object-format=sha1",
            ),
            valid.replace(
                "\n\nPACK",
                &format!("\n{} refs/heads/extra\n\nPACK", "3".repeat(40)),
            ),
            valid.replace("\n\nPACK", "\nPACK"),
            valid.replace(&"1".repeat(40), &"0".repeat(40)),
            valid.replace("refs/heads/main", "refs/tags/main"),
        ] {
            assert!(CandidateEnvelope::parse(bad.as_bytes()).is_err());
        }
        assert!(CandidateEnvelope::parse(valid.as_bytes()).is_ok());
        let v2 = valid.replace("# v3 git bundle\n@object-format=sha1", "# v2 git bundle");
        assert!(CandidateEnvelope::parse(v2.as_bytes()).is_ok());
    }

    #[test]
    fn every_header_truncation_and_oversized_line_refuses() {
        let bytes = bundle(GitHashAlgorithm::Sha256);
        for end in 0..=bytes.len() - 4 {
            assert!(
                CandidateEnvelope::parse(&bytes[..end]).is_err(),
                "truncation {end}"
            );
        }
        let oversized = [
            b"# v3 git bundle\n@object-format=sha256\n-".as_slice(),
            &vec![b'a'; MAX_HEADER_BYTES],
            b"\n\nPACK",
        ]
        .concat();
        assert!(CandidateEnvelope::parse(&oversized).is_err());
    }

    #[test]
    fn single_parent_contract_rejects_roots_merges_and_unrelated_history() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let base = oid(format, '1');
            let tree = oid(format, '2');
            let limits = ParseLimits {
                tree_reference_bytes: format.digest_len(),
                ..ParseLimits::default()
            };
            let commit = |parents: &str| {
                format!(
                    "tree {tree}\n{parents}author Test <t@example.invalid> 1 +0000\ncommitter Test <t@example.invalid> 1 +0000\n\nchange\n"
                )
            };
            let permitted = commit(&format!("parent {base}\n"));
            assert!(check_candidate_commit(permitted.as_bytes(), base, limits.clone()).is_ok());
            let epoch_zero = permitted.replace(" 1 +0000\n", " 0 +0000\n");
            assert!(matches!(
                check_candidate_commit(epoch_zero.as_bytes(), base, limits.clone()),
                Err(NodeWorkspaceRefusal::InvalidWorkspaceCandidate(
                    "candidate is not a bounded strict Git commit"
                ))
            ));
            for parents in [
                String::new(),
                format!("parent {}\n", oid(format, '3')),
                format!("parent {base}\nparent {}\n", oid(format, '3')),
            ] {
                assert!(
                    check_candidate_commit(commit(&parents).as_bytes(), base, limits.clone())
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn merge_prerequisites_are_bounded_without_widening_the_workspace_profile() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let original = String::from_utf8(bundle(format)).unwrap();
            let extra = format!("-{} common base\n", oid(format, '3'));
            let bytes = original.replace(
                &format!("{} refs/heads/main", oid(format, '2')),
                &format!("{extra}{} refs/heads/main", oid(format, '2')),
            );
            assert!(CandidateEnvelope::parse(bytes.as_bytes()).is_err());
            let merge =
                CandidateEnvelope::parse_bounded(bytes.as_bytes(), MAX_PREREQUISITES).unwrap();
            assert_eq!(
                merge.prerequisites,
                vec![oid(format, '1'), oid(format, '3')]
            );
            assert!(
                merge
                    .bind(
                        format,
                        &RefName::try_new(b"refs/heads/main").unwrap(),
                        oid(format, '1'),
                        oid(format, '2')
                    )
                    .is_ok()
            );
            assert!(
                merge
                    .bind(
                        format,
                        &RefName::try_new(b"refs/heads/main").unwrap(),
                        oid(format, '4'),
                        oid(format, '2')
                    )
                    .is_err()
            );
            let duplicate = bytes.replace(
                &extra,
                &format!("-{} duplicated target\n", oid(format, '1')),
            );
            assert!(
                CandidateEnvelope::parse_bounded(duplicate.as_bytes(), MAX_PREREQUISITES).is_err()
            );
        }
    }

    #[test]
    fn prerequisite_count_refuses_at_n_plus_one_before_unbounded_allocation() {
        let bytes = |count: usize| {
            let prerequisites: String = (1..=count)
                .map(|i| format!("-{i:064x} prerequisite\n"))
                .collect();
            format!(
                "# v3 git bundle\n@object-format=sha256\n{prerequisites}{} refs/heads/main\n\nPACK",
                "f".repeat(64)
            )
        };
        assert_eq!(
            CandidateEnvelope::parse_bounded(bytes(64).as_bytes(), 64)
                .unwrap()
                .prerequisites
                .len(),
            64
        );
        assert!(CandidateEnvelope::parse_bounded(bytes(65).as_bytes(), 64).is_err());
        assert!(CandidateEnvelope::parse_bounded(bytes(1).as_bytes(), 0).is_err());
        assert!(CandidateEnvelope::parse_bounded(bytes(1).as_bytes(), 65).is_err());
    }
}
