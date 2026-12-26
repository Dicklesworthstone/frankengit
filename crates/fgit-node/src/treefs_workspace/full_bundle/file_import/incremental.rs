//! Incremental file intake binds every borrowed native byte to its selecting
//! authority basis. Private original spans never masquerade as uploaded entries.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{BufReader, Read, Seek};
use std::time::Instant;

use fgit_admission::{
    AdmissionContext, AdmissionLimits, AdmissionResult, CanonicalRefState, CommandOutcome,
    PermittedObjectClosure, SessionMapping, SourceImportOrigin, SourceImportReceipt,
    SourceRefUpdate, ValidatedClosure, admit_basis_bound_source_import_async,
    permitted_object_closure_root, validate_source_import_at_basis,
};
use fgit_authority::{
    ExpectedOld, OutcomeLookup, ProposedNew, RECEIVE_ADMISSION_SCHEMA, RefCommand, SealAttempt,
    SemanticRequest,
};
use fgit_pack::full_bundle::fetch::BundleRefMapping;
use fgit_pack::full_bundle::{FullBundleHeader, StreamBundleHeaderError};
use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, RefName};

use crate::receive_staging::ReceiveStaging;
use crate::received_pack::placement::PlacementBoundPack;
use crate::source_retrieval::integrity::bundle_verify::{
    BundleOriginalSource, BundleVerifyError, prepare_incremental_bundle_reader_capturing,
};
use crate::{LoopbackReceiveSession, MaterializedAdmission, NodeRequestContext, OneNode};

use super::originals::SelectedBundleOriginals;
use super::{
    MAX_BYTES, NodeReceiveTransportRefusal, NodeWorkspaceRefusal, StreamBundleImportQuery,
    StreamBundleImportRefusal, bounded_query, checkpoint, fetch, io_error, receive_error, rewind,
    stage_selected, workspace_request_live,
};

/// Independent uploaded-bundle and authenticated original-source allowances.
#[derive(Clone, Debug)]
pub struct StreamIncrementalBundleImportQuery {
    pub bundle: StreamBundleImportQuery,
    /// Original body bytes read during visible discovery and complete capture.
    /// This does not enlarge the uploaded pack's input or expansion allowance.
    pub max_original_bytes: usize,
}

impl Default for StreamIncrementalBundleImportQuery {
    fn default() -> Self {
        Self {
            bundle: StreamBundleImportQuery::default(),
            max_original_bytes: 128 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy)]
enum IncrementalIntake<'a> {
    Synchronize(&'a [(RefName, Option<GitOid>)]),
    Fetch(&'a [BundleRefMapping]),
}

impl IncrementalIntake<'_> {
    fn commands(
        self,
        header: &FullBundleHeader,
        query: &super::BundleVerifyLimits,
        limits: &AdmissionLimits,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Vec<RefCommand>, StreamBundleImportRefusal> {
        let expectations = match self {
            Self::Synchronize(expectations) => expectations,
            Self::Fetch(mappings) => {
                return fetch::commands(header, mappings, query, limits, live);
            }
        };
        if header.references().is_empty()
            || expectations.len() != header.references().len()
            || expectations.len() > limits.command_limit(true)
        {
            return Err(StreamBundleImportRefusal::InvalidQuery(
                "one exact expectation per advertised reference is required",
            ));
        }
        let mut expected = BTreeMap::new();
        for (name, old) in expectations {
            checkpoint(live)?;
            if old.is_some_and(|id| id.is_zero() || id.algorithm() != header.format())
                || expected.insert(name.clone(), *old).is_some()
            {
                return Err(StreamBundleImportRefusal::InvalidQuery(
                    "invalid or duplicate expected reference",
                ));
            }
        }
        let mut commands = Vec::with_capacity(header.references().len());
        for reference in header.references() {
            checkpoint(live)?;
            let old =
                expected
                    .get(reference.name())
                    .ok_or(StreamBundleImportRefusal::InvalidQuery(
                        "expectations differ from advertised reference set",
                    ))?;
            commands.push(RefCommand {
                name: reference.name().clone(),
                expected_old: old.map_or(ExpectedOld::Absent, ExpectedOld::Exactly),
                proposed_new: ProposedNew::Update(*reference.target()),
                force: false,
            });
        }
        Ok(commands)
    }
}

impl OneNode {
    /// Synchronize all advertised refs with exact old-tip or absent leases.
    /// Complete declared prerequisite history is selected from current visible
    /// refs and physically verified into private file custody. Native internal
    /// and prerequisite-scoped external deltas retain their actual provenance.
    /// Only selected uploaded objects are staged for ordinary atomic admission.
    ///
    /// An exact lease permits rewrites subject to current repository policy,
    /// matching buffered sync-import. The mapped fetch APIs have their own
    /// stricter fast-forward/tag profile. HEAD and forge state are not imported.
    pub async fn import_incremental_git_bundle_reader_durable_in<R: Read + Seek>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: &mut R,
        expectations: &[(RefName, Option<GitOid>)],
        query: StreamIncrementalBundleImportQuery,
        limits: AdmissionLimits,
    ) -> Result<AdmissionResult, StreamBundleImportRefusal> {
        self.import_incremental_git_bundle_reader_controlled_in(
            request,
            session,
            input,
            expectations,
            query,
            limits,
            &mut || true,
        )
        .await
    }

    /// The same operation with one sticky stop probe and original request
    /// lifetime. Pending authority work is cancelled and drained; a completed
    /// terminal decision survives cancellation arriving after its publication.
    pub async fn import_incremental_git_bundle_reader_controlled_in<R: Read + Seek>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: &mut R,
        expectations: &[(RefName, Option<GitOid>)],
        query: StreamIncrementalBundleImportQuery,
        limits: AdmissionLimits,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<AdmissionResult, StreamBundleImportRefusal> {
        self.intake_incremental_git_bundle_reader_controlled_in(
            request,
            session,
            input,
            IncrementalIntake::Synchronize(expectations),
            query,
            limits,
            caller_live,
        )
        .await
    }

    /// Fetch explicitly mapped refs from a full or incremental native bundle.
    /// Every declared prerequisite is authorized and captured at one current
    /// basis. Only mapped upload closures and required transport bases enter
    /// staging; original metadata proves branch/remotes commit-parent ancestry.
    /// Tags can only be created or reasserted. Exact-old destination leases are
    /// atomic, and the selecting basis remains bound through admission retries.
    /// Terminal recovery shares the full mapped-fetch transaction identity.
    pub async fn fetch_incremental_git_bundle_reader_durable_in<R: Read + Seek>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: &mut R,
        mappings: &[BundleRefMapping],
        query: StreamIncrementalBundleImportQuery,
        limits: AdmissionLimits,
    ) -> Result<AdmissionResult, StreamBundleImportRefusal> {
        self.fetch_incremental_git_bundle_reader_controlled_in(
            request,
            session,
            input,
            mappings,
            query,
            limits,
            &mut || true,
        )
        .await
    }

    /// Mapped incremental intake with the original request's sticky stop and
    /// drain protocol. A terminal decision survives a stop after publication.
    pub async fn fetch_incremental_git_bundle_reader_controlled_in<R: Read + Seek>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: &mut R,
        mappings: &[BundleRefMapping],
        query: StreamIncrementalBundleImportQuery,
        limits: AdmissionLimits,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<AdmissionResult, StreamBundleImportRefusal> {
        self.intake_incremental_git_bundle_reader_controlled_in(
            request,
            session,
            input,
            IncrementalIntake::Fetch(mappings),
            query,
            limits,
            caller_live,
        )
        .await
    }

    async fn intake_incremental_git_bundle_reader_controlled_in<R: Read + Seek>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: &mut R,
        intake: IncrementalIntake<'_>,
        query: StreamIncrementalBundleImportQuery,
        limits: AdmissionLimits,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<AdmissionResult, StreamBundleImportRefusal> {
        let timeout = query.bundle.timeout;
        if timeout.is_zero()
            || timeout > crate::source_retrieval::integrity::MAX_HISTORY_COMMAND_TIME
        {
            return Err(StreamBundleImportRefusal::InvalidQuery(
                "timeout must be in (0,86400 seconds]",
            ));
        }
        let started = Instant::now();
        let stopped = Cell::new(false);
        let gate = RefCell::new(|| {
            if stopped.get()
                || !caller_live()
                || started.elapsed() >= timeout
                || !workspace_request_live(request)
            {
                stopped.set(true);
                request.cancel();
                false
            } else {
                true
            }
        });
        let mut worker_live = || (gate.borrow_mut())();
        let operation = Box::pin(self.import_incremental_git_bundle_reader_inner(
            request,
            session,
            input,
            intake,
            query,
            limits,
            &mut worker_live,
        ));
        super::super::streaming::drain_materialization(self, operation, started, timeout, || {
            let _ = (gate.borrow_mut())();
        })
        .await
    }

    async fn import_incremental_git_bundle_reader_inner<R: Read + Seek>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        input: &mut R,
        intake: IncrementalIntake<'_>,
        query: StreamIncrementalBundleImportQuery,
        limits: AdmissionLimits,
        live: &mut impl FnMut() -> bool,
    ) -> Result<AdmissionResult, StreamBundleImportRefusal> {
        checkpoint(live)?;
        let authenticated = session
            .authenticated_session()
            .ok_or_else(|| receive_error(NodeReceiveTransportRefusal::Unauthenticated))?;
        if query.max_original_bytes == 0 || query.max_original_bytes as u64 > MAX_BYTES {
            return Err(StreamBundleImportRefusal::InvalidQuery(
                "original-byte allowance must be in 1..=1 TiB",
            ));
        }
        let maximum_original_bytes = query.max_original_bytes;
        let query = bounded_query(
            self,
            query.bundle,
            &limits,
            matches!(intake, IncrementalIntake::Synchronize(_)),
        )?;
        rewind(input, live)?;
        let parsed = FullBundleHeader::read_incremental(
            &mut BufReader::new(&mut *input),
            query.limits.envelope,
            live,
        );
        checkpoint(live)?;
        let header = parsed.map_err(|error| match error {
            StreamBundleHeaderError::Io(error) => io_error("read incremental bundle header", error),
            StreamBundleHeaderError::Bundle(error) => BundleVerifyError::Envelope(error).into(),
        })?;
        if header.format() != self.object_format {
            return Err(NodeWorkspaceRefusal::ObjectFormatMismatch.into());
        }
        let commands = intake.commands(&header, &query.limits, &limits, live)?;
        let semantic = SemanticRequest::build(
            RECEIVE_ADMISSION_SCHEMA,
            self.object_format,
            true,
            commands.clone(),
            vec![],
            vec![],
        )
        .map_err(|_| StreamBundleImportRefusal::InvalidQuery("reference command set"))?;
        let attempt = SealAttempt {
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            authenticated_principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            request: semantic,
        };
        let admission_error =
            |error| receive_error(NodeReceiveTransportRefusal::Admission(Box::new(error)));
        let (tx_id, _) = attempt
            .derive()
            .map_err(|error| admission_error(error.into()))?;
        let decided = async || -> Result<Option<AdmissionResult>, NodeWorkspaceRefusal> {
            let OutcomeLookup::Decided(terminal) = self
                .resolve_outcome_checkpointed_in(request, tx_id)
                .await
                .map_err(|error| admission_error(error.into()))?
            else {
                return Ok(None);
            };
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|error| admission_error(error.into()))?;
            Ok(Some(AdmissionResult {
                session: SessionMapping {
                    atomic: true,
                    tx_ids: vec![tx_id],
                },
                commands: vec![CommandOutcome { tx_id, terminal }; commands.len()],
            }))
        };
        if let Some(result) = decided().await? {
            return Ok(result);
        }
        checkpoint(live)?;
        self.receive_publication_admitted().map_err(receive_error)?;
        self.push_quota
            .evaluate(&authenticated.principal_id())
            .map_err(receive_error)?;
        let mut capacity_guard = self
            .reserve_capacity_before_quarantine_in(
                request,
                authenticated,
                u64::try_from(query.limits.pack.max_total_expanded_bytes).unwrap_or(u64::MAX),
            )
            .await
            .map_err(receive_error)?;
        #[cfg(test)]
        crate::tests::rival_publication::publish_before_checks(self).await;
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeWorkspaceRefusal::Authority(Box::new(error)))?;
        let destinations_visible = |selected: &MaterializedAdmission| {
            let hidden = &selected.snapshot().hidden_refs;
            if commands
                .iter()
                .any(|command| hidden.hides(command.name.as_bytes()))
            {
                return Err(NodeWorkspaceRefusal::RefUnavailable);
            }
            Ok(())
        };
        checkpoint(live)?;
        let checked = destinations_visible(&materialized)
            .map_err(StreamBundleImportRefusal::from)
            .and_then(|()| {
                SelectedBundleOriginals::new(
                    self,
                    request,
                    &materialized,
                    header.prerequisites(),
                    &query.limits,
                    maximum_original_bytes,
                    live,
                )
            });
        let mut originals = match checked {
            Ok(originals) => originals,
            // Sent twice, the request may have been decided since the look-up.
            Err(refused) => return decided().await.ok().flatten().ok_or(refused),
        };
        let original_closure =
            PermittedObjectClosure::new(originals.objects().keys().copied().collect());
        let prerequisite_closure_root = permitted_object_closure_root(&original_closure)
            .map_err(|_| StreamBundleImportRefusal::InvalidQuery("original closure"))?;
        rewind(input, live)?;
        let scratch = self.fabric.root().join("staging").join(format!(
            ".fg-bundle-incremental-{:032x}",
            std::random::random::<u128>(..),
        ));
        let mut plan = match intake {
            IncrementalIntake::Synchronize(_) => prepare_incremental_bundle_reader_capturing(
                input,
                self.object_format,
                &scratch,
                &mut originals,
                maximum_original_bytes,
                None,
                &query.limits,
                self.received_pack_cache(),
                live,
            )?,
            IncrementalIntake::Fetch(mappings) => {
                let sources: Vec<_> = mappings
                    .iter()
                    .map(|mapping| mapping.source.clone())
                    .collect();
                prepare_incremental_bundle_reader_capturing(
                    input,
                    self.object_format,
                    &scratch,
                    &mut originals,
                    maximum_original_bytes,
                    Some(&sources),
                    &query.limits,
                    self.received_pack_cache(),
                    live,
                )?
            }
        };
        let mut captured = plan.take_received_pack();
        let staging = ReceiveStaging::rereading(self.max_object_bytes);
        let prepared = (|| {
            checkpoint(live)?;
            if plan.header().raw_bytes() != header.raw_bytes() {
                return Err(BundleVerifyError::SourceChanged.into());
            }
            if plan.total_selected_bytes() > query.limits.pack.max_total_expanded_bytes as u64 {
                return Err(StreamBundleImportRefusal::InvalidQuery(
                    "selected uploaded byte limit",
                ));
            }
            let refs = commands
                .iter()
                .map(|command| {
                    let ProposedNew::Update(target) = command.proposed_new else {
                        return Err(StreamBundleImportRefusal::InvalidQuery(
                            "incremental bundle update required",
                        ));
                    };
                    Ok((command.name.clone(), target))
                })
                .collect::<Result<_, StreamBundleImportRefusal>>()?;
            if matches!(intake, IncrementalIntake::Fetch(_)) {
                let original_bytes = plan.original_bytes();
                fetch::require_fast_forwards(
                    &commands,
                    &mut plan,
                    &query.limits,
                    original_bytes,
                    live,
                )?;
            }
            crate::loose_import::preflight_import_metadata(
                self.object_format,
                plan.selected_ids().len(),
                &CanonicalRefState::new(refs),
                self.authority.limits().body_bytes,
                live,
            )
            .map_err(|error| StreamBundleImportRefusal::Metadata(Box::new(error)))?;
            let closure = PermittedObjectClosure::new(plan.selected_ids().clone());
            let object_closure_root = permitted_object_closure_root(&closure)
                .map_err(|_| StreamBundleImportRefusal::InvalidQuery("canonical object closure"))?;
            if let Some(guard) = capacity_guard.as_mut() {
                guard
                    .refine_after_quarantine(plan.total_selected_bytes())
                    .map_err(Self::map_capacity_error)
                    .map_err(receive_error)?;
            }
            stage_selected(
                self,
                &mut plan,
                &staging,
                query.limits.max_streamed_blob_bytes,
                captured.as_mut(),
                live,
            )?;
            let absent = match self.object_format {
                GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::ZERO),
                GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::ZERO),
            };
            let updates = commands
                .iter()
                .map(|command| {
                    let ProposedNew::Update(new) = command.proposed_new else {
                        return Err(StreamBundleImportRefusal::InvalidQuery(
                            "incremental bundle update required",
                        ));
                    };
                    let old = match command.expected_old {
                        ExpectedOld::Absent => absent,
                        ExpectedOld::Exactly(old) => old,
                        ExpectedOld::Unspecified => {
                            return Err(StreamBundleImportRefusal::InvalidQuery(
                                "exact lease required",
                            ));
                        }
                    };
                    Ok(SourceRefUpdate {
                        old,
                        new,
                        ref_name: command.name.as_bytes().to_vec(),
                    })
                })
                .collect::<Result<Vec<_>, StreamBundleImportRefusal>>()?;
            let receipt = SourceImportReceipt {
                object_format: self.object_format,
                object_count: u32::try_from(closure.objects().len()).map_err(|_| {
                    StreamBundleImportRefusal::InvalidQuery("selected object count")
                })?,
                delete_only: false,
                origin: SourceImportOrigin::IncrementalGitBundle {
                    pack_checksum: plan.receipt().trailer(),
                    pack_sha256: plan.receipt().pack_sha256(),
                    pack_bytes: plan.receipt().pack_bytes(),
                    prerequisite_closure_root,
                },
            };
            let closure = ValidatedClosure {
                object_closure_root,
                objects: closure.objects().clone(),
            };
            Ok::<_, StreamBundleImportRefusal>((updates, receipt, closure))
        })();
        let cleanup = plan.finish();
        let (updates, receipt, closure) = match (prepared, cleanup) {
            (Ok(prepared), Ok(())) => prepared,
            (Err(cause), Ok(())) => return Err(cause),
            (Ok(_), Err(error)) => return Err(error.into()),
            (Err(cause), Err(cleanup)) => {
                return Err(StreamBundleImportRefusal::Cleanup {
                    cause: Box::new(cause),
                    cleanup,
                });
            }
        };
        checkpoint(live)?;
        let staged_delta_bytes = staging.staged_physical_bytes();
        if let Some(guard) = capacity_guard.as_mut() {
            guard
                .refine_after_quarantine(staged_delta_bytes)
                .map_err(Self::map_capacity_error)
                .map_err(receive_error)?;
        }
        if let Some(pending) = captured.and_then(PlacementBoundPack::complete) {
            staging
                .retain_received_pack(pending.with_persistence(self.durable_received_pack_store()))
                .map_err(|code| {
                    receive_error(fgit_wire::receive::ReceiveError::AuthoritativeRefusal(code))
                })?;
        }
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let projection = self
            .durable_admission_projection_publishing(&context, Some(&staging))
            .map_err(admission_error)?
            .with_authentication(authenticated.authentication());
        // Section 5.2 of the normative contract: an import that lost the race for
        // the head is checked again at the newer one, and never refused for
        // having lost (frankengit-dbez4).
        let checked_and_published = async {
            let mut selected = materialized;
            let mut rounds = 1..limits.max_cas_replans;
            loop {
                let validated = validate_source_import_at_basis(
                    &updates,
                    &receipt,
                    closure.clone(),
                    selected.basis(),
                )
                .map_err(|_| StreamBundleImportRefusal::InvalidQuery("basis-bound native closure"))?
                .returning_a_moved_basis();
                #[cfg(test)]
                crate::tests::rival_publication::publish_next(self).await;
                let overtaken = match Box::pin(admit_basis_bound_source_import_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    &validated,
                    limits,
                    &projection,
                ))
                .await
                .map_err(admission_error)
                {
                    Err(error) if error.is_overtaken() => error,
                    settled => return Ok(settled?),
                };
                if rounds.next().is_none() {
                    return Err(overtaken.into());
                }
                #[cfg(test)]
                crate::tests::rival_publication::publish_before_checks(self).await;
                // Without the newer head the last answer stands: nothing was
                // decided, and sending the same bundle again is safe.
                let Ok(newer) = self.materialize_admission_in(request).await else {
                    return Err(overtaken.into());
                };
                destinations_visible(&newer)?;
                // The names of the prerequisites commit to every object that was
                // borrowed through them. What has to hold again is that the
                // prerequisites themselves are visible.
                SelectedBundleOriginals::new(
                    self,
                    request,
                    &newer,
                    header.prerequisites(),
                    &query.limits,
                    maximum_original_bytes,
                    live,
                )?;
                selected = newer;
            }
        };
        let result = match Box::pin(checked_and_published).await {
            Ok(result) => result,
            // The same request, sent twice, may have been decided during these
            // checks. That decision is the answer, not what they found since.
            Err(error) if workspace_request_live(request) => {
                decided().await.ok().flatten().ok_or(error)?
            }
            Err(error) => return Err(error),
        };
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
}
