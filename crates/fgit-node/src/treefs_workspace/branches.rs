//! Local branch operations use ordinary atomic receive admission. No branch
//! database, synthetic import receipt, or new publication primitive is involved.

use super::publication::receive_error;
use super::{NodeWorkspaceRefusal, workspace_request_live};
use crate::ancestry_metadata::{AncestryMetadataAccess, VerifiedCommitMetadata};
use crate::quarantine_validator::ProductionReceiveQuarantineHandoff;
use crate::{
    LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode,
    VerifiedFabricPackSource,
};
use fgit_admission::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionResult, CommandOutcome,
    SessionMapping,
};
use fgit_authority::{
    ExpectedOld, OutcomeLookup, ProposedNew, RECEIVE_ADMISSION_SCHEMA, RefCommand, SealAttempt,
    SemanticRequest,
};
use fgit_git_object::{
    AcceptanceProfile, ObjectType, ParseLimits, ParsedObject, parse_object_body,
};
use fgit_pack::{PackPlanner, PackWriteProfile, PackWriter};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId};
use fgit_wire::receive::{ReceiveContext, ReceiveLimits, ReceivePack, SignedPushProfile};
use fgit_wire::visibility::RefVisibility;
use fgit_wire::{Capabilities, GitObjectFormat, Packet, encode_packets};
use std::cell::Cell;
use std::collections::{BTreeSet, VecDeque};

mod agent;
mod transaction;

const fn invalid(reason: &'static str) -> NodeWorkspaceRefusal {
    NodeWorkspaceRefusal::BranchOperation(reason)
}

fn parse_commit_oid(
    bytes: &[u8],
    format: GitHashAlgorithm,
) -> Result<GitOid, NodeWorkspaceRefusal> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| invalid("invalid object id in commit header"))?;
    let id = GitOid::from_hex(format, &text.to_ascii_lowercase())
        .map_err(|_| invalid("invalid object id hex in commit header"))?;
    if id.is_zero() {
        return Err(invalid("zero object id in commit parent header"));
    }
    Ok(id)
}

/// Exact ancestry within the authority-selected closure (frankengit-gvm5).
///
/// Every commit reachable from `tip` lies in `closure`, so the walk is bounded
/// by the history the node actually holds rather than by a fixed constant: a
/// fast-forward across any number of commits is found, and a non-fast-forward
/// is reported as one after the whole history below `tip` is seen. A parent
/// outside the closure is an integrity refusal, never a guess. The walk stops
/// at the first sighting of `ancestor`, so a short fast-forward reads only the
/// new commits; cancellation is checked before every read. Reusable native
/// parent metadata avoids body reads after the first query, but never chooses
/// the current closure, widens parser limits or supplies a cached query answer.
fn is_fast_forward(
    source: &VerifiedFabricPackSource,
    format: GitHashAlgorithm,
    ancestor: GitOid,
    tip: GitOid,
    closure: &BTreeSet<GitOid>,
    parse_limits: &ParseLimits,
    ancestry: Option<&AncestryMetadataAccess<'_>>,
    mut live: impl FnMut() -> bool,
) -> Result<bool, NodeWorkspaceRefusal> {
    if ancestor == tip {
        return Ok(true);
    }
    let mut queue = VecDeque::from([tip]);
    let mut visited = BTreeSet::from([tip]);

    while let Some(id) = queue.pop_front() {
        if !live() {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        if !closure.contains(&id) {
            return Err(invalid(
                "commit ancestry leaves the authority-selected closure during fast-forward check",
            ));
        }
        // Runtime liveness remains mandatory even when no object read occurs.
        if source.session_checkpoint().is_err() || !source.database_read_is_live() {
            return Err(invalid(
                "commit object could not be read during fast-forward check",
            ));
        }
        let cached = ancestry.and_then(|cache| {
            cache
                .lookup(id, parse_limits, source.buffered_object_limit())
                .and_then(Result::ok)
        });
        let (parents, parsed) = if let Some(entry) = cached {
            (entry.into_frontier_metadata().into_parents(), None)
        } else {
            let (kind, body) = source.read_object(&id).map_err(|_| {
                invalid("commit object could not be read during fast-forward check")
            })?;
            if kind != ObjectType::Commit {
                return Err(invalid("non-commit object encountered in commit ancestry"));
            }
            #[cfg(test)]
            if let Some(cache) = ancestry {
                cache.record_body_read();
            }
            // A cache certificate verifies native bytes independently. Its
            // stricter tree-header checks are optional here: historical input
            // which it cannot retain still uses the original branch parser.
            let entry = ancestry
                .filter(|cache| cache.is_enabled())
                .and_then(|_| VerifiedCommitMetadata::parse(id, &body, parse_limits).ok());
            if let Some(entry) = entry {
                if let Some(cache) = ancestry {
                    cache.insert(&entry);
                }
                (entry.into_frontier_metadata().into_parents(), None)
            } else {
                let ParsedObject::Commit(parsed) = parse_object_body(
                    ObjectType::Commit,
                    &body,
                    AcceptanceProfile::GitCompatibleImport,
                    parse_limits,
                )
                .map_err(|_| invalid("commit parsing failed during fast-forward check"))?
                else {
                    return Err(invalid("parsed object was not a commit"));
                };
                (Vec::new(), Some(parsed))
            }
        };
        if !live() {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        if source.session_checkpoint().is_err() || !source.database_read_is_live() {
            return Err(invalid(
                "commit object could not be read during fast-forward check",
            ));
        }
        let parents = parents.into_iter().map(Ok).chain(
            parsed
                .iter()
                .flat_map(|commit| commit.parent_references())
                .map(|bytes| parse_commit_oid(bytes, format)),
        );
        for parent in parents {
            if !live() {
                return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
            }
            let parent_oid = parent?;
            if !closure.contains(&parent_oid) {
                return Err(invalid(
                    "commit ancestry leaves the authority-selected closure during fast-forward check",
                ));
            }
            if parent_oid == ancestor {
                return Ok(true);
            }
            if visited.insert(parent_oid) {
                queue.push_back(parent_oid);
            }
        }
    }
    Ok(false)
}

impl NodeWorkspaceRefusal {
    /// Other transactions were published during every check of this request.
    /// Nothing was decided: the same request with the same key can be sent
    /// again.
    #[must_use]
    pub fn is_overtaken(&self) -> bool {
        matches!(
            self,
            Self::WorkspacePublication(refusal)
                if matches!(
                    &**refusal,
                    NodeReceiveTransportRefusal::Admission(error)
                        if matches!(**error, AdmissionError::ValidationBasisMoved)
                )
        )
    }
}

fn branch_request(
    format: GitHashAlgorithm,
    commands: &[RefCommand],
) -> Result<SemanticRequest, NodeWorkspaceRefusal> {
    if commands.is_empty() || commands.len() > 2 {
        return Err(invalid(
            "one branch update or one two-command rename is required",
        ));
    }
    if commands.len() == 2 {
        let deletion = commands.iter().find_map(|command| {
            match (command.expected_old, command.proposed_new) {
                (ExpectedOld::Exactly(old), ProposedNew::Delete) => Some(old),
                _ => None,
            }
        });
        let creation = commands.iter().find_map(|command| {
            match (command.expected_old, command.proposed_new) {
                (ExpectedOld::Absent, ProposedNew::Update(new)) => Some(new),
                _ => None,
            }
        });
        if deletion.is_none() || deletion != creation {
            return Err(invalid(
                "rename must atomically delete and create the same exact commit",
            ));
        }
    }
    branch_commands_request(format, commands)
}

fn branch_commands_request(
    format: GitHashAlgorithm,
    commands: &[RefCommand],
) -> Result<SemanticRequest, NodeWorkspaceRefusal> {
    for command in commands {
        if !command.name.as_bytes().starts_with(b"refs/heads/") || command.force {
            return Err(invalid("only non-forced branch references are accepted"));
        }
        let old = match command.expected_old {
            ExpectedOld::Absent => None,
            ExpectedOld::Exactly(oid) => Some(oid),
            ExpectedOld::Unspecified => {
                return Err(invalid("an exact expected-old condition is required"));
            }
        };
        let new = match command.proposed_new {
            ProposedNew::Delete => None,
            ProposedNew::Update(oid) => Some(oid),
        };
        if old.is_none() && new.is_none() {
            return Err(invalid("deletion requires an exact nonzero expected tip"));
        }
        if old
            .into_iter()
            .chain(new)
            .any(|oid| oid.is_zero() || oid.algorithm() != format)
        {
            return Err(NodeWorkspaceRefusal::ObjectFormatMismatch);
        }
    }
    SemanticRequest::build(
        RECEIVE_ADMISSION_SCHEMA,
        format,
        true,
        commands.to_vec(),
        vec![],
        vec![],
    )
    .map_err(|_| invalid("invalid or duplicate branch command"))
}

impl OneNode {
    /// Atomically create, update, delete, or rename a local branch. One update
    /// carries an explicit expected-old condition; a rename is exactly an
    /// expected-tip deletion plus an absent-destination creation of that tip.
    /// The caller authenticates the session at the trusted local boundary.
    ///
    /// New tips must be verified native commits available through current
    /// visible refs. Empty but real Git packs go through production quarantine,
    /// including its bounded visible-reachability proof. Ref protection and
    /// exact-basis validation remain ordinary admission decisions. Default
    /// branch deletion/rename is refused, rather than leaving HEAD dangling;
    /// this operation does not rewrite PR metadata or repository configuration.
    ///
    /// A transaction published by someone else during these checks does not
    /// refuse this one: the checks are repeated at the new head, up to
    /// `limits.max_cas_replans` rounds. After that nothing is decided, and
    /// [`NodeWorkspaceRefusal::is_overtaken`] tells the caller so.
    ///
    /// Exact terminal retries precede serving/quota/current-object checks. An
    /// infrastructure error does not establish non-commit; the same scoped key
    /// remains recoverable through `recover_transaction_in`.
    pub async fn admit_branch_updates_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        commands: &[RefCommand],
        limits: AdmissionLimits,
    ) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
        session
            .authenticated_session()
            .ok_or_else(|| receive_error(NodeReceiveTransportRefusal::Unauthenticated))?;
        let semantic = branch_request(self.object_format, commands)?;
        Box::pin(
            self.admit_branch_commands_durable_in(
                request, session, commands, semantic, limits, None,
            ),
        )
        .await
    }

    async fn admit_branch_commands_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        commands: &[RefCommand],
        semantic: SemanticRequest,
        limits: AdmissionLimits,
        source_publication: Option<&crate::agent_credentials::SourcePublicationProof>,
    ) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or_else(|| receive_error(NodeReceiveTransportRefusal::Unauthenticated))?;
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
        self.receive_publication_admitted().map_err(receive_error)?;
        self.push_quota
            .evaluate(&authenticated.principal_id())
            .map_err(receive_error)?;
        let capacity_guard = self
            .reserve_exact_capacity_write_in(request, authenticated, 0)
            .await
            .map_err(receive_error)?;
        let cost = crate::joint_budget::foreground_branch_cost(
            commands.len(),
            &self.joint_budget_profile(),
        );
        let joint_permit = self
            .acquire_joint_budget_permit_in(request, fgit_resource::ServiceClass::Foreground, cost)
            .await
            .map_err(|err| receive_error(NodeReceiveTransportRefusal::JointBudget(err)))?;
        #[cfg(test)]
        crate::tests::rival_publication::publish_before_checks(self).await;
        // One round checks the sealed request at the current head and publishes
        // it there.
        let check_and_publish = async || -> Result<AdmissionResult, NodeWorkspaceRefusal> {
            let materialized = self
                .materialize_admission_in(request)
                .await
                .map_err(|error| NodeWorkspaceRefusal::Authority(Box::new(error)))?;
            if let Some(proof) = source_publication {
                proof.checkpoint().map_err(|code| {
                    admission_error(fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                        code,
                    ))
                })?;
                proof
                    .validate_snapshot(materialized.snapshot())
                    .map_err(|_| NodeWorkspaceRefusal::RefUnavailable)?;
            }
            for command in attempt.request.ref_commands() {
                if materialized
                    .snapshot()
                    .hidden_refs
                    .hides(command.name.as_bytes())
                {
                    return Err(NodeWorkspaceRefusal::RefUnavailable);
                }
                let is_default = materialized.snapshot().head_target.as_ref()
                    == Some(&command.name)
                    || (materialized.snapshot().head_target.is_none()
                        && command.name.as_bytes() == b"refs/heads/main");
                if matches!(command.proposed_new, ProposedNew::Delete) && is_default {
                    return Err(invalid(
                        "the authority-selected default branch cannot be deleted or renamed",
                    ));
                }
            }
            let mut receive_limits = ReceiveLimits::default();
            receive_limits.max_commands = commands.len();
            receive_limits.pack.max_object_bytes = receive_limits
                .pack
                .max_object_bytes
                .min(usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX));
            let parse_limits = ParseLimits {
                tree_reference_bytes: self.object_format.digest_len(),
                max_object_bytes: receive_limits.pack.max_object_bytes,
                ..ParseLimits::default()
            };
            let exhaustion = Cell::new(None);
            let source = VerifiedFabricPackSource {
                fabric: &self.fabric,
                object_format: self.object_format,
                maximum_object_bytes: receive_limits.pack.max_object_bytes,
                database_context: request.authority(),
                database_exhaustion: &exhaustion,
                session_is_live: None,
            };
            let mut live = || workspace_request_live(request);
            let ancestry =
                AncestryMetadataAccess::for_node_at_head(self, materialized.basis().id());
            // Check branch kinds using verified object bytes, not object-ID shape.
            // The materialized basis closure already established visible reachability before kind disclosure.
            for command in attempt.request.ref_commands() {
                if let ProposedNew::Update(oid) = command.proposed_new {
                    if !materialized
                        .selected_closure()
                        .closure()
                        .objects()
                        .contains(&oid)
                    {
                        return Err(NodeWorkspaceRefusal::RefUnavailable);
                    }
                    if !live() {
                        return Err(NodeWorkspaceRefusal::Cancelled {
                            exhaustion: exhaustion.get(),
                        });
                    }
                    let object = source.read_object(&oid);
                    if !live() {
                        return Err(NodeWorkspaceRefusal::Cancelled {
                            exhaustion: exhaustion.get(),
                        });
                    }
                    let (kind, _) =
                        object.map_err(|_| invalid("branch target could not be verified"))?;
                    if kind != ObjectType::Commit {
                        return Err(NodeWorkspaceRefusal::CommitRequired);
                    }
                    if let ExpectedOld::Exactly(old_oid) = command.expected_old
                        && old_oid != oid
                    {
                        let fast_forward = match ancestry.indexed_fast_forward(
                            materialized.selected_closure(),
                            old_oid,
                            oid,
                            &parse_limits,
                            source.buffered_object_limit(),
                            || {
                                if !workspace_request_live(request) {
                                    return Err(
                                        fgit_forge::preparation::MergeSourceError::Cancelled,
                                    );
                                }
                                if source.session_checkpoint().is_err()
                                    || !source.database_read_is_live()
                                {
                                    return Err(
                                        fgit_forge::preparation::MergeSourceError::Unavailable(oid),
                                    );
                                }
                                Ok(())
                            },
                        ) {
                            Some(Ok(answer)) => answer,
                            Some(Err(fgit_forge::preparation::MergeSourceError::Cancelled)) => {
                                return Err(NodeWorkspaceRefusal::Cancelled {
                                    exhaustion: exhaustion.get(),
                                });
                            }
                            Some(Err(_)) | None => is_fast_forward(
                                &source,
                                self.object_format,
                                old_oid,
                                oid,
                                materialized.selected_closure().closure().objects(),
                                &parse_limits,
                                Some(&ancestry),
                                &mut live,
                            )?,
                        };
                        if !fast_forward {
                            return Err(invalid("non-fast-forward branch update is not permitted"));
                        }
                    }
                }
            }
            let capability_bytes = format!(
                "report-status atomic delete-refs object-format={}",
                self.object_format.as_str()
            );
            let capabilities =
                Capabilities::parse_v1(capability_bytes.as_bytes(), &receive_limits.wire)
                    .map_err(|_| invalid("branch receive capabilities could not be encoded"))?;
            let zero = "0".repeat(self.object_format.digest_len() * 2);
            let mut packets = Vec::with_capacity(commands.len() + 1);
            for (index, command) in attempt.request.ref_commands().iter().enumerate() {
                let old = match command.expected_old {
                    ExpectedOld::Absent => zero.clone(),
                    ExpectedOld::Exactly(oid) => oid.to_string(),
                    ExpectedOld::Unspecified => {
                        return Err(invalid("an exact expected-old condition is required"));
                    }
                };
                let new = match command.proposed_new {
                    ProposedNew::Delete => zero.clone(),
                    ProposedNew::Update(oid) => oid.to_string(),
                };
                let mut data = format!("{old} {new} ").into_bytes();
                data.extend_from_slice(command.name.as_bytes());
                if index == 0 {
                    data.push(0);
                    data.extend_from_slice(capability_bytes.as_bytes());
                }
                packets.push(Packet::Data(data));
            }
            packets.push(Packet::Flush);
            let prefix = encode_packets(&packets, &receive_limits.wire)
                .map_err(|_| invalid("branch commands exceed the wire envelope"))?;
            let validator = self
                .production_quarantine_validator(
                    &materialized,
                    receive_limits.pack.clone(),
                    parse_limits,
                )
                .map_err(|code| {
                    receive_error(fgit_wire::receive::ReceiveError::AuthoritativeRefusal(code))
                })?;
            let format = match self.object_format {
                GitHashAlgorithm::Sha1 => GitObjectFormat::Sha1,
                GitHashAlgorithm::Sha256 => GitObjectFormat::Sha256,
            };
            let context = ReceiveContext::new(
                format,
                capabilities,
                receive_limits.clone(),
                SignedPushProfile::Refuse,
            )
            .map_err(receive_error)?;
            let mut receive = ReceivePack::new(context).map_err(receive_error)?;
            crate::bounded_receive_intake::push(
                &mut receive,
                &prefix,
                &receive_limits.wire,
                &mut live,
            )
            .map_err(receive_error)?;
            if attempt
                .request
                .ref_commands()
                .iter()
                .any(|command| matches!(command.proposed_new, ProposedNew::Update(_)))
            {
                let planner = PackPlanner::new(
                    self.object_format,
                    PackWriteProfile::STORED_V1,
                    receive_limits.pack.clone(),
                );
                let plan = planner
                    .plan(&source, &[], &mut live)
                    .map_err(|error| NodeWorkspaceRefusal::MergePack(Box::new(error)))?;
                let (pack, _) = PackWriter::new(receive_limits.pack)
                    .write(&plan, &mut live)
                    .map_err(|error| NodeWorkspaceRefusal::MergePack(Box::new(error)))?;
                crate::bounded_receive_intake::push(
                    &mut receive,
                    &pack,
                    &receive_limits.wire,
                    &mut live,
                )
                .map_err(receive_error)?;
            }
            let mut handoff =
                ProductionReceiveQuarantineHandoff::new(validator, materialized.basis().clone());
            receive
                .finish_with_handoff(&mut handoff, &mut live)
                .map_err(receive_error)?;
            let validated = handoff
                .into_validated_receive()
                .map_err(receive_error)?
                .returning_a_moved_basis();
            #[cfg(test)]
            crate::tests::rival_publication::publish_next(self).await;
            let context = AdmissionContext {
                head_key: self.head_key.clone(),
                tenant_id: self.tenant_id,
                repository_id: self.repository_id,
                principal_id: authenticated.principal_id(),
                idempotency_key: authenticated.client_idempotency_key().clone(),
                object_format: self.object_format,
            };
            let result = if let Some(proof) = source_publication {
                Box::pin(self.admit_basis_bound_scoped_source_receive_in(
                    request, &context, &validated, None, proof, limits,
                ))
                .await
                .map_err(admission_error)?
            } else {
                Box::pin(
                    self.admit_basis_bound_validated_receive_with_authentication_in(
                        request,
                        &context,
                        &validated,
                        limits,
                        None,
                        authenticated.authentication(),
                    ),
                )
                .await
                .map_err(admission_error)?
            };
            if result.commands.iter().any(|c| {
                matches!(
                    c.terminal.outcome,
                    fgit_types::DecisionOutcome::Committed { .. }
                )
            }) {
                self.notify_upload_visibility_head_changed();
                self.refresh_graph_ancestry_index_best_effort_in(request)
                    .await;
            }
            Ok(result)
        };
        // Section 5.2: a request that lost the race for the head is checked
        // again and never refused for having lost. The last round's answer
        // stands; if that is another moved basis, nothing was decided.
        let mut rounds = 1..limits.max_cas_replans;
        let outcome = loop {
            let outcome = Box::pin(check_and_publish()).await;
            if !matches!(&outcome, Err(error) if error.is_overtaken()) || rounds.next().is_none() {
                break outcome;
            }
            if !workspace_request_live(request) {
                break Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
            }
        };
        // The same request, sent twice, may have been decided during these
        // checks. That decision is the answer, not what the checks found since.
        let outcome = match outcome {
            Err(error) if workspace_request_live(request) => match decided().await {
                Ok(Some(result)) => Ok(result),
                Ok(None) | Err(_) => Err(error),
            },
            other => other,
        };
        match outcome {
            Ok(result) => {
                joint_permit.complete_full();
                self.settle_object_and_forge_capacity_guard_in(
                    request,
                    capacity_guard,
                    Self::first_committed_rcr_id(&result),
                    0,
                    0,
                )
                .await;
                Ok(result)
            }
            Err(NodeWorkspaceRefusal::Cancelled { exhaustion }) => {
                joint_permit.cancel(fgit_resource::ResourceVector::ZERO);
                Err(NodeWorkspaceRefusal::Cancelled { exhaustion })
            }
            Err(err) => {
                joint_permit.fail(fgit_resource::ResourceVector::ZERO);
                Err(err)
            }
        }
    }

    /// Bounded, byte-ordered branch listing at one authenticated current head.
    /// Returns (snapshot identity, rows, continuation reference). A continuation
    /// requires the first page's identity and fails if authority has moved.
    /// Caller visibility can only narrow canonical hidden-ref policy.
    pub async fn list_branch_refs_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        after: Option<&RefName>,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            Vec<(RefName, GitOid)>,
            Option<RefName>,
        ),
        NodeWorkspaceRefusal,
    > {
        self.list_ref_page_in(
            request,
            visibility,
            after,
            limit,
            expected_head,
            b"refs/heads/",
        )
        .await
    }

    /// List all current direct refs, including remote-tracking refs and tags,
    /// at one authenticated authority head. Names remain exact bytes and rows
    /// are ordered by those bytes. HEAD is configuration, not a synthetic row.
    ///
    /// The embedding authentication boundary supplies disclosure policy, which
    /// may only narrow canonical visibility. Continuations require the initial
    /// snapshot identity; authority movement refuses rather than mixing pages.
    /// This read never refreshes a client expectation or grants write access.
    pub async fn list_refs_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        after: Option<&RefName>,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            Vec<(RefName, GitOid)>,
            Option<RefName>,
        ),
        NodeWorkspaceRefusal,
    > {
        self.list_ref_page_in(request, visibility, after, limit, expected_head, b"refs/")
            .await
    }

    /// Resolve a full direct ref at the same authority and disclosure boundary
    /// as inventory. A hidden ref has the same observable result as absence.
    pub async fn lookup_ref_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<(RepositoryAuthorityHeadId, Option<GitOid>), NodeWorkspaceRefusal> {
        if !reference.as_bytes().starts_with(b"refs/") {
            return Err(invalid("a full refs/ reference is required"));
        }
        let selected = self.ref_basis_in(request, expected_head).await?;
        let snapshot = selected.snapshot();
        let tip = if visibility.hides(reference.as_bytes())
            || snapshot.hidden_refs.hides(reference.as_bytes())
        {
            None
        } else {
            snapshot.refs.get(reference).copied()
        };
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        Ok((selected.basis().id(), tip))
    }

    /// List current visible tag refs in raw-byte order using the existing
    /// snapshot-bound pagination contract. No automatic dereference or trust.
    pub async fn list_tag_refs_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        after: Option<&RefName>,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            Vec<(RefName, GitOid)>,
            Option<RefName>,
        ),
        NodeWorkspaceRefusal,
    > {
        self.list_ref_page_in(
            request,
            visibility,
            after,
            limit,
            expected_head,
            b"refs/tags/",
        )
        .await
    }

    async fn list_ref_page_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        after: Option<&RefName>,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
        prefix: &[u8],
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            Vec<(RefName, GitOid)>,
            Option<RefName>,
        ),
        NodeWorkspaceRefusal,
    > {
        if !(1..=100).contains(&limit) {
            return Err(invalid("reference page limit must be 1..100"));
        }
        if after.is_some() && expected_head.is_none() {
            return Err(invalid(
                "reference continuation requires a snapshot identity",
            ));
        }
        if after.is_some_and(|name| !name.as_bytes().starts_with(prefix)) {
            return Err(invalid(
                "cursor is outside the selected reference namespace",
            ));
        }
        let selected = self.ref_basis_in(request, expected_head).await?;
        let mut rows = Vec::with_capacity(usize::from(limit));
        let mut next = None;
        for (name, oid) in &selected.snapshot().refs {
            if !workspace_request_live(request) {
                return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
            }
            if !name.as_bytes().starts_with(prefix)
                || after.is_some_and(|cursor| name <= cursor)
                || visibility.hides(name.as_bytes())
                || selected.snapshot().hidden_refs.hides(name.as_bytes())
            {
                continue;
            }
            if rows.len() == usize::from(limit) {
                next = rows
                    .last()
                    .map(|(name, _): &(RefName, GitOid)| name.clone());
                break;
            }
            rows.push((name.clone(), *oid));
        }
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        Ok((selected.basis().id(), rows, next))
    }

    async fn ref_basis_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<crate::MaterializedAdmission, NodeWorkspaceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeWorkspaceRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeWorkspaceRefusal::Authority(Box::new(error)))?;
        if expected_head.is_some_and(|head| head != selected.basis().id()) {
            return Err(invalid("reference snapshot moved"));
        }
        Ok(selected)
    }
}

#[cfg(test)]
mod tests;
