//! Exact PR candidates admitted on an operator-owned CI branch before execution.
//! Local custody suppresses retries; ordinary sealed ref admission owns truth.
use super::{
    File, GitOid, NodeRequestContext, NodeWorkspaceRefusal, OneNode, OpenOptions, OpenOptionsExt,
    Path, RefName, RepositoryAuthorityHeadId, Selected, TrustedRefWorkflowPoll,
    TrustedWorkflowArtifactConfig, TrustedWorkflowFailure, WorkflowLimits, cancellation,
    commitment, hex, invalid, invalid_owned, io, merge_queue, pull_request, reporting,
    sha256_digest, workspace_request_live, write_new,
};
use fgit_admission::merge::native::NativeMergeMethod;
use fgit_authority::IdempotencyKey;
use fgit_forge::event::review::ReviewSubject;
use fgit_forge::preparation::rebase::{EmptyCommitPolicy, RebaseCommitter};
use fgit_forge::preparation::replay::ReplayProfile;
use fgit_forge::preparation::{
    MergeCommitStyle, MergeMetadata, MergePreparation, MergeProfile, PreparationLimits,
};
use fgit_forge::{AggregateVersion, PullRequestNumber};
use fgit_pack::full_bundle::FullBundleLimits;
use fgit_pack::full_bundle::retarget::RetargetedBundle;
use fgit_types::{DecisionOutcome, PrincipalId};
use fgit_wire::visibility::RefVisibility;

mod rebase;

/// Explicit replay inputs for a queue watcher. Original author, encoding and
/// message bytes come from each verified source commit, never merge metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PullRequestRebaseWatchPreparation {
    pub upstream: GitOid,
    pub committer: RebaseCommitter,
    pub profile: ReplayProfile,
    pub empty_policy: EmptyCommitPolicy,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PreparationConfig {
    Merge {
        metadata: MergeMetadata,
        profile: MergeProfile,
        style: MergeCommitStyle,
    },
    Rebase(PullRequestRebaseWatchPreparation),
}

/// Explicit trusted-operator permission to replace one fixed CI branch under
/// an exact old-tip lease. It never permits moving either PR branch, bypassing
/// branch protection, or running a conflicted/stale candidate. Metadata is
/// deterministic input; the host clock and repository text cannot supply it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PullRequestMergeWatchConfig {
    reference: RefName,
    principal: PrincipalId,
    preparation: PreparationConfig,
}
impl PullRequestMergeWatchConfig {
    pub fn try_new(
        reference: RefName,
        principal: PrincipalId,
        metadata: MergeMetadata,
        profile: MergeProfile,
        style: MergeCommitStyle,
    ) -> std::io::Result<Self> {
        if !reference.as_bytes().starts_with(b"refs/heads/") || reference.as_bytes().len() > 4096 {
            return Err(std::io::Error::other(
                "merge candidate requires a bounded CI branch",
            ));
        }
        metadata
            .validate()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(Self {
            reference,
            principal,
            preparation: PreparationConfig::Merge {
                metadata,
                profile,
                style,
            },
        })
    }
    /// Prepare a bounded linear replay for one exact queue head. The upstream
    /// remains fixed across events and must be an ancestor of source and target.
    pub fn try_new_rebase(
        reference: RefName,
        principal: PrincipalId,
        upstream: GitOid,
        committer: RebaseCommitter,
        profile: ReplayProfile,
        empty_policy: EmptyCommitPolicy,
    ) -> std::io::Result<Self> {
        if !reference.as_bytes().starts_with(b"refs/heads/")
            || reference.as_bytes().len() > 4096
            || upstream.is_zero()
        {
            return Err(std::io::Error::other(
                "rebase candidate requires a bounded CI branch and nonzero upstream",
            ));
        }
        committer
            .validate()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(Self {
            reference,
            principal,
            preparation: PreparationConfig::Rebase(PullRequestRebaseWatchPreparation {
                upstream,
                committer,
                profile,
                empty_policy,
            }),
        })
    }
    #[must_use]
    pub const fn reference(&self) -> &RefName {
        &self.reference
    }
    #[must_use]
    pub const fn principal(&self) -> PrincipalId {
        self.principal
    }
    #[must_use]
    pub const fn metadata(&self) -> Option<&MergeMetadata> {
        match &self.preparation {
            PreparationConfig::Merge { metadata, .. } => Some(metadata),
            PreparationConfig::Rebase(_) => None,
        }
    }
    #[must_use]
    pub const fn profile(&self) -> MergeProfile {
        match &self.preparation {
            PreparationConfig::Merge { profile, .. } => *profile,
            PreparationConfig::Rebase(rebase) => match rebase.profile {
                ReplayProfile::PathMergeV1 => MergeProfile::PathMergeV1,
                ReplayProfile::BuiltinAttributesV1 => MergeProfile::BuiltinAttributesV1,
                ReplayProfile::ExactRenamesV1 => MergeProfile::ExactRenamesV1,
            },
        }
    }
    #[must_use]
    pub const fn style(&self) -> Option<MergeCommitStyle> {
        match &self.preparation {
            PreparationConfig::Merge { style, .. } => Some(*style),
            PreparationConfig::Rebase(_) => None,
        }
    }
    #[must_use]
    pub const fn method(&self) -> NativeMergeMethod {
        match self.style() {
            Some(MergeCommitStyle::TwoParent) => NativeMergeMethod::MergeCommit,
            Some(MergeCommitStyle::Squash) => NativeMergeMethod::Squash,
            None => NativeMergeMethod::Rebase,
        }
    }
    #[must_use]
    pub const fn rebase(&self) -> Option<&PullRequestRebaseWatchPreparation> {
        match &self.preparation {
            PreparationConfig::Rebase(rebase) => Some(rebase),
            PreparationConfig::Merge { .. } => None,
        }
    }
    pub(super) fn with_reference(&self, reference: RefName) -> std::io::Result<Self> {
        if !reference.as_bytes().starts_with(b"refs/heads/") || reference.as_bytes().len() > 4096 {
            return Err(std::io::Error::other(
                "merge candidate requires a bounded CI branch",
            ));
        }
        Ok(Self {
            reference,
            ..self.clone()
        })
    }
    pub(super) fn validate_for_node(&self, node: &OneNode) -> Result<(), TrustedWorkflowFailure> {
        if self
            .rebase()
            .is_some_and(|rebase| rebase.upstream.algorithm() != node.object_format())
        {
            return Err(invalid(
                "rebase upstream uses a different repository object format",
            ));
        }
        Ok(())
    }

    pub(super) const fn profile_name(&self) -> &'static str {
        match self.profile() {
            MergeProfile::PathMergeV1 => "path",
            MergeProfile::ExactRenamesV1 => "exact-renames",
            MergeProfile::SimilarityRenamesV1 => "similarity-renames-v1",
            MergeProfile::BuiltinAttributesV1 => "builtin-attributes-v1",
            MergeProfile::BuiltinAttributesCompactV2 => "builtin-attributes-compact-v2",
            MergeProfile::RecursivePathMergeV1 => "recursive-path-merge-v1",
            MergeProfile::CompactPathMergeV1 => "compact-path-merge-v1",
        }
    }
    pub(super) const fn style_name(&self) -> &'static str {
        match self.style() {
            Some(MergeCommitStyle::TwoParent) => "merge-commit",
            Some(MergeCommitStyle::Squash) => "squash",
            None => "rebase",
        }
    }
    pub(super) fn identity(&self) -> [u8; 32] {
        let Some(metadata) = self.metadata() else {
            let rebase = self.rebase().expect("rebase configuration");
            return commitment(&[
                b"frankengit/pull-request-rebase-watch-config/v1",
                self.reference.as_bytes(),
                self.principal.as_bytes(),
                rebase.upstream.to_string().as_bytes(),
                rebase.committer.identity.as_bytes(),
                &rebase.committer.timestamp.to_be_bytes(),
                self.profile_name().as_bytes(),
                rebase.empty_name().as_bytes(),
            ]);
        };
        commitment(&[
            b"frankengit/pull-request-merge-watch-config/v1",
            self.reference.as_bytes(),
            self.principal.as_bytes(),
            metadata.author.as_bytes(),
            metadata.committer.as_bytes(),
            &metadata.timestamp.to_be_bytes(),
            &metadata.message,
            self.profile_name().as_bytes(),
            self.style_name().as_bytes(),
        ])
    }
    pub(super) fn bind(&self, root: &Path) -> Result<(), TrustedWorkflowFailure> {
        reporting::bind_identity(root, "merge-config", &self.identity())
    }
}

impl PullRequestRebaseWatchPreparation {
    pub(super) const fn empty_name(&self) -> &'static str {
        match self.empty_policy {
            EmptyCommitPolicy::Stop => "stop",
            EmptyCommitPolicy::Drop => "drop",
            EmptyCommitPolicy::Keep => "keep",
        }
    }
}

pub(super) fn scope(
    node: &OneNode,
    reference: &RefName,
    directory: &[u8],
    number: u64,
) -> [u8; 32] {
    // Configuration is bound immutably INSIDE the scope. Changing it must not
    // escape responsibility for a prior unknown ref decision or execution.
    commitment(&[
        b"frankengit/pull-request-merge-workflow-watch/v1",
        &pull_request::scope(node, reference, directory, number),
    ])
}

pub(super) enum Preparation {
    Ready(Prepared),
    Idle(&'static str),
}

pub(super) struct Prepared {
    pub commit: GitOid,
    pub bundle: Vec<u8>,
    pub(super) subject: ReviewSubject,
    pub(super) source_head: RepositoryAuthorityHeadId,
    pub(super) base: GitOid,
    pub(super) tree: GitOid,
    pub(super) expected_old: Option<GitOid>,
    pub(super) publication_key: [u8; 32],
    pub(super) queue: Option<merge_queue::QueueSelection>,
    pub(super) rebase_commits: Option<Vec<RebaseCommit>>,
}

/// Native inspection coordinates retained with the original bundle. Body
/// digests cover original author/message/encoding and the explicit committer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RebaseCommit {
    pub id: GitOid,
    pub parent: GitOid,
    pub tree: GitOid,
    pub body_sha256: [u8; 32],
}
impl Prepared {
    /// Reconstruct the importer's original single atomic ref command with the
    /// existing canonical request/seal derivation. This is an equality check,
    /// never evidence that a terminal decision exists.
    pub(super) fn publication_identity(
        &self,
        node: &OneNode,
        config: &PullRequestMergeWatchConfig,
    ) -> Result<fgit_types::TxId, TrustedWorkflowFailure> {
        use fgit_authority::{
            ExpectedOld, ProposedNew, RECEIVE_ADMISSION_SCHEMA, RefCommand, SealAttempt,
            SemanticRequest,
        };
        let request = SemanticRequest::build(
            RECEIVE_ADMISSION_SCHEMA,
            node.object_format(),
            true,
            vec![RefCommand {
                name: config.reference.clone(),
                expected_old: self
                    .expected_old
                    .map_or(ExpectedOld::Absent, ExpectedOld::Exactly),
                proposed_new: ProposedNew::Update(self.commit),
                force: false,
            }],
            vec![],
            vec![],
        )
        .map_err(|_| invalid("invalid retained candidate command"))?;
        let attempt = SealAttempt {
            tenant_id: node.tenant_id(),
            repository_id: node.repository_id(),
            authenticated_principal_id: config.principal,
            idempotency_key: IdempotencyKey::new(self.publication_key.to_vec())
                .map_err(|_| invalid("invalid candidate publication identity"))?,
            request,
        };
        attempt
            .derive()
            .map(|(id, _)| id)
            .map_err(|_| invalid("invalid retained candidate transaction"))
    }

    pub(super) fn publication_receipt(&self, tx_id: fgit_types::TxId, committed: bool) -> String {
        format!(
            "{{\"transaction_id\":\"{}\",\"committed\":{},\"publication_key\":\"{}\",\"candidate\":\"{}\"}}",
            tx_id,
            committed,
            hex(&self.publication_key),
            self.commit,
        )
    }

    pub(super) fn to_json(
        &self,
        config: &PullRequestMergeWatchConfig,
        request: &NodeRequestContext,
    ) -> Result<String, TrustedWorkflowFailure> {
        let parents = match config.style() {
            Some(MergeCommitStyle::TwoParent) => format!(
                "\"{}\",\"{}\"",
                self.subject.target_tip, self.subject.source_tip
            ),
            Some(MergeCommitStyle::Squash) => format!("\"{}\"", self.subject.target_tip),
            None => format!(
                "\"{}\"",
                self.rebase_commits
                    .as_ref()
                    .and_then(|commits| commits.last())
                    .ok_or_else(|| invalid("rebase candidate lacks its inspected series"))?
                    .parent
            ),
        };
        let metadata = if let Some(metadata) = config.metadata() {
            format!(
                "\"author_hex\":\"{}\",\"committer_hex\":\"{}\",\"timestamp\":\"{}\",\"message_hex\":\"{}\",",
                hex(metadata.author.as_bytes()),
                hex(metadata.committer.as_bytes()),
                metadata.timestamp,
                hex(&metadata.message),
            )
        } else {
            rebase::metadata_json(self, config)?
        };
        let expected = self
            .expected_old
            .map_or_else(|| "null".into(), |id| format!("\"{id}\""));
        let mut json = format!(
            concat!(
                "{{\"ref_hex\":\"{}\",\"commit\":\"{}\",\"tree\":\"{}\",\"base\":\"{}\",",
                "\"expected_old\":{},\"principal\":\"{}\",\"publication_key\":\"{}\",",
                "\"bundle_sha256\":\"{}\",\"method\":\"{}\",\"profile\":\"{}\",",
                "{}\"policy_epoch\":\"{}\",\"parents\":[{}]}}"
            ),
            hex(config.reference.as_bytes()),
            self.commit,
            self.tree,
            self.base,
            expected,
            config.principal,
            hex(&self.publication_key),
            hex(&sha256_digest(&self.bundle)),
            config.style_name(),
            config.profile_name(),
            metadata,
            self.subject.policy_epoch.get(),
            parents,
        );
        if self.queue.is_some() {
            let mut live = || workspace_request_live(request);
            let landing = self.landing_bundle(config, &mut live)?;
            let digest = landing
                .sha256(&mut live)
                .map_err(|error| invalid_owned(error.to_string()))?;
            json.pop();
            let _ = std::fmt::Write::write_fmt(
                &mut json,
                format_args!(
                    ",\"landing_bundle\":\"landing.bundle\",\"landing_bundle_sha256\":\"{}\"}}",
                    hex(&digest),
                ),
            );
        }
        Ok(json)
    }

    pub(super) fn landing_bundle(
        &self,
        config: &PullRequestMergeWatchConfig,
        live: &mut impl fgit_pack::Deadline,
    ) -> Result<RetargetedBundle<'_>, TrustedWorkflowFailure> {
        RetargetedBundle::parse(
            &self.bundle,
            config.reference(),
            &self.subject.target_ref,
            self.commit,
            FullBundleLimits::default(),
            live,
        )
        .map_err(|error| invalid_owned(error.to_string()))
    }

    /// Retain a target-advertised copy of the exact tested pack as a ready
    /// landing artifact. Only its bounded header changes; streaming borrows
    /// the candidate pack instead of allocating another full bundle buffer.
    pub(super) fn retain_landing_bundle(
        &self,
        config: &PullRequestMergeWatchConfig,
        request: &NodeRequestContext,
        directory: &Path,
    ) -> Result<(), TrustedWorkflowFailure> {
        if self.queue.is_none() {
            return Ok(());
        }
        let mut live = || workspace_request_live(request);
        let landing = self.landing_bundle(config, &mut live)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join("landing.bundle"))
            .map_err(io)?;
        landing
            .write_to(&mut file, &mut live)
            .map_err(|error| invalid_owned(error.to_string()))?;
        file.sync_all()
            .and_then(|()| File::open(directory)?.sync_all())
            .map_err(io)
    }
}

pub(super) fn retained_event(path: &Path) -> Result<String, TrustedWorkflowFailure> {
    // Metadata contributes at most 128 KiB of hex, plus bounded ref names.
    String::from_utf8(reporting::read_private(
        &path.join("event.json"),
        192 * 1024,
    )?)
    .map_err(|_| invalid("invalid retained merge event UTF-8"))
}

impl OneNode {
    /// Watch an exact current native PR, prepare its selected merge/squash tree,
    /// admit it on the configured CI ref, then execute canonical candidate files.
    /// PR branch/path filters retain the original target and incoming source.
    ///
    /// The explicit principal authorizes exact-old CI ref rewrites. Candidate
    /// bytes, original old-tip lease and stable key are synced before admission.
    /// Any failure after reservation retains custody and blocks automatic replay.
    /// Conflicts and stale PR metadata never reserve an event or run a script.
    pub async fn poll_trusted_pull_request_merge_workflows_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        number: u64,
        directory: &[u8],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        limits: WorkflowLimits,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
        merge: &PullRequestMergeWatchConfig,
    ) -> Result<TrustedRefWorkflowPoll, TrustedWorkflowFailure> {
        self.poll_selected_workflows_in(
            request,
            reference,
            directory,
            parent,
            read_prefixes,
            limits,
            artifacts,
            Some(number),
            None,
            Some(merge),
            false,
        )
        .await
    }

    pub(super) async fn prepare_watched_merge_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        selected: &Selected,
        config: &PullRequestMergeWatchConfig,
        event: [u8; 32],
    ) -> Result<Preparation, TrustedWorkflowFailure> {
        config.validate_for_node(self)?;
        let pull = selected
            .pull
            .as_ref()
            .ok_or_else(|| invalid("merge watch requires a PR"))?;
        if config.reference == pull.target || config.reference == *reference {
            return Err(invalid("CI branch must differ from both PR branches"));
        }
        if pull.recorded_source != selected.commit || pull.recorded_target != pull.target_commit {
            return Ok(Preparation::Idle("pull_request_stale"));
        }
        let state = match self.materialize_admission_in(request).await {
            Ok(state) => state,
            Err(error) if cancellation::materialization(&error) => {
                return Ok(Preparation::Idle("stopped_before_reservation"));
            }
            Err(error) => {
                return Err(TrustedWorkflowFailure::Source(
                    NodeWorkspaceRefusal::Authority(Box::new(error)),
                ));
            }
        };
        if state.basis().id() != selected.head {
            return Ok(Preparation::Idle("source_moved"));
        }
        if state
            .snapshot()
            .hidden_refs
            .hides(config.reference.as_bytes())
        {
            return Err(invalid("merge candidate CI branch is unavailable"));
        }
        let expected_old = state.snapshot().refs.get(&config.reference).copied();
        let subject = ReviewSubject {
            pull_request: PullRequestNumber::try_new(pull.number)
                .ok_or_else(|| invalid("invalid PR number"))?,
            pull_request_version: AggregateVersion::try_new(pull.version)
                .ok_or_else(|| invalid("invalid PR version"))?,
            source_ref: reference.clone(),
            target_ref: pull.target.clone(),
            source_tip: selected.commit,
            target_tip: pull.target_commit,
            policy_epoch: pull.policy_epoch,
        };
        if config.rebase().is_some() {
            return self
                .prepare_watched_rebase_in(request, selected, config, subject, expected_old, event)
                .await;
        }
        let metadata = config.metadata().expect("merge preparation metadata");
        let style = config.style().expect("merge preparation style");
        let artifact = if let Some(queue) = &selected.queue {
            self.prepare_queue_head_bundle_with_options_in(
                request,
                queue.number,
                queue.version,
                &subject,
                &RefVisibility::new(),
                metadata,
                PreparationLimits::default(),
                config.profile(),
                style,
            )
            .await
            .map(|artifact| (artifact.source_head, artifact.outcome, artifact.bundle))
        } else {
            self.prepare_pull_request_bundle_with_options_in(
                request,
                &subject,
                &RefVisibility::new(),
                metadata,
                PreparationLimits::default(),
                config.profile(),
                style,
            )
            .await
            .map(|artifact| (artifact.source_head, artifact.outcome, artifact.bundle))
        };
        let (source_head, outcome, candidate_bundle) = match artifact {
            Ok(artifact) => artifact,
            Err(
                NodeWorkspaceRefusal::StaleWorkspaceBase | NodeWorkspaceRefusal::RefUnavailable,
            ) => {
                return Ok(Preparation::Idle(if selected.queue.is_some() {
                    "queue_head_stale"
                } else {
                    "pull_request_stale"
                }));
            }
            Err(NodeWorkspaceRefusal::Cancelled { .. }) => {
                return Ok(Preparation::Idle("stopped_before_reservation"));
            }
            Err(error) => return Err(TrustedWorkflowFailure::Source(error)),
        };
        if source_head != selected.head {
            return Ok(Preparation::Idle("source_moved"));
        }
        let plan = match outcome {
            MergePreparation::Clean(plan) => plan,
            MergePreparation::Conflicted { .. } => {
                return Ok(Preparation::Idle("merge_conflicted"));
            }
            MergePreparation::AlreadyUpToDate { .. } => {
                return Ok(Preparation::Idle("merge_up_to_date"));
            }
        };
        let bundle = rebind_bundle(
            candidate_bundle
                .as_deref()
                .ok_or_else(|| invalid("clean candidate has no bundle"))?,
            &pull.target,
            &config.reference,
            plan.commit,
            &mut || workspace_request_live(request),
        )?;
        Ok(Preparation::Ready(Prepared {
            commit: plan.commit,
            bundle,
            subject,
            source_head: selected.head,
            base: plan.base,
            tree: plan.tree,
            expected_old,
            publication_key: commitment(&[
                b"frankengit/watched-merge-ref-publication/v1",
                &event,
                &config.identity(),
            ]),
            queue: selected.queue.clone(),
            rebase_commits: None,
        }))
    }

    pub(super) async fn publish_watched_merge_in(
        &self,
        request: &NodeRequestContext,
        prepared: &Prepared,
        config: &PullRequestMergeWatchConfig,
        directory: &Path,
    ) -> Result<RepositoryAuthorityHeadId, TrustedWorkflowFailure> {
        // This lease is the one persisted BEFORE admission. Never refresh it
        // on a CAS refusal or derive a new key to escape a terminal decision.
        // Terminal resolution must precede current queue/head validation: the
        // original successful publication itself advanced that head. Fresh
        // intake still pins the original authenticated preparation snapshot.
        let key = IdempotencyKey::new(prepared.publication_key.to_vec())
            .map_err(|_| invalid("invalid candidate publication identity"))?;
        let session = crate::LoopbackReceiveSession::authenticated(config.principal, key);
        let admitted = self
            .import_incremental_git_bundle_at_head_durable_in(
                request,
                &session,
                &prepared.bundle,
                &[(config.reference.clone(), prepared.expected_old)],
                prepared.source_head,
                Default::default(),
            )
            .await
            .map_err(TrustedWorkflowFailure::Source)?;
        if admitted.commands.len() != 1 {
            return Err(invalid(
                "candidate publication returned an unexpected command set",
            ));
        }
        let command = &admitted.commands[0];
        if command.tx_id != prepared.publication_identity(self, config)? {
            return Err(invalid(
                "candidate publication returned another transaction",
            ));
        }
        let committed = matches!(command.terminal.outcome, DecisionOutcome::Committed { .. });
        let receipt = prepared.publication_receipt(command.tx_id, committed);
        let receipt_path = directory.join("candidate-publication.json");
        match super::fs::symlink_metadata(&receipt_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                write_new(&receipt_path, receipt.as_bytes())
                    .and_then(|()| File::open(directory)?.sync_all())
                    .map_err(io)?;
            }
            Err(error) => return Err(io(error)),
            Ok(_) => {
                if reporting::read_private(&receipt_path, 4096)? != receipt.as_bytes() {
                    return Err(invalid("retained candidate publication receipt differs"));
                }
                File::open(&receipt_path)
                    .and_then(|file| file.sync_all())
                    .and_then(|()| File::open(directory)?.sync_all())
                    .map_err(io)?;
            }
        }
        if !committed {
            return Err(invalid(
                "canonical candidate CI ref publication refused; original lease and identity retained",
            ));
        }
        // Publication advanced authority. Recheck the SAME original PR subject;
        // a changed PR, branch, or policy cannot silently select another run.
        let head = if let Some(queue) = &prepared.queue {
            self.validate_queue_workflow_candidate_in(request, queue, &prepared.subject, None)
                .await
        } else {
            self.validate_pull_request_preparation_in(
                request,
                &prepared.subject,
                &RefVisibility::new(),
            )
            .await
            .map_err(TrustedWorkflowFailure::Source)
        }?;
        if config.rebase().is_some() {
            self.verify_watched_rebase_in(request, prepared, config, head)
                .await?;
        }
        Ok(head)
    }
}

fn rebind_bundle(
    bytes: &[u8],
    original: &RefName,
    destination: &RefName,
    commit: GitOid,
    live: &mut impl fgit_pack::Deadline,
) -> Result<Vec<u8>, TrustedWorkflowFailure> {
    RetargetedBundle::parse(
        bytes,
        original,
        destination,
        commit,
        FullBundleLimits::default(),
        live,
    )
    .and_then(|bundle| bundle.into_vec(live))
    .map_err(|error| invalid_owned(error.to_string()))
}

#[cfg(test)]
mod profile_binding_tests {
    use super::*;

    #[test]
    fn legacy_merge_and_squash_identity_bytes_are_unchanged() {
        for (style, expected) in [
            (
                MergeCommitStyle::TwoParent,
                "8dc475069b205ee0289c19117673032b4ada61ed66c59a6f22135aae8a07be3c",
            ),
            (
                MergeCommitStyle::Squash,
                "c7bb05fb77d627f7abd3540b8b23da2a27522dd331cfb8a49291c7b424a1100d",
            ),
        ] {
            let config = PullRequestMergeWatchConfig::try_new(
                RefName::try_new(b"refs/heads/ci/pr-1").unwrap(),
                PrincipalId::from_bytes([0x73; 16]),
                MergeMetadata {
                    author: "CI <ci@example.invalid>".into(),
                    committer: "CI <ci@example.invalid>".into(),
                    timestamp: 1,
                    message: b"check the exact candidate\n".to_vec(),
                },
                MergeProfile::PathMergeV1,
                style,
            )
            .unwrap();
            assert_eq!(hex(&config.identity()), expected);
            assert_eq!(config.style(), Some(style));
            assert!(config.metadata().is_some());
            assert!(config.rebase().is_none());
        }
    }

    #[test]
    fn rebase_identity_binds_all_explicit_replay_inputs_without_merge_metadata() {
        let upstream =
            GitOid::from_hex(fgit_types::GitHashAlgorithm::Sha1, &"a".repeat(40)).unwrap();
        let config = PullRequestMergeWatchConfig::try_new_rebase(
            RefName::try_new(b"refs/heads/ci/pr-1").unwrap(),
            PrincipalId::from_bytes([0x73; 16]),
            upstream,
            RebaseCommitter {
                identity: "Replay <ci@example.invalid>".into(),
                timestamp: 42,
            },
            ReplayProfile::PathMergeV1,
            EmptyCommitPolicy::Stop,
        )
        .unwrap();
        assert_eq!(config.method(), NativeMergeMethod::Rebase);
        assert_eq!(config.style(), None);
        assert_eq!(config.metadata(), None);
        let mut changed = config.clone();
        let PreparationConfig::Rebase(rebase) = &mut changed.preparation else {
            unreachable!()
        };
        rebase.upstream =
            GitOid::from_hex(fgit_types::GitHashAlgorithm::Sha1, &"b".repeat(40)).unwrap();
        assert_ne!(changed.identity(), config.identity());
        for change in 0..4 {
            let mut changed = config.clone();
            let PreparationConfig::Rebase(rebase) = &mut changed.preparation else {
                unreachable!()
            };
            match change {
                0 => rebase.committer.identity = "Other <other@example.invalid>".into(),
                1 => rebase.committer.timestamp += 1,
                2 => rebase.profile = ReplayProfile::ExactRenamesV1,
                _ => rebase.empty_policy = EmptyCommitPolicy::Drop,
            }
            assert_ne!(changed.identity(), config.identity());
        }
    }

    #[test]
    fn merge_profiles_have_distinct_durable_config_identities() {
        let config = |profile| {
            PullRequestMergeWatchConfig::try_new(
                RefName::try_new(b"refs/heads/ci/pr-1").unwrap(),
                PrincipalId::from_bytes([0x73; 16]),
                MergeMetadata {
                    author: "CI <ci@example.invalid>".into(),
                    committer: "CI <ci@example.invalid>".into(),
                    timestamp: 1,
                    message: b"check the exact candidate\n".to_vec(),
                },
                profile,
                MergeCommitStyle::TwoParent,
            )
            .unwrap()
        };
        let path = config(MergeProfile::PathMergeV1);
        let renames = config(MergeProfile::ExactRenamesV1);
        let attributes = config(MergeProfile::BuiltinAttributesV1);
        let recursive = config(MergeProfile::RecursivePathMergeV1);
        let compact = config(MergeProfile::CompactPathMergeV1);
        assert_eq!(path.profile_name(), "path");
        assert_eq!(renames.profile_name(), "exact-renames");
        assert_eq!(attributes.profile_name(), "builtin-attributes-v1");
        assert_eq!(recursive.profile_name(), "recursive-path-merge-v1");
        assert_eq!(compact.profile_name(), "compact-path-merge-v1");
        for previous in [&path, &renames, &attributes, &recursive] {
            assert_ne!(compact.identity(), previous.identity());
        }
        assert_eq!(
            compact.identity(),
            config(MergeProfile::CompactPathMergeV1).identity()
        );
        assert_ne!(recursive.identity(), path.identity());
        assert_ne!(recursive.identity(), renames.identity());
        assert_ne!(recursive.identity(), attributes.identity());
        assert_eq!(
            recursive.identity(),
            config(MergeProfile::RecursivePathMergeV1).identity()
        );
        assert_ne!(attributes.identity(), path.identity());
        assert_ne!(attributes.identity(), renames.identity());
        assert_eq!(
            attributes.identity(),
            config(MergeProfile::BuiltinAttributesV1).identity()
        );
    }
}
