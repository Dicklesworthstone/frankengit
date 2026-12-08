//! Queue-only replay prepares and inspects every actual rewritten commit before
//! reserving CI work. Retained coordinates describe the original native bytes.

use super::{
    GitOid, NodeRequestContext, NodeWorkspaceRefusal, OneNode, Preparation, PreparationLimits,
    Prepared, PullRequestMergeWatchConfig, RebaseCommit, RefVisibility, ReviewSubject, Selected,
    TrustedWorkflowFailure, commitment, hex, invalid, invalid_owned, rebind_bundle, sha256_digest,
    workspace_request_live,
};
use crate::BundleInspectionRefusal;
use fgit_forge::preparation::rebase::{RebasePreparation, RebaseStop};
use fgit_forge::review::ReviewOptions;
use fgit_types::RepositoryAuthorityHeadId;

pub(super) fn metadata_json(
    prepared: &Prepared,
    config: &PullRequestMergeWatchConfig,
) -> Result<String, TrustedWorkflowFailure> {
    let rebase = config
        .rebase()
        .ok_or_else(|| invalid("missing rebase configuration"))?;
    let commits = prepared
        .rebase_commits
        .as_ref()
        .ok_or_else(|| invalid("missing inspected rebase series"))?;
    if commits.is_empty() || commits.len() > 256 {
        return Err(invalid("invalid inspected rebase series length"));
    }
    let series = commits
        .iter()
        .map(|commit| {
            format!(
                "{{\"commit\":\"{}\",\"parent\":\"{}\",\"tree\":\"{}\",\"body_sha256\":\"{}\"}}",
                commit.id,
                commit.parent,
                commit.tree,
                hex(&commit.body_sha256),
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!(
        "\"committer_hex\":\"{}\",\"timestamp\":\"{}\",\"upstream\":\"{}\",\"empty\":\"{}\",\"series\":[{}],",
        hex(rebase.committer.identity.as_bytes()),
        rebase.committer.timestamp,
        rebase.upstream,
        rebase.empty_name(),
        series,
    ))
}

impl OneNode {
    /// After resolving the original CI transaction, revalidate the retained
    /// series against actual native bundle bytes before the first execution.
    /// This also covers prestart recovery without consulting new replay input.
    pub(super) async fn verify_watched_rebase_in(
        &self,
        request: &NodeRequestContext,
        prepared: &Prepared,
        config: &PullRequestMergeWatchConfig,
        head: RepositoryAuthorityHeadId,
    ) -> Result<(), TrustedWorkflowFailure> {
        let retained = prepared
            .rebase_commits
            .as_ref()
            .ok_or_else(|| invalid("missing retained rebase inspection"))?;
        let rebase = config
            .rebase()
            .ok_or_else(|| invalid("missing rebase configuration"))?;
        let mut live = || workspace_request_live(request);
        let bundle = prepared
            .landing_bundle(config, &mut live)?
            .into_vec(&mut live)
            .map_err(|error| invalid_owned(error.to_string()))?;
        let inspection = self
            .inspect_pull_request_rebase_bundle_in(
                request,
                &prepared.subject,
                rebase.upstream,
                prepared.commit,
                &bundle,
                &RefVisibility::new(),
                Some(head),
                &ReviewOptions::default(),
            )
            .await
            .map_err(|error| invalid_owned(error.to_string()))?;
        if inspection.commits.len() != retained.len()
            || inspection
                .commits
                .iter()
                .zip(retained)
                .any(|(actual, original)| {
                    actual.id != original.id
                        || actual.parent != original.parent
                        || actual.tree != original.tree
                        || sha256_digest(&actual.body) != original.body_sha256
                })
        {
            return Err(invalid(
                "original rebase bundle parents or native metadata differ",
            ));
        }
        Ok(())
    }

    pub(super) async fn prepare_watched_rebase_in(
        &self,
        request: &NodeRequestContext,
        selected: &Selected,
        config: &PullRequestMergeWatchConfig,
        subject: ReviewSubject,
        expected_old: Option<GitOid>,
        event: [u8; 32],
    ) -> Result<Preparation, TrustedWorkflowFailure> {
        let rebase = config
            .rebase()
            .ok_or_else(|| invalid("missing rebase configuration"))?;
        let queue = selected
            .queue
            .as_ref()
            .ok_or_else(|| invalid("automatic rebase requires an exact queue head"))?;
        let artifact = self
            .prepare_queue_head_rebase_bundle_with_profile_in(
                request,
                queue.number,
                queue.version,
                &subject,
                &RefVisibility::new(),
                rebase.upstream,
                &rebase.committer,
                PreparationLimits::default(),
                rebase.empty_policy,
                rebase.profile,
            )
            .await;
        let artifact = match artifact {
            Ok(artifact) => artifact,
            Err(
                NodeWorkspaceRefusal::StaleWorkspaceBase | NodeWorkspaceRefusal::RefUnavailable,
            ) => {
                return Ok(Preparation::Idle("queue_head_stale"));
            }
            Err(NodeWorkspaceRefusal::Cancelled { .. }) => {
                return Ok(Preparation::Idle("stopped_before_reservation"));
            }
            Err(error) => return Err(TrustedWorkflowFailure::Source(error)),
        };
        if artifact.source_head != selected.head {
            return Ok(Preparation::Idle("source_moved"));
        }
        let plan = match artifact.preparation.outcome {
            RebasePreparation::Clean(plan) => plan,
            RebasePreparation::Stopped {
                reason: RebaseStop::Conflicted(_),
                ..
            } => {
                return Ok(Preparation::Idle("rebase_conflicted"));
            }
            RebasePreparation::Stopped {
                reason: RebaseStop::BecameEmpty,
                ..
            } => {
                return Ok(Preparation::Idle("rebase_became_empty"));
            }
        };
        if plan.commit == subject.target_tip {
            return Ok(Preparation::Idle("rebase_empty_series"));
        }
        let original = artifact
            .preparation
            .bundle
            .ok_or_else(|| invalid("clean rebase candidate has no bundle"))?;
        // This is native whole-series inspection, not just a final-tree diff:
        // source and candidate suffixes, every intermediate tree, exact native
        // commit metadata, target-only closure and cumulative review budgets.
        let inspection = self
            .inspect_pull_request_rebase_bundle_in(
                request,
                &subject,
                rebase.upstream,
                plan.commit,
                &original,
                &RefVisibility::new(),
                Some(selected.head),
                &ReviewOptions::default(),
            )
            .await;
        let inspection = match inspection {
            Ok(inspection) => inspection,
            Err(
                BundleInspectionRefusal::SnapshotMoved | BundleInspectionRefusal::RefUnavailable,
            ) => {
                return Ok(Preparation::Idle("queue_head_stale"));
            }
            Err(_) if !workspace_request_live(request) => {
                return Ok(Preparation::Idle("stopped_before_reservation"));
            }
            Err(error) => return Err(invalid_owned(error.to_string())),
        };
        if inspection.source_head != selected.head
            || inspection.commits.is_empty()
            || inspection.commits.len() > 256
            || inspection
                .commits
                .last()
                .is_none_or(|commit| commit.id != plan.commit || commit.tree != plan.tree)
        {
            return Err(invalid(
                "inspected rebase differs from the prepared candidate",
            ));
        }
        let commits = inspection
            .commits
            .into_iter()
            .map(|commit| RebaseCommit {
                id: commit.id,
                parent: commit.parent,
                tree: commit.tree,
                body_sha256: sha256_digest(&commit.body),
            })
            .collect();
        let bundle = rebind_bundle(
            &original,
            &subject.target_ref,
            config.reference(),
            plan.commit,
            &mut || workspace_request_live(request),
        )?;
        Ok(Preparation::Ready(Prepared {
            commit: plan.commit,
            bundle,
            subject,
            source_head: selected.head,
            base: rebase.upstream,
            tree: plan.tree,
            expected_old,
            publication_key: commitment(&[
                b"frankengit/watched-merge-ref-publication/v1",
                &event,
                &config.identity(),
            ]),
            queue: selected.queue.clone(),
            rebase_commits: Some(commits),
        }))
    }
}
