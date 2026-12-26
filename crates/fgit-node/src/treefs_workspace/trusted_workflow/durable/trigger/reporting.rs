//! Persisted watch-to-check handoff. Only ordinary check admission grants authority.
use super::{
    File, Format, GitOid, MAX_EVENTS, MetadataExt, NodeRequestContext, OneNode, Owner, Path, Read,
    RefName, TrustedWorkflowDispatch, TrustedWorkflowFailure, check_directory, commitment, fs, hex,
    invalid, io, lower_hash, merge_queue, pull_request_merge, settled, sha256_digest, write_new,
};
use fgit_admission::merge::native::workflow_checks::WorkflowCheckSourcePolicy;
use fgit_crypto::{Digest, DigestAlgorithm, DigestBytes};
use fgit_types::{DecisionOutcome, PrincipalId};
use std::fmt::Write as _;
mod sources;
pub(super) use sources::Sources;
pub(super) use sources::read_private;
mod settlement;
pub(super) use settlement::recover as recover_settlement;
pub(super) use settlement::{
    finish_by_operator, hash, recorded_by_operator, settle_by_operator, subject, verify_complete,
};

const ORDERED_BRANCH_BINDING: &str = "ordered-branch-updates";

/// Counts refer to observed canonical decisions, including historical retries.
/// Previously reported events are suppression records, never passing checks.
#[derive(Debug, Default)]
pub struct TrustedRefCheckPublication {
    pub source_policy: WorkflowCheckSourcePolicy,
    pub events_reported: usize,
    pub previously_reported: usize,
    pub committed: usize,
    pub refused: usize,
    /// Verified retained candidate intents awaiting their first dispatch. This
    /// pass only defers them; it neither retries CI publication nor executes.
    pub pending_execution: usize,
    /// Stopped between complete events, before the next event's preparation or
    /// admission. This does not acknowledge or discard any outstanding custody.
    pub request_stopped: bool,
    pub error: Option<String>,
}
impl TrustedRefCheckPublication {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"type\":\"workflow_watch_publication\",\"schema_version\":1,\"source_policy\":{},\"events_reported\":{},\"previously_reported\":{},\"committed_decisions\":{},\"refused_decisions\":{},\"pending_execution\":{},\"request_stopped\":{},\"error\":{},\"execution_retried\":false,\"refs_changed\":false}}",
            quote(match self.source_policy {
                WorkflowCheckSourcePolicy::CurrentTip => "current_tip",
                WorkflowCheckSourcePolicy::ReachableBranchAncestor => "reachable_branch_ancestor",
            }),
            self.events_reported,
            self.previously_reported,
            self.committed,
            self.refused,
            self.pending_execution,
            self.request_stopped,
            self.error.as_deref().map_or_else(|| "null".into(), quote)
        )
    }
}

impl OneNode {
    /// Explicitly report settled native-watch events as the operator's publisher.
    /// The caller must be authorized to use this identity; workflow text never
    /// supplies it. A creation-only scope record prevents publisher substitution.
    /// Call before polling to reconcile old work, then after polling to publish
    /// new work. A failed call must stop automatic later execution in that scope.
    /// All child sets of an event are verified before its first submission.
    /// A verified never-started merge intent is counted and deferred to the
    /// execution owner; it provides no check and is never marked reported.
    /// This is not whole-event atomicity, hostile-code isolation or a new queue.
    pub async fn publish_trusted_ref_workflow_checks_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        directory: &[u8],
        parent: &Path,
        publisher: PrincipalId,
        observe: impl FnMut(&str) -> Result<(), String>,
    ) -> TrustedRefCheckPublication {
        self.publish_trusted_ref_workflow_checks_with_source_policy_in(
            request,
            reference,
            directory,
            parent,
            publisher,
            WorkflowCheckSourcePolicy::CurrentTip,
            observe,
        )
        .await
    }

    /// Publish settled branch jobs under one permanently selected source
    /// policy. The ancestor profile binds ordered branch custody, then verifies
    /// the original executed commit from the currently visible reporting branch
    /// during each ordinary check admission. Switching policies or publishers
    /// in the same custody scope refuses before any check is submitted.
    pub async fn publish_trusted_ref_workflow_checks_with_source_policy_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        directory: &[u8],
        parent: &Path,
        publisher: PrincipalId,
        source_policy: WorkflowCheckSourcePolicy,
        observe: impl FnMut(&str) -> Result<(), String>,
    ) -> TrustedRefCheckPublication {
        self.publish_selected_workflow_checks_in(
            request,
            reference,
            directory,
            parent,
            publisher,
            None,
            None,
            None,
            source_policy,
            None,
            observe,
        )
        .await
        .0
    }

    /// Report original settled PR-head runs without executing code or treating
    /// current PR metadata as permission to replace original journal identities.
    pub async fn publish_trusted_pull_request_workflow_checks_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        number: u64,
        directory: &[u8],
        parent: &Path,
        publisher: PrincipalId,
        observe: impl FnMut(&str) -> Result<(), String>,
    ) -> TrustedRefCheckPublication {
        self.publish_trusted_pull_request_workflow_checks_with_source_policy_in(
            request,
            reference,
            number,
            directory,
            parent,
            publisher,
            WorkflowCheckSourcePolicy::CurrentTip,
            observe,
        )
        .await
    }

    /// Report original PR-head executions under an explicitly bound source
    /// policy. Ancestor publication retains ordered source custody and proves
    /// the exact original commit from the same currently visible branch at
    /// ordinary admission. It never supplies check credit for a newer PR tip.
    pub async fn publish_trusted_pull_request_workflow_checks_with_source_policy_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        number: u64,
        directory: &[u8],
        parent: &Path,
        publisher: PrincipalId,
        source_policy: WorkflowCheckSourcePolicy,
        observe: impl FnMut(&str) -> Result<(), String>,
    ) -> TrustedRefCheckPublication {
        self.publish_selected_workflow_checks_in(
            request,
            reference,
            directory,
            parent,
            publisher,
            Some(number),
            None,
            None,
            source_policy,
            None,
            observe,
        )
        .await
        .0
    }

    /// Publish original admitted-candidate evidence under its fixed CI ref.
    /// Current PR metadata never replaces the retained execution identity.
    pub async fn publish_trusted_pull_request_merge_workflow_checks_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        number: u64,
        directory: &[u8],
        parent: &Path,
        publisher: PrincipalId,
        merge: &pull_request_merge::PullRequestMergeWatchConfig,
        observe: impl FnMut(&str) -> Result<(), String>,
    ) -> TrustedRefCheckPublication {
        self.publish_selected_workflow_checks_in(
            request,
            reference,
            directory,
            parent,
            publisher,
            Some(number),
            None,
            Some(merge),
            WorkflowCheckSourcePolicy::CurrentTip,
            None,
            observe,
        )
        .await
        .0
    }

    /// Report original settled queue-candidate executions without selecting a
    /// new queue head. Empty/closed/hidden current state cannot erase historical
    /// check publication responsibility. Original verified execution journals
    /// and ordinary canonical check admission remain the source of evidence.
    pub async fn publish_trusted_queue_head_merge_workflow_checks_in(
        &self,
        request: &NodeRequestContext,
        target: &RefName,
        number: u64,
        directory: &[u8],
        parent: &Path,
        publisher: PrincipalId,
        merge: &pull_request_merge::PullRequestMergeWatchConfig,
        observe: impl FnMut(&str) -> Result<(), String>,
    ) -> TrustedRefCheckPublication {
        self.publish_selected_workflow_checks_in(
            request,
            target,
            directory,
            parent,
            publisher,
            None,
            Some(number),
            Some(merge),
            WorkflowCheckSourcePolicy::CurrentTip,
            None,
            observe,
        )
        .await
        .0
    }

    pub(super) async fn publish_selected_workflow_checks_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        directory: &[u8],
        parent: &Path,
        publisher: PrincipalId,
        pull_number: Option<u64>,
        queue_number: Option<u64>,
        merge_config: Option<&pull_request_merge::PullRequestMergeWatchConfig>,
        source_policy: WorkflowCheckSourcePolicy,
        tracked_event: Option<[u8; 32]>,
        mut observe: impl FnMut(&str) -> Result<(), String>,
    ) -> (TrustedRefCheckPublication, bool) {
        let mut result = TrustedRefCheckPublication {
            source_policy,
            ..Default::default()
        };
        let tracked_key = tracked_event.map(|id| hex(&id));
        let mut tracked_reported = false;
        let work: Result<(), TrustedWorkflowFailure> = async {
            if pull_number == Some(0) { return Err(invalid("pull-request number must be positive")); }
            merge_queue::validate_selection(reference, pull_number, queue_number, merge_config)?;
            if let Some(config) = merge_config { config.validate_for_node(self)?; }
            if !reference.as_bytes().starts_with(b"refs/heads/") || reference.as_bytes().len() > 4096
                || directory.is_empty() || directory.len() > 4096 || !parent.is_absolute()
                || fgit_treefs::TreePath::parse_default(directory).is_err() {
                return Err(invalid("invalid watch check publication scope"));
            }
            if !request.checkpoint_is_live() {
                result.request_stopped = true;
                return Ok(());
            }
            check_directory(parent)?;
            let scope = match (pull_number, queue_number, merge_config) {
                (_, Some(number), _) => merge_queue::scope(self, reference, directory, number),
                (Some(number), None, Some(_)) => pull_request_merge::scope(self, reference, directory, number),
                (Some(number), None, None) => super::pull_request::scope(self, reference, directory, number),
                (None, None, _) => scope(self, reference, directory),
            };
            let root = parent.join(format!("watch-{}", hex(&scope)));
            let _owner = Owner::open(&root)?;
            if let Some(config) = merge_config {
                if config.reference() == reference { return Err(invalid("CI branch must differ from PR source")); }
                config.bind(&root)?;
            }
            let reporting_reference = merge_config.map_or(reference, |config| config.reference());
            let reporter = reporter_identity(&scope, publisher, source_policy);
            // Validate the existing reporter before adding ordered custody, so
            // a refused policy change cannot alter an older watch's mode.
            check_reporter(&root, &reporter)?;
            if source_policy == WorkflowCheckSourcePolicy::ReachableBranchAncestor {
                bind_branch_order(&root, &scope)?;
            }
            bind_reporter(&root, &reporter)?;
            for entry in event_entries(&root)? {
                if !request.checkpoint_is_live() {
                    result.request_stopped = true;
                    return Ok(());
                }
                let path = entry.path();
                let name = entry.file_name();
                let key = name.to_str().and_then(|s|s.strip_prefix("event-")).filter(|s|lower_hash(s))
                    .ok_or_else(|| invalid("unknown watch custody entry"))?;
                check_directory(&path)?;
                if !recover_settlement(self, reporting_reference, directory, &path, &scope, key, &|| request.checkpoint_is_live())? {
                    if let Some(config) = merge_config
                        && super::prestart::pending(self, reference, directory, &path, &scope,
                            key, config, None, &|| request.checkpoint_is_live())? {
                        result.pending_execution += 1;
                        continue;
                    }
                    return Err(invalid("watch event unresolved; automatic check publication and later execution blocked"));
                }
                let sources = Sources::read(&path, &scope, key)?;
                let token = commitment(&[b"frankengit/watch-reported/v1", &reporter, &sources.identity]);
                if reported(&path, &token)? {
                    result.previously_reported += 1;
                    tracked_reported |= tracked_key.as_deref() == Some(key);
                    continue;
                }
                let mut sets = Vec::new();
                let (mut jobs_left, mut bytes_left) = (128usize, 16 * 1024 * 1024usize);
                // The dispatch shares one hard job/evidence envelope across all children.
                for source in &sources.runs {
                    let child = path.join(format!("dispatch-{}", &key[..32]))
                        .join(format!("workflow-{}", hex(&source.run)));
                    let set = self.prepare_trusted_workflow_check_set_with_source_policy(request, &child,
                        digest(source.journal)?, (source.bytes, digest(source.tail)?),
                        publisher, reporting_reference.clone(), source_policy,
                        (jobs_left.max(1), bytes_left.max(1)))?;
                    if !set.targets_commit(sources.commit) { return Err(invalid("watch checks name another executed commit")); }
                    jobs_left = jobs_left.checked_sub(set.len()).ok_or_else(||invalid("watch check job limit exceeded"))?;
                    bytes_left = bytes_left.checked_sub(set.evidence_bytes()).ok_or_else(||invalid("watch check evidence limit exceeded"))?;
                    sets.push(set);
                }
                // Emit only verified manifests. A broken consumer admits no later work.
                for set in &sets {
                    observe(&set.to_json()).map_err(|e| failure(&path,e))?;
                }
                for set in &sets {
                    let published = self.publish_trusted_workflow_check_set_in(request, set,
                        |decision| observe(&decision.to_json())).await;
                    for decision in &published.decisions {
                        match decision.terminal.outcome {
                            DecisionOutcome::Committed { .. } => result.committed += 1,
                            DecisionOutcome::Refused { .. } => result.refused += 1,
                        }
                    }
                    if let Some(error) = published.error { return Err(failure(&path,error)); }
                    if published.decisions.len() != set.len() { return Err(invalid("incomplete watch check decisions")); }
                }
                // Local acknowledgement suppresses only future submissions, never grants
                // a check or conceals a canonical refusal. Retry before it uses original keys.
                write_new(&path.join("reported"), &token)
                    .and_then(|()|File::open(&path)?.sync_all()).map_err(io)?;
                result.events_reported += 1;
                tracked_reported |= tracked_key.as_deref() == Some(key);
            }
            Ok(())
        }.await;
        match work {
            Err(TrustedWorkflowFailure::WatchRecoveryStopped) => result.request_stopped = true,
            Err(error) => result.error = Some(error.to_string()),
            Ok(()) => {}
        }
        (result, tracked_reported)
    }
}

pub(super) fn scope(node: &OneNode, reference: &RefName, directory: &[u8]) -> [u8; 32] {
    commitment(&[
        b"frankengit/ref-workflow-watch/v1",
        node.tenant_id().as_bytes(),
        node.repository_id().as_bytes(),
        node.repository_incarnation_id().as_bytes(),
        reference.as_bytes(),
        directory,
    ])
}
pub(super) fn event_entries(root: &Path) -> Result<Vec<fs::DirEntry>, TrustedWorkflowFailure> {
    let metadata = [
        "owner.lock",
        "publisher",
        "merge-config",
        "landing-principal",
        "refresh-principal",
        "queue-refresh",
        ORDERED_BRANCH_BINDING,
    ];
    let maximum_entries = MAX_EVENTS + metadata.len();
    let mut entries = fs::read_dir(root)
        .map_err(io)?
        .take(maximum_entries + 1)
        .collect::<Result<Vec<_>, _>>()
        .map_err(io)?;
    if entries.len() > maximum_entries {
        return Err(invalid("ref watcher retained-event limit exceeded"));
    }
    entries.retain(|entry| !metadata.iter().any(|name| entry.file_name() == *name));
    if entries.len() > MAX_EVENTS {
        return Err(invalid("ref watcher retained-event limit exceeded"));
    }
    entries.sort_by_key(|entry| entry.file_name());
    Ok(entries)
}
pub(super) fn capture(
    path: &Path,
    scope: [u8; 32],
    event: [u8; 32],
    commit: GitOid,
    dispatch: &TrustedWorkflowDispatch,
    live: &dyn Fn() -> bool,
) -> Result<(), TrustedWorkflowFailure> {
    Sources::capture(path, scope, event, commit, dispatch, live)
}
fn bind_reporter(root: &Path, expected: &[u8; 32]) -> Result<(), TrustedWorkflowFailure> {
    bind_identity(root, "publisher", expected)
}

fn reporter_identity(
    scope: &[u8; 32],
    publisher: PrincipalId,
    source_policy: WorkflowCheckSourcePolicy,
) -> [u8; 32] {
    // Existing exact-tip scopes retain their original persisted bytes.
    let domain: &[u8] = match source_policy {
        WorkflowCheckSourcePolicy::CurrentTip => b"frankengit/watch-reporter/v1",
        WorkflowCheckSourcePolicy::ReachableBranchAncestor => {
            b"frankengit/watch-reporter/reachable-branch-ancestor/v1"
        }
    };
    commitment(&[domain, scope, publisher.as_bytes()])
}

/// A scope keeps the publisher of its first report. Another one is refused
/// before any event is looked at.
pub(super) fn check_publisher(
    root: &Path,
    scope: &[u8; 32],
    publisher: PrincipalId,
    source_policy: WorkflowCheckSourcePolicy,
) -> Result<(), TrustedWorkflowFailure> {
    check_reporter(root, &reporter_identity(scope, publisher, source_policy))
}

fn check_reporter(root: &Path, expected: &[u8; 32]) -> Result<(), TrustedWorkflowFailure> {
    let path = root.join("publisher");
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io(error)),
        Ok(_) if read_private(&path, 32)? == *expected => Ok(()),
        Ok(_) => Err(invalid(
            "watch publisher differs from original reporting identity (including source policy)",
        )),
    }
}

fn branch_order_identity(scope: &[u8; 32]) -> [u8; 32] {
    commitment(&[b"frankengit/watch-ordered-branch-updates/v1", scope])
}

/// Called with the event owner held so a competing latest-only poll cannot
/// reserve an event while this scope is enabling ordered delivery.
pub(super) fn bind_branch_order(
    root: &Path,
    scope: &[u8; 32],
) -> Result<(), TrustedWorkflowFailure> {
    bind_identity(root, ORDERED_BRANCH_BINDING, &branch_order_identity(scope))
}

/// A legacy scope can start either mode. Once ordered delivery has been
/// bound, a latest-only poll would be able to advance past undispatched work.
pub(super) fn check_branch_order(
    root: &Path,
    scope: &[u8; 32],
    ordered: bool,
) -> Result<(), TrustedWorkflowFailure> {
    let path = root.join(ORDERED_BRANCH_BINDING);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io(error)),
        Ok(_) if !ordered => Err(invalid("watch scope requires ordered branch updates")),
        Ok(_) => {
            if read_private(&path, 32)? != branch_order_identity(scope) {
                return Err(invalid(
                    "watch configuration differs from original bound identity",
                ));
            }
            Ok(())
        }
    }
}

pub(super) fn bind_identity(
    root: &Path,
    name: &str,
    expected: &[u8; 32],
) -> Result<(), TrustedWorkflowFailure> {
    let path = root.join(name);
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            if read_private(&path, 32)? != *expected {
                return Err(invalid(if name == "publisher" {
                    "watch publisher differs from original reporting identity"
                } else {
                    "watch configuration differs from original bound identity"
                }));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_new(&path, expected).map_err(io)?;
        }
        Err(error) => return Err(io(error)),
    }
    File::open(&path)
        .and_then(|f| f.sync_all())
        .and_then(|()| File::open(root)?.sync_all())
        .map_err(io)
}
fn reported(path: &Path, expected: &[u8; 32]) -> Result<bool, TrustedWorkflowFailure> {
    let file = path.join("reported");
    match fs::symlink_metadata(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io(e)),
        Ok(_) => (),
    }
    if read_private(&file, 32)? != *expected {
        return Err(invalid("watch publication acknowledgement mismatch"));
    }
    File::open(&file)
        .and_then(|f| f.sync_all())
        .and_then(|()| File::open(path)?.sync_all())
        .map_err(io)?;
    Ok(true)
}
pub(super) fn digest(bytes: [u8; 32]) -> Result<Digest, TrustedWorkflowFailure> {
    Ok(Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&bytes).map_err(|_| invalid("invalid watch digest"))?,
    ))
}
fn failure(path: &Path, detail: String) -> TrustedWorkflowFailure {
    TrustedWorkflowFailure::Journal {
        directory: path.to_owned(),
        detail,
    }
}
pub(super) fn quote(text: &str) -> String {
    let mut s = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            c if c < '\u{20}' => {
                write!(s, "\\u{:04x}", c as u32).expect("writing to a String cannot fail");
            }
            c => s.push(c),
        }
    }
    s.push('"');
    s
}
