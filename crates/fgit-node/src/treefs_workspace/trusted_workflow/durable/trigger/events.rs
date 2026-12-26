//! Events that a workflow watch could not finish, for the operator of this host.
//!
//! A watch that is killed in the middle of a job cannot know what the job did,
//! so it does not start that event again and waits. This file shows such events
//! and lets the operator settle one as not successful. Neither call starts,
//! repeats or stops a script, and neither removes a file.

use super::{
    GitOid, OneNode, Owner, Path, RefName, SCOPE_IN_USE, TrustedWorkflowFailure, check_directory,
    fs, hex, invalid, io, lower_hash, reporting, settled,
};
use std::fmt::Write as _;
use std::fs::File;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const MAX_SCOPES: usize = 4096;
/// A running watch frees its folder between two attempts. Wait that long.
const LOCK_WAIT: Duration = Duration::from_secs(10);
/// A list waits less, once for all folders: a watch that runs a job keeps its
/// folder for as long as the job takes.
const LIST_WAIT: Duration = Duration::from_secs(2);
const LOCK_POLL: Duration = Duration::from_millis(20);

/// Why an event of a watch folder has no settled result yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkflowWatchEventState {
    /// A watch works in this folder right now, so the event may be running.
    InUse,
    /// The result is stored. The next start of the watch takes it over.
    Recorded,
    /// None of its scripts was started. The next start of the watch does it.
    NotStarted,
    /// Its execution was cut short. The watch waits for the operator.
    Blocked,
}

impl WorkflowWatchEventState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InUse => "in_use",
            Self::Recorded => "recorded",
            Self::NotStarted => "not_started",
            Self::Blocked => "blocked",
        }
    }
}

/// One event without a settled result.
#[derive(Clone, Debug)]
pub struct WorkflowWatchEvent {
    event: String,
    state: WorkflowWatchEventState,
    source: Option<(RefName, GitOid)>,
    directory: PathBuf,
    detail: Option<String>,
}

impl WorkflowWatchEvent {
    /// The 64 hexadecimal digits that name the event everywhere.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.event
    }

    #[must_use]
    pub const fn state(&self) -> WorkflowWatchEventState {
        self.state
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"event_id\":\"{}\",\"state\":\"{}\",{},\"custody_directory\":{},\"detail\":{}}}",
            self.event,
            self.state.as_str(),
            source_json(self.source.as_ref()),
            reporting::quote(&self.directory.to_string_lossy()),
            optional(self.detail.as_deref()),
        )
    }
}

/// Everything below one run parent that belongs to this repository.
#[derive(Clone, Debug, Default)]
pub struct WorkflowWatchEvents {
    settled: usize,
    other_repositories: usize,
    unfinished: Vec<WorkflowWatchEvent>,
}

impl WorkflowWatchEvents {
    #[must_use]
    pub const fn settled(&self) -> usize {
        self.settled
    }

    #[must_use]
    pub fn unfinished(&self) -> &[WorkflowWatchEvent] {
        &self.unfinished
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        let mut events = String::new();
        for event in &self.unfinished {
            if !events.is_empty() {
                events.push(',');
            }
            events.push_str(&event.to_json());
        }
        format!(
            concat!(
                "{{\"type\":\"workflow_watch_events\",\"schema_version\":1,\"settled\":{},",
                "\"other_repositories\":{},\"blocked\":{},\"unfinished\":[{}]}}"
            ),
            self.settled,
            self.other_repositories,
            self.unfinished
                .iter()
                .filter(|event| event.state == WorkflowWatchEventState::Blocked)
                .count(),
            events,
        )
    }
}

/// What settling one event did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkflowWatchSettlementResult {
    /// The event is recorded as stopped, never as successful.
    NotSuccessful,
    /// The watch had stored the full result itself; only its last mark was
    /// missing. Nothing about that result was changed.
    AlreadyRecorded,
    /// The folder held no event record, so nothing of it was ever started. It
    /// was moved aside, and the watch selects the event as a new one.
    NeverStarted,
}

/// The answer to one settled event.
#[derive(Clone, Debug)]
pub struct WorkflowWatchSettlement {
    event: String,
    result: WorkflowWatchSettlementResult,
    source: Option<(RefName, GitOid)>,
    selected: usize,
    recorded: usize,
    unfinished: Option<String>,
}

impl WorkflowWatchSettlement {
    #[must_use]
    pub const fn result(&self) -> WorkflowWatchSettlementResult {
        self.result
    }

    /// Workflows of the event that had finished and keep their own evidence.
    #[must_use]
    pub const fn recorded_workflows(&self) -> usize {
        self.recorded
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        let (result, next) = match self.result {
            WorkflowWatchSettlementResult::NotSuccessful => (
                "not_successful",
                "The next start of the workflow watch reports the stored results, if there are \
                 any. A workflow without a result reports nothing, so a check that a branch \
                 requires stays missing. Push a new commit to run the workflows again.",
            ),
            WorkflowWatchSettlementResult::AlreadyRecorded => (
                "already_recorded",
                "The next start of the workflow watch reports the stored results.",
            ),
            WorkflowWatchSettlementResult::NeverStarted => (
                "never_started",
                "The next start of the workflow watch runs this event for the first time.",
            ),
        };
        format!(
            concat!(
                "{{\"type\":\"workflow_watch_event_settlement\",\"schema_version\":1,",
                "\"event_id\":\"{}\",\"result\":\"{}\",{},\"selected_workflows\":{},",
                "\"recorded_workflows\":{},\"unfinished\":{},\"scripts_started\":false,",
                "\"files_removed\":false,\"next\":{}}}"
            ),
            self.event,
            result,
            source_json(self.source.as_ref()),
            self.selected,
            self.recorded,
            optional(self.unfinished.as_deref()),
            reporting::quote(next),
        )
    }
}

impl OneNode {
    /// List the events below `parent` that have no settled result. This needs
    /// no watch to be stopped: a folder that a watch works in is only named.
    pub fn workflow_watch_events(
        &self,
        parent: &Path,
        live: &dyn Fn() -> bool,
    ) -> Result<WorkflowWatchEvents, TrustedWorkflowFailure> {
        let mut result = WorkflowWatchEvents::default();
        let until = Instant::now() + LIST_WAIT;
        for (_, root) in scopes(parent, live)? {
            let mut found = scan(self, &root, live)?;
            if !found.unfinished.is_empty() {
                match own(&root, until, live) {
                    // Look again while no watch can change anything here. The
                    // event may have finished after the first look.
                    Ok(_owner) => found = scan(self, &root, live)?,
                    Err(TrustedWorkflowFailure::InvalidInput(SCOPE_IN_USE)) => {
                        for event in &mut found.unfinished {
                            event.state = WorkflowWatchEventState::InUse;
                            event.detail = None;
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            result.settled += found.settled;
            result.other_repositories += found.other_repositories;
            result.unfinished.append(&mut found.unfinished);
        }
        Ok(result)
    }

    /// Settle one event that a killed or failed watch left behind, as not
    /// successful. The operator states with this call that no process of the
    /// event still matters; nothing here looks for one.
    ///
    /// Workflows that had finished keep their own evidence, which the next
    /// start of the watch reports. All others stay without a result. Repeating
    /// an interrupted call finishes it.
    pub fn settle_workflow_watch_event(
        &self,
        parent: &Path,
        event: &str,
        live: &dyn Fn() -> bool,
    ) -> Result<WorkflowWatchSettlement, TrustedWorkflowFailure> {
        if !lower_hash(event) {
            return Err(invalid(
                "a workflow event is named by 64 lowercase hexadecimal digits",
            ));
        }
        let name = format!("event-{event}");
        let Some((scope, root)) = scopes(parent, live)?
            .into_iter()
            .find(|(_, root)| fs::symlink_metadata(root.join(&name)).is_ok())
        else {
            return Err(invalid(
                "no workflow event of this name is below run parent",
            ));
        };
        // The same two locks in the same order as a watch, so neither can work
        // on the event at the same time as the other.
        let service = parent.join(format!("service-{}", hex(&scope)));
        let _service = match fs::symlink_metadata(&service) {
            Ok(_) => Some(own(&service, Instant::now() + LOCK_WAIT, live)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(io(error)),
        };
        let _owner = own(&root, Instant::now() + LOCK_WAIT, live)?;
        let path = root.join(&name);
        check_directory(&path)?;
        if matches!(settled(&path, event), Ok(true)) {
            return Err(invalid("this workflow event is already settled"));
        }
        let mut settlement = WorkflowWatchSettlement {
            event: event.to_owned(),
            result: WorkflowWatchSettlementResult::NotSuccessful,
            source: None,
            selected: 0,
            recorded: 0,
            unfinished: None,
        };
        let subject = match reporting::subject(self, &path, event, live) {
            Ok(Some(subject)) => subject,
            Ok(None) => {
                return Err(invalid("this workflow event belongs to another repository"));
            }
            Err(error) => {
                if !live() {
                    return Err(TrustedWorkflowFailure::WatchRecoveryStopped);
                }
                if !only_reserved(&path)? {
                    return Err(error);
                }
                set_aside(parent, &root, &path, event)?;
                settlement.result = WorkflowWatchSettlementResult::NeverStarted;
                return Ok(settlement);
            }
        };
        settlement.source = Some((subject.reference.clone(), subject.commit));
        let outcome = if reporting::recorded_by_operator(&path)? {
            reporting::finish_by_operator(&path, &scope, event)?
        } else {
            if not_started(&path)? {
                return Err(invalid(
                    "no script of this event was started; the next start of the watch does that",
                ));
            }
            match reporting::recover_settlement(
                self,
                &subject.reference,
                &subject.workflow_directory,
                &path,
                &scope,
                event,
                live,
            ) {
                Ok(true) => {
                    settlement.result = WorkflowWatchSettlementResult::AlreadyRecorded;
                    return Ok(settlement);
                }
                Ok(false) => {}
                // A handoff that cannot be verified is no result. Its files
                // stay, and the event is settled without them.
                Err(_) if live() => {}
                Err(error) => return Err(error),
            }
            reporting::settle_by_operator(self, &subject, &path, &scope, event, live)?
        };
        settlement.selected = outcome.selected;
        settlement.recorded = outcome.recorded;
        settlement.unfinished = outcome.unfinished;
        Ok(settlement)
    }
}

/// Every `watch-<scope>` folder, in one stable order.
fn scopes(
    parent: &Path,
    live: &dyn Fn() -> bool,
) -> Result<Vec<([u8; 32], PathBuf)>, TrustedWorkflowFailure> {
    if !parent.is_absolute() {
        return Err(invalid("the run parent must be an absolute path"));
    }
    check_directory(parent)?;
    let mut scopes = Vec::new();
    for entry in fs::read_dir(parent).map_err(io)? {
        if !live() {
            return Err(TrustedWorkflowFailure::WatchRecoveryStopped);
        }
        let entry = entry.map_err(io)?;
        let name = entry.file_name();
        let Some(scope) = name
            .to_str()
            .and_then(|name| name.strip_prefix("watch-"))
            .filter(|scope| lower_hash(scope))
        else {
            continue;
        };
        if scopes.len() == MAX_SCOPES {
            return Err(invalid("too many workflow watch folders below run parent"));
        }
        check_directory(&entry.path())?;
        scopes.push((reporting::hash(scope)?, entry.path()));
    }
    scopes.sort();
    Ok(scopes)
}

fn scan(
    node: &OneNode,
    root: &Path,
    live: &dyn Fn() -> bool,
) -> Result<WorkflowWatchEvents, TrustedWorkflowFailure> {
    let mut result = WorkflowWatchEvents::default();
    for entry in reporting::event_entries(root)? {
        if !live() {
            return Err(TrustedWorkflowFailure::WatchRecoveryStopped);
        }
        let name = entry.file_name();
        let key = name
            .to_str()
            .and_then(|name| name.strip_prefix("event-"))
            .filter(|key| lower_hash(key))
            .ok_or_else(|| invalid("unknown watch custody entry"))?;
        let path = entry.path();
        check_directory(&path)?;
        let done = settled(&path, key);
        if matches!(done, Ok(true)) {
            result.settled += 1;
            continue;
        }
        let (source, unreadable) = match reporting::subject(node, &path, key, live) {
            Ok(Some(subject)) => (Some((subject.reference, subject.commit)), None),
            Ok(None) => {
                result.other_repositories += 1;
                continue;
            }
            Err(TrustedWorkflowFailure::WatchRecoveryStopped) => {
                return Err(TrustedWorkflowFailure::WatchRecoveryStopped);
            }
            Err(error) => (
                None,
                Some(format!("the event record is unreadable: {error}")),
            ),
        };
        let (state, detail) = if let Err(error) = done {
            (WorkflowWatchEventState::Blocked, Some(error.to_string()))
        } else if unreadable.is_some() {
            (WorkflowWatchEventState::Blocked, unreadable)
        } else if reporting::recorded_by_operator(&path)? || exists(&path.join("check-sources"))? {
            (WorkflowWatchEventState::Recorded, None)
        } else if not_started(&path)? {
            (WorkflowWatchEventState::NotStarted, None)
        } else {
            (
                WorkflowWatchEventState::Blocked,
                Some("its execution was cut short and left no complete result".to_owned()),
            )
        };
        result.unfinished.push(WorkflowWatchEvent {
            event: key.to_owned(),
            state,
            source,
            directory: path,
            detail,
        });
    }
    Ok(result)
}

/// A prepared merge candidate that no script has seen yet. The watch itself
/// continues with it.
fn not_started(path: &Path) -> Result<bool, TrustedWorkflowFailure> {
    Ok(exists(&path.join("prestart-intent"))? && !exists(&path.join("execution-started"))?)
}

/// Reserving an event creates its folder first, then these two files. Without
/// any other entry no dispatch was planned and no script was started.
fn only_reserved(path: &Path) -> Result<bool, TrustedWorkflowFailure> {
    for entry in fs::read_dir(path).map_err(io)? {
        let name = entry.map_err(io)?.file_name();
        if !matches!(name.to_str(), Some("event.json" | "candidate.bundle")) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn set_aside(
    parent: &Path,
    root: &Path,
    path: &Path,
    event: &str,
) -> Result<(), TrustedWorkflowFailure> {
    let target = parent.join(format!("unstarted-{event}"));
    if exists(&target)? {
        return Err(invalid(
            "an earlier folder of this workflow event was already set aside",
        ));
    }
    fs::rename(path, &target)
        .and_then(|()| File::open(root)?.sync_all())
        .and_then(|()| File::open(parent)?.sync_all())
        .map_err(io)
}

fn own(
    root: &Path,
    until: Instant,
    live: &dyn Fn() -> bool,
) -> Result<Owner, TrustedWorkflowFailure> {
    loop {
        match Owner::open(root) {
            Err(TrustedWorkflowFailure::InvalidInput(SCOPE_IN_USE)) if Instant::now() < until => {
                if !live() {
                    return Err(TrustedWorkflowFailure::WatchRecoveryStopped);
                }
                std::thread::sleep(LOCK_POLL);
            }
            result => return result,
        }
    }
}

fn exists(path: &Path) -> Result<bool, TrustedWorkflowFailure> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io(error)),
    }
}

fn source_json(source: Option<&(RefName, GitOid)>) -> String {
    let mut json = String::new();
    match source {
        Some((reference, commit)) => {
            let text = std::str::from_utf8(reference.as_bytes()).ok();
            write!(
                json,
                "\"ref\":{},\"ref_hex\":\"{}\",\"commit\":\"{commit}\"",
                optional(text),
                hex(reference.as_bytes()),
            )
            .expect("writing to a String cannot fail");
        }
        None => json.push_str("\"ref\":null,\"ref_hex\":null,\"commit\":null"),
    }
    json
}

fn optional(text: Option<&str>) -> String {
    text.map_or_else(|| "null".to_owned(), reporting::quote)
}

#[cfg(test)]
pub(super) mod tests;
