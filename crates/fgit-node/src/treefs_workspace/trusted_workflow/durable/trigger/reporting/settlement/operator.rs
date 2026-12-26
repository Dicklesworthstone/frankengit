//! An operator's settlement of an event whose execution was cut short.
//!
//! Nothing here starts a script, continues a run or makes a check green. Jobs
//! that finished keep the evidence they recorded themselves. The dispatch as a
//! whole is recorded as stopped, so it never counts as a complete one.
//!
//! The record is written first and holds the whole result. A crash at any later
//! point is finished from it, by the same command or by the next start.

use super::sources::{MAX_BYTES, TerminalDispatch};
use super::{
    Budget, Ending, File, GitOid, OneNode, Path, PrivateDirectory, RefName, Run, Sources,
    TrustedWorkflowFailure, checkpoint, fs, hex, invalid, io, journal, metadata, read_private,
};
use fgit_schema::json::{self, Value};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const RECORD: &str = "operator-settlement";
const PENDING: &str = ".operator-settlement.pending";
const TYPE: &str = "workflow_watch_operator_settlement";
const MAX_RECORD: usize = 16 * 1024;
/// Longest stored reason. It is a diagnostic for people, never an input.
const MAX_REASON: usize = 512;

/// What was found when an operator settled one event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in super::super::super) struct OperatorSettlement {
    /// Workflows that the event had selected; zero when no plan was stored.
    pub(in super::super::super) selected: usize,
    /// Workflows that had finished and whose own evidence is kept.
    pub(in super::super::super) recorded: usize,
    /// Why the first workflow without a result has none.
    pub(in super::super::super) unfinished: Option<String>,
}

pub(in super::super::super) fn recorded(path: &Path) -> Result<bool, TrustedWorkflowFailure> {
    match fs::symlink_metadata(path.join(RECORD)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io(error)),
    }
}

/// The caller holds the watch scope's exclusive owner lock, has refused an
/// event that is settled or was never started, and has tried the ordinary
/// recovery first. No process is looked for: an operator who calls this states
/// that none of the event's processes still matters.
pub(in super::super::super) fn settle(
    node: &OneNode,
    subject: &metadata::Subject,
    path: &Path,
    scope: &[u8; 32],
    key: &str,
    live: &dyn Fn() -> bool,
) -> Result<OperatorSettlement, TrustedWorkflowFailure> {
    let directory = PrivateDirectory::open(path)?;
    let mut budget = Budget::default();
    let provisional = Sources {
        identity: [0; 32],
        commit: subject.commit,
        runs: Vec::new(),
        terminal: None,
    };
    let plan = metadata::dispatch(
        node,
        &subject.reference,
        &subject.workflow_directory,
        path,
        key,
        &provisional,
        &mut budget,
        live,
    );
    let (selected, identity, runs, unfinished) = match plan {
        Ok(dispatch) => {
            let selected = dispatch
                .definitions
                .iter()
                .filter(|definition| definition.selected)
                .collect::<Vec<_>>();
            let mut runs = Vec::new();
            let mut unfinished = None;
            for definition in &selected {
                match child(
                    node,
                    &subject.reference,
                    &dispatch,
                    definition,
                    subject.commit,
                    &mut budget,
                    live,
                ) {
                    Ok(run) => runs.push(run),
                    Err(error) => {
                        // A stopped request must not turn a readable result
                        // into a missing one.
                        checkpoint(live)?;
                        unfinished = Some(format!(
                            "{}: {error}",
                            String::from_utf8_lossy(&definition.path)
                        ));
                        break;
                    }
                }
            }
            dispatch.directory.verify()?;
            (selected.len(), dispatch.identity, runs, unfinished)
        }
        Err(error) => {
            checkpoint(live)?;
            (0, [0; 32], Vec::new(), Some(error.to_string()))
        }
    };
    let settlement = OperatorSettlement {
        selected,
        recorded: runs.len(),
        unfinished: unfinished.map(|reason| reason.chars().take(MAX_REASON).collect()),
    };
    let sources = Sources::encode(
        scope,
        &hash(key)?,
        subject.commit,
        &runs,
        Some(TerminalDispatch::by_operator(
            selected,
            runs.len(),
            identity,
        )),
    )?;
    // What is stored must be readable by every reader of an ordinary handoff.
    Sources::decode(&sources, scope, key)?;
    directory.verify()?;
    checkpoint(live)?;
    // From here on the result is fixed. Finish it even when the caller stops.
    store(
        &directory,
        RECORD,
        settlement.to_record(key, &sources).as_bytes(),
    )?;
    finish(path, scope, key)
}

/// Write whatever an interrupted settlement still lacks. Repeating this changes
/// nothing.
pub(in super::super::super) fn finish(
    path: &Path,
    scope: &[u8; 32],
    key: &str,
) -> Result<OperatorSettlement, TrustedWorkflowFailure> {
    let directory = PrivateDirectory::open(path)?;
    let bytes = read_private(&path.join(RECORD), MAX_RECORD)?;
    let (settlement, sources) = OperatorSettlement::from_record(&bytes, key)?;
    let handoff = Sources::decode(&sources, scope, key)?;
    if handoff
        .terminal
        .is_none_or(|terminal| terminal.selected != settlement.selected)
        || handoff.runs.len() != settlement.recorded
    {
        return Err(invalid("operator settlement contradicts its own handoff"));
    }
    store(&directory, "check-sources", &sources)?;
    store(&directory, "settled", key.as_bytes())?;
    directory.verify()?;
    Ok(settlement)
}

fn child(
    node: &OneNode,
    reference: &RefName,
    dispatch: &metadata::Dispatch,
    definition: &metadata::Definition,
    commit: GitOid,
    budget: &mut Budget,
    live: &dyn Fn() -> bool,
) -> Result<Run, TrustedWorkflowFailure> {
    let path = dispatch
        .directory
        .path
        .join(format!("workflow-{}", hex(&definition.run)));
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(invalid("this workflow was not started"));
        }
        Err(error) => return Err(io(error)),
        Ok(_) => {}
    }
    let directory = PrivateDirectory::open(&path)?;
    let run = journal::observe(node, &path, definition.run, budget, live)?;
    let marker = metadata::marker(
        node, reference, &path, dispatch, definition, &run, commit, budget, live,
    )?;
    journal::verify(
        node,
        &path,
        &marker,
        definition,
        &run,
        commit,
        Ending::Operator,
        budget,
        live,
    )?;
    directory.verify()?;
    Ok(run)
}

impl OperatorSettlement {
    fn to_record(&self, key: &str, sources: &[u8]) -> String {
        format!(
            concat!(
                "{{\"type\":\"{}\",\"schema_version\":1,\"event_id\":\"{}\",",
                "\"succeeded\":false,\"selected_workflows\":{},\"recorded_workflows\":{},",
                "\"unfinished\":{},\"check_sources_hex\":\"{}\"}}"
            ),
            TYPE,
            key,
            self.selected,
            self.recorded,
            self.unfinished
                .as_deref()
                .map_or_else(|| "null".to_owned(), super::super::quote),
            hex(sources),
        )
    }

    fn from_record(bytes: &[u8], key: &str) -> Result<(Self, Vec<u8>), TrustedWorkflowFailure> {
        let document = json::parse_with(
            bytes,
            json::Limits {
                input: MAX_RECORD,
                depth: 2,
                nodes: 32,
                items: 16,
                string: 2 * MAX_BYTES,
            },
        )
        .map_err(|_| invalid("invalid operator settlement record"))?;
        let fields = metadata::object(&document)?;
        metadata::equal_text(fields, "type", TYPE)?;
        metadata::equal_text(fields, "event_id", key)?;
        let number = |name: &str| {
            fields
                .get(name)
                .and_then(Value::unsigned)
                .and_then(|value| usize::try_from(value).ok())
        };
        let (Some(1), Some(selected), Some(recorded), Some(Value::Bool(false))) = (
            number("schema_version"),
            number("selected_workflows"),
            number("recorded_workflows"),
            fields.get("succeeded"),
        ) else {
            return Err(invalid("unsupported operator settlement record"));
        };
        let unfinished = match fields.get("unfinished") {
            Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .text()
                    .ok_or_else(|| invalid("invalid operator settlement reason"))?
                    .to_owned(),
            ),
            None => return Err(invalid("invalid operator settlement reason")),
        };
        Ok((
            Self {
                selected,
                recorded,
                unfinished,
            },
            metadata::unhex(metadata::text(fields, "check_sources_hex")?, MAX_BYTES)?,
        ))
    }
}

/// Put one complete file in place. An unreadable leftover of an interrupted
/// write (after a power cut, for example) is kept beside it, never removed.
fn store(
    directory: &PrivateDirectory,
    name: &str,
    bytes: &[u8],
) -> Result<(), TrustedWorkflowFailure> {
    let target = directory.path.join(name);
    match fs::symlink_metadata(&target) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io(error)),
        Ok(_) => {
            if read_private(&target, MAX_RECORD).is_ok_and(|existing| existing == bytes) {
                return File::open(&target)
                    .and_then(|file| file.sync_all())
                    .and_then(|()| directory.file.sync_all())
                    .map_err(io);
            }
            let aside = directory.path.join(format!("{name}.set-aside"));
            match fs::symlink_metadata(&aside) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(io(error)),
                Ok(_) => {
                    return Err(invalid(
                        "an earlier unreadable watch record was already set aside",
                    ));
                }
            }
            fs::rename(&target, &aside).map_err(io)?;
        }
    }
    let pending = directory.path.join(PENDING);
    match fs::symlink_metadata(&pending) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(left) if left.is_file() && left.nlink() == 1 => {}
        Ok(_) => return Err(invalid("invalid pending operator settlement")),
        Err(error) => return Err(io(error)),
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&pending)
        .map_err(io)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&pending, &target))
        .and_then(|()| directory.file.sync_all())
        .map_err(io)
}

pub(in super::super::super) fn hash(key: &str) -> Result<[u8; 32], TrustedWorkflowFailure> {
    metadata::unhex(key, 32)?
        .try_into()
        .map_err(|_| invalid("invalid watch settlement identity"))
}

#[cfg(test)]
mod tests;
