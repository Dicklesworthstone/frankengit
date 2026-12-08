//! Native issue lifecycle through canonical node admission, not a CLI-owned DB.
pub(crate) mod options;
mod output;
mod search;
#[cfg(test)]
mod tests;
use crate::publication_support::{describe, write_terminal_receipt};
use fgit_authority::{IdempotencyKey, TerminalOutcome};
use fgit_forge::ExpectedVersion;
use fgit_forge::event::issue::{
    IssueAction, IssueAssigneesIntent, IssueCommand, IssueCommentIntent, IssueLabelsIntent,
    MAX_BODY_BYTES,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{DecisionOutcome, HeadGeneration, TxId};
use options::{Mutation, Operation, Options};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

const USAGE: &str = "\
usage: fg issue <open|edit|close|reopen|lock|unlock|comment|assign|unassign|set-milestone|clear-milestone|link|unlink> <storage-root> <tenant-id> <repository-id> <number>
  --trusted-local --principal <id> --idempotency-key <key> --expected-version <version>
  [--object-format sha1|sha256]
  open: --expected-version 0 --title <text> (--body <text> | --body-file <file>) [--label <text> ...]
  edit: positive version; one or more of --title, --body/--body-file, --label ... or --clear-labels
  comment: positive version; --body <text> or --body-file <file> [--anchor-version <v> --anchor-start <byte> --anchor-end <byte>]
  close/reopen/lock/unlock: positive version; no title, body, label or assignee options
  assign/unassign: positive version; --assignee <principal-id> ... (1..16 IDs)
  set-milestone: positive issue version; --milestone <number> --expected-milestone-version <version>
  clear-milestone: positive issue version; no milestone options
  link: positive version; one of --pr <n> | --issue <n> | --discussion <n> | --commit <oid> [--note <text>]
  unlink: positive version; one of --pr <n> | --issue <n> | --discussion <n> | --commit <oid>

usage: fg issue append-comment <storage-root> <tenant-id> <repository-id> <number>
  --trusted-local --principal <id> --idempotency-key <key>
  (--body <text> | --body-file <file>) [--object-format sha1|sha256]
  Appends to an existing issue without an expected version; exact retries never duplicate it.

usage: fg issue add-assignees <storage-root> <tenant-id> <repository-id> <number>
  --trusted-local --principal <id> --idempotency-key <key>
  --assignee <principal-id> ... (1..16 IDs) [--object-format sha1|sha256]
  Adds metadata assignees without an expected version, preserving independent additions.
  Assignments grant no access or membership; an exact retry recovers its original outcome.

usage: fg issue add-labels <storage-root> <tenant-id> <repository-id> <number>
  --trusted-local --principal <id> --idempotency-key <key>
  --label <text> ... (1..32 labels) [--object-format sha1|sha256]
  Adds labels without an expected version, preserving independent additions and other fields.
  The resulting set remains bounded to 32 labels; an exact retry recovers its original outcome.

usage: fg issue list <storage-root> <tenant-id> <repository-id> --trusted-local
  [--limit <1..100>] [--after <number> --expected-head <snapshot-token>] [--object-format sha1|sha256]
usage: fg issue show <storage-root> <tenant-id> <repository-id> <number> --trusted-local
  [--limit <1..100>] [--after-version <version> --expected-head <snapshot-token>] [--object-format sha1|sha256]
usage: fg issue search <storage-root> <tenant-id> <repository-id> --trusted-local
  [--query <literal>] [--state open|closed|all] [--opened-by <id>] [--assignee <id|none>] [--label <text>]...
  See fg issue search --help for bounded scanning, matching and snapshot continuation.

Edits preserve omitted fields; --body '' clears a body; --clear-labels clears labels.
Locking blocks strict and append comments until unlocked; other edits and close/reopen remain available.
Milestone assignment checks both selected versions at one publication basis; the milestone must be open.
Clearing membership is permitted even after the milestone closes. Closing a milestone preserves its issues.
Show returns current issue state plus paged, exact actions/comments at one snapshot.
Every mutation requires a stable retry key. Append-comment, add-assignees and add-labels omit the issue predecessor.
Existing comment and other changes retain their exact-version semantics; never refresh a retry.
Exit 0: committed/read; 3: canonical refusal; 4: missing issue; 2: input/infrastructure/output error.
This is a trusted local repository interface, not remote authentication or an issue ACL.";

pub fn run(arguments: &[String]) -> Result<u8, String> {
    if arguments
        .first()
        .is_some_and(|argument| argument == "search")
    {
        return search::run(&arguments[1..]);
    }
    if arguments == ["--help"]
        || (arguments.len() == 2
            && arguments[1] == "--help"
            && matches!(
                arguments[0].as_str(),
                "open"
                    | "edit"
                    | "close"
                    | "reopen"
                    | "lock"
                    | "unlock"
                    | "comment"
                    | "append-comment"
                    | "add-assignees"
                    | "add-labels"
                    | "assign"
                    | "unassign"
                    | "set-milestone"
                    | "clear-milestone"
                    | "link"
                    | "unlink"
                    | "list"
                    | "show"
            ))
    {
        return write_read(&mut std::io::stdout().lock(), USAGE).map(|()| 0);
    }
    let mut options = options::parse(arguments)?;
    match &mut options.operation {
        Operation::Mutate(mutation) => {
            if let Some(path) = &mutation.body_file {
                let bytes = read_body_file(path)?;
                *options::body_slot(&mut mutation.command)? = bytes;
            }
            mutation
                .command
                .proposed_event(mutation.principal)
                .map_err(|_| "invalid issue command or file contents")?;
        }
        Operation::AnchoredComment(mutation) => {
            if let Some(path) = &mutation.body_file {
                mutation.body = read_body_file(path)?;
            }
            IssueAction::Comment {
                body: mutation.body.clone(),
            }
            .validate()
            .map_err(|_| "invalid anchored issue comment or file contents")?;
        }
        Operation::AppendComment(mutation) => {
            if let Some(path) = &mutation.body_file {
                mutation.command.body = read_body_file(path)?;
            }
            mutation
                .command
                .validate()
                .map_err(|_| "invalid issue comment or file contents")?;
        }
        Operation::AddAssignees(mutation) => {
            mutation
                .command
                .validate()
                .map_err(|_| "invalid additive issue assignees")?;
        }
        Operation::AddLabels(mutation) => {
            mutation
                .command
                .validate()
                .map_err(|_| "invalid additive issue labels")?;
        }
        Operation::Read(_) => {}
    }
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|error| format!("cannot open issue node: {error}"))?;
    let result = (|| {
        let service = node
            .bring_into_service(HeadGeneration::FIRST)
            .map_err(|error| error.to_string());
        let request = fgit_cli::command_request_context(&node);
        match &options.operation {
            Operation::Mutate(_)
            | Operation::AnchoredComment(_)
            | Operation::AppendComment(_)
            | Operation::AddAssignees(_)
            | Operation::AddLabels(_) => {
                // A historical decision precedes new-publication eligibility
                // inside the node API. Do not discard it because service intake
                // now refuses. Unknown commands still hit that same intake gate.
                let (principal, key) = match &options.operation {
                    Operation::Mutate(mutation) => (mutation.principal, &mutation.key),
                    Operation::AnchoredComment(mutation) => (mutation.principal, &mutation.key),
                    Operation::AppendComment(mutation) => (mutation.principal, &mutation.key),
                    Operation::AddAssignees(mutation) => (mutation.principal, &mutation.key),
                    Operation::AddLabels(mutation) => (mutation.principal, &mutation.key),
                    Operation::Read(_) => unreachable!("mutation branch"),
                };
                let session = LoopbackReceiveSession::authenticated(
                    principal,
                    IdempotencyKey::new(key.clone()).map_err(|_| {
                        ExecutionError::PreSubmission("invalid retry key".to_owned())
                    })?,
                );
                match &options.operation {
                    Operation::AnchoredComment(mutation) => {
                        service.clone().map_err(ExecutionError::PreSubmission)?;
                        let anchor = node
                            .runtime()
                            .block_on(node.compute_issue_comment_anchor_in(
                                &request,
                                mutation.number,
                                mutation.target_version,
                                mutation.byte_start,
                                mutation.byte_end,
                            ))
                            .map_err(ExecutionError::PreSubmission)?;
                        let command = IssueCommand {
                            number: mutation.number,
                            expected_version: ExpectedVersion::Exactly(mutation.expected_version),
                            action: IssueAction::CommentAnchored {
                                body: mutation.body.clone(),
                                anchor,
                            },
                        };
                        let result = node
                            .runtime()
                            .block_on(node.admit_issue_durable_in(
                                &request,
                                &session,
                                &command,
                                Default::default(),
                            ))
                            .map_err(|error| ExecutionError::Submission(error.to_string()))?;
                        Ok(Completed::AnchoredMutation(command, result))
                    }
                    _ => node
                        .runtime()
                        .block_on(async {
                            match &options.operation {
                                Operation::Mutate(mutation) => {
                                    node.admit_issue_durable_in(
                                        &request,
                                        &session,
                                        &mutation.command,
                                        Default::default(),
                                    )
                                    .await
                                }
                                Operation::AppendComment(mutation) => {
                                    node.admit_issue_comment_durable_in(
                                        &request,
                                        &session,
                                        &mutation.command,
                                        Default::default(),
                                    )
                                    .await
                                }
                                Operation::AddAssignees(mutation) => {
                                    node.admit_issue_assignees_durable_in(
                                        &request,
                                        &session,
                                        &mutation.command,
                                        Default::default(),
                                    )
                                    .await
                                }
                                Operation::AddLabels(mutation) => {
                                    node.admit_issue_labels_durable_in(
                                        &request,
                                        &session,
                                        &mutation.command,
                                        Default::default(),
                                    )
                                    .await
                                }
                                Operation::AnchoredComment(_) | Operation::Read(_) => {
                                    unreachable!("mutation branch")
                                }
                            }
                        })
                        .map(Completed::Mutation)
                        .map_err(|error| {
                            ExecutionError::Submission(match service {
                                Ok(()) => error.to_string(),
                                Err(service) => {
                                    format!("{error}; service intake also refused: {service}")
                                }
                            })
                        }),
                }
            }
            Operation::Read(read) => {
                service.map_err(ExecutionError::Submission)?;
                let (receipt, exit) = if let Some(number) = read.number {
                    let page = node
                        .runtime()
                        .block_on(node.read_issue_history_in(
                            &request,
                            number,
                            read.after,
                            read.limit,
                            read.expected_head,
                        ))
                        .map_err(|error| ExecutionError::Submission(error.to_string()))?;
                    output::history(
                        &options,
                        read,
                        page.source_head,
                        page.issue.as_ref(),
                        &page.events,
                        page.next_after,
                    )
                    .map_err(ExecutionError::Submission)?
                } else {
                    let page = node
                        .runtime()
                        .block_on(node.read_issues_in(
                            &request,
                            read.after,
                            read.limit,
                            read.expected_head,
                        ))
                        .map_err(|error| ExecutionError::Submission(error.to_string()))?;
                    output::list(
                        &options,
                        read,
                        page.source_head,
                        &page.issues,
                        page.next_after,
                    )
                    .map_err(ExecutionError::Submission)?
                };
                Ok(Completed::Read(receipt, exit))
            }
        }
    })();
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    match (&options.operation, result) {
        (Operation::Mutate(mutation), Ok(Completed::Mutation((tx, terminal)))) => finish_mutation(
            &mut std::io::stdout().lock(),
            &options,
            mutation,
            tx,
            &terminal,
            cleanup.as_deref(),
        ),
        (
            Operation::AnchoredComment(anchored),
            Ok(Completed::AnchoredMutation(command, (tx, terminal))),
        ) => {
            let resolved = Mutation {
                principal: anchored.principal,
                key: anchored.key.clone(),
                command,
                body_file: anchored.body_file.clone(),
            };
            finish_mutation(
                &mut std::io::stdout().lock(),
                &options,
                &resolved,
                tx,
                &terminal,
                cleanup.as_deref(),
            )
        }
        (Operation::AppendComment(mutation), Ok(Completed::Mutation((tx, terminal)))) => {
            finish_append_comment(
                &mut std::io::stdout().lock(),
                &options,
                mutation,
                tx,
                &terminal,
                cleanup.as_deref(),
            )
        }
        (Operation::AddAssignees(mutation), Ok(Completed::Mutation((tx, terminal)))) => {
            finish_add_assignees(
                &mut std::io::stdout().lock(),
                &options,
                mutation,
                tx,
                &terminal,
                cleanup.as_deref(),
            )
        }
        (Operation::AddLabels(mutation), Ok(Completed::Mutation((tx, terminal)))) => {
            finish_add_labels(
                &mut std::io::stdout().lock(),
                &options,
                mutation,
                tx,
                &terminal,
                cleanup.as_deref(),
            )
        }
        (Operation::Read(_), Ok(Completed::Read(receipt, exit))) => {
            if let Some(error) = cleanup {
                return Err(format!("issue read shutdown failed: {error}"));
            }
            write_read(&mut std::io::stdout().lock(), &receipt)?;
            Ok(exit)
        }
        (operation, Err(error)) => {
            Err(format_execution_error(operation, error, cleanup.as_deref()))
        }
        _ => Err(format!(
            "issue operation/result mismatch; cleanup: {cleanup:?}"
        )),
    }
}

enum ExecutionError {
    PreSubmission(String),
    Submission(String),
}

fn format_execution_error(
    operation: &Operation,
    error: ExecutionError,
    cleanup: Option<&str>,
) -> String {
    let cleanup = cleanup.map_or_else(String::new, |value| {
        format!("; shutdown also failed: {value}")
    });
    match (operation, error) {
        (Operation::AnchoredComment(_), ExecutionError::PreSubmission(error)) => {
            format!("anchored issue comment refused before submission: {error}{cleanup}")
        }
        (_, ExecutionError::PreSubmission(error)) => {
            format!("issue command refused before submission: {error}{cleanup}")
        }
        (
            Operation::Mutate(_) | Operation::AnchoredComment(_),
            ExecutionError::Submission(error),
        ) => {
            format!(
                "no terminal issue outcome returned: {error}{cleanup}; this is not evidence of non-commit. Recover using fg outcome with the same principal and key, or retry the identical command, version and content. Do not replace the key or refresh the expected version"
            )
        }
        (Operation::AppendComment(_), ExecutionError::Submission(error)) => format!(
            "no terminal issue outcome returned: {error}{cleanup}; this is not evidence of non-commit. Recover using fg outcome with the same principal and key, or retry append-comment with the identical issue number and body. Do not replace the key or change the command"
        ),
        (Operation::AddAssignees(_), ExecutionError::Submission(error)) => format!(
            "no terminal issue outcome returned: {error}{cleanup}; this is not evidence of non-commit. Recover using fg outcome with the same principal and key, or retry add-assignees with the identical issue number and assignee set. Do not replace the key or change the command"
        ),
        (Operation::AddLabels(_), ExecutionError::Submission(error)) => format!(
            "no terminal issue outcome returned: {error}{cleanup}; this is not evidence of non-commit. Recover using fg outcome with the same principal and key, or retry add-labels with the identical issue number and label set. Do not replace the key or change the command"
        ),
        (Operation::Read(_), ExecutionError::Submission(error)) => {
            format!("issue read failed: {error}{cleanup}; no complete result returned")
        }
    }
}
enum Completed {
    Mutation((TxId, TerminalOutcome)),
    AnchoredMutation(IssueCommand, (TxId, TerminalOutcome)),
    Read(String, u8),
}
fn finish_mutation(
    output: &mut impl Write,
    options: &Options,
    mutation: &Mutation,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> Result<u8, String> {
    let receipt = output::mutation(options, mutation, tx, terminal, cleanup);
    finish_receipt(output, &receipt, tx, terminal, cleanup)
}
fn finish_append_comment(
    output: &mut impl Write,
    options: &Options,
    mutation: &Mutation<IssueCommentIntent>,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> Result<u8, String> {
    let receipt = output::append_comment(options, mutation, tx, terminal, cleanup);
    finish_receipt(output, &receipt, tx, terminal, cleanup)
}
fn finish_add_assignees(
    output: &mut impl Write,
    options: &Options,
    mutation: &Mutation<IssueAssigneesIntent>,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> Result<u8, String> {
    let receipt = output::add_assignees(options, mutation, tx, terminal, cleanup);
    finish_receipt(output, &receipt, tx, terminal, cleanup)
}
fn finish_add_labels(
    output: &mut impl Write,
    options: &Options,
    mutation: &Mutation<IssueLabelsIntent>,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> Result<u8, String> {
    let receipt = output::add_labels(options, mutation, tx, terminal, cleanup);
    finish_receipt(output, &receipt, tx, terminal, cleanup)
}
fn finish_receipt(
    output: &mut impl Write,
    receipt: &str,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> Result<u8, String> {
    if let Err(error) = write_terminal_receipt(output, receipt, tx, terminal) {
        return Err(format!(
            "{error}{}",
            cleanup.map_or_else(String::new, |value| format!(
                "; shutdown also failed: {value}"
            ))
        ));
    }
    if let Some(error) = cleanup {
        return Err(format!(
            "{}; node shutdown failed: {error}",
            describe(tx, terminal)
        ));
    }
    Ok(match terminal.outcome {
        DecisionOutcome::Committed { .. } => 0,
        DecisionOutcome::Refused { .. } => 3,
    })
}
fn write_read(output: &mut impl Write, report: &str) -> Result<(), String> {
    writeln!(output, "{report}")
        .and_then(|()| output.flush())
        .map_err(|error| format!("issue report output failed: {error}"))
}
fn read_body_file(path: &Path) -> Result<String, String> {
    // Stable operator-controlled regular files; not a hostile-filesystem API.
    let before =
        fs::symlink_metadata(path).map_err(|error| format!("issue body metadata: {error}"))?;
    if !before.is_file() || before.len() > MAX_BODY_BYTES as u64 {
        return Err(
            "issue body must be a regular file of at most 65536 bytes, not a symlink or device"
                .to_owned(),
        );
    }
    let file = File::open(path).map_err(|error| format!("issue body open: {error}"))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("issue body metadata: {error}"))?;
    if !opened.is_file() || opened.len() > MAX_BODY_BYTES as u64 {
        return Err("issue body changed to a non-regular or oversized file".to_owned());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve(MAX_BODY_BYTES + 1)
        .map_err(|_| "issue body allocation refused")?;
    file.take((MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("issue body read: {error}"))?;
    if bytes.len() > MAX_BODY_BYTES || bytes.contains(&0) {
        return Err("issue body exceeds 65536 bytes or contains NUL".to_owned());
    }
    String::from_utf8(bytes)
        .map_err(|_| "issue body must be UTF-8; no lossy conversion is performed".to_owned())
}
