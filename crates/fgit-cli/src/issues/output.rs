//! Bounded JSON, explicit historical outcomes and checked snapshot pagination.
use super::options::{Mutation, Options, ReadOptions, expected_version, head_token};
use crate::publication_support::quote;
use fgit_authority::TerminalOutcome;
use fgit_forge::event::issue::{
    CrossReferenceEdge, IssueAction, IssueAssigneesIntent, IssueCommentAnchor, IssueCommentIntent,
    IssueLabelsIntent, IssueSnapshot, IssueState, validate_assignees, validate_cross_references,
};
use fgit_forge::{AggregateId, ForgeEvent, ForgeEventPayload, IssueNumber};
use fgit_types::{DecisionOutcome, PrincipalId, RepositoryAuthorityHeadId, TxId};
const MAX_REPLY_BYTES: usize = 48 * 1024 * 1024;
fn labels(values: &[String]) -> String {
    format!(
        "[{}]",
        values
            .iter()
            .map(|value| quote(value))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn assignees(values: &[PrincipalId]) -> String {
    format!(
        "[{}]",
        values
            .iter()
            .map(|id| quote(&id.to_string()))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 15)]));
    }
    out
}
fn cross_references(edges: &[CrossReferenceEdge]) -> String {
    format!(
        "[{}]",
        edges
            .iter()
            .map(|edge| format!(
                "{{\"target_kind\":{},\"target_id\":{},\"added_by\":{},\"added_at_version\":{},\"note\":{}}}",
                quote(edge.target.kind_name()),
                quote(&edge.target.target_id_string()),
                quote(&edge.added_by.to_string()),
                edge.added_at_version.get(),
                quote(&edge.note)
            ))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn comment_anchor_json(anchor: &IssueCommentAnchor) -> String {
    format!(
        "{{\"target_version\":{},\"byte_start\":{},\"byte_end\":{},\"anchor_id\":{},\"parse_profile_sha256\":{}}}",
        anchor.target_version.get(),
        anchor.byte_start,
        anchor.byte_end,
        quote(&hex_bytes(&anchor.anchor_id)),
        quote(&hex_bytes(&anchor.parse_profile_sha256))
    )
}
fn action(value: &IssueAction) -> String {
    match value {
        IssueAction::Open {
            title,
            body,
            labels: values,
        } => format!(
            "{{\"name\":\"open\",\"title\":{},\"body\":{},\"labels\":{}}}",
            quote(title),
            quote(body),
            labels(values)
        ),
        IssueAction::Edit(edit) => {
            let mut fields = vec!["\"name\":\"edit\"".to_owned()];
            if let Some(title) = &edit.title {
                fields.push(format!("\"title\":{}", quote(title)));
            }
            if let Some(body) = &edit.body {
                fields.push(format!("\"body\":{}", quote(body)));
            }
            if let Some(values) = &edit.labels {
                fields.push(format!("\"labels\":{}", labels(values)));
            }
            format!("{{{}}}", fields.join(","))
        }
        IssueAction::Comment { body } => {
            format!("{{\"name\":\"comment\",\"body\":{}}}", quote(body))
        }
        IssueAction::AddLabels { labels: values } => {
            format!("{{\"name\":\"add-labels\",\"labels\":{}}}", labels(values))
        }
        IssueAction::Close => "{\"name\":\"close\"}".to_owned(),
        IssueAction::Reopen => "{\"name\":\"reopen\"}".to_owned(),
        IssueAction::Lock => "{\"name\":\"lock\"}".to_owned(),
        IssueAction::Unlock => "{\"name\":\"unlock\"}".to_owned(),
        IssueAction::SetMilestone {
            milestone,
            expected_milestone_version,
        } => format!(
            "{{\"name\":\"set-milestone\",\"milestone\":{},\"expected_milestone_version\":{}}}",
            milestone.get(),
            expected_milestone_version.get(),
        ),
        IssueAction::ClearMilestone => "{\"name\":\"clear-milestone\"}".to_owned(),
        IssueAction::Assign { assignees: values } | IssueAction::Unassign { assignees: values } => {
            format!(
                "{{\"name\":{},\"assignees\":{}}}",
                quote(value.name()),
                assignees(values)
            )
        }
        IssueAction::AddCrossReference { target, note } => format!(
            "{{\"name\":\"add-cross-reference\",\"target_kind\":{},\"target_id\":{},\"note\":{}}}",
            quote(target.kind_name()),
            quote(&target.target_id_string()),
            quote(note)
        ),
        IssueAction::RemoveCrossReference { target } => format!(
            "{{\"name\":\"remove-cross-reference\",\"target_kind\":{},\"target_id\":{}}}",
            quote(target.kind_name()),
            quote(&target.target_id_string())
        ),
        IssueAction::CommentAnchored { body, anchor } => format!(
            "{{\"name\":\"comment-anchored\",\"body\":{},\"anchor\":{}}}",
            quote(body),
            comment_anchor_json(anchor)
        ),
    }
}
pub(super) fn mutation(
    options: &Options,
    mutation: &Mutation,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> String {
    publication(
        options,
        ReceiptCommand {
            principal: mutation.principal,
            number: mutation.command.number,
            expected_version: Some(expected_version(&mutation.command)),
            profile: None,
            action: action(&mutation.command.action),
        },
        tx,
        terminal,
        cleanup,
    )
}
pub(super) fn append_comment(
    options: &Options,
    mutation: &Mutation<IssueCommentIntent>,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> String {
    publication(
        options,
        ReceiptCommand {
            principal: mutation.principal,
            number: mutation.command.number,
            expected_version: None,
            profile: None,
            action: format!(
                "{{\"name\":\"append-comment\",\"body\":{}}}",
                quote(&mutation.command.body)
            ),
        },
        tx,
        terminal,
        cleanup,
    )
}
pub(super) fn add_assignees(
    options: &Options,
    mutation: &Mutation<IssueAssigneesIntent>,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> String {
    publication(
        options,
        ReceiptCommand {
            principal: mutation.principal,
            number: mutation.command.number,
            expected_version: None,
            profile: Some("issue.add-assignees.v1"),
            action: format!(
                "{{\"name\":\"add-assignees\",\"assignees\":{}}}",
                assignees(&mutation.command.assignees)
            ),
        },
        tx,
        terminal,
        cleanup,
    )
}
pub(super) fn add_labels(
    options: &Options,
    mutation: &Mutation<IssueLabelsIntent>,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> String {
    publication(
        options,
        ReceiptCommand {
            principal: mutation.principal,
            number: mutation.command.number,
            expected_version: None,
            profile: Some("issue.add-labels.v1"),
            action: format!(
                "{{\"name\":\"add-labels\",\"labels\":{}}}",
                labels(&mutation.command.labels)
            ),
        },
        tx,
        terminal,
        cleanup,
    )
}
struct ReceiptCommand {
    principal: PrincipalId,
    number: IssueNumber,
    expected_version: Option<u64>,
    profile: Option<&'static str>,
    action: String,
}
fn publication(
    options: &Options,
    command: ReceiptCommand,
    tx: TxId,
    terminal: &TerminalOutcome,
    cleanup: Option<&str>,
) -> String {
    let (outcome, committed, rcr, refusal, code) = match terminal.outcome {
        DecisionOutcome::Committed {
            repository_commit_id,
        } => (
            "committed",
            true,
            quote(&repository_commit_id.to_string()),
            "null".to_owned(),
            "null".to_owned(),
        ),
        DecisionOutcome::Refused {
            code,
            refusal_record_id,
        } => (
            "refused",
            false,
            "null".to_owned(),
            quote(&refusal_record_id.to_string()),
            quote(&format!("{code:?}")),
        ),
    };
    format!(
        concat!(
            "{{\"type\":\"issue_publication\",\"schema_version\":1,\"outcome\":{},",
            "\"command_committed\":{},\"tx_id\":{},\"decision_sequence\":{},\"repository_commit_id\":{},",
            "\"refusal_record_id\":{},\"refusal_code\":{},\"tenant_id\":{},\"repository_id\":{},",
            "\"principal_id\":{},\"object_format\":{},\"number\":{},\"expected_version\":{},\"action\":{},{}",
            "\"refs_changed\":false,\"delivery_acknowledged\":null,\"node_closed\":{},\"cleanup_error\":{}}}"
        ),
        quote(outcome),
        committed,
        quote(&tx.to_string()),
        terminal.decision_sequence.get(),
        rcr,
        refusal,
        code,
        quote(&options.tenant.to_string()),
        quote(&options.repository.to_string()),
        quote(&command.principal.to_string()),
        quote(options.format.as_str()),
        command.number.get(),
        command
            .expected_version
            .map_or_else(|| "null".to_owned(), |value| value.to_string()),
        command.action,
        command.profile.map_or_else(String::new, |profile| format!(
            "\"command_profile\":{},",
            quote(profile)
        )),
        cleanup.is_none(),
        cleanup.map_or_else(|| "null".to_owned(), quote)
    )
}
fn snapshot(value: &IssueSnapshot) -> Result<String, String> {
    IssueAction::Open {
        title: value.title.clone(),
        body: value.body.clone(),
        labels: value.labels.clone(),
    }
    .validate()
    .map_err(|_| "invalid issue snapshot metadata")?;
    validate_assignees(&value.assignees).map_err(|_| "invalid issue snapshot assignees")?;
    validate_cross_references(&value.cross_references)
        .map_err(|_| "invalid issue snapshot cross references")?;
    if value.comments >= value.version.get() {
        return Err("invalid issue comment count".to_owned());
    }
    Ok(format!(
        concat!(
            "{{\"number\":{},\"version\":{},\"title\":{},\"body\":{},\"labels\":{},",
            "\"state\":{},\"opened_by\":{},\"last_actor\":{},\"comments\":{},\"assignees\":{},\"locked\":{},\"milestone\":{},\"cross_references\":{}}}"
        ),
        value.number.get(),
        value.version.get(),
        quote(&value.title),
        quote(&value.body),
        labels(&value.labels),
        quote(match value.state {
            IssueState::Open => "open",
            IssueState::Closed => "closed",
        }),
        quote(&value.opened_by.to_string()),
        quote(&value.last_actor.to_string()),
        value.comments,
        assignees(&value.assignees),
        value.locked,
        value
            .milestone
            .map_or_else(|| "null".to_owned(), |number| number.get().to_string()),
        cross_references(&value.cross_references)
    ))
}
fn header(
    options: &Options,
    read: &ReadOptions,
    head: RepositoryAuthorityHeadId,
) -> Result<String, String> {
    if read.expected_head.is_some_and(|expected| expected != head) {
        return Err("issue response moved from the pinned snapshot".to_owned());
    }
    Ok(format!(
        concat!(
            "\"schema_version\":1,\"scope\":\"repository_issues\",\"tenant_id\":{},",
            "\"repository_id\":{},\"object_format\":{},\"source_head\":{},\"snapshot_token\":{},\"node_closed\":true"
        ),
        quote(&options.tenant.to_string()),
        quote(&options.repository.to_string()),
        quote(options.format.as_str()),
        quote(&head.to_string()),
        quote(&head_token(head))
    ))
}
fn append(out: &mut String, value: &str, comma: bool) -> Result<(), String> {
    if out.len().saturating_add(value.len()).saturating_add(3) > MAX_REPLY_BYTES {
        return Err("issue response exceeds output ceiling; use a smaller page".to_owned());
    }
    out.try_reserve(value.len() + 1)
        .map_err(|_| "issue response allocation refused")?;
    if comma {
        out.push(',');
    }
    out.push_str(value);
    Ok(())
}
pub(super) fn list(
    options: &Options,
    read: &ReadOptions,
    head: RepositoryAuthorityHeadId,
    rows: &[IssueSnapshot],
    next: Option<u64>,
) -> Result<(String, u8), String> {
    if read.number.is_some()
        || rows.len() > usize::from(read.limit)
        || rows.iter().any(|row| row.number.get() <= read.after)
        || rows.windows(2).any(|pair| pair[0].number >= pair[1].number)
        || next.is_some_and(|n| {
            rows.len() != usize::from(read.limit)
                || rows.last().map(|row| row.number.get()) != Some(n)
        })
    {
        return Err("issue list violates its pagination contract".to_owned());
    }
    let header = header(options, read, head)?;
    let mut out = format!(
        "{{\"type\":\"issue_page\",{header},\"after\":{},\"limit\":{},\"count\":{},\"has_more\":{},\"next_after\":{},\"issues\":[",
        read.after,
        read.limit,
        rows.len(),
        next.is_some(),
        next.map_or_else(|| "null".to_owned(), |n| n.to_string())
    );
    for (index, row) in rows.iter().enumerate() {
        append(&mut out, &snapshot(row)?, index != 0)?;
    }
    out.push_str("]}");
    Ok((out, 0))
}
pub(super) fn history(
    options: &Options,
    read: &ReadOptions,
    head: RepositoryAuthorityHeadId,
    issue: Option<&IssueSnapshot>,
    events: &[ForgeEvent],
    next: Option<u64>,
) -> Result<(String, u8), String> {
    let number = read.number.ok_or("issue show requires a number")?;
    let header = header(options, read, head)?;
    if events.len() > usize::from(read.limit)
        || issue.is_some_and(|issue| issue.number != number)
        || (issue.is_none() && (!events.is_empty() || next.is_some()))
    {
        return Err("issue history violates its aggregate binding".to_owned());
    }
    if let Some(issue) = issue {
        let remaining = issue.version.get().saturating_sub(read.after);
        let expected_count = remaining.min(u64::from(read.limit));
        if events.len() as u64 != expected_count {
            return Err("issue history is incomplete for its pinned range".to_owned());
        }
        let expected_next = if remaining > u64::from(read.limit) {
            read.after.checked_add(expected_count)
        } else {
            None
        };
        if next != expected_next {
            return Err("issue history cursor does not match its pinned range".to_owned());
        }
    }
    let mut out = format!(
        "{{\"type\":\"issue_history\",{header},\"requested_number\":{},\"found\":{},\"issue\":{},\"after_version\":{},\"limit\":{},\"has_more\":{},\"next_after_version\":{},\"events\":[",
        number.get(),
        issue.is_some(),
        issue
            .map(snapshot)
            .transpose()?
            .unwrap_or_else(|| "null".to_owned()),
        read.after,
        read.limit,
        next.is_some(),
        next.map_or_else(|| "null".to_owned(), |n| n.to_string())
    );
    for (index, event) in events.iter().enumerate() {
        if event.aggregate != AggregateId::Issue(number)
            || read
                .after
                .checked_add(index as u64)
                .and_then(|n| n.checked_add(1))
                != Some(event.version.get())
        {
            return Err(
                "issue history events are not the requested contiguous versions".to_owned(),
            );
        }
        let ForgeEventPayload::IssueChangedNative(change) = &event.payload else {
            return Err("unexpected issue event payload".to_owned());
        };
        change
            .action
            .validate()
            .map_err(|_| "invalid issue history action")?;
        let row = format!(
            "{{\"number\":{},\"version\":{},\"actor\":{},\"action\":{}}}",
            number.get(),
            event.version.get(),
            quote(&change.actor.to_string()),
            action(&change.action)
        );
        append(&mut out, &row, index != 0)?;
    }
    out.push_str("]}");
    Ok((out, if issue.is_some() { 0 } else { 4 }))
}

pub(super) fn search(
    options: &Options,
    read: &ReadOptions,
    query: &fgit_forge::event::issue::CompiledIssueQuery,
    max_scan: u16,
    page: &fgit_forge::issue_search::SearchPage,
) -> Result<String, String> {
    use fgit_forge::issue_search::{MAX_RESULTS, MAX_SCAN, SearchStop};
    let more = page.stop != SearchStop::Exhausted;
    if read.number.is_some()
        || !(1..=MAX_RESULTS).contains(&read.limit)
        || !(1..=MAX_SCAN).contains(&max_scan)
        || page.issues.len() > usize::from(read.limit)
        || page.scanned > max_scan
        || usize::from(page.scanned) < page.issues.len()
        || page.issues.iter().any(|row| row.number.get() <= read.after)
        || page
            .issues
            .windows(2)
            .any(|pair| pair[0].number >= pair[1].number)
        || page.next_after.is_some() != more
        || (more && page.scanned == 0)
        || page.next_after.is_some_and(|next| {
            next <= read.after
                || next == u64::MAX
                || page
                    .issues
                    .last()
                    .is_some_and(|row| row.number.get() > next)
        })
        || (page.stop == SearchStop::ResultLimit && page.issues.len() != usize::from(read.limit))
        || (page.stop == SearchStop::ScanLimit
            && (page.scanned != max_scan || page.issues.len() == usize::from(read.limit)))
    {
        return Err("issue search violates its pagination contract".into());
    }
    let header = header(options, read, page.source_head)?;
    let predicate = query.query();
    let state = predicate.state.map_or_else(
        || "null".into(),
        |state| {
            quote(match state {
                IssueState::Open => "open",
                IssueState::Closed => "closed",
            })
        },
    );
    let opener = predicate
        .opened_by
        .map_or_else(|| "null".into(), |actor| quote(&actor.to_string()));
    let text = predicate
        .text
        .as_deref()
        .map_or_else(|| "null".into(), quote);
    let milestone = match predicate.milestone {
        None => "null".to_owned(),
        Some(fgit_forge::event::issue::MilestoneFilter::Unassigned) => quote("none"),
        Some(fgit_forge::event::issue::MilestoneFilter::Number(number)) => number.get().to_string(),
    };
    let assignee = match predicate.assignee {
        None => "null".to_owned(),
        Some(fgit_forge::event::issue::AssigneeFilter::Unassigned) => quote("none"),
        Some(fgit_forge::event::issue::AssigneeFilter::Principal(principal)) => {
            quote(&principal.to_string())
        }
    };
    let mut out = format!(
        concat!(
            "{{\"type\":\"issue_search_page\",{},\"query\":{{\"state\":{},\"opened_by\":{},",
            "\"labels\":{},\"text\":{},\"case_sensitive\":{},\"text_scope\":\"title_or_body\",\"milestone\":{},\"assignee\":{}}},",
            "\"after\":{},\"limit\":{},\"max_scan\":{},\"scanned\":{},\"count\":{},",
            "\"complete\":{},\"stop_reason\":{},\"has_more_candidates\":{},\"next_after\":{},",
            "\"refs_changed\":false,\"transaction_created\":false,\"issues\":["
        ),
        header,
        state,
        opener,
        labels(&predicate.labels),
        text,
        predicate.case_sensitive,
        milestone,
        assignee,
        read.after,
        read.limit,
        max_scan,
        page.scanned,
        page.issues.len(),
        !more,
        quote(page.stop.as_str()),
        more,
        page.next_after
            .map_or_else(|| "null".into(), |n| n.to_string())
    );
    for (index, row) in page.issues.iter().enumerate() {
        if !query
            .matches(row)
            .map_err(|_| "invalid issue search snapshot")?
        {
            return Err("issue search returned a nonmatching issue".into());
        }
        append(&mut out, &snapshot(row)?, index != 0)?;
    }
    out.push_str("]}");
    Ok(out)
}
