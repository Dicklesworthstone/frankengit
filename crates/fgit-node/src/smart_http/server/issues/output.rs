//! Complete bounded JSON replies, prepared before the first HTTP success byte.

use fgit_admission::merge::native::issues::{IssueHistoryPage, IssuePage};
use fgit_authority::TerminalOutcome;
use fgit_forge::event::issue::{
    CrossReferenceEdge, IssueAction, IssueCommentAnchor, IssueSnapshot, IssueState,
    validate_assignees, validate_cross_references,
};
use fgit_forge::{AggregateId, ForgeEventPayload, IssueNumber};
use fgit_types::{DecisionOutcome, PrincipalId, RepositoryAuthorityHeadId, TxId};
use std::fmt::Write as _;

use super::{
    ApiError,
    request::{Command, Page},
};
use crate::OneNode;

pub(super) const MAX_REPLY_BYTES: usize = 48 * 1024 * 1024;

pub(super) fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control()
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') =>
            {
                write!(out, "\\u{:04x}", u32::from(c)).expect("writing to a String cannot fail");
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Native reference bytes are authoritative; text is present only for UTF-8.
pub(super) fn ref_fields(name: &'static str, reference: &fgit_types::RefName) -> String {
    let mut out = format!(
        "\"{name}\":{},\"{name}_hex\":\"",
        reference.as_str().map_or_else(|| "null".into(), quote)
    );
    out.reserve(reference.len() * 2 + 1);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in reference.as_bytes() {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 15)]));
    }
    out.push('"');
    out
}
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
fn action(value: &IssueAction, render: Option<super::rendered::Rendering>) -> String {
    let rendered = |body: &str| {
        if let Some(rendering) = render {
            format!(
                ",\"body_rendered\":{}",
                super::rendered::body(body, rendering)
            )
        } else {
            String::new()
        }
    };
    match value {
        IssueAction::Open {
            title,
            body,
            labels: values,
        } => format!(
            "{{\"name\":\"open\",\"title\":{},\"body\":{}{},\"labels\":{}}}",
            quote(title),
            quote(body),
            rendered(body),
            labels(values)
        ),
        IssueAction::Edit(edit) => {
            let mut fields = vec!["\"name\":\"edit\"".to_owned()];
            if let Some(title) = &edit.title {
                fields.push(format!("\"title\":{}", quote(title)));
            }
            if let Some(body) = &edit.body {
                fields.push(format!("\"body\":{}{}", quote(body), rendered(body)));
            }
            if let Some(values) = &edit.labels {
                fields.push(format!("\"labels\":{}", labels(values)));
            }
            format!("{{{}}}", fields.join(","))
        }
        IssueAction::Comment { body } => {
            format!(
                "{{\"name\":\"comment\",\"body\":{}{}}}",
                quote(body),
                rendered(body)
            )
        }
        IssueAction::Close => "{\"name\":\"close\"}".to_owned(),
        IssueAction::AddLabels { labels: values } => {
            format!("{{\"name\":\"add-labels\",\"labels\":{}}}", labels(values))
        }
        IssueAction::Reopen => "{\"name\":\"reopen\"}".to_owned(),
        IssueAction::Lock => "{\"name\":\"lock\"}".to_owned(),
        IssueAction::Unlock => "{\"name\":\"unlock\"}".to_owned(),
        IssueAction::SetMilestone {
            milestone,
            expected_milestone_version,
        } => format!(
            "{{\"name\":\"set-milestone\",\"milestone\":{},\"expected_milestone_version\":{}}}",
            milestone.get(),
            expected_milestone_version.get()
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
            "{{\"name\":\"comment-anchored\",\"body\":{}{},\"anchor\":{}}}",
            quote(body),
            rendered(body),
            comment_anchor_json(anchor)
        ),
    }
}

pub(super) fn mutation(
    node: &OneNode,
    principal: PrincipalId,
    command: &Command,
    issue_identity_bound: bool,
    tx: TxId,
    terminal: TerminalOutcome,
) -> String {
    let (outcome, rcr, refusal, code) = match terminal.outcome {
        DecisionOutcome::Committed {
            repository_commit_id,
        } => (
            "committed",
            quote(&repository_commit_id.to_string()),
            "null".to_owned(),
            "null".to_owned(),
        ),
        DecisionOutcome::Refused {
            code,
            refusal_record_id,
        } => (
            "refused",
            "null".to_owned(),
            quote(&refusal_record_id.to_string()),
            quote(&format!("{code:?}")),
        ),
    };
    let (number, expected, action) = match command {
        Command::Versioned(command) => {
            let expected = match command.expected_version {
                fgit_forge::ExpectedVersion::NewStream => 0,
                fgit_forge::ExpectedVersion::Exactly(version) => version.get(),
            };
            (
                command.number.get(),
                expected.to_string(),
                command.action.name(),
            )
        }
        Command::AppendComment(intent) => {
            (intent.number.get(), "null".to_owned(), "append-comment")
        }
        Command::AddAssignees(intent) => (intent.number.get(), "null".to_owned(), "add-assignees"),
        Command::AddLabels(intent) => (intent.number.get(), "null".to_owned(), "add-labels"),
        Command::Milestone(command) => {
            let expected = match command.expected_version {
                fgit_forge::ExpectedVersion::NewStream => 0,
                fgit_forge::ExpectedVersion::Exactly(version) => version.get(),
            };
            (
                command.number.get(),
                expected.to_string(),
                command.action.name(),
            )
        }
        Command::Notification(command) => {
            let command = &command.canonical;
            let expected = match command.expected_version {
                fgit_forge::ExpectedVersion::NewStream => 0,
                fgit_forge::ExpectedVersion::Exactly(version) => version.get(),
            };
            (
                command.target.number(),
                expected.to_string(),
                super::notifications::action_name(&command.action),
            )
        }
    };
    let profile = if matches!(command, Command::AddAssignees(_)) {
        "\"command_profile\":\"issue.add-assignees.v1\","
    } else if matches!(command, Command::AddLabels(_)) {
        "\"command_profile\":\"issue.add-labels.v1\","
    } else if let Command::Notification(command) = command {
        super::notifications::kind_field(command.canonical.target.kind())
    } else {
        ""
    };
    let incarnation = if issue_identity_bound {
        format!(
            "\"repository_incarnation\":{},",
            quote(&node.repository_incarnation_id().to_string())
        )
    } else {
        String::new()
    };
    format!(
        concat!(
            "{{\"type\":{},\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},",
            "{}\"principal_id\":{},\"number\":{},\"expected_version\":{},{}\"action\":{},",
            "\"tx_id\":{},\"outcome\":{},\"decision_sequence\":{},\"repository_commit_id\":{},",
            "\"refusal_record_id\":{},\"refusal_code\":{},\"delivery_acknowledged\":null}}"
        ),
        quote(if let Command::Notification(command) = command {
            match command.canonical.target.kind() {
                fgit_forge::event::notification::NotificationTargetKind::Issue => {
                    "notification_publication"
                }
                fgit_forge::event::notification::NotificationTargetKind::Discussion => {
                    "discussion_notification_publication"
                }
                fgit_forge::event::notification::NotificationTargetKind::PullRequest => {
                    "pull_request_notification_publication"
                }
            }
        } else if matches!(command, Command::Milestone(_)) {
            "milestone_publication"
        } else {
            "issue_publication"
        }),
        quote(&node.tenant_id.to_string()),
        quote(&node.repository_id.to_string()),
        incarnation,
        quote(&principal.to_string()),
        number,
        expected,
        profile,
        quote(action),
        quote(&tx.to_string()),
        quote(outcome),
        terminal.decision_sequence.get(),
        rcr,
        refusal,
        code
    )
}

fn snapshot(
    value: &IssueSnapshot,
    render: Option<super::rendered::Rendering>,
) -> Result<String, ApiError> {
    IssueAction::Open {
        title: value.title.clone(),
        body: value.body.clone(),
        labels: value.labels.clone(),
    }
    .validate()
    .map_err(|_| ApiError::unavailable())?;
    validate_assignees(&value.assignees).map_err(|_| ApiError::unavailable())?;
    validate_cross_references(&value.cross_references).map_err(|_| ApiError::unavailable())?;
    if value.comments >= value.version.get() {
        return Err(ApiError::unavailable());
    }
    Ok(format!(
        concat!(
            "{{\"number\":{},\"version\":{},\"title\":{},\"body\":{}{},\"labels\":{},",
            "\"state\":{},\"opened_by\":{},\"last_actor\":{},\"comments\":{},\"assignees\":{},\"locked\":{},\"milestone\":{},\"cross_references\":{}}}"
        ),
        value.number.get(),
        value.version.get(),
        quote(&value.title),
        quote(&value.body),
        if let Some(rendering) = render {
            format!(
                ",\"body_rendered\":{}",
                super::rendered::body(&value.body, rendering)
            )
        } else {
            String::new()
        },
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
        optional(value.milestone.map(|number| number.get())),
        cross_references(&value.cross_references)
    ))
}
fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    let digest = id
        .digest()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!("alg:{}:{digest}", id.algorithm().code_point())
}
pub(super) fn header(
    node: &OneNode,
    page: Page,
    head: RepositoryAuthorityHeadId,
) -> Result<String, ApiError> {
    if page.expected_head.is_some_and(|expected| expected != head) {
        return Err(ApiError::snapshot_moved());
    }
    Ok(format!(
        concat!(
            "\"schema_version\":1,\"tenant_id\":{},\"repository_id\":{},\"object_format\":{},",
            "\"source_head\":{},\"snapshot_token\":{}"
        ),
        quote(&node.tenant_id.to_string()),
        quote(&node.repository_id.to_string()),
        quote(node.object_format.as_str()),
        quote(&head.to_string()),
        quote(&head_token(head))
    ))
}
pub(super) fn append(out: &mut String, value: &str, maximum: usize) -> Result<(), ApiError> {
    if out
        .len()
        .checked_add(value.len())
        .is_none_or(|n| n > maximum)
    {
        return Err(ApiError::too_large());
    }
    out.try_reserve_exact(value.len())
        .map_err(|_| ApiError::unavailable())?;
    out.push_str(value);
    Ok(())
}
pub(super) fn optional(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_owned(), |n| n.to_string())
}

pub(super) fn list(
    node: &OneNode,
    page: Page,
    result: &IssuePage,
    maximum: usize,
) -> Result<String, ApiError> {
    let rows = &result.issues;
    if rows.len() > usize::from(page.limit)
        || rows.iter().any(|row| row.number.get() <= page.after)
        || rows.windows(2).any(|pair| pair[0].number >= pair[1].number)
        || result.next_after.is_some_and(|next| {
            rows.len() != usize::from(page.limit)
                || rows.last().map(|row| row.number.get()) != Some(next)
        })
    {
        return Err(ApiError::unavailable());
    }
    let mut out = String::new();
    append(
        &mut out,
        &format!(
            "{{\"type\":\"issue_page\",{},\"after\":{},\"limit\":{},\"next_after\":{},\"issues\":[",
            header(node, page, result.source_head)?,
            page.after,
            page.limit,
            optional(result.next_after)
        ),
        maximum,
    )?;
    for (index, row) in rows.iter().enumerate() {
        if index != 0 {
            append(&mut out, ",", maximum)?;
        }
        append(&mut out, &snapshot(row, page.render)?, maximum)?;
    }
    append(&mut out, "]}", maximum)?;
    Ok(out)
}

pub(super) fn history(
    node: &OneNode,
    number: IssueNumber,
    page: Page,
    result: &IssueHistoryPage,
    maximum: usize,
) -> Result<String, ApiError> {
    if result.events.len() > usize::from(page.limit)
        || result
            .issue
            .as_ref()
            .is_some_and(|issue| issue.number != number)
        || (result.issue.is_none() && (!result.events.is_empty() || result.next_after.is_some()))
    {
        return Err(ApiError::unavailable());
    }
    if let Some(issue) = &result.issue {
        let remaining = issue.version.get().saturating_sub(page.after);
        let count = remaining.min(u64::from(page.limit));
        let next = if remaining > count {
            page.after.checked_add(count)
        } else {
            None
        };
        if result.events.len() as u64 != count || result.next_after != next {
            return Err(ApiError::unavailable());
        }
    }
    let mut out = String::new();
    append(
        &mut out,
        &format!(
            "{{\"type\":\"issue_history\",{},\"found\":{},\"issue\":{},\"after_version\":{},\"limit\":{},\"next_after_version\":{},\"events\":[",
            header(node, page, result.source_head)?,
            result.issue.is_some(),
            result
                .issue
                .as_ref()
                .map(|issue| snapshot(issue, page.render))
                .transpose()?
                .unwrap_or_else(|| "null".to_owned()),
            page.after,
            page.limit,
            optional(result.next_after)
        ),
        maximum,
    )?;
    for (index, event) in result.events.iter().enumerate() {
        if event.aggregate != AggregateId::Issue(number)
            || page
                .after
                .checked_add(index as u64)
                .and_then(|n| n.checked_add(1))
                != Some(event.version.get())
        {
            return Err(ApiError::unavailable());
        }
        let ForgeEventPayload::IssueChangedNative(change) = &event.payload else {
            return Err(ApiError::unavailable());
        };
        change
            .action
            .validate()
            .map_err(|_| ApiError::unavailable())?;
        if index != 0 {
            append(&mut out, ",", maximum)?;
        }
        append(
            &mut out,
            &format!(
                "{{\"version\":{},\"actor\":{},\"action\":{}}}",
                event.version.get(),
                quote(&change.actor.to_string()),
                action(&change.action, page.render)
            ),
            maximum,
        )?;
    }
    append(&mut out, "]}", maximum)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locked_snapshots_keep_state_independent_and_actions_have_no_rendered_body() {
        use fgit_forge::ExpectedVersion;
        use fgit_forge::event::issue::{IssueCommand, apply_event};
        let actor = PrincipalId::from_bytes([1; 16]);
        let opened = IssueCommand {
            number: IssueNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: "Issue".into(),
                body: String::new(),
                labels: Vec::new(),
            },
        }
        .proposed_event(actor)
        .unwrap();
        let mut issue = apply_event(None, &opened).unwrap();
        assert!(snapshot(&issue, None).unwrap().contains("\"locked\":false"));
        for (change, locked) in [
            (IssueAction::Lock, true),
            (IssueAction::Close, true),
            (IssueAction::Unlock, false),
        ] {
            let event = IssueCommand {
                number: issue.number,
                expected_version: ExpectedVersion::Exactly(issue.version),
                action: change.clone(),
            }
            .proposed_event(actor)
            .unwrap();
            issue = apply_event(Some(&issue), &event).unwrap();
            let json = snapshot(&issue, None).unwrap();
            assert!(json.contains(&format!("\"locked\":{locked}")));
            for render in [
                None,
                Some(super::super::rendered::Rendering::HtmlSafe),
                Some(super::super::rendered::Rendering::ApiJson),
            ] {
                assert_eq!(
                    action(&change, render),
                    format!("{{\"name\":\"{}\"}}", change.name())
                );
            }
        }
        assert!(
            snapshot(&issue, None)
                .unwrap()
                .contains("\"state\":\"closed\"")
        );
    }
    #[test]
    fn json_preserves_unicode_and_escapes_controls_and_directional_text() {
        assert_eq!(
            quote("é 🦀\n\"\\\u{202e}"),
            "\"é 🦀\\u000a\\\"\\\\\\u202e\""
        );
        assert_eq!(quote("literal \\u202e"), "\"literal \\\\u202e\"");
    }
    #[test]
    fn output_ceiling_refuses_before_retaining_an_oversized_fragment() {
        let mut out = String::from("123");
        assert!(append(&mut out, "45", 4).is_err());
        assert_eq!(out, "123");
        append(&mut out, "4", 4).unwrap();
        assert_eq!(out, "1234");
    }
}

pub(super) fn search(
    node: &OneNode,
    request: fgit_forge::issue_search::SearchRequest,
    query: &fgit_forge::event::issue::CompiledIssueQuery,
    result: &fgit_forge::issue_search::SearchPage,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    let page = Page {
        after: request.after,
        limit: request.limit,
        expected_head: request.expected_head,
        render: None,
    };
    let header = header(node, page, result.source_head)?;
    search_body(&header, request, query, result, maximum, live)
}

fn search_body(
    header: &str,
    request: fgit_forge::issue_search::SearchRequest,
    query: &fgit_forge::event::issue::CompiledIssueQuery,
    result: &fgit_forge::issue_search::SearchPage,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    use fgit_forge::issue_search::{MAX_RESULTS, MAX_SCAN, SearchStop};
    let more = result.stop != SearchStop::Exhausted;
    if !(1..=MAX_RESULTS).contains(&request.limit)
        || !(1..=MAX_SCAN).contains(&request.max_scan)
        || result.issues.len() > usize::from(request.limit)
        || result.scanned > request.max_scan
        || usize::from(result.scanned) < result.issues.len()
        || result
            .issues
            .iter()
            .any(|row| row.number.get() <= request.after)
        || result
            .issues
            .windows(2)
            .any(|pair| pair[0].number >= pair[1].number)
        || result.next_after.is_some() != more
        || (more && result.scanned == 0)
        || result.next_after.is_some_and(|next| {
            next <= request.after
                || next == u64::MAX
                || result
                    .issues
                    .last()
                    .is_some_and(|row| row.number.get() > next)
        })
        || (result.stop == SearchStop::ResultLimit
            && result.issues.len() != usize::from(request.limit))
        || (result.stop == SearchStop::ScanLimit
            && (result.scanned != request.max_scan
                || result.issues.len() == usize::from(request.limit)))
    {
        return Err(ApiError::unavailable());
    }
    if !live() {
        return Err(ApiError::from_status(super::Status::Timeout, false));
    }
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
    let mut out = String::new();
    append(
        &mut out,
        &format!(
            concat!(
                "{{\"type\":\"issue_search_page\",{},\"scope\":\"repository_issues\",",
                "\"query\":{{\"state\":{},\"opened_by\":{},\"labels\":{},\"text\":{},\"milestone\":{},\"assignee\":{},",
                "\"case_sensitive\":{},\"text_scope\":\"title_or_body\"}},",
                "\"after\":{},\"limit\":{},\"max_scan\":{},\"scanned\":{},\"count\":{},",
                "\"complete\":{},\"stop_reason\":{},\"has_more_candidates\":{},\"next_after\":{},",
                "\"refs_changed\":false,\"transaction_created\":false,\"issues\":["
            ),
            header,
            state,
            opener,
            labels(&predicate.labels),
            text,
            match &predicate.milestone {
                None => "null".into(),
                Some(fgit_forge::event::issue::MilestoneFilter::Unassigned) => quote("none"),
                Some(fgit_forge::event::issue::MilestoneFilter::Number(number)) =>
                    number.get().to_string(),
            },
            match predicate.assignee {
                None => "null".into(),
                Some(fgit_forge::event::issue::AssigneeFilter::Unassigned) => quote("none"),
                Some(fgit_forge::event::issue::AssigneeFilter::Principal(principal)) => {
                    quote(&principal.to_string())
                }
            },
            predicate.case_sensitive,
            request.after,
            request.limit,
            request.max_scan,
            result.scanned,
            result.issues.len(),
            !more,
            quote(result.stop.as_str()),
            more,
            optional(result.next_after)
        ),
        maximum,
    )?;
    for (index, row) in result.issues.iter().enumerate() {
        if !live() {
            return Err(ApiError::from_status(super::Status::Timeout, false));
        }
        if !query.matches(row).map_err(|_| ApiError::unavailable())? {
            return Err(ApiError::unavailable());
        }
        if index != 0 {
            append(&mut out, ",", maximum)?;
        }
        append(&mut out, &snapshot(row, None)?, maximum)?;
    }
    if !live() {
        return Err(ApiError::from_status(super::Status::Timeout, false));
    }
    append(&mut out, "]}", maximum)?;
    Ok(out)
}

#[cfg(test)]
mod search_tests {
    use super::*;
    use fgit_forge::event::issue::IssueQuery;
    use fgit_forge::issue_search::{SearchPage, SearchRequest, SearchStop};

    #[test]
    fn partial_empty_json_respects_exact_output_and_deadline_boundaries() {
        let head =
            super::super::request::parse_head_token(&format!("alg:1:{}", "ab".repeat(32))).unwrap();
        let request = SearchRequest {
            after: 0,
            limit: 2,
            max_scan: 1,
            expected_head: Some(head),
        };
        let result = SearchPage {
            source_head: head,
            issues: Vec::new(),
            scanned: 1,
            next_after: Some(5),
            stop: SearchStop::ScanLimit,
        };
        let query = IssueQuery {
            text: Some("quoted\"\n".into()),
            ..Default::default()
        }
        .compile()
        .unwrap();
        let body = search_body(
            "\"schema_version\":1",
            request,
            &query,
            &result,
            MAX_REPLY_BYTES,
            &mut || true,
        )
        .unwrap();
        assert!(body.contains("\"complete\":false"));
        assert!(body.contains("\"has_more_candidates\":true"));
        assert!(body.contains("\"next_after\":5"));
        assert!(body.contains("\"count\":0"));
        assert!(body.contains(&format!("\"text\":{}", quote("quoted\"\n"))));
        assert_eq!(
            search_body(
                "\"schema_version\":1",
                request,
                &query,
                &result,
                body.len(),
                &mut || true
            )
            .unwrap(),
            body
        );
        let error = search_body(
            "\"schema_version\":1",
            request,
            &query,
            &result,
            body.len() - 1,
            &mut || true,
        )
        .unwrap_err();
        assert_eq!(error.status, super::super::Status::TooLarge);
        assert!(!error.outcome_unknown);
        let error = search_body(
            "\"schema_version\":1",
            request,
            &query,
            &result,
            MAX_REPLY_BYTES,
            &mut || false,
        )
        .unwrap_err();
        assert_eq!(error.status, super::super::Status::Timeout);
        assert!(!error.outcome_unknown);
        let mut corrupt = result;
        corrupt.stop = SearchStop::Exhausted;
        assert!(
            search_body(
                "\"schema_version\":1",
                request,
                &query,
                &corrupt,
                MAX_REPLY_BYTES,
                &mut || true
            )
            .is_err()
        );
    }
}
