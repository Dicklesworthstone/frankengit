//! Equality guards are request constraints, separate from canonical issue intents.
use super::*;

fn parse(action: &str, body: &str) -> Result<ParsedCommand, ApiError> {
    Request {
        repository_route: "/repo.git",
        operation: Operation::Mutate {
            number: IssueNumber::FIRST,
            action,
        },
    }
    .command(body.as_bytes())
}

fn guards() -> String {
    format!(
        "expected_principal={}&expected_incarnation={}",
        "ab".repeat(16),
        "cd".repeat(16),
    )
}

#[test]
fn paired_identity_constraints_apply_to_every_issue_mutation_without_changing_legacy_commands() {
    let assignee = "11".repeat(16);
    for (action, body) in [
        ("open", "expected_version=0&title=Imported&body=".to_owned()),
        ("edit", "expected_version=1&title=Renamed".to_owned()),
        ("comment", "expected_version=1&body=Comment".to_owned()),
        ("append-comment", "body=Comment".to_owned()),
        ("close", "expected_version=1".to_owned()),
        ("reopen", "expected_version=1".to_owned()),
        ("lock", "expected_version=1".to_owned()),
        ("unlock", "expected_version=1".to_owned()),
        ("assign", format!("expected_version=1&assignee={assignee}")),
        (
            "unassign",
            format!("expected_version=1&assignee={assignee}"),
        ),
        ("add-assignees", format!("assignee={assignee}")),
        ("add-labels", "label=imported".to_owned()),
        (
            "set-milestone",
            "expected_version=1&milestone=1&expected_milestone_version=1".to_owned(),
        ),
        ("clear-milestone", "expected_version=1".to_owned()),
    ] {
        let legacy = parse(action, &body).unwrap();
        assert!(legacy.issue_scope.is_none(), "{action}");
        let guarded = parse(action, &format!("{body}&{}", guards())).unwrap();
        assert_eq!(
            guarded.issue_scope,
            Some(IssueMutationScope {
                expected_principal: PrincipalId::from_bytes([0xab; 16]),
                expected_incarnation: RepositoryIncarnationId::from_bytes([0xcd; 16]),
            }),
            "{action}",
        );
        match (legacy.command, guarded.command) {
            (Command::Versioned(left), Command::Versioned(right)) => assert_eq!(left, right),
            (Command::AppendComment(left), Command::AppendComment(right)) => {
                assert_eq!(left, right)
            }
            (Command::AddAssignees(left), Command::AddAssignees(right)) => assert_eq!(left, right),
            (Command::AddLabels(left), Command::AddLabels(right)) => assert_eq!(left, right),
            _ => panic!("identity constraints changed the canonical command"),
        }
    }

    let labels = (0..MAX_LABELS)
        .map(|n| format!("&label=label-{n:02}"))
        .collect::<String>();
    let maximum = format!(
        "expected_version=0&title=Imported&body={labels}&{}",
        guards()
    );
    assert!(parse("open", &maximum).is_ok());
    assert_eq!(
        parse("open", &(maximum + "&label=overflow"))
            .unwrap_err()
            .code,
        "resource_limit",
    );
}

#[test]
fn partial_duplicate_and_noncanonical_identity_constraints_are_rejected() {
    let principal = "ab".repeat(16);
    let incarnation = "cd".repeat(16);
    for (suffix, expected) in [
        (
            format!("expected_principal={principal}"),
            "incomplete_issue_identity",
        ),
        (
            format!("expected_incarnation={incarnation}"),
            "incomplete_issue_identity",
        ),
        (
            format!("{}&expected_principal={principal}", guards()),
            "duplicate_field",
        ),
        (
            format!("{}&expected_incarnation={incarnation}", guards()),
            "duplicate_field",
        ),
        (
            format!("{}&expected%5Fprincipal={principal}", guards()),
            "duplicate_field",
        ),
        (
            format!("expected_principal=&expected_incarnation={incarnation}"),
            "invalid_principal_guard",
        ),
        (
            format!(
                "expected_principal={}&expected_incarnation={incarnation}",
                principal.to_uppercase()
            ),
            "invalid_principal_guard",
        ),
        (
            format!(
                "expected_principal={principal}&expected_incarnation={}",
                incarnation.to_uppercase()
            ),
            "invalid_incarnation_guard",
        ),
        (
            format!("expected_principal={principal}&expected_incarnation=cd"),
            "invalid_incarnation_guard",
        ),
        (
            format!("{}&principal_id={principal}", guards()),
            "unknown_or_inapplicable_field",
        ),
    ] {
        let body = format!("expected_version=0&title=Imported&body=&{suffix}");
        assert_eq!(parse("open", &body).unwrap_err().code, expected, "{suffix}");
    }
}

#[test]
fn issue_scope_does_not_expand_milestone_or_read_grammars() {
    let milestone = Request {
        repository_route: "/repo.git",
        operation: Operation::MilestoneMutate {
            number: MilestoneNumber::try_new(1).unwrap(),
            action: "open",
        },
    };
    assert!(
        milestone
            .command(format!("expected_version=0&title=Milestone&body=&{}", guards()).as_bytes())
            .is_err()
    );
    assert!(page(Some(&guards()), "after").is_err());
}
