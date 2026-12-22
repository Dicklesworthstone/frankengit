//! Real JSON-RPC PR rebase preparation, full-series inspection, independent
//! review, atomic landing and restart recovery in both native hash formats.
use super::*;

fn preparation(f: &Fixture) -> Object {
    let mut args = subject_fields(&f.subject);
    args.extend([
        ("operation".into(), text(REBASE_PREPARE)),
        ("profile".into(), text("path-v1")),
        ("expected_head".into(), text(head_token(f.head().0))),
        ("upstream".into(), text(raw_oid(f.base))),
        ("empty".into(), text("stop")),
        (
            "committer".into(),
            text("Rebaser <rebaser@example.invalid>"),
        ),
        ("timestamp".into(), text("2")),
    ]);
    args
}

fn resolution(f: &Fixture, choice: Value) -> Object {
    let mut args = preparation(f);
    args.insert("operation".into(), text(REBASE_RESOLVE));
    args.insert(
        "resolutions".into(),
        Value::Array(vec![object([
            ("original", text(raw_oid(f.subject.source_tip))),
            ("paths", Value::Array(vec![choice])),
        ])]),
    );
    args
}

#[test]
fn exact_rename_pr_rebases_prepare_resolve_and_reopen_through_the_real_mcp_adapter() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for conflict in [false, true] {
            let mut f = Fixture::renamed(format, conflict);
            let before = f.head();
            let legacy = preparation(&f);
            let response = f.protocol_call(NAME, legacy.clone());
            let stopped = content(&response);
            assert_eq!(stopped["state"].text(), Some("conflicted"));
            assert_eq!(
                stopped["merge_profile"].text(),
                Some("builtin-attributes-v1")
            );
            let mut explicit = legacy.clone();
            explicit.insert("merge_profile".into(), text("path-merge-v1"));
            let mut same = f.call(NAME, &explicit).unwrap().object().unwrap().clone();
            assert_eq!(same.remove("merge_profile"), Some(text("path-merge-v1")));
            same.insert("merge_profile".into(), text("builtin-attributes-v1"));
            assert_eq!(&same, stopped);

            let mut selected = legacy;
            selected.insert("merge_profile".into(), text("exact-renames-v1"));
            let response = f.protocol_call(NAME, selected.clone());
            let observed = content(&response);
            assert_eq!(observed["merge_profile"].text(), Some("exact-renames-v1"));
            if conflict {
                assert_eq!(observed["state"].text(), Some("conflicted"));
                let Value::Array(conflicts) = &observed["conflicts"] else {
                    panic!()
                };
                assert_eq!(conflicts.len(), 1);
                assert_eq!(
                    conflicts[0].object().unwrap()["path_hex"].text(),
                    Some(hex(b"sibling").as_str())
                );
                assert_eq!(observed["candidate_arguments"], Value::Null);
                selected = resolution(
                    &f,
                    object([
                        ("path_hex", text(hex(b"sibling"))),
                        ("choice", text("theirs")),
                    ]),
                );
                // Dropping the explicit algorithm reintroduces the unresolved
                // README modify/delete conflict; it cannot adopt this recipe.
                assert!(f.call(NAME, &selected).is_err());
                selected.insert("merge_profile".into(), text("exact-renames-v1"));
            }
            let response = f.protocol_call(NAME, selected.clone());
            let prepared = content(&response).clone();
            assert_eq!(prepared["state"].text(), Some("clean"));
            assert_eq!(prepared["merge_profile"].text(), Some("exact-renames-v1"));
            assert_eq!(prepared["candidate_available"], Value::Bool(true));
            assert_eq!(prepared["objects_staged"], Value::Bool(false));
            assert_eq!(
                prepared["resolution_consumed_commits"].text(),
                Some(if conflict { "1" } else { "0" })
            );
            for field in [
                "candidate_arguments",
                "inspection_arguments",
                "publication_arguments",
            ] {
                assert!(
                    !prepared[field]
                        .object()
                        .unwrap()
                        .contains_key("merge_profile")
                );
            }
            let inspect = prepared["inspection_arguments"].object().unwrap().clone();
            let inspected = f.protocol_call(NAME, inspect.clone());
            assert_eq!(content(&inspected)["complete"], Value::Bool(true));
            let mut invalid_inspection = inspect;
            invalid_inspection.insert("merge_profile".into(), text("exact-renames-v1"));
            assert!(f.call(NAME, &invalid_inspection).is_err());
            let mut bounded = selected.clone();
            bounded.insert("max_tree_entries".into(), json::number(1));
            assert!(f.call(NAME, &bounded).is_err());
            let mut stale = selected.clone();
            stale.insert("expected_head".into(), text(head_token(f.genesis)));
            assert!(f.call(NAME, &stale).is_err());
            assert_eq!(f.head(), before);
            f.reopen(f.options());
            assert_eq!(
                f.call(NAME, &selected).unwrap().object().unwrap(),
                &prepared
            );
            assert_eq!(f.head(), before);
        }
    }
}

#[test]
fn conflicted_pr_rebase_resolves_at_the_original_snapshot_then_inspects_reviews_and_merges() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = Fixture::new(format, true);
        let before = f.head();
        let stopped = f.protocol_call(NAME, preparation(&f));
        let stopped = content(&stopped);
        assert_eq!(stopped["state"].text(), Some("conflicted"));
        assert_eq!(stopped["candidate_arguments"], Value::Null);
        assert_eq!(
            stopped["stopped_commit"].text(),
            Some(raw_oid(f.subject.source_tip).as_str())
        );

        let ours = resolution(
            &f,
            object([("path_hex", text(hex(b"README"))), ("choice", text("ours"))]),
        );
        let empty = f.protocol_call(NAME, ours);
        let empty = content(&empty);
        assert_eq!(empty["state"].text(), Some("became_empty"));
        assert_eq!(empty["resolution_consumed_commits"].text(), Some("1"));
        for field in [
            "candidate_arguments",
            "inspection_arguments",
            "publication_arguments",
        ] {
            assert_eq!(empty[field], Value::Null);
        }
        let args = resolution(
            &f,
            object([
                ("path_hex", text(hex(b"README"))),
                ("choice", text("file")),
                ("mode", text("100644")),
                (
                    "bytes_hex_chunks",
                    Value::Array(vec![text(hex(b"resolved by the reviewer\n"))]),
                ),
            ]),
        );
        let mut stale = args.clone();
        stale.insert("expected_head".into(), text(head_token(f.genesis)));
        assert!(f.call(NAME, &stale).is_err());
        let mut extra = args.clone();
        let Value::Array(recipes) = extra.get_mut("resolutions").unwrap() else {
            panic!()
        };
        let Value::Object(recipe) = &mut recipes[0] else {
            panic!()
        };
        recipe.insert("original".into(), text(raw_oid(f.base)));
        assert!(f.call(NAME, &extra).is_err());

        let response = f.protocol_call(NAME, args.clone());
        let prepared = content(&response);
        assert_eq!(prepared["operation"].text(), Some(REBASE_RESOLVE));
        assert_eq!(prepared["state"].text(), Some("clean"));
        assert_eq!(
            prepared["resolution_profile"].text(),
            Some("original-commit-path-v1")
        );
        assert_eq!(prepared["resolution_input_commits"].text(), Some("1"));
        assert_eq!(prepared["resolution_consumed_commits"].text(), Some("1"));
        assert_eq!(prepared["objects_staged"], Value::Bool(false));
        assert_eq!(prepared["inspection_performed"], Value::Bool(false));
        assert_eq!(prepared["publication_authorized"], Value::Bool(false));
        let Value::Array(decisions) = &prepared["resolutions"] else {
            panic!()
        };
        assert_eq!(decisions.len(), 1);
        assert_eq!(
            decisions[0].object().unwrap()["original"].text(),
            Some(raw_oid(f.subject.source_tip).as_str())
        );
        let candidate_arguments = prepared["candidate_arguments"].object().unwrap().clone();
        let (_, candidate) = reviews::subject(&candidate_arguments, format).unwrap();
        assert_eq!(candidate.merge_base, f.base);
        assert!(f.backend().node.read_git_object(candidate.commit).is_err());
        let inspection = prepared["inspection_arguments"].object().unwrap().clone();
        let inspected = f.protocol_call(NAME, inspection);
        let inspected = content(&inspected);
        assert_eq!(inspected["complete"], Value::Bool(true));
        assert_eq!(
            inspected["candidate_arguments"],
            prepared["candidate_arguments"]
        );
        assert_eq!(f.call(NAME, &args).unwrap().object().unwrap(), prepared);
        assert_eq!(f.head(), before);
        f.reopen(f.options());
        assert_eq!(f.call(NAME, &args).unwrap().object().unwrap(), prepared);
        assert_eq!(f.head(), before);

        for (source, pulls) in [(true, false), (false, true)] {
            let mut options = f.options();
            options.reads = options.reads.with_source(source);
            options.reads = options.reads.with_pulls(pulls);
            f.reopen(options);
            let hostile = fields([("operation", text(REBASE_RESOLVE))]);
            assert_eq!(f.call(NAME, &hostile).unwrap_err().code, "tool_not_granted");
            assert_eq!(f.head(), before);
        }
        let mut reviewer = f.options();
        reviewer.reads = reviewer.reads.with_source(false);
        reviewer.reads = reviewer.reads.with_pulls(false);
        reviewer.writes = reviewer.writes.with_reviews(true);
        reviewer.principal = Some(actor(2));
        f.reopen(reviewer);
        let mut approval = candidate_arguments;
        approval.extend([
            ("idempotency_key".into(), text("approve-resolved-pr-rebase")),
            ("review_version".into(), text("0")),
            ("decision".into(), text("approve")),
        ]);
        let approved = f.protocol_call(reviews::NAME, approval);
        assert_eq!(content(&approved)["outcome"].text(), Some("committed"));
        let mut merger = f.options();
        merger.writes = Default::default();
        merger.writes = merger.writes.with_merges(true);
        merger.principal = Some(actor(3));
        f.reopen(merger.clone());
        let mut publication = prepared["publication_arguments"].object().unwrap().clone();
        publication.extend([
            ("idempotency_key".into(), text("publish-resolved-pr-rebase")),
            (
                "required_reviewers".into(),
                Value::Array(vec![text(actor(2).to_string())]),
            ),
        ]);
        let published = f.protocol_call("frankengit_pull_merge_reviewed", publication.clone());
        let published = content(&published);
        assert_eq!(published["outcome"].text(), Some("committed"));
        let selected = f
            .backend()
            .node
            .runtime()
            .block_on(f.backend().node.materialize_admission())
            .unwrap();
        assert_eq!(
            selected.snapshot().refs[&f.subject.source_ref],
            f.subject.source_tip
        );
        assert_eq!(
            selected.snapshot().refs[&f.subject.target_ref],
            candidate.commit
        );
        f.reopen(merger);
        publication.insert("bundle_hex_chunks".into(), Value::Array(vec![text("00")]));
        assert_eq!(
            f.call("frankengit_pull_merge_reviewed", &publication)
                .unwrap()
                .object()
                .unwrap(),
            published
        );
    }
}

#[test]
fn rebase_series_survives_independent_review_atomic_merge_and_restart_through_real_mcp() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = Fixture::fast_forward(format);
        let before = f.head();
        let prepare = preparation(&f);
        let response = f.protocol_call(NAME, prepare.clone());
        let prepared = content(&response);
        assert_eq!(prepared["state"].text(), Some("clean"));
        assert_eq!(prepared["method"].text(), Some("rebase"));
        assert_eq!(prepared["step_count"].text(), Some("2"));
        assert_eq!(prepared["objects_staged"], Value::Bool(false));
        assert_eq!(prepared["approval_granted"], Value::Bool(false));
        assert_eq!(f.call(NAME, &prepare).unwrap().object().unwrap(), prepared);
        let mut approval = prepared["candidate_arguments"].object().unwrap().clone();
        let (subject, candidate) = reviews::subject(&approval, format).unwrap();
        assert_eq!(subject, f.subject);
        assert_eq!(candidate.merge_base, f.base);
        assert_ne!(candidate.commit, subject.source_tip);
        assert!(f.backend().node.read_git_object(candidate.commit).is_err());
        assert_eq!(approval["method"].text(), Some("rebase"));
        let inspection = prepared["inspection_arguments"].object().unwrap().clone();
        assert_eq!(inspection["operation"].text(), Some(REBASE_INSPECT));
        let inspected_response = f.protocol_call(NAME, inspection);
        let inspected = content(&inspected_response);
        assert_eq!(inspected["complete"], Value::Bool(true));
        assert_eq!(inspected["commit_count"].text(), Some("2"));
        assert_eq!(
            inspected["completion_scope"].text(),
            Some("entire_rebase_series_and_net_tree")
        );
        assert_eq!(
            inspected["candidate_arguments"],
            prepared["candidate_arguments"]
        );
        assert_eq!(
            inspected["publication_arguments"],
            prepared["publication_arguments"]
        );
        let Value::Array(commits) = &inspected["commits"] else {
            panic!("whole series required")
        };
        let mut parent = subject.target_tip;
        for row in commits {
            let row = row.object().unwrap();
            assert_eq!(row["parent"].text(), Some(raw_oid(parent).as_str()));
            let body = unhex(row["body_hex"].text().unwrap(), 128 * 1024).unwrap();
            let commit =
                fgit_crypto::git_object_id(format, fgit_crypto::GitObjectKind::Commit, &body);
            assert_eq!(row["commit"].text(), Some(raw_oid(commit).as_str()));
            let body = std::str::from_utf8(&body).unwrap();
            assert!(body.contains("\nauthor Author <author@example.invalid> 1 +0000\n"));
            assert!(body.contains("\ncommitter Rebaser <rebaser@example.invalid> 2 +0000\n"));
            assert!(body.ends_with("seed\n"));
            assert_eq!(row["diff"].object().unwrap()["complete"], Value::Bool(true));
            parent = commit;
        }
        assert_eq!(parent, candidate.commit);
        assert_eq!(f.head(), before);

        approval.extend([
            ("idempotency_key".into(), text("approve-pr-rebase")),
            ("review_version".into(), text("0")),
            ("decision".into(), text("approve")),
        ]);
        assert_eq!(
            f.call(reviews::NAME, &approval).unwrap_err().code,
            "tool_not_granted"
        );
        let mut reviewer = f.options();
        reviewer.reads = reviewer.reads.with_source(false);
        reviewer.reads = reviewer.reads.with_pulls(false);
        reviewer.writes = reviewer.writes.with_reviews(true);
        reviewer.principal = Some(actor(2));
        f.reopen(reviewer);
        // The generic single-commit validator must not silently accept a series.
        let mut downgrade = approval.clone();
        downgrade.remove("method");
        downgrade.insert("idempotency_key".into(), text("wrong-review-profile"));
        let rejected = f.call(reviews::NAME, &downgrade).unwrap();
        assert_ne!(
            rejected.object().unwrap()["outcome"].text(),
            Some("committed")
        );
        let approved_response = f.protocol_call(reviews::NAME, approval.clone());
        let approved = content(&approved_response);
        assert_eq!(approved["outcome"].text(), Some("committed"));
        assert_eq!(approved["method"].text(), Some("rebase"));
        assert_eq!(
            f.call(reviews::NAME, &approval).unwrap().object().unwrap(),
            approved
        );

        let mut merger = f.options();
        merger.writes = Default::default();
        merger.writes = merger.writes.with_merges(true);
        merger.principal = Some(actor(3));
        f.reopen(merger.clone());
        let mut publication = prepared["publication_arguments"].object().unwrap().clone();
        publication.extend([
            ("idempotency_key".into(), text("publish-pr-rebase")),
            (
                "required_reviewers".into(),
                Value::Array(vec![text(actor(2).to_string())]),
            ),
        ]);
        let published_response =
            f.protocol_call("frankengit_pull_merge_reviewed", publication.clone());
        let published = content(&published_response);
        assert_eq!(published["outcome"].text(), Some("committed"));
        assert_eq!(published["method"].text(), Some("rebase"));
        assert_eq!(published["coupled_pr_and_ref"], Value::Bool(true));
        let node = &f.backend().node;
        let selected = node
            .runtime()
            .block_on(node.materialize_admission())
            .unwrap();
        assert_eq!(
            selected.snapshot().refs[&subject.source_ref],
            subject.source_tip
        );
        assert_eq!(
            selected.snapshot().refs[&subject.target_ref],
            candidate.commit
        );
        let page = node
            .runtime()
            .block_on(node.read_pull_requests_in(
                &node.request_context(),
                &Default::default(),
                0,
                1,
                None,
            ))
            .unwrap();
        assert!(matches!(
            page.pull_requests[0].event.payload,
            fgit_forge::ForgeEventPayload::MergeCommittedNative(_)
        ));
        let after = f.head();
        f.reopen(merger);
        // Original stale coordinates recover before parsing a discarded bundle.
        publication.insert("bundle_hex_chunks".into(), Value::Array(vec![text("00")]));
        assert_eq!(
            f.call("frankengit_pull_merge_reviewed", &publication)
                .unwrap()
                .object()
                .unwrap(),
            published
        );
        assert_eq!(f.head(), after);
        publication.insert("method".into(), text("squash"));
        assert!(
            f.call("frankengit_pull_merge_reviewed", &publication)
                .is_err()
        );
        assert_eq!(f.head(), after);
    }
}

#[test]
fn rebase_preparation_and_inspection_refuse_stale_inputs_limits_and_missing_read_grants() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = Fixture::fast_forward(format);
        let before = f.head();
        let args = preparation(&f);
        for (field, value) in [
            ("expected_version", text("2")),
            ("policy_epoch", text("2")),
            ("expected_source", text(raw_oid(f.base))),
            ("expected_head", text(head_token(f.genesis))),
            ("max_commits", json::number(1)),
            ("max_preparation_bytes", json::number(1)),
        ] {
            let mut bad = args.clone();
            bad.insert(field.into(), value);
            assert!(f.call(NAME, &bad).is_err(), "{field}");
            assert_eq!(f.head(), before);
        }
        let result = f.call(NAME, &args).unwrap();
        let inspected = result.object().unwrap()["inspection_arguments"]
            .object()
            .unwrap()
            .clone();
        for (field, value) in [
            ("paths_hex", Value::Array(vec![text(hex(b"README"))])),
            ("comparison", text("merge-base")),
            ("expected_bundle_sha256", text("00".repeat(32))),
            ("expected_head", text(head_token(f.genesis))),
            ("max_changes", json::number(1)),
            ("method", text("squash")),
        ] {
            let mut bad = inspected.clone();
            bad.insert(field.into(), value);
            assert!(f.call(NAME, &bad).is_err(), "{field}");
            assert_eq!(f.head(), before);
        }
        assert_eq!(
            f.call(NAME, &inspected).unwrap().object().unwrap()["complete"],
            Value::Bool(true)
        );
        for (source, pulls) in [(true, false), (false, true), (false, false)] {
            let mut options = f.options();
            options.reads = options.reads.with_source(source);
            options.reads = options.reads.with_pulls(pulls);
            options.writes = options.writes.with_merges(true);
            options.principal = Some(actor(3));
            f.reopen(options);
            for operation in [REBASE_PREPARE, REBASE_INSPECT] {
                let malformed = fields([("operation", text(operation))]);
                assert_eq!(
                    f.call(NAME, &malformed).unwrap_err().code,
                    "tool_not_granted"
                );
                assert_eq!(
                    super::super::rebase::call(f.backend(), &malformed)
                        .unwrap_err()
                        .code,
                    "tool_not_granted"
                );
            }
            assert_eq!(f.head(), before);
        }
    }
}

#[test]
fn a_conflicted_pr_rebase_returns_no_partial_review_or_publication_handoff() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = Fixture::new(format, true);
        let before = f.head();
        let args = preparation(&f);
        let result = f.call(NAME, &args).unwrap();
        let result = result.object().unwrap();
        assert_eq!(result["state"].text(), Some("conflicted"));
        assert_eq!(result["complete"], Value::Bool(false));
        assert_eq!(result["candidate_available"], Value::Bool(false));
        for field in [
            "candidate_commit",
            "root_tree",
            "bundle_sha256",
            "candidate_arguments",
            "inspection_arguments",
            "publication_arguments",
        ] {
            assert_eq!(result[field], Value::Null, "{field}");
        }
        let Value::Array(conflicts) = &result["conflicts"] else {
            panic!("exact conflicts required")
        };
        assert_eq!(
            conflicts[0].object().unwrap()["path_hex"].text(),
            Some(hex(b"README").as_str())
        );
        assert_eq!(f.head(), before);
    }
}
