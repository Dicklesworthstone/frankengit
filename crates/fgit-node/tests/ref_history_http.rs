#![forbid(unsafe_code)]
//! Real TCP safety-history reads over persisted canonical ref changes.
#[path = "source_http/support.rs"]
mod support;

use fgit_admission::AdmissionLimits;
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_node::{LoopbackReceiveSession, OneNode};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, GitOid, RefName};
use support::*;

fn branch(node: &OneNode, name: &[u8], old: Option<GitOid>, new: Option<GitOid>, key: &str) {
    let command = RefCommand {
        name: RefName::try_new(name).unwrap(),
        expected_old: old.map_or(ExpectedOld::Absent, ExpectedOld::Exactly),
        proposed_new: new.map_or(ProposedNew::Delete, ProposedNew::Update),
        force: false,
    };
    let result = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &node.request_context(),
            &LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
            ),
            &[command],
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(
        result
            .commands
            .iter()
            .all(|command| matches!(command.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
}
fn parent(node: &OneNode, tip: GitOid) -> GitOid {
    let commit = node.read_git_object(tip).unwrap();
    let text = std::str::from_utf8(commit.payload()).unwrap();
    GitOid::from_hex(
        tip.algorithm(),
        text.lines()
            .find_map(|line| line.strip_prefix("parent "))
            .unwrap(),
    )
    .unwrap()
}
fn grants(node: &OneNode, path: &std::path::Path) {
    let mut table = format!(
        "frankengit-http-credentials-v4 {} {} {}\n",
        node.tenant_id(),
        node.repository_id(),
        node.repository_incarnation_id(),
    );
    for (token, scopes) in [
        ('a', "read"),
        ('b', "source-read"),
        ('c', "source-history-read"),
        ('d', "receive"),
    ] {
        table.push_str(row(token, OWNER, scopes).trim_end());
        table.push_str(" all token never\n");
    }
    replace(path, &table);
}
fn entries(reply: &Reply) -> Vec<fgit_schema::json::Value> {
    let parsed = fgit_schema::json::parse(reply.body.as_bytes()).unwrap();
    let fgit_schema::json::Value::Array(entries) = &parsed.object().unwrap()["entries"] else {
        panic!("reference history entries");
    };
    entries.clone()
}
fn tip(row: &fgit_schema::json::Value, field: &str) -> Option<String> {
    row.object().unwrap()[field].text().map(str::to_owned)
}

#[test]
fn http_deleted_raw_reference_pages_survive_reopen_and_refuse_stale_or_narrow_grants() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, child) = fixture(&root, format);
        let base = parent(&node, child);
        let name = b"refs/heads/recover-\xff";
        branch(&node, name, None, Some(base), "history-create");
        branch(&node, name, Some(base), Some(child), "history-update");
        branch(&node, name, Some(child), None, "history-delete");
        let before = generation(&node);
        let path = root.0.join("credentials");
        grants(&node, &path);
        node.shutdown().unwrap();
        let node = reopen(&config);
        let server = Server::start(node, &path, 11, true, false);
        let form = format!(
            "object_format={}&ref_hex={}&limit=2",
            format.as_str(),
            hex(name)
        );
        let first = post(&server.client, "ref-history", 'a', &form, true);
        status(&first, 200);
        assert!(first.raw.contains("Cache-Control: no-store"));
        assert_eq!(text(&first.body, "reference_hex"), hex(name));
        assert_eq!(
            text(&first.body, "source_generation")
                .parse::<u64>()
                .unwrap(),
            before
        );
        let rows = entries(&first);
        assert_eq!(rows.len(), 2);
        assert_eq!(tip(&rows[0], "old"), Some(child.to_string()));
        assert_eq!(tip(&rows[0], "new"), None);
        assert_eq!(tip(&rows[1], "old"), Some(base.to_string()));
        assert_eq!(tip(&rows[1], "new"), Some(child.to_string()));
        for row in &rows {
            let row = row.object().unwrap();
            assert!(
                row["decision_sequence"]
                    .text()
                    .unwrap()
                    .parse::<u64>()
                    .is_ok()
            );
            assert!(
                row["repository_sequence"]
                    .text()
                    .unwrap()
                    .parse::<u64>()
                    .is_ok()
            );
            assert!(
                row["repository_commit_id"]
                    .text()
                    .unwrap()
                    .starts_with("frankengit/rcr/v1/")
            );
            assert!(
                row["tx_id"]
                    .text()
                    .unwrap()
                    .starts_with("frankengit/ref-txn/v2/")
            );
        }
        let continuation = format!(
            "{form}&before_decision={}&expected_head={}",
            text(&first.body, "next_before_decision"),
            token(&first),
        );
        let second = post(&server.client, "ref-history", 'a', &continuation, false);
        status(&second, 200);
        assert_eq!(token(&second), token(&first));
        let rows = entries(&second);
        assert_eq!(rows.len(), 1);
        assert_eq!(tip(&rows[0], "old"), None);
        assert_eq!(tip(&rows[0], "new"), Some(base.to_string()));
        assert!(
            second
                .body
                .contains("\"next_before_decision\":null,\"history_complete\":true")
        );
        let missing = post(
            &server.client,
            "ref-history",
            'a',
            "ref=refs/heads/never",
            false,
        );
        status(&missing, 200);
        assert!(entries(&missing).is_empty());
        for token in ['b', 'c', 'd'] {
            status(
                &post(&server.client, "ref-history", token, &form, false),
                403,
            );
        }
        for limit in ["max_history_edges", "max_decisions", "max_ref_state_bytes"] {
            let reply = post(
                &server.client,
                "ref-history",
                'a',
                &format!("{form}&{limit}=1"),
                false,
            );
            status(&reply, 413);
            assert!(reply.body.contains("ref_history_limit_exceeded"));
            assert!(!reply.body.contains("reference_history_page"));
        }
        let keyed = exchange(
            &server.client,
            &request(
                &server.client,
                "/api/v1/source/ref-history",
                'a',
                &format!(
                    "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nIdempotency-Key: forbidden-read-key\r\n",
                    form.len()
                ),
                form.as_bytes(),
            ),
            true,
        );
        status(&keyed, 400);
        let wrong_format = match format {
            GitHashAlgorithm::Sha1 => "sha256",
            GitHashAlgorithm::Sha256 => "sha1",
        };
        status(
            &post(
                &server.client,
                "ref-history",
                'a',
                &format!("ref=refs/heads/main&object_format={wrong_format}"),
                false,
            ),
            400,
        );
        let _ = server.finish();

        let node = reopen(&config);
        assert_eq!(
            generation(&node),
            before,
            "history reads must not publish decisions"
        );
        branch(
            &node,
            b"refs/heads/later",
            None,
            Some(base),
            "history-move-authority",
        );
        let moved = generation(&node);
        let server = Server::start(node, &path, 2, true, false);
        let stale = post(&server.client, "ref-history", 'a', &continuation, false);
        status(&stale, 409);
        assert!(stale.body.contains("source_snapshot_moved"));
        assert!(!stale.body.contains("reference_history_page"));
        status(&post(&server.client, "ref-history", 'a', &form, false), 200);
        let _ = server.finish();
        let node = reopen(&config);
        assert_eq!(generation(&node), moved);
        node.shutdown().unwrap();
    }
}

#[test]
fn http_reference_history_keeps_the_source_service_switch() {
    let root = Scratch::new();
    let (node, _) = fixture(&root, GitHashAlgorithm::Sha1);
    let path = root.0.join("credentials");
    grants(&node, &path);
    let server = Server::start(node, &path, 1, false, false);
    status(
        &post(
            &server.client,
            "ref-history",
            'a',
            "ref=refs/heads/main",
            false,
        ),
        403,
    );
    let _ = server.finish();
}

#[test]
fn http_current_hidden_policy_conceals_deleted_history_like_a_never_existing_name() {
    use fgit_authority::AuthorityLimits;
    use fgit_authority_fsqlite::FsqliteAuthorityStore;
    use fgit_runtime::{BudgetClass, RuntimeProfile};
    use fgit_types::{RootLayoutVersion, TxId};
    use fsqlite_types::cx::Cx as FsqliteCx;
    use std::time::Duration;

    let root = Scratch::new();
    let config = root
        .config(GitHashAlgorithm::Sha256)
        .with_root_layout(RootLayoutVersion::LegacyWholeBody);
    let (node, tip) = fixture_with_config(&root, GitHashAlgorithm::Sha256, config.clone());
    let name = b"refs/heads/private";
    branch(&node, name, None, Some(tip), "hidden-create");
    branch(&node, name, Some(tip), None, "hidden-delete");
    let selected = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .unwrap();
    let key = selected.authenticated().receipt().key().clone();
    let instance = selected.authenticated().verified_against();
    let tenant = node.tenant_id();
    let authority_path = node.storage_root().join("authority.fsqlite");
    let credentials_path = root.0.join("credentials");
    grants(&node, &credentials_path);
    node.shutdown().unwrap();

    // Install real canonical hidden policy through its existing native CAS.
    // No transport-local visibility map can create this test's refusal.
    let policy = fgit_codec::HiddenRefPolicyBody {
        rules: vec![name.to_vec()],
    };
    let tx = TxId::from_digest(
        fgit_types::DigestAlgorithmId::try_new(2).unwrap(),
        fgit_types::CANONICAL_CODEC_VERSION,
        fgit_types::DigestBytes::try_new(&[0x87; 32]).unwrap(),
    );
    let runtime = RuntimeProfile::production(1).build().unwrap();
    {
        let cx = FsqliteCx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let mut store = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                authority_path
                    .into_os_string()
                    .into_string()
                    .expect("UTF-8 authority path"),
                instance,
                AuthorityLimits::default(),
            ))
            .unwrap();
        runtime
            .block_on(
                fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                    &store,
                    &cx,
                    &key,
                    tenant,
                    Some(&policy),
                    tx,
                ),
            )
            .unwrap();
        runtime.block_on(store.close(&cx)).unwrap();
    }
    assert!(runtime.join_root(Duration::from_secs(5)));

    let node = reopen(&config);
    let before = generation(&node);
    let server = Server::start(node, &credentials_path, 3, true, false);
    let hidden = post(
        &server.client,
        "ref-history",
        'a',
        "ref=refs/heads/private",
        false,
    );
    let missing = post(
        &server.client,
        "ref-history",
        'a',
        "ref=refs/heads/never",
        false,
    );
    status(&hidden, 200);
    status(&missing, 200);
    assert!(entries(&hidden).is_empty());
    assert!(entries(&missing).is_empty());
    let mut hidden_fields = fgit_schema::json::parse(hidden.body.as_bytes())
        .unwrap()
        .object()
        .unwrap()
        .clone();
    let mut missing_fields = fgit_schema::json::parse(missing.body.as_bytes())
        .unwrap()
        .object()
        .unwrap()
        .clone();
    hidden_fields.remove("reference_hex");
    missing_fields.remove("reference_hex");
    assert_eq!(
        hidden_fields, missing_fields,
        "only the caller's own name may differ"
    );
    let visible = post(
        &server.client,
        "ref-history",
        'a',
        "ref=refs/heads/main",
        false,
    );
    status(&visible, 200);
    assert!(!entries(&visible).is_empty());
    let _ = server.finish();
    let node = reopen(&config);
    assert_eq!(generation(&node), before);
    node.shutdown().unwrap();
}
