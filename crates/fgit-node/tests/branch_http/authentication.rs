//! Real HTTP credentials, native branch publication, and historical recovery.

use super::*;
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_forge::ExpectedVersion;
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection, compile_ref_policy};
use fgit_node::LoopbackReceiveSession;
use fgit_types::{DecisionOutcome, RefusalCode};

fn install_authentication_policy(node: &OneNode, minimum: &str, key: &[u8]) {
    let request = node.request_context();
    let selected = node
        .runtime()
        .block_on(node.read_review_protection_in(&request))
        .unwrap();
    let snapshot = compile_ref_policy(&format!(
        "policy authentication {{ rule required {{ when actor.authentication >= {minimum} then allow }} default deny \"stronger authentication required\" }}"
    ))
    .unwrap();
    let command = ProtectionCommand {
        expected_version: selected
            .version()
            .map_or(ExpectedVersion::NewStream, ExpectedVersion::Exactly),
        expected_epoch: selected.policy_epoch,
        protection: ReviewProtection {
            administrators: vec![OWNER],
            branches: Vec::new(),
            ref_policy: Some(snapshot),
        },
    };
    let result = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &request,
            &LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(key.to_vec()).unwrap(),
            ),
            &command,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        result.1.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

fn publication_record(node: &OneNode, reply: &Reply) -> fgit_codec::RepositoryCommitRecord {
    let history = node
        .runtime()
        .block_on(node.snapshot_history_in(&node.request_context()))
        .unwrap();
    let tx = text(&reply.body, "tx_id");
    let records = history
        .iter()
        .flat_map(|batch| &batch.batch.committed_rcrs)
        .filter(|record| record.tx_id.to_string() == tx)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 1);
    records.into_iter().next().unwrap()
}

#[test]
fn http_authentication_policy_survives_reopen_and_cannot_reinterpret_a_terminal_retry() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, tip) = fixture(&root, format);
        install_authentication_policy(&node, "single_factor", b"require-http-token");

        // Supplying the same principal through the trusted embedding API does
        // not manufacture evidence that a credential authenticated this call.
        let operator = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"operator-authentication-refusal".to_vec()).unwrap(),
        );
        let denied = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &operator,
                &[RefCommand {
                    name: RefName::try_new(b"refs/heads/operator-denied").unwrap(),
                    expected_old: ExpectedOld::Absent,
                    proposed_new: ProposedNew::Update(tip),
                    force: false,
                }],
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            denied.commands[0].terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ));

        let credentials = root.0.join("credentials");
        let header = grants(&node, &credentials);
        let form = create(format, "refs/heads/http-authenticated", tip);
        let server = BranchServer::start(node, &credentials, 3);
        let committed = change(&server.client, "create", "http-authenticated", &form, false);
        accepted(&committed);

        // Reloading the credentials file revokes the old secret, while a new
        // secret for the same principal still retrieves its original result.
        replace(&credentials, &(header + &row('f', OWNER, "receive")));
        let revoked = change(&server.client, "create", "http-authenticated", &form, false);
        status(&revoked, 401);
        let rotated_retry = exchange(
            &server.client,
            &wire(
                &server.client,
                "create",
                'f',
                "http-authenticated",
                &form,
                true,
            ),
            true,
        );
        assert_eq!(rotated_retry, committed);
        assert_eq!(server.finish().accepted_sessions(), 3);

        // Reopening must validate the original authenticated input evidence,
        // independently of the fact that this reader is an operator call.
        let reopened = reopen(&config);
        let original_record = publication_record(&reopened, &committed);
        let view = reopened
            .runtime()
            .block_on(reopened.materialize_admission())
            .unwrap();
        assert_eq!(
            view.snapshot()
                .refs
                .get(&RefName::try_new(b"refs/heads/http-authenticated").unwrap()),
            Some(&tip)
        );
        assert!(
            !view
                .snapshot()
                .refs
                .contains_key(&RefName::try_new(b"refs/heads/operator-denied").unwrap())
        );
        drop(view);
        install_authentication_policy(&reopened, "multi_factor", b"now-require-mfa");

        let server = BranchServer::start(reopened, &credentials, 2);
        let retry = exchange(
            &server.client,
            &wire(
                &server.client,
                "create",
                'f',
                "http-authenticated",
                &form,
                true,
            ),
            true,
        );
        assert_eq!(
            retry, committed,
            "a later policy cannot rewrite the original terminal result"
        );
        let fresh = exchange(
            &server.client,
            &wire(
                &server.client,
                "create",
                'f',
                "http-token-is-not-mfa",
                &create(format, "refs/heads/http-mfa-denied", tip),
                false,
            ),
            true,
        );
        refused(&fresh);
        assert_eq!(server.finish().accepted_sessions(), 2);

        let reopened = reopen(&config);
        assert_eq!(
            publication_record(&reopened, &committed),
            original_record,
            "the original RCR, principal snapshot, and policy roots survive rotation and retry"
        );
        let recovered = reopened
            .runtime()
            .block_on(reopened.recover_transaction_in(
                &reopened.request_context(),
                &LoopbackReceiveSession::authenticated(
                    OWNER,
                    IdempotencyKey::new(b"http-authenticated".to_vec()).unwrap(),
                ),
            ))
            .unwrap();
        assert!(matches!(
            recovered.terminal().unwrap().outcome,
            DecisionOutcome::Committed { .. }
        ));
        let view = reopened
            .runtime()
            .block_on(reopened.materialize_admission())
            .unwrap();
        assert!(
            !view
                .snapshot()
                .refs
                .contains_key(&RefName::try_new(b"refs/heads/http-mfa-denied").unwrap())
        );
        drop(view);
        reopened.shutdown().unwrap();
    }
}

fn install_raw_policy(node: &OneNode, source: &str, key: &[u8]) -> Vec<u8> {
    let request = node.request_context();
    let selected = node
        .runtime()
        .block_on(node.read_review_protection_in(&request))
        .unwrap();
    let snapshot = compile_ref_policy(source).unwrap();
    let frame = snapshot.encode().unwrap();
    let command = ProtectionCommand {
        expected_version: selected
            .version()
            .map_or(ExpectedVersion::NewStream, ExpectedVersion::Exactly),
        expected_epoch: selected.policy_epoch,
        protection: ReviewProtection {
            administrators: vec![OWNER],
            branches: Vec::new(),
            ref_policy: Some(snapshot),
        },
    };
    let result = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &request,
            &LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(key.to_vec()).unwrap(),
            ),
            &command,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        result.1.outcome,
        DecisionOutcome::Committed { .. }
    ));
    frame
}

#[test]
fn http_mfa_and_time_window_policy_enforce_twins_and_bind_rcr_snapshot() {
    use fgit_admission::evidence::{AdmissionAuthentication, PolicyDecisionRecord};
    use fgit_crypto::{DsseEd25519SigningKey, sha256_digest};
    use fgit_forge::event::protection::decode_ref_policy;
    use fgit_node::smart_http::server::{HTTP_MFA_PROOF_HEADER, sign_http_mfa_proof};

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, tip) = fixture(&root, format);
        let tenant = fgit_types::TenantId::from_bytes([0x31; 16]);
        let repo = fgit_types::RepositoryId::from_bytes([0x32; 16]);
        let incarnation = node.repository_incarnation_id();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let signing_key = DsseEd25519SigningKey::from_seed([0x5a; 32]);
        let verifying_hex = hex(signing_key.verifying_key().as_bytes());
        let token_b_digest = sha256_digest("b".repeat(64).as_bytes());
        let token_m_digest = sha256_digest("c".repeat(64).as_bytes());

        let credentials = root.0.join("credentials-v3");
        let v3_table = format!(
            "frankengit-http-credentials-v3 {tenant} {repo} {incarnation}\n\
             {} {OWNER} receive all token\n\
             {} {OWNER} receive all mfa:{verifying_hex}\n",
            hex(&token_b_digest),
            hex(&token_m_digest),
        );
        replace(&credentials, &v3_table);

        // 1. Closed time-window refuses even a valid MFA-authenticated request.
        let closed_source = format!(
            "policy closed_win {{ aggregate unix-seconds rule r {{ when actor.authentication >= multi_factor and aggregate.unix-seconds >= {} and aggregate.unix-seconds < {} then allow }} default deny \"window closed\" }}",
            now - 7200,
            now - 3600
        );
        let closed_snapshot = decode_ref_policy(&install_raw_policy(
            &node,
            &closed_source,
            b"install-closed-window",
        ))
        .unwrap();

        let live_proof = sign_http_mfa_proof(
            &signing_key,
            tenant,
            repo,
            incarnation,
            OWNER,
            &token_m_digest,
            now.saturating_sub(10),
            now.saturating_add(180),
        )
        .unwrap();

        let form_closed = create(format, "refs/heads/closed-denied", tip);
        let server = BranchServer::start(node, &credentials, 1);
        let closed_req = request(
            &server.client,
            "/api/v1/source/branches/create",
            'c',
            &format!(
                "Content-Type: application/x-www-form-urlencoded\r\nIdempotency-Key: closed-mfa\r\n{HTTP_MFA_PROOF_HEADER}: {live_proof}\r\nContent-Length: {}\r\n",
                form_closed.len()
            ),
            form_closed.as_bytes(),
        );
        refused(&exchange(&server.client, &closed_req, true));
        assert_eq!(server.finish().accepted_sessions(), 1);

        // 2. Live time-window + MFA refuses token-only and admits live MFA twin.
        let reopened = reopen(&config);
        let open_source = format!(
            "policy open_win {{ aggregate unix-seconds rule r {{ when actor.authentication >= multi_factor and aggregate.unix-seconds >= {} and aggregate.unix-seconds < {} then allow }} default deny \"mfa and window\" }}",
            now - 3600,
            now + 3600
        );
        let open_snapshot = decode_ref_policy(&install_raw_policy(
            &reopened,
            &open_source,
            b"install-open-window",
        ))
        .unwrap();
        let server = BranchServer::start(reopened, &credentials, 3);

        // Token-only row refused (409 ProtectedRefTransitionDenied).
        let form_tok = create(format, "refs/heads/token-only-denied", tip);
        refused(&change(
            &server.client,
            "create",
            "token-only-live",
            &form_tok,
            false,
        ));

        // Forged MFA proof refused at HTTP authentication boundary (401).
        let bad_proof = format!("{}:{}:{}", now - 10, now + 180, "00".repeat(64));
        let forged_req = request(
            &server.client,
            "/api/v1/source/branches/create",
            'c',
            &format!(
                "Content-Type: application/x-www-form-urlencoded\r\nIdempotency-Key: forged-mfa\r\n{HTTP_MFA_PROOF_HEADER}: {bad_proof}\r\nContent-Length: {}\r\n",
                form_tok.len()
            ),
            form_tok.as_bytes(),
        );
        status(&exchange(&server.client, &forged_req, true), 401);

        // Live MFA twin admitted (200 committed).
        let form_ok = create(format, "refs/heads/mfa-window-admitted", tip);
        let ok_req = request(
            &server.client,
            "/api/v1/source/branches/create",
            'c',
            &format!(
                "Content-Type: application/x-www-form-urlencoded\r\nIdempotency-Key: live-mfa-ok\r\n{HTTP_MFA_PROOF_HEADER}: {live_proof}\r\nContent-Length: {}\r\n",
                form_ok.len()
            ),
            form_ok.as_bytes(),
        );
        let committed = exchange(&server.client, &ok_req, true);
        accepted(&committed);
        assert_eq!(server.finish().accepted_sessions(), 3);

        // 3. Reopen, install a DIFFERENT policy, and verify RCR policy recovery + snapshot replay!
        let reopened = reopen(&config);
        let _later = install_raw_policy(
            &reopened,
            "policy later_deny { default deny \"later\" }",
            b"install-later-deny",
        );
        let session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"live-mfa-ok".to_vec()).unwrap(),
        );
        let req_ctx = reopened.request_context();
        let report = reopened
            .runtime()
            .block_on(reopened.recover_transaction_in(&req_ctx, &session))
            .unwrap();
        let principal = reopened
            .runtime()
            .block_on(reopened.recover_transaction_principal_in(&req_ctx, &session, &report))
            .unwrap()
            .unwrap();
        assert_eq!(
            principal.authentication(),
            Some(AdmissionAuthentication::HttpMultiFactor)
        );
        let (_, policy_record) = reopened
            .runtime()
            .block_on(reopened.recover_transaction_policy_decision_in(&req_ctx, &session, &report))
            .unwrap()
            .unwrap();
        assert!(matches!(
            policy_record,
            PolicyDecisionRecord::TimedAuthenticationActivated(_)
        ));
        assert_eq!(
            policy_record.activated_snapshot_id(),
            Some(open_snapshot.id())
        );
        let recorded_ts = policy_record.evaluated_at().unwrap().seconds();
        assert!(recorded_ts >= now - 600 && recorded_ts <= now + 600);
        assert!(
            policy_record
                .verify_replay_against_snapshot(&open_snapshot)
                .is_ok()
        );
        assert_eq!(
            policy_record.verify_replay_against_snapshot(&closed_snapshot),
            Err(RefusalCode::EvidenceInvalid)
        );
        reopened.shutdown().unwrap();
    }
}
