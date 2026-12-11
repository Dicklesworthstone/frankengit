#![forbid(unsafe_code)]
//! Native TCP policy administration against the real persisted authority store.

#[path = "pull_request_http/support.rs"]
mod support;

use fgit_authority::IdempotencyKey;
use fgit_forge::ExpectedVersion;
use fgit_forge::event::protection::{ProtectedBranch, ProtectionCommand, ReviewProtection};
use fgit_node::{LoopbackReceiveSession, OneNode};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, PrincipalId, RefName};
use support::*;

const PATH: &str = "/api/v1/protection";

fn assert_committed(reply: &Reply) {
    status(reply, 200);
    assert!(
        reply
            .body
            .contains("\"type\":\"review_protection_publication\""),
        "{}",
        reply.body
    );
    assert!(
        reply.body.contains("\"outcome\":\"committed\""),
        "{}",
        reply.body
    );
}

fn init(root: &Scratch, format: GitHashAlgorithm, enabled: bool) -> OneNode {
    let mut config = root.config(format);
    if enabled {
        config = config.with_http_protection_admin();
    }
    let (mut node, _) = OneNode::init(config).unwrap();
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.bring_into_service(head.receipt().generation())
        .unwrap();
    node
}

fn install(node: &OneNode) -> u64 {
    let request = node.request_context();
    let before = node
        .runtime()
        .block_on(node.read_review_protection_in(&request))
        .unwrap();
    let command = ProtectionCommand {
        expected_version: ExpectedVersion::NewStream,
        expected_epoch: before.policy_epoch,
        protection: ReviewProtection {
            ref_policy: None,
            administrators: vec![OWNER],
            branches: vec![ProtectedBranch {
                path_reviews: Vec::new(),
                require_merge_queue: false,
                required_approvals: 1,
                required_checks: Vec::new(),
                required_candidate_checks: Vec::new(),
                name: RefName::try_new(b"refs/heads/main").unwrap(),
                reviewers: vec![FOREIGN],
                allowed_merge_methods: Default::default(),
                approval_survival: Default::default(),
                require_authenticated_reviewers: false,
            }],
        },
    };
    let session = LoopbackReceiveSession::authenticated(
        OWNER,
        IdempotencyKey::new(b"local-policy-bootstrap".to_vec()).unwrap(),
    );
    let result = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &request,
            &session,
            &command,
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        result.1.outcome,
        DecisionOutcome::Committed { .. }
    ));
    before.policy_epoch.next().unwrap().get()
}

fn policy_form(version: u64, epoch: u64, administrator: PrincipalId, clear: bool) -> String {
    let policy = if clear {
        "clear=true".into()
    } else {
        let reference: String = b"refs/heads/main"
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("required_reviewer={reference}:{FOREIGN}")
    };
    format!(
        "expected_version={version}&expected_epoch={epoch}&administrator={administrator}&{policy}"
    )
}

fn post_policy(endpoint: &Endpoint, token: char, key: Option<&str>, body: &str) -> Reply {
    let key = key.map_or(String::new(), |key| format!("Idempotency-Key: {key}\r\n"));
    let headers = format!(
        "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{key}",
        body.len()
    );
    exchange(
        endpoint,
        &request(endpoint, "POST", PATH, token, &headers, body.as_bytes()),
        true,
    )
}

#[test]
fn path_only_rules_are_authorized_preserved_on_retry_and_retained_after_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let node = init(&root, format, true);
        let epoch = install(&node);
        let credentials = root.0.join("credentials");
        replace(
            &credentials,
            &(header(&node)
                + &row('a', OWNER, "protection-read,protection-write")
                + &row('b', FOREIGN, "protection-write")),
        );
        let server = Server::start(node, &credentials, 4, false, false);
        let reference: String = b"refs/heads/main"
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let body = format!(
            "expected_version=1&expected_epoch={epoch}&administrator={OWNER}&required_path_review={reference}:subtree:7372632fff:1:{FOREIGN}"
        );
        status(
            &post_policy(&server.client, 'b', Some("foreign-path-policy"), &body),
            409,
        );
        let installed = post_policy(&server.client, 'a', Some("http-path-policy"), &body);
        assert_committed(&installed);
        let shown = get(&server.client, PATH, 'a');
        status(&shown, 200);
        assert!(shown.body.contains("\"required_reviewers\":[]"));
        assert!(shown.body.contains("\"path_hex\":\"7372632fff\""));
        assert!(shown.body.contains("\"scope\":\"subtree\""));
        let retry = post_policy(&server.client, 'a', Some("http-path-policy"), &body);
        assert_eq!(retry.body, installed.body);
        assert_eq!(server.finish().accepted_sessions(), 4);
        let mut reopened = reopen(&root.config(format).with_http_protection_admin());
        let selected = reopened
            .runtime()
            .block_on(reopened.read_review_protection_in(&reopened.request_context()))
            .unwrap();
        let branch = &selected.protection().unwrap().branches[0];
        assert!(branch.reviewers.is_empty());
        assert_eq!(branch.required_approvals, 0);
        assert_eq!(branch.path_reviews[0].path, b"src/\xff");
        assert_eq!(branch.path_reviews[0].reviewers, vec![FOREIGN]);
        reopened.shutdown().unwrap();
    }
}

#[test]
fn activated_ref_policy_is_admin_authorized_over_http_and_retained_after_restart() {
    for (source, profile) in [
        ("policy release_tags { rule keep { when ref.name matches \"refs/tags/**\" and ref.update == delete then deny \"retained tag\" } default allow }".to_owned(), "reference_facts_v1"),
        (format!("policy release_authors {{ rule release {{ when actor.id == \"{OWNER}\" then allow }} default deny \"release principal required\" }}"), "reference_actor_id_v1"),
    ] {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let node = init(&root, format, true);
        let epoch = install(&node);
        let snapshot = fgit_forge::event::protection::compile_ref_policy(&source).unwrap();
        let credentials = root.0.join("credentials");
        replace(
            &credentials,
            &(header(&node)
                + &row('a', OWNER, "protection-read,protection-write")
                + &row('b', FOREIGN, "protection-write")),
        );
        let server = Server::start(node, &credentials, 4, false, false);
        let body = format!(
            "expected_version=1&expected_epoch={epoch}&administrator={OWNER}&ref_policy_source={}",
            encode(source.as_bytes())
        );
        let denied = post_policy(&server.client, 'b', Some("foreign-dsl"), &body);
        status(&denied, 409);
        let installed = post_policy(&server.client, 'a', Some("http-dsl"), &body);
        assert_committed(&installed);
        let shown = get(&server.client, PATH, 'a');
        status(&shown, 200);
        assert!(shown.body.contains("\"enabled\":true"));
        assert!(shown.body.contains(&format!("\"profile\":\"{profile}\"")));
        assert!(shown.body.contains(&snapshot.id().to_string()));
        let frame = snapshot
            .encode()
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(shown.body.contains(&frame));
        let retry = post_policy(&server.client, 'a', Some("http-dsl"), &body);
        assert_eq!(retry.body, installed.body);
        assert_eq!(server.finish().accepted_sessions(), 4);
        let mut reopened = reopen(&root.config(format).with_http_protection_admin());
        let selected = reopened
            .runtime()
            .block_on(reopened.read_review_protection_in(&reopened.request_context()))
            .unwrap();
        assert_eq!(
            selected.protection().unwrap().ref_policy.as_ref(),
            Some(&snapshot)
        );
        reopened.shutdown().unwrap();
    }
    }
}

#[test]
fn remote_scope_never_bootstraps_canonical_policy_ownership() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let node = init(&root, format, true);
        let credentials = root.0.join("credentials");
        replace(
            &credentials,
            &(header(&node) + &row('a', OWNER, "protection-read,protection-write")),
        );
        let server = Server::start(node, &credentials, 4, false, false);
        let absent = get(&server.client, PATH, 'a');
        status(&absent, 200);
        assert!(absent.body.contains("\"installed\":false"));
        let bootstrap = post_policy(
            &server.client,
            'a',
            Some("remote-bootstrap"),
            &policy_form(0, 1, OWNER, false),
        );
        status(&bootstrap, 403);
        assert!(bootstrap.body.contains("local_bootstrap_required"));
        let invented = post_policy(
            &server.client,
            'a',
            Some("invented-predecessor"),
            &policy_form(1, 1, OWNER, false),
        );
        status(&invented, 409);
        let still_absent = get(&server.client, PATH, 'a');
        status(&still_absent, 200);
        assert!(still_absent.body.contains("\"installed\":false"));
        assert_eq!(server.finish().accepted_sessions(), 4);
    }
}

#[test]
fn administration_scope_and_deployment_ceiling_are_independent() {
    let root = Scratch::new();
    let node = init(&root, GitHashAlgorithm::Sha1, false);
    let epoch = install(&node);
    let credentials = root.0.join("credentials");
    replace(
        &credentials,
        &(header(&node) + &row('a', OWNER, "protection-read,protection-write")),
    );
    let server = Server::start(node, &credentials, 2, true, true);
    status(&get(&server.client, PATH, 'a'), 403);
    status(
        &post_policy(
            &server.client,
            'a',
            Some("disabled-service"),
            &policy_form(1, epoch, OWNER, true),
        ),
        403,
    );
    assert_eq!(server.finish().accepted_sessions(), 2);
}

#[test]
fn canonical_admin_rotation_retries_revocation_and_restart_work_over_real_http() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format).with_http_protection_admin();
        let node = init(&root, format, true);
        let epoch = install(&node);
        let credentials = root.0.join("credentials");
        let header = header(&node);
        replace(
            &credentials,
            &(header.clone()
                + &row('a', OWNER, "protection-read")
                + &row('b', OWNER, "protection-write")
                + &row('c', FOREIGN, "protection-write")
                + &row(
                    'd',
                    FOREIGN,
                    "read,receive,issues-read,issues-write,pulls-read,pulls-write,reviews-read,reviews-write,merges-write",
                )
                + &row('e', OWNER, "outcomes-read")),
        );
        let server = Server::start(node, &credentials, 21, true, true);
        let client = &server.client;
        let initial = get(client, PATH, 'a');
        status(&initial, 200);
        let head = initial
            .body
            .split("\"source_head\":\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let pinned = get(client, &format!("{PATH}?expected_head={head}"), 'a');
        status(&pinned, 200);
        assert_eq!(
            pinned.body, initial.body,
            "the returned head token round-trips"
        );
        status(&get(client, PATH, 'b'), 403); // write is not read
        let rotation = policy_form(1, epoch, FOREIGN, false);
        status(
            &post_policy(client, 'a', Some("reader-write"), &rotation),
            403,
        );
        status(&get(client, PATH, 'd'), 403);
        status(
            &post_policy(client, 'd', Some("code-admin"), &rotation),
            403,
        );
        status(
            &post_policy(client, 'c', Some("self-authorize"), &rotation),
            409,
        );
        status(&post_policy(client, 'b', None, &rotation), 400);
        status(
            &post_policy(
                client,
                'b',
                Some("wrong-epoch"),
                &policy_form(1, epoch + 1, FOREIGN, false),
            ),
            409,
        );
        status(
            &post_policy(
                client,
                'b',
                Some("wrong-version"),
                &policy_form(2, epoch, FOREIGN, false),
            ),
            409,
        );
        let first = post_policy(client, 'b', Some("rotate-admin"), &rotation);
        assert_committed(&first);
        let retry = post_policy(client, 'b', Some("rotate-admin"), &rotation);
        assert_eq!(
            retry.body, first.body,
            "a historical retry survives removal of its administrator"
        );
        status(
            &post_policy(
                client,
                'b',
                Some("rotate-admin"),
                &policy_form(1, epoch, FOREIGN, true),
            ),
            409,
        );
        status(
            &post_policy(
                client,
                'b',
                Some("removed-admin"),
                &policy_form(2, epoch + 1, OWNER, true),
            ),
            409,
        );
        let clear = post_policy(
            client,
            'c',
            Some("new-admin-clear"),
            &policy_form(2, epoch + 1, FOREIGN, true),
        );
        assert_committed(&clear);
        status(
            &get(client, &format!("{PATH}?expected_head={head}"), 'a'),
            409,
        );
        let current = get(client, PATH, 'a');
        status(&current, 200);
        assert!(current.body.contains("\"version\":\"3\""));
        assert!(current.body.contains("\"enabled\":false"));
        assert!(
            current
                .body
                .contains(&format!("\"administrators\":[\"{FOREIGN}\"]"))
        );
        replace(
            &credentials,
            &(header.clone()
                + &row('a', OWNER, "protection-read")
                + &row('c', FOREIGN, "protection-write")
                + &row('e', OWNER, "outcomes-read")
                + &row('f', OWNER, "protection-write")),
        );
        status(
            &post_policy(client, 'b', Some("rotate-admin"), &rotation),
            401,
        );
        let token_rotated = post_policy(client, 'f', Some("rotate-admin"), &rotation);
        assert_eq!(token_rotated.body, first.body);
        let recovered = exchange(
            client,
            &request(
                client,
                "POST",
                "/api/v1/outcomes",
                'e',
                "Idempotency-Key: rotate-admin\r\nContent-Length: 0\r\n",
                &[],
            ),
            true,
        );
        status(&recovered, 200);
        assert!(recovered.body.contains("committed"));
        let again = get(client, PATH, 'a');
        assert_eq!(
            again.body, current.body,
            "token changes and terminal retries never republish"
        );
        assert_eq!(server.finish().accepted_sessions(), 21);
        let reopened = reopen(&config);
        let server = Server::start(reopened, &credentials, 3, false, true);
        assert_eq!(get(&server.client, PATH, 'a').body, current.body);
        assert_eq!(
            post_policy(&server.client, 'f', Some("rotate-admin"), &rotation).body,
            first.body
        );
        assert_eq!(get(&server.client, PATH, 'a').body, current.body);
        assert_eq!(server.finish().accepted_sessions(), 3);
    }
}

#[test]
fn browser_credentials_cross_site_requests_and_chunked_forms_keep_existing_boundaries() {
    let root = Scratch::new();
    let node = init(&root, GitHashAlgorithm::Sha1, true);
    let epoch = install(&node);
    let credentials = root.0.join("credentials");
    replace(
        &credentials,
        &(header(&node) + &row('a', OWNER, "protection-read,protection-write")),
    );
    let server = Server::start(node, &credentials, 5, false, false);
    let client = &server.client;
    let before = get(client, PATH, 'a'); // 1
    let body = policy_form(1, epoch, OWNER, true);
    let headers = format!(
        "Origin: https://foreign.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nIdempotency-Key: cross-site\r\n",
        body.len()
    );
    status(
        &exchange(
            client,
            &request(client, "POST", PATH, 'a', &headers, body.as_bytes()),
            true,
        ),
        403,
    ); // 2
    let raw = String::from_utf8(request(client, "GET", PATH, 'a', "", &[]))
        .unwrap()
        .replace(
            &format!("Bearer {}", "a".repeat(64)),
            // A valid provisioned token in HTTP Basic must still be refused;
            // this checks the transport boundary, not an invalid password.
            "Basic dXNlcjphYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh",
        );
    status(&exchange(client, raw.as_bytes(), true), 401); // 3
    assert_eq!(get(client, PATH, 'a').body, before.body); // 4
    let wire = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
    let headers = "Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nIdempotency-Key: chunked-clear\r\n";
    assert_committed(&exchange(
        client,
        &request(client, "POST", PATH, 'a', headers, wire.as_bytes()),
        true,
    )); // 5
    assert_eq!(server.finish().accepted_sessions(), 5);
}

#[test]
fn merge_methods_and_approval_survival_round_trip_over_http_and_survive_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let node = init(&root, format, true);
        let epoch = install(&node);
        let credentials = root.0.join("credentials");
        replace(
            &credentials,
            &(header(&node) + &row('a', OWNER, "protection-read,protection-write")),
        );
        let reference: String = b"refs/heads/main"
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let server = Server::start(node, &credentials, 4, false, false);
        // Default bootstrap policy omits optional allowed_merge_methods / approval_survival.
        let initial = get(&server.client, PATH, 'a');
        status(&initial, 200);
        assert!(!initial.body.contains("allowed_merge_methods"));
        assert!(!initial.body.contains("approval_survival"));

        // Invalid: unchanged_diff without reviewers refuses (400).
        let bad = format!(
            "expected_version=1&expected_epoch={epoch}&administrator={OWNER}&allowed_merge_methods={reference}:squash&approval_survival={reference}:unchanged_diff"
        );
        status(
            &post_policy(&server.client, 'a', Some("bad-survival"), &bad),
            400,
        );

        // Valid: restrict to squash + fast_forward and enable unchanged_diff with reviewer.
        let body = format!(
            "expected_version=1&expected_epoch={epoch}&administrator={OWNER}&required_reviewer={reference}:{FOREIGN}&allowed_merge_methods={reference}:squash,fast_forward&approval_survival={reference}:unchanged_diff"
        );
        let installed = post_policy(&server.client, 'a', Some("http-merge-policy"), &body);
        assert_committed(&installed);
        let shown = get(&server.client, PATH, 'a');
        status(&shown, 200);
        assert!(
            shown
                .body
                .contains("\"allowed_merge_methods\":[\"squash\",\"fast_forward\"]")
        );
        assert!(
            shown
                .body
                .contains("\"approval_survival\":\"unchanged_diff\"")
        );
        assert_eq!(server.finish().accepted_sessions(), 4);

        // Restart node and confirm persisted policy still serves identical fields.
        let reopened =
            OneNode::open_existing(root.config(format).with_http_protection_admin()).unwrap();
        let mut reopened = reopened;
        let head = reopened
            .runtime()
            .block_on(reopened.authenticate_authority_head())
            .unwrap();
        reopened
            .bring_into_service(head.receipt().generation())
            .unwrap();
        let server2 = Server::start(reopened, &credentials, 1, false, false);
        let after_restart = get(&server2.client, PATH, 'a');
        status(&after_restart, 200);
        assert!(
            after_restart
                .body
                .contains("\"allowed_merge_methods\":[\"squash\",\"fast_forward\"]")
        );
        assert!(
            after_restart
                .body
                .contains("\"approval_survival\":\"unchanged_diff\"")
        );
        assert_eq!(server2.finish().accepted_sessions(), 1);
    }
}
