//! A push whose credential is withdrawn between its arrival and another check
//! at a newer head (frankengit-2i710). The real listener code answers a real
//! socket on this thread, so the rivals of this thread meet the push.

use super::{profile, *};
use crate::smart_http::overtaken_push::{
    Scratch, another_server, blob, new_tag, serving, state, with_effect,
};
use crate::tests::rival_publication::{Rival, meet, waiting};
use fgit_authority::IdempotencyKey;
use fgit_forge::event::principal_token::{PrincipalTokenAction, PrincipalTokenCommand};
use fgit_forge::{AggregateVersion, ExpectedVersion, PrincipalTokenNumber};
use fgit_types::{DecisionOutcome, GitHashAlgorithm};
use std::path::Path;

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];
const OWNER: PrincipalId = PrincipalId::from_bytes([0xe1; 16]);
const OURS: &str = "refs/tags/ours";
const WITHDRAWN: &str = "ERR push refused: this credential no longer has the permission it had when the push arrived; no ref decision was attempted";

fn served(config: &NodeConfig, credentials: CredentialSource) -> Profile {
    let node = serving(OneNode::open_existing(config.clone()).unwrap());
    let mut selected = profile();
    selected.route = node.git_daemon_repository_path().as_bytes().to_vec();
    node.shutdown().unwrap();
    selected.config = config.clone();
    selected.credentials = credentials;
    selected.services = RepositoryHttpServices::NONE.with(RepositoryHttpService::Receive, true);
    selected.maximum_response_bytes = 64 * 1024;
    selected.timeout = GitDaemonSessionTimeout::try_new(Duration::from_secs(60)).unwrap();
    selected.nodes = Arc::new(NodeLanes::new(config.clone(), 1, "overtaken push test"));
    selected
}

fn push(profile: &Profile, token: &str, key: &str, body: &[u8]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let head = format!(
        "POST {}/git-receive-pack HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\nIdempotency-Key: {key}\r\n\r\n",
        std::str::from_utf8(&profile.route).unwrap(),
        body.len()
    );
    std::thread::scope(|scope| {
        let client = scope.spawn(|| {
            let mut peer = TcpStream::connect(address).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            peer.write_all(head.as_bytes()).unwrap();
            peer.write_all(body).unwrap();
            let mut response = Vec::new();
            peer.read_to_end(&mut response).unwrap();
            String::from_utf8_lossy(&response).into_owned()
        });
        let (stream, _) = listener.accept().unwrap();
        serve_connection(
            stream,
            GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT),
            profile,
        );
        client.join().unwrap()
    })
}

fn accepted(answer: &str) {
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.contains("ok refs/tags/ours"), "{answer}");
}

fn withdrawn(answer: &str) {
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.contains(WITHDRAWN), "{answer}");
    assert!(!answer.contains("refs/tags/ours"), "{answer}");
}

/// What the store holds afterwards: the decisions, and whether our tag exists.
fn stored(config: &NodeConfig, format: GitHashAlgorithm) -> (u64, bool) {
    let node = serving(OneNode::open_existing(config.clone()).unwrap());
    let (decisions, tags) = state(&node);
    node.shutdown().unwrap();
    if let Some(oid) = tags.get(OURS) {
        assert_eq!(*oid, blob(format, b'o'));
    }
    (decisions, tags.contains_key(OURS))
}

fn token(number: u64) -> String {
    format!("fg_pat_{number:064x}")
}

async fn change_token(node: &OneNode, key: &str, command: PrincipalTokenCommand) {
    let (_, terminal) = node
        .admit_principal_token_durable_in(
            &node.request_context(),
            &LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
            ),
            &command,
            Default::default(),
        )
        .await
        .unwrap();
    assert!(
        matches!(terminal.outcome, DecisionOutcome::Committed { .. }),
        "{terminal:?}"
    );
}

/// The owner revokes a token. That decision itself is what overtakes the push.
fn revoke(number: u64) -> Rival {
    Box::new(move |node| {
        Box::pin(async move {
            change_token(
                node,
                "revoke",
                PrincipalTokenCommand {
                    number: PrincipalTokenNumber::try_new(number).unwrap(),
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(1).unwrap(),
                    ),
                    action: PrincipalTokenAction::Revoke {
                        reason: "left the project".to_owned(),
                    },
                },
            )
            .await;
        })
    })
}

#[test]
fn a_push_whose_token_was_revoked_while_it_was_checked_decides_nothing() {
    for format in FORMATS {
        // Token 1 pushes. The permitted twin revokes only token 2.
        for (number, permitted) in [(1, false), (2, true)] {
            let scratch = Scratch::new();
            let (node, _) = OneNode::init(scratch.config(format)).unwrap();
            let node = serving(node);
            for number in [1, 2] {
                node.runtime().block_on(change_token(
                    &node,
                    &format!("create-{number}"),
                    PrincipalTokenCommand {
                        number: PrincipalTokenNumber::try_new(number).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: PrincipalTokenAction::Create {
                            principal: PrincipalId::from_bytes([0xe2; 16]),
                            token_sha256: sha256_digest(token(number).as_bytes()),
                            scopes: vec!["read".to_owned(), "receive".to_owned()],
                            ref_scope_spec: "all".to_owned(),
                            expires_at: None,
                            label: format!("token-{number}"),
                        },
                    },
                ));
            }
            let config = scratch
                .config(format)
                .with_expected_repository_incarnation(node.repository_incarnation_id());
            node.shutdown().unwrap();
            let (before, _) = stored(&config, format);
            let profile = served(&config, CredentialSource::CanonicalOnly);

            meet(vec![revoke(number)]);
            let answer = push(&profile, &token(1), "ours", &new_tag(format, OURS, b'o'));
            assert_eq!(waiting(), 0, "{answer}");
            if permitted {
                accepted(&answer);
                assert_eq!(stored(&config, format), (before + 2, true));
            } else {
                withdrawn(&answer);
                assert_eq!(stored(&config, format), (before + 1, false));
                // The next push of that token is refused when it arrives.
                let late = push(&profile, &token(1), "late", &new_tag(format, OURS, b'o'));
                assert!(late.starts_with("HTTP/1.1 401 "), "{late}");
                assert_eq!(stored(&config, format), (before + 1, false));
            }
        }
    }
}

fn write_table(path: &Path, binding: Binding, tokens: &[char]) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut table = format!(
        "frankengit-http-credentials-v1 {} {} {}\n",
        binding.tenant, binding.repository, binding.incarnation,
    );
    for token in tokens {
        let digest: String = sha256_digest(token.to_string().repeat(64).as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        table.push_str(&format!("{digest} {OWNER} read,receive\n"));
    }
    let next = path.with_extension("next");
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&next)
        .unwrap()
        .write_all(table.as_bytes())
        .unwrap();
    std::fs::rename(next, path).unwrap();
}

#[test]
fn a_push_whose_row_left_the_credentials_file_decides_nothing() {
    for format in FORMATS {
        // Token a pushes. The permitted twin removes only token b.
        for (left, permitted) in [(['b'], false), (['a'], true)] {
            let scratch = Scratch::new();
            let (node, _) = OneNode::init(scratch.config(format)).unwrap();
            let node = serving(node);
            let binding = Binding {
                tenant: node.tenant_id(),
                repository: node.repository_id(),
                incarnation: node.repository_incarnation_id(),
            };
            let config = scratch
                .config(format)
                .with_expected_repository_incarnation(binding.incarnation);
            node.shutdown().unwrap();
            let path = scratch.0.join("http-credentials");
            write_table(&path, binding, &['a', 'b']);
            let profile = served(
                &config,
                CredentialSource::File {
                    path: path.clone(),
                    binding,
                },
            );

            meet(vec![with_effect(
                another_server(&config, "one", new_tag(format, "refs/tags/one", b'1')),
                move || write_table(&path, binding, &left),
            )]);
            let answer = push(
                &profile,
                &"a".repeat(64),
                "ours",
                &new_tag(format, OURS, b'o'),
            );
            assert_eq!(waiting(), 0, "{answer}");
            if permitted {
                accepted(&answer);
                assert_eq!(stored(&config, format), (2, true));
            } else {
                withdrawn(&answer);
                assert_eq!(stored(&config, format), (1, false));
            }
        }
    }
}
