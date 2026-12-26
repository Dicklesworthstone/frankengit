//! Pushes that another server on the same store overtakes (frankengit-2i710).
//!
//! The other server is a second node with its own database connection. Both run
//! the real pack intake, checks, seals, objects and head replacement; the test
//! only decides in which round the other one publishes.

use super::*;
use crate::smart_http::ReceiveIntake;
use crate::smart_http::ingress::BodyInput;
use crate::tests::rival_publication::{Rival, meet, waiting};
use crate::{
    DurableAsyncAdmissionProjection, FsqliteAuthorityStore, FsqliteCx, GitDaemonSessionDeadline,
    GitDaemonSessionTimeout, GitDaemonSessionWorkScaling, NodeConfig, ReceiveResponseWriter,
};
use fgit_admission::evidence::AdmissionAuthentication;
use fgit_admission::merge::native::protection::HiddenRefPolicyCommand;
use fgit_admission::policy_bridge::receive_session::admit;
use fgit_admission::{
    AdmissionContext, AdmissionLimits, AdmissionSnapshot, AsyncAdmissionProjection,
    CommitMaterialization, ProjectionFailure, RefusalMaterialization, ValidatedClosure,
};
use fgit_authority::{AuthenticatedHead, IdempotencyKey};
use fgit_chronicle::PublicationBasis;
use fgit_codec::HiddenRefPolicyBody;
use fgit_crypto::{GitObjectKind, git_object_id, sha1_digest, sha256_digest};
use fgit_forge::event::principal_token::{PrincipalTokenAction, PrincipalTokenCommand};
use fgit_forge::{ExpectedVersion, PrincipalTokenNumber};
use fgit_reference::intent::TransactionRequest;
use fgit_txn::TransactionFoldReport;
use fgit_types::{
    Digest, GitHashAlgorithm, PrincipalId, RepositoryId, TenantId, TxId, native::GitOid,
};
use fgit_wire::smart_http::{HttpLimits, parse_head};
use fgit_wire::{Packet, WireLimits, encode_packets};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{self, Cursor, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

const FORMATS: [GitHashAlgorithm; 2] = [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256];
const PRINCIPAL: PrincipalId = PrincipalId::from_bytes([0xd3; 16]);
const OURS: &str = "refs/tags/ours";
static NEXT: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// Complete checks of a pack by the rounds of this thread.
    pub(super) static FULL_CHECKS: Cell<usize> = const { Cell::new(0) };
}

pub(crate) struct Scratch(pub(crate) PathBuf);
impl Scratch {
    pub(crate) fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-overtaken-push-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    pub(crate) fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes([0xd1; 16]),
            RepositoryId::from_bytes([0xd2; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn serving(mut node: OneNode) -> OneNode {
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.bring_into_service(head.receipt().generation())
        .unwrap();
    node
}

fn fixture(format: GitHashAlgorithm) -> (OneNode, NodeConfig, Scratch) {
    let scratch = Scratch::new();
    let config = scratch.config(format);
    let (node, _) = OneNode::init(config.clone()).unwrap();
    (serving(node), config, scratch)
}

/// The blob whose content is one byte.
pub(crate) fn blob(format: GitHashAlgorithm, byte: u8) -> GitOid {
    git_object_id(format, GitObjectKind::Blob, &[byte])
}

/// A receive request: each command moves a tag between one-byte blobs, and the
/// pack carries the named ones. A request that only deletes has no pack.
pub(crate) fn request(
    format: GitHashAlgorithm,
    commands: &[(&str, Option<u8>, Option<u8>)],
    packed: &[u8],
) -> Vec<u8> {
    let zero = "0".repeat(format.digest_len() * 2);
    let text = |byte: Option<u8>| byte.map_or(zero.clone(), |byte| blob(format, byte).to_string());
    let mut packets = Vec::new();
    for (index, (name, old, new)) in commands.iter().enumerate() {
        let capabilities = if index == 0 {
            format!(
                "\0report-status delete-refs object-format={}",
                format.as_str()
            )
        } else {
            String::new()
        };
        packets.push(Packet::Data(
            format!("{} {} {name}{capabilities}", text(*old), text(*new)).into_bytes(),
        ));
    }
    packets.push(Packet::Flush);
    let mut body = encode_packets(&packets, &WireLimits::default()).unwrap();
    if commands.iter().all(|(_, _, new)| new.is_none()) {
        return body;
    }
    let mut pack = b"PACK\0\0\0\x02\0\0\0".to_vec();
    pack.push(u8::try_from(packed.len()).unwrap());
    for byte in packed {
        let sum = byte.checked_add(1).unwrap();
        // One stored DEFLATE block and its Adler-32.
        pack.extend_from_slice(&[
            0x31, 0x78, 0x01, 0x01, 1, 0, 0xfe, 0xff, *byte, 0, sum, 0, sum,
        ]);
    }
    let checksum = match format {
        GitHashAlgorithm::Sha1 => sha1_digest(&pack).to_vec(),
        GitHashAlgorithm::Sha256 => sha256_digest(&pack).to_vec(),
    };
    pack.extend_from_slice(&checksum);
    body.extend_from_slice(&pack);
    body
}

pub(crate) fn new_tag(format: GitHashAlgorithm, name: &str, byte: u8) -> Vec<u8> {
    request(format, &[(name, None, Some(byte))], &[byte])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Transport {
    Http,
    /// The path that SSH and raw Git share.
    Guarded,
}
const TRANSPORTS: [Transport; 2] = [Transport::Http, Transport::Guarded];

#[derive(Default)]
pub(crate) struct Reply(pub(crate) Vec<u8>);
impl Write for Reply {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl ReceiveResponseWriter for Reply {
    fn restart_deadline(&mut self, _: GitDaemonSessionDeadline) {}
}

#[derive(Debug)]
pub(crate) struct Answer {
    pub(crate) result: Result<AdmissionResult, NodeSmartHttpRefusal>,
    /// What the client reads after its request.
    pub(crate) text: String,
}

/// One client's push. `key` is its retry identity over HTTP; the other
/// transports derive theirs from the request.
pub(crate) fn push(
    node: &OneNode,
    transport: Transport,
    key: &str,
    body: &[u8],
    limits: AdmissionLimits,
    still_authorized: Option<StillAuthorized<'_>>,
) -> Answer {
    let route = node.git_daemon_repository_path().as_bytes().to_vec();
    let mut output = Reply::default();
    let result = match transport {
        Transport::Http => {
            let head = format!(
                "POST {}/git-receive-pack HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",
                String::from_utf8(route).unwrap(),
                body.len()
            );
            let request = parse_head(head.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            node.smart_http_receive_body_in(
                &request,
                &LoopbackReceiveSession::authenticated(
                    PRINCIPAL,
                    IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
                ),
                BodyInput::Reader(&mut Cursor::new(body)),
                HttpLimits::default(),
                limits,
                ReceiveIntake {
                    still_authorized,
                    ..ReceiveIntake::default()
                },
                &mut || true,
                &mut output,
            )
        }
        Transport::Guarded => node
            .serve_guarded_receive_session(
                &mut Cursor::new(body),
                &mut output,
                Some(PRINCIPAL),
                AdmissionAuthentication::OperatorAssertion,
                None,
                &GitDaemonSessionDeadline::new(
                    GitDaemonSessionTimeout::try_new(Duration::from_secs(60)).unwrap(),
                    GitDaemonSessionWorkScaling::FLAT,
                ),
                None,
                None,
                still_authorized,
                &WireLimits::default(),
                |_| Ok(route),
                |request, session, validated, staging, live| {
                    node.admit_guarded_receive(request, session, validated, staging, live)
                },
            )
            .map(|result| result.expect("a push has an outcome")),
    };
    Answer {
        result,
        text: String::from_utf8_lossy(&output.0).into_owned(),
    }
}

fn plain(node: &OneNode, transport: Transport, key: &str, body: &[u8]) -> Answer {
    push(node, transport, key, body, AdmissionLimits::default(), None)
}

pub(crate) fn codes(answer: &Answer) -> Vec<Option<RefusalCode>> {
    answer
        .result
        .as_ref()
        .unwrap_or_else(|_| panic!("no decision: {answer:?}"))
        .commands
        .iter()
        .map(|command| match command.terminal.outcome {
            DecisionOutcome::Refused { code, .. } => Some(code),
            _ => None,
        })
        .collect()
}

/// Another server on the same store accepts `body` completely.
fn publish_elsewhere(config: NodeConfig, key: String, body: Vec<u8>) {
    std::thread::spawn(move || {
        let node = serving(OneNode::open_existing(config).unwrap());
        let answer = plain(&node, Transport::Http, &key, &body);
        assert!(codes(&answer).iter().all(Option::is_none), "{answer:?}");
        node.shutdown().unwrap();
    })
    .join()
    .unwrap();
}

pub(crate) fn another_server(config: &NodeConfig, key: &str, body: Vec<u8>) -> Rival {
    let (config, key) = (config.clone(), key.to_owned());
    Box::new(move |_| Box::pin(async move { publish_elsewhere(config, key, body) }))
}

/// `rival`, and then something outside the repository.
pub(crate) fn with_effect(rival: Rival, effect: impl FnOnce() + 'static) -> Rival {
    Box::new(move |node| {
        Box::pin(async move {
            rival(node).await;
            effect();
        })
    })
}

/// The owner replaces the list of hidden refs. Every call moves the head.
pub(crate) fn hide(key: String, rule: String) -> Rival {
    Box::new(move |node| {
        Box::pin(async move {
            let expected_epoch = node
                .materialize_admission()
                .await
                .unwrap()
                .basis()
                .body()
                .policy_epoch;
            let (_, terminal) = node
                .admit_hidden_ref_policy_durable_in(
                    &node.request_context(),
                    &LoopbackReceiveSession::authenticated(
                        PRINCIPAL,
                        IdempotencyKey::new(key.into_bytes()).unwrap(),
                    ),
                    &HiddenRefPolicyCommand {
                        expected_epoch,
                        policy: Some(HiddenRefPolicyBody {
                            rules: vec![rule.into_bytes()],
                        }),
                    },
                    AdmissionLimits::default(),
                )
                .await
                .unwrap();
            assert!(matches!(
                terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));
        })
    })
}

/// The owner creates an access token: a new head with the same refs, objects
/// and policy.
fn new_token(number: u64) -> Rival {
    Box::new(move |node| {
        Box::pin(async move {
            let (_, terminal) = node
                .admit_principal_token_durable_in(
                    &node.request_context(),
                    &LoopbackReceiveSession::authenticated(
                        PRINCIPAL,
                        IdempotencyKey::new(format!("token-{number}").into_bytes()).unwrap(),
                    ),
                    &PrincipalTokenCommand {
                        number: PrincipalTokenNumber::try_new(number).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: PrincipalTokenAction::Create {
                            principal: PRINCIPAL,
                            token_sha256: sha256_digest(&number.to_be_bytes()),
                            scopes: vec!["read".to_owned()],
                            ref_scope_spec: "all".to_owned(),
                            expires_at: None,
                            label: format!("token-{number}"),
                        },
                    },
                    AdmissionLimits::default(),
                )
                .await
                .unwrap();
            assert!(matches!(
                terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));
        })
    })
}

/// The number of stored decisions, and every tag.
pub(crate) fn state(node: &OneNode) -> (u64, BTreeMap<String, GitOid>) {
    let selected = node
        .runtime()
        .block_on(node.materialize_admission())
        .unwrap();
    let decisions = selected
        .basis()
        .body()
        .latest_decision_sequence
        .map_or(0, |sequence| sequence.get());
    let tags = selected
        .snapshot()
        .refs
        .iter()
        .map(|(name, oid)| (String::from_utf8(name.as_bytes().to_vec()).unwrap(), *oid))
        .collect();
    (decisions, tags)
}

#[test]
fn a_push_that_another_server_overtook_is_checked_again_and_accepted() {
    for format in FORMATS {
        for transport in TRANSPORTS {
            let (node, config, _scratch) = fixture(format);
            let ours = new_tag(format, OURS, b'o');
            meet(vec![
                another_server(&config, "one", new_tag(format, "refs/tags/one", b'1')),
                another_server(&config, "two", new_tag(format, "refs/tags/two", b'2')),
            ]);
            let answer = plain(&node, transport, "ours", &ours);
            assert_eq!(waiting(), 0, "the third round decides");
            assert_eq!(codes(&answer), [None], "{answer:?}");
            assert!(answer.text.contains("ok refs/tags/ours"), "{answer:?}");
            let expected = [("one", b'1'), ("ours", b'o'), ("two", b'2')]
                .map(|(name, byte)| (format!("refs/tags/{name}"), blob(format, byte)));
            assert_eq!(state(&node), (3, BTreeMap::from(expected)));
            if transport == Transport::Http {
                // The same key finds that decision and adds none.
                let again = plain(&node, transport, "ours", &ours);
                assert_eq!(again.result.unwrap(), answer.result.unwrap());
                assert_eq!(state(&node).0, 3);
            }
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn a_push_whose_tag_another_server_took_is_refused_for_the_tag() {
    for format in FORMATS {
        for transport in TRANSPORTS {
            let (node, config, _scratch) = fixture(format);
            meet(vec![another_server(
                &config,
                "taken",
                new_tag(format, OURS, b't'),
            )]);
            let answer = plain(&node, transport, "ours", &new_tag(format, OURS, b'o'));
            assert_eq!(
                codes(&answer),
                [Some(RefusalCode::ExpectedOldRefMismatch)],
                "{answer:?}"
            );
            assert!(answer.text.contains("ng refs/tags/ours"), "{answer:?}");
            let (decisions, tags) = state(&node);
            assert_eq!(decisions, 2, "the other push and our one refusal");
            assert_eq!(tags[OURS], blob(format, b't'));
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn a_tag_hidden_in_between_is_treated_as_hidden() {
    for format in FORMATS {
        for transport in TRANSPORTS {
            let (node, _, _scratch) = fixture(format);
            let secret = new_tag(format, "refs/tags/secret", b's');
            meet(vec![hide("hide".into(), "refs/tags/secret".into())]);
            let raced = plain(&node, transport, "raced", &secret);
            assert_eq!(waiting(), 0);
            // Sent when the tag was already hidden: the same answer.
            let alone = plain(&node, transport, "alone", &secret);
            assert_eq!(raced.text, alone.text);
            assert!(!raced.text.contains("ok refs/tags/secret"), "{raced:?}");
            assert!(!raced.text.contains("Stale"), "{raced:?}");
            assert!(state(&node).1.is_empty());
            // A neighbour that the policy does not name is permitted.
            let open = plain(
                &node,
                transport,
                "open",
                &new_tag(format, "refs/tags/open", b's'),
            );
            assert_eq!(codes(&open), [None], "{open:?}");
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn a_push_overtaken_in_every_round_stores_nothing_and_can_be_sent_again() {
    let maximum = AdmissionLimits::default().max_cas_replans;
    for format in FORMATS {
        for transport in TRANSPORTS {
            let (node, _, _scratch) = fixture(format);
            meet(
                (0..maximum)
                    .map(|round| hide(format!("hide-{round}"), format!("refs/hidden/{round}")))
                    .collect(),
            );
            let ours = new_tag(format, OURS, b'o');
            let lost = plain(&node, transport, "ours", &ours);
            assert_eq!(waiting(), 0);
            let Err(NodeSmartHttpRefusal::ReceiveInterrupted(session)) = &lost.result else {
                panic!("every round was lost: {lost:?}");
            };
            assert!(nothing_decided(session));
            assert!(
                lost.text.contains(
                    "ERR this repository kept changing while the push was being checked; push again; no ref decision was attempted"
                ),
                "{lost:?}"
            );
            let rivals = u64::try_from(maximum).unwrap();
            assert_eq!(state(&node), (rivals, BTreeMap::new()));

            let sent_again = plain(&node, transport, "ours", &ours);
            assert_eq!(codes(&sent_again), [None], "{sent_again:?}");
            assert_eq!(
                sent_again.result.unwrap().session.tx_ids,
                session.session().unwrap().tx_ids
            );
            assert_eq!(state(&node).0, rivals + 1);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn a_credential_is_asked_again_only_before_another_check_and_must_still_permit() {
    for format in FORMATS {
        for transport in TRANSPORTS {
            for (answer, code) in [
                (Reauthorization::Unchanged, None),
                (
                    Reauthorization::Withdrawn,
                    Some("this credential no longer has the permission"),
                ),
                (
                    Reauthorization::Unavailable,
                    Some("this repository kept changing"),
                ),
            ] {
                let (node, config, _scratch) = fixture(format);
                let asked = Cell::new(0);
                let mut ask = || {
                    asked.set(asked.get() + 1);
                    answer
                };
                let quiet = push(
                    &node,
                    transport,
                    "quiet",
                    &new_tag(format, "refs/tags/quiet", b'q'),
                    AdmissionLimits::default(),
                    Some(&mut ask),
                );
                assert_eq!(codes(&quiet), [None], "{quiet:?}");
                assert_eq!(asked.get(), 0, "an ordinary push asks once, on arrival");

                meet(vec![another_server(
                    &config,
                    "one",
                    new_tag(format, "refs/tags/one", b'1'),
                )]);
                let ours = push(
                    &node,
                    transport,
                    "ours",
                    &new_tag(format, OURS, b'o'),
                    AdmissionLimits::default(),
                    Some(&mut ask),
                );
                assert_eq!(asked.get(), 1);
                let (decisions, tags) = state(&node);
                match code {
                    None => {
                        assert_eq!(codes(&ours), [None], "{ours:?}");
                        assert_eq!(decisions, 3);
                        assert_eq!(tags[OURS], blob(format, b'o'));
                    }
                    Some(reason) => {
                        assert!(ours.result.is_err(), "{ours:?}");
                        assert!(ours.text.contains(reason), "{ours:?}");
                        assert!(
                            ours.text.contains("no ref decision was attempted"),
                            "{ours:?}"
                        );
                        assert_eq!(decisions, 2, "nothing of ours is stored");
                        assert!(!tags.contains_key(OURS));
                    }
                }
                node.shutdown().unwrap();
            }
        }
    }
}

/// A head that changed neither a ref nor an object leaves the check of the pack
/// valid, and still may have withdrawn the credential.
#[test]
fn a_foreign_change_of_something_else_asks_the_credential_and_keeps_the_check() {
    for format in FORMATS {
        for transport in TRANSPORTS {
            for permitted in [true, false] {
                let (node, _, _scratch) = fixture(format);
                let asked = Cell::new(0);
                let mut ask = || {
                    asked.set(asked.get() + 1);
                    if permitted {
                        Reauthorization::Unchanged
                    } else {
                        Reauthorization::Withdrawn
                    }
                };
                FULL_CHECKS.set(0);
                meet(vec![new_token(1), new_token(2)]);
                let ours = push(
                    &node,
                    transport,
                    "ours",
                    &new_tag(format, OURS, b'o'),
                    AdmissionLimits::default(),
                    Some(&mut ask),
                );
                assert_eq!(FULL_CHECKS.get(), 1, "{ours:?}");
                let (decisions, tags) = state(&node);
                if permitted {
                    assert_eq!((asked.get(), waiting()), (2, 0));
                    assert_eq!(codes(&ours), [None], "{ours:?}");
                    assert_eq!((decisions, tags.contains_key(OURS)), (3, true));
                } else {
                    assert_eq!((asked.get(), waiting()), (1, 1));
                    assert!(
                        ours.text
                            .contains("this credential no longer has the permission"),
                        "{ours:?}"
                    );
                    assert_eq!((decisions, tags.contains_key(OURS)), (1, false));
                    meet(Vec::new());
                }
                node.shutdown().unwrap();
            }

            // The twin: a foreign ref changes what the check used.
            let (node, config, _scratch) = fixture(format);
            let mut ask = || Reauthorization::Unchanged;
            FULL_CHECKS.set(0);
            meet(vec![another_server(
                &config,
                "one",
                new_tag(format, "refs/tags/one", b'1'),
            )]);
            let ours = push(
                &node,
                transport,
                "ours",
                &new_tag(format, OURS, b'o'),
                AdmissionLimits::default(),
                Some(&mut ask),
            );
            assert_eq!(codes(&ours), [None], "{ours:?}");
            assert_eq!(FULL_CHECKS.get(), 2);
            node.shutdown().unwrap();
        }
    }
}

/// Lets the other server publish while the snapshot for one command is taken:
/// after the checks, and for a later command after an earlier one committed.
struct Meeting<'a> {
    inner: DurableAsyncAdmissionProjection<'a>,
    snapshots: AtomicUsize,
    rival: Mutex<Option<(usize, NodeConfig, Vec<u8>)>>,
}

impl AsyncAdmissionProjection<FsqliteAuthorityStore> for Meeting<'_> {
    async fn snapshot_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
    ) -> Result<AdmissionSnapshot, ProjectionFailure> {
        let ordinal = self.snapshots.fetch_add(1, Ordering::SeqCst);
        let due = {
            let mut rival = self.rival.lock().unwrap();
            if rival.as_ref().is_some_and(|(at, ..)| *at == ordinal) {
                rival.take()
            } else {
                None
            }
        };
        if let Some((_, config, body)) = due {
            publish_elsewhere(config, "elsewhere".into(), body);
        }
        self.inner
            .snapshot_async(authority, cx, basis, authenticated)
            .await
    }
    fn materialize_commit_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        basis: &'a PublicationBasis,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a {
        self.inner
            .materialize_commit_async(authority, cx, basis, request, fold, closure)
    }
    fn expected_commit_closure_root(
        &self,
        basis: &PublicationBasis,
        closure: &ValidatedClosure,
    ) -> Result<Digest, RefusalCode> {
        self.inner.expected_commit_closure_root(basis, closure)
    }
    fn materialize_refusal_async<'a>(
        &'a self,
        authority: &'a FsqliteAuthorityStore,
        cx: &'a FsqliteCx,
        basis: &'a PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> impl Future<Output = Result<RefusalMaterialization, ProjectionFailure>> + Send + 'a {
        self.inner
            .materialize_refusal_async(authority, cx, basis, tx_id, code)
    }
}

/// The shared SSH and raw Git path, with the other server publishing during
/// the snapshot number `at` of the first round. Returns the rounds as well.
fn push_meeting(
    node: &OneNode,
    config: &NodeConfig,
    body: &[u8],
    at: usize,
    elsewhere: Vec<u8>,
) -> (Answer, usize) {
    let route = node.git_daemon_repository_path().as_bytes().to_vec();
    let mut output = Reply::default();
    let mut rival = Some((at, config.clone(), elsewhere));
    let mut rounds = 0;
    let result = node
        .serve_guarded_receive_session(
            &mut Cursor::new(body),
            &mut output,
            Some(PRINCIPAL),
            AdmissionAuthentication::OperatorAssertion,
            None,
            &GitDaemonSessionDeadline::new(
                GitDaemonSessionTimeout::try_new(Duration::from_secs(60)).unwrap(),
                GitDaemonSessionWorkScaling::FLAT,
            ),
            None,
            None,
            None,
            &WireLimits::default(),
            |_| Ok(route),
            |request, session, validated, staging, live| {
                rounds += 1;
                let identity = session.authenticated_session().unwrap();
                let context = AdmissionContext {
                    head_key: node.head_key.clone(),
                    tenant_id: node.tenant_id,
                    repository_id: node.repository_id,
                    object_format: node.object_format,
                    principal_id: identity.principal_id(),
                    idempotency_key: identity.client_idempotency_key().clone(),
                };
                let meeting = Meeting {
                    inner: node
                        .durable_admission_projection_publishing(&context, staging)
                        .unwrap(),
                    snapshots: AtomicUsize::new(0),
                    rival: Mutex::new(rival.take()),
                };
                drive_request_while(
                    node,
                    request,
                    admit(
                        &node.authority,
                        request.authority(),
                        &context,
                        validated,
                        AdmissionLimits::default(),
                        &meeting,
                    ),
                    &mut || live(),
                )
                .map_err(|error| NodeSmartHttpRefusal::ReceiveInterrupted(Box::new(error)))
            },
        )
        .map(|result| result.expect("a push has an outcome"));
    assert!(rival.is_none());
    (
        Answer {
            result,
            text: String::from_utf8_lossy(&output.0).into_owned(),
        },
        rounds,
    )
}

/// The objects of a push are placed before its head is replaced. A push that
/// loses the head after that finds them in place in the next round, whether or
/// not one of its commands is already committed.
#[test]
fn a_push_overtaken_after_its_objects_were_placed_finishes_without_deciding_twice() {
    for format in FORMATS {
        for at in [0, 1] {
            let (node, config, _scratch) = fixture(format);
            let ours = request(
                format,
                &[
                    ("refs/tags/first", None, Some(b'f')),
                    ("refs/tags/second", None, Some(b's')),
                ],
                b"fs",
            );
            let (answer, rounds) = push_meeting(
                &node,
                &config,
                &ours,
                at,
                new_tag(format, "refs/tags/one", b'1'),
            );
            assert_eq!(rounds, 2, "{answer:?}");
            assert_eq!(codes(&answer), [None, None], "{answer:?}");
            for name in ["first", "second"] {
                assert!(
                    answer.text.contains(&format!("ok refs/tags/{name}")),
                    "{answer:?}"
                );
            }
            let expected = [("first", b'f'), ("one", b'1'), ("second", b's')]
                .map(|(name, byte)| (format!("refs/tags/{name}"), blob(format, byte)));
            assert_eq!(state(&node), (3, BTreeMap::from(expected)));
            node.shutdown().unwrap();
            // Every object is readable without this push's private staging.
            let node = serving(OneNode::open_existing(config).unwrap());
            let copies = request(
                format,
                &[
                    ("refs/tags/first-copy", None, Some(b'f')),
                    ("refs/tags/second-copy", None, Some(b's')),
                ],
                b"",
            );
            let copied = plain(&node, Transport::Http, "copies", &copies);
            assert_eq!(codes(&copied), [None, None], "{copied:?}");
            node.shutdown().unwrap();
        }
    }
}

/// The first tag is committed; then the other server removes the last ref that
/// showed the object of the second one. Each command keeps its own answer.
#[test]
fn a_refusal_in_a_later_round_keeps_the_answers_of_the_decided_commands() {
    for format in FORMATS {
        let (node, config, _scratch) = fixture(format);
        let source = plain(
            &node,
            Transport::Http,
            "source",
            &new_tag(format, "refs/tags/source", b'x'),
        );
        assert_eq!(codes(&source), [None]);
        let ours = request(
            format,
            &[
                ("refs/tags/first", None, Some(b'f')),
                ("refs/tags/copy", None, Some(b'x')),
            ],
            b"f",
        );
        let (answer, _) = push_meeting(
            &node,
            &config,
            &ours,
            1,
            request(format, &[("refs/tags/source", Some(b'x'), None)], b""),
        );
        let Err(NodeSmartHttpRefusal::ReceiveInterrupted(session)) = &answer.result else {
            panic!("the second tag cannot be decided: {answer:?}");
        };
        assert_eq!(session.completed_commands().len(), 1);
        assert!(answer.text.contains("ok refs/tags/first"), "{answer:?}");
        assert!(
            answer
                .text
                .contains("ng refs/tags/copy missing necessary objects (ObjectClosureIncomplete)"),
            "{answer:?}"
        );
        assert!(!answer.text.contains("ERR "), "{answer:?}");
        let (decisions, tags) = state(&node);
        assert_eq!(decisions, 3, "source, first, and the removal of source");
        assert_eq!(tags.keys().collect::<Vec<_>>(), ["refs/tags/first"]);
        node.shutdown().unwrap();
    }
}
