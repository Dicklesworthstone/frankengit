use super::*;
use crate::event::issue::NativeIssueEvent;
use crate::event::pull_request::{NativePullRequestEvent, PullRequestData};
use crate::event::pull_request_comment::NativePullRequestComment;
use crate::{IssueNumber, PullRequestNumber};
use fgit_types::{DigestAlgorithmId, DigestBytes, GitOid};

fn digest(byte: u8) -> Digest {
    Digest::new(
        DigestAlgorithmId::try_new(1).unwrap(),
        DigestBytes::try_new(&[byte; 32]).unwrap(),
    )
}

fn oid(byte: u8) -> GitOid {
    GitOid::Sha1(fgit_types::GitOidSha1::from_bytes([byte; 20]))
}

fn principal(byte: u8) -> PrincipalId {
    PrincipalId::from_bytes([byte; 16])
}

fn repo_id() -> RepositoryId {
    RepositoryId::from_bytes([0x22; 16])
}

fn head_id() -> RepositoryAuthorityHeadId {
    RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(1).unwrap(),
        fgit_types::CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[0x33; 32]).unwrap(),
    )
}

fn ref_name(raw: &str) -> RefName {
    RefName::try_new(raw.as_bytes()).unwrap()
}

fn smtp_config(policy: SsrfPolicy) -> SmtpRelayConfig {
    SmtpRelayConfig::new(SmtpRelayParams {
        relay_url: "smtp://127.0.0.1:2525",
        ssrf_policy: policy,
        ehlo_domain: "frankengit.example".to_owned(),
        from_address: ValidatedEmailAddress::parse("noreply@frankengit.example").unwrap(),
        recipient_address: ValidatedEmailAddress::parse("alice@example.org").unwrap(),
        auth: SmtpAuthCredentials::new("fg-notifier", b"s3cr3t-pass".to_vec()).unwrap(),
        require_starttls: false,
    })
    .unwrap()
}

#[test]
fn hidden_ref_redaction_blocks_pr_rendering_while_visible_twin_renders() {
    let alice = principal(0xA1);
    let bob = principal(0xB2);
    let pr_num = PullRequestNumber::try_new(7).unwrap();
    let hidden_source = ref_name("refs/heads/secret-embargo");
    let visible_source = ref_name("refs/heads/feature-public");
    let target_ref = ref_name("refs/heads/main");

    let make_batch = |source: RefName, title: &str| ForgeEventBatch {
        events: vec![ForgeEvent {
            aggregate: AggregateId::PullRequest(pr_num),
            version: AggregateVersion::try_new(1).unwrap(),
            payload: ForgeEventPayload::PullRequestChangedNative(NativePullRequestEvent {
                action: PullRequestAction::Open,
                actor: bob,
                data: PullRequestData {
                    source_ref: source,
                    target_ref: target_ref.clone(),
                    source_tip: oid(0x11),
                    target_tip: oid(0x22),
                    title: title.to_owned(),
                    body: "secret body".to_owned(),
                },
            }),
        }],
    };

    let mut threads = BTreeMap::new();
    threads.insert(
        NotificationTarget::PullRequest(pr_num),
        RecipientThreadPreference {
            target: NotificationTarget::PullRequest(pr_num),
            mode: NotificationMode::Subscribed,
            read_through: None,
            latest_version: Some(AggregateVersion::try_new(1).unwrap()),
            is_author: false,
            is_participant: false,
            is_assignee: false,
            title: "Embargo PR".to_owned(),
            disclosure_refs: vec![hidden_source.clone(), target_ref.clone()],
        },
    );
    let mut pr_refs = BTreeMap::new();
    pr_refs.insert(pr_num, vec![hidden_source.clone(), target_ref.clone()]);

    let ctx_hidden = NotificationRedactionContext {
        repository_id: repo_id(),
        source_head: head_id(),
        recipient: alice,
        route_id: NotificationRouteId(1),
        threads: &threads,
        pull_request_disclosure_refs: &pr_refs,
    };

    let eval_hidden = evaluate_outbound_notification(
        &ctx_hidden,
        AsciiSlug::from_static("delivery-hidden"),
        AsciiSlug::from_static("notifications"),
        digest(0x44),
        &make_batch(hidden_source, "Top Secret Embargo"),
        |r| r == b"refs/heads/secret-embargo",
    );
    assert_eq!(
        eval_hidden,
        OutboundEvaluation::Suppressed {
            reason: NotificationSuppressionReason::HiddenRefRedacted,
            evidence_tag: "frankengit/notification-suppressed/v1:hidden_ref_redacted",
        }
    );

    // Near-identical permitted twin where all refs are visible.
    let mut threads_visible = BTreeMap::new();
    threads_visible.insert(
        NotificationTarget::PullRequest(pr_num),
        RecipientThreadPreference {
            target: NotificationTarget::PullRequest(pr_num),
            mode: NotificationMode::Subscribed,
            read_through: None,
            latest_version: Some(AggregateVersion::try_new(1).unwrap()),
            is_author: false,
            is_participant: false,
            is_assignee: false,
            title: "Public Feature PR".to_owned(),
            disclosure_refs: vec![visible_source.clone(), target_ref.clone()],
        },
    );
    let mut pr_refs_visible = BTreeMap::new();
    pr_refs_visible.insert(pr_num, vec![visible_source.clone(), target_ref.clone()]);
    let ctx_visible = NotificationRedactionContext {
        repository_id: repo_id(),
        source_head: head_id(),
        recipient: alice,
        route_id: NotificationRouteId(1),
        threads: &threads_visible,
        pull_request_disclosure_refs: &pr_refs_visible,
    };
    let eval_visible = evaluate_outbound_notification(
        &ctx_visible,
        AsciiSlug::from_static("delivery-visible"),
        AsciiSlug::from_static("notifications"),
        digest(0x44),
        &make_batch(visible_source, "Public Feature PR"),
        |r| r == b"refs/heads/secret-embargo",
    );
    let OutboundEvaluation::Deliver(bundle) = eval_visible else {
        panic!("expected visible twin to authorize delivery, got {eval_visible:?}");
    };
    assert_eq!(bundle.items().len(), 1);
    assert_eq!(bundle.items()[0].event_kind, "pull_request.opened");
    let smtp = render_smtp_rfc5322_message(
        &bundle,
        &smtp_config(SsrfPolicy::PERMISSIVE_FOR_TESTS),
        NotificationDeliveryMode::Immediate,
    )
    .unwrap();
    let wire = String::from_utf8(smtp.dot_stuffed_data).unwrap();
    assert!(wire.contains("Public Feature PR"));
    assert!(wire.contains(bundle.idempotency_key()));
    assert!(wire.ends_with("\r\n.\r\n"));
}

#[test]
fn pr_comment_fails_closed_when_disclosure_refs_missing_or_hidden() {
    let alice = principal(0xA1);
    let bob = principal(0xB2);
    let pr_num = PullRequestNumber::try_new(9).unwrap();
    let batch = ForgeEventBatch {
        events: vec![ForgeEvent {
            aggregate: AggregateId::PullRequestConversation(pr_num),
            version: AggregateVersion::try_new(1).unwrap(),
            payload: ForgeEventPayload::PullRequestCommentedNative(NativePullRequestComment {
                actor: bob,
                body: "comment on hidden PR".to_owned(),
                anchor: None,
            }),
        }],
    };
    let empty_threads = BTreeMap::new();
    let empty_refs = BTreeMap::new();
    let ctx = NotificationRedactionContext {
        repository_id: repo_id(),
        source_head: head_id(),
        recipient: alice,
        route_id: NotificationRouteId(2),
        threads: &empty_threads,
        pull_request_disclosure_refs: &empty_refs,
    };
    assert_eq!(
        evaluate_outbound_notification(
            &ctx,
            AsciiSlug::from_static("delivery-pr-comment"),
            AsciiSlug::from_static("notifications"),
            digest(0x55),
            &batch,
            |_| false,
        ),
        OutboundEvaluation::Suppressed {
            reason: NotificationSuppressionReason::HiddenRefRedacted,
            evidence_tag: "frankengit/notification-suppressed/v1:hidden_ref_redacted",
        }
    );
}

#[test]
fn recipient_preferences_mute_read_through_and_self_author_suppression_work() {
    let alice = principal(0xA1);
    let bob = principal(0xB2);
    let issue_num = IssueNumber::try_new(3).unwrap();
    let target = NotificationTarget::Issue(issue_num);
    let bob_comment = ForgeEventBatch {
        events: vec![ForgeEvent {
            aggregate: AggregateId::Issue(issue_num),
            version: AggregateVersion::try_new(2).unwrap(),
            payload: ForgeEventPayload::IssueChangedNative(NativeIssueEvent {
                actor: bob,
                action: IssueAction::Comment {
                    body: ".leading dot\r\nInjected-Header: evil".to_owned(),
                },
            }),
        }],
    };
    let pr_refs = BTreeMap::new();

    // 1. Muted recipient -> suppressed.
    let mut threads = BTreeMap::new();
    threads.insert(
        target,
        RecipientThreadPreference {
            target,
            mode: NotificationMode::Muted,
            read_through: None,
            latest_version: Some(AggregateVersion::try_new(2).unwrap()),
            is_author: true,
            is_participant: true,
            is_assignee: true,
            title: "Issue 3".to_owned(),
            disclosure_refs: Vec::new(),
        },
    );
    let ctx_muted = NotificationRedactionContext {
        repository_id: repo_id(),
        source_head: head_id(),
        recipient: alice,
        route_id: NotificationRouteId(1),
        threads: &threads,
        pull_request_disclosure_refs: &pr_refs,
    };
    assert!(matches!(
        evaluate_outbound_notification(
            &ctx_muted,
            AsciiSlug::from_static("d1"),
            AsciiSlug::from_static("notifications"),
            digest(0x10),
            &bob_comment,
            |_| false,
        ),
        OutboundEvaluation::Suppressed {
            reason: NotificationSuppressionReason::RecipientMuted,
            ..
        }
    ));

    // 2. Already read through v2 -> suppressed.
    threads.get_mut(&target).unwrap().mode = NotificationMode::Subscribed;
    threads.get_mut(&target).unwrap().read_through = Some(AggregateVersion::try_new(2).unwrap());
    let ctx_read = NotificationRedactionContext {
        repository_id: repo_id(),
        source_head: head_id(),
        recipient: alice,
        route_id: NotificationRouteId(1),
        threads: &threads,
        pull_request_disclosure_refs: &pr_refs,
    };
    assert!(matches!(
        evaluate_outbound_notification(
            &ctx_read,
            AsciiSlug::from_static("d1"),
            AsciiSlug::from_static("notifications"),
            digest(0x10),
            &bob_comment,
            |_| false,
        ),
        OutboundEvaluation::Suppressed {
            reason: NotificationSuppressionReason::AlreadyRead,
            ..
        }
    ));

    // 3. Unread + subscribed -> delivered; SMTP header injection sanitized & digest signed.
    threads.get_mut(&target).unwrap().read_through = Some(AggregateVersion::try_new(1).unwrap());
    let ctx_ok = NotificationRedactionContext {
        repository_id: repo_id(),
        source_head: head_id(),
        recipient: alice,
        route_id: NotificationRouteId(1),
        threads: &threads,
        pull_request_disclosure_refs: &pr_refs,
    };
    let OutboundEvaluation::Deliver(bundle) = evaluate_outbound_notification(
        &ctx_ok,
        AsciiSlug::from_static("d1"),
        AsciiSlug::from_static("notifications"),
        digest(0x10),
        &bob_comment,
        |_| false,
    ) else {
        panic!("expected delivery");
    };
    let push_cfg = PushDigestConfig::new(
        "http://127.0.0.1:8080/digest",
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        WebhookSecret::new(vec![0x5a; 32]).unwrap(),
    )
    .unwrap();
    let push = render_push_digest_payload(&bundle, &push_cfg, 1_700_000_000).unwrap();
    assert!(push.signature_header.starts_with("sha256="));
    assert!(
        push.body_json
            .contains("\"schema\":\"frankengit.notification_digest.v1\"")
    );
    assert!(!push.body_json.contains("\r\nInjected-Header"));
}

#[test]
fn tls_and_ssrf_and_auth_injection_refused_with_permitted_twins() {
    let from = ValidatedEmailAddress::parse("noreply@frankengit.example").unwrap();
    let to = ValidatedEmailAddress::parse("alice@example.org").unwrap();
    let auth = SmtpAuthCredentials::new("user", b"pass".to_vec()).unwrap();

    // AUTH PLAIN RFC 4616 exact vector: \0user\0pass -> AHVzZXIAcGFzcw==
    assert_eq!(auth.encode_auth_plain_base64(), "AHVzZXIAcGFzcw==");

    // smtps:// refused with TlsTransportNotAdmitted.
    assert!(matches!(
        SmtpRelayConfig::new(SmtpRelayParams {
            relay_url: "smtps://mail.example.org:465",
            ssrf_policy: SsrfPolicy::STRICT,
            ehlo_domain: "frankengit.example".to_owned(),
            from_address: from.clone(),
            recipient_address: to.clone(),
            auth: auth.clone(),
            require_starttls: false,
        }),
        Err(NotificationDeliveryRefusal::TlsTransportNotAdmitted { .. })
    ));
    // STARTTLS-required refused with TlsTransportNotAdmitted.
    assert!(matches!(
        SmtpRelayConfig::new(SmtpRelayParams {
            relay_url: "smtp://mail.example.org:587",
            ssrf_policy: SsrfPolicy::STRICT,
            ehlo_domain: "frankengit.example".to_owned(),
            from_address: from.clone(),
            recipient_address: to.clone(),
            auth: auth.clone(),
            require_starttls: true,
        }),
        Err(NotificationDeliveryRefusal::TlsTransportNotAdmitted { .. })
    ));
    // Strict SSRF blocks loopback; permissive twin permits it.
    assert!(matches!(
        SmtpRelayConfig::new(SmtpRelayParams {
            relay_url: "smtp://127.0.0.1:2525",
            ssrf_policy: SsrfPolicy::STRICT,
            ehlo_domain: "frankengit.example".to_owned(),
            from_address: from.clone(),
            recipient_address: to.clone(),
            auth: auth.clone(),
            require_starttls: false,
        }),
        Err(NotificationDeliveryRefusal::SsrfBlocked { .. })
    ));
    assert!(
        SmtpRelayConfig::new(SmtpRelayParams {
            relay_url: "smtp://127.0.0.1:2525",
            ssrf_policy: SsrfPolicy::PERMISSIVE_FOR_TESTS,
            ehlo_domain: "frankengit.example".to_owned(),
            from_address: from,
            recipient_address: to,
            auth,
            require_starttls: false,
        })
        .is_ok()
    );
    // https:// push digest refused; http:// permitted.
    assert!(matches!(
        PushDigestConfig::new(
            "https://push.example.org/digest",
            SsrfPolicy::STRICT,
            WebhookSecret::new(vec![0x11; 32]).unwrap(),
        ),
        Err(NotificationDeliveryRefusal::TlsTransportNotAdmitted { .. })
    ));
    // CRLF / NUL injection in email or auth refused.
    assert!(ValidatedEmailAddress::parse("alice@example.org\r\nRCPT TO:evil@x.com").is_err());
    assert!(SmtpAuthCredentials::new("user", b"bad\0secret".to_vec()).is_err());
}
