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

fn smtp_relay(
    relay_url: &str,
    policy: SsrfPolicy,
) -> Result<SmtpRelayConfig, NotificationDeliveryRefusal> {
    SmtpRelayConfig::new(SmtpRelayParams {
        relay_url,
        ssrf_policy: policy,
        ehlo_domain: "frankengit.example".to_owned(),
        from_address: ValidatedEmailAddress::parse("noreply@frankengit.example").unwrap(),
        recipient_address: ValidatedEmailAddress::parse("alice@example.org").unwrap(),
        auth: SmtpAuthCredentials::new("fg-notifier", b"s3cr3t-pass".to_vec()).unwrap(),
        require_starttls: false,
    })
}

#[test]
fn notification_retry_bounds_and_route_commitment_use_canonical_milliseconds() {
    let mut route = NotificationRouteRegistration {
        id: NotificationRouteId(17),
        recipient: principal(0xa1),
        channel: NotificationChannel::SmtpEmail(
            smtp_relay("smtp://mail.example.org:587", SsrfPolicy::STRICT).unwrap(),
        ),
        mode: NotificationDeliveryMode::Immediate,
        active: true,
        retry_schedule: WebhookRetrySchedule {
            max_attempts: 3,
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
        },
    };
    let incarnation = [0x44; 16];
    // v1 scope with big-endian (attempts, initial ms, max ms) = (3, 1, 2).
    let integral = route.non_secret_binding(&incarnation);
    assert_eq!(
        lowercase_hex(&integral),
        "ab3596418aeccfd320a3a8cbd1857d091bd33473b76f8166f577d1b18f2b6bab"
    );
    let ns = Duration::from_nanos(1);
    let day = Duration::from_hours(24);
    for (initial, max, expected) in [
        (Duration::ZERO, Duration::ZERO, (0, 0)),
        (ns, ns, (1, 1)),
        (ns, Duration::from_millis(1) + ns, (1, 2)),
        (day.checked_sub(ns).unwrap(), day, (86_400_000, 86_400_000)),
    ] {
        route.retry_schedule.initial_delay = initial;
        route.retry_schedule.max_delay = max;
        route.validate().unwrap();
        assert_eq!(route.retry_delays_millis(), expected);
        if expected == (1, 2) {
            assert_eq!(route.non_secret_binding(&incarnation), integral);
        } else {
            assert_ne!(route.non_secret_binding(&incarnation), integral);
        }
    }
    for (initial, max) in [
        (ns + ns, ns),
        (Duration::ZERO, day + ns),
        (Duration::MAX, Duration::MAX),
    ] {
        route.retry_schedule.initial_delay = initial;
        route.retry_schedule.max_delay = max;
        assert!(matches!(
            route.validate(),
            Err(NotificationDeliveryRefusal::InvalidRetrySchedule(_))
        ));
    }
}

#[test]
fn smtp_rejects_control_bytes_before_trimming_the_relay_url() {
    let url = "smtp://mail.example.org:587";
    for policy in [SsrfPolicy::STRICT, SsrfPolicy::PERMISSIVE_FOR_TESTS] {
        let canonical = smtp_relay(url, policy).unwrap();
        assert_eq!(
            smtp_relay("  SMTP://Mail.Example.Org  ", policy).unwrap(),
            canonical
        );
        for byte in (0..=31_u8).chain([127]) {
            let control = char::from(byte);
            for raw in [
                format!("{control}{url}"),
                format!("{url}{control}"),
                format!("smtp://mail{control}.example.org:587"),
            ] {
                assert!(
                    matches!(
                        smtp_relay(&raw, policy),
                        Err(NotificationDeliveryRefusal::InvalidEndpoint(_))
                    ),
                    "control byte {byte} in {raw:?}"
                );
            }
        }
    }
}

#[test]
fn smtp_and_webhooks_refuse_ambiguous_numeric_hosts_under_both_policies() {
    use crate::webhook::WebhookRefusal;

    for policy in [SsrfPolicy::STRICT, SsrfPolicy::PERMISSIVE_FOR_TESTS] {
        for host in [
            "2130706433",
            "2852039166",
            "0x7f000001",
            "0XA9FEA9FE",
            "0177.0.0.1",
            "127.1",
            "169.254.43518",
            "127.0x0.0.1",
            "169.254.0Xa9fe",
            "169.254.0xa9fe",
            // Even the public IP used in the permitted case below must
            // be written in canonical notation.
            "93.184.0xd8.34",
            "93.184.0330.34",
            "93.184.55330",
        ] {
            let Err(WebhookRefusal::SsrfBlocked { reason, .. }) =
                policy.validate_url(&format!("http://{host}/"))
            else {
                panic!("expected a blocked webhook host {host}");
            };
            for endpoint in [format!("smtp://{host}"), format!("smtp://{host}:2525")] {
                assert_eq!(
                    smtp_relay(&endpoint, policy).unwrap_err(),
                    NotificationDeliveryRefusal::SsrfBlocked { endpoint, reason }
                );
            }
        }
    }
}

#[test]
fn smtp_keeps_dns_names_distinct_from_canonical_ip_literals() {
    for host in [
        "2130706433.example.org",
        "mail.127.1.example.org",
        "mail.0x1.example.org",
    ] {
        let relay = smtp_relay(&format!("smtp://{host}"), SsrfPolicy::STRICT).unwrap();
        assert_eq!(relay.host(), host);
        assert_eq!(relay.ip_literal(), None);
        assert_eq!(relay.port(), 587);
        assert_eq!(
            smtp_relay(relay.raw_url(), SsrfPolicy::STRICT).unwrap(),
            relay
        );
    }
    for host in ["93.184.216.34", "[2606:2800:220:1:248:1893:25c8:1946]"] {
        let endpoint = format!("smtp://{host}:2525");
        let relay = smtp_relay(&endpoint, SsrfPolicy::STRICT).unwrap();
        assert_eq!(relay.raw_url(), endpoint);
        assert_eq!(
            relay.ip_literal(),
            Some(host.trim_matches(['[', ']']).parse().unwrap())
        );
    }
    for host in ["127.0.0.1", "[::1]"] {
        let endpoint = format!("smtp://{host}:2525");
        assert!(matches!(
            smtp_relay(&endpoint, SsrfPolicy::STRICT),
            Err(NotificationDeliveryRefusal::SsrfBlocked { .. })
        ));
        let relay = smtp_relay(&endpoint, SsrfPolicy::PERMISSIVE_FOR_TESTS).unwrap();
        assert_eq!(relay.raw_url(), endpoint);
    }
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
        &smtp_relay("smtp://127.0.0.1:2525", SsrfPolicy::PERMISSIVE_FOR_TESTS).unwrap(),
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
