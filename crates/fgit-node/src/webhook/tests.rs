use super::*;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::thread;

use fgit_forge::webhook::{
    WebhookEventFilter, WebhookId, WebhookRetrySchedule, WebhookSecret, WebhookSecretRotation,
};
use fgit_forge::{
    AggregateId, AggregateVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
    PullRequestNumber,
};
use fgit_types::{Digest, DigestAlgorithmId, DigestBytes};

fn dummy_digest() -> Digest {
    Digest::new(
        DigestAlgorithmId::try_new(1).unwrap(),
        DigestBytes::try_new(&[0xaa; 32]).unwrap(),
    )
}

fn test_secret() -> WebhookSecret {
    WebhookSecret::new(b"0123456789abcdef0123456789abcdef").unwrap()
}

fn test_registration(url_str: &str, ssrf_policy: SsrfPolicy) -> WebhookRegistration {
    let url = ssrf_policy.validate_url(url_str).unwrap();
    let secret = test_secret();
    WebhookRegistration {
        id: WebhookId(1),
        url,
        secrets: WebhookSecretRotation::new(secret),
        filter: WebhookEventFilter::Wildcard,
        active: true,
        retry_schedule: WebhookRetrySchedule::default(),
    }
}

#[test]
fn webhook_delivery_successful_acknowledgement_and_signature_verification() {
    assert_webhook_acknowledgement_and_signature("127.0.0.1:0");
}

#[test]
fn webhook_ipv6_delivery_has_bracketed_host_and_verifiable_signature() {
    assert_webhook_acknowledgement_and_signature("[::1]:0");
}

#[test]
fn webhook_http_authority_preserves_host_identity_and_ports() {
    for (url, expected) in [
        ("http://example.com/hook", "example.com:80"),
        ("http://EXAMPLE.COM:8080/hook", "example.com:8080"),
        ("http://8.8.8.8/hook", "8.8.8.8:80"),
        ("http://8.8.8.8:8080/hook", "8.8.8.8:8080"),
        (
            "http://[2001:4860:4860::8888]/hook",
            "[2001:4860:4860::8888]:80",
        ),
        (
            "https://[2001:4860:4860::8888]/hook",
            "[2001:4860:4860::8888]:443",
        ),
        ("http://[::1]:8080/hook", "[::1]:8080"),
        ("http://[::ffff:8.8.8.8]:8080/hook", "[::ffff:8.8.8.8]:8080"),
        (
            "http://[2001:4860:4860:0000:0000:0000:0000:8888]:8080/hook",
            "[2001:4860:4860:0000:0000:0000:0000:8888]:8080",
        ),
    ] {
        let validated = SsrfPolicy::PERMISSIVE_FOR_TESTS.validate_url(url).unwrap();
        assert_eq!(http_authority(&validated), expected, "{url}");
    }
}

fn assert_webhook_acknowledgement_and_signature(bind_address: &str) {
    // 1. Start a local loopback server to act as the webhook receiver
    let listener = TcpListener::bind(bind_address).unwrap();
    listener.set_nonblocking(true).unwrap();
    let server_addr = listener.local_addr().unwrap();
    let expected_host = format!("Host: {server_addr}");

    let secret = test_secret();
    let secret_clone = secret;

    let server_handle = thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "webhook receiver timed out"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("webhook receiver failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut headers = Vec::new();
        let mut content_length = 0usize;
        let mut signature_header = String::new();
        let mut delivery_header = String::new();

        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some(val) = trimmed.strip_prefix("Content-Length:") {
                content_length = val.trim().parse().unwrap();
            }
            if let Some(val) = trimmed.strip_prefix("X-FrankenGit-Signature-256:") {
                signature_header = val.trim().to_string();
            }
            if let Some(val) = trimmed.strip_prefix("X-FrankenGit-Delivery:") {
                delivery_header = val.trim().to_string();
            }
            headers.push(trimmed.to_string());
        }

        assert_eq!(
            headers.first().map(String::as_str),
            Some("POST /hook HTTP/1.1")
        );
        let host_headers: Vec<_> = headers
            .iter()
            .filter(|line| line.starts_with("Host:"))
            .collect();
        assert_eq!(host_headers, vec![&expected_host]);

        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).unwrap();

        // Verify the received HMAC signature against the secret
        let hex_tag = signature_header.strip_prefix("sha256=").unwrap();
        let sig_bytes = hex::decode(hex_tag).unwrap();
        let mut sig_arr = [0u8; 32];
        sig_arr.copy_from_slice(&sig_bytes);
        assert!(secret_clone.verify(&body, &sig_arr));
        assert_eq!(delivery_header, "delivery-123");

        // Respond with HTTP 200 OK
        let response =
            "HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}";
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
    });

    // 2. Dispatch webhook delivery
    let url_str = format!("http://{server_addr}/hook");
    let reg = test_registration(&url_str, SsrfPolicy::PERMISSIVE_FOR_TESTS);
    let dead_letters = DeadLetterQueue::new();
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        reg,
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        dead_letters.clone(),
    );

    let empty_events = ForgeEventBatch { events: Vec::new() };
    let request = DeliveryRequest {
        key: AsciiSlug::from_static("delivery-123"),
        destination: AsciiSlug::from_static("test-webhook"),
        payload_root: dummy_digest(),
        events: &empty_events,
    };

    let result = dest.dispatch_http(&request, 1);
    // Drain the bounded receiver even when dispatch returns an error.
    server_handle.join().unwrap();
    let result = result.unwrap();
    assert_eq!(result.0, DeliveryVerdict::Accepted);
    assert_eq!(dead_letters.list().len(), 0);
}

#[test]
fn webhook_trait_delivery_defers_contact_until_poll_and_never_dispatches_twice() {
    use fgit_runtime::{BudgetClass, boot::RuntimeProfile};
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!(
        "http://127.0.0.1:{}/hook",
        listener.local_addr().unwrap().port()
    );
    let mut destination = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS),
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    destination.timeout = Duration::from_millis(200);
    let events = ForgeEventBatch { events: Vec::new() };
    let request = DeliveryRequest {
        key: AsciiSlug::from_static("deferred-trait-delivery"),
        destination: destination.destination_slug,
        payload_root: dummy_digest(),
        events: &events,
    };
    let runtime = RuntimeProfile::production(2).build().unwrap();
    let cx = Cx::new();
    cx.set_native_cx(runtime.request_cx(BudgetClass::Database));

    let abandoned = <WebhookDeliveryDestination as OutboxDestination<Cx>>::deliver(
        &mut destination,
        &cx,
        &request,
        1,
    );
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    drop(abandoned);
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );

    let server = thread::spawn(move || {
        let started = std::time::Instant::now();
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(accepted) => break accepted,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && started.elapsed() < Duration::from_secs(2) =>
                {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("webhook trait did not contact the real receiver: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        consume_webhook_request(&mut stream);
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
        listener
    });
    let mut future = Box::pin(
        <WebhookDeliveryDestination as OutboxDestination<Cx>>::deliver(
            &mut destination,
            &cx,
            &request,
            1,
        ),
    );
    let mut context = Context::from_waker(Waker::noop());
    let Poll::Ready(result) = future.as_mut().poll(&mut context) else {
        panic!("the synchronous HTTP adapter completes its first poll");
    };
    assert_eq!(result.unwrap().0, DeliveryVerdict::Accepted);
    let listener = server.join().unwrap();
    // Match an async state machine's terminal-poll contract and ensure even an
    // invalid repoll cannot repeat the externally observed HTTP operation.
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = future.as_mut().poll(&mut context);
        }))
        .is_err()
    );
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    drop(future);
    drop(cx);
    assert!(runtime.join_root(Duration::from_secs(2)));
}

#[test]
fn webhook_successful_retry_does_not_fabricate_duplicate_suppression() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        // Drain Content-Length before acknowledging: header and body need
        // not arrive in one packet or one write syscall.
        consume_webhook_request(&mut stream);
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
    });

    let url_str = format!("http://127.0.0.1:{}/hook", server_addr.port());
    let reg = test_registration(&url_str, SsrfPolicy::PERMISSIVE_FOR_TESTS);
    let dead_letters = DeadLetterQueue::new();
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        reg,
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        dead_letters,
    );

    let empty_events = ForgeEventBatch { events: Vec::new() };
    let request = DeliveryRequest {
        key: AsciiSlug::from_static("delivery-retry-1"),
        destination: AsciiSlug::from_static("test-webhook"),
        payload_root: dummy_digest(),
        events: &empty_events,
    };

    // Attempt 2 with 200 OK proves acceptance, not duplicate suppression.
    let result = dest.dispatch_http(&request, 2).unwrap();
    assert_eq!(result.0, DeliveryVerdict::Accepted);

    server_handle.join().unwrap();
}

#[test]
fn webhook_receiver_down_drill_retries_and_exhausts_to_dead_letter() {
    // Pick an unused port where nothing is listening
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener); // closed, connection will fail

    let url_str = format!("http://127.0.0.1:{port}/hook");
    let reg = test_registration(&url_str, SsrfPolicy::PERMISSIVE_FOR_TESTS);
    let dead_letters = DeadLetterQueue::new();
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        reg,
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        dead_letters.clone(),
    );

    let empty_events = ForgeEventBatch { events: Vec::new() };
    let request = DeliveryRequest {
        key: AsciiSlug::from_static("delivery-down-1"),
        destination: AsciiSlug::from_static("test-webhook"),
        payload_root: dummy_digest(),
        events: &empty_events,
    };

    // Attempts 1 through 4 report TransientFailure (retriable)
    for attempt in 1..=4 {
        let result = dest.dispatch_http(&request, attempt).unwrap();
        assert_eq!(result.0, DeliveryVerdict::TransientFailure);
        assert_eq!(dead_letters.list().len(), 0);
    }

    // Attempt 5 (max_attempts = 5) reports PermanentRejection and lands in DeadLetterQueue!
    let terminal_result = dest.dispatch_http(&request, 5).unwrap();
    assert_eq!(terminal_result.0, DeliveryVerdict::PermanentRejection);

    let dl = dead_letters.list();
    assert_eq!(dl.len(), 1);
    assert_eq!(dl[0].delivery_id, AsciiSlug::from_static("delivery-down-1"));
    assert_eq!(dl[0].attempts, 5);
}

#[test]
fn webhook_dns_answer_set_fails_closed_on_mixed_safe_and_unsafe_addresses() {
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration("http://example.com/hook", SsrfPolicy::STRICT),
        SsrfPolicy::STRICT,
        DeadLetterQueue::new(),
    );
    let safe: SocketAddr = "93.184.216.34:80".parse().unwrap();
    let unsafe_addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
    let error = dest
        .validate_resolved_socket_addrs([safe, unsafe_addr], 16)
        .unwrap_err();
    assert!(error.contains("rejected by SSRF policy"));
}

#[test]
fn webhook_dns_answer_set_retains_distinct_safe_failover_targets_with_a_hard_bound() {
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration("http://example.com/hook", SsrfPolicy::STRICT),
        SsrfPolicy::STRICT,
        DeadLetterQueue::new(),
    );
    let first: SocketAddr = "93.184.216.35:80".parse().unwrap();
    let second: SocketAddr = "93.184.216.34:80".parse().unwrap();
    let selected = dest
        .validate_resolved_socket_addrs([first, second, first], 4)
        .unwrap();
    assert_eq!(selected, vec![second, first]);
    assert!(
        dest.validate_resolved_socket_addrs([first, second], 1)
            .unwrap_err()
            .contains("1-address")
    );
}

#[test]
fn webhook_ssrf_blocked_target_immediately_rejects_and_dead_letters() {
    // Attempting to deliver to metadata service under strict policy
    let url = ValidatedWebhookUrl::new_unchecked_for_testing(
        "http://169.254.169.254/latest/meta-data",
        "http",
        "169.254.169.254",
        80,
        "/latest/meta-data",
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            169, 254, 169, 254,
        ))),
    );
    let reg = WebhookRegistration {
        id: WebhookId(99),
        url,
        secrets: WebhookSecretRotation::new(test_secret()),
        filter: WebhookEventFilter::Wildcard,
        active: true,
        retry_schedule: WebhookRetrySchedule::default(),
    };
    let dead_letters = DeadLetterQueue::new();
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        reg,
        SsrfPolicy::STRICT,
        dead_letters.clone(),
    );

    let empty_events = ForgeEventBatch { events: Vec::new() };
    let request = DeliveryRequest {
        key: AsciiSlug::from_static("delivery-ssrf-1"),
        destination: AsciiSlug::from_static("test-webhook"),
        payload_root: dummy_digest(),
        events: &empty_events,
    };

    let result = dest.dispatch_http(&request, 1).unwrap();
    assert_eq!(result.0, DeliveryVerdict::PermanentRejection);

    let dl = dead_letters.list();
    assert_eq!(dl.len(), 1);
    assert_eq!(dl[0].delivery_id, AsciiSlug::from_static("delivery-ssrf-1"));
    assert!(dl[0].terminal_reason.contains("private or local range"));
}

#[test]
fn webhook_store_persists_registrations_and_dead_letters() {
    let store_dir = std::env::temp_dir().join(format!(
        "fg-webhook-store-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&store_dir);

    let store = WebhookStore::open(store_dir.clone()).unwrap();
    let reg = test_registration("http://example.com/webhook", SsrfPolicy::STRICT);
    store.register(reg.clone()).unwrap();

    let dl = DeadLetterEntry {
        delivery_id: AsciiSlug::from_static("test-dl-1"),
        webhook_id: reg.id,
        target_url: "http://example.com/webhook".into(),
        payload_root: dummy_digest(),
        event_name: "forge_event".into(),
        attempts: 5,
        terminal_reason: "connection timeout".into(),
        failed_at_unix_secs: 1000,
    };
    store.dead_letters().push(dl);

    // Reopen store from same directory and verify persistence
    let reopened = WebhookStore::open(store_dir.clone()).unwrap();
    let regs = reopened.list();
    assert_eq!(regs.len(), 1);
    assert_eq!(regs[0].id, reg.id);
    assert_eq!(regs[0].url.raw(), "http://example.com/webhook");

    let dead = reopened.list_dead_letters();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].delivery_id, AsciiSlug::from_static("test-dl-1"));
    assert_eq!(dead[0].attempts, 5);

    // Replay dead letter
    let replayed = reopened.replay_dead_letter(AsciiSlug::from_static("test-dl-1"));
    assert!(replayed.is_some());
    assert_eq!(reopened.list_dead_letters().len(), 0);

    let _ = std::fs::remove_dir_all(&store_dir);
}

mod hex {
    pub fn decode(s: &str) -> Result<Vec<u8>, ()> {
        if !s.len().is_multiple_of(2) {
            return Err(());
        }
        let mut bytes = Vec::with_capacity(s.len() / 2);
        for i in (0..s.len()).step_by(2) {
            let byte = u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ())?;
            bytes.push(byte);
        }
        Ok(bytes)
    }
}

#[test]
fn webhook_https_is_refused_before_any_cleartext_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!(
        "https://127.0.0.1:{}/hook",
        listener.local_addr().unwrap().port()
    );
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS),
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    let events = ForgeEventBatch { events: Vec::new() };
    let request = DeliveryRequest {
        key: AsciiSlug::from_static("https-must-not-downgrade"),
        destination: dest.destination_slug,
        payload_root: dummy_digest(),
        events: &events,
    };
    assert_eq!(
        dest.dispatch_http(&request, 1).unwrap().0,
        DeliveryVerdict::PermanentRejection
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(dest.acknowledged.lock().unwrap().is_empty());
    assert_eq!(dest.dead_letters.list().len(), 1);
}

#[test]
fn webhook_refuses_inactive_and_wrong_audience_before_contact() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!(
        "http://127.0.0.1:{}/hook",
        listener.local_addr().unwrap().port()
    );
    let mut dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS),
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    let events = ForgeEventBatch { events: Vec::new() };
    let mut request = DeliveryRequest {
        key: AsciiSlug::from_static("audience-bound"),
        destination: AsciiSlug::from_static("other-webhook"),
        payload_root: dummy_digest(),
        events: &events,
    };
    assert_eq!(
        dest.dispatch_http(&request, 1),
        Err(RefusalCode::PublicationPolicyRefused)
    );
    request.destination = dest.destination_slug;
    dest.registration.active = false;
    assert_eq!(
        dest.dispatch_http(&request, 1),
        Err(RefusalCode::PublicationPolicyRefused)
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn webhook_http_status_needs_complete_valid_final_headers_not_utf8_body() {
    assert_eq!(
        parse_http_status(b"HTTP/1.1 204 No Content\r\n\r\n"),
        Some(204)
    );
    assert_eq!(
        parse_http_status(b"HTTP/1.0 200 OK\r\n\r\n\xff\xfe"),
        Some(200)
    );
    assert_eq!(
        parse_http_status(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 202 Accepted\r\n\r\n"),
        Some(202)
    );
    for response in [
        b"not-http 200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\n",
        b"HTTP/1.1 2000 OK\r\n\r\n",
        b"HTTP/1.1 999 Nope\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad Header: value\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nHeader: value\nInjected: x\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\n",
    ] {
        assert_eq!(parse_http_status(response), None, "{response:?}");
    }
}

#[test]
fn webhook_redirect_headers_cannot_come_from_the_body_or_an_interim_response() {
    assert_eq!(
        extract_header(
            b"HTTP/1.1 302 Found\r\n\r\nLocation: http://example.com/body",
            "location"
        ),
        None
    );
    assert_eq!(extract_header(b"HTTP/1.1 100 Continue\r\nLocation: http://example.com/interim\r\n\r\nHTTP/1.1 302 Found\r\nLocation: http://example.com/final\r\n\r\n", "location"), Some("http://example.com/final".to_owned()));
    assert_eq!(extract_header(b"HTTP/1.1 302 Found\r\nLocation: http://example.com/a\r\nlocation: http://example.com/b\r\n\r\n", "location"), None);
}

fn consume_webhook_request(stream: &mut TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut length = 0;
    loop {
        let mut line = String::new();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length:") {
            length = value.trim().parse::<usize>().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
}

#[test]
fn webhook_lost_response_at_attempt_limit_stays_ambiguous_not_dead_lettered() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://127.0.0.1:{}/hook",
        listener.local_addr().unwrap().port()
    );
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        consume_webhook_request(&mut stream);
        // The receiver may have committed its effect before this disconnect.
    });
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS),
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    let events = ForgeEventBatch { events: Vec::new() };
    let request = DeliveryRequest {
        key: AsciiSlug::from_static("lost-response"),
        destination: dest.destination_slug,
        payload_root: dummy_digest(),
        events: &events,
    };
    let result = dest.dispatch_http(&request, dest.registration.retry_schedule.max_attempts);
    server.join().unwrap();
    assert_eq!(result.unwrap().0, DeliveryVerdict::AmbiguousTimeout);
    assert!(dest.dead_letters.list().is_empty());
    assert!(dest.acknowledged.lock().unwrap().is_empty());
}

#[test]
fn webhook_complete_ack_does_not_wait_for_connection_close() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://127.0.0.1:{}/hook",
        listener.local_addr().unwrap().port()
    );
    let (release, wait) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        consume_webhook_request(&mut stream);
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
            .unwrap();
        wait.recv_timeout(Duration::from_secs(2)).unwrap();
    });
    let mut dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS),
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    dest.timeout = Duration::from_millis(200);
    let events = ForgeEventBatch { events: Vec::new() };
    let request = DeliveryRequest {
        key: AsciiSlug::from_static("keep-alive-ack"),
        destination: dest.destination_slug,
        payload_root: dummy_digest(),
        events: &events,
    };
    let result = dest.dispatch_http(&request, 1);
    release.send(()).unwrap();
    server.join().unwrap();
    assert_eq!(result.unwrap().0, DeliveryVerdict::Accepted);
}

#[test]
fn webhook_cache_does_not_claim_durable_receiver_idempotency() {
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration("http://example.com/hook", SsrfPolicy::STRICT),
        SsrfPolicy::STRICT,
        DeadLetterQueue::new(),
    );
    assert_eq!(
        <WebhookDeliveryDestination as OutboxDestination<Cx>>::idempotency(&dest),
        DownstreamIdempotency::Weak
    );
}

#[test]
fn webhook_key_only_entry_point_refuses_instead_of_fabricating_events() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!(
        "http://127.0.0.1:{}/hook",
        listener.local_addr().unwrap().port()
    );
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS),
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    let error = dest
        .deliver_simple(AsciiSlug::from_static("missing-payload"), 1)
        .unwrap_err();
    assert!(error.starts_with("EvidenceMissing:"));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn webhook_real_events_reach_http_receiver_unchanged_on_retry() {
    use fgit_forge::{
        AggregateId, AggregateVersion, ForgeEvent, ForgeEventPayload, PullRequestNumber,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://127.0.0.1:{}/hook",
        listener.local_addr().unwrap().port()
    );
    let receiver = thread::spawn(move || {
        let mut deliveries = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut length = 0;
            let mut signature = String::new();
            let mut attempt = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.strip_prefix("Content-Length:") {
                    length = value.trim().parse::<usize>().unwrap();
                }
                if let Some(value) = line.strip_prefix("X-FrankenGit-Signature-256:") {
                    signature = value.trim().to_owned();
                }
                if let Some(value) = line.strip_prefix("X-FrankenGit-Attempt:") {
                    attempt = value.trim().to_owned();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            deliveries.push((body, signature, attempt));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .unwrap();
        }
        deliveries
    });
    let dest = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("test-webhook"),
        test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS),
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    let events = ForgeEventBatch {
        events: vec![ForgeEvent {
            aggregate: AggregateId::PullRequest(PullRequestNumber::try_new(11).unwrap()),
            version: AggregateVersion::try_new(2).unwrap(),
            payload: ForgeEventPayload::PullRequestClosed { withdrawn: true },
        }],
    };
    let request = DeliveryRequest {
        key: AsciiSlug::from_static("real-event-retry"),
        destination: dest.destination_slug,
        payload_root: fgit_admission::evidence::evidence_root(&events).unwrap(),
        events: &events,
    };
    for attempt in 1..=2 {
        assert_eq!(
            dest.deliver_request(&request, attempt).unwrap().0,
            "Accepted"
        );
    }
    let deliveries = receiver.join().unwrap();
    let expected = payload::encode(&request).unwrap();
    assert_eq!(deliveries[0].0, expected.as_bytes());
    assert_eq!(deliveries[1].0, deliveries[0].0);
    assert_eq!(deliveries[1].1, deliveries[0].1);
    assert_eq!(deliveries[0].2, "1");
    assert_eq!(deliveries[1].2, "2");
    let tag_bytes = hex::decode(deliveries[0].1.strip_prefix("sha256=").unwrap()).unwrap();
    let tag: [u8; 32] = tag_bytes.try_into().unwrap();
    assert!(test_secret().verify(&deliveries[0].0, &tag));
    assert!(expected.contains("\"events_count\":1"));
    assert!(expected.contains("\"canonical_frame_hex\":"));
}

#[test]
fn dual_secret_rotation_window_emits_previous_signature_only_inside_window() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/rotation-hook");

    let receiver = thread::spawn(move || {
        let mut received = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut length = 0usize;
            let mut primary = String::new();
            let mut previous: Option<String> = None;
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    break;
                }
                if let Some(val) = trimmed.strip_prefix("Content-Length:") {
                    length = val.trim().parse().unwrap();
                } else if let Some(val) = trimmed.strip_prefix("X-FrankenGit-Signature-256:") {
                    primary = val.trim().to_owned();
                } else if let Some(val) =
                    trimmed.strip_prefix("X-FrankenGit-Signature-256-Previous:")
                {
                    previous = Some(val.trim().to_owned());
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            received.push((body, primary, previous));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
            stream.flush().unwrap();
        }
        received
    });

    let old_secret = test_secret();
    let new_secret = WebhookSecret::new(vec![0xCD; 32]).unwrap();
    let events = ForgeEventBatch {
        events: vec![ForgeEvent {
            aggregate: AggregateId::PullRequest(PullRequestNumber::try_new(7).unwrap()),
            version: AggregateVersion::FIRST,
            payload: ForgeEventPayload::PullRequestClosed { withdrawn: true },
        }],
    };
    let payload_root = fgit_admission::evidence::evidence_root(&events).unwrap();
    // Deliveries read the wall clock, so the windows are placed around it. The
    // exact last second is covered by fgit-forge's webhook_ssrf_corpus.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Before rotation (unrotated twin): only primary header under old_secret, NO previous header.
    let reg_before = test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS);
    let dest_before = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("rot-webhook"),
        reg_before,
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    let req1 = DeliveryRequest {
        key: AsciiSlug::from_static("rot-before"),
        destination: dest_before.destination_slug,
        payload_root,
        events: &events,
    };
    assert_eq!(
        dest_before.dispatch_http(&req1, 1).unwrap().0,
        DeliveryVerdict::Accepted
    );

    // 2. Inside rotation window (one hour from now): primary=new_secret AND previous=old_secret.
    let mut reg_rotated = test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS);
    reg_rotated.secrets.rotate(new_secret.clone(), 3_600, now);
    let dest_rotated = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("rot-webhook"),
        reg_rotated,
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    let req2 = DeliveryRequest {
        key: AsciiSlug::from_static("rot-during"),
        destination: dest_rotated.destination_slug,
        payload_root,
        events: &events,
    };
    assert_eq!(
        dest_rotated.dispatch_http(&req2, 1).unwrap().0,
        DeliveryVerdict::Accepted
    );

    // 3. After rotation window expiry (closed 100 s ago): primary=new_secret, NO previous header.
    let mut reg_expired = test_registration(&url, SsrfPolicy::PERMISSIVE_FOR_TESTS);
    reg_expired
        .secrets
        .rotate(new_secret.clone(), 100, now - 200);
    let dest_expired = WebhookDeliveryDestination::new(
        AsciiSlug::from_static("rot-webhook"),
        reg_expired,
        SsrfPolicy::PERMISSIVE_FOR_TESTS,
        DeadLetterQueue::new(),
    );
    let req3 = DeliveryRequest {
        key: AsciiSlug::from_static("rot-after"),
        destination: dest_expired.destination_slug,
        payload_root,
        events: &events,
    };
    assert_eq!(
        dest_expired.dispatch_http(&req3, 1).unwrap().0,
        DeliveryVerdict::Accepted
    );

    let parse_sig = |header: &str| -> [u8; 32] {
        let bytes = hex::decode(header.strip_prefix("sha256=").unwrap()).unwrap();
        bytes.try_into().unwrap()
    };

    let received = receiver.join().unwrap();
    assert_eq!(received.len(), 3);

    // Delivery 1: unrotated -> primary verifies old_secret only, previous is None.
    assert!(old_secret.verify(&received[0].0, &parse_sig(&received[0].1)));
    assert!(!new_secret.verify(&received[0].0, &parse_sig(&received[0].1)));
    assert!(received[0].2.is_none());

    // Delivery 2: inside window -> primary verifies new_secret AND previous verifies old_secret.
    assert!(new_secret.verify(&received[1].0, &parse_sig(&received[1].1)));
    assert!(!old_secret.verify(&received[1].0, &parse_sig(&received[1].1)));
    let prev_hdr = received[1]
        .2
        .as_deref()
        .expect("previous signature header must be present inside rotation window");
    assert!(old_secret.verify(&received[1].0, &parse_sig(prev_hdr)));
    assert!(!new_secret.verify(&received[1].0, &parse_sig(prev_hdr)));

    // Delivery 3: after expiry -> primary verifies new_secret only, previous is None.
    assert!(new_secret.verify(&received[2].0, &parse_sig(&received[2].1)));
    assert!(!old_secret.verify(&received[2].0, &parse_sig(&received[2].1)));
    assert!(received[2].2.is_none());
}
