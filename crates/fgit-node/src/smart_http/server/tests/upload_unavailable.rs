use super::*;
use fgit_pack::{PackError, PackWriteError};

fn exchange_unavailable(profile: &Profile, request: &[u8]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let (socket, _) = listener.accept().unwrap();
            let deadline = GitDaemonSessionDeadline::new(
                profile.timeout,
                crate::GitDaemonSessionWorkScaling::FLAT,
            );
            serve_connection(socket, deadline, profile)
        });
        let mut peer = TcpStream::connect(address).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        peer.write_all(request).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        let mut response = String::new();
        peer.read_to_string(&mut response).unwrap();
        assert!(!worker.join().unwrap());
        response
    })
}

#[test]
fn unavailable_upload_discovery_and_fetch_are_reads_and_receive_keeps_retry_identity() {
    let mut profile = profile();
    // A regular file cannot contain a repository. Node lease always fails after
    // the normal route, credential, media type and push-key checks succeed.
    let path = std::env::current_exe()
        .unwrap()
        .join("unavailable-repository");
    profile.nodes = Arc::new(NodeLanes::new(
        NodeConfig::new(
            path,
            TenantId::from_bytes([1; 16]),
            RepositoryId::from_bytes([2; 16]),
        ),
        1,
        "Smart HTTP",
    ));
    let auth = format!("Authorization: {BASIC}\r\n");
    let discovery = format!(
        "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: local\r\n{auth}\r\n"
    );
    let fetch = format!(
        "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: local\r\n{auth}Content-Type: application/x-git-upload-pack-request\r\nContent-Length: 4\r\n\r\n0000"
    );
    let mut push = head(&format!("{auth}Idempotency-Key: stable-push\r\n"));
    push.extend_from_slice(b"0000");
    for (request, expected) in [
        (
            discovery.as_bytes(),
            "repository read unavailable; retry the fetch\n",
        ),
        (
            fetch.as_bytes(),
            "repository read unavailable; retry the fetch\n",
        ),
        (
            push.as_slice(),
            "repository operation unavailable; a push may already be committed; retry with the same Idempotency-Key\n",
        ),
    ] {
        let response = exchange_unavailable(&profile, request);
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(
            headers.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "{response}"
        );
        assert_eq!(body, expected);
        assert!(headers.contains(&format!("Content-Length: {}\r\n", body.len())));
    }
}

#[test]
fn only_the_typed_upload_session_deadline_gives_the_operator_flag() {
    let deadline = crate::NodeGitDaemonServeRefusal::from(
        crate::GitDaemonTransportRefusal::SessionDeadlineExceeded {
            operation: "private operation details",
        },
    );
    let database_deadline = crate::NodeGitDaemonServeRefusal::from(
        crate::NodePackMaterializationRefusal::BudgetClassExhausted {
            class: fgit_runtime::BudgetClass::Database,
            dimension: fgit_runtime::Exhaustion::Deadline,
            operation: "private database operation",
        },
    );
    for (refusal, expected) in [
        (
            NodeSmartHttpRefusal::from(deadline),
            "upload-pack session deadline exceeded; the operator can raise --session-timeout-secs\n",
        ),
        (
            NodeSmartHttpRefusal::from(database_deadline),
            "repository read unavailable; retry the fetch\n",
        ),
    ] {
        let mut response = Vec::new();
        write_error(
            &mut response,
            HttpVersion::Http11,
            Status::Unavailable,
            Some(UploadUnavailable::from_refusal(&refusal)),
        )
        .unwrap();
        let response = std::str::from_utf8(&response).unwrap();
        assert_eq!(response.split_once("\r\n\r\n").unwrap().1, expected);
    }
}

/// frankengit-ryqh: a configured serving bound cannot clear on retry, so its
/// public cause replaces the retry advice. A refusal that is not such a bound
/// (an unreadable stored object, a Database deadline) keeps the advice, and
/// never discloses its local cause.
#[test]
fn a_configured_serving_bound_gives_its_cause_and_other_reads_keep_retry_advice() {
    let unreadable_id = fgit_types::native::GitOid::from_hex(
        fgit_types::native::GitHashAlgorithm::Sha1,
        "1234567890123456789012345678901234567890",
    )
    .unwrap();
    let serve = |error: PackWriteError| {
        NodeSmartHttpRefusal::from(crate::NodeGitDaemonServeRefusal::from(
            crate::NodePackMaterializationRefusal::from(error),
        ))
    };
    let retry = "repository read unavailable; retry the fetch\n";
    for (refusal, expected) in [
        (
            serve(PackWriteError::Pack(PackError::ObjectSizeLimit {
                actual: 36_847_600,
                limit: 32 * 1024 * 1024,
            })),
            "an object of 36847600 bytes is over this server's per-object limit (32 MiB); the operator can raise the blob limit with fg serve --pack-max-blob-mib\n",
        ),
        (
            NodeSmartHttpRefusal::from(crate::NodePackMaterializationRefusal::from(
                PackWriteError::Pack(PackError::TotalExpandedLimit {
                    actual: 2 * 1024 * 1024,
                    limit: 1024 * 1024,
                }),
            )),
            "pack needs 2 MiB of objects, over this server's upload envelope (1 MiB of objects); the operator can raise it with fg serve --pack-max-expanded-mib\n",
        ),
        (
            serve(PackWriteError::CanonicalObjectUnreadable {
                id: unreadable_id,
                cause: "storage I/O failed",
            }),
            retry,
        ),
        (
            serve(PackWriteError::MissingCanonicalObject(unreadable_id)),
            retry,
        ),
        (serve(PackWriteError::TemporaryReadRefused), retry),
        (
            NodeSmartHttpRefusal::from(crate::NodeGitDaemonServeRefusal::from(
                crate::NodePackMaterializationRefusal::BudgetClassExhausted {
                    class: fgit_runtime::BudgetClass::Database,
                    dimension: fgit_runtime::Exhaustion::Deadline,
                    operation: "verify visible upload-pack graph",
                },
            )),
            retry,
        ),
    ] {
        let mut response = Vec::new();
        write_error(
            &mut response,
            HttpVersion::Http11,
            Status::Unavailable,
            Some(UploadUnavailable::from_refusal(&refusal)),
        )
        .unwrap();
        let response = std::str::from_utf8(&response).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(headers.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert_eq!(body, expected, "{refusal:?}");
        assert!(
            !body.contains("1234567890"),
            "no object identity is disclosed"
        );
    }
}

#[test]
fn upload_refusal_operator_log_retains_phase_response_boundary_and_typed_cause() {
    let transfer_deadline = NodeSmartHttpRefusal::from(crate::NodeGitDaemonServeRefusal::from(
        crate::NodePackMaterializationRefusal::BudgetClassExhausted {
            class: fgit_runtime::BudgetClass::Transfer,
            dimension: fgit_runtime::Exhaustion::Deadline,
            operation: "materialize selected git pack",
        },
    ));
    let before_fetch = format_upload_error(
        Operation::Rpc(Service::UploadPack),
        false,
        &transfer_deadline,
    );
    assert!(before_fetch.starts_with("Smart HTTP upload fetch refused before response: "));
    assert!(before_fetch.contains("materialize selected git pack"));
    assert!(before_fetch.contains("transfer"));
    assert!(before_fetch.contains("deadline"));

    let mid_stream = format_upload_error(
        Operation::Rpc(Service::UploadPack),
        true,
        &transfer_deadline,
    );
    assert!(mid_stream.starts_with("Smart HTTP upload fetch ended after starting response: "));
    assert!(mid_stream.contains("materialize selected git pack"));

    let discovery = format_upload_error(
        Operation::Discover(Service::UploadPack),
        false,
        &transfer_deadline,
    );
    assert!(discovery.starts_with("Smart HTTP upload discovery refused before response: "));

    let injected = NodeSmartHttpRefusal::from(crate::NodeGitDaemonServeRefusal::from(
        crate::GitDaemonTransportRefusal::Io {
            operation: "streaming upload response",
            source: io::Error::other("wire detail\r\nforged-log-line\x1b[31m"),
        },
    ));
    let sanitized = format_upload_error(Operation::Rpc(Service::UploadPack), true, &injected);
    assert!(
        !sanitized.chars().any(char::is_control),
        "operator log line must strip control characters: {sanitized:?}"
    );
    assert!(sanitized.contains("wire detail"));
    assert!(sanitized.contains("forged-log-line"));
}

#[test]
fn rate_limited_refusal_names_busy_reason_no_mutation_and_retry_after() {
    let refusal = NodeSmartHttpRefusal::ReceiveTransport(Box::new(
        crate::NodeReceiveTransportRefusal::QuotaContained {
            code: "combiner_overload_shed",
            expires_secs: 2,
        },
    ));
    let notice = RateLimitedNotice::from_refusal(&refusal).expect("notice extracted");
    let mut response = Vec::new();
    write_error_with_notice(
        &mut response,
        HttpVersion::Http11,
        Status::RateLimited,
        None,
        Some(notice),
    )
    .unwrap();
    let response = std::str::from_utf8(&response).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
    assert!(
        headers.lines().any(|line| line == "Retry-After: 2"),
        "{headers}"
    );
    assert_eq!(
        body,
        "server is busy (combiner_overload_shed); this push changed nothing; retry after 2s\n"
    );
    assert!(
        headers
            .lines()
            .any(|line| line == format!("Content-Length: {}", body.len())),
        "{headers}"
    );

    let mut default_response = Vec::new();
    write_error(
        &mut default_response,
        HttpVersion::Http11,
        Status::RateLimited,
        None,
    )
    .unwrap();
    let default_response = std::str::from_utf8(&default_response).unwrap();
    let (headers, body) = default_response.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
    assert!(
        headers.lines().any(|line| line == "Retry-After: 60"),
        "{headers}"
    );
    assert_eq!(
        body,
        "server is busy (too many requests); nothing was changed; retry after 60s\n"
    );
}
