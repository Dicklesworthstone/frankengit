use super::*;

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::Barrier;

use fgit_crypto::sha256_digest;
use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};
use fgit_wire::smart_http::{HttpLimits, head};

use super::super::credentials::{Binding, CredentialSource};
use super::super::{RepositoryHttpService, RepositoryHttpServices, serve_connection_with_routes};
use crate::node_lanes::NodeLanes;
use crate::{NodeConfig, PushQuota, WriterGate};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-http-metrics-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write_private(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&path)
            .unwrap()
            .write_all(contents.as_bytes())
            .unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_profile(
    scratch: &Scratch,
    route: &str,
    token: &str,
    scopes: &str,
    metrics: Arc<MetricsRegistry>,
) -> (Profile, TenantId, RepositoryId, PrincipalId) {
    let tenant = TenantId::from_bytes([0x11; 16]);
    let repository = RepositoryId::from_bytes([0x22; 16]);
    let incarnation = RepositoryIncarnationId::from_bytes([0x33; 16]);
    let principal = PrincipalId::from_bytes([0x44; 16]);
    let binding = Binding {
        tenant,
        repository,
        incarnation,
    };
    let digest: String = sha256_digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let creds_path = scratch.write_private(
        "credentials",
        &format!(
            "frankengit-http-credentials-v1 {tenant} {repository} {incarnation}\n{digest} {principal} {scopes}\n"
        ),
    );
    let root = scratch.0.join("storage-root");
    fs::create_dir_all(&root).unwrap();
    let config =
        NodeConfig::new(root, tenant, repository).with_expected_repository_incarnation(incarnation);
    let writers = Arc::new(WriterGate::with_wait_histogram(
        1,
        metrics.writer_wait_histogram(),
    ));
    let profile = Profile {
        nodes: Arc::new(NodeLanes::new(config.clone(), 0, "metrics test")),
        identity_nodes: None,
        config,
        route: route.as_bytes().to_vec(),
        credentials: CredentialSource::File {
            path: creds_path,
            binding,
        },
        services: RepositoryHttpServices::NONE.with(RepositoryHttpService::Source, true),
        #[cfg(unix)]
        lfs: None,
        http: HttpLimits::default(),
        maximum_response_bytes: 128 * 1024,
        timeout: GitDaemonSessionTimeout::DEFAULT,
        quota: Arc::new(PushQuota::default()),
        outcome_quota: Arc::new(PushQuota::default()),
        source_quota: Arc::new(PushQuota::default()),
        writers,
    };
    (profile, tenant, repository, principal)
}

#[test]
fn prometheus_encoder_escapes_help_and_labels_and_formats_micros_without_floats() {
    let mut enc = PrometheusEncoder::new();
    enc.help("test_metric", "line1\nwith\\slash");
    enc.metric_type("test_metric", "counter");
    enc.sample_u64("test_metric", &[("k", "a\"b\\c\nd")], 42);
    enc.sample_micros_as_seconds("test_dur_seconds", &[], 1_005_007);
    enc.sample_micros_as_seconds("test_dur_seconds", &[], 250);
    let rendered = enc.finish();
    assert!(rendered.contains("# HELP test_metric line1\\nwith\\\\slash\n"));
    assert!(rendered.contains("# TYPE test_metric counter\n"));
    assert!(rendered.contains("test_metric{k=\"a\\\"b\\\\c\\nd\"} 42\n"));
    assert!(rendered.contains("test_dur_seconds 1.005007\n"));
    assert!(rendered.contains("test_dur_seconds 0.000250\n"));
}

#[test]
fn index_maintenance_series_exist_only_where_maintenance_is_configured() {
    use crate::index_maintenance::IndexKind;
    let metrics = MetricsRegistry::new();
    assert!(
        !metrics
            .render_prometheus(0, 0)
            .contains("index_maintenance")
    );
    assert_eq!(metrics.index_maintenance_notice("source_index_stale"), None);
    metrics.observe_index_maintenance(
        [IndexKind::Lexical, IndexKind::Symbols]
            .map(MaintenanceStatus::new)
            .to_vec(),
    );
    let rendered = metrics.render_prometheus(0, 0);
    for sample in [
        "# TYPE frankengit_index_maintenance_running gauge\n",
        "frankengit_index_maintenance_running{index=\"lexical\"} 1\n",
        "frankengit_index_maintenance_running{index=\"symbols\"} 1\n",
        "# TYPE frankengit_index_maintenance_interruptions_total counter\n",
        "frankengit_index_maintenance_interruptions_total{index=\"symbols\"} 0\n",
    ] {
        assert!(rendered.contains(sample), "{sample}: {rendered}");
    }
    assert_eq!(metrics.index_maintenance_notice("source_index_stale"), None);
}

#[test]
#[cfg(target_os = "linux")]
fn workflow_service_series_exist_only_where_a_workflow_service_runs() {
    let metrics = MetricsRegistry::new();
    assert!(!metrics.render_prometheus(0, 0).contains("workflow_service"));
    metrics.observe_workflow_service(WorkflowServiceStatus::default());
    let rendered = metrics.render_prometheus(0, 0);
    for sample in [
        "# TYPE frankengit_workflow_service_running gauge\n",
        "frankengit_workflow_service_running 1\n",
        "# TYPE frankengit_workflow_service_interruptions_total counter\n",
        "frankengit_workflow_service_interruptions_total 0\n",
    ] {
        assert!(rendered.contains(sample), "{sample}: {rendered}");
    }
}

#[test]
fn closed_label_enumerations_and_exhaustive_status_to_refusal_cause_mapping() {
    assert_eq!(ServiceClass::ALL.len(), 10);
    assert_eq!(RequestOutcome::ALL.len(), 2);
    assert_eq!(RefusalCause::ALL.len(), 17);
    assert_eq!(StorageComponent::ALL.len(), 4);
    assert_eq!(ImportOutcome::ALL.len(), 2);

    // Every non-2xx Status maps to a unique closed RefusalCause label.
    let mut seen = BTreeSet::new();
    for status in [
        Status::BadRequest,
        Status::Unauthorized,
        Status::Forbidden,
        Status::NotFound,
        Status::Conflict,
        Status::Precondition,
        Status::TooLarge,
        Status::HeaderTooLarge,
        Status::MediaType,
        Status::RangeNotSatisfiable,
        Status::Method,
        Status::Expectation,
        Status::Timeout,
        Status::RateLimited,
        Status::Unavailable,
        Status::CrossSite,
        Status::ProxyAuthRefused,
    ] {
        let cause = RefusalCause::from_status(status).expect("non-2xx status must map");
        assert!(
            seen.insert(cause.as_label()),
            "duplicate cause label for {status:?}"
        );
    }
    assert_eq!(seen.len(), RefusalCause::ALL.len());
    for ok_status in [Status::Success, Status::NoContent, Status::PartialContent] {
        assert_eq!(RefusalCause::from_status(ok_status), None);
    }
}

#[test]
fn metrics_access_control_refuses_unauth_non_loopback_permits_operator_and_loopback_and_discloses_nothing()
 {
    let scratch = Scratch::new();
    let token = "a".repeat(64);
    let metrics = Arc::new(MetricsRegistry::new());
    let (profile, tenant, repo, principal) = test_profile(
        &scratch,
        "/secret-org/secret-repo.git",
        &token,
        "read,receive",
        Arc::clone(&metrics),
    );
    let routes = Profiles::Single(profile);
    let deadline = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::FLAT,
    );

    // Helper invoking serve_metrics_request with explicit peer IP and loopback policy.
    let call = |raw: &[u8], peer: IpAddr, allow_loopback: bool| -> (Result<(), Status>, String) {
        let parsed = head::parse(raw, HttpLimits::default()).unwrap().unwrap();
        let mut out = Vec::new();
        let ctx = MetricsRequestContext {
            ingress: routes.first(),
            routes: Some(&routes),
            metrics: &metrics,
            peer_ip: Some(peer),
            allow_loopback_unauth: allow_loopback,
        };
        let res = serve_metrics_request(
            &ctx,
            &parsed,
            &raw[..parsed.consumed],
            &raw[parsed.consumed..],
            &mut out,
            &deadline,
        );
        (res, String::from_utf8(out).unwrap())
    };

    let unauth_req = b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let auth_req = format!(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
    );
    let non_loopback = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 1. Non-loopback unauthenticated read is refused (401), even when loopback unauth is enabled.
    let (res, resp) = call(unauth_req, non_loopback, true);
    assert_eq!(res, Err(Status::Unauthorized));
    assert!(resp.starts_with("HTTP/1.1 401 "), "{resp}");
    assert!(resp.contains("WWW-Authenticate: Bearer realm=\"frankengit\""));
    assert!(!resp.contains("frankengit_http_requests_total"));

    // 2. Main listener unauthenticated read from loopback is ALSO refused (allow_loopback=false).
    let (res, resp) = call(unauth_req, loopback, false);
    assert_eq!(res, Err(Status::Unauthorized));
    assert!(resp.starts_with("HTTP/1.1 401 "), "{resp}");

    // 3. Permitted twin A: loopback read on dedicated loopback listener (allow_loopback=true).
    let (res, loopback_resp) = call(unauth_req, loopback, true);
    assert_eq!(res, Ok(()));
    assert!(
        loopback_resp.starts_with("HTTP/1.1 200 "),
        "{loopback_resp}"
    );
    assert!(loopback_resp.contains("text/plain; version=0.0.4; charset=utf-8"));
    assert!(loopback_resp.contains("frankengit_http_refusals_total{cause=\"unauthorized\"} 2\n"));

    // 4. Permitted twin B: authenticated operator bearer read from non-loopback peer.
    let (res, operator_resp) = call(auth_req.as_bytes(), non_loopback, false);
    assert_eq!(res, Ok(()));
    assert!(
        operator_resp.starts_with("HTTP/1.1 200 "),
        "{operator_resp}"
    );
    assert!(operator_resp.contains("frankengit_process_uptime_seconds "));
    assert!(operator_resp.contains("frankengit_build_info{build_sha="));

    // 5. Privacy non-disclosure scan: zero repository/tenant/principal/token leaks!
    for forbidden in [
        "secret-org",
        "secret-repo",
        &tenant.to_string(),
        &repo.to_string(),
        &principal.to_string(),
        &token,
    ] {
        assert!(
            !operator_resp.contains(forbidden) && !loopback_resp.contains(forbidden),
            "exposition leaked sensitive identifier {forbidden}"
        );
    }
    routes.close().unwrap();
}

#[test]
fn off_path_sampler_collects_storage_volume_imports_and_backup_age() {
    let scratch = Scratch::new();
    let root = scratch.0.join("repo-root");
    fs::create_dir_all(root.join("objects")).unwrap();
    fs::create_dir_all(root.join("indexes")).unwrap();
    fs::write(root.join("authority.fsqlite"), vec![1_u8; 1024]).unwrap();
    fs::write(root.join("objects/pack-001.pack"), vec![2_u8; 2048]).unwrap();
    fs::write(root.join("indexes/lexical.idx"), vec![3_u8; 512]).unwrap();
    fs::write(root.join("misc.meta"), vec![4_u8; 128]).unwrap();

    let imports_dir = scratch.0.join("imports");
    fs::create_dir_all(&imports_dir).unwrap();
    fs::write(
        imports_dir.join("imp1.json"),
        "{\"type\":\"git_bundle_import\",\"outcome\":\"ok\"}",
    )
    .unwrap();
    fs::write(
        imports_dir.join("imp2.json"),
        "{\"type\":\"git_bundle_import\",\"outcome\":\"failed\"}",
    )
    .unwrap();

    let backup_file = scratch.0.join("latest-backup.json");
    let now = 1_800_100_000_u64;
    fs::write(
        &backup_file,
        format!("{{\"created_at_unix\":{}}}", now - 97_200),
    )
    .unwrap();

    let cfg = HttpMetricsConfig {
        listen_address: None,
        import_receipts_dir: Some(imports_dir),
        backup_receipt_path: Some(backup_file),
        sample_interval: Duration::from_secs(30),
        bound_address: None,
    };
    let sample = collect_storage_sample(&[root], &cfg, now);
    assert!(!sample.had_error);
    assert_eq!(sample.authority_bytes, 1024);
    assert_eq!(sample.objects_bytes, 2048);
    assert_eq!(sample.indexes_bytes, 512);
    assert_eq!(sample.other_bytes, 128);
    #[cfg(unix)]
    assert!(sample.volume_total_bytes > 0);
    assert_eq!(sample.imports_ok, 1);
    assert_eq!(sample.imports_failed, 1);
    assert!(sample.backup_present);
    assert_eq!(sample.backup_latest_age_secs, 97_200);
}

/// A large stock push first sends a standalone flush RPC. Give the listener
/// one mutation slot so that charging either probe breaks the next push.
/// Exercise the real listener and the shared quota, not just node intake.
#[test]
fn stock_receive_probes_preserve_the_mutation_slot_and_push_counter() {
    use fgit_types::{GitHashAlgorithm, HeadGeneration};
    use fgit_wire::{Packet, WireLimits, encode_packets};

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let config = NodeConfig::new(
            scratch.0.join("repository"),
            TenantId::from_bytes([0x11; 16]),
            RepositoryId::from_bytes([0x22; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(1);
        let (mut node, _) = crate::OneNode::init(config).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let token = "a".repeat(64);
        let mut profile = node
            .smart_http_profile(
                CredentialSource::Static {
                    digest: sha256_digest(token.as_bytes()),
                    principal: PrincipalId::from_bytes([0x44; 16]),
                },
                RepositoryHttpServices::NONE.with(RepositoryHttpService::Receive, true),
                1,
            )
            .unwrap();
        Arc::get_mut(&mut profile.quota).unwrap().limit.max_events = 1;
        let metrics = Arc::new(MetricsRegistry::new());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let route = std::str::from_utf8(&profile.route).unwrap();
        let post = |framing: &str, body: &[u8]| {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (stream, _) = listener.accept().unwrap();
            let timeout = Some(Duration::from_secs(30));
            client.set_read_timeout(timeout).unwrap();
            client.set_write_timeout(timeout).unwrap();
            write!(
                client,
                "POST {route}/git-receive-pack HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-git-receive-pack-request\r\n{framing}\r\n\r\n"
            )
            .unwrap();
            client.write_all(body).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let deadline = GitDaemonSessionDeadline::new(
                GitDaemonSessionTimeout::DEFAULT,
                GitDaemonSessionWorkScaling::FLAT,
            );
            super::super::serve_connection_with_routes_and_metrics(
                stream,
                deadline,
                &profile,
                None,
                Some(&metrics),
            );
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            response
        };
        let chunked = "Transfer-Encoding: chunked";
        for response in [
            post("Content-Length: 4", b"0000"),
            post(chunked, b"1\r\n0\r\n3\r\n000\r\n0\r\n\r\n"),
        ] {
            assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
            assert!(response.ends_with("\r\n\r\n"), "{response}");
        }
        assert_eq!(metrics.pushes_accepted.load(Ordering::Relaxed), 0);

        // A delete of an absent tag is a real command with a report-status
        // outcome. Chunked framing must still charge it exactly once.
        let zero = "00".repeat(format.digest_len());
        let command = format!(
            "{zero} {zero} refs/tags/absent\0report-status delete-refs object-format={}",
            format.as_str()
        );
        let bytes = encode_packets(
            &[Packet::Data(command.into_bytes()), Packet::Flush],
            &WireLimits::default(),
        )
        .unwrap();
        let mut wire = format!("{:x}\r\n", bytes.len()).into_bytes();
        wire.extend_from_slice(&bytes);
        wire.extend_from_slice(b"\r\n0\r\n\r\n");
        let response = post(chunked, &wire);
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(response.contains("ok refs/tags/absent"), "{response}");
        assert_eq!(metrics.pushes_accepted.load(Ordering::Relaxed), 1);

        // A chunked non-probe is checked before its Git parser, even with a
        // matching flush prefix. A known push is refused before 100 Continue.
        for response in [
            post(chunked, b"4\r\n0000\r\n1\r\nx\r\n0\r\n\r\n"),
            post(
                &format!("Content-Length: {}\r\nExpect: 100-continue", bytes.len()),
                &bytes,
            ),
        ] {
            assert!(response.starts_with("HTTP/1.1 429 "), "{response}");
        }
        assert_eq!(metrics.pushes_accepted.load(Ordering::Relaxed), 1);
        profile.nodes.close().unwrap();
        node.shutdown().unwrap();
    }
}

#[test]
fn blocked_storage_sampler_adds_no_latency_or_blocking_to_http_requests() {
    // Acceptance Criterion 4: serve real HTTP requests while storage/disk
    // sampling is completely blocked on a barrier; requests finish immediately
    // with zero dependency on the sampler thread.
    let scratch = Scratch::new();
    let token = "a".repeat(64);
    let metrics = Arc::new(MetricsRegistry::new());
    let (profile, _, _, _) = test_profile(
        &scratch,
        "/tenant/repo.git",
        &token,
        "read",
        Arc::clone(&metrics),
    );
    let root = profile.config.storage_root.clone();
    let routes = Arc::new(Profiles::Single(profile));

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_hook = Arc::clone(&entered);
    let release_hook = Arc::clone(&release);
    let called = Arc::new(AtomicBool::new(false));
    let called_hook = Arc::clone(&called);

    let mut sampler = MetricsSampler::start_with_hook(
        Arc::clone(&metrics),
        Arc::new(std::sync::RwLock::new(vec![root])),
        HttpMetricsConfig {
            sample_interval: Duration::from_millis(50),
            ..HttpMetricsConfig::default()
        },
        Some(Arc::new(move || {
            if !called_hook.swap(true, Ordering::SeqCst) {
                entered_hook.wait();
                release_hook.wait();
            }
        })),
    );

    // Wait until the background sampler thread is provably blocked inside sampling.
    entered.wait();

    let started = Instant::now();
    let req_bytes = format!(
        "GET /api/v1/repositories HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
    );
    let deadline = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::FLAT,
    );
    for _ in 0..20 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let routes_ref = Arc::clone(&routes);
        let d = deadline.clone();
        let response = std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                serve_connection_with_routes(stream, d, routes_ref.first(), Some(&routes_ref))
            });
            let mut client = TcpStream::connect(addr).unwrap();
            client.write_all(req_bytes.as_bytes()).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut body = String::new();
            client.read_to_string(&mut body).unwrap();
            assert!(server.join().unwrap());
            body
        });
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "20 HTTP requests while sampler was blocked took too long: {elapsed:?}"
    );

    // Release the blocked sampler and verify clean shutdown.
    release.wait();
    sampler.stop_and_join();
    assert!(metrics.sampled.samples_total.load(Ordering::Relaxed) >= 1);
    routes.close().unwrap();
}

#[test]
fn writer_gate_wait_histogram_records_real_contention_wait_time() {
    let metrics = Arc::new(MetricsRegistry::new());
    let gate = Arc::new(WriterGate::with_wait_histogram(
        1,
        metrics.writer_wait_histogram(),
    ));
    let deadline = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let first = gate.acquire(&deadline).unwrap();
    let gate_bg = Arc::clone(&gate);
    let d_bg = deadline.clone();
    let waiter = thread::spawn(move || {
        let _second = gate_bg.acquire(&d_bg).unwrap();
    });
    thread::sleep(Duration::from_millis(15));
    drop(first);
    waiter.join().unwrap();

    let rendered = metrics.render_prometheus(3, 7);
    assert!(
        rendered.contains("frankengit_writer_gate_wait_seconds_count 2\n"),
        "{rendered}"
    );
    assert!(rendered.contains("frankengit_pack_cache_hits_total 3\n"));
    assert!(rendered.contains("frankengit_pack_cache_misses_total 7\n"));
    let (_, count, sum_micros) = metrics.writer_wait.snapshot();
    assert_eq!(count, 2);
    assert!(
        sum_micros >= 10_000,
        "expected >=10ms contention wait, got {sum_micros}us"
    );
}

#[test]
fn sampler_refuses_symlink_storage_roots_and_parses_receipt_json_strictly() {
    // 1. classify_import_receipt_text uses strict RFC 8259 parsing: refuses malformed JSON,
    //    trailing garbage, and duplicate keys; ignores string-embedded fake tokens.
    assert_eq!(
        classify_import_receipt_text("{\"type\":\"git_bundle_import\",\"outcome\":\"ok\"}"),
        ImportOutcome::Ok
    );
    assert_eq!(
        classify_import_receipt_text("{\"type\":\"git_bundle_import\"}"),
        ImportOutcome::Ok
    );
    assert_eq!(
        classify_import_receipt_text(
            "{\"outcome\":\"ok\",\"note\":\"ignored \\\"outcome\\\":\\\"failed\\\" inside string\"}"
        ),
        ImportOutcome::Ok
    );
    assert_eq!(
        classify_import_receipt_text("{\"outcome\":\"ok\"} trailing-garbage"),
        ImportOutcome::Failed
    );
    assert_eq!(
        classify_import_receipt_text("not-json \"outcome\":\"ok\""),
        ImportOutcome::Failed
    );
    assert_eq!(
        classify_import_receipt_text("{\"type\":\"git_bundle_import\",\"outcome\":\"failed\"}"),
        ImportOutcome::Failed
    );
    assert_eq!(
        classify_import_receipt_text("{\"type\":\"git_bundle_import\",\"outcome\":123}"),
        ImportOutcome::Failed
    );
    assert_eq!(
        classify_import_receipt_text("{\"outcome\":\"failed\",\"outcome\":\"ok\"}"),
        ImportOutcome::Failed
    );

    // 2. Backup receipt timestamp ignores spoofed string-embedded keys and reads real top-level
    //    field.
    let scratch = Scratch::new();
    let real_root = scratch.0.join("real-root");
    fs::create_dir_all(&real_root).unwrap();
    fs::write(real_root.join("authority.fsqlite"), vec![7_u8; 256]).unwrap();

    let now = 1_800_100_000_u64;
    let backup_file = scratch.0.join("spoofed-backup.json");
    fs::write(
        &backup_file,
        format!(
            "{{\"note\":\"fake \\\"created_at_unix\\\": {}\",\"created_at_unix\":{}}}\n",
            now - 1,
            now - 50_000
        ),
    )
    .unwrap();
    let cfg = HttpMetricsConfig {
        listen_address: None,
        import_receipts_dir: None,
        backup_receipt_path: Some(backup_file),
        sample_interval: Duration::from_secs(30),
        bound_address: None,
    };
    let ok_sample = collect_storage_sample(std::slice::from_ref(&real_root), &cfg, now);
    assert!(!ok_sample.had_error);
    assert_eq!(ok_sample.authority_bytes, 256);
    assert!(ok_sample.backup_present);
    assert_eq!(ok_sample.backup_latest_age_secs, 50_000);

    // 3. Symlink storage root is refused (marks had_error, does not walk target or statvfs it).
    #[cfg(unix)]
    {
        let symlink_root = scratch.0.join("symlink-root");
        std::os::unix::fs::symlink(&real_root, &symlink_root).unwrap();
        let sym_sample =
            collect_storage_sample(&[symlink_root], &HttpMetricsConfig::default(), now);
        assert!(sym_sample.had_error);
        assert_eq!(sym_sample.authority_bytes, 0);
        assert_eq!(sym_sample.volume_total_bytes, 0);
    }
}

#[test]
fn backup_completeness_and_restore_drill_metrics_enforce_v1_unknown_v2_incomplete_and_route_scoping()
 {
    let scratch = Scratch::new();
    let now = 1_800_100_000_u64;
    let receipt_path = scratch.0.join("latest-receipt.json");
    let cfg = HttpMetricsConfig {
        listen_address: None,
        import_receipts_dir: None,
        backup_receipt_path: Some(receipt_path.clone()),
        sample_interval: Duration::from_secs(30),
        bound_address: None,
    };

    // 1. Legacy v1 receipt without `complete` -> completeness unknown, complete_present=0.
    fs::write(
        &receipt_path,
        format!(
            "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":1,\"created_at_unix\":{}}}\n",
            now - 120
        ),
    )
    .unwrap();
    let s_v1 = collect_storage_sample(&[], &cfg, now);
    assert!(s_v1.backup_present);
    assert!(!s_v1.backup_complete);
    assert_eq!(s_v1.backup_completeness, BackupCompleteness::Unknown);
    assert!(!s_v1.backup_complete_present);
    let m_v1 = MetricsRegistry::new();
    m_v1.apply_sample(&s_v1);
    let txt_v1 = m_v1.render_prometheus(0, 0);
    assert!(
        txt_v1.contains("frankengit_backup_complete 0\n"),
        "{txt_v1}"
    );
    assert!(
        txt_v1.contains("frankengit_backup_completeness_state{state=\"unknown\"} 1\n"),
        "{txt_v1}"
    );
    assert!(
        txt_v1.contains("frankengit_backup_complete_present 0\n"),
        "{txt_v1}"
    );

    // 2. Incomplete v2 receipt preserves older complete timestamp & exposes failed/unproven routes.
    fs::write(
        &receipt_path,
        format!(
            concat!(
                "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":2,",
                "\"created_at_unix\":{},\"complete\":false,\"last_complete_created_at_unix\":{},",
                "\"omitted\":[{{\"scope\":\"/org/alpha.git\",\"item\":\"custody_payloads\",\"reason\":\"missing\"}}],",
                "\"restore_drill\":{{\"status\":\"failed\",\"selected_route\":\"/org/alpha.git\",\"max_unproven_days\":7,\"detail\":\"bad sha\"}},",
                "\"repositories\":[",
                "{{\"route\":\"/org/alpha.git\",\"complete\":false,\"last_proven_restore_unix\":{},\"last_restore_drill_status\":\"failed\",\"last_restore_drill_detail\":\"bad sha\"}},",
                "{{\"route\":\"/org/beta.git\",\"complete\":true,\"last_proven_restore_unix\":{},\"last_restore_drill_status\":\"passed\"}}",
                "]}}\n"
            ),
            now - 60,
            now - 100_000,
            now - 100_000,
            now - 700_000,
        ),
    )
    .unwrap();
    let s_inc = collect_storage_sample(&[], &cfg, now);
    assert!(s_inc.backup_present);
    assert!(!s_inc.backup_complete);
    assert_eq!(s_inc.backup_completeness, BackupCompleteness::Incomplete);
    assert!(s_inc.backup_complete_present);
    assert_eq!(s_inc.backup_latest_age_secs, 60);
    assert_eq!(s_inc.backup_latest_complete_age_secs, 100_000);
    assert_eq!(s_inc.backup_restore_drill_failed_repos, 1);
    assert_eq!(s_inc.backup_restore_drill_unproven_repos, 1);

    let m_inc = MetricsRegistry::new();
    m_inc.apply_sample(&s_inc);
    // Loopback operator sees both affected routes.
    let txt_lb = m_inc.render_prometheus_with_joint_budget(0, 0, None, None);
    assert!(txt_lb.contains("frankengit_backup_latest_complete_age_seconds 100000\n"));
    assert!(txt_lb.contains("frankengit_backup_restore_drill_failed_repositories 1\n"));
    assert!(txt_lb.contains("frankengit_backup_restore_drill_unproven_repositories 1\n"));
    assert!(txt_lb.contains(
        "frankengit_backup_restore_drill_repository_status{route=\"/org/alpha.git\",status=\"failed\"} 1\n"
    ));
    assert!(txt_lb.contains(
        "frankengit_backup_restore_drill_repository_status{route=\"/org/beta.git\",status=\"unproven\"} 1\n"
    ));

    // Main-listener caller authorized ONLY for /org/alpha.git never learns /org/beta.git exists.
    let alpha_only = BTreeSet::from(["/org/alpha.git".to_owned()]);
    let txt_alpha = m_inc.render_prometheus_with_joint_budget(0, 0, None, Some(&alpha_only));
    assert!(txt_alpha.contains(
        "frankengit_backup_restore_drill_repository_status{route=\"/org/alpha.git\",status=\"failed\"} 1\n"
    ));
    assert!(!txt_alpha.contains("/org/beta.git"));

    // 3. Healthy complete v2 receipt resets complete age and emits zero per-route series.
    fs::write(
        &receipt_path,
        format!(
            concat!(
                "{{\"type\":\"single_node_backup_receipt\",\"schema_version\":2,",
                "\"created_at_unix\":{},\"complete\":true,\"last_complete_created_at_unix\":{},",
                "\"omitted\":[],",
                "\"restore_drill\":{{\"status\":\"passed\",\"selected_route\":\"/org/alpha.git\",\"max_unproven_days\":7,\"detail\":\"ok\"}},",
                "\"repositories\":[",
                "{{\"route\":\"/org/alpha.git\",\"complete\":true,\"last_proven_restore_unix\":{},\"last_restore_drill_status\":\"passed\"}}",
                "]}}\n"
            ),
            now - 30,
            now - 30,
            now - 30,
        ),
    )
    .unwrap();
    let s_ok = collect_storage_sample(&[], &cfg, now);
    assert!(s_ok.backup_complete);
    assert_eq!(s_ok.backup_latest_complete_age_secs, 30);
    assert_eq!(s_ok.backup_restore_drill_failed_repos, 0);
    assert_eq!(s_ok.backup_restore_drill_unproven_repos, 0);
    let m_ok = MetricsRegistry::new();
    m_ok.apply_sample(&s_ok);
    let txt_ok = m_ok.render_prometheus(0, 0);
    assert!(txt_ok.contains("frankengit_backup_complete 1\n"));
    assert!(!txt_ok.contains("frankengit_backup_restore_drill_repository_status"));
}
