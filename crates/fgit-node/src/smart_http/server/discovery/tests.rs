use super::*;

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fgit_crypto::sha256_digest;
use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};
use fgit_wire::smart_http::{HttpLimits, head};

use super::super::credentials::Binding;
use super::super::{RepositoryHttpService, RepositoryHttpServices, serve_connection_with_routes};
use crate::node_lanes::NodeLanes;
use crate::{
    GitDaemonSessionTimeout, GitDaemonSessionWorkScaling, NodeConfig, PushQuota, WriterGate,
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-http-discovery-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn credentials(&self, name: &str, binding: Binding, grants: &[(&str, &str)]) -> PathBuf {
        let path = self.0.join(name);
        private_write(&path, &table(binding, grants));
        path
    }

    fn replace(&self, path: &Path, contents: &str) {
        let replacement = self.0.join("replacement");
        private_write(&replacement, contents);
        fs::rename(replacement, path).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn binding(tenant: u8, incarnation: u8) -> Binding {
    Binding {
        tenant: TenantId::from_bytes([tenant; 16]),
        repository: RepositoryId::from_bytes([2; 16]),
        incarnation: RepositoryIncarnationId::from_bytes([incarnation; 16]),
    }
}

fn table(binding: Binding, grants: &[(&str, &str)]) -> String {
    let mut contents = format!(
        "frankengit-http-credentials-v1 {} {} {}\n",
        binding.tenant, binding.repository, binding.incarnation,
    );
    for (token, scopes) in grants {
        let digest: String = sha256_digest(token.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let _ = std::fmt::Write::write_fmt(
            &mut contents,
            format_args!("{digest} {} {scopes}\n", PrincipalId::from_bytes([4; 16])),
        );
    }
    contents
}

fn private_write(path: &Path, contents: &str) {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .unwrap()
        .write_all(contents.as_bytes())
        .unwrap();
}

fn profile(path: &str, credentials: PathBuf, binding: Binding, source: bool) -> Profile {
    // No repository is created: this endpoint must never open a node just to
    // discover an already configured route, or create canonical authority.
    let config = NodeConfig::new(
        credentials.with_extension("no-node"),
        binding.tenant,
        binding.repository,
    )
    .with_expected_repository_incarnation(binding.incarnation);
    Profile {
        nodes: Arc::new(NodeLanes::new(
            config.clone(),
            0,
            "repository discovery test",
        )),
        identity_nodes: None,
        config,
        route: path.as_bytes().to_vec(),
        credentials: CredentialSource::File {
            path: credentials,
            binding,
        },
        services: RepositoryHttpServices::NONE.with(RepositoryHttpService::Source, source),
        #[cfg(unix)]
        lfs: None,
        http: HttpLimits::default(),
        maximum_response_bytes: MAX_RESPONSE_BYTES as u64,
        timeout: GitDaemonSessionTimeout::DEFAULT,
        quota: Arc::new(PushQuota::default()),
        outcome_quota: Arc::new(PushQuota::default()),
        source_quota: Arc::new(PushQuota::default()),
        writers: Arc::new(WriterGate::new(1)),
    }
}

fn routed(profiles: Vec<Profile>) -> Profiles {
    Profiles::Routed {
        routes: profiles
            .into_iter()
            .map(|profile| (String::from_utf8(profile.route.clone()).unwrap(), profile))
            .collect(),
        ingress: HttpLimits::default(),
        residency: None,
        open_limiter: Arc::new(crate::node_lanes::OpenConcurrencyLimiter::new(4)),
        eviction_tracker: std::sync::Mutex::new(
            crate::s3_fifo::RouteResidencyEvictionTracker::new(
                0,
                crate::s3_fifo::EvictionPolicy::S3FifoAdaptive,
            ),
        ),
    }
}

fn list(routes: &Profiles, authorization: Option<&str>) -> Result<String, Status> {
    collect(
        routes.first(),
        Some(routes),
        authorization,
        MAX_RESPONSE_BYTES,
        &mut || true,
    )
}

fn deadline() -> GitDaemonSessionDeadline {
    GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::FLAT,
    )
}

fn exchange(routes: &Profiles, request: &[u8]) -> (bool, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let (stream, _) = listener.accept().unwrap();
            serve_connection_with_routes(stream, deadline(), routes.first(), Some(routes))
        });
        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(request).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        (server.join().unwrap(), response)
    })
}

fn request(method: &str, path: &str, extra: &str) -> Vec<u8> {
    format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n{extra}\r\n").into_bytes()
}

#[test]
fn fresh_grants_are_checked_independently_for_every_tenant_and_route() {
    let scratch = Scratch::new();
    let token = "a".repeat(64);
    let other = "b".repeat(64);
    let a = binding(1, 3);
    let b = binding(2, 3);
    let c = binding(1, 4);
    let routes = routed(vec![
        profile(
            "/zeta/shared.git",
            scratch.credentials("zeta", a, &[(&token, "read")]),
            a,
            true,
        ),
        profile(
            "/alpha/shared.git",
            scratch.credentials("alpha", b, &[(&other, "read"), (&token, "receive")]),
            b,
            true,
        ),
        profile(
            "/beta/clone.git",
            scratch.credentials("beta", c, &[(&token, "read")]),
            c,
            false,
        ),
    ]);
    assert_eq!(
        list(&routes, Some(&format!("Bearer {token}"))).unwrap(),
        concat!(
            "{\"type\":\"repository_catalog\",\"schema_version\":1,\"complete\":true,\"repositories\":[",
            "{\"path\":\"/beta/clone.git\",\"source_url\":null},",
            "{\"path\":\"/zeta/shared.git\",\"source_url\":\"/zeta/shared.git/ui/\"}]}",
        )
    );
    let other_result = list(&routes, Some(&format!("Bearer {other}"))).unwrap();
    assert!(other_result.contains("/alpha/shared.git"));
    assert!(!other_result.contains("/zeta/") && !other_result.contains("/beta/"));
    routes.close().unwrap();
}

#[test]
fn atomic_replacement_revokes_and_regrants_without_retained_authority() {
    let scratch = Scratch::new();
    let token = "a".repeat(64);
    let identity = binding(1, 3);
    let path = scratch.credentials("live", identity, &[(&token, "read")]);
    let routes = Profiles::Single(profile("/repo.git", path.clone(), identity, true));
    let authorization = format!("Bearer {token}");
    assert!(list(&routes, Some(&authorization)).is_ok());
    scratch.replace(&path, &table(identity, &[]));
    assert_eq!(
        list(&routes, Some(&authorization)),
        Err(Status::Unauthorized)
    );
    scratch.replace(&path, &table(identity, &[(&token, "receive")]));
    assert_eq!(list(&routes, Some(&authorization)), Err(Status::Forbidden));
    scratch.replace(&path, &table(identity, &[(&token, "read")]));
    assert!(list(&routes, Some(&authorization)).is_ok());
    routes.close().unwrap();
}

#[test]
fn wrong_binding_and_bad_later_rows_refuse_the_complete_catalog() {
    let scratch = Scratch::new();
    let token = "a".repeat(64);
    let a = binding(1, 3);
    let b = binding(2, 4);
    let hidden = scratch.credentials("hidden", b, &[(&token, "read")]);
    let routes = routed(vec![
        profile(
            "/alpha/visible.git",
            scratch.credentials("visible", a, &[(&token, "read")]),
            a,
            true,
        ),
        profile("/zeta/hidden.git", hidden.clone(), b, true),
    ]);
    let authorization = format!("Authorization: Bearer {token}\r\n");
    for invalid in [
        table(a, &[(&token, "read")]),
        table(binding(2, 5), &[(&token, "read")]),
        format!("{}malformed final grant\n", table(b, &[(&token, "read")])),
    ] {
        scratch.replace(&hidden, &invalid);
        let (served, response) = exchange(&routes, &request("GET", API, &authorization));
        assert!(!served);
        assert!(response.starts_with("HTTP/1.1 503 "));
        assert!(response.contains("\"code\":\"catalog_unavailable\""));
        assert_eq!(response.matches("HTTP/1.1").count(), 1);
        assert!(!response.contains("visible.git") && !response.contains("hidden.git"));
        assert!(!response.contains(&token));
    }
    scratch.replace(&hidden, &table(b, &[(&token, "read")]));
    assert!(list(&routes, Some(&format!("Bearer {token}"))).is_ok());
    fs::remove_file(&hidden).unwrap();
    assert_eq!(
        list(&routes, Some(&format!("Bearer {token}"))),
        Err(Status::Unavailable)
    );
    routes.close().unwrap();
}

#[test]
fn missing_basic_malformed_and_sponsored_credentials_never_probe_files() {
    let scratch = Scratch::new();
    let identity = binding(1, 3);
    let routes = Profiles::Single(profile(
        "/repo.git",
        scratch.0.join("missing"),
        identity,
        true,
    ));
    for (authorization, expected) in [
        (None, Status::Unauthorized),
        (Some("Basic ZmdpdDph".to_owned()), Status::Unauthorized),
        (
            Some(format!("Bearer fgagent_{}", "a".repeat(64))),
            Status::Unauthorized,
        ),
        (
            Some(format!("Bearer {}", "A".repeat(64))),
            Status::UnauthorizedMalformedToken,
        ),
        (
            Some(format!("Bearer  {}", "a".repeat(64))),
            Status::UnauthorizedMalformedToken,
        ),
        (
            Some(format!("Bearer {}", "a".repeat(63))),
            Status::UnauthorizedMalformedToken,
        ),
    ] {
        assert_eq!(
            list(&routes, authorization.as_deref()),
            Err(expected),
            "{authorization:?}"
        );
    }
    // A structurally valid operator token does consult the current file. An
    // unavailable file remains a configuration failure, never unknown-token.
    assert_eq!(
        list(&routes, Some(&format!("Bearer {}", "a".repeat(64)))),
        Err(Status::Unavailable)
    );
    routes.close().unwrap();
}

#[test]
fn single_repository_static_profile_keeps_its_read_grant_but_not_basic_authentication() {
    let scratch = Scratch::new();
    let token = "a".repeat(64);
    let mut profile = profile("/repo.git", scratch.0.join("unused"), binding(1, 3), true);
    profile.credentials = CredentialSource::Static {
        digest: sha256_digest(token.as_bytes()),
        principal: PrincipalId::from_bytes([4; 16]),
    };
    let body = collect(
        &profile,
        None,
        Some(&format!("Bearer {token}")),
        MAX_RESPONSE_BYTES,
        &mut || true,
    )
    .unwrap();
    assert!(body.contains("\"path\":\"/repo.git\""));
    const BASIC: &str = "Basic Z2l0OmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=";
    assert!(profile.credentials.authenticate(Some(BASIC)).is_ok());
    assert_eq!(
        collect(&profile, None, Some(BASIC), MAX_RESPONSE_BYTES, &mut || {
            true
        }),
        Err(Status::Unauthorized),
    );
    profile.nodes.close().unwrap();
}

#[test]
fn catalog_boundary_deadline_and_response_bounds_fail_before_disclosure() {
    let scratch = Scratch::new();
    let token = "a".repeat(64);
    let identity = binding(1, 3);
    let profile = profile(
        "/repo.git",
        scratch.credentials("read", identity, &[(&token, "read")]),
        identity,
        true,
    );
    let authorization = format!("Bearer {token}");
    let routes = Profiles::Single(profile.clone());
    assert_eq!(
        collect(
            &profile,
            Some(&routes),
            Some(&authorization),
            32,
            &mut || true
        ),
        Err(Status::TooLarge)
    );
    let mut checkpoints = 0;
    assert_eq!(
        collect(
            &profile,
            Some(&routes),
            Some(&authorization),
            MAX_RESPONSE_BYTES,
            &mut || {
                checkpoints += 1;
                checkpoints < 2
            }
        ),
        Err(Status::Timeout)
    );
    assert_eq!(
        checkpoints, 2,
        "expiration immediately after the credential file was read"
    );
    assert!(list(&routes, Some(&authorization)).is_ok());
    let mut expired = deadline();
    expired.started = Instant::now()
        .checked_sub(Duration::from_secs(600))
        .unwrap();
    let raw = request("GET", API, &format!("Authorization: {authorization}\r\n"));
    let envelope = head::parse(&raw, profile.http).unwrap().unwrap();
    let mut output = Vec::new();
    assert_eq!(
        serve(
            &profile,
            Some(&routes),
            &envelope,
            &[],
            &mut output,
            &expired
        ),
        Err(Status::Timeout)
    );
    assert!(!String::from_utf8(output).unwrap().contains("/repo.git"));
    let too_many = routed(
        (0..=MAX_HTTP_REPOSITORY_ROUTES)
            .map(|index| {
                let mut profile = profile.clone();
                profile.route = format!("/tenant/repo-{index}").into_bytes();
                profile
            })
            .collect(),
    );
    assert_eq!(
        list(&too_many, Some(&authorization)),
        Err(Status::Unavailable)
    );
    let empty = Profiles::Routed {
        routes: BTreeMap::new(),
        ingress: HttpLimits::default(),
        residency: None,
        open_limiter: Arc::new(crate::node_lanes::OpenConcurrencyLimiter::new(4)),
        eviction_tracker: std::sync::Mutex::new(
            crate::s3_fifo::RouteResidencyEvictionTracker::new(
                0,
                crate::s3_fifo::EvictionPolicy::S3FifoAdaptive,
            ),
        ),
    };
    assert_eq!(
        collect(
            &profile,
            Some(&empty),
            Some(&authorization),
            MAX_RESPONSE_BYTES,
            &mut || true
        ),
        Err(Status::Unavailable)
    );
    routes.close().unwrap();
    too_many.close().unwrap();
}

#[test]
fn full_bounded_catalog_is_sorted_and_uses_only_read_quotas() {
    let scratch = Scratch::new();
    let token = "a".repeat(64);
    let identity = binding(1, 3);
    let template = profile(
        "/tenant/repo",
        scratch.credentials("read", identity, &[(&token, "read")]),
        identity,
        true,
    );
    let routes = routed(
        (0..MAX_HTTP_REPOSITORY_ROUTES)
            .rev()
            .map(|index| {
                let mut value = template.clone();
                value.route = format!("/tenant/repo-{index:02}").into_bytes();
                value.source_quota = Arc::new(PushQuota::default());
                value
            })
            .collect(),
    );
    let principal = PrincipalId::from_bytes([4; 16]);
    for _ in 0..120 {
        template.quota.evaluate(&principal).unwrap();
        template.outcome_quota.evaluate(&principal).unwrap();
    }
    let body = list(&routes, Some(&format!("Bearer {token}"))).unwrap();
    assert_eq!(body.matches("\"path\":").count(), 64);
    assert!(body.find("repo-00").unwrap() < body.find("repo-63").unwrap());
    assert!(body.len() < MAX_RESPONSE_BYTES);
    for _ in 0..119 {
        template.source_quota.evaluate(&principal).unwrap();
    }
    let single = Profiles::Single(template);
    assert!(list(&single, Some(&format!("Bearer {token}"))).is_ok());
    assert_eq!(
        list(&single, Some(&format!("Bearer {token}"))),
        Err(Status::RateLimited)
    );
    routes.close().unwrap();
    single.close().unwrap();
}

#[test]
fn native_root_routing_preserves_auth_method_framing_and_static_shell_boundaries() {
    let scratch = Scratch::new();
    let token = "a".repeat(64);
    let identity = binding(1, 3);
    let routes = routed(vec![profile(
        "/tenant/repo.git",
        scratch.credentials("read", identity, &[(&token, "read")]),
        identity,
        true,
    )]);
    let authorization = format!("Authorization: Bearer {token}\r\n");
    let (served, response) = exchange(&routes, &request("GET", API, &authorization));
    assert!(served);
    assert!(response.starts_with("HTTP/1.1 200 "));
    assert!(
        response.contains("Vary: Authorization\r\n")
            && response.contains("Cache-Control: no-store\r\n")
    );
    assert!(response.contains("\"path\":\"/tenant/repo.git\""));
    let (header, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(header.contains(&format!("Content-Length: {}\r\n", body.len())));
    for (method, target, extra, status) in [
        ("GET", API, String::new(), 401),
        ("POST", API, authorization.clone(), 405),
        (
            "GET",
            "/api/v1/repositories?tenant=hidden",
            authorization.clone(),
            400,
        ),
        (
            "GET",
            API,
            format!("{authorization}Expect: 100-continue\r\nContent-Length: 1\r\n"),
            400,
        ),
        (
            "GET",
            API,
            format!("{authorization}Git-Protocol: version=2\r\n"),
            400,
        ),
        (
            "GET",
            API,
            format!("{authorization}Transfer-Encoding: chunked\r\n"),
            400,
        ),
        (
            "GET",
            API,
            format!(
                "{authorization}X-FrankenGit-Mfa-Proof: 1:2:{}\r\n",
                "ab".repeat(64)
            ),
            401,
        ),
        (
            "POST",
            API,
            "Origin: https://evil.invalid\r\n".to_owned(),
            403,
        ),
    ] {
        let (served, response) = exchange(&routes, &request(method, target, &extra));
        assert!(!served);
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
        assert!(!response.contains("/tenant/repo.git") && !response.contains(&token));
        assert!(!response.contains("100 Continue"));
        if status == 401 {
            assert!(response.contains("WWW-Authenticate: Bearer realm=\"frankengit\"\r\n"));
        }
        if status == 405 {
            assert!(response.contains("Allow: GET\r\n"));
        }
    }
    for target in [HOME, SCRIPT_PATH, STYLE_PATH] {
        let (served, response) = exchange(&routes, &request("GET", target, ""));
        assert!(served);
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(response.contains("Content-Security-Policy: default-src 'none'"));
        assert!(!response.contains("/tenant/repo.git") && !response.contains(&token));
    }
    assert!(!routes.first().config.storage_root.exists());
    routes.close().unwrap();
}

#[test]
fn literal_safe_paths_never_normalize_or_admit_external_links() {
    for path in ["/repo.git", "/tenant/repo.git", "/A.B/repo_1-2"] {
        assert!(safe_path(path));
    }
    for path in [
        "",
        "/",
        "//evil.invalid/a",
        "/tenant/../repo",
        "/tenant/%2e%2e",
        "/tenant/repo?token=a",
        "/tenant/repo#x",
        "/tenant/repo\\x",
        "/-tenant/repo",
        "/tenant/repo/",
    ] {
        assert!(!safe_path(path), "{path}");
    }
    assert!(!safe_path(&format!("/{}", "a".repeat(512))));
    assert!(!is_route("/tenant/repo/api/v1/repositories"));
    assert!(!is_route("/api/v1/repositories/hidden"));
    assert!(is_route(ENTITLEMENT_API));
    assert!(!is_route("/api/v1/installation/entitlement/extra"));
}

#[test]
fn entitlement_endpoint_enforces_auth_framing_pinned_root_and_display_only_isolation() {
    use fgit_crypto::DsseEd25519SigningKey;
    use fgit_identity::entitlement::{
        TestSupportEntitlementSpec, issue_test_capacity_entitlement, issue_test_support_entitlement,
    };

    const NOW: u64 = 1_800_050_000;
    const DELEG_START: u64 = 1_800_000_000;
    const DELEG_END: u64 = 1_807_776_000;
    const VALID_START: u64 = 1_800_010_000;
    const VALID_END: u64 = 1_831_546_000;
    const ISSUED_AT: u64 = 1_800_020_000;

    let scratch = Scratch::new();
    let reader = "a".repeat(64);
    let writer = "b".repeat(64);
    let id = binding(1, 3);
    let creds = scratch.credentials(
        "entitlement-creds",
        id,
        &[(&reader, "read"), (&writer, "receive")],
    );

    let root = DsseEd25519SigningKey::from_seed([0x61; 32]);
    let signing = DsseEd25519SigningKey::from_seed([0x62; 32]);
    let other_root = DsseEd25519SigningKey::from_seed([0x63; 32]);
    let verifier =
        SupportEntitlementVerifier::with_test_root("support-root-http", root.verifying_key());
    let spec = TestSupportEntitlementSpec {
        root_key_id: "support-root-http",
        delegation_sig_key_id: "support-root-http",
        signing_key_id: "support-signer-http",
        body_sig_key_id: "support-signer-http",
        body_field_signing_key_id: "support-signer-http",
        delegation_not_before: DELEG_START,
        delegation_not_after: DELEG_END,
        holder_id: "holder-http-01",
        installation_id: "inst-http-01",
        support_level: "Opaque HTTP Label (verbatim)",
        valid_from: VALID_START,
        valid_until: VALID_END,
        issued_at: ISSUED_AT,
    };
    let valid_bytes = issue_test_support_entitlement(&root, &signing, &spec);

    // 1. No entitlement file configured -> absent, and auth/framing refusals never leak state.
    let routes_none = Profiles::Single(profile("/tenant/repo.git", creds.clone(), id, true));
    let auth_reader = format!("Authorization: Bearer {reader}\r\n");
    let auth_writer = format!("Authorization: Bearer {writer}\r\n");

    for (method, target, extra, status) in [
        ("GET", ENTITLEMENT_API, String::new(), 401),
        (
            "GET",
            ENTITLEMENT_API,
            format!("Authorization: Bearer {}\r\n", "c".repeat(64)),
            401,
        ),
        (
            "GET",
            ENTITLEMENT_API,
            "Authorization: Bearer short\r\n".to_owned(),
            401,
        ),
        ("GET", ENTITLEMENT_API, auth_writer, 403),
        ("POST", ENTITLEMENT_API, auth_reader.clone(), 405),
        (
            "GET",
            "/api/v1/installation/entitlement?k=v",
            auth_reader.clone(),
            400,
        ),
        (
            "GET",
            ENTITLEMENT_API,
            format!("{auth_reader}Git-Protocol: version=2\r\n"),
            400,
        ),
        (
            "GET",
            ENTITLEMENT_API,
            format!("{auth_reader}Transfer-Encoding: chunked\r\n"),
            400,
        ),
    ] {
        let (served, response) = exchange(&routes_none, &request(method, target, &extra));
        assert!(!served, "{method} {target} -> {response}");
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{method} {target}: {response}"
        );
        assert!(!response.contains("installation_entitlement"));
        assert!(!response.contains("Opaque HTTP Label"));
    }

    let (served, response) = exchange(&routes_none, &request("GET", ENTITLEMENT_API, &auth_reader));
    assert!(served, "{response}");
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.contains("Cache-Control: no-store\r\n"));
    assert!(response.contains("Vary: Authorization\r\n"));
    assert!(response.contains("\"type\":\"installation_entitlement\""));
    assert!(response.contains("\"display_only\":true"));
    assert!(response.contains("\"status\":\"absent\""));
    routes_none.close().unwrap();

    // 2. Production serve_head over TCP with a test-signed file uses pinned() -> root_not_configured.
    let ent_path = scratch.0.join("entitlement.json");
    private_write(&ent_path, std::str::from_utf8(&valid_bytes).unwrap());
    let mut prof_with_file = profile("/tenant/repo.git", creds.clone(), id, true);
    prof_with_file.config = prof_with_file
        .config
        .with_support_entitlement_file(ent_path.clone());
    let routes_file = Profiles::Single(prof_with_file);
    let (served, pinned_resp) =
        exchange(&routes_file, &request("GET", ENTITLEMENT_API, &auth_reader));
    assert!(served, "{pinned_resp}");
    assert!(pinned_resp.starts_with("HTTP/1.1 200 "), "{pinned_resp}");
    assert!(
        pinned_resp.contains("\"status\":\"root_not_configured\""),
        "{pinned_resp}"
    );

    // Helper invoking serve_head_with_entitlement_check directly with our test verifier & clock.
    let serve_with = |routes: &Profiles, verifier_ref: &SupportEntitlementVerifier, now: u64| {
        let raw = request("GET", ENTITLEMENT_API, &auth_reader);
        let parsed = head::parse(&raw, HttpLimits::default()).unwrap().unwrap();
        let mut out = Vec::new();
        let input = RequestInput {
            envelope: &parsed,
            raw_head: &raw,
            trailing: &[],
        };
        let check = EntitlementCheck {
            verifier: verifier_ref,
            now_unix_secs: now,
        };
        serve_head_with_entitlement_check(
            routes.first(),
            Some(routes),
            &input,
            &mut out,
            &deadline(),
            &check,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    };

    // 3. All 9 statuses over the HTTP handler using test-root verifier.
    let valid_resp = serve_with(&routes_file, &verifier, NOW);
    assert!(valid_resp.contains("\"status\":\"valid\""), "{valid_resp}");
    assert!(valid_resp.contains("\"support_level\":\"Opaque HTTP Label (verbatim)\""));

    let expired_resp = serve_with(&routes_file, &verifier, VALID_END + 1);
    assert!(
        expired_resp.contains("\"status\":\"expired\""),
        "{expired_resp}"
    );

    let not_yet_resp = serve_with(&routes_file, &verifier, VALID_START - 1);
    assert!(
        not_yet_resp.contains("\"status\":\"not_yet_valid\""),
        "{not_yet_resp}"
    );

    let mut deleg_spec = spec.clone();
    deleg_spec.issued_at = DELEG_END + 1;
    let deleg_exp_bytes = issue_test_support_entitlement(&root, &signing, &deleg_spec);
    scratch.replace(&ent_path, std::str::from_utf8(&deleg_exp_bytes).unwrap());
    let deleg_exp_resp = serve_with(&routes_file, &verifier, NOW);
    assert!(
        deleg_exp_resp.contains("\"status\":\"delegation_expired\""),
        "{deleg_exp_resp}"
    );

    let wrong_key_bytes = issue_test_support_entitlement(&other_root, &signing, &spec);
    scratch.replace(&ent_path, std::str::from_utf8(&wrong_key_bytes).unwrap());
    let wrong_key_resp = serve_with(&routes_file, &verifier, NOW);
    assert!(
        wrong_key_resp.contains("\"status\":\"wrong_key\""),
        "{wrong_key_resp}"
    );

    let mut tampered_text = String::from_utf8(valid_bytes.clone()).unwrap();
    let ent_pos = tampered_text.find("\"entitlement\":").unwrap();
    let payload_marker = "\"payload\":\"";
    let p_start =
        ent_pos + tampered_text[ent_pos..].find(payload_marker).unwrap() + payload_marker.len();
    let flipped = if tampered_text.as_bytes()[p_start] == b'A' {
        "B"
    } else {
        "A"
    };
    tampered_text.replace_range(p_start..=p_start, flipped);
    scratch.replace(&ent_path, &tampered_text);
    let tampered_resp = serve_with(&routes_file, &verifier, NOW);
    assert!(
        tampered_resp.contains("\"status\":\"tampered\""),
        "{tampered_resp}"
    );

    // Capacity / malformed payload is rejected cleanly as malformed without breaking catalog.
    let cap_bytes = issue_test_capacity_entitlement(
        &root,
        &signing,
        spec.root_key_id,
        spec.signing_key_id,
        DELEG_START,
        DELEG_END,
        "{\"max_bytes\":1024}",
    );
    scratch.replace(&ent_path, std::str::from_utf8(&cap_bytes).unwrap());
    let cap_resp = serve_with(&routes_file, &verifier, NOW);
    assert!(cap_resp.contains("\"status\":\"malformed\""), "{cap_resp}");

    // 4. Bad permissions (0644 on Unix) and symlink report malformed while /api/v1/repositories stays 200 OK.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        scratch.replace(&ent_path, std::str::from_utf8(&valid_bytes).unwrap());
        fs::set_permissions(&ent_path, fs::Permissions::from_mode(0o644)).unwrap();
        let perm_resp = serve_with(&routes_file, &verifier, NOW);
        assert!(
            perm_resp.contains("\"status\":\"malformed\""),
            "{perm_resp}"
        );

        let (cat_served, cat_resp) = exchange(&routes_file, &request("GET", API, &auth_reader));
        assert!(cat_served, "{cat_resp}");
        assert!(cat_resp.starts_with("HTTP/1.1 200 "), "{cat_resp}");
        assert!(cat_resp.contains("/tenant/repo.git"), "{cat_resp}");

        let link_path = scratch.0.join("entitlement-link.json");
        std::os::unix::fs::symlink(&ent_path, &link_path).unwrap();
        let mut prof_link = profile("/tenant/repo.git", creds.clone(), id, true);
        prof_link.config = prof_link.config.with_support_entitlement_file(link_path);
        let routes_link = Profiles::Single(prof_link);
        let link_resp = serve_with(&routes_link, &verifier, NOW);
        assert!(
            link_resp.contains("\"status\":\"malformed\""),
            "{link_resp}"
        );
        routes_link.close().unwrap();
    }

    // 5. Missing configured path reports absent.
    let mut prof_missing = profile("/tenant/repo.git", creds, id, true);
    prof_missing.config = prof_missing
        .config
        .with_support_entitlement_file(scratch.0.join("does-not-exist.json"));
    let routes_missing = Profiles::Single(prof_missing);
    let missing_resp = serve_with(&routes_missing, &verifier, NOW);
    assert!(
        missing_resp.contains("\"status\":\"absent\""),
        "{missing_resp}"
    );
    routes_missing.close().unwrap();
    routes_file.close().unwrap();
}
