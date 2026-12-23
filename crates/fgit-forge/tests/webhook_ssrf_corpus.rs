//! Comprehensive adversarial SSRF corpus, secret rotation, and retry schedule test suite (FG-046b).

use fgit_forge::webhook::{
    SsrfPolicy, WebhookRefusal, WebhookRetrySchedule, WebhookSecret, WebhookSecretRotation,
};
use std::net::IpAddr;
use std::time::Duration;

#[test]
fn ssrf_corpus_blocks_all_metadata_targets() {
    let policy = SsrfPolicy::STRICT;
    let metadata_probes = [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254:80/latest/user-data",
        "https://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
        "http://[::169.254.169.254]/latest/meta-data/",
        "http://[::ffff:0:169.254.169.254]/latest/meta-data/",
        "http://2852039166/latest/meta-data/", // decimal 169.254.169.254
        "http://0xa9fea9fe/latest/meta-data/", // hex 169.254.169.254
        "http://0251.0376.0251.0376/latest/meta-data/", // octal 169.254.169.254
        "http://169.254.43518/latest/meta-data/", // shorthand 3-octet 169.254.169.254
    ];

    for probe in metadata_probes {
        let result = policy.validate_url(probe);
        assert!(
            matches!(result, Err(WebhookRefusal::SsrfBlocked { .. })),
            "probe {probe} must be refused as WebhookRefusal::SsrfBlocked, got {result:?}"
        );
    }
}

#[test]
fn ssrf_corpus_blocks_all_private_and_loopback_ipv4() {
    let policy = SsrfPolicy::STRICT;
    let private_probes = [
        // 127.0.0.0/8 loopback + RFC 6761 localhost subdomains
        "http://127.0.0.1/hook",
        "http://127.0.0.2:8080/",
        "http://127.255.255.255/",
        "http://127.1/hook",   // shorthand 2-octet loopback
        "http://127.0x0.0.1/", // mixed hex/decimal loopback
        "http://2130706433/",  // decimal 127.0.0.1
        "http://0x7f000001/",  // hex 127.0.0.1
        "http://0177.0.0.1/",  // octal
        "http://localhost/hook",
        "http://sub.localhost/hook",
        "http://a.b.LOCALHOST:8080/hook",
        // 10.0.0.0/8 private
        "http://10.0.0.1/",
        "http://10.0.1/", // shorthand 3-octet private
        "http://10.255.255.254:3000/",
        "http://167772161/",  // decimal 10.0.0.1
        "http://0x0a000001/", // hex 10.0.0.1
        // 172.16.0.0/12 private
        "http://172.16.0.1/",
        "http://172.31.255.254:9000/",
        // 192.168.0.0/16 private
        "http://192.168.0.1/",
        "http://192.168.1.254:8443/",
        // 0.0.0.0/8 current network
        "http://0.0.0.0:8000/",
        // 100.64.0.0/10 Carrier Grade NAT (RFC 6598)
        "http://100.64.0.1/",
        "http://100.127.255.254/",
        // 192.0.0.0/24 IETF protocol assignments (RFC 6890)
        "http://192.0.0.1/",
        // 192.88.99.0/24 6to4 relay anycast (RFC 7526)
        "http://192.88.99.1/",
        // 198.18.0.0/15 benchmarking (RFC 2544)
        "http://198.18.0.1/",
        "http://198.19.255.254/",
        // 192.0.2.0/24 TEST-NET-1 (RFC 5737)
        "http://192.0.2.1/",
        // 198.51.100.0/24 TEST-NET-2
        "http://198.51.100.1/",
        // 203.0.113.0/24 TEST-NET-3
        "http://203.0.113.1/",
        // 224.0.0.0/4 Multicast
        "http://224.0.0.1/",
        // 240.0.0.0/4 Reserved
        "http://240.0.0.1/",
    ];

    for probe in private_probes {
        let result = policy.validate_url(probe);
        assert!(
            matches!(result, Err(WebhookRefusal::SsrfBlocked { .. })),
            "private probe {probe} must be refused as WebhookRefusal::SsrfBlocked, got {result:?}"
        );
    }
}

#[test]
fn ssrf_corpus_blocks_all_forbidden_ipv6_addresses() {
    let policy = SsrfPolicy::STRICT;
    let ipv6_probes = [
        "http://[::1]/",                                  // Loopback
        "http://[::]/",                                   // Unspecified
        "http://[::127.0.0.1]/",                          // Deprecated IPv4-compatible loopback
        "http://[::169.254.169.254]/",                    // Deprecated IPv4-compatible metadata
        "http://[::ffff:0:127.0.0.1]/",                   // IPv4-translated loopback (RFC 2765)
        "http://[fc00::1]/",                              // Unique local address (ULA)
        "http://[fd12:3456:789a:1::1]/",                  // ULA
        "http://[fe80::1]/",                              // Link-local
        "http://[fec0::1]/",                              // Deprecated site-local (RFC 3879)
        "http://[ff02::1]/",                              // Multicast
        "http://[2001:db8::1]/",                          // Documentation
        "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/", // Teredo (RFC 4380)
        "http://[2001:2::1]/",                            // Benchmarking (RFC 5180)
        "http://[::ffff:127.0.0.1]/",                     // IPv4-mapped loopback
        "http://[::ffff:10.0.0.1]/",                      // IPv4-mapped private
        "http://[::ffff:172.16.0.1]/",                    // IPv4-mapped private
        "http://[::ffff:192.168.1.1]/",                   // IPv4-mapped private
        "http://[::ffff:169.254.169.254]/",               // IPv4-mapped metadata
        "http://[64:ff9b::127.0.0.1]/",                   // NAT64 prefix
        "http://[64:ff9b:1::10.0.0.1]/",                  // NAT64 local-use prefix (RFC 8215)
        "http://[3fff::1]/",                              // Documentation prefix (RFC 9637)
        "http://[5f00::1]/",                              // SRv6 SID prefix (RFC 9602)
        "http://[2001:10::1]/",                           // ORCHID (RFC 4843)
        "http://[2001:20::1]/",                           // ORCHIDv2 (RFC 7343)
        "http://[2002:7f00:1::1]/",                       // 6to4 prefix embedding 127.0.0.1
        "http://[2002:0a00:0001::]/",                     // 6to4 prefix embedding 10.0.0.1
        "http://[100::1]/",                               // Discard-only prefix (RFC 6666)
    ];

    for probe in ipv6_probes {
        let result = policy.validate_url(probe);
        assert!(
            matches!(result, Err(WebhookRefusal::SsrfBlocked { .. })),
            "ipv6 probe {probe} must be refused as WebhookRefusal::SsrfBlocked, got {result:?}"
        );
    }
}

#[test]
fn ssrf_corpus_blocks_embedded_credentials_and_unsupported_schemes() {
    let policy = SsrfPolicy::STRICT;

    // Embedded credentials -> InvalidUrl
    for probe in [
        "http://user:pass@example.com/webhook",
        "https://token@example.com/",
        "http://admin:secret@127.0.0.1/",
    ] {
        let res = policy.validate_url(probe);
        assert!(
            matches!(res, Err(WebhookRefusal::InvalidUrl(_))),
            "credential probe {probe} must return InvalidUrl, got {res:?}"
        );
    }

    // Unsupported schemes -> UnsupportedScheme
    for (probe, expected_scheme) in [
        ("file:///etc/passwd", "file"),
        ("gopher://127.0.0.1:70/", "gopher"),
        ("ftp://example.com/", "ftp"),
        ("ssh://example.com/", "ssh"),
        ("javascript:alert(1)", "javascript:alert(1)"),
    ] {
        let res = policy.validate_url(probe);
        assert_eq!(
            res,
            Err(WebhookRefusal::UnsupportedScheme(
                expected_scheme.to_string()
            )),
            "scheme probe {probe}"
        );
    }

    // Invalid ports, empty, and oversized URLs -> InvalidUrl
    let oversized = format!("http://example.com/{}", "a".repeat(5000));
    for probe in [
        "http://example.com:0/",
        "http://example.com:65536/",
        "",
        oversized.as_str(),
    ] {
        let res = policy.validate_url(probe);
        assert!(
            matches!(res, Err(WebhookRefusal::InvalidUrl(_))),
            "malformed probe {probe} must return InvalidUrl, got {res:?}"
        );
    }
}

#[test]
fn ssrf_corpus_accepts_valid_public_targets() {
    let policy = SsrfPolicy::STRICT;
    let valid_targets = [
        "https://api.github.com/webhook",
        "http://webhook.site/test",
        "https://events.example.org:8443/listener",
        "http://93.184.216.34/hook", // example.com IPv4
        "https://[2606:2800:220:1:248:1893:25c8:1946]/hook", // example.com IPv6
    ];

    for target in valid_targets {
        let result = policy.validate_url(target);
        assert!(
            result.is_ok(),
            "valid public target {target} should be accepted"
        );
    }
}

#[test]
fn ssrf_corpus_redirect_validation() {
    let policy = SsrfPolicy::STRICT;
    let current = policy.validate_url("https://api.example.com/hook").unwrap();

    // Direct and scheme-relative redirects to internal targets -> SsrfBlocked
    for location in [
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1:8080/hook",
        "http://10.0.0.5/",
        "//169.254.169.254/latest/meta-data",
        "//127.0.0.1:8080/hook",
        "//sub.localhost/hook",
    ] {
        let res = policy.validate_redirect(&current, location);
        assert!(
            matches!(res, Err(WebhookRefusal::SsrfBlocked { .. })),
            "redirect {location} must be refused as WebhookRefusal::SsrfBlocked, got {res:?}"
        );
    }

    // Valid public absolute redirect -> ACCEPTED (permitted twin)
    let r4 = policy
        .validate_redirect(&current, "https://api2.example.com/hook_v2")
        .unwrap();
    assert_eq!(r4.host(), "api2.example.com");
    assert_eq!(r4.path_and_query(), "/hook_v2");

    // Valid public scheme-relative redirect -> ACCEPTED (permitted twin)
    let r_scheme_rel = policy
        .validate_redirect(&current, "//api2.example.com/hook_v3")
        .unwrap();
    assert_eq!(r_scheme_rel.scheme(), "https");
    assert_eq!(r_scheme_rel.host(), "api2.example.com");
    assert_eq!(r_scheme_rel.path_and_query(), "/hook_v3");

    // Valid relative redirect on the same host -> ACCEPTED
    let r5 = policy
        .validate_redirect(&current, "/hook_new_path")
        .unwrap();
    assert_eq!(r5.path_and_query(), "/hook_new_path");

    // Valid relative redirect on a public IPv6 host -> ACCEPTED with brackets preserved
    let ipv6_current = policy
        .validate_url("https://[2606:2800:220:1:248:1893:25c8:1946]/hook")
        .unwrap();
    let r_ipv6 = policy.validate_redirect(&ipv6_current, "/hook_v2").unwrap();
    assert_eq!(r_ipv6.host(), "2606:2800:220:1:248:1893:25c8:1946");
    assert_eq!(r_ipv6.path_and_query(), "/hook_v2");
}

#[test]
fn ssrf_corpus_dns_rebinding_refused_typed_with_permitted_twin() {
    let strict = SsrfPolicy::STRICT;
    let url = strict
        .validate_url("http://rebind.example.com/hook")
        .expect("public hostname passes registration-time URL check");

    let public_v4: IpAddr = "93.184.216.34".parse().unwrap();
    let public_v4_alt: IpAddr = "8.8.8.8".parse().unwrap();
    let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();

    // Permitted twin: same validated URL resolving to public IPv4/IPv6 answers proceeds.
    assert_eq!(strict.validate_resolved_ips(&url, &[public_v4]), Ok(()));
    assert_eq!(strict.validate_resolved_ips(&url, &[public_v6]), Ok(()));
    assert_eq!(
        strict.validate_resolved_ips(&url, &[public_v4, public_v4_alt, public_v6]),
        Ok(())
    );

    // Rebinding corpus: same hostname subsequently resolving to any internal, loopback,
    // metadata, reserved, or mixed [public, internal] IP set refuses with typed SsrfBlocked.
    let rebound_targets = [
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "192.0.0.1",
        "192.88.99.1",
        "198.18.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "fec0::1",
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "::ffff:0:127.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::10.0.0.1",
        "3fff::1",
        "5f00::1",
        "2001:20::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    ];
    for target in rebound_targets {
        let ip: IpAddr = target.parse().unwrap();
        for answer_set in [
            vec![ip],
            vec![public_v4, ip],
            vec![ip, public_v4],
            vec![public_v6, ip],
        ] {
            let res = strict.validate_resolved_ips(&url, &answer_set);
            assert_eq!(
                res,
                Err(WebhookRefusal::SsrfBlocked {
                    url: "http://rebind.example.com/hook".to_string(),
                    reason: "DNS resolution included an address rejected by SSRF policy",
                }),
                "rebound answer set {answer_set:?} must fail closed with SsrfBlocked"
            );
        }
    }

    // Empty answer set refuses typed as InvalidUrl rather than succeeding vacuously.
    assert!(matches!(
        strict.validate_resolved_ips(&url, &[]),
        Err(WebhookRefusal::InvalidUrl(_))
    ));

    // Permissive test policy admits loopback rebinding while still blocking metadata/private.
    let permissive = SsrfPolicy::PERMISSIVE_FOR_TESTS;
    assert_eq!(
        permissive.validate_resolved_ips(&url, &["127.0.0.1".parse().unwrap()]),
        Ok(())
    );
    assert_eq!(
        permissive.validate_resolved_ips(&url, &["::1".parse().unwrap()]),
        Ok(())
    );
    for still_forbidden in ["169.254.169.254", "10.0.0.1", "::ffff:169.254.169.254"] {
        let ip: IpAddr = still_forbidden.parse().unwrap();
        assert!(matches!(
            permissive.validate_resolved_ips(&url, &[public_v4, ip]),
            Err(WebhookRefusal::SsrfBlocked { .. })
        ));
    }
}

#[test]
fn dual_secret_rotation_window_full_lifecycle() {
    let secret_v1 = WebhookSecret::new(b"0123456789abcdef0123456789abcdef").unwrap();
    let secret_v2 = WebhookSecret::new(b"fedcba9876543210fedcba9876543210").unwrap();

    let mut rotation = WebhookSecretRotation::new(secret_v1.clone());
    let payload = b"{\"event\":\"merge_committed\",\"id\":42}";

    // 1. Initial state: v1 validates, v2 fails, no expiring signature
    let sig_v1 = secret_v1.sign_hex(payload);
    let sig_v2 = secret_v2.sign_hex(payload);
    assert!(rotation.verify_hex(payload, &sig_v1, 1000));
    assert!(!rotation.verify_hex(payload, &sig_v2, 1000));
    assert_eq!(rotation.sign_expiring(payload, 1000), None);

    // 2. Rotate to v2 with a 3600-second window (expires at timestamp 4600)
    rotation.rotate(secret_v2, 3600, 1000);

    // 3. During rotation window (ts = 2000): BOTH v1 and v2 validate, and sign_expiring emits v1!
    assert!(rotation.verify_hex(payload, &sig_v1, 2000));
    assert!(rotation.verify_hex(payload, &sig_v2, 2000));
    assert_eq!(
        rotation.sign_expiring(payload, 2000),
        Some(secret_v1.sign(payload))
    );

    // At exact boundary (ts = 4600): BOTH still validate, sign_expiring still emits v1
    assert!(rotation.verify_hex(payload, &sig_v1, 4600));
    assert!(rotation.verify_hex(payload, &sig_v2, 4600));
    assert_eq!(
        rotation.sign_expiring(payload, 4600),
        Some(secret_v1.sign(payload))
    );

    // 4. After rotation window expires (ts = 4601): old secret v1 FAILS, active v2 SUCCEEDS, sign_expiring is None
    assert!(!rotation.verify_hex(payload, &sig_v1, 4601));
    assert!(rotation.verify_hex(payload, &sig_v2, 4601));
    assert_eq!(rotation.sign_expiring(payload, 4601), None);
}

#[test]
fn retry_schedule_exponential_backoff_bounds_and_jitter() {
    let schedule = WebhookRetrySchedule {
        max_attempts: 5,
        initial_delay: Duration::from_millis(500),
        max_delay: Duration::from_secs(30),
    };

    // Attempt 1: zero delay
    assert_eq!(schedule.delay_for_attempt(1, 12345), Duration::ZERO);

    // Attempt 2 base is 500ms; with [-20%, +20%] jitter it must be in [400ms, 600ms]
    let d2 = schedule.delay_for_attempt(2, 12345);
    assert!(d2.as_millis() >= 400 && d2.as_millis() <= 600);

    // Attempt 3 base is 1000ms; in [800ms, 1200ms]
    let d3 = schedule.delay_for_attempt(3, 12345);
    assert!(d3.as_millis() >= 800 && d3.as_millis() <= 1200);

    // Attempt 4 base is 2000ms; in [1600ms, 2400ms]
    let d4 = schedule.delay_for_attempt(4, 12345);
    assert!(d4.as_millis() >= 1600 && d4.as_millis() <= 2400);

    // Delay is strictly bounded by max_delay (30s) even for high attempt count
    let d10 = schedule.delay_for_attempt(10, 12345);
    assert!(d10 <= Duration::from_secs(36)); // 30s + 20% max jitter
}

/// ATK-018 (`webhook-payload`): webhook secret resource ceiling refuses
/// `MAX_SECRET_BYTES + 1` with a typed `InvalidSecret`, paired with an exact
/// `MAX_SECRET_BYTES` permitted twin.
#[test]
fn webhook_secret_resource_ceiling_refuses_over_limit_with_exact_permitted_twin() {
    let exact = vec![b's'; WebhookSecret::MAX_SECRET_BYTES];
    let parsed = WebhookSecret::new(exact).expect("exact MAX_SECRET_BYTES secret must pass");
    assert_eq!(parsed.as_bytes().len(), WebhookSecret::MAX_SECRET_BYTES);

    let oversized = vec![b's'; WebhookSecret::MAX_SECRET_BYTES + 1];
    let err = WebhookSecret::new(oversized)
        .expect_err("MAX_SECRET_BYTES + 1 secret must refuse fail-closed");
    assert!(
        matches!(err, WebhookRefusal::InvalidSecret(_)),
        "expected WebhookRefusal::InvalidSecret, got {err:?}"
    );
}
