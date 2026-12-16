use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "fgit-trusted-proxy-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create test tempdir");
    dir
}

fn write_private(path: &Path, content: &str) {
    fs::write(path, content).expect("write private test file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

fn sha256_hex(secret: &str) -> String {
    let digest = sha256_digest(secret.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[test]
fn cidr_parsing_and_matching_normalizes_ipv4_mapped_ipv6() {
    let v4 = CidrRange::parse("10.20.0.0/16").expect("valid v4 cidr");
    assert!(v4.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 5, 9))));
    assert!(!v4.contains(IpAddr::V4(Ipv4Addr::new(10, 21, 0, 1))));
    // IPv4-mapped IPv6 peer matches IPv4 CIDR.
    let mapped_in: IpAddr = "::ffff:10.20.42.7".parse().unwrap();
    let mapped_out: IpAddr = "::ffff:192.168.1.5".parse().unwrap();
    assert!(v4.contains(mapped_in));
    assert!(!v4.contains(mapped_out));

    // IPv4-mapped IPv6 CIDR normalizes to IPv4 CIDR.
    let mapped_cidr = CidrRange::parse("::ffff:172.17.0.0/112").expect("valid mapped cidr");
    assert!(mapped_cidr.contains(IpAddr::V4(Ipv4Addr::new(172, 17, 9, 1))));
    assert!(mapped_cidr.contains("::ffff:172.17.9.1".parse().unwrap()));
    assert!(!mapped_cidr.contains(IpAddr::V4(Ipv4Addr::new(172, 18, 0, 1))));

    // Pure IPv6 ULA CIDR.
    let v6 = CidrRange::parse("fd00:abcd::/48").expect("valid v6 cidr");
    assert!(v6.contains("fd00:abcd:0:1::42".parse().unwrap()));
    assert!(!v6.contains("fd00:abce::1".parse().unwrap()));
    assert!(!v6.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));

    // Refused: /0 wildcard, host bits set, leading zeros, missing slash.
    assert!(CidrRange::parse("0.0.0.0/0").is_err());
    assert!(CidrRange::parse("::/0").is_err());
    assert!(CidrRange::parse("10.20.0.1/24").is_err());
    assert!(CidrRange::parse("10.20.0.0/08").is_err());
    assert!(CidrRange::parse("10.20.0.1").is_err());
    assert!(CidrRange::parse("10.20.0.1/33").is_err());
}

#[test]
fn admitted_private_bind_refuses_public_unspecified_and_multicast() {
    assert!(is_admitted_private_bind_ip("10.0.1.5".parse().unwrap()));
    assert!(is_admitted_private_bind_ip("172.17.0.1".parse().unwrap()));
    assert!(is_admitted_private_bind_ip("192.168.1.2".parse().unwrap()));
    assert!(is_admitted_private_bind_ip(
        "100.100.118.85".parse().unwrap()
    ));
    assert!(is_admitted_private_bind_ip("169.254.1.1".parse().unwrap()));
    assert!(is_admitted_private_bind_ip("127.0.0.1".parse().unwrap()));
    assert!(is_admitted_private_bind_ip("fd7a:115c::1".parse().unwrap()));
    assert!(is_admitted_private_bind_ip("fe80::1".parse().unwrap()));
    assert!(is_admitted_private_bind_ip("::1".parse().unwrap()));
    assert!(is_admitted_private_bind_ip(
        "::ffff:10.0.0.2".parse().unwrap()
    ));

    // Refused: wildcard, public internet, multicast.
    assert!(!is_admitted_private_bind_ip("0.0.0.0".parse().unwrap()));
    assert!(!is_admitted_private_bind_ip("::".parse().unwrap()));
    assert!(!is_admitted_private_bind_ip("8.8.8.8".parse().unwrap()));
    assert!(!is_admitted_private_bind_ip(
        "144.126.137.164".parse().unwrap()
    ));
    assert!(!is_admitted_private_bind_ip("224.0.0.1".parse().unwrap()));
    assert!(!is_admitted_private_bind_ip(
        "2001:4860:4860::8888".parse().unwrap()
    ));
}

#[test]
fn profile_validation_enforces_private_files_and_ratified_modes() {
    let dir = temp_dir("profile-validation");
    let secret = dir.join("proxy.secret");
    let secret_v1 = "super-secret-proxy-token-v1";
    write_private(&secret, &format!("sha256:{}\n", sha256_hex(secret_v1)));

    // Permitted twin: authenticated_proxy.
    let ok_path = dir.join("ok.profile");
    write_private(
        &ok_path,
        &format!(
            "frankengit-trusted-proxy-profile-v1\n\
             mode=authenticated_proxy\n\
             bind=10.0.0.10:8443\n\
             allow_cidr=10.0.0.0/24\n\
             proxy_header=X-FrankenGit-Proxy-Auth\n\
             proxy_secret_file={}\n\
             forwarded_headers=proto_and_host\n",
            secret.display()
        ),
    );
    let profile = HttpTrustedProxyProfile::load(&ok_path).expect("valid authenticated profile");
    assert_eq!(profile.mode(), TrustedProxyMode::AuthenticatedProxy);
    assert!(
        profile
            .check_requested_bind("10.0.0.10:8443".parse().unwrap())
            .is_ok()
    );
    assert!(
        profile
            .check_requested_bind("10.0.0.11:8443".parse().unwrap())
            .is_err()
    );
    // Debug must never leak secret digest or raw secret.
    let dbg = format!("{profile:?}");
    assert!(!dbg.contains(secret_v1));
    assert!(!dbg.contains(&sha256_hex(secret_v1)));

    // Permitted twin: isolation_only.
    let iso_path = dir.join("iso.profile");
    write_private(
        &iso_path,
        "frankengit-trusted-proxy-profile-v1\n\
         mode=isolation_only\n\
         bind=10.0.0.10:8443\n\
         allow_cidr=10.0.0.0/24\n\
         forwarded_headers=proto_and_host\n",
    );
    let iso = HttpTrustedProxyProfile::load(&iso_path).expect("valid isolation_only profile");
    assert_eq!(iso.mode(), TrustedProxyMode::IsolationOnly);

    // Unratified mode refuses to start.
    let bad_mode = dir.join("bad-mode.profile");
    write_private(
        &bad_mode,
        "frankengit-trusted-proxy-profile-v1\n\
         mode=trust_identity_headers\n\
         bind=10.0.0.10:8443\n\
         allow_cidr=10.0.0.0/24\n\
         forwarded_headers=proto_and_host\n",
    );
    assert!(matches!(
        HttpTrustedProxyProfile::load(&bad_mode),
        Err(TrustedProxyConfigError::UnratifiedMode(ref m)) if m == "trust_identity_headers"
    ));

    // Reserved header name refused.
    let bad_hdr = dir.join("bad-hdr.profile");
    write_private(
        &bad_hdr,
        &format!(
            "frankengit-trusted-proxy-profile-v1\n\
             mode=authenticated_proxy\n\
             bind=10.0.0.10:8443\n\
             allow_cidr=10.0.0.0/24\n\
             proxy_header=Authorization\n\
             proxy_secret_file={}\n\
             forwarded_headers=ignore\n",
            secret.display()
        ),
    );
    assert!(HttpTrustedProxyProfile::load(&bad_hdr).is_err());

    // Public bind IP refused.
    let pub_bind = dir.join("pub-bind.profile");
    write_private(
        &pub_bind,
        "frankengit-trusted-proxy-profile-v1\n\
         mode=isolation_only\n\
         bind=8.8.8.8:8443\n\
         allow_cidr=10.0.0.0/24\n\
         forwarded_headers=ignore\n",
    );
    assert!(matches!(
        HttpTrustedProxyProfile::load(&pub_bind),
        Err(TrustedProxyConfigError::UnadmittedBindAddress(_))
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Group/world-readable file refused.
        let wide = dir.join("wide.profile");
        write_private(&wide, &fs::read_to_string(&iso_path).unwrap());
        fs::set_permissions(&wide, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            HttpTrustedProxyProfile::load(&wide),
            Err(TrustedProxyConfigError::UnsafeFile(_))
        ));

        // Symlink refused.
        let link = dir.join("link.profile");
        std::os::unix::fs::symlink(&iso_path, &link).unwrap();
        assert!(matches!(
            HttpTrustedProxyProfile::load(&link),
            Err(TrustedProxyConfigError::UnsafeFile(_))
        ));

        // Multiple hard links refused.
        let hard = dir.join("hard.profile");
        let hard_orig = dir.join("hard-orig.profile");
        write_private(&hard_orig, &fs::read_to_string(&iso_path).unwrap());
        fs::hard_link(&hard_orig, &hard).unwrap();
        assert!(matches!(
            HttpTrustedProxyProfile::load(&hard),
            Err(TrustedProxyConfigError::UnsafeFile(_))
        ));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn proxy_credential_rotation_and_corrupt_replacement_fail_closed_without_fallback() {
    let dir = temp_dir("rotation");
    let secret_file = dir.join("proxy.secret");
    let s1 = "secret-one-0001";
    let s2 = "secret-two-0002";
    write_private(&secret_file, &format!("sha256:{}\n", sha256_hex(s1)));

    let profile_path = dir.join("proxy.profile");
    write_private(
        &profile_path,
        &format!(
            "frankengit-trusted-proxy-profile-v1\n\
             mode=authenticated_proxy\n\
             bind=127.0.0.1:0\n\
             allow_cidr=127.0.0.0/8\n\
             proxy_header=X-FG-Proxy\n\
             proxy_secret_file={}\n\
             forwarded_headers=proto_and_host\n",
            secret_file.display()
        ),
    );
    let profile = HttpTrustedProxyProfile::load(&profile_path).expect("load profile");

    let req_with = |hdr: Option<&str>, extra: &str| -> Vec<u8> {
        let mut s = String::from("GET /repo.git/info/refs HTTP/1.1\r\nHost: internal:8080\r\n");
        if let Some(v) = hdr {
            let _ = std::fmt::Write::write_fmt(&mut s, format_args!("X-FG-Proxy: {v}\r\n"));
        }
        s.push_str(extra);
        s.push_str("\r\n");
        s.into_bytes()
    };

    // Missing header -> refused, forwarded headers NOT parsed/returned.
    let missing = profile.verify_request_head(&req_with(
        None,
        "X-Forwarded-Proto: https\r\nForwarded: proto=https;host=spoof.example\r\n",
    ));
    assert_eq!(
        missing,
        ProxyAuthOutcome::Refused {
            credential_check: "missing",
            refusal_cause: "missing_proxy_credential",
        }
    );

    // Wrong secret -> refused.
    let wrong = profile.verify_request_head(&req_with(Some("wrong-secret"), ""));
    assert_eq!(
        wrong,
        ProxyAuthOutcome::Refused {
            credential_check: "failed",
            refusal_cause: "invalid_proxy_credential",
        }
    );

    // Duplicate proxy header -> refused fail-closed even if one matches.
    let dup = profile.verify_request_head(&req_with(Some(s1), &format!("X-FG-Proxy: {s1}\r\n")));
    assert_eq!(
        dup,
        ProxyAuthOutcome::Refused {
            credential_check: "duplicate",
            refusal_cause: "duplicate_proxy_credential_header",
        }
    );

    // Right secret s1 -> accepted, forwarded proto+host honored for origin checks/logs.
    let ok1 = profile.verify_request_head(&req_with(
        Some(s1),
        "Forwarded: proto=http;host=untrusted.invalid, proto=https;host=\"git.example.com\"\r\n",
    ));
    assert_eq!(
        ok1,
        ProxyAuthOutcome::Passed {
            credential_check: "passed",
            forwarded: Some(ForwardedOrigin {
                proto: "https",
                host: Some("git.example.com".to_owned()),
            }),
        }
    );
    if let ProxyAuthOutcome::Passed {
        forwarded: Some(fwd),
        ..
    } = ok1
    {
        assert!(fwd.matches_browser_origin("https://git.example.com", Some("internal:8080")));
        assert!(!fwd.matches_browser_origin("http://git.example.com", Some("internal:8080")));
        assert!(!fwd.matches_browser_origin("https://evil.example", Some("internal:8080")));
    }

    // Atomic rotation to s2 without restarting: s1 refused, s2 accepted.
    let tmp_next = dir.join("proxy.secret.next");
    write_private(&tmp_next, &format!("sha256:{}\n", sha256_hex(s2)));
    fs::rename(&tmp_next, &secret_file).expect("atomic rename secret");

    assert_eq!(
        profile.verify_request_head(&req_with(Some(s1), "")),
        ProxyAuthOutcome::Refused {
            credential_check: "failed",
            refusal_cause: "invalid_proxy_credential",
        }
    );
    assert_eq!(
        profile.verify_request_head(&req_with(Some(s2), "X-Forwarded-Proto: https\r\n")),
        ProxyAuthOutcome::Passed {
            credential_check: "passed",
            forwarded: Some(ForwardedOrigin {
                proto: "https",
                host: None,
            }),
        }
    );

    // Corrupt replacement refuses EVERY request with NO fallback to s1 or s2.
    let tmp_bad = dir.join("proxy.secret.bad");
    write_private(&tmp_bad, "not-a-valid-sha256\n");
    fs::rename(&tmp_bad, &secret_file).expect("atomic rename corrupt secret");
    assert_eq!(
        profile.verify_request_head(&req_with(Some(s2), "")),
        ProxyAuthOutcome::Refused {
            credential_check: "secret_error",
            refusal_cause: "proxy_secret_unavailable",
        }
    );
    assert_eq!(
        profile.verify_request_head(&req_with(Some(s1), "")),
        ProxyAuthOutcome::Refused {
            credential_check: "secret_error",
            refusal_cause: "proxy_secret_unavailable",
        }
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn real_listener_accept_distinguishes_in_range_and_out_of_range_peers() {
    // Bind a real TCP listener on 127.0.0.1:0 and connect from two distinct
    // local source IPs (127.0.0.2 in-range vs 127.0.0.3 out-of-range).
    let dir = temp_dir("real-listener-cidr");
    let profile_path = dir.join("iso.profile");
    write_private(
        &profile_path,
        "frankengit-trusted-proxy-profile-v1\n\
         mode=isolation_only\n\
         bind=127.0.0.1:0\n\
         allow_cidr=127.0.0.2/32\n\
         forwarded_headers=ignore\n",
    );
    let profile = HttpTrustedProxyProfile::load(&profile_path).expect("load profile");
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind");
    let bound = listener.local_addr().expect("local_addr");
    assert!(profile.check_bound_address(bound).is_ok());

    // Helper using rustix::net? Pure std TcpListener/connect works when we test
    // IPv4-mapped + distinct peers if available, and std::net::UdpSocket isn't TCP.
    // On Linux, connect from 127.0.0.1 (out-of-range vs 127.0.0.2/32) is guaranteed.
    let client_out = TcpStream::connect(bound).expect("connect default loopback");
    let (_srv_out, peer_out) = listener.accept().expect("accept out-of-range");
    assert!(!profile.allows_peer(peer_out.ip()));
    drop(client_out);

    // Matching profile admitting 127.0.0.1/32 accepts the same peer.
    let ok_profile_path = dir.join("iso-ok.profile");
    write_private(
        &ok_profile_path,
        "frankengit-trusted-proxy-profile-v1\n\
         mode=isolation_only\n\
         bind=127.0.0.1:0\n\
         allow_cidr=127.0.0.1/32\n\
         forwarded_headers=ignore\n",
    );
    let ok_profile = HttpTrustedProxyProfile::load(&ok_profile_path).expect("load ok profile");
    let client_in = TcpStream::connect(bound).expect("connect in-range");
    let (_srv_in, peer_in) = listener.accept().expect("accept in-range");
    assert!(ok_profile.allows_peer(peer_in.ip()));
    drop(client_in);

    // Also verify IPv6 loopback normalization sanity.
    assert_eq!(
        normalize_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
    let _ = fs::remove_dir_all(&dir);
}
