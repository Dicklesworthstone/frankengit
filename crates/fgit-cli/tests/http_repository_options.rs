#![forbid(unsafe_code)]
//! Focused executable HTTP catalog validation using the production modules.

#[path = "../src/guarded_git_server.rs"]
pub mod guarded_git_server;
#[path = "../src/smart_http_server/repositories.rs"]
pub mod repositories;
#[path = "../src/service_stop.rs"]
pub mod service_stop;

#[cfg(unix)]
#[path = "http_repository_options/binary.rs"]
mod binary;

#[cfg(unix)]
#[test]
fn trusted_proxy_profile_cli_helper_enforces_bind_match_and_refuses_unratified_mode() {
    use std::collections::BTreeMap;
    use std::fs;
    use std::net::SocketAddr;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fgit-cli-tp-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let profile_path = dir.join("tp.profile");
    fs::write(
        &profile_path,
        "frankengit-trusted-proxy-profile-v1\n\
         mode=isolation_only\n\
         bind=10.1.2.3:8443\n\
         allow_cidr=10.1.0.0/16\n\
         forwarded_headers=proto_and_host\n",
    )
    .unwrap();
    fs::set_permissions(&profile_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Non-loopback without profile still refuses with exact message.
    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let non_loopback: SocketAddr = "10.1.2.3:8443".parse().unwrap();
    assert_eq!(
        guarded_git_server::parse_http_trusted_proxy_profile(&empty, non_loopback).unwrap_err(),
        "serve-http refuses non-loopback plaintext listeners (got 10.1.2.3:8443); \
         use a loopback address such as 127.0.0.1:0 or pass --trusted-proxy-profile <file>"
    );

    // Matching profile admits the private bind.
    let path_str = profile_path.to_str().unwrap();
    let mut with_profile = BTreeMap::new();
    with_profile.insert("--trusted-proxy-profile", path_str);
    let parsed = guarded_git_server::parse_http_trusted_proxy_profile(&with_profile, non_loopback)
        .unwrap()
        .expect("trusted proxy profile");
    assert_eq!(parsed.bind(), non_loopback);

    // Mismatched bind address refuses.
    let wrong_bind: SocketAddr = "10.1.2.4:8443".parse().unwrap();
    assert!(
        guarded_git_server::parse_http_trusted_proxy_profile(&with_profile, wrong_bind).is_err()
    );

    // Unratified mode refuses to start.
    let bad_path = dir.join("bad.profile");
    fs::write(
        &bad_path,
        "frankengit-trusted-proxy-profile-v1\n\
         mode=open_wildcard\n\
         bind=10.1.2.3:8443\n\
         allow_cidr=10.1.0.0/16\n\
         forwarded_headers=ignore\n",
    )
    .unwrap();
    fs::set_permissions(&bad_path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut bad_flags = BTreeMap::new();
    bad_flags.insert("--trusted-proxy-profile", bad_path.to_str().unwrap());
    let err =
        guarded_git_server::parse_http_trusted_proxy_profile(&bad_flags, non_loopback).unwrap_err();
    assert!(err.contains("not ratified"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}
