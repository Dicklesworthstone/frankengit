//! Executable `fg serve-ssh` binding for the pure-Rust SSH transport service.
//!
//! Provides bounded or explicitly continuous SSH service with host key configuration,
//! deploy-key authentication, and typed Git command dispatch (`git-upload-pack`
//! and `git-receive-pack`).

use std::collections::BTreeMap;
#[cfg(test)]
use std::fs;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fgit_cli::CliOutcome;
use fgit_crypto::sha256_digest;
use fgit_identity::deploy_key::{DeployKeyBinding, DeployKeyScope};
use fgit_node::{
    CanonicalDeployKeyAuthorizer, FileDeployKeyAuthorizer, NodeConfig, OneNode,
    RepositoryResolutionInput, SshServerLimits, SshServerReceipt, UnownedRepositoryAuthorizer,
};
use fgit_ssh::{SigningKey, SshCommandAuthorizer, StaticDeployKeyAuthorizer};
use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};

#[path = "ssh_server/identity.rs"]
mod identity;
#[path = "ssh_server/repositories.rs"]
mod repositories;

const USAGE: &str = "usage: fg serve-ssh <storage-root> <tenant-id> <repository-id> <listen-address>
  --host-key-file <path>
  (--deploy-key <pubkey-hex> --principal <principal-id-hex> --scopes <read|write|read,write> | --deploy-keys-file <path> | --canonical-deploy-keys)
  [--canonical-deploy-keys]
  (--identity-storage-root <path> --identity-tenant <id> --identity-repository <id> [--identity-object-format sha1|sha256] | --unowned-repositories)
  [--allow-receive]
  [--require-lfs-payloads <absolute-private-directory>]
  [--expected-incarnation <id>]
  [--max-sessions <1..1000000>]
  [--max-in-flight <1..16>]
  [--continuous --stop-file <absent-path>]
  [--session-timeout-secs <non-zero>] [--session-secs-per-mib <n>] [--session-max-extension-secs <n>] [--processing-timeout-secs <non-zero>]
  [--receive-max-input-mib <non-zero>] [--receive-max-expanded-mib <non-zero>] [--receive-max-blob-mib <1..1024>] [--pack-max-expanded-mib <non-zero>] [--upload-max-graph-edges <1..268435456>] [--upload-keepalive-secs <0..300>] [--pack-max-blob-mib <non-zero>] [--pack-compression default|adaptive] [--pack-cache-mib <0..65536>] [--received-pack-cache-mib <0..65536>] [--enable-ref-in-want] [--enable-object-info] [--no-upload-visibility-warmup] [--no-persistent-upload-visibility]

Deploy-key files retain the three-column legacy format. To limit native ref writes,
start the file with frankengit-ssh-deploy-keys-v2 and give every row a fourth field:
all | none | exact:<lowercase-ref-hex> | prefix:<lowercase-namespace-hex>.
Separate multiple selectors with commas; prefix namespaces must end in a slash.
The complete file is reloaded at each command; see docs/SSH_REF_WRITE_SCOPES.md.

For multiple repositories on one listener, use:
  fg serve-ssh <listen-address> --repositories-file <absolute-private-file> --host-key-file <path>
See docs/MULTI_REPOSITORY_SSH.md for the bounded, incarnation-pinned route table.";

enum SshAuthorizerConfig {
    Static(Arc<dyn SshCommandAuthorizer>),
    Guarded(Arc<dyn SshCommandAuthorizer>),
    Canonical {
        fallback: Option<Arc<dyn SshCommandAuthorizer>>,
        require_unowned: bool,
    },
}

impl SshAuthorizerConfig {
    fn bind(self, node: &OneNode) -> Result<Arc<dyn SshCommandAuthorizer>, fgit_ssh::AuthRefusal> {
        let (authorizer, require_unowned): (Arc<dyn SshCommandAuthorizer>, bool) = match self {
            Self::Static(auth) => (auth, true),
            Self::Guarded(auth) => (
                Arc::new(CanonicalDeployKeyAuthorizer::for_explicit_source(node, auth)),
                false,
            ),
            Self::Canonical {
                fallback,
                require_unowned,
            } => (
                Arc::new(CanonicalDeployKeyAuthorizer::for_node(node, fallback)),
                require_unowned,
            ),
        };
        if require_unowned {
            Ok(Arc::new(UnownedRepositoryAuthorizer::try_for_node(
                node, authorizer,
            )?))
        } else {
            Ok(authorizer)
        }
    }

    #[cfg(test)]
    fn authorize_command(
        &self,
        authenticated_key: &[u8; 32],
        repository_id: RepositoryId,
        service: fgit_ssh::command::SshGitService,
    ) -> Result<PrincipalId, fgit_ssh::AuthRefusal> {
        match self {
            Self::Static(auth)
            | Self::Guarded(auth)
            | Self::Canonical {
                fallback: Some(auth),
                ..
            } => auth.authorize_command(authenticated_key, repository_id, service),
            Self::Canonical { fallback: None, .. } => Err(fgit_ssh::AuthRefusal::DeployKey(
                fgit_identity::deploy_key::DeployKeyRefusal::NoBindingForKey,
            )),
        }
    }
}

struct Prepared {
    configuration: NodeConfig,
    listen: String,
    limits: SshServerLimits,
    host_signing_key: SigningKey,
    authorizer: SshAuthorizerConfig,
    allow_receive: bool,
    stop_file: Option<PathBuf>,
}

fn integer(value: &str, flag: &str, zero: bool) -> Result<u64, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {flag}: expected a decimal integer"));
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|n| zero || *n != 0)
        .ok_or_else(|| format!("invalid {flag}: integer is zero or out of range"))
}

fn parse_hex_key_32(hex_str: &str, desc: &str) -> Result<[u8; 32], String> {
    let clean = hex_str.trim();
    if clean.len() != 64 {
        return Err(format!(
            "invalid {desc}: expected 64 hex characters (32 bytes), got {}",
            clean.len()
        ));
    }
    if !clean.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("invalid {desc}: expected ASCII hex characters"));
    }
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        let slice = &clean[i * 2..i * 2 + 2];
        *byte = u8::from_str_radix(slice, 16)
            .map_err(|_| format!("invalid {desc}: invalid hex byte at position {i}"))?;
    }
    Ok(bytes)
}

const MAX_HOST_KEY_FILE_BYTES: usize = 4096;

fn read_host_key(path: &Path) -> Result<SigningKey, String> {
    let content =
        fgit_cli::bounded_file::read_regular_bytes(path, MAX_HOST_KEY_FILE_BYTES, "host key file")?;
    let key_bytes = if content.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&content);
        arr
    } else {
        let text = std::str::from_utf8(&content)
            .map_err(|_| "host key file contains invalid UTF-8 hex")?;
        parse_hex_key_32(text, "host signing key")?
    };
    Ok(SigningKey::from_bytes(&key_bytes))
}

fn parse_scopes(text: &str) -> Result<Vec<DeployKeyScope>, String> {
    let mut scopes = Vec::new();
    for part in text.split(',') {
        match part.trim() {
            "read" => scopes.push(DeployKeyScope::Read),
            "write" => scopes.push(DeployKeyScope::Write),
            other => {
                return Err(format!(
                    "invalid deploy key scope `{other}`; expected `read` or `write`"
                ));
            }
        }
    }
    if scopes.is_empty() {
        return Err("no deploy key scopes specified".into());
    }
    Ok(scopes)
}

fn parse(arguments: &[String]) -> Result<Prepared, String> {
    if arguments.first().map(String::as_str) != Some("serve-ssh") {
        return Err(USAGE.into());
    }
    let mut flags = BTreeMap::new();
    let mut positional = Vec::new();
    let mut allow_receive = false;
    let mut continuous = false;
    let mut canonical_deploy_keys = false;

    let mut index = 1;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        if argument == "--continuous" {
            if continuous {
                return Err("duplicate --continuous".into());
            }
            continuous = true;
            index += 1;
        } else if argument == "--allow-receive" {
            allow_receive = true;
            index += 1;
        } else if argument == "--canonical-deploy-keys" {
            if canonical_deploy_keys {
                return Err("duplicate --canonical-deploy-keys".into());
            }
            canonical_deploy_keys = true;
            index += 1;
        } else if argument == identity::UNOWNED_FLAG
            || crate::guarded_git_server::UPLOAD_PACK_FEATURE_FLAGS.contains(&argument)
        {
            if flags.insert(argument, "").is_some() {
                return Err(format!("duplicate {argument}"));
            }
            index += 1;
        } else if argument.starts_with("--") {
            if !matches!(
                argument,
                "--host-key-file"
                    | "--deploy-key"
                    | "--principal"
                    | "--scopes"
                    | "--deploy-keys-file"
                    | "--expected-incarnation"
                    | "--identity-storage-root"
                    | "--identity-tenant"
                    | "--identity-repository"
                    | "--identity-object-format"
                    | "--capacity-state-dir"
                    | "--capacity-account"
                    | "--max-sessions"
                    | "--max-in-flight"
                    | "--stop-file"
            ) && !crate::guarded_git_server::SESSION_AND_ENVELOPE_FLAGS.contains(&argument)
            {
                return Err(USAGE.into());
            }
            let value = arguments
                .get(index + 1)
                .ok_or_else(|| USAGE.to_owned())?
                .as_str();
            if flags.insert(argument, value).is_some() {
                return Err(format!("duplicate {argument}"));
            }
            index += 2;
        } else {
            positional.push(argument);
            index += 1;
        }
    }

    let [root, tenant, repository, listen] = positional.as_slice() else {
        return Err(USAGE.into());
    };

    let identity = identity::parse(&flags)?;
    let stop_file = match (continuous, flags.get("--stop-file")) {
        (false, None) => None,
        (true, Some(path)) if !path.is_empty() && !flags.contains_key("--max-sessions") => {
            Some(PathBuf::from(*path))
        }
        (true, Some(_)) if flags.contains_key("--max-sessions") => {
            return Err("--continuous cannot be combined with --max-sessions".into());
        }
        _ => {
            return Err("--continuous and a nonempty --stop-file must be supplied together".into());
        }
    };
    let sessions = flags
        .get("--max-sessions")
        .map(|v| integer(v, "--max-sessions", false))
        .transpose()?
        .unwrap_or(1000);
    let in_flight = flags
        .get("--max-in-flight")
        .map(|v| integer(v, "--max-in-flight", false))
        .transpose()?
        .unwrap_or(16);

    let sessions = usize::try_from(sessions).map_err(|_| "SSH session limit exceeds platform")?;
    let in_flight =
        usize::try_from(in_flight).map_err(|_| "SSH in-flight limit exceeds platform")?;
    let limits = SshServerLimits::try_new(sessions, in_flight).map_err(|e| e.to_string())?;

    let tenant = TenantId::from_hex(tenant).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(repository).map_err(|e| e.to_string())?;

    let host_key_file = flags
        .get("--host-key-file")
        .ok_or_else(|| "--host-key-file is required".to_owned())?;
    let host_signing_key = read_host_key(Path::new(host_key_file))?;

    let route_digest = sha256_digest(format!("{repository}.git").as_bytes());
    let mut route_repo_bytes = [0u8; 16];
    route_repo_bytes.copy_from_slice(&route_digest[..16]);
    let route_repo_id = RepositoryId::from_bytes(route_repo_bytes);

    let explicit_authorizer: Option<Arc<dyn SshCommandAuthorizer>> =
        if let Some(path) = flags.get("--deploy-keys-file") {
            if ["--deploy-key", "--principal", "--scopes"]
                .iter()
                .any(|flag| flags.contains_key(flag))
            {
                return Err(
                "--deploy-keys-file cannot be combined with --deploy-key, --principal or --scopes"
                    .into(),
            );
            }
            Some(Arc::new(
                FileDeployKeyAuthorizer::try_new(PathBuf::from(*path), repository, route_repo_id)
                    .map_err(|error| format!("cannot load deploy keys file: {error}"))?,
            ))
        } else if let Some(key_hex) = flags.get("--deploy-key") {
            let principal_hex = flags.get("--principal").ok_or_else(|| {
                "--principal is required when --deploy-key is specified".to_owned()
            })?;
            let scopes_str = flags
                .get("--scopes")
                .ok_or_else(|| "--scopes is required when --deploy-key is specified".to_owned())?;

            let pub_bytes = parse_hex_key_32(key_hex, "deploy key")?;
            let principal = PrincipalId::from_hex(principal_hex).map_err(|e| e.to_string())?;
            let scopes = parse_scopes(scopes_str)?;

            let fgit_key = fgit_crypto::VerifyingKey::from_bytes(pub_bytes);
            let b1 = DeployKeyBinding::register(repository, principal, fgit_key, &scopes)
                .map_err(|e| format!("cannot register deploy key: {e}"))?;
            let mut deploy_keys = vec![b1];

            if route_repo_id != repository {
                let b2 = DeployKeyBinding::register(route_repo_id, principal, fgit_key, &scopes)
                    .map_err(|e| format!("cannot register deploy key: {e}"))?;
                deploy_keys.push(b2);
            }
            Some(Arc::new(StaticDeployKeyAuthorizer::new(deploy_keys)))
        } else {
            None
        };

    let authorizer = if canonical_deploy_keys {
        SshAuthorizerConfig::Canonical {
            fallback: explicit_authorizer,
            require_unowned: identity.is_none(),
        }
    } else if let Some(auth) = explicit_authorizer {
        if identity.is_some() {
            SshAuthorizerConfig::Guarded(auth)
        } else {
            SshAuthorizerConfig::Static(auth)
        }
    } else {
        return Err(
            "either --deploy-key, --deploy-keys-file, or --canonical-deploy-keys must be provided"
                .into(),
        );
    };

    let mut configuration = NodeConfig::new(PathBuf::from(*root), tenant, repository);
    if let Some(value) = flags.get("--expected-incarnation") {
        configuration =
            configuration.with_resolution_input(RepositoryResolutionInput::TransportTarget(
                RepositoryIncarnationId::from_hex(value).map_err(|e| e.to_string())?,
            ));
    }
    if let Some(identity) = identity {
        configuration = configuration.with_identity_authority(identity);
    }
    if let Some(cap_dir) = flags.get("--capacity-state-dir") {
        let mut cap_cfg = fgit_node::CapacityQuotaConfig::new(PathBuf::from(*cap_dir));
        if let Some(raw_acct) = flags.get("--capacity-account") {
            let acct = PrincipalId::from_hex(raw_acct)
                .map_err(|_| "invalid --capacity-account".to_owned())?;
            cap_cfg = cap_cfg.with_fallback_account(acct);
        }
        configuration = configuration.with_capacity_quota(cap_cfg);
    } else if flags.contains_key("--capacity-account") {
        return Err("--capacity-account requires --capacity-state-dir".into());
    }
    let configuration =
        crate::guarded_git_server::apply_session_and_envelope_flags(configuration, &flags)?;

    Ok(Prepared {
        configuration,
        listen: (*listen).to_owned(),
        limits,
        host_signing_key,
        authorizer,
        allow_receive,
        stop_file,
    })
}

pub fn run(arguments: &[String]) -> Result<CliOutcome, String> {
    if arguments
        .iter()
        .any(|argument| argument == "--repositories-file")
    {
        return repositories::run(arguments);
    }
    let prepared = parse(arguments)?;
    let lfs_payloads_required = prepared.configuration.receive_lfs_root().is_some();
    let stop = prepared
        .stop_file
        .as_ref()
        .map(|path| crate::service_stop::StopFile::arm(path))
        .transpose()
        .map_err(|error| format!("cannot arm SSH stop control: {error}"))?;
    let mut node = OneNode::open_existing(prepared.configuration).map_err(|e| e.to_string())?;

    let serving: Result<SshServerReceipt, String> = (|| {
        node.validate_receive_lfs_storage()
            .map_err(|code| format!("cannot open required LFS custody: {code:?}"))?;
        let selected = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .map_err(|e| e.to_string())?;
        node.bring_into_service(selected.receipt().generation())
            .map_err(|e| e.to_string())?;
        let authorizer = prepared
            .authorizer
            .bind(&node)
            .map_err(|error| format!("SSH ownership assertion refused: {error}"))?;
        let listener = TcpListener::bind(&prepared.listen).map_err(|e| e.to_string())?;
        let listen_address = listener.local_addr().map_err(|e| e.to_string())?;

        let control = stop.as_ref().map(crate::service_stop::StopControl::new);
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "{{\"type\":\"ssh_listening\",\"schema_version\":1,\"address\":\"{}\",\"allow_receive\":{},\"lfs_payloads_required\":{lfs_payloads_required},\"repository_incarnation\":\"{}\",\"lifetime\":\"{}\"}}",
            listen_address,
            prepared.allow_receive,
            node.repository_incarnation_id(),
            if control.is_some() { "continuous" } else { "bounded" },
        )
        .and_then(|()| out.flush())
        .map_err(|error| format!("cannot report SSH readiness: {error}"))?;
        drop(out);

        if let Some(control) = control {
            node.serve_ssh_with_authorizer_until_stopped(
                listener,
                prepared.limits.max_in_flight,
                prepared.host_signing_key,
                authorizer,
                prepared.allow_receive,
                &|| control.should_stop(),
            )
        } else {
            node.serve_ssh_with_authorizer_bounded(
                &listener,
                prepared.limits,
                prepared.host_signing_key,
                authorizer,
                prepared.allow_receive,
            )
        }
        .map_err(|e| e.to_string())
    })();

    let cleanup = node.shutdown();
    match (serving, cleanup) {
        (Ok(receipt), Ok(())) => {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "{{\"type\":\"ssh_drained\",\"schema_version\":1,\"accepted\":{},\"completed_transports\":{},\"refused_transports\":{},\"lifetime\":\"{}\"}}",
                receipt.accepted_sessions(),
                receipt.completed_sessions(),
                receipt.refused_sessions(),
                if stop.is_some() { "continuous" } else { "bounded" },
            )
            .and_then(|()| out.flush())
            .map_err(|error| format!("cannot report SSH drain: {error}"))?;
            Ok(if stop.is_some() {
                CliOutcome::ContinuouslyServed {
                    listen_address,
                    service: receipt,
                    receive_path: "ssh",
                    unauthenticated_network_push: false,
                }
            } else {
                CliOutcome::Served {
                    listen_address,
                    service: receipt,
                    receive_path: "ssh",
                    unauthenticated_network_push: false,
                }
            })
        }
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(format!(
            "SSH service completed but node shutdown failed: {error}"
        )),
        (Err(error), Err(cleanup)) => Err(format!(
            "SSH service failed ({error}); node shutdown also failed ({cleanup})"
        )),
    }
}

#[cfg(all(test, unix))]
#[path = "ssh_server/live_keys_tests.rs"]
mod live_keys_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_selection_is_required_before_host_key_io() {
        let base: Vec<String> = [
            "serve-ssh",
            "not-opened",
            "11111111111111111111111111111111",
            "22222222222222222222222222222222",
            "127.0.0.1:0",
            "--host-key-file",
            "must-not-be-read",
            "--canonical-deploy-keys",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(parse(&base).err().unwrap(), identity::REQUIRED);
        for extra in [
            vec!["--allow-receive"],
            vec!["--continuous", "--stop-file", "must-not-be-created"],
        ] {
            let mut arguments = base.clone();
            arguments.extend(extra.into_iter().map(str::to_owned));
            assert_eq!(parse(&arguments).err().unwrap(), identity::REQUIRED);
        }
        for extra in [
            vec!["--identity-tenant", "11111111111111111111111111111111"],
            vec!["--identity-object-format", "sha256"],
            vec!["--unowned-repositories", "--unowned-repositories"],
            vec!["--unowned-repositories", "--identity-storage-root", "identity"],
        ] {
            let mut arguments = base.clone();
            arguments.extend(extra.into_iter().map(str::to_owned));
            let error = parse(&arguments).err().unwrap();
            assert!(!error.contains("host key"), "{error}");
        }
    }

    #[test]
    fn test_parse_scopes() {
        assert_eq!(parse_scopes("read").unwrap(), vec![DeployKeyScope::Read]);
        assert_eq!(parse_scopes("write").unwrap(), vec![DeployKeyScope::Write]);
        assert_eq!(
            parse_scopes("read,write").unwrap(),
            vec![DeployKeyScope::Read, DeployKeyScope::Write]
        );
        assert!(parse_scopes("admin").is_err());
    }

    struct HostKey(PathBuf);
    impl Drop for HostKey {
        fn drop(&mut self) {
            fs::remove_file(&self.0).unwrap();
        }
    }

    #[test]
    fn pack_compression_requires_one_explicit_supported_profile() {
        let key = HostKey(std::env::temp_dir().join(format!(
            "fg-serve-ssh-pack-compression-{}.key",
            std::process::id()
        )));
        fs::write(&key.0, "11".repeat(32)).unwrap();
        let arguments = |extra: &[&str]| -> Vec<String> {
            [
                "serve-ssh",
                "not-opened",
                &"11".repeat(16),
                &"22".repeat(16),
                "127.0.0.1:0",
                "--host-key-file",
                key.0.to_str().unwrap(),
                "--deploy-key",
                &"33".repeat(32),
                "--principal",
                &"44".repeat(16),
                "--scopes",
                "read,write",
                "--unowned-repositories",
            ]
            .into_iter()
            .chain(extra.iter().copied())
            .map(str::to_owned)
            .collect()
        };
        let baseline = parse(&arguments(&[])).unwrap();
        assert!(!baseline.configuration.adaptive_pack_compression());
        for (value, enabled) in [("default", false), ("adaptive", true)] {
            let selected = parse(&arguments(&["--pack-compression", value])).unwrap();
            assert_eq!(selected.configuration.adaptive_pack_compression(), enabled);
            assert_eq!(
                selected.configuration.selected_pack_blob_limit(),
                baseline.configuration.selected_pack_blob_limit()
            );
            assert_eq!(
                selected.configuration.pack_cache_bytes(),
                baseline.configuration.pack_cache_bytes()
            );
            assert_eq!(
                selected.configuration.received_pack_cache_bytes(),
                baseline.configuration.received_pack_cache_bytes()
            );
            assert!(!selected.allow_receive);
        }
        for extra in [
            vec!["--pack-compression"],
            vec!["--pack-compression", ""],
            vec!["--pack-compression", "ADAPTIVE"],
            vec!["--pack-compression", "fixed"],
            vec!["--pack-compression", "adaptive "],
            vec![
                "--pack-compression",
                "default",
                "--pack-compression",
                "adaptive",
            ],
            vec![
                "--pack-compression",
                "adaptive",
                "--pack-compression",
                "adaptive",
            ],
            vec!["--pack-compression", "--pack-max-expanded-mib", "64"],
        ] {
            assert!(parse(&arguments(&extra)).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn serve_ssh_takes_the_same_receive_envelope_and_session_flags_as_serve() {
        let key = HostKey(
            std::env::temp_dir().join(format!("fg-serve-ssh-envelope-{}.key", std::process::id())),
        );
        fs::write(&key.0, "11".repeat(32)).unwrap();
        let arguments = |extra: &[&str]| -> Vec<String> {
            [
                "serve-ssh",
                "not-opened",
                &"11".repeat(16),
                &"22".repeat(16),
                "127.0.0.1:0",
                "--host-key-file",
                key.0.to_str().unwrap(),
                "--deploy-key",
                &"33".repeat(32),
                "--principal",
                &"44".repeat(16),
                "--scopes",
                "read,write",
                "--unowned-repositories",
            ]
            .into_iter()
            .chain(extra.iter().copied())
            .map(str::to_owned)
            .collect()
        };
        let ordinary = parse(&arguments(&[])).unwrap();
        assert_eq!(
            ordinary
                .configuration
                .git_daemon_receive_processing_timeout(),
            fgit_node::GitDaemonReceiveProcessingTimeout::DEFAULT,
        );
        let default = format!("{:?}", ordinary.configuration);
        let selected = parse(&arguments(&["--processing-timeout-secs", "1800"])).unwrap();
        assert_eq!(
            selected
                .configuration
                .git_daemon_receive_processing_timeout()
                .duration(),
            std::time::Duration::from_secs(1800),
        );
        assert!(!selected.allow_receive);
        for (extra, want_ref, object_info) in [
            (vec![], false, false),
            (vec!["--enable-ref-in-want"], true, false),
            (vec!["--enable-object-info"], false, true),
            (
                vec!["--enable-ref-in-want", "--enable-object-info"],
                true,
                true,
            ),
        ] {
            let selected = parse(&arguments(&extra)).unwrap();
            assert_eq!(
                selected.configuration.upload_pack_ref_in_want_enabled(),
                want_ref
            );
            assert_eq!(
                selected.configuration.upload_pack_object_info_enabled(),
                object_info
            );
            assert!(!selected.allow_receive);
        }
        for flag in crate::guarded_git_server::UPLOAD_PACK_FEATURE_FLAGS {
            assert!(parse(&arguments(&[flag, flag])).is_err());
            assert!(parse(&arguments(&[flag, "true"])).is_err());
        }
        assert!(
            parse(&arguments(&[]))
                .unwrap()
                .configuration
                .upload_visibility_warmup()
        );
        assert!(
            !parse(&arguments(&["--no-upload-visibility-warmup"]))
                .unwrap()
                .configuration
                .upload_visibility_warmup()
        );
        assert!(
            parse(&arguments(&[]))
                .unwrap()
                .configuration
                .persistent_upload_visibility()
        );
        assert!(
            !parse(&arguments(&["--no-persistent-upload-visibility"]))
                .unwrap()
                .configuration
                .persistent_upload_visibility()
        );
        assert!(
            parse(&arguments(&[]))
                .unwrap()
                .configuration
                .receive_lfs_root()
                .is_none()
        );
        #[cfg(unix)]
        {
            let selected = parse(&arguments(&[
                "--require-lfs-payloads",
                "/operator/lfs-custody",
            ]))
            .unwrap();
            assert!(!selected.allow_receive);
            assert!(selected.configuration.http_lfs_root().is_none());
            assert_eq!(
                selected.configuration.receive_lfs_root(),
                Some(Path::new("/operator/lfs-custody"))
            );
        }
        for extra in [
            vec!["--require-lfs-payloads"],
            vec!["--require-lfs-payloads", "relative-custody"],
            vec![
                "--require-lfs-payloads",
                "/one",
                "--require-lfs-payloads",
                "/two",
            ],
        ] {
            assert!(parse(&arguments(&extra)).is_err(), "{extra:?}");
        }
        assert_eq!(
            parse(&arguments(&[]))
                .unwrap()
                .configuration
                .selected_pack_blob_limit(),
            None
        );
        for (value, bytes) in [
            ("1", 1 << 20),
            ("32", 32 << 20),
            ("33", 33 << 20),
            ("96", 96 << 20),
        ] {
            assert_eq!(
                parse(&arguments(&["--pack-max-blob-mib", value]))
                    .unwrap()
                    .configuration
                    .selected_pack_blob_limit(),
                Some(bytes)
            );
        }
        for (flag, default, capacity) in [
            (
                "--pack-cache-mib",
                64 << 20,
                NodeConfig::pack_cache_bytes as fn(&NodeConfig) -> usize,
            ),
            (
                "--received-pack-cache-mib",
                128 << 20,
                NodeConfig::received_pack_cache_bytes as fn(&NodeConfig) -> usize,
            ),
        ] {
            assert_eq!(
                capacity(&parse(&arguments(&[])).unwrap().configuration),
                default,
            );
            for (value, bytes) in [("0", 0), ("1", 1 << 20), ("128", 128 << 20)] {
                assert_eq!(
                    capacity(&parse(&arguments(&[flag, value])).unwrap().configuration),
                    bytes,
                );
            }
            for flags in [
                vec![flag, "65537"],
                vec![flag, "18446744073709551615"],
                vec![flag, "-1"],
                vec![flag, "+1"],
                vec![flag, "1.5"],
                vec![flag, "0", flag, "1"],
                vec![flag],
            ] {
                assert!(parse(&arguments(&flags)).is_err(), "{flags:?}");
            }
        }
        let independent = parse(&arguments(&[
            "--pack-cache-mib",
            "1",
            "--received-pack-cache-mib",
            "0",
        ]))
        .unwrap()
        .configuration;
        assert_eq!(independent.pack_cache_bytes(), 1 << 20);
        assert_eq!(independent.received_pack_cache_bytes(), 0);
        let continuous = parse(&arguments(&[
            "--continuous",
            "--stop-file",
            "ssh.stop",
            "--max-in-flight",
            "2",
        ]))
        .unwrap();
        assert_eq!(continuous.stop_file, Some(PathBuf::from("ssh.stop")));
        assert_eq!(continuous.limits.max_in_flight, 2);
        assert!(!continuous.allow_receive);
        let widened = format!(
            "{:?}",
            parse(&arguments(&[
                "--receive-max-input-mib",
                "300",
                "--receive-max-expanded-mib",
                "500",
                "--pack-max-expanded-mib",
                "500",
                "--session-timeout-secs",
                "1800",
            ]))
            .unwrap()
            .configuration
        );
        // 300 MiB input and 500 MiB expanded reach the node configuration.
        for bytes in ["314572800", "524288000"] {
            assert!(widened.contains(bytes), "{bytes} missing from {widened}");
            assert!(!default.contains(bytes), "{bytes} already in {default}");
        }
        // The refused twins: a zero envelope, a zero timeout, a duplicate.
        for flags in [
            vec!["--receive-max-input-mib", "0"],
            vec!["--session-timeout-secs", "0"],
            vec!["--processing-timeout-secs", "0"],
            vec!["--processing-timeout-secs", "soon"],
            vec![
                "--processing-timeout-secs",
                "1",
                "--processing-timeout-secs",
                "2",
            ],
            vec!["--processing-timeout-secs"],
            vec!["--pack-max-blob-mib", "0"],
            vec!["--pack-max-blob-mib", "18446744073709551615"],
            vec!["--pack-max-blob-mib", "-1"],
            vec!["--pack-max-blob-mib", "+1"],
            vec!["--pack-max-blob-mib", "1.5"],
            vec!["--pack-max-blob-mib", "32", "--pack-max-blob-mib", "96"],
            vec!["--pack-max-blob-mib"],
            vec![
                "--pack-max-expanded-mib",
                "1",
                "--pack-max-expanded-mib",
                "2",
            ],
            vec!["--continuous"],
            vec!["--stop-file", "ssh.stop"],
            vec!["--continuous", "--stop-file", ""],
            vec!["--continuous", "--continuous", "--stop-file", "ssh.stop"],
            vec![
                "--continuous",
                "--stop-file",
                "ssh.stop",
                "--max-sessions",
                "1",
            ],
            vec![
                "--continuous",
                "--stop-file",
                "ssh.stop",
                "--max-in-flight",
                "0",
            ],
            vec![
                "--continuous",
                "--stop-file",
                "ssh.stop",
                "--max-in-flight",
                "17",
            ],
            vec!["--max-sessions", "18446744073709551615"],
        ] {
            assert!(parse(&arguments(&flags)).is_err(), "{flags:?}");
        }
    }
}
