//! CLI-owned live deploy-key sources survive configuration parsing.

use super::*;
use fgit_identity::deploy_key::DeployKeyRefusal;
use fgit_ssh::{AuthRefusal, SshGitService};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0x22; 16]);
const PRINCIPAL: PrincipalId = PrincipalId::from_bytes([0x44; 16]);

struct Fixture {
    root: PathBuf,
    host: PathBuf,
    table: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-ssh-live-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).unwrap();
        let host = root.join("host-key");
        fs::write(&host, [0x11; 32]).unwrap();
        Self {
            table: root.join("deploy-keys"),
            host,
            root,
        }
    }

    fn replace(&self, contents: &str) {
        let replacement = self.root.join(format!(
            "replacement-{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&replacement)
            .unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        drop(file);
        fs::rename(replacement, &self.table).unwrap();
    }

    fn arguments(&self, credential_flags: &[&str], lifetime: &[&str]) -> Vec<String> {
        [
            "serve-ssh",
            "not-opened",
            &"11".repeat(16),
            &REPOSITORY.to_string(),
            "127.0.0.1:0",
            "--host-key-file",
            self.host.to_str().unwrap(),
            "--unowned-repositories",
        ]
        .into_iter()
        .chain(credential_flags.iter().copied())
        .chain(lifetime.iter().copied())
        .map(str::to_owned)
        .collect()
    }

    fn file_arguments(&self, lifetime: &[&str]) -> Vec<String> {
        self.arguments(
            &["--deploy-keys-file", self.table.to_str().unwrap()],
            lifetime,
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn row(seed: u8, principal: PrincipalId, scopes: &str) -> String {
    format!("{} {principal} {scopes}\n", hex(&key(seed)))
}

#[test]
fn file_credentials_remain_live_after_parsing_in_both_service_lifetimes() {
    for lifetime in [
        vec!["--max-sessions", "2"],
        vec!["--continuous", "--stop-file", "ssh.stop"],
    ] {
        let fixture = Fixture::new();
        fixture.replace(&row(1, PRINCIPAL, "read,write"));
        let prepared = parse(&fixture.file_arguments(&lifetime)).unwrap();
        let authorize = |seed, service| {
            prepared
                .authorizer
                .authorize_command(&key(seed), REPOSITORY, service)
        };
        assert_eq!(authorize(1, SshGitService::ReceivePack), Ok(PRINCIPAL));

        let rotated = PrincipalId::from_bytes([0x55; 16]);
        fixture.replace(&row(2, rotated, "read"));
        assert_eq!(
            authorize(1, SshGitService::UploadPack),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
        );
        assert_eq!(authorize(2, SshGitService::UploadPack), Ok(rotated));
        assert_eq!(
            authorize(2, SshGitService::ReceivePack),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                requested: DeployKeyScope::Write
            }))
        );

        fixture.replace(&format!("{}malformed later row\n", row(2, rotated, "read")));
        assert_eq!(
            authorize(2, SshGitService::UploadPack),
            Err(AuthRefusal::AuthorizationSourceUnavailable)
        );
        fixture.replace(&row(2, rotated, "read"));
        assert_eq!(authorize(2, SshGitService::UploadPack), Ok(rotated));
        fs::remove_file(&fixture.table).unwrap();
        assert_eq!(
            authorize(2, SshGitService::UploadPack),
            Err(AuthRefusal::AuthorizationSourceUnavailable)
        );
        fixture.replace("");
        assert_eq!(
            authorize(2, SshGitService::UploadPack),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
        );
    }
}

#[test]
fn invalid_file_configuration_refuses_before_starting_service() {
    let fixture = Fixture::new();
    assert!(parse(&fixture.file_arguments(&[])).is_err());
    fixture.replace("malformed\n");
    assert!(parse(&fixture.file_arguments(&[])).is_err());
    fixture.replace(&row(1, PRINCIPAL, "read"));
    assert!(parse(&fixture.file_arguments(&[])).is_ok());
    for (flag, value) in [
        ("--deploy-key", hex(&key(1))),
        ("--principal", PRINCIPAL.to_string()),
        ("--scopes", "read".to_owned()),
    ] {
        assert!(
            parse(&fixture.file_arguments(&[flag, &value])).is_err(),
            "{flag}"
        );
    }
}

#[test]
fn inline_credentials_keep_the_explicit_static_profile_and_scopes() {
    let fixture = Fixture::new();
    let args = fixture.arguments(
        &[
            "--deploy-key",
            &hex(&key(1)),
            "--principal",
            &PRINCIPAL.to_string(),
            "--scopes",
            "write,read,read",
        ],
        &[],
    );
    let prepared = parse(&args).unwrap();
    for service in [SshGitService::UploadPack, SshGitService::ReceivePack] {
        assert_eq!(
            prepared
                .authorizer
                .authorize_command(&key(1), REPOSITORY, service),
            Ok(PRINCIPAL)
        );
    }
    assert!(
        prepared
            .authorizer
            .authorize_command(&key(2), REPOSITORY, SshGitService::UploadPack)
            .is_err()
    );
    assert!(
        prepared
            .authorizer
            .authorize_command(
                &key(1),
                RepositoryId::from_bytes([0x33; 16]),
                SshGitService::UploadPack
            )
            .is_err()
    );
}

#[test]
fn non_ascii_hex_refuses_without_panicking_in_inline_or_host_key_parsing() {
    for malformed in ["€".repeat(21) + "0", "é".repeat(32)] {
        assert_eq!(malformed.len(), 64);
        assert!(parse_hex_key_32(&malformed, "test key").is_err());
        let fixture = Fixture::new();
        let args = fixture.arguments(
            &[
                "--deploy-key",
                &malformed,
                "--principal",
                &PRINCIPAL.to_string(),
                "--scopes",
                "read",
            ],
            &[],
        );
        assert!(parse(&args).is_err());
        fs::write(&fixture.host, malformed).unwrap();
        assert!(read_host_key(&fixture.host).is_err());
    }
}

#[test]
fn host_key_reader_refuses_symlinks_and_oversized_files() {
    let fixture = Fixture::new();
    // Positive twin: valid 32-byte raw key and 64-char hex key succeed.
    assert!(read_host_key(&fixture.host).is_ok());
    fs::write(&fixture.host, format!("{}\n", "ab".repeat(32))).unwrap();
    assert!(read_host_key(&fixture.host).is_ok());

    // Oversized file refuses before parsing.
    let oversized = fixture.root.join("oversized-host-key");
    fs::write(&oversized, vec![b'a'; MAX_HOST_KEY_FILE_BYTES + 1]).unwrap();
    let size_err = read_host_key(&oversized).unwrap_err();
    assert!(size_err.contains("regular file"), "unexpected: {size_err}");

    // Symlink refuses under O_NOFOLLOW / symlink_metadata.
    let link = fixture.root.join("host-key.link");
    std::os::unix::fs::symlink(&fixture.host, &link).unwrap();
    let link_err = read_host_key(&link).unwrap_err();
    assert!(link_err.contains("symlink"), "unexpected: {link_err}");
}

#[test]
fn identity_authority_guards_inline_and_file_keys_without_canonical_flag() {
    use fgit_admission::AdmissionLimits;
    use fgit_authority::IdempotencyKey;
    use fgit_forge::aggregate::{AccountNumber, ExpectedVersion};
    use fgit_forge::event::account::{
        AccountAction, AccountCommand, AccountIdentityKey, AccountKind,
    };
    use fgit_node::LoopbackReceiveSession;
    use fgit_types::{DecisionOutcome, GitHashAlgorithm};

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new();
        fixture.replace(&row(1, PRINCIPAL, "read,write"));
        let tenant = TenantId::from_bytes([0x11; 16]);
        let identity_repository = RepositoryId::from_bytes([0x66; 16]);
        let identity_root = fixture.root.join("identity");
        let repository_root = fixture.root.join("repository");
        let (mut identity, _) = OneNode::init(
            NodeConfig::new(identity_root.clone(), tenant, identity_repository)
                .with_object_format(format)
                .with_worker_threads(2),
        )
        .unwrap();
        identity.bring_into_service_at_current_head().unwrap();
        let request = identity.request_context();
        let session = |label: &str| {
            LoopbackReceiveSession::authenticated(
                PRINCIPAL,
                IdempotencyKey::new(label.as_bytes().to_vec()).unwrap(),
            )
        };
        let (_, terminal) = identity
            .runtime()
            .block_on(identity.admit_account_durable_in(
                &request,
                &session("ssh-owner-create"),
                &AccountCommand {
                    number: AccountNumber::FIRST,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal: PRINCIPAL,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: "owner".to_owned(),
                        },
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(terminal.outcome, DecisionOutcome::Committed { .. }));
        let (_, terminal) = identity
            .runtime()
            .block_on(identity.assign_repository_owner_in(
                &request,
                &session("ssh-owner-assign"),
                REPOSITORY,
                AccountNumber::FIRST,
                "/owner/repository.git".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(terminal.outcome, DecisionOutcome::Committed { .. }));

        // Both keys have canonical write grants. Explicit sources select only
        // key 1, so key 2 must remain refused and narrower file scopes must win.
        for (key_id, seed) in [(1, 1), (2, 2)] {
            let account = identity
                .runtime()
                .block_on(identity.read_account_in(&request, AccountNumber::FIRST))
                .unwrap()
                .unwrap();
            let (_, terminal) = identity
                .runtime()
                .block_on(identity.admit_account_durable_in(
                    &request,
                    &session(&format!("ssh-canonical-key-{key_id}")),
                    &AccountCommand {
                        number: AccountNumber::FIRST,
                        expected_version: ExpectedVersion::Exactly(account.version),
                        action: AccountAction::AddSshKey {
                            key_id,
                            public_key: key(seed),
                            label: format!("canonical-key-{key_id}"),
                        },
                    },
                    AdmissionLimits::default(),
                ))
                .unwrap();
            assert!(matches!(terminal.outcome, DecisionOutcome::Committed { .. }));
        }

        let (repository, _) = OneNode::init(
            NodeConfig::new(repository_root.clone(), tenant, REPOSITORY)
                .with_object_format(format)
                .with_worker_threads(2),
        )
        .unwrap();
        repository.shutdown().unwrap();
        let tenant_hex = tenant.to_string();
        let identity_repository_hex = identity_repository.to_string();
        let identity_flags = [
            "--identity-storage-root",
            identity_root.to_str().unwrap(),
            "--identity-tenant",
            tenant_hex.as_str(),
            "--identity-repository",
            identity_repository_hex.as_str(),
            "--identity-object-format",
            format.as_str(),
        ];
        let inline = fixture.arguments(
            &[
                "--deploy-key",
                &hex(&key(1)),
                "--principal",
                &PRINCIPAL.to_string(),
                "--scopes",
                "read,write",
            ],
            &identity_flags,
        );
        let file = fixture.file_arguments(&identity_flags);
        let mut services = Vec::new();
        for mut arguments in [inline, file] {
            arguments.retain(|argument| argument != "--unowned-repositories");
            arguments[1] = repository_root.to_str().unwrap().to_owned();
            assert!(
                arguments.iter().all(|argument| argument != "--canonical-deploy-keys")
            );
            let prepared = parse(&arguments).unwrap();
            let mut repository =
                OneNode::open_existing(prepared.configuration.with_worker_threads(2)).unwrap();
            repository.bring_into_service_at_current_head().unwrap();
            // Exercise the same binding used by run(), not the parser test shortcut.
            let authorizer = prepared.authorizer.bind(&repository);
            services.push((repository, authorizer));
        }
        let assert_commands = |writable: bool| {
            for (_, authorizer) in &services {
                assert_eq!(
                    authorizer.authorize_command(&key(1), REPOSITORY, SshGitService::UploadPack),
                    Ok(PRINCIPAL),
                );
                let write =
                    authorizer.authorize_command(&key(1), REPOSITORY, SshGitService::ReceivePack);
                if writable {
                    assert_eq!(write, Ok(PRINCIPAL));
                } else {
                    assert_eq!(
                        write,
                        Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                            requested: DeployKeyScope::Write,
                        })),
                    );
                }
                for unknown in [key(2), key(9)] {
                    assert_eq!(
                        authorizer.authorize_command(
                            &unknown,
                            REPOSITORY,
                            SshGitService::ReceivePack,
                        ),
                        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)),
                    );
                }
            }
        };
        assert_commands(true);
        let canonical = SshAuthorizerConfig::Canonical { fallback: None }.bind(&services[0].0);
        assert_eq!(
            canonical.authorize_command(&key(2), REPOSITORY, SshGitService::ReceivePack),
            Ok(PRINCIPAL),
        );
        fixture.replace(&row(1, PRINCIPAL, "read"));
        assert_eq!(
            services[1].1.authorize_command(
                &key(1),
                REPOSITORY,
                SshGitService::ReceivePack,
            ),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                requested: DeployKeyScope::Write,
            })),
        );
        assert_eq!(
            canonical.authorize_command(&key(1), REPOSITORY, SshGitService::ReceivePack),
            Ok(PRINCIPAL),
        );
        let selected_principal = PrincipalId::from_bytes([0x77; 16]);
        fixture.replace(&row(1, selected_principal, "read,write"));
        assert_eq!(
            services[1].1.authorize_command(
                &key(1),
                REPOSITORY,
                SshGitService::ReceivePack,
            ),
            Ok(selected_principal),
        );
        fixture.replace(&row(1, PRINCIPAL, "read,write"));
        drop(canonical);
        let (_, terminal) = identity
            .runtime()
            .block_on(identity.set_account_read_only_in(
                &request,
                &session("ssh-owner-read-only"),
                AccountNumber::FIRST,
                1,
                "operator read-only".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(terminal.outcome, DecisionOutcome::Committed { .. }));
        assert_commands(false);
        let (_, terminal) = identity
            .runtime()
            .block_on(identity.request_account_close_in(
                &request,
                &session("ssh-owner-close"),
                AccountNumber::FIRST,
                2,
                3,
                1,
                "owner closing".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(terminal.outcome, DecisionOutcome::Committed { .. }));
        assert_commands(false);
        for (repository, authorizer) in services {
            drop(authorizer);
            repository.shutdown().unwrap();
        }
        drop(request);
        identity.shutdown().unwrap();
    }
}
