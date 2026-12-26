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
        assert!(matches!(
            terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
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
        assert!(matches!(
            terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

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
            assert!(matches!(
                terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));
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
                arguments
                    .iter()
                    .all(|argument| argument != "--canonical-deploy-keys")
            );
            let prepared = parse(&arguments).unwrap();
            let mut repository =
                OneNode::open_existing(prepared.configuration.with_worker_threads(2)).unwrap();
            repository.bring_into_service_at_current_head().unwrap();
            // Exercise the same binding used by run(), not the parser test shortcut.
            let authorizer = prepared.authorizer.bind(&repository).unwrap();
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
        let canonical = SshAuthorizerConfig::Canonical {
            fallback: None,
            require_unowned: false,
        }
        .bind(&services[0].0)
        .unwrap();
        assert_eq!(
            canonical.authorize_command(&key(2), REPOSITORY, SshGitService::ReceivePack),
            Ok(PRINCIPAL),
        );
        fixture.replace(&row(1, PRINCIPAL, "read"));
        assert_eq!(
            services[1]
                .1
                .authorize_command(&key(1), REPOSITORY, SshGitService::ReceivePack,),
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
            services[1]
                .1
                .authorize_command(&key(1), REPOSITORY, SshGitService::ReceivePack,),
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
                3,
                "operator read-only".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_commands(false);
        let (_, terminal) = identity
            .runtime()
            .block_on(identity.request_account_close_in(
                &request,
                &session("ssh-owner-close"),
                AccountNumber::FIRST,
                4,
                5,
                1,
                "owner closing".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_commands(false);
        for (repository, authorizer) in services {
            drop(authorizer);
            repository.shutdown().unwrap();
        }
        drop(request);
        identity.shutdown().unwrap();
    }
}

#[test]
fn unowned_guard_pins_repository_even_when_its_inner_source_allows_other_routes() {
    use fgit_types::GitHashAlgorithm;
    use std::sync::atomic::AtomicUsize;

    struct PermissiveSource(AtomicUsize);
    impl SshCommandAuthorizer for PermissiveSource {
        fn authorize_repository_command(
            &self,
            authenticated_key: &[u8; 32],
            command: &fgit_ssh::command::SshGitCommand,
        ) -> Result<fgit_ssh::SshCommandGrant, AuthRefusal> {
            if command.service() == SshGitService::ReceivePack {
                return Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                    requested: DeployKeyScope::Write,
                }));
            }
            self.authorize_command(authenticated_key, REPOSITORY, command.service())
                .map(fgit_ssh::SshCommandGrant::unrestricted)
        }

        fn authorize_command(
            &self,
            _: &[u8; 32],
            _: RepositoryId,
            _: SshGitService,
        ) -> Result<PrincipalId, AuthRefusal> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(PRINCIPAL)
        }
    }

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new();
        let (mut node, _) = OneNode::init(
            NodeConfig::new(
                fixture.root.join("repository"),
                TenantId::from_bytes([0x11; 16]),
                REPOSITORY,
            )
            .with_object_format(format)
            .with_worker_threads(2),
        )
        .unwrap();
        node.bring_into_service_at_current_head().unwrap();
        let source = Arc::new(PermissiveSource(AtomicUsize::new(0)));
        let guard = UnownedRepositoryAuthorizer::try_for_node(&node, source.clone()).unwrap();
        assert_eq!(
            guard.authorize_command(
                &key(1),
                RepositoryId::from_bytes([0x77; 16]),
                SshGitService::UploadPack,
            ),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)),
        );
        assert_eq!(source.0.load(Ordering::Relaxed), 0);
        assert_eq!(
            guard.authorize_command(&key(1), REPOSITORY, SshGitService::UploadPack),
            Ok(PRINCIPAL),
        );
        assert_eq!(source.0.load(Ordering::Relaxed), 1);
        for path in [REPOSITORY.to_string(), format!("{REPOSITORY}.git")] {
            let command =
                fgit_ssh::command::SshGitCommand::parse(&format!("git-upload-pack '/{path}'"))
                    .unwrap();
            assert_eq!(
                guard
                    .authorize_repository_command(&key(1), &command)
                    .unwrap()
                    .principal(),
                PRINCIPAL,
            );
            let command =
                fgit_ssh::command::SshGitCommand::parse(&format!("git-receive-pack '{path}'"))
                    .unwrap();
            assert!(matches!(
                guard.authorize_repository_command(&key(1), &command),
                Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                    requested: DeployKeyScope::Write,
                })),
            ));
        }
        let alias_digest = sha256_digest(format!("{REPOSITORY}.git").as_bytes());
        let mut alias = [0_u8; 16];
        alias.copy_from_slice(&alias_digest[..16]);
        assert_eq!(
            guard.authorize_command(
                &key(1),
                RepositoryId::from_bytes(alias),
                SshGitService::UploadPack
            ),
            Ok(PRINCIPAL),
        );
        let foreign = fgit_ssh::command::SshGitCommand::parse(
            "git-upload-pack '77777777777777777777777777777777.git'",
        )
        .unwrap();
        let calls = source.0.load(Ordering::Relaxed);
        assert!(matches!(
            guard.authorize_repository_command(&key(1), &foreign),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)),
        ));
        assert_eq!(source.0.load(Ordering::Relaxed), calls);
        drop(guard);
        node.shutdown().unwrap();
    }
}

fn assign_local_owner(node: &OneNode) {
    use fgit_admission::AdmissionLimits;
    use fgit_authority::IdempotencyKey;
    use fgit_forge::aggregate::{AccountNumber, ExpectedVersion};
    use fgit_forge::event::account::{
        AccountAction, AccountCommand, AccountIdentityKey, AccountKind,
    };
    use fgit_node::LoopbackReceiveSession;
    use fgit_types::DecisionOutcome;

    let request = node.request_context();
    let session = |label: &str| {
        LoopbackReceiveSession::authenticated(
            PRINCIPAL,
            IdempotencyKey::new(label.as_bytes().to_vec()).unwrap(),
        )
    };
    let (_, terminal) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &request,
            &session("unowned-profile-account"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: PRINCIPAL,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "local-owner".to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, terminal) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &request,
            &session("unowned-profile-owner"),
            REPOSITORY,
            AccountNumber::FIRST,
            "/owner/repository.git".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

#[test]
fn unowned_profile_rechecks_local_ownership_without_widening_keys_or_ref_scopes() {
    use fgit_admission::AdmissionLimits;
    use fgit_authority::IdempotencyKey;
    use fgit_forge::aggregate::{AccountNumber, DeployKeyNumber, ExpectedVersion};
    use fgit_forge::event::deploy_key::{
        DEPLOY_KEY_SCOPE_READ, DEPLOY_KEY_SCOPE_WRITE, DeployKeyAction, DeployKeyCommand,
    };
    use fgit_node::{IdentityAuthorityConfig, LoopbackReceiveSession, UnownedRepositoryRefusal};
    use fgit_types::{DecisionOutcome, GitHashAlgorithm};

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new();
        fixture.replace(&format!(
            "frankengit-ssh-deploy-keys-v2\n{} {PRINCIPAL} read,write prefix:{}\n",
            hex(&key(2)),
            hex(b"refs/heads/allowed/"),
        ));
        let tenant = TenantId::from_bytes([0x11; 16]);
        let root = fixture.root.join("repository");
        let configuration = NodeConfig::new(root.clone(), tenant, REPOSITORY)
            .with_object_format(format)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init(configuration.clone()).unwrap();
        node.bring_into_service_at_current_head().unwrap();
        let request = node.request_context();
        let (_, terminal) = node
            .runtime()
            .block_on(node.admit_deploy_key_durable_in(
                &request,
                &LoopbackReceiveSession::authenticated(
                    PRINCIPAL,
                    IdempotencyKey::new(b"unowned-profile-deploy-key".to_vec()).unwrap(),
                ),
                &DeployKeyCommand {
                    number: DeployKeyNumber::try_new(1).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: DeployKeyAction::Create {
                        principal: PRINCIPAL,
                        public_key: key(3),
                        scope_bits: DEPLOY_KEY_SCOPE_READ | DEPLOY_KEY_SCOPE_WRITE,
                        ref_scope_spec: String::new(),
                        label: "canonical".to_owned(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        drop(request);

        let mut sources = [
            fixture.arguments(
                &[
                    "--deploy-key",
                    &hex(&key(1)),
                    "--principal",
                    &PRINCIPAL.to_string(),
                    "--scopes",
                    "read,write",
                ],
                &[],
            ),
            fixture.file_arguments(&[]),
            fixture.arguments(&["--canonical-deploy-keys"], &[]),
        ];
        for arguments in &mut sources {
            arguments[1] = root.to_str().unwrap().to_owned();
        }
        let services: Vec<_> = sources
            .iter()
            .enumerate()
            .map(|(index, arguments)| {
                let prepared = parse(arguments).unwrap();
                (index as u8 + 1, prepared.authorizer.bind(&node).unwrap())
            })
            .collect();
        for (seed, authorizer) in &services {
            assert_eq!(
                authorizer.authorize_command(&key(*seed), REPOSITORY, SshGitService::UploadPack),
                Ok(PRINCIPAL),
            );
            let grant = authorizer
                .authorize_command_grant(&key(*seed), REPOSITORY, SshGitService::ReceivePack)
                .unwrap();
            assert_eq!(grant.principal(), PRINCIPAL);
            assert_eq!(grant.ref_write_scope().is_some(), *seed == 2);
            if let Some(scope) = grant.ref_write_scope() {
                assert!(scope.permits(b"refs/heads/allowed/topic"));
                assert!(!scope.permits(b"refs/heads/allowed-other/topic"));
                assert!(!scope.permits(b"refs/heads/main"));
            }
            if *seed != 3 {
                assert_eq!(
                    authorizer.authorize_command(&key(3), REPOSITORY, SshGitService::UploadPack),
                    Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)),
                    "an explicit key source must not gain canonical credentials",
                );
            }
            assert_eq!(
                authorizer.authorize_command(&key(9), REPOSITORY, SshGitService::UploadPack),
                Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)),
            );
        }

        // Existing pooled authorizers must see the next canonical ownership
        // decision. An Active owner is already incompatible with this profile.
        assign_local_owner(&node);
        for _ in 0..4 {
            for (seed, authorizer) in &services {
                for service in [SshGitService::UploadPack, SshGitService::ReceivePack] {
                    assert!(matches!(
                        authorizer.authorize_command_grant(&key(*seed), REPOSITORY, service),
                        Err(AuthRefusal::AuthorizationSourceUnavailable),
                    ));
                }
            }
        }
        for arguments in &sources {
            assert!(matches!(
                parse(arguments).unwrap().authorizer.bind(&node),
                Err(UnownedRepositoryRefusal::Owned { repository_id, owner_account })
                    if repository_id == REPOSITORY && owner_account == AccountNumber::FIRST,
            ));
        }
        drop(services);

        // The corresponding identity configuration remains usable for the
        // very same owned authority and credentials.
        let mut owned = OneNode::open_existing(configuration.with_identity_authority(
            IdentityAuthorityConfig::new(root.clone(), tenant, REPOSITORY, format),
        ))
        .unwrap();
        owned.bring_into_service_at_current_head().unwrap();
        for (index, mut arguments) in sources.into_iter().enumerate() {
            arguments.retain(|argument| argument != "--unowned-repositories");
            arguments.extend([
                "--identity-storage-root".to_owned(),
                root.to_str().unwrap().to_owned(),
                "--identity-tenant".to_owned(),
                tenant.to_string(),
                "--identity-repository".to_owned(),
                REPOSITORY.to_string(),
                "--identity-object-format".to_owned(),
                format.as_str().to_owned(),
            ]);
            let authorizer = parse(&arguments).unwrap().authorizer.bind(&owned).unwrap();
            let grant = authorizer
                .authorize_command_grant(
                    &key(index as u8 + 1),
                    REPOSITORY,
                    SshGitService::ReceivePack,
                )
                .unwrap();
            assert_eq!(grant.principal(), PRINCIPAL);
            assert_eq!(grant.ref_write_scope().is_some(), index == 1);
            if let Some(scope) = grant.ref_write_scope() {
                assert!(scope.permits(b"refs/heads/allowed/topic"));
                assert!(!scope.permits(b"refs/heads/main"));
            }
            drop(authorizer);
        }
        owned.shutdown().unwrap();
        node.shutdown().unwrap();
    }
}

#[test]
fn unowned_profile_refuses_an_unavailable_ownership_source_and_recovers() {
    use fgit_types::GitHashAlgorithm;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new();
        let root = fixture.root.join("repository");
        let unavailable = fixture.root.join("unavailable");
        let (mut node, _) = OneNode::init(
            NodeConfig::new(root.clone(), TenantId::from_bytes([0x11; 16]), REPOSITORY)
                .with_object_format(format)
                .with_worker_threads(2),
        )
        .unwrap();
        node.bring_into_service_at_current_head().unwrap();
        let mut arguments = fixture.arguments(
            &[
                "--deploy-key",
                &hex(&key(1)),
                "--principal",
                &PRINCIPAL.to_string(),
                "--scopes",
                "read,write",
            ],
            &[],
        );
        arguments[1] = root.to_str().unwrap().to_owned();
        let authorizer = parse(&arguments).unwrap().authorizer.bind(&node).unwrap();
        fs::rename(&root, &unavailable).unwrap();
        for _ in 0..4 {
            assert_eq!(
                authorizer.authorize_command(&key(1), REPOSITORY, SshGitService::UploadPack),
                Err(AuthRefusal::AuthorizationSourceUnavailable),
            );
        }
        fs::rename(&unavailable, &root).unwrap();
        assert_eq!(
            authorizer.authorize_command(&key(1), REPOSITORY, SshGitService::UploadPack),
            Ok(PRINCIPAL),
        );
        drop(authorizer);
        node.shutdown().unwrap();
    }
}
