#![forbid(unsafe_code)]
//! Exercise the real fg entry point, including startup ordering and the
//! explicitly unowned permitted twin. Account lifecycle uses the production
//! authorizer binding in ssh_server/live_keys_tests.rs.

use fgit_node::{NodeConfig, OneNode};
use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);
const TENANT: &str = "11111111111111111111111111111111";
const REPOSITORY: &str = "22222222222222222222222222222222";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "fg-ssh-ownership-binary-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[cfg(unix)]
fn fg_refuses_a_locally_owned_unowned_assertion_before_single_or_routed_listening() {
    use fgit_admission::AdmissionLimits;
    use fgit_authority::IdempotencyKey;
    use fgit_forge::aggregate::{AccountNumber, ExpectedVersion};
    use fgit_forge::event::account::{
        AccountAction, AccountCommand, AccountIdentityKey, AccountKind,
    };
    use fgit_node::LoopbackReceiveSession;
    use fgit_types::{DecisionOutcome, PrincipalId};
    use std::os::unix::fs::PermissionsExt;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o700)).unwrap();
        let root = scratch.0.join("repository");
        let repository = RepositoryId::from_hex(REPOSITORY).unwrap();
        let (mut node, _) = OneNode::init(
            NodeConfig::new(
                root.clone(),
                TenantId::from_hex(TENANT).unwrap(),
                repository,
            )
            .with_object_format(format)
            .with_worker_threads(2),
        )
        .unwrap();
        node.bring_into_service_at_current_head().unwrap();
        let incarnation = node.repository_incarnation_id();
        let principal = PrincipalId::from_bytes([0x44; 16]);
        let session = |label: &str| {
            LoopbackReceiveSession::authenticated(
                principal,
                IdempotencyKey::new(label.as_bytes().to_vec()).unwrap(),
            )
        };
        let request = node.request_context();
        let (_, outcome) = node
            .runtime()
            .block_on(node.admit_account_durable_in(
                &request,
                &session("owned-startup-account"),
                &AccountCommand {
                    number: AccountNumber::FIRST,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: "ssh-owner".to_owned(),
                        },
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
        let (_, outcome) = node
            .runtime()
            .block_on(node.assign_repository_owner_in(
                &request,
                &session("owned-startup-repository"),
                repository,
                AccountNumber::FIRST,
                "/owner/repository.git".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
        drop(request);
        node.shutdown().unwrap();

        let host = scratch.0.join("host-key");
        let keys = scratch.0.join("deploy-keys");
        let table = scratch.0.join("repositories");
        fs::write(&host, [0x11; 32]).unwrap();
        fs::write(&keys, b"").unwrap();
        fs::write(
            &table,
            format!(
                "frankengit-ssh-repositories-v1\nowner/repository.git {} {TENANT} {REPOSITORY} {incarnation} {} read-write -\n",
                root.display(),
                keys.display(),
            ),
        )
        .unwrap();
        for path in [&host, &keys, &table] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        for routed in [false, true] {
            let stdout = scratch.0.join(format!("stdout-{routed}"));
            let stderr = scratch.0.join(format!("stderr-{routed}"));
            let mut command = Command::new(env!("CARGO_BIN_EXE_fg"));
            command.arg("serve-ssh");
            if routed {
                command
                    .arg("127.0.0.1:0")
                    .arg("--repositories-file")
                    .arg(&table);
            } else {
                command.arg(&root).args([TENANT, REPOSITORY, "127.0.0.1:0"]);
            }
            let mut process = Process(
                command
                    .arg("--host-key-file")
                    .arg(&host)
                    .args([
                        "--canonical-deploy-keys",
                        "--unowned-repositories",
                        "--allow-receive",
                        "--max-sessions",
                        "1",
                        "--max-in-flight",
                        "1",
                    ])
                    .stdin(Stdio::null())
                    .stdout(fs::File::create(&stdout).unwrap())
                    .stderr(fs::File::create(&stderr).unwrap())
                    .spawn()
                    .unwrap(),
            );
            let started = Instant::now();
            let status = loop {
                if let Some(status) = process.0.try_wait().unwrap() {
                    break status;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "owned SSH startup did not refuse"
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            let error = fs::read_to_string(&stderr).unwrap();
            assert!(!status.success(), "{error}");
            assert!(error.contains("SSH ownership assertion refused"), "{error}");
            for named in [
                format!("repository {REPOSITORY} already has a canonical owner"),
                "account 1;".to_owned(),
                format!("--identity-storage-root {}", root.display()),
                format!("--identity-tenant {TENANT}"),
                format!("--identity-repository {REPOSITORY}"),
            ] {
                assert!(error.contains(&named), "{named}: {error}");
            }
            assert_eq!(
                error.contains("--identity-object-format sha256"),
                format == GitHashAlgorithm::Sha256,
                "{error}"
            );
            assert_eq!(
                error.contains("route owner/repository.git: "),
                routed,
                "{error}"
            );
            assert!(
                !fs::read_to_string(&stdout)
                    .unwrap()
                    .contains("ssh_listening")
            );
        }
    }
}

#[test]
fn fg_requires_ownership_before_opening_keys_catalogs_nodes_or_stop_controls() {
    let scratch = Scratch::new();
    let root = scratch.0.join("must-not-be-opened");
    let host = scratch.0.join("must-not-be-read");
    let table = scratch.0.join("must-not-be-read-catalog");
    let stop = scratch.0.join("must-not-be-created");
    for routed in [false, true] {
        for writable in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_fg"));
            command.arg("serve-ssh");
            if routed {
                command
                    .arg("127.0.0.1:0")
                    .arg("--repositories-file")
                    .arg(&table);
            } else {
                command.arg(&root).args([TENANT, REPOSITORY, "127.0.0.1:0"]);
            }
            command
                .arg("--host-key-file")
                .arg(&host)
                .args(["--canonical-deploy-keys", "--continuous", "--stop-file"])
                .arg(&stop);
            if writable {
                command.arg("--allow-receive");
            }
            let output = command.output().unwrap();
            assert!(!output.status.success());
            let error = String::from_utf8(output.stderr).unwrap();
            assert!(
                error.contains("SSH ownership configuration is required"),
                "{error}"
            );
            assert!(
                !String::from_utf8(output.stdout)
                    .unwrap()
                    .contains("ssh_listening")
            );
            assert!(!root.exists());
            assert!(!host.exists());
            assert!(!table.exists());
            assert!(!stop.exists());
        }
    }
}

#[test]
fn fg_explicitly_unowned_ssh_listens_and_drains_in_both_object_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let root = scratch.0.join("repository");
        let (node, _) = OneNode::init(
            NodeConfig::new(
                root.clone(),
                TenantId::from_hex(TENANT).unwrap(),
                RepositoryId::from_hex(REPOSITORY).unwrap(),
            )
            .with_object_format(format)
            .with_worker_threads(2),
        )
        .unwrap();
        node.shutdown().unwrap();
        let host = scratch.0.join("host-key");
        fs::write(&host, [0x11; 32]).unwrap();
        let stdout = scratch.0.join("stdout");
        let stderr = scratch.0.join("stderr");
        let mut process = Process(
            Command::new(env!("CARGO_BIN_EXE_fg"))
                .arg("serve-ssh")
                .arg(&root)
                .args([TENANT, REPOSITORY, "127.0.0.1:0", "--host-key-file"])
                .arg(&host)
                .args([
                    "--canonical-deploy-keys",
                    "--unowned-repositories",
                    "--max-sessions",
                    "1",
                    "--max-in-flight",
                    "1",
                ])
                .stdin(Stdio::null())
                .stdout(fs::File::create(&stdout).unwrap())
                .stderr(fs::File::create(&stderr).unwrap())
                .spawn()
                .unwrap(),
        );
        let started = Instant::now();
        let address: SocketAddr = loop {
            let output = fs::read_to_string(&stdout).unwrap();
            if let Some(address) = output
                .split("\"address\":\"")
                .nth(1)
                .and_then(|value| value.split('"').next())
                .and_then(|value| value.parse().ok())
            {
                break address;
            }
            assert!(
                process.0.try_wait().unwrap().is_none(),
                "fg exited before readiness: {}",
                fs::read_to_string(&stderr).unwrap()
            );
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "SSH startup timed out"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut banner = [0_u8; 8];
        socket.read_exact(&mut banner).unwrap();
        assert_eq!(&banner, b"SSH-2.0-");
        socket
            .write_all(b"SSH-1.0-invalid-test-client\r\n")
            .unwrap();
        socket.shutdown(Shutdown::Both).unwrap();
        drop(socket);
        let stopped = Instant::now();
        let status = loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                stopped.elapsed() < Duration::from_secs(60),
                "SSH did not drain"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "{}", fs::read_to_string(&stderr).unwrap());
        let output = fs::read_to_string(&stdout).unwrap();
        assert!(output.contains("\"type\":\"ssh_drained\""), "{output}");
        assert!(output.contains("\"accepted\":1"), "{output}");
        assert!(output.contains("\"refused_transports\":1"), "{output}");
    }
}
