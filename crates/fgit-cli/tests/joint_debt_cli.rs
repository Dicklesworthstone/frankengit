#![forbid(unsafe_code)]
//! Real-binary cross-process E2E verification for `frankengit-6cyf` (Plan A4, O2, O5; Goal 48).
//!
//! Proves that separate OS processes sharing one repository `<storage_root>`
//! (`fg serve-http`, `fg repair`, `fg checkpoint`, `fg webhook dispatch`, and
//! `fg doctor --joint-budget`) arbitrate ONE conserved finite budget ledger
//! under `<storage_root>/maintenance/joint-budget.v1`, protect foreground
//! service while background slots saturate, and expose live cross-process
//! state through both `fg doctor --joint-budget` and `fg serve-http`'s
//! `GET /metrics` Prometheus exposition endpoint.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fgit_admission::AdmissionLimits;
use fgit_admission::merge::native::NativeMergeIntent;
use fgit_admission::merge::native::objects::MergeObjectLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id, lowercase_hex, sha256_digest};
use fgit_forge::aggregate::{ExpectedVersion, PullRequestNumber};
use fgit_forge::event::NativeMerge;
use fgit_node::{
    ClassBudgetPolicy, Grade, JointBudgetProfile, LoopbackReceiveSession, NodeConfig, OneNode,
    ServiceClass,
};
use fgit_resource::ResourceVector;
use fgit_types::{GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId};

const TENANT_HEX: &str = "51515151515151515151515151515151";
const REPO_HEX: &str = "52525252525252525252525252525252";
const PRINCIPAL_HEX: &str = "53535353535353535353535353535353";
const TENANT: TenantId = TenantId::from_bytes([0x51; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x52; 16]);
const PRINCIPAL: PrincipalId = PrincipalId::from_bytes([0x53; 16]);

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(1);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let seq = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "frankengit-joint-debt-cli-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create isolated scratch dir");
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fg_bin() -> PathBuf {
    if let Ok(path) = std::env::var("FG_BIN")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    PathBuf::from(env!("CARGO_BIN_EXE_fg"))
}

fn write_private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write private file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

fn tight_4slot_profile() -> JointBudgetProfile {
    let total = ResourceVector::from_grades(&[
        (Grade::Bytes, 48 * 1024 * 1024),
        (Grade::Objects, 2_048),
        (Grade::CpuMicros, 320_000_000),
        (Grade::FailureDomainSlots, 4),
    ]);
    let floor = ResourceVector::from_grades(&[
        (Grade::Bytes, 12 * 1024 * 1024),
        (Grade::Objects, 512),
        (Grade::CpuMicros, 80_000_000),
        (Grade::FailureDomainSlots, 1),
    ]);
    let policy = ClassBudgetPolicy {
        service_floor: floor,
        max_request: floor,
        max_wait_ticks: 10,
        max_queued: 8,
    };
    JointBudgetProfile::new(total, policy, policy, policy, policy)
        .expect("4-slot tight cross-process profile must validate")
}

fn write_stored_zlib_loose_object(
    git_dir: &Path,
    algorithm: GitHashAlgorithm,
    kind: GitObjectKind,
    body: &[u8],
) -> GitOid {
    let oid = git_object_id(algorithm, kind, body);
    let oid_text = oid.to_string();
    let path = git_dir
        .join("objects")
        .join(&oid_text[..2])
        .join(&oid_text[2..]);
    fs::create_dir_all(path.parent().expect("shard dir")).expect("mkdir shard");

    let mut framed = format!("{} {}\0", kind.label(), body.len()).into_bytes();
    framed.extend_from_slice(body);

    let mut zlib = Vec::with_capacity(framed.len() + 64);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let chunks: Vec<&[u8]> = if framed.is_empty() {
        vec![&[][..]]
    } else {
        framed.chunks(65_535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = u8::from(idx + 1 == chunks.len());
        let len = u16::try_from(chunk.len()).expect("chunk <= 65535");
        zlib.push(is_final);
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    let (mut a, mut b) = (1_u32, 0_u32);
    for &byte in &framed {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());
    fs::write(path, zlib).expect("write loose object");
    oid
}

fn build_fixture_repo(
    git_dir: &Path,
    format: GitHashAlgorithm,
) -> (GitOid, GitOid, GitOid, GitOid, GitOid, Vec<u8>) {
    fs::create_dir_all(git_dir.join("objects")).expect("objects");
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs");
    let cfg = match format {
        GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
        }
    };
    fs::write(git_dir.join("config"), cfg).expect("config");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");

    let blob_a_bytes = b"joint-debt-cli-base-blob\n".to_vec();
    let blob_a =
        write_stored_zlib_loose_object(git_dir, format, GitObjectKind::Blob, &blob_a_bytes);
    let mut tree_a_body = b"100644 base.txt\0".to_vec();
    tree_a_body.extend_from_slice(blob_a.as_bytes());
    let tree_a = write_stored_zlib_loose_object(git_dir, format, GitObjectKind::Tree, &tree_a_body);
    let commit_a_body = format!(
        "tree {tree_a}\nauthor Test <t@example.invalid> 100 +0000\ncommitter Test <t@example.invalid> 100 +0000\n\nbase\n"
    );
    let base = write_stored_zlib_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        commit_a_body.as_bytes(),
    );

    let ours_blob = write_stored_zlib_loose_object(
        git_dir,
        format,
        GitObjectKind::Blob,
        b"joint-debt-cli-ours-blob\n",
    );
    let mut tree_ours_body = b"100644 base.txt\0".to_vec();
    tree_ours_body.extend_from_slice(blob_a.as_bytes());
    tree_ours_body.extend_from_slice(b"100644 ours.txt\0");
    tree_ours_body.extend_from_slice(ours_blob.as_bytes());
    let tree_ours =
        write_stored_zlib_loose_object(git_dir, format, GitObjectKind::Tree, &tree_ours_body);
    let commit_ours_body = format!(
        "tree {tree_ours}\nparent {base}\nauthor Test <t@example.invalid> 150 +0000\ncommitter Test <t@example.invalid> 150 +0000\n\ntarget\n"
    );
    let target = write_stored_zlib_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        commit_ours_body.as_bytes(),
    );

    let missing_blob_bytes = b"joint-debt-cli-recoverable-blob-payload-6cyf\n".repeat(16);
    let missing_blob =
        write_stored_zlib_loose_object(git_dir, format, GitObjectKind::Blob, &missing_blob_bytes);
    let mut tree_b_body = b"100644 base.txt\0".to_vec();
    tree_b_body.extend_from_slice(blob_a.as_bytes());
    tree_b_body.extend_from_slice(b"100644 repairable.txt\0");
    tree_b_body.extend_from_slice(missing_blob.as_bytes());
    let tree_b = write_stored_zlib_loose_object(git_dir, format, GitObjectKind::Tree, &tree_b_body);
    let commit_b_body = format!(
        "tree {tree_b}\nparent {base}\nauthor Test <t@example.invalid> 200 +0000\ncommitter Test <t@example.invalid> 200 +0000\n\ntopic\n"
    );
    let topic = write_stored_zlib_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        commit_b_body.as_bytes(),
    );

    let mut tree_m_body = b"100644 base.txt\0".to_vec();
    tree_m_body.extend_from_slice(blob_a.as_bytes());
    tree_m_body.extend_from_slice(b"100644 ours.txt\0");
    tree_m_body.extend_from_slice(ours_blob.as_bytes());
    tree_m_body.extend_from_slice(b"100644 repairable.txt\0");
    tree_m_body.extend_from_slice(missing_blob.as_bytes());
    let tree_m = write_stored_zlib_loose_object(git_dir, format, GitObjectKind::Tree, &tree_m_body);
    let merge_body = format!(
        "tree {tree_m}\nparent {target}\nparent {topic}\nauthor Test <t@example.invalid> 300 +0000\ncommitter Test <t@example.invalid> 300 +0000\n\nmerge\n"
    );
    let merge_commit = write_stored_zlib_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        merge_body.as_bytes(),
    );

    fs::write(git_dir.join("refs/heads/main"), format!("{target}\n")).expect("main");
    fs::write(git_dir.join("refs/heads/topic"), format!("{topic}\n")).expect("topic");
    fs::write(
        git_dir.join("refs/heads/merge-cand"),
        format!("{merge_commit}\n"),
    )
    .expect("merge-cand");
    (
        base,
        target,
        topic,
        merge_commit,
        missing_blob,
        missing_blob_bytes,
    )
}

fn run_fg(fg: &Path, args: &[&str], expected: i32, label: &str) -> (String, String) {
    let out = Command::new(fg)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("spawn fg ({label}): {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(expected),
        "{label}: expected exit {expected}, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    (stdout, stderr)
}

fn extract_json_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let rest = line.split_once(&needle)?.1;
    rest.split('"').next()
}

fn parse_doctor_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=");
    let rest = line.split_once(&needle)?.1;
    rest.split([';', ' ', '\n', '\r']).next()
}

fn parse_prometheus_u64(body: &str, metric_prefix: &str) -> Option<u64> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(metric_prefix) {
            let val_str = rest.trim();
            if let Ok(v) = val_str.parse::<u64>() {
                return Some(v);
            }
        }
    }
    None
}

fn http_request(addr: SocketAddr, req: &str) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("write timeout");
    stream.write_all(req.as_bytes()).expect("write request");
    stream.flush().expect("flush request");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).expect("read response");
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_owned());
    (status, body)
}

fn spawn_webhook_receiver() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind webhook receiver");
    let addr = listener.local_addr().expect("receiver addr");
    listener.set_nonblocking(true).expect("nonblocking");
    let received = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let received_bg = Arc::clone(&received);
    let stop_bg = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0_u8; 8192];
                    let _ = stream.read(&mut buf);
                    received_bg.fetch_add(1, Ordering::AcqRel);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, received, stop, handle)
}

struct LiveServer {
    child: Child,
    http_addr: SocketAddr,
    repo_route: String,
    metrics_addr: SocketAddr,
    stop_file: PathBuf,
}

fn parse_http_url(url: &str) -> Option<(SocketAddr, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let addr: SocketAddr = host_port.parse().ok()?;
    Some((addr, path.to_owned()))
}

impl LiveServer {
    fn spawn(
        fg: &Path,
        storage: &Path,
        incarnation_hex: &str,
        creds_path: &Path,
        stop_file: PathBuf,
    ) -> Self {
        let mut child = Command::new(fg)
            .args([
                "serve-http",
                storage.to_str().unwrap(),
                TENANT_HEX,
                REPO_HEX,
                "127.0.0.1:0",
                "--trusted-local",
                "--credentials-file",
                creds_path.to_str().unwrap(),
                "--expected-incarnation",
                incarnation_hex,
                "--allow-receive",
                "--allow-source",
                "--continuous",
                "--stop-file",
                stop_file.to_str().unwrap(),
                "--metrics-address",
                "127.0.0.1:0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn live fg serve-http");

        let stdout = child.stdout.take().expect("server stdout");
        let stderr = child.stderr.take().expect("server stderr");
        let mut reader = BufReader::new(stdout);
        let mut err_reader = BufReader::new(stderr);
        let mut http_addr: Option<SocketAddr> = None;
        let mut repo_route: Option<String> = None;
        let mut metrics_addr: Option<SocketAddr> = None;
        let mut seen_stdout = String::new();
        let mut seen_stderr = String::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut line = String::new();
        while Instant::now() < deadline && http_addr.is_none() {
            line.clear();
            let n = reader.read_line(&mut line).expect("read serve-http stdout");
            if n == 0 {
                break;
            }
            seen_stdout.push_str(&line);
            if line.contains("\"smart_http_listening\"") {
                if let Some(url) = extract_json_str(&line, "url")
                    && let Some((addr, route)) = parse_http_url(url)
                {
                    http_addr = Some(addr);
                    repo_route = Some(route);
                }
                if let Some(murl) = extract_json_str(&line, "metrics_url")
                    && let Some((addr, _)) = parse_http_url(murl)
                {
                    metrics_addr = Some(addr);
                }
            }
        }
        while Instant::now() < deadline && metrics_addr.is_none() {
            line.clear();
            let n = err_reader
                .read_line(&mut line)
                .expect("read serve-http stderr");
            if n == 0 {
                break;
            }
            seen_stderr.push_str(&line);
            if line.contains("\"smart_http_metrics_listening\"")
                && let Some(addr) = extract_json_str(&line, "address")
            {
                metrics_addr = addr.parse().ok();
            }
        }
        if http_addr.is_none() || metrics_addr.is_none() {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "fg serve-http failed to announce http + metrics listeners (http={http_addr:?}, metrics={metrics_addr:?})\nstdout:\n{seen_stdout}\nstderr:\n{seen_stderr}"
            );
        }
        // Drain remaining stdout and stderr in background threads so the child never blocks on full pipes.
        std::thread::spawn(move || {
            let mut sink = String::new();
            while reader.read_line(&mut sink).unwrap_or(0) > 0 {
                sink.clear();
            }
        });
        std::thread::spawn(move || {
            let mut sink = String::new();
            while err_reader.read_line(&mut sink).unwrap_or(0) > 0 {
                sink.clear();
            }
        });
        Self {
            child,
            http_addr: http_addr.unwrap(),
            repo_route: repo_route.unwrap(),
            metrics_addr: metrics_addr.unwrap(),
            stop_file,
        }
    }

    fn stop(mut self) {
        let _ = fs::write(&self.stop_file, b"stop\n");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        let _ = fs::write(&self.stop_file, b"stop\n");
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
#[test]
fn real_fg_binary_cross_process_joint_budget_live_serve_http_maintenance_doctor_and_metrics() {
    let fg = fg_bin();
    assert!(
        fg.is_file(),
        "compiled fg binary missing at {}",
        fg.display()
    );

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fmt_str = format.as_str();
        let scratch = Scratch::new(fmt_str);
        let storage = scratch.0.join("repo");
        let git_src = scratch.0.join("src.git");
        let external_store = scratch.0.join("external-rq");
        let key_file = scratch.0.join("repair.key");

        let (base, target, topic, merge_commit, missing_blob, missing_blob_bytes) =
            build_fixture_repo(&git_src, format);

        // 1. Initialize & import via real `fg` binary.
        run_fg(
            &fg,
            &[
                "init",
                storage.to_str().unwrap(),
                TENANT_HEX,
                REPO_HEX,
                fmt_str,
            ],
            0,
            "fg init",
        );
        run_fg(
            &fg,
            &[
                "import",
                storage.to_str().unwrap(),
                TENANT_HEX,
                REPO_HEX,
                PRINCIPAL_HEX,
                "joint-cli-seed",
                git_src.to_str().unwrap(),
            ],
            0,
            "fg import",
        );

        let (doc_init_out, _) = run_fg(
            &fg,
            &["doctor", storage.to_str().unwrap(), TENANT_HEX, REPO_HEX],
            0,
            "fg doctor initial",
        );
        let incarnation_hex = parse_doctor_field(&doc_init_out, "repository_incarnation")
            .expect("repository_incarnation in fg doctor")
            .to_owned();

        // 2. Persist tight 4-slot shared joint budget profile AND seed one canonical
        //    merge outbox entry ("forge-projection") so all 4 classes have real work!
        {
            let cfg = NodeConfig::new(storage.clone(), TENANT, REPO)
                .with_object_format(format)
                .with_worker_threads(2)
                .with_joint_budget_profile(tight_4slot_profile());
            let mut node = OneNode::open_existing(cfg).expect("open node to seed outbox + profile");
            node.bring_into_service_at_current_head()
                .expect("bring seed node into service");
            node.persist_joint_budget_profile()
                .expect("persist shared 4-slot profile");
            let session = LoopbackReceiveSession::authenticated(
                PRINCIPAL,
                IdempotencyKey::new(b"seed-merge-outbox-key".to_vec()).expect("key"),
            );
            let merge_intent = NativeMergeIntent::new(
                PullRequestNumber::try_new(1).expect("pr 1"),
                ExpectedVersion::NewStream,
                NativeMerge {
                    source_ref: RefName::try_new(b"refs/heads/topic").expect("topic"),
                    source_tip: topic,
                    base_tip: base,
                    target_ref: RefName::try_new(b"refs/heads/main").expect("main"),
                    target_tip_before: target,
                    merge_commit,
                },
            )
            .expect("native merge intent");
            node.runtime()
                .block_on(node.admit_native_merge_durable_in(
                    &node.request_context(),
                    &session,
                    &merge_intent,
                    AdmissionLimits::default(),
                    MergeObjectLimits::default(),
                ))
                .expect("seed canonical merge + outbox entry");
            node.shutdown().expect("shutdown seed node");
        }

        // 3. Protect repository objects in an external RaptorQ custody domain,
        //    then remove the recoverable blob from primary objects/!
        run_fg(
            &fg,
            &["repair", "keygen", key_file.to_str().unwrap()],
            0,
            "fg repair keygen",
        );
        run_fg(
            &fg,
            &[
                "repair",
                "protect",
                storage.to_str().unwrap(),
                TENANT_HEX,
                REPO_HEX,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--repair-store",
                external_store.to_str().unwrap(),
                "--require-distinct-failure-domain",
                "--key-file",
                key_file.to_str().unwrap(),
            ],
            0,
            "fg repair protect",
        );
        // Remove the recoverable blob from primary `objects/`.
        let mut wiped = 0_usize;
        let missing_name = missing_blob.to_string();
        for entry in walk_files(&storage.join("objects")) {
            if entry.file_name().and_then(|n| n.to_str()) == Some(missing_name.as_str()) {
                fs::remove_file(&entry).expect("remove recoverable blob");
                wiped += 1;
            }
        }
        assert_eq!(wiped, 1, "expected 1 primary loose blob removed for repair");

        // 4. Register a real loopback webhook destination via `fg webhook register`.
        let (hook_addr, hook_received, hook_stop, hook_handle) = spawn_webhook_receiver();
        let hook_url = format!("http://{hook_addr}/hook");
        let hook_secret = "aa".repeat(32);
        run_fg(
            &fg,
            &[
                "webhook",
                "register",
                storage.to_str().unwrap(),
                TENANT_HEX,
                REPO_HEX,
                "--trusted-local",
                "--id",
                "1",
                "--url",
                &hook_url,
                "--secret",
                &hook_secret,
                "--permissive-for-tests",
            ],
            0,
            "fg webhook register",
        );

        // 5. Write HTTP credentials & launch LIVE `fg serve-http --metrics-address 127.0.0.1:0`!
        let token = "7a".repeat(32);
        let token_digest = lowercase_hex(&sha256_digest(token.as_bytes()));
        let creds_path = scratch.0.join("http.credentials");
        let stop_file = scratch.0.join("serve.stop");
        let creds = format!(
            "frankengit-http-credentials-v1 {TENANT_HEX} {REPO_HEX} {incarnation_hex}\n{token_digest} {PRINCIPAL_HEX} read,receive\n"
        );
        write_private_file(&creds_path, creds.as_bytes());
        let server = LiveServer::spawn(&fg, &storage, &incarnation_hex, &creds_path, stop_file);

        // 6. Drive ALL FOUR SERVICE CLASSES CONCURRENTLY ACROSS SEPARATE OS PROCESSES!
        let http_addr = server.http_addr;
        let repo_route = server.repo_route.as_str();
        let fg_ref = &fg;
        let storage_ref = &storage;
        let ext_ref = &external_store;
        let key_ref = &key_file;
        let token_ref = &token;

        std::thread::scope(|scope| {
            // Process 1 (LIVE fg serve-http): 4 real HTTP foreground branch admissions
            let h_fg = scope.spawn(move || {
                for idx in 0..4_u32 {
                    let body = format!(
                        "object_format={fmt_str}&ref=refs/heads/live-fg-{idx}&new_commit={merge_commit}"
                    );
                    let mut ok = false;
                    let mut key_epoch = 0_u32;
                    for attempt in 0..16_u32 {
                        let req = format!(
                            "POST {repo_route}/api/v1/source/branches/create HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {token_ref}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nIdempotency-Key: live-fg-branch-{idx}-{key_epoch}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let (status, resp_body) = http_request(http_addr, &req);
                        if status == 200 || status == 201 {
                            ok = true;
                            break;
                        }
                        if status == 409 && resp_body.contains("\"code\":\"AuthorityReceiptStale\"")
                        {
                            // A terminal AuthorityReceiptStale refusal is bound to its
                            // idempotency key; retrying after concurrent checkpoint/outbox
                            // head advancement requires a fresh idempotency key.
                            key_epoch = key_epoch.saturating_add(1);
                        }
                        if attempt == 15 {
                            panic!(
                                "live fg serve-http branch create {idx} failed with HTTP {status}: {resp_body}"
                            );
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    assert!(ok);
                }
            });

            // Process 2 (separate CLI process): `fg repair run --apply`
            let h_repair = scope.spawn(move || {
                for attempt in 0..20_u32 {
                    let out = Command::new(fg_ref)
                        .args([
                            "repair",
                            "run",
                            storage_ref.to_str().unwrap(),
                            TENANT_HEX,
                            REPO_HEX,
                            "--trusted-local",
                            "--object-format",
                            fmt_str,
                            "--apply",
                            "--repair-store",
                            ext_ref.to_str().unwrap(),
                            "--key-file",
                            key_ref.to_str().unwrap(),
                        ])
                        .output()
                        .expect("spawn fg repair run");
                    if out.status.success() {
                        return;
                    }
                    let err = String::from_utf8_lossy(&out.stderr);
                    if attempt == 19 {
                        panic!(
                            "fg repair run failed after retries (exit {:?}): stderr={err}",
                            out.status.code()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            });

            // Process 3 (separate CLI process): `fg checkpoint outcomes`
            let h_ckpt = scope.spawn(move || {
                for attempt in 0..20_u32 {
                    let out = Command::new(fg_ref)
                        .args([
                            "checkpoint",
                            "outcomes",
                            storage_ref.to_str().unwrap(),
                            TENANT_HEX,
                            REPO_HEX,
                            "--trusted-local",
                        ])
                        .output()
                        .expect("spawn fg checkpoint outcomes");
                    if out.status.success() {
                        return;
                    }
                    let err = String::from_utf8_lossy(&out.stderr);
                    if attempt == 19 {
                        panic!(
                            "fg checkpoint outcomes failed after retries (exit {:?}): stderr={err}",
                            out.status.code()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            });

            // Process 4 (separate CLI process): `fg webhook dispatch`
            let h_outbox = scope.spawn(move || {
                for attempt in 0..20_u32 {
                    let out = Command::new(fg_ref)
                        .args([
                            "webhook",
                            "dispatch",
                            storage_ref.to_str().unwrap(),
                            TENANT_HEX,
                            REPO_HEX,
                            "--trusted-local",
                            "--object-format",
                            fmt_str,
                            "--id",
                            "1",
                            "--destination",
                            "forge-projection",
                            "--at-least-once",
                            "--canonical-principal",
                            PRINCIPAL_HEX,
                            "--permissive-for-tests",
                        ])
                        .output()
                        .expect("spawn fg webhook dispatch");
                    if out.status.success() {
                        return;
                    }
                    let err = String::from_utf8_lossy(&out.stderr);
                    if attempt == 19 {
                        panic!(
                            "fg webhook dispatch failed after retries (exit {:?}): stderr={err}",
                            out.status.code()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            });

            h_fg.join().expect("fg thread");
            h_repair.join().expect("repair thread");
            h_ckpt.join().expect("ckpt thread");
            h_outbox.join().expect("outbox thread");
        });

        // Verify the webhook receiver actually got the live outbox delivery and
        // repair restored the missing blob byte-for-byte!
        assert!(
            hook_received.load(Ordering::Acquire) >= 1,
            "{fmt_str}: loopback webhook receiver must observe >=1 real delivery"
        );
        {
            let check_node = OneNode::open_existing(
                NodeConfig::new(storage.clone(), TENANT, REPO)
                    .with_object_format(format)
                    .with_worker_threads(1),
            )
            .expect("reopen to check repaired blob");
            let restored = check_node
                .read_git_object(missing_blob)
                .expect("repaired blob must be readable after cross-process repair");
            assert_eq!(restored.payload(), missing_blob_bytes.as_slice());
            check_node.shutdown().expect("shutdown check node");
        }

        // 7. Process 5 (`fg doctor --joint-budget`) AND live `GET /metrics` from the
        //    running `fg serve-http` MUST BOTH observe ALL 4 classes' completions!
        let (doc_after, _) = run_fg(
            &fg,
            &[
                "doctor",
                storage.to_str().unwrap(),
                TENANT_HEX,
                REPO_HEX,
                "--joint-budget",
            ],
            0,
            "fg doctor --joint-budget after cross-process load",
        );
        assert!(
            doc_after
                .contains("joint_budget: pool_conserved=true; slots=4/4; outstanding=0; queued=0;"),
            "doctor must show conserved 4/4 shared pool: {doc_after}"
        );
        let doc_fg: u64 = parse_doctor_field(&doc_after, "fg_completed")
            .unwrap()
            .parse()
            .unwrap();
        let doc_rep: u64 = parse_doctor_field(&doc_after, "repair_completed")
            .unwrap()
            .parse()
            .unwrap();
        let doc_ckpt: u64 = parse_doctor_field(&doc_after, "checkpoint_completed")
            .unwrap()
            .parse()
            .unwrap();
        let doc_out: u64 = parse_doctor_field(&doc_after, "outbox_completed")
            .unwrap()
            .parse()
            .unwrap();
        assert!(doc_fg >= 4, "expected fg_completed >= 4, got {doc_fg}");
        assert!(
            doc_rep >= 1,
            "expected repair_completed >= 1, got {doc_rep}"
        );
        assert!(
            doc_ckpt >= 1,
            "expected checkpoint_completed >= 1, got {doc_ckpt}"
        );
        assert!(
            doc_out >= 1,
            "expected outbox_completed >= 1, got {doc_out}"
        );

        let (m_status, metrics_body) = http_request(
            server.metrics_addr,
            "GET /metrics HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(
            m_status, 200,
            "GET /metrics must return 200: {metrics_body}"
        );
        assert_eq!(
            parse_prometheus_u64(&metrics_body, "frankengit_joint_budget_pool_conserved "),
            Some(1)
        );
        assert_eq!(
            parse_prometheus_u64(&metrics_body, "frankengit_joint_budget_slots_total "),
            Some(4)
        );
        assert_eq!(
            parse_prometheus_u64(&metrics_body, "frankengit_joint_budget_slots_available "),
            Some(4)
        );
        let m_fg = parse_prometheus_u64(
            &metrics_body,
            "frankengit_joint_budget_completed_total{class=\"foreground\"} ",
        )
        .unwrap_or(0);
        let m_rep = parse_prometheus_u64(
            &metrics_body,
            "frankengit_joint_budget_completed_total{class=\"repair\"} ",
        )
        .unwrap_or(0);
        let m_ckpt = parse_prometheus_u64(
            &metrics_body,
            "frankengit_joint_budget_completed_total{class=\"checkpoint\"} ",
        )
        .unwrap_or(0);
        let m_out = parse_prometheus_u64(
            &metrics_body,
            "frankengit_joint_budget_completed_total{class=\"outbox\"} ",
        )
        .unwrap_or(0);
        assert_eq!(
            (m_fg, m_rep, m_ckpt, m_out),
            (doc_fg, doc_rep, doc_ckpt, doc_out)
        );

        // 8. LIVE CROSS-PROCESS CONTENTION & OVERLOAD REFUSAL + FOREGROUND PROTECTION!
        //    Hold the 1 Repair slot -> verify BOTH `fg doctor --joint-budget` AND
        //    `GET /metrics` observe `outstanding=1` and `slots=3/4` LIVE -> verify a
        //    separate `fg repair run` process FAILS CLOSED with typed joint-budget refusal
        //    while LIVE `fg serve-http` foreground branch creation STILL SUCCEEDS (HTTP 200)!
        let holder_node = OneNode::open_existing(
            NodeConfig::new(storage.clone(), TENANT, REPO)
                .with_object_format(format)
                .with_worker_threads(1),
        )
        .expect("open holder node");
        let one_slot = ResourceVector::from_grades(&[
            (Grade::Bytes, 12 * 1024 * 1024),
            (Grade::Objects, 512),
            (Grade::CpuMicros, 80_000_000),
            (Grade::FailureDomainSlots, 1),
        ]);
        let held_repair = holder_node
            .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
            .expect("hold shared Repair slot across processes");

        // Live observer 1: `fg doctor --joint-budget` in a separate OS process sees active permit!
        let (doc_held, _) = run_fg(
            &fg,
            &[
                "doctor",
                storage.to_str().unwrap(),
                TENANT_HEX,
                REPO_HEX,
                "--joint-budget",
            ],
            0,
            "fg doctor --joint-budget while Repair slot held",
        );
        let live_doctor_observed_held =
            doc_held.contains("joint_budget: pool_conserved=true; slots=3/4; outstanding=1;");
        assert!(
            live_doctor_observed_held,
            "live doctor must observe held cross-process permit (slots=3/4; outstanding=1): {doc_held}"
        );

        // Live observer 2: `GET /metrics` on running `fg serve-http` sees active permit!
        let (m2_status, metrics_held) = http_request(
            server.metrics_addr,
            "GET /metrics HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(m2_status, 200);
        let held_slots_avail =
            parse_prometheus_u64(&metrics_held, "frankengit_joint_budget_slots_available ");
        let held_rep_out = parse_prometheus_u64(
            &metrics_held,
            "frankengit_joint_budget_outstanding_permits{class=\"repair\"} ",
        );
        let live_metrics_observed_held = held_slots_avail == Some(3) && held_rep_out == Some(1);
        assert!(
            live_metrics_observed_held,
            "live /metrics must show slots_available=3 and repair outstanding=1 (got avail={held_slots_avail:?}, rep={held_rep_out:?})"
        );

        // Separate OS process `fg repair run` MUST refuse with typed joint-budget refusal!
        let refused_repair = Command::new(&fg)
            .args([
                "repair",
                "run",
                storage.to_str().unwrap(),
                TENANT_HEX,
                REPO_HEX,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--apply",
                "--repair-store",
                external_store.to_str().unwrap(),
                "--key-file",
                key_file.to_str().unwrap(),
            ])
            .output()
            .expect("spawn contended fg repair run");
        let refused_stderr = String::from_utf8_lossy(&refused_repair.stderr);
        assert!(
            !refused_repair.status.success(),
            "separate fg repair process must refuse when Repair slot is saturated by another process"
        );
        assert!(
            refused_stderr.to_ascii_lowercase().contains("joint budget")
                || refused_stderr.to_ascii_lowercase().contains("budget"),
            "contended fg repair refusal must name joint budget cause, got stderr: {refused_stderr}"
        );

        // Meanwhile LIVE `fg serve-http` foreground branch creation STILL SUCCEEDS!
        let fg_body = format!(
            "object_format={fmt_str}&ref=refs/heads/live-fg-under-repair-sat&new_commit={merge_commit}"
        );
        let fg_req = format!(
            "POST {repo_route}/api/v1/source/branches/create HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nIdempotency-Key: live-fg-under-repair-sat\r\nConnection: close\r\n\r\n{fg_body}",
            fg_body.len()
        );
        let (fg_sat_status, fg_sat_body) = http_request(http_addr, &fg_req);
        let fg_protected_under_repair_sat = fg_sat_status == 200 || fg_sat_status == 201;
        assert!(
            fg_protected_under_repair_sat,
            "foreground HTTP admission must stay protected under Repair saturation (got {fg_sat_status}: {fg_sat_body})"
        );

        // Release Repair slot -> verify refusal counter incremented AND recovery succeeds!
        held_repair.complete(one_slot);
        holder_node.shutdown().expect("shutdown holder node");

        run_fg(
            &fg,
            &[
                "repair",
                "run",
                storage.to_str().unwrap(),
                TENANT_HEX,
                REPO_HEX,
                "--trusted-local",
                "--object-format",
                fmt_str,
                "--apply",
                "--repair-store",
                external_store.to_str().unwrap(),
                "--key-file",
                key_file.to_str().unwrap(),
            ],
            0,
            "fg repair run recovers after holder releases",
        );

        let (m3_status, metrics_final) = http_request(
            server.metrics_addr,
            "GET /metrics HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(m3_status, 200);
        let pool_conserved =
            parse_prometheus_u64(&metrics_final, "frankengit_joint_budget_pool_conserved ")
                == Some(1);
        assert!(
            pool_conserved,
            "final /metrics must report pool_conserved=1"
        );
        let rep_refused = parse_prometheus_u64(
            &metrics_final,
            "frankengit_joint_budget_refused_total{class=\"repair\"} ",
        )
        .unwrap_or(0);
        assert!(
            rep_refused >= 1,
            "live /metrics must record >= 1 cross-process repair refusal, got {rep_refused}"
        );
        let final_fg = parse_prometheus_u64(
            &metrics_final,
            "frankengit_joint_budget_completed_total{class=\"foreground\"} ",
        )
        .unwrap_or(0);
        assert!(
            final_fg >= 5,
            "expected final fg_completed >= 5, got {final_fg}"
        );

        println!(
            "JOINT_DEBT_CLI_RECEIPT_NDJSON: {{\"schema\":\"frankengit.joint-debt-cli-receipt.v1\",\"hash_domain\":\"{fmt_str}\",\"fg_completed\":{final_fg},\"repair_completed\":{m_rep},\"checkpoint_completed\":{m_ckpt},\"outbox_completed\":{m_out},\"repair_refused_under_sat\":{rep_refused},\"live_doctor_observed_held\":{live_doctor_observed_held},\"live_metrics_observed_held\":{live_metrics_observed_held},\"fg_protected_under_repair_sat\":{fg_protected_under_repair_sat},\"pool_conserved\":{pool_conserved}}}"
        );

        server.stop();
        hook_stop.store(true, Ordering::Relaxed);
        let _ = hook_handle.join();
    }
}

fn walk_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    out
}
