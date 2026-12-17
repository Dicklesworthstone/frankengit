//! Real repository fixture and TCP client. Native objects are imported through
//! the node's production importer; no alternate HTTP or authority server exists.

#[path = "wire.rs"]
pub mod wire;
pub use wire::*;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::event::pull_request::PullRequestData;
use fgit_node::{GitDaemonSessionTimeout, NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};

pub const OWNER: PrincipalId = PrincipalId::from_bytes([0x42; 16]);
static NEXT: AtomicU64 = AtomicU64::new(0);
pub struct Scratch(pub PathBuf);
impl Scratch {
    #[must_use]
    pub fn new() -> Self {
        // This file is compiled into several modules of one test binary
        // (queue_landing_http includes it via support::base, rebase and
        // squash), each with its own `NEXT`, so parallel tests can race for
        // the same name. Take the next name instead of failing.
        loop {
            let path = std::env::temp_dir().join(format!(
                "fg-pr-http-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("scratch directory {}: {error}", path.display()),
            }
        }
    }
    #[must_use]
    pub fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes([0x31; 16]),
            RepositoryId::from_bytes([0x32; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2)
        .with_git_daemon_session_timeout(
            GitDaemonSessionTimeout::try_new(Duration::from_secs(30)).unwrap(),
        )
    }
}
impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[must_use]
pub fn reopen(config: &NodeConfig) -> OneNode {
    let mut node = OneNode::open_existing(config.clone()).unwrap();
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.bring_into_service(head.receipt().generation())
        .unwrap();
    node
}
#[must_use]
pub fn generation(node: &OneNode) -> u64 {
    node.runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap()
        .receipt()
        .generation()
        .get()
}
fn loose(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
    let length = u16::try_from(raw.len()).unwrap();
    let mut encoded = vec![0x78, 0x01, 0x01];
    encoded.extend(length.to_le_bytes());
    encoded.extend((!length).to_le_bytes());
    encoded.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    let directory = root.join("objects").join(&hex[..2]);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join(&hex[2..]), encoded).unwrap();
    id
}
fn commit(tree: GitOid, parent: Option<GitOid>, message: &str) -> Vec<u8> {
    let mut body = format!("tree {tree}\n");
    if let Some(parent) = parent {
        writeln!(body, "parent {parent}").expect("writing to a String cannot fail");
    }
    body.push_str("author Fixture <fixture@example.invalid> 1 +0000\ncommitter Fixture <fixture@example.invalid> 1 +0000\n\n");
    body.push_str(message);
    body.push('\n');
    body.into_bytes()
}
#[must_use]
pub fn fixture(root: &Scratch, format: GitHashAlgorithm) -> (OneNode, PullRequestData) {
    let (mut node, _) = OneNode::init(root.config(format)).unwrap();
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.bring_into_service(head.receipt().generation())
        .unwrap();
    let source = root.0.join("source");
    fs::create_dir_all(source.join("refs/heads")).unwrap();
    fs::write(source.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(source.join("config"), match format {
        GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
        GitHashAlgorithm::Sha256 => "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n",
    }).unwrap();
    let tree = loose(&source, format, GitObjectKind::Tree, "tree", &[]);
    let main = loose(
        &source,
        format,
        GitObjectKind::Commit,
        "commit",
        &commit(tree, None, "base"),
    );
    let topic = loose(
        &source,
        format,
        GitObjectKind::Commit,
        "commit",
        &commit(tree, Some(main), "topic"),
    );
    fs::write(source.join("refs/heads/main"), format!("{main}\n")).unwrap();
    fs::write(source.join("refs/heads/topic"), format!("{topic}\n")).unwrap();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            &source,
            OWNER,
            b"pr-http-fixture",
        ))
        .unwrap();
    assert!(
        imported
            .commands
            .iter()
            .all(|command| matches!(command.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    (
        node,
        PullRequestData {
            source_ref: RefName::try_new(b"refs/heads/topic").unwrap(),
            target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
            source_tip: topic,
            target_tip: main,
            title: "Original 🦀".into(),
            body: "Untrusted <script>\nExact \"text\"".into(),
        },
    )
}
#[must_use]
pub fn form(data: &PullRequestData, version: u64) -> String {
    format!(
        "expected_version={version}&object_format={}&source_ref={}&target_ref={}&source_tip={}&target_tip={}&title={}&body={}",
        data.source_tip.algorithm().as_str(),
        encode(data.source_ref.as_bytes()),
        encode(data.target_ref.as_bytes()),
        data.source_tip,
        data.target_tip,
        encode(data.title.as_bytes()),
        encode(data.body.as_bytes())
    )
}
