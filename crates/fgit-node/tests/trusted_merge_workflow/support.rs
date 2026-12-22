//! Real file-backed nodes and imported native histories shared with CLI tests.
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::event::NativeMerge;
use fgit_forge::preparation::{MergeMetadata, MergePreparation};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryAuthorityHeadId,
    RepositoryId, TenantId,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const TENANT: TenantId = TenantId::from_bytes([0x71; 16]);
pub const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0x72; 16]);
pub const OWNER: PrincipalId = PrincipalId::from_bytes([0x73; 16]);
pub const WORKFLOW: &str = "name: merge-check\non: push\njobs:\n  a:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: test \"$(cat left)\" = target && test \"$(cat right)\" = source || exit 7; printf merged; printf temporary > job-only\n  b:\n    runs-on: fgit-trusted-local\n    needs: a\n    steps:\n      - run: test ! -e job-only && test \"$(cat left)\" = target && test \"$(cat right)\" = source || exit 8; printf fresh\n";
static NEXT: AtomicU64 = AtomicU64::new(0);
pub struct Fixture {
    pub root: PathBuf,
    pub node: Option<OneNode>,
    pub config: NodeConfig,
    pub base: GitOid,
    pub target: GitOid,
    pub source: GitOid,
    pub workflow: GitOid,
    pub genesis: RepositoryAuthorityHeadId,
}
enum History<'a> {
    Single,
    Series,
    TwoSidedText { attributes: Option<&'a [u8]> },
}

impl Fixture {
    #[must_use]
    pub fn new(format: GitHashAlgorithm, workflow_text: &str) -> Self {
        Self::with_history(format, workflow_text, History::Single)
    }
    #[must_use]
    pub fn new_rebase(format: GitHashAlgorithm, workflow_text: &str) -> Self {
        Self::with_history(format, workflow_text, History::Series)
    }
    #[must_use]
    pub fn with_text_edits(format: GitHashAlgorithm, attributes: Option<&[u8]>) -> Self {
        Self::with_history(format, WORKFLOW, History::TwoSidedText { attributes })
    }
    fn with_history(format: GitHashAlgorithm, workflow_text: &str, history: History<'_>) -> Self {
        let two_steps = matches!(history, History::Series);
        let root = loop {
            let path = std::env::temp_dir().join(format!(
                "fg-merge-workflow-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("fixture: {e}"),
            }
        };
        fs::create_dir(root.join("runs")).unwrap();
        fs::set_permissions(root.join("runs"), fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("source");
        fs::create_dir_all(path.join("refs/heads")).unwrap();
        fs::write(path.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(path.join("config"), match format {
            GitHashAlgorithm::Sha1 => "[core]\nbare=true\nrepositoryformatversion=0\n",
            GitHashAlgorithm::Sha256 => "[core]\nbare=true\nrepositoryformatversion=1\n[extensions]\nobjectformat=sha256\n",
        }).unwrap();
        let workflow = loose(&path, format, GitObjectKind::Blob, workflow_text.as_bytes());
        let tree = |left: &[u8], right: &[u8]| {
            let a = loose(&path, format, GitObjectKind::Blob, left);
            let b = loose(&path, format, GitObjectKind::Blob, right);
            let mut entries = Vec::new();
            if let History::TwoSidedText { attributes } = history {
                if let Some(rules) = attributes {
                    let oid = loose(&path, format, GitObjectKind::Blob, rules);
                    entries.extend_from_slice(b"100644 .gitattributes\0");
                    entries.extend_from_slice(oid.as_bytes());
                }
                let mut lines: Vec<_> = (1..=40).map(|n| format!("line {n}\n")).collect();
                if left == b"target\n" {
                    lines[0] = "target\n".into();
                }
                if right == b"source\n" {
                    lines[39] = "source\n".into();
                }
                let oid = loose(
                    &path,
                    format,
                    GitObjectKind::Blob,
                    lines.concat().as_bytes(),
                );
                entries.extend_from_slice(b"100644 f.txt\0");
                entries.extend_from_slice(oid.as_bytes());
            }
            entries.extend_from_slice(&tree_bytes(a, b, workflow));
            loose(&path, format, GitObjectKind::Tree, &entries)
        };
        let base = loose(
            &path,
            format,
            GitObjectKind::Commit,
            &commit_bytes(tree(b"base\n", b"base\n"), &[], "base"),
        );
        let target = loose(
            &path,
            format,
            GitObjectKind::Commit,
            &commit_bytes(tree(b"target\n", b"base\n"), &[base], "target"),
        );
        let first = loose(
            &path,
            format,
            GitObjectKind::Commit,
            &commit_bytes(
                tree(
                    b"base\n",
                    if two_steps {
                        b"intermediate\n"
                    } else {
                        b"source\n"
                    },
                ),
                &[base],
                "source",
            ),
        );
        let source = if two_steps {
            loose(
                &path,
                format,
                GitObjectKind::Commit,
                &commit_bytes(
                    tree(b"base\n", b"source\n"),
                    &[first],
                    "second source change",
                ),
            )
        } else {
            first
        };
        fs::write(path.join("refs/heads/main"), format!("{target}\n")).unwrap();
        fs::write(path.join("refs/heads/topic"), format!("{source}\n")).unwrap();
        let config = NodeConfig::new(root.join("node"), TENANT, REPOSITORY)
            .with_object_format(format)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init(config.clone()).unwrap();
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap();
        node.bring_into_service(head.receipt().generation())
            .unwrap();
        let genesis = node
            .runtime()
            .block_on(node.materialize_admission())
            .unwrap()
            .basis()
            .id();
        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &node.request_context(),
                &path,
                OWNER,
                b"merge-workflow-fixture",
            ))
            .unwrap();
        assert!(
            imported
                .commands
                .iter()
                .all(|row| matches!(row.terminal.outcome, DecisionOutcome::Committed { .. }))
        );
        Self {
            root,
            node: Some(node),
            config,
            base,
            target,
            source,
            workflow,
            genesis,
        }
    }
    #[must_use]
    pub const fn node(&self) -> &OneNode {
        self.node.as_ref().unwrap()
    }
    #[must_use]
    pub fn parent(&self) -> PathBuf {
        self.root.join("runs")
    }
    pub fn reopen(&mut self) {
        if let Some(node) = self.node.take() {
            node.shutdown().unwrap();
        }
        let mut node = OneNode::open_existing(self.config.clone()).unwrap();
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap();
        node.bring_into_service(head.receipt().generation())
            .unwrap();
        self.node = Some(node);
    }
    #[must_use]
    pub fn prepared(&self) -> (NativeMerge, Vec<u8>) {
        let prepared = self
            .node()
            .runtime()
            .block_on(self.node().prepare_merge_bundle_in(
                &self.node().request_context(),
                &target_ref(),
                &source_ref(),
                &Default::default(),
                &MergeMetadata {
                    author: "Test <t@example.invalid>".into(),
                    committer: "Test <t@example.invalid>".into(),
                    timestamp: 9,
                    message: b"merge candidate\n".to_vec(),
                },
                Default::default(),
            ))
            .unwrap();
        let MergePreparation::Clean(plan) = prepared.outcome else {
            panic!("clean fixture");
        };
        (self.coordinates(plan.commit), prepared.bundle.unwrap())
    }
    #[must_use]
    pub fn coordinates(&self, candidate: GitOid) -> NativeMerge {
        NativeMerge {
            target_ref: target_ref(),
            target_tip_before: self.target,
            source_ref: source_ref(),
            source_tip: self.source,
            base_tip: self.base,
            merge_commit: candidate,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() {
            let _ = node.shutdown();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}
#[must_use]
pub fn target_ref() -> RefName {
    RefName::try_new(b"refs/heads/main").unwrap()
}
#[must_use]
pub fn source_ref() -> RefName {
    RefName::try_new(b"refs/heads/topic").unwrap()
}
#[must_use]
pub fn inputs() -> Vec<Vec<u8>> {
    vec![
        b"left".to_vec(),
        b"right".to_vec(),
        b"workflow.yml".to_vec(),
    ]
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
#[must_use]
pub fn tree_bytes(left: GitOid, right: GitOid, workflow: GitOid) -> Vec<u8> {
    [
        b"100644 left\0".as_slice(),
        left.as_bytes(),
        b"100644 right\0",
        right.as_bytes(),
        b"100644 workflow.yml\0",
        workflow.as_bytes(),
    ]
    .concat()
}
#[must_use]
pub fn commit_bytes(tree: GitOid, parents: &[GitOid], message: &str) -> Vec<u8> {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut body,
        format_args!(
            "author Test <t@example.invalid> 1 +0000\ncommitter Test <t@example.invalid> 2 +0000\n\n{message}\n"
        ),
    );
    body.into_bytes()
}
fn loose(root: &Path, format: GitHashAlgorithm, kind: GitObjectKind, body: &[u8]) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [
        format!("{} {}\0", kind.label(), body.len()).as_bytes(),
        body,
    ]
    .concat();
    let n = u16::try_from(raw.len()).unwrap();
    let mut bytes = vec![0x78, 0x01, 0x01];
    bytes.extend(n.to_le_bytes());
    bytes.extend((!n).to_le_bytes());
    bytes.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65521;
        (a, (b + a) % 65521)
    });
    bytes.extend(((b << 16) | a).to_be_bytes());
    let text = id.to_string();
    fs::create_dir_all(root.join("objects").join(&text[..2])).unwrap();
    fs::write(
        root.join("objects").join(&text[..2]).join(&text[2..]),
        bytes,
    )
    .unwrap();
    id
}
