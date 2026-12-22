//! Real loose-object import and branch publication for native history tests.
use fgit_admission::{AdmissionLimits, AdmissionResult};
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::ref_history::{RefHistoryPage, RefHistoryQuery, RefHistoryRefusal};
use fgit_node::{
    LoopbackReceiveSession, MaterializedAdmission, NodeConfig, NodeWorkspaceRefusal, OneNode,
};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RefName, RepositoryId,
    TenantId,
};
use fgit_wire::visibility::RefVisibility;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
pub(super) struct Scratch(PathBuf);
impl Scratch {
    pub(super) fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-ref-history-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    pub(super) fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes([0xc1; 16]),
            RepositoryId::from_bytes([0xc2; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
pub(super) fn principal() -> PrincipalId {
    PrincipalId::from_bytes([0xc3; 16])
}
#[allow(dead_code)]
pub(super) fn reference(text: &str) -> RefName {
    RefName::try_new(text.as_bytes()).unwrap()
}
#[allow(dead_code)]
pub(super) fn session(key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal(),
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}
#[allow(dead_code)]
pub(super) fn create(name: &str, oid: GitOid) -> RefCommand {
    RefCommand {
        name: reference(name),
        expected_old: ExpectedOld::Absent,
        proposed_new: ProposedNew::Update(oid),
        force: false,
    }
}
#[allow(dead_code)]
pub(super) fn delete(name: &str, oid: GitOid) -> RefCommand {
    RefCommand {
        name: reference(name),
        expected_old: ExpectedOld::Exactly(oid),
        proposed_new: ProposedNew::Delete,
        force: false,
    }
}
pub(super) fn loose(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    label: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{label} {}\0", body.len()).as_bytes(), body].concat();
    let length = u16::try_from(raw.len()).unwrap();
    let mut encoded = vec![0x78, 0x01, 0x01];
    encoded.extend(length.to_le_bytes());
    encoded.extend((!length).to_le_bytes());
    encoded.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), v| {
        let a = (a + u32::from(*v)) % 65521;
        (a, (b + a) % 65521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let text = id.to_string();
    let dir = root.join("objects").join(&text[..2]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(&text[2..]), encoded).unwrap();
    id
}
pub(super) fn fixture_with_layout(
    scratch: &Scratch,
    format: GitHashAlgorithm,
    layout: fgit_types::RootLayoutVersion,
) -> (OneNode, GitOid, GitOid, GitOid) {
    let (mut node, _) = OneNode::init(scratch.config(format).with_root_layout(layout)).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let root = scratch.0.join("source");
    fs::create_dir_all(root.join("refs/heads")).unwrap();
    fs::write(root.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(root.join("config"),match format {
        GitHashAlgorithm::Sha1=>"[core]\nrepositoryformatversion = 0\nbare = true\n",
        GitHashAlgorithm::Sha256=>"[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n",
    }).unwrap();
    let blob = loose(
        &root,
        format,
        GitObjectKind::Blob,
        "blob",
        b"branch fixture\n",
    );
    let tree = loose(
        &root,
        format,
        GitObjectKind::Tree,
        "tree",
        &[b"100644 file\0".as_slice(), blob.as_bytes()].concat(),
    );
    let body = format!(
        "tree {tree}\nauthor Fixture <fixture@example.invalid> 1 +0000\ncommitter Fixture <fixture@example.invalid> 1 +0000\n\nbase\n"
    );
    let base = loose(
        &root,
        format,
        GitObjectKind::Commit,
        "commit",
        body.as_bytes(),
    );
    let child=loose(&root,format,GitObjectKind::Commit,"commit",format!("tree {tree}\nparent {base}\nauthor Fixture <fixture@example.invalid> 2 +0000\ncommitter Fixture <fixture@example.invalid> 2 +0000\n\nchild\n").as_bytes());
    fs::write(root.join("refs/heads/main"), format!("{child}\n")).unwrap();
    let request = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &request,
            &root,
            principal(),
            b"branch-fixture",
        ))
        .unwrap();
    assert!(
        imported
            .commands
            .iter()
            .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    (node, base, child, blob)
}
#[allow(dead_code)]
pub(super) fn apply(
    node: &OneNode,
    commands: &[RefCommand],
    key: &str,
) -> Result<AdmissionResult, NodeWorkspaceRefusal> {
    let request = node.request_context();
    node.runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &request,
            &session(key),
            commands,
            AdmissionLimits::default(),
        ))
}
#[allow(dead_code)]
pub(super) fn accepted(result: Result<AdmissionResult, NodeWorkspaceRefusal>) -> AdmissionResult {
    let result = result.unwrap();
    assert!(result.session.atomic);
    assert_eq!(result.session.tx_ids.len(), 1);
    assert!(
        result
            .commands
            .iter()
            .all(|command| matches!(command.terminal.outcome, DecisionOutcome::Committed { .. })),
        "{result:?}"
    );
    result
}
#[allow(dead_code)]
pub(super) fn snapshot(node: &OneNode) -> MaterializedAdmission {
    let request = node.request_context();
    node.runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap()
}

pub(super) fn read(
    node: &OneNode,
    reference: &RefName,
    query: RefHistoryQuery,
) -> Result<RefHistoryPage, RefHistoryRefusal> {
    node.runtime().block_on(node.ref_history_in(
        &node.request_context(),
        &RefVisibility::default(),
        reference,
        query,
    ))
}

#[allow(dead_code)]
pub(super) fn update(name: &str, old: GitOid, new: GitOid) -> RefCommand {
    RefCommand {
        name: reference(name),
        expected_old: ExpectedOld::Exactly(old),
        proposed_new: ProposedNew::Update(new),
        force: false,
    }
}

#[allow(dead_code)]
pub(super) fn changes(page: &RefHistoryPage) -> Vec<(Option<GitOid>, Option<GitOid>)> {
    page.entries
        .iter()
        .map(|entry| (entry.old, entry.new))
        .collect()
}
