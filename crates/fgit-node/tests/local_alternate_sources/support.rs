use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use fgit_admission::AdmissionResult;
use fgit_git_object::ObjectType;
use fgit_node::{LooseGitImportRefusal, MaterializedAdmission, NodeSourceImportRefusal, OneNode};
use fgit_pack::full_bundle::fetch::BundleRefMapping;
use fgit_types::{GitHashAlgorithm, GitOid, PrincipalId, RefName};

use super::packed::{self, Fixture};

#[derive(Clone, Copy)]
pub enum Storage {
    Loose,
    Packed,
    Mixed,
}

#[derive(Clone, Copy)]
pub enum ControlFault {
    Missing,
    File,
    Quoted,
}

pub const fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0xc9; 16])
}

pub fn borrower(root: &Path, format: GitHashAlgorithm, tip: GitOid, alternates: &[u8]) {
    fs::create_dir_all(root.join("objects")).unwrap();
    fs::create_dir_all(root.join("refs/heads")).unwrap();
    fs::write(root.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    if format == GitHashAlgorithm::Sha256 {
        fs::write(root.join("config"), b"[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n").unwrap();
    }
    write_ref(root, tip);
    set_alternates(root, alternates);
}

pub fn write_ref(root: &Path, tip: GitOid) {
    fs::write(root.join("refs/heads/main"), format!("{tip}\n")).unwrap();
}

pub fn set_alternates(root: &Path, bytes: &[u8]) {
    fs::create_dir_all(root.join("objects/info")).unwrap();
    fs::write(root.join("objects/info/alternates"), bytes).unwrap();
}

pub fn donor_line(root: &Path) -> Vec<u8> {
    format!("{}\n", root.join("objects").display()).into_bytes()
}

pub fn base_commit(fixture: &Fixture) -> GitOid {
    *fixture
        .objects
        .iter()
        .find_map(|(oid, (kind, _))| {
            (*kind == ObjectType::Commit && *oid != fixture.tip).then_some(oid)
        })
        .unwrap()
}

pub fn write_loose(root: &Path, oid: GitOid, kind: ObjectType, body: &[u8]) {
    let hex = oid.to_string();
    let path = root.join("objects").join(&hex[..2]).join(&hex[2..]);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let framed = [
        format!("{} {}\0", kind.label(), body.len()).as_bytes(),
        body,
    ]
    .concat();
    let length = u16::try_from(framed.len()).unwrap();
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend(length.to_le_bytes());
    zlib.extend((!length).to_le_bytes());
    zlib.extend(&framed);
    let (a, b) = framed.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65521;
        (a, (b + a) % 65521)
    });
    zlib.extend(((b << 16) | a).to_be_bytes());
    fs::write(path, zlib).unwrap();
}

pub fn unpack(fixture: &Fixture) {
    for (oid, (kind, body)) in &fixture.objects {
        write_loose(&fixture.root, *oid, *kind, body);
    }
    // Keep an unreachable valid loose object beside the selected history.
    if let Some(oid) = fixture.unselected {
        write_loose(
            &fixture.root,
            oid,
            ObjectType::Blob,
            b"not reachable from any imported ref",
        );
    }
    for path in &fixture.pack_paths {
        fs::remove_file(path).unwrap();
        fs::remove_file(path.with_extension("idx")).unwrap();
    }
}

pub fn one_ref(tip: GitOid) -> BTreeMap<RefName, GitOid> {
    BTreeMap::from([(RefName::try_new(b"refs/heads/main").unwrap(), tip)])
}

pub fn snapshot(node: &OneNode) -> MaterializedAdmission {
    node.runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .unwrap()
}

pub fn mapped_fetch(
    node: &OneNode,
    source: &Path,
    old: GitOid,
    key: &[u8],
) -> Result<AdmissionResult, NodeSourceImportRefusal> {
    let mappings = [BundleRefMapping {
        source: RefName::try_new(b"refs/heads/main").unwrap(),
        destination: RefName::try_new(b"refs/heads/main").unwrap(),
        expected_old: Some(old),
    }];
    node.runtime()
        .block_on(node.fetch_loose_git_directory_durable_in(
            &node.import_request_context(None),
            source,
            actor(),
            key,
            &mappings,
        ))
}

pub fn assert_selected(node: &OneNode, fixture: &Fixture) {
    let state = snapshot(node);
    assert_eq!(state.snapshot().refs, one_ref(fixture.tip));
    assert_eq!(
        state.selected_closure().closure().objects(),
        &fixture.objects.keys().copied().collect::<BTreeSet<_>>(),
    );
    for (oid, (_, body)) in &fixture.objects {
        assert_eq!(node.read_git_object(*oid).unwrap().payload(), body);
    }
}

const RETRY_KEY: &[u8] = b"alternate-refusal-and-permitted-retry";

pub fn assert_refused_without_placement(
    node: &OneNode,
    source: &Path,
    fixture: &Fixture,
    expected: impl FnOnce(&LooseGitImportRefusal) -> bool,
) {
    let before = node.runtime().block_on(node.read_authority_head()).unwrap();
    let result = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.import_request_context(None),
            source,
            actor(),
            RETRY_KEY,
        ))
        .expect_err("alternate validation must refuse before native publication");
    let NodeSourceImportRefusal::Staging(refusal) = result else {
        panic!("expected native staging refusal, got {result:?}");
    };
    assert!(
        expected(refusal.as_ref()),
        "unexpected source refusal: {refusal:?}"
    );
    assert_eq!(
        node.runtime().block_on(node.read_authority_head()).unwrap(),
        before
    );
    let state = snapshot(node);
    assert!(state.snapshot().refs.is_empty());
    assert!(state.selected_closure().closure().objects().is_empty());
    for oid in fixture.objects.keys() {
        assert!(
            node.read_git_object(*oid).is_err(),
            "refused source placed {oid}"
        );
    }
    assert!(packed::slots(node.storage_root()).is_empty());
    assert_eq!(packed::file_count(&node.storage_root().join("staging")), 0);
}

pub fn permitted_retry(node: &OneNode, source: &Path, fixture: &Fixture) {
    packed::assert_committed(&packed::import(node, source, RETRY_KEY));
    assert_selected(node, fixture);
}
