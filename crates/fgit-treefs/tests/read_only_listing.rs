#![forbid(unsafe_code)]
//! Read-only directory listing skip-and-count semantics and strict workspace
//! refusal twins for `frankengit-ltkt`.
//!
//! Proves:
//! 1. `BaseView::list_read_only` skips single-component control-byte names
//!    (`< 0x20`) and reports their count ONLY under a parent fully covered by a
//!    read grant (`GrantScope::Path`); root (`None`) and traversal-only
//!    ancestors (`GrantScope::DirectoryTraversal`) report `0` so partial
//!    capabilities never acquire an existence oracle.
//! 2. Non-control-byte path refusals (for example `.git` metadata or embedded
//!    `/` with `..`) still fail closed even in `BaseView::list_read_only`.
//! 3. Strict workspace and materialization paths (`BaseView::list`,
//!    `SparseManifest`, `ExportPlanner`, `UstarArchive`, `ZipArchive`) still
//!    refuse control-byte entries while their clean twin succeeds.

use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha1, Sha256};
use fgit_git_object::{AcceptanceProfile, ParseLimits, TreeEntry, emit_tree};
use fgit_treefs::archive::{ArchiveRefusal, TarLimits, UstarArchive, ZipArchive, ZipLimits};
use fgit_treefs::base::{BaseError, BaseView, ObjectSource, ObjectSourceError};
use fgit_treefs::capability::{ReadGrant, SymlinkPolicy, TreeCapability, WorkspaceId};
use fgit_treefs::export::{ExportLimits, ExportPlanner, ExportRefusal};
use fgit_treefs::overlay::Overlay;
use fgit_treefs::path::{PathPolicy, PathRefusal, TreePath};
use fgit_treefs::sparse::{SparseLimits, SparseManifest, SparseRefusal};
use fgit_types::identity::RepositoryCommitId;
use fgit_types::{CodecVersion, DigestAlgorithmId, DigestBytes, RepositoryId};
use std::collections::BTreeMap;

const FIXTURE_ALGORITHM_CODE_POINT: u16 = 0x8044;

#[derive(Clone)]
struct MemorySource<A: fgit_crypto::GitHashAlgorithm> {
    objects: BTreeMap<Vec<u8>, Vec<u8>>,
    _marker: core::marker::PhantomData<A>,
}

impl<A: fgit_crypto::GitHashAlgorithm> MemorySource<A> {
    const fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            _marker: core::marker::PhantomData,
        }
    }

    fn insert(&mut self, kind: GitObjectKind, body: &[u8]) -> GitOid<A> {
        let oid = GitOid::<A>::of_object(kind, body);
        self.objects
            .insert(oid.digest_bytes().to_vec(), body.to_vec());
        oid
    }

    fn blob(&mut self, body: &[u8]) -> GitOid<A> {
        self.insert(GitObjectKind::Blob, body)
    }

    fn tree(&mut self, entries: &[TreeEntry]) -> GitOid<A> {
        let limits = ParseLimits {
            tree_reference_bytes: A::DIGEST_LEN,
            ..ParseLimits::default()
        };
        let body = emit_tree(entries, AcceptanceProfile::GitCompatibleImport, &limits)
            .expect("fixture tree emits");
        self.insert(GitObjectKind::Tree, &body)
    }
}

impl<A: fgit_crypto::GitHashAlgorithm> ObjectSource<A> for MemorySource<A> {
    fn read_object(
        &self,
        oid: &GitOid<A>,
        _kind: GitObjectKind,
        _grant: &ReadGrant,
    ) -> Result<Vec<u8>, ObjectSourceError> {
        self.objects
            .get(oid.digest_bytes())
            .cloned()
            .ok_or_else(|| ObjectSourceError::NotFound {
                oid_hex: "fixture object missing".to_owned(),
            })
    }
}

fn entry(mode: &[u8], name: &[u8], oid: &impl NativeObjectIdentity) -> TreeEntry {
    TreeEntry {
        mode: mode.to_vec(),
        name: name.to_vec(),
        object_id: oid.digest_bytes().to_vec(),
    }
}

const fn repository_id() -> RepositoryId {
    RepositoryId::from_bytes([0x5a; 16])
}

fn rcr_id() -> RepositoryCommitId {
    RepositoryCommitId::from_digest(
        DigestAlgorithmId::try_new(FIXTURE_ALGORITHM_CODE_POINT).expect("nonzero code point"),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&[0x5b; 32]).expect("32-byte digest"),
    )
}

fn path(bytes: &[u8]) -> TreePath {
    TreePath::parse_default(bytes).expect("fixture path parses")
}

fn base<A: fgit_crypto::GitHashAlgorithm>(root: GitOid<A>) -> BaseView<A> {
    let limits = ParseLimits {
        tree_reference_bytes: A::DIGEST_LEN,
        ..ParseLimits::default()
    };
    BaseView::new(
        repository_id(),
        rcr_id(),
        root,
        root,
        limits,
        PathPolicy::default(),
    )
}

fn capability(read_prefixes: &[&[u8]], write_prefixes: &[&[u8]]) -> TreeCapability {
    TreeCapability::new(
        WorkspaceId::from_bytes([0x5c; 16]),
        repository_id(),
        read_prefixes.iter().map(|p| path(p)).collect(),
        write_prefixes.iter().map(|p| path(p)).collect(),
    )
    .with_symlink_policy(SymlinkPolicy::DataOnly)
}

/// Tree containing:
/// - `docs/readme.txt`
/// - `nested/sub/ok.rs` (plus `nested/hide\x0b.rs` when `include_control` is true)
/// - `src/lib.rs` (plus `src/bad\x07.rs` when `include_control` is true)
/// - root `e\x1b.rs` when `include_control` is true
fn build_fixture<A: fgit_crypto::GitHashAlgorithm>(
    include_control: bool,
) -> (MemorySource<A>, GitOid<A>) {
    let mut source = MemorySource::<A>::new();
    let readme = source.blob(b"docs needle\n");
    let ok = source.blob(b"pub fn nested_ok() {}\n");
    let lib = source.blob(b"pub fn src_ok() {}\n");
    let secret = source.blob(b"pub fn unrepresentable_secret() {}\n");

    let docs = source.tree(&[entry(b"100644", b"readme.txt", &readme)]);
    let sub = source.tree(&[entry(b"100644", b"ok.rs", &ok)]);
    let mut nested_entries = Vec::new();
    if include_control {
        nested_entries.push(entry(b"100644", b"hide\x0b.rs", &secret));
    }
    nested_entries.push(entry(b"40000", b"sub", &sub));
    let nested = source.tree(&nested_entries);

    let mut src_entries = Vec::new();
    if include_control {
        src_entries.push(entry(b"100644", b"bad\x07.rs", &secret));
    }
    src_entries.push(entry(b"100644", b"lib.rs", &lib));
    let src = source.tree(&src_entries);

    let mut root_entries = vec![entry(b"40000", b"docs", &docs)];
    if include_control {
        root_entries.push(entry(b"100644", b"e\x1b.rs", &secret));
    }
    root_entries.push(entry(b"40000", b"nested", &nested));
    root_entries.push(entry(b"40000", b"src", &src));
    let root = source.tree(&root_entries);
    (source, root)
}

fn check_read_only_listing_scopes<A: fgit_crypto::GitHashAlgorithm>() {
    let (ctrl_source, ctrl_root) = build_fixture::<A>(true);
    let ctrl_view = base::<A>(ctrl_root);
    let (clean_source, clean_root) = build_fixture::<A>(false);
    let clean_view = base::<A>(clean_root);

    // 1. Root listing under partial grant (`docs` only): root `e\x1b.rs` MUST
    //    NOT be counted (no existence oracle) and output matches clean twin.
    let mut ctrl_cap = capability(&[b"docs"], &[]);
    let mut clean_cap = capability(&[b"docs"], &[]);
    let ctrl_root_listing = ctrl_view
        .list_read_only(&ctrl_source, &mut ctrl_cap, None, 0)
        .expect("root read-only listing skips control-byte sibling");
    let clean_root_listing = clean_view
        .list_read_only(&clean_source, &mut clean_cap, None, 0)
        .expect("clean root listing succeeds");
    assert_eq!(ctrl_root_listing.unrepresentable_entries, 0);
    assert_eq!(ctrl_root_listing, clean_root_listing);

    // 2. Traversal-only ancestor (`nested` when capability grants only
    //    `nested/sub`): `nested/hide\x0b.rs` MUST NOT be counted.
    let mut ctrl_cap = capability(&[b"nested/sub"], &[]);
    let mut clean_cap = capability(&[b"nested/sub"], &[]);
    let ctrl_nested = ctrl_view
        .list_read_only(&ctrl_source, &mut ctrl_cap, Some(&path(b"nested")), 0)
        .expect("traversal-only ancestor skips unrepresentable sibling");
    let clean_nested = clean_view
        .list_read_only(&clean_source, &mut clean_cap, Some(&path(b"nested")), 0)
        .expect("clean traversal-only ancestor lists sub");
    assert_eq!(ctrl_nested.unrepresentable_entries, 0);
    assert_eq!(ctrl_nested, clean_nested);

    // 3. Fully granted parent (`src` when capability grants `src`):
    //    `src/bad\x07.rs` IS skipped AND counted (`unrepresentable_entries == 1`).
    let mut ctrl_cap = capability(&[b"src"], &[]);
    let mut clean_cap = capability(&[b"src"], &[]);
    let ctrl_src = ctrl_view
        .list_read_only(&ctrl_source, &mut ctrl_cap, Some(&path(b"src")), 0)
        .expect("fully granted parent skips and counts control-byte child");
    let clean_src = clean_view
        .list_read_only(&clean_source, &mut clean_cap, Some(&path(b"src")), 0)
        .expect("clean parent lists representable child");
    assert_eq!(ctrl_src.entries, clean_src.entries);
    assert_eq!(ctrl_src.unrepresentable_entries, 1);
    assert_eq!(clean_src.unrepresentable_entries, 0);
}

#[test]
fn read_only_listing_counts_only_under_fully_granted_parents() {
    check_read_only_listing_scopes::<Sha1>();
    check_read_only_listing_scopes::<Sha256>();
}

#[test]
fn read_only_listing_still_refuses_git_metadata_and_embedded_separators() {
    for (bad_name, expect_git_metadata) in [
        (b".git".as_slice(), true),
        (b"a\x1b/..".as_slice(), false),
        (b"..".as_slice(), false),
    ] {
        let mut source = MemorySource::<Sha1>::new();
        let file = source.blob(b"payload\n");
        let src = source.tree(&[
            entry(b"100644", bad_name, &file),
            entry(b"100644", b"ok.rs", &file),
        ]);
        let root = source.tree(&[entry(b"40000", b"src", &src)]);
        let view = base::<Sha1>(root);
        let mut cap = capability(&[b"src"], &[]);
        let result = view.list_read_only(&source, &mut cap, Some(&path(b"src")), 0);
        if expect_git_metadata {
            assert!(
                matches!(
                    result,
                    Err(BaseError::Path(PathRefusal::GitMetadata { .. }))
                ),
                "expected GitMetadata refusal for {bad_name:?}, got {result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(BaseError::Path(_))),
                "expected path refusal for {bad_name:?}, got {result:?}"
            );
        }
    }
}

fn check_workspace_and_materialization_refusal_twin<A: fgit_crypto::GitHashAlgorithm>() {
    let (ctrl_source, ctrl_root) = build_fixture::<A>(true);
    let ctrl_view = base::<A>(ctrl_root);
    let (clean_source, clean_root) = build_fixture::<A>(false);
    let clean_view = base::<A>(clean_root);

    let parse_limits = ParseLimits {
        tree_reference_bytes: A::DIGEST_LEN,
        ..ParseLimits::default()
    };
    let planner = ExportPlanner::new(ExportLimits::default(), parse_limits);
    let overlay = Overlay::new();
    let never = || false;

    // 1. Strict BaseView::list still refuses control bytes at root AND in `src`.
    let mut cap = capability(&[b"docs", b"nested", b"src"], &[]);
    assert!(matches!(
        ctrl_view.list(&ctrl_source, &mut cap, None, 0),
        Err(BaseError::Path(PathRefusal::ControlByte { byte: 0x1b, .. }))
    ));
    let mut cap = capability(&[b"src"], &[]);
    assert!(matches!(
        ctrl_view.list(&ctrl_source, &mut cap, Some(&path(b"src")), 0),
        Err(BaseError::Path(PathRefusal::ControlByte { byte: 0x07, .. }))
    ));
    let mut cap = capability(&[b"docs", b"nested", b"src"], &[]);
    assert!(clean_view.list(&clean_source, &mut cap, None, 0).is_ok());

    // 2. SparseManifest still refuses control bytes, clean twin succeeds.
    let mut cap = capability(&[b"docs", b"nested", b"src"], &[]);
    assert!(matches!(
        SparseManifest::build(
            &ctrl_view,
            &ctrl_source,
            &mut cap,
            1,
            SparseLimits::default()
        ),
        Err(SparseRefusal::Base(BaseError::Path(
            PathRefusal::ControlByte { .. }
        )))
    ));
    let mut cap = capability(&[b"docs", b"nested", b"src"], &[]);
    assert!(
        SparseManifest::build(
            &clean_view,
            &clean_source,
            &mut cap,
            1,
            SparseLimits::default()
        )
        .is_ok()
    );

    // 3. ExportPlanner still refuses control bytes, clean twin succeeds.
    let mut cap = capability(&[b"docs", b"nested", b"src"], &[b"src"]);
    assert!(matches!(
        planner.plan(&ctrl_view, &ctrl_source, &mut cap, &overlay, 1, &never),
        Err(ExportRefusal::Base(ref reason)) if reason.contains("control byte")
    ));
    let mut cap = capability(&[b"docs", b"nested", b"src"], &[b"src"]);
    assert!(
        planner
            .plan(&clean_view, &clean_source, &mut cap, &overlay, 1, &never)
            .is_ok()
    );

    // 4. UstarArchive and ZipArchive still refuse control bytes, clean twin succeeds.
    let mut cap = capability(&[b"docs", b"nested", b"src"], &[]);
    assert!(matches!(
        UstarArchive::render(&ctrl_view, &ctrl_source, &mut cap, 1, TarLimits::default()),
        Err(ArchiveRefusal::Base(BaseError::Path(
            PathRefusal::ControlByte { .. }
        )))
    ));
    let mut cap = capability(&[b"docs", b"nested", b"src"], &[]);
    assert!(
        UstarArchive::render(
            &clean_view,
            &clean_source,
            &mut cap,
            1,
            TarLimits::default()
        )
        .is_ok()
    );

    let mut cap = capability(&[b"docs", b"nested", b"src"], &[]);
    assert!(matches!(
        ZipArchive::render(&ctrl_view, &ctrl_source, &mut cap, 1, ZipLimits::default()),
        Err(ArchiveRefusal::Base(BaseError::Path(
            PathRefusal::ControlByte { .. }
        )))
    ));
    let mut cap = capability(&[b"docs", b"nested", b"src"], &[]);
    assert!(
        ZipArchive::render(
            &clean_view,
            &clean_source,
            &mut cap,
            1,
            ZipLimits::default()
        )
        .is_ok()
    );
}

#[test]
fn workspace_and_materialization_paths_still_refuse_control_bytes_while_clean_twin_succeeds() {
    check_workspace_and_materialization_refusal_twin::<Sha1>();
    check_workspace_and_materialization_refusal_twin::<Sha256>();
}
