#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionResult;
use fgit_crypto::GitObjectKind;
use fgit_node::{LooseGitImportRefusal, NodeConfig, NodeSourceImportRefusal, OneNode};
use fgit_pack::PackError;
use fgit_types::numeric::HeadGeneration;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, MAX_REF_NAME_LEN, PrincipalId, RefName,
    RepositoryId, TenantId,
};

static NEXT_SCRATCH_DIRECTORY: AtomicU64 = AtomicU64::new(1);

struct ScratchDirectory(PathBuf);

impl ScratchDirectory {
    fn new() -> Self {
        let sequence = NEXT_SCRATCH_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "frankengit-packed-import-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("scratch directory creates");
        Self(root)
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, Debug)]
enum BlobStorage {
    Base,
    Loose,
    OfsDelta,
    RefDelta,
    /// A REF_DELTA written before its base: resolvable only after the stream.
    RefDeltaBeforeBase,
}

enum FixtureEntry {
    Base {
        type_code: u8,
        oid: GitOid,
        body: Vec<u8>,
    },
    OfsDelta {
        base_index: usize,
        oid: GitOid,
        program: Vec<u8>,
    },
    RefDelta {
        base_oid: GitOid,
        oid: GitOid,
        program: Vec<u8>,
    },
}

impl FixtureEntry {
    const fn oid(&self) -> GitOid {
        match self {
            Self::Base { oid, .. } | Self::OfsDelta { oid, .. } | Self::RefDelta { oid, .. } => {
                *oid
            }
        }
    }
}

struct PackedRepository {
    root: PathBuf,
    commit: GitOid,
    tree: GitOid,
    blob: GitOid,
    blob_body: Vec<u8>,
    tree_body: Vec<u8>,
    commit_body: Vec<u8>,
    pack_path: PathBuf,
    index_path: PathBuf,
}

#[derive(Clone, Copy)]
struct IndexRecord {
    oid: GitOid,
    crc32: u32,
    offset: u64,
}

fn serving_node(root: PathBuf) -> OneNode {
    serving_node_with_format(root, GitHashAlgorithm::Sha1)
}

fn serving_node_with_format(root: PathBuf, format: GitHashAlgorithm) -> OneNode {
    let mut node = OneNode::init(
        NodeConfig::new(
            root,
            TenantId::from_bytes([0xa1; 16]),
            RepositoryId::from_bytes([0xb2; 16]),
        )
        .with_object_format(format),
    )
    .expect("node initializes")
    .0;
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("fresh node enters service");
    node
}

fn write_packed_repository(root: &Path, storage: BlobStorage) -> PackedRepository {
    write_packed_repository_with_format(root, storage, GitHashAlgorithm::Sha1)
}

fn write_packed_repository_with_format(
    root: &Path,
    storage: BlobStorage,
    format: GitHashAlgorithm,
) -> PackedRepository {
    fs::create_dir_all(root.join("objects/pack")).expect("pack directory creates");
    fs::create_dir_all(root.join("refs/heads")).expect("branch directory creates");
    fs::write(root.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD writes");
    if format == GitHashAlgorithm::Sha256 {
        fs::write(
            root.join("config"),
            "[core]\nrepositoryformatversion=1\nbare=true\n[extensions]\nobjectformat=sha256\n",
        )
        .expect("SHA-256 repository config writes");
    }

    let base_blob_body = b"packed base blob\n".to_vec();
    let blob_body = b"packed reconstructed blob\n".to_vec();
    let base_blob = fgit_crypto::git_object_id(format, GitObjectKind::Blob, &base_blob_body);
    let blob = fgit_crypto::git_object_id(format, GitObjectKind::Blob, &blob_body);
    let mut tree_body = b"100644 file.txt\0".to_vec();
    tree_body.extend_from_slice(blob.as_bytes());
    let tree = fgit_crypto::git_object_id(format, GitObjectKind::Tree, &tree_body);
    let commit_body = format!(
        "tree {tree}\nauthor Test <test@example.com> 0 +0000\ncommitter Test <test@example.com> 0 +0000\n\npacked import\n"
    )
    .into_bytes();
    let commit = fgit_crypto::git_object_id(format, GitObjectKind::Commit, &commit_body);

    let mut entries = Vec::new();
    match storage {
        BlobStorage::Base => entries.push(FixtureEntry::Base {
            type_code: 3,
            oid: blob,
            body: blob_body.clone(),
        }),
        BlobStorage::Loose => {
            write_loose_object_with_format(root, GitObjectKind::Blob, &blob_body, format);
        }
        BlobStorage::OfsDelta => {
            entries.push(FixtureEntry::Base {
                type_code: 3,
                oid: base_blob,
                body: base_blob_body.clone(),
            });
            entries.push(FixtureEntry::OfsDelta {
                base_index: 0,
                oid: blob,
                program: literal_delta(&base_blob_body, &blob_body),
            });
        }
        BlobStorage::RefDelta => {
            entries.push(FixtureEntry::Base {
                type_code: 3,
                oid: base_blob,
                body: base_blob_body.clone(),
            });
            entries.push(FixtureEntry::RefDelta {
                base_oid: base_blob,
                oid: blob,
                program: literal_delta(&base_blob_body, &blob_body),
            });
        }
        BlobStorage::RefDeltaBeforeBase => {
            entries.push(FixtureEntry::RefDelta {
                base_oid: base_blob,
                oid: blob,
                program: literal_delta(&base_blob_body, &blob_body),
            });
            entries.push(FixtureEntry::Base {
                type_code: 3,
                oid: base_blob,
                body: base_blob_body.clone(),
            });
        }
    }
    entries.push(FixtureEntry::Base {
        type_code: 2,
        oid: tree,
        body: tree_body.clone(),
    });
    entries.push(FixtureEntry::Base {
        type_code: 1,
        oid: commit,
        body: commit_body.clone(),
    });

    let (pack, records) = encode_pack_with_format(&entries, format);
    let index =
        encode_index_with_format(&records, &pack[pack.len() - format.digest_len()..], format);
    let pack_path = root.join("objects/pack/pack-fixture.pack");
    let index_path = root.join("objects/pack/pack-fixture.idx");
    fs::write(&pack_path, pack).expect("pack writes");
    fs::write(&index_path, index).expect("index writes");
    fs::write(root.join("refs/heads/main"), format!("{commit}\n")).expect("branch ref writes");

    PackedRepository {
        root: root.to_path_buf(),
        commit,
        tree,
        blob,
        blob_body,
        tree_body,
        commit_body,
        pack_path,
        index_path,
    }
}

fn write_loose_object(root: &Path, kind: GitObjectKind, body: &[u8]) {
    write_loose_object_with_format(root, kind, body, GitHashAlgorithm::Sha1);
}

fn write_loose_object_with_format(
    root: &Path,
    kind: GitObjectKind,
    body: &[u8],
    format: GitHashAlgorithm,
) {
    let oid = fgit_crypto::git_object_id(format, kind, body);
    let identity = oid.to_string();
    let (directory, file) = identity.split_at(2);
    let path = root.join("objects").join(directory).join(file);
    fs::create_dir_all(path.parent().expect("loose object parent exists"))
        .expect("loose object directory creates");
    let mut framed = format!("{} {}\0", kind.label(), body.len()).into_bytes();
    framed.extend_from_slice(body);
    fs::write(path, zlib_stored_member(&framed)).expect("loose object writes");
}

fn object_id(kind: GitObjectKind, body: &[u8]) -> GitOid {
    fgit_crypto::git_object_id(GitHashAlgorithm::Sha1, kind, body)
}

fn encode_pack(entries: &[FixtureEntry]) -> (Vec<u8>, Vec<IndexRecord>) {
    encode_pack_with_format(entries, GitHashAlgorithm::Sha1)
}

fn encode_pack_with_format(
    entries: &[FixtureEntry],
    format: GitHashAlgorithm,
) -> (Vec<u8>, Vec<IndexRecord>) {
    let mut pack = b"PACK".to_vec();
    pack.extend_from_slice(&2_u32.to_be_bytes());
    pack.extend_from_slice(
        &u32::try_from(entries.len())
            .expect("fixture entry count fits")
            .to_be_bytes(),
    );
    let mut offsets = Vec::new();
    let mut records = Vec::new();
    for entry in entries {
        let offset = u64::try_from(pack.len()).expect("fixture offset fits");
        offsets.push(offset);
        let mut raw = Vec::new();
        match entry {
            FixtureEntry::Base {
                type_code, body, ..
            } => {
                raw.extend_from_slice(&entry_header(*type_code, body.len()));
                raw.extend_from_slice(&zlib_stored_member(body));
            }
            FixtureEntry::OfsDelta {
                base_index,
                program,
                ..
            } => {
                raw.extend_from_slice(&entry_header(6, program.len()));
                let distance = offset
                    .checked_sub(offsets[*base_index])
                    .expect("OFS base precedes its delta");
                raw.extend_from_slice(&ofs_distance(distance));
                raw.extend_from_slice(&zlib_stored_member(program));
            }
            FixtureEntry::RefDelta {
                base_oid, program, ..
            } => {
                raw.extend_from_slice(&entry_header(7, program.len()));
                raw.extend_from_slice(base_oid.as_bytes());
                raw.extend_from_slice(&zlib_stored_member(program));
            }
        }
        records.push(IndexRecord {
            oid: entry.oid(),
            crc32: ieee_crc32(&raw),
            offset,
        });
        pack.extend_from_slice(&raw);
    }
    let checksum = fixture_digest(format, &pack);
    pack.extend_from_slice(&checksum);
    (pack, records)
}

fn encode_index(records: &[IndexRecord], pack_checksum: &[u8]) -> Vec<u8> {
    encode_index_with_format(records, pack_checksum, GitHashAlgorithm::Sha1)
}

fn encode_index_with_format(
    records: &[IndexRecord],
    pack_checksum: &[u8],
    format: GitHashAlgorithm,
) -> Vec<u8> {
    let mut records = records.to_vec();
    records.sort_by(|left, right| left.oid.as_bytes().cmp(right.oid.as_bytes()));
    let mut index = vec![0xff, b't', b'O', b'c'];
    index.extend_from_slice(&2_u32.to_be_bytes());
    let mut cumulative = 0_u32;
    for first_byte in 0_u16..=255 {
        cumulative += u32::try_from(
            records
                .iter()
                .filter(|record| u16::from(record.oid.as_bytes()[0]) == first_byte)
                .count(),
        )
        .expect("fixture fanout count fits");
        index.extend_from_slice(&cumulative.to_be_bytes());
    }
    for record in &records {
        index.extend_from_slice(record.oid.as_bytes());
    }
    for record in &records {
        index.extend_from_slice(&record.crc32.to_be_bytes());
    }
    for record in &records {
        index.extend_from_slice(
            &u32::try_from(record.offset)
                .expect("small fixture offset uses direct idx encoding")
                .to_be_bytes(),
        );
    }
    index.extend_from_slice(pack_checksum);
    let checksum = fixture_digest(format, &index);
    index.extend_from_slice(&checksum);
    index
}

fn fixture_digest(format: GitHashAlgorithm, bytes: &[u8]) -> Vec<u8> {
    match format {
        GitHashAlgorithm::Sha1 => fgit_crypto::sha1_digest(bytes).to_vec(),
        GitHashAlgorithm::Sha256 => fgit_crypto::sha256_digest(bytes).to_vec(),
    }
}

fn entry_header(type_code: u8, size: usize) -> Vec<u8> {
    let mut remaining = u64::try_from(size).expect("fixture size fits");
    let mut first = u8::try_from(remaining & 0x0f).expect("low nibble fits") | (type_code << 4);
    remaining >>= 4;
    if remaining != 0 {
        first |= 0x80;
    }
    let mut output = vec![first];
    while remaining != 0 {
        let mut byte = u8::try_from(remaining & 0x7f).expect("seven bits fit");
        remaining >>= 7;
        if remaining != 0 {
            byte |= 0x80;
        }
        output.push(byte);
    }
    output
}

fn ofs_distance(distance: u64) -> Vec<u8> {
    assert_ne!(distance, 0, "OFS delta distance is positive");
    let mut bytes = vec![u8::try_from(distance & 0x7f).expect("seven bits fit")];
    let mut value = distance >> 7;
    while value != 0 {
        value -= 1;
        bytes.push(u8::try_from(value & 0x7f).expect("seven bits fit") | 0x80);
        value >>= 7;
    }
    bytes.reverse();
    bytes
}

fn literal_delta(base: &[u8], target: &[u8]) -> Vec<u8> {
    let mut program = variable_length_integer(base.len());
    program.extend_from_slice(&variable_length_integer(target.len()));
    for chunk in target.chunks(127) {
        program.push(u8::try_from(chunk.len()).expect("literal delta chunk fits"));
        program.extend_from_slice(chunk);
    }
    program
}

fn variable_length_integer(value: usize) -> Vec<u8> {
    let mut value = u64::try_from(value).expect("fixture size fits");
    let mut output = Vec::new();
    loop {
        let mut byte = u8::try_from(value & 0x7f).expect("seven bits fit");
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            return output;
        }
    }
}

/// Stored DEFLATE blocks of at most 65,535 bytes; one block (byte-identical
/// to a single-block member) for every fixture up to that size.
fn zlib_stored_member(bytes: &[u8]) -> Vec<u8> {
    let mut member = vec![0x78, 0x01];
    let mut chunks = bytes.chunks(usize::from(u16::MAX)).peekable();
    if chunks.peek().is_none() {
        member.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        let length = u16::try_from(chunk.len()).expect("stored block fits");
        member.push(u8::from(chunks.peek().is_none()));
        member.extend_from_slice(&length.to_le_bytes());
        member.extend_from_slice(&(!length).to_le_bytes());
        member.extend_from_slice(chunk);
    }
    member.extend_from_slice(&adler32(bytes).to_be_bytes());
    member
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut a = 1_u32;
    let mut b = 0_u32;
    for byte in bytes {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        let mut low = (crc ^ u32::from(*byte)) & 0xff;
        for _ in 0..8 {
            low = if low & 1 == 0 {
                low >> 1
            } else {
                (low >> 1) ^ 0xedb8_8320
            };
        }
        crc = (crc >> 8) ^ low;
    }
    !crc
}

fn import_and_assert(storage: BlobStorage) {
    let scratch = ScratchDirectory::new();
    let source = scratch.0.join("source.git");
    let repository = write_packed_repository(&source, storage);
    let node = serving_node(scratch.0.join("node"));
    let request = node.request_context();
    let admission = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &request,
            &source,
            PrincipalId::from_bytes([0xc3; 16]),
            format!("packed-import-{storage:?}").as_bytes(),
        ))
        .expect("verified packed closure publishes through source admission");
    assert_eq!(admission.commands.len(), 1);
    assert!(matches!(
        admission.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("authority-selected packed import materializes");
    let main = RefName::try_new(b"refs/heads/main").expect("fixed branch parses");
    assert_eq!(
        materialized.snapshot().refs.get(&main),
        Some(&repository.commit)
    );
    assert_eq!(
        materialized.selected_closure().closure().objects(),
        &BTreeSet::from([repository.commit, repository.tree, repository.blob])
    );
    assert_eq!(
        node.read_git_object(repository.blob)
            .expect("reconstructed blob reaches immutable fabric")
            .payload(),
        repository.blob_body
    );
    node.shutdown().expect("node drains");
}

#[test]
fn durable_import_publishes_a_pack_only_commit_tree_and_blob_closure() {
    import_and_assert(BlobStorage::Base);
}

#[test]
fn durable_import_follows_one_closure_across_loose_and_packed_storage() {
    import_and_assert(BlobStorage::Loose);
}

#[test]
fn durable_import_resolves_and_verifies_ofs_and_ref_delta_objects() {
    import_and_assert(BlobStorage::OfsDelta);
    import_and_assert(BlobStorage::RefDelta);
}

/// frankengit-855v: a streamed pack meets a REF_DELTA before its base. Its
/// program waits in custody and resolves once the trailer is authenticated.
#[test]
fn a_ref_delta_written_before_its_base_resolves_after_the_stream() {
    import_and_assert(BlobStorage::RefDeltaBeforeBase);
}

/// Deterministic incompressible bytes without an RNG dependency.
fn pseudo_random(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut bytes = Vec::with_capacity(length + 8);
    while bytes.len() < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(length);
    bytes
}

/// frankengit-855v: `fg import` used to read each pack whole and refused any
/// pack over 64 MiB. Packs now stream into disk custody, so one ~66 MiB pack
/// imports under the default profile and every blob reaches the fabric intact.
#[test]
fn durable_import_streams_one_pack_larger_than_the_former_64_mib_wall() {
    const BLOB_BYTES: usize = 22 * 1024 * 1024;
    let scratch = ScratchDirectory::new();
    let source = scratch.0.join("source.git");
    fs::create_dir_all(source.join("objects/pack")).expect("pack directory creates");
    fs::create_dir_all(source.join("refs/heads")).expect("branch directory creates");
    fs::write(source.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD writes");
    let mut entries = Vec::new();
    let mut tree_body = Vec::new();
    let mut blobs = Vec::new();
    for (name, seed) in [("a.bin", 11_u64), ("b.bin", 23), ("c.bin", 37)] {
        let body = pseudo_random(seed, BLOB_BYTES);
        let oid = object_id(GitObjectKind::Blob, &body);
        tree_body.extend_from_slice(format!("100644 {name}\0").as_bytes());
        tree_body.extend_from_slice(oid.as_bytes());
        blobs.push((oid, seed));
        entries.push(FixtureEntry::Base {
            type_code: 3,
            oid,
            body,
        });
    }
    let tree = object_id(GitObjectKind::Tree, &tree_body);
    let commit_body = format!(
        "tree {tree}\nauthor Test <test@example.com> 0 +0000\ncommitter Test <test@example.com> 0 +0000\n\nlarge pack\n"
    )
    .into_bytes();
    let commit = object_id(GitObjectKind::Commit, &commit_body);
    entries.push(FixtureEntry::Base {
        type_code: 2,
        oid: tree,
        body: tree_body,
    });
    entries.push(FixtureEntry::Base {
        type_code: 1,
        oid: commit,
        body: commit_body,
    });
    let (pack, records) = encode_pack(&entries);
    drop(entries);
    assert!(pack.len() > 64 * 1024 * 1024 + 1, "{} bytes", pack.len());
    let index = encode_index(&records, &pack[pack.len() - 20..]);
    fs::write(source.join("objects/pack/pack-large.pack"), pack).expect("pack writes");
    fs::write(source.join("objects/pack/pack-large.idx"), index).expect("index writes");
    fs::write(source.join("refs/heads/main"), format!("{commit}\n")).expect("ref writes");

    let node = serving_node(scratch.0.join("node"));
    // The import-scaled context `fg import` uses, as large_loose_import does.
    let admission = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.import_request_context(None),
            &source,
            PrincipalId::from_bytes([0xc3; 16]),
            b"large-pack",
        ))
        .expect("a pack over the former 64 MiB wall imports");
    assert!(matches!(
        admission.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("the import materializes");
    let mut closure = BTreeSet::from([commit, tree]);
    closure.extend(blobs.iter().map(|(oid, _)| *oid));
    assert_eq!(
        materialized.selected_closure().closure().objects(),
        &closure
    );
    for (oid, seed) in blobs {
        let stored = node.read_git_object(oid).expect("blob reaches the fabric");
        assert!(stored.payload() == pseudo_random(seed, BLOB_BYTES).as_slice());
    }
    node.shutdown().expect("node drains");
}

/// Gives every reachable OID of a pack-only source a second copy, as a gc'd
/// repository keeps loose duplicates of packed objects. The commit and tree
/// become loose too, and a second pack repeats the tree and stores the blob
/// as an OFS delta against a base no ref reaches. The reader prefers a loose
/// copy and then the first pack by sorted stem, so the commit and tree come
/// from loose files, and `overlap_stem` decides whether the blob is decoded
/// as the base in "pack-fixture" or as the delta. Returns the unreachable
/// base.
fn add_duplicate_copies(repository: &PackedRepository, overlap_stem: &str) -> GitOid {
    write_loose_object(
        &repository.root,
        GitObjectKind::Commit,
        &repository.commit_body,
    );
    write_loose_object(&repository.root, GitObjectKind::Tree, &repository.tree_body);
    let base_body = b"overlapping pack delta base\n".to_vec();
    let base = object_id(GitObjectKind::Blob, &base_body);
    let (pack, records) = encode_pack(&[
        FixtureEntry::Base {
            type_code: 3,
            oid: base,
            body: base_body.clone(),
        },
        FixtureEntry::OfsDelta {
            base_index: 0,
            oid: repository.blob,
            program: literal_delta(&base_body, &repository.blob_body),
        },
        FixtureEntry::Base {
            type_code: 2,
            oid: repository.tree,
            body: repository.tree_body.clone(),
        },
    ]);
    let index = encode_index(&records, &pack[pack.len() - 20..]);
    let directory = repository.root.join("objects/pack");
    fs::write(directory.join(format!("{overlap_stem}.pack")), pack)
        .expect("overlapping pack writes");
    fs::write(directory.join(format!("{overlap_stem}.idx")), index)
        .expect("overlapping index writes");
    base
}

/// Every immutable object file the node's fabric holds, as sorted native-OID
/// names across all namespace and hash-domain directories. A second copy of
/// an OID anywhere in the fabric would appear twice.
fn fabric_object_files(node_root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    for namespace in fs::read_dir(node_root.join("objects")).expect("fabric objects open") {
        let namespace = namespace.expect("namespace entry reads").path();
        for domain in fs::read_dir(namespace).expect("namespace directory opens") {
            let domain = domain.expect("hash-domain entry reads").path();
            for object in fs::read_dir(domain).expect("hash-domain directory opens") {
                files.push(
                    object
                        .expect("object entry reads")
                        .file_name()
                        .into_string()
                        .expect("object file name is hex"),
                );
            }
        }
    }
    files.sort();
    files
}

fn import_duplicated_source(node: &OneNode, source: &Path, key: &[u8]) -> AdmissionResult {
    let admission = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            source,
            PrincipalId::from_bytes([0xc3; 16]),
            key,
        ))
        .expect("a source holding duplicate copies imports");
    assert_eq!(admission.commands.len(), 1);
    assert!(matches!(
        admission.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    admission
}

/// Refs, closure, fabric files and stored payloads after one import: the part
/// of the result that must not depend on which copy of an OID was read.
type ImportedState = (
    BTreeMap<RefName, GitOid>,
    BTreeSet<GitOid>,
    Vec<String>,
    Vec<Vec<u8>>,
);

fn imported_state(
    node: &OneNode,
    node_root: &Path,
    repository: &PackedRepository,
) -> ImportedState {
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("authority-selected import materializes");
    let payloads = [repository.commit, repository.tree, repository.blob]
        .into_iter()
        .map(|oid| {
            node.read_git_object(oid)
                .expect("closure object reads from the fabric")
                .payload()
                .to_vec()
        })
        .collect();
    (
        materialized.snapshot().refs.clone(),
        materialized.selected_closure().closure().objects().clone(),
        fabric_object_files(node_root),
        payloads,
    )
}

#[test]
fn durable_import_places_one_copy_of_each_oid_held_loose_and_in_overlapping_packs() {
    let mut states = Vec::new();
    // "pack-0-…" sorts before "pack-fixture" and "pack-z-…" after it.
    for overlap_stem in ["pack-0-overlap", "pack-z-overlap"] {
        let scratch = ScratchDirectory::new();
        let source = scratch.0.join("source.git");
        let repository = write_packed_repository(&source, BlobStorage::Base);
        let unreachable = add_duplicate_copies(&repository, overlap_stem);
        let node_root = scratch.0.join("node");
        let node = serving_node(node_root.clone());
        import_duplicated_source(&node, &source, b"duplicated-sources");

        let (refs, closure, files, payloads) = imported_state(&node, &node_root, &repository);
        let main = RefName::try_new(b"refs/heads/main").expect("fixed branch parses");
        assert_eq!(refs, BTreeMap::from([(main, repository.commit)]));
        assert_eq!(
            closure,
            BTreeSet::from([repository.commit, repository.tree, repository.blob])
        );
        // One fabric file per closure OID; the unreachable pack base and the
        // second and third copies of the commit, tree and blob place nothing.
        let mut expected = [repository.commit, repository.tree, repository.blob]
            .map(|oid| oid.to_string())
            .to_vec();
        expected.sort();
        assert_eq!(files, expected, "pack order {overlap_stem}");
        assert!(!files.contains(&unreachable.to_string()));
        assert_eq!(
            payloads,
            vec![
                repository.commit_body.clone(),
                repository.tree_body.clone(),
                repository.blob_body.clone(),
            ]
        );
        states.push((refs, closure, files, payloads));
        node.shutdown().expect("node drains");
    }
    assert_eq!(
        states[0], states[1],
        "permuting the pack order changes no ref, closure, placement or payload"
    );
}

#[test]
fn reimporting_a_duplicated_source_in_permuted_pack_order_replays_one_decision() {
    let scratch = ScratchDirectory::new();
    let source = scratch.0.join("source.git");
    let repository = write_packed_repository(&source, BlobStorage::Base);
    add_duplicate_copies(&repository, "pack-0-overlap");
    let node_root = scratch.0.join("node");
    let node = serving_node(node_root.clone());
    let key = b"duplicated-sources-retry";
    let first = import_duplicated_source(&node, &source, key);
    let state = imported_state(&node, &node_root, &repository);
    let head = node
        .runtime()
        .block_on(node.read_authority_head())
        .expect("authority head reads");

    // Move the overlapping pack after "pack-fixture", so the retry decodes the
    // blob from the other pack and encoding, then retry with the same key.
    let pack_directory = source.join("objects/pack");
    for extension in ["pack", "idx"] {
        fs::rename(
            pack_directory.join(format!("pack-0-overlap.{extension}")),
            pack_directory.join(format!("pack-z-overlap.{extension}")),
        )
        .expect("overlapping pack renames");
    }
    let second = import_duplicated_source(&node, &source, key);

    assert_eq!(
        second, first,
        "the retry resolves to the same transaction and terminal decision"
    );
    assert_eq!(
        node.runtime()
            .block_on(node.read_authority_head())
            .expect("authority head rereads"),
        head,
        "a replayed import publishes no second decision"
    );
    assert_eq!(imported_state(&node, &node_root, &repository), state);
    node.shutdown().expect("node drains");
}

#[test]
fn corrupt_index_checksum_refuses_before_pack_publication() {
    assert_corruption_refuses(
        |repository| {
            let mut index = fs::read(&repository.index_path).expect("index reads");
            *index.last_mut().expect("index has checksum") ^= 0x01;
            fs::write(&repository.index_path, index).expect("corrupt index writes");
        },
        |error| matches!(error, PackError::IndexChecksumMismatch),
    );
}

#[test]
fn corrupt_pack_trailer_refuses_before_pack_publication() {
    assert_corruption_refuses(
        |repository| {
            let mut pack = fs::read(&repository.pack_path).expect("pack reads");
            *pack.last_mut().expect("pack has checksum") ^= 0x01;
            fs::write(&repository.pack_path, pack).expect("corrupt pack writes");
        },
        |error| matches!(error, PackError::TrailerChecksumMismatch),
    );
}

#[test]
fn corrupt_idx_crc_association_refuses_before_pack_publication() {
    assert_corruption_refuses(
        |repository| {
            let mut index = fs::read(&repository.index_path).expect("index reads");
            let object_count = 3_usize;
            let crc_start = 8 + (256 * 4) + (object_count * 20);
            index[crc_start] ^= 0x01;
            let checksum_start = index.len() - 20;
            let checksum = fgit_crypto::sha1_digest(&index[..checksum_start]);
            index[checksum_start..].copy_from_slice(&checksum);
            fs::write(&repository.index_path, index).expect("CRC-mutated index writes");
        },
        |error| matches!(error, PackError::IndexEntryCrcMismatch { .. }),
    );
}

#[test]
fn mismatched_idx_to_pack_checksum_refuses_before_pack_publication() {
    assert_corruption_refuses(
        |repository| {
            let mut index = fs::read(&repository.index_path).expect("index reads");
            let pack_checksum_start = index.len() - 40;
            index[pack_checksum_start] ^= 0x01;
            refresh_index_checksum(&mut index);
            fs::write(&repository.index_path, index).expect("mismatched index writes");
        },
        |error| matches!(error, PackError::TrailerChecksumMismatch),
    );
}

#[test]
fn malformed_pack_entry_refuses_before_pack_publication() {
    assert_corruption_refuses(
        |repository| {
            let mut pack = fs::read(&repository.pack_path).expect("pack reads");
            pack[12] = (pack[12] & 0x8f) | (5 << 4);
            refresh_pack_and_index_checksums(repository, &mut pack);
        },
        |error| matches!(error, PackError::InvalidEntryType(5)),
    );
}

#[test]
fn missing_reachable_object_refuses_without_advancing_authority() {
    assert_source_refusal(
        |repository| {
            fs::write(
                repository.root.join("refs/heads/main"),
                "1111111111111111111111111111111111111111\n",
            )
            .expect("missing-object ref writes");
        },
        |refusal| matches!(refusal, LooseGitImportRefusal::ObjectMissing(_)),
    );
}

#[test]
fn missing_pack_pair_refuses_without_advancing_authority() {
    assert_source_refusal(
        |repository| fs::remove_file(&repository.index_path).expect("index removes"),
        |refusal| matches!(refusal, LooseGitImportRefusal::PackPairMissing(_)),
    );
}

#[test]
fn alternates_refuse_without_advancing_authority() {
    // On Unix the importer follows `objects/info/alternates`, and a missing
    // donor refuses the attempt (docs/LOCAL_SOURCE_IMPORT_PROFILES.md, "Shared
    // and reference clones"). Other hosts keep the typed unsupported refusal.
    let donor = std::cell::OnceCell::new();
    assert_source_refusal(
        |repository| {
            let alternates = repository.root.join("objects/info/alternates");
            fs::create_dir_all(alternates.parent().expect("alternates parent exists"))
                .expect("alternates parent creates");
            let missing = repository.root.join("undeclared-object-source");
            fs::write(&alternates, missing.as_os_str().as_encoded_bytes())
                .expect("alternates writes");
            donor
                .set((alternates, missing))
                .expect("the donor is recorded once");
        },
        |refusal| {
            let (alternates, missing) = donor.get().expect("the mutation ran");
            if cfg!(unix) {
                matches!(
                    refusal,
                    LooseGitImportRefusal::Io { path, .. } if **path == *missing
                )
            } else {
                matches!(
                    refusal,
                    LooseGitImportRefusal::ObjectAlternatesUnsupported(path) if **path == *alternates
                )
            }
        },
    );
}

#[cfg(unix)]
#[test]
fn pack_symlink_refuses_without_advancing_authority() {
    assert_source_refusal(
        |repository| {
            let outside = repository.root.join("outside.pack");
            fs::rename(&repository.pack_path, &outside).expect("pack moves outside object source");
            std::os::unix::fs::symlink(outside, &repository.pack_path)
                .expect("pack symlink creates");
        },
        |refusal| matches!(refusal, LooseGitImportRefusal::SymbolicLink(_)),
    );
}

#[test]
fn pack_pair_count_is_bounded_before_any_invalid_index_is_parsed() {
    assert_source_refusal(
        |repository| {
            fs::remove_dir_all(repository.root.join("objects/pack"))
                .expect("fixture pack directory removes");
            let pack_directory = repository.root.join("objects/pack");
            fs::create_dir_all(&pack_directory).expect("pack directory recreates");
            for index in 0..129 {
                fs::write(
                    pack_directory.join(format!("pack-{index:03}.idx")),
                    b"invalid",
                )
                .expect("bounded-count index writes");
                fs::write(
                    pack_directory.join(format!("pack-{index:03}.pack")),
                    b"invalid",
                )
                .expect("bounded-count pack writes");
            }
        },
        |refusal| {
            matches!(
                refusal,
                LooseGitImportRefusal::PackFileLimitExceeded { limit: 128 }
            )
        },
    );
}

#[test]
fn selected_pack_input_bytes_are_bounded_before_reading_the_file() {
    assert_source_refusal(
        |repository| {
            fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&repository.pack_path)
                .expect("pack opens for sparse resize")
                .set_len((1024 * 1024 * 1024) + 1)
                .expect("sparse oversized pack creates");
        },
        // Twice the default 512 MiB profile (frankengit-855v); the 64 MiB wall
        // is gone because packs stream into disk custody.
        |refusal| {
            matches!(
                refusal,
                LooseGitImportRefusal::PackInputBytesExceeded {
                    limit: 1_073_741_824,
                    observed: 1_073_741_825,
                    ..
                }
            )
        },
    );
}

#[test]
fn head_input_bytes_are_bounded_without_advancing_authority() {
    assert_source_refusal(
        |repository| {
            fs::write(repository.root.join("HEAD"), vec![b'x'; 1_031])
                .expect("N+1 HEAD fixture writes");
        },
        |refusal| {
            matches!(
                refusal,
                LooseGitImportRefusal::RefInputBytesExceeded {
                    limit: 1_030,
                    observed: 1_031,
                    ..
                }
            )
        },
    );
}

#[test]
fn loose_ref_input_bytes_are_bounded_without_advancing_authority() {
    assert_source_refusal(
        |repository| {
            fs::write(repository.root.join("refs/heads/main"), vec![b'1'; 42])
                .expect("N+1 SHA-1 loose-ref fixture writes");
        },
        |refusal| {
            matches!(
                refusal,
                LooseGitImportRefusal::RefInputBytesExceeded {
                    limit: 41,
                    observed: 42,
                    ..
                }
            )
        },
    );
}

#[test]
fn packed_refs_input_bytes_are_bounded_by_the_command_profile() {
    const MAX_SOURCE_COMMANDS: usize = fgit_admission::MAX_ADMISSION_COMMANDS;
    const SHA1_HEX_BYTES: usize = 40;
    const PACKED_REFS_HEADER_BYTES: usize = 1_024;
    let direct_line_bytes = SHA1_HEX_BYTES + 1 + MAX_REF_NAME_LEN + 2;
    let peeled_line_bytes = SHA1_HEX_BYTES + 3;
    let limit =
        MAX_SOURCE_COMMANDS * (direct_line_bytes + peeled_line_bytes) + PACKED_REFS_HEADER_BYTES;
    let limit_u64 = u64::try_from(limit).expect("packed-refs fixture limit fits u64");
    let excess_u64 = u64::try_from(limit + 1).expect("packed-refs N+1 fixture size fits u64");

    assert_source_refusal(
        |repository| {
            fs::write(repository.root.join("packed-refs"), vec![b'#'; limit + 1])
                .expect("N+1 packed-refs fixture writes");
        },
        |refusal| {
            matches!(
                refusal,
                LooseGitImportRefusal::RefInputBytesExceeded {
                    limit: observed_limit,
                    observed,
                    ..
                } if *observed_limit == limit_u64 && *observed == excess_u64
            )
        },
    );
}

fn refresh_pack_and_index_checksums(repository: &PackedRepository, pack: &mut [u8]) {
    let pack_checksum_start = pack.len() - 20;
    let checksum = fgit_crypto::sha1_digest(&pack[..pack_checksum_start]);
    pack[pack_checksum_start..].copy_from_slice(&checksum);
    fs::write(&repository.pack_path, &*pack).expect("mutated pack writes");

    let mut index = fs::read(&repository.index_path).expect("index reads");
    let index_pack_checksum_start = index.len() - 40;
    index[index_pack_checksum_start..index_pack_checksum_start + 20].copy_from_slice(&checksum);
    refresh_index_checksum(&mut index);
    fs::write(&repository.index_path, index).expect("index with refreshed checksums writes");
}

fn refresh_index_checksum(index: &mut [u8]) {
    let checksum_start = index.len() - 20;
    let checksum = fgit_crypto::sha1_digest(&index[..checksum_start]);
    index[checksum_start..].copy_from_slice(&checksum);
}

fn assert_corruption_refuses(
    corrupt: impl FnOnce(&PackedRepository),
    expected: impl FnOnce(&PackError) -> bool,
) {
    assert_source_refusal(corrupt, |staging| {
        let LooseGitImportRefusal::PackedObject { source, .. } = staging else {
            return false;
        };
        expected(source)
    });
}

fn assert_source_refusal(
    mutate: impl FnOnce(&PackedRepository),
    expected: impl FnOnce(&LooseGitImportRefusal) -> bool,
) {
    let scratch = ScratchDirectory::new();
    let source = scratch.0.join("source.git");
    let repository = write_packed_repository(&source, BlobStorage::Base);
    mutate(&repository);
    let node = serving_node(scratch.0.join("node"));
    let request = node.request_context();
    let refusal = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &request,
            &source,
            PrincipalId::from_bytes([0xc3; 16]),
            b"corrupt-packed-import",
        ))
        .expect_err("corrupt idx/pack material cannot publish");
    let NodeSourceImportRefusal::Staging(staging) = refusal else {
        panic!("corrupt pack must retain the staging boundary, got {refusal:?}");
    };
    assert!(
        expected(staging.as_ref()),
        "unexpected staging refusal: {staging:?}"
    );

    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("genesis remains materializable after staging refusal");
    assert_eq!(materialized.basis().generation(), HeadGeneration::FIRST);
    assert!(materialized.snapshot().refs.is_empty());
    assert!(
        materialized
            .selected_closure()
            .closure()
            .objects()
            .is_empty()
    );
    node.shutdown().expect("node drains");
}

#[path = "packed_import/incremental_midx.rs"]
mod incremental_midx;
#[path = "packed_import/temporary_files.rs"]
mod temporary_files;
#[path = "packed_import/worktrees.rs"]
mod worktrees;

#[path = "packed_import/legacy_index.rs"]
mod legacy_index;
