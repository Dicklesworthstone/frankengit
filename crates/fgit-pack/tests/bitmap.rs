#![forbid(unsafe_code)]

//! FG-052 standard pack-bitmap V1 materialization tests.
//!
//! The corpus is a real strict Git commit/tree/blob closure, planned and
//! promoted through `PackWriter::materialize`.  BITM positions therefore come
//! from the actual writer-owned pack order rather than an invented test map.
//! These tests decode the produced V1/EWAH bytes directly; they do not claim a
//! pinned-Git differential run.

use fgit_crypto::sha1_digest;
use fgit_git_object::{ObjectType, Sha1, native_object_oid};
use fgit_pack::{
    CanonicalObjectSource, CanonicalPackObject, ObjectFormat, ObjectId, PackBitmapLimits,
    PackBitmapRefusal, PackBitmapSource, PackBitmapV1, PackLimits, PackPlanner, PackWriteError,
    PackWriteProfile, PackWriter,
};
use fgit_types::{CodecVersion, DigestAlgorithmId, DigestBytes, RepositoryCommitId, RepositoryId};
use std::collections::{BTreeMap, BTreeSet};

const SHA1_BYTES: usize = 20;
const BITMAP_HEADER_BYTES: usize = 32;

#[derive(Clone)]
struct Object {
    id: ObjectId,
    kind: ObjectType,
    body: Vec<u8>,
    references: Vec<ObjectId>,
    recency: u64,
}

struct Source {
    objects: BTreeMap<ObjectId, Object>,
}

impl CanonicalObjectSource for Source {
    fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
        let object = self
            .objects
            .get(id)
            .ok_or(PackWriteError::MissingCanonicalObject(*id))?;
        Ok(CanonicalPackObject::new(
            object.id,
            object.kind,
            object.body.clone(),
            object.references.clone(),
            object.recency,
            0,
        ))
    }
}

const fn repository_id() -> RepositoryId {
    RepositoryId::from_bytes([0x54; 16])
}

fn rcr_id() -> RepositoryCommitId {
    RepositoryCommitId::from_digest(
        DigestAlgorithmId::try_new(0x8054).expect("fixture algorithm code point is nonzero"),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&[0x54; 32]).expect("fixture digest is long enough"),
    )
}

fn bitmap_source(commit: ObjectId) -> PackBitmapSource {
    PackBitmapSource::new(repository_id(), rcr_id(), commit)
        .expect("fixture source commit is a nonzero native identity")
}

fn native(object_type: ObjectType, body: &[u8]) -> ObjectId {
    ObjectId::from(native_object_oid::<Sha1>(object_type, body))
}

fn commit(tree: ObjectId, parents: &[ObjectId], time: u64, recency: u64) -> Object {
    let mut body = format!("tree {tree}\n").into_bytes();
    for parent in parents {
        body.extend_from_slice(format!("parent {parent}\n").as_bytes());
    }
    body.extend_from_slice(
        format!(
            "author Bitmap <bitmap@invalid> {time} +0000\ncommitter Bitmap <bitmap@invalid> {time} +0000\n\nbitmap fixture\n"
        )
        .as_bytes(),
    );
    Object {
        id: native(ObjectType::Commit, &body),
        kind: ObjectType::Commit,
        body,
        references: parents.iter().copied().chain([tree]).collect(),
        recency,
    }
}

fn source_with_two_commits() -> (Source, ObjectId, ObjectId) {
    let blob_body = b"bitmap payload\n".to_vec();
    let blob = Object {
        id: native(ObjectType::Blob, &blob_body),
        kind: ObjectType::Blob,
        body: blob_body,
        references: Vec::new(),
        recency: 1,
    };
    let mut tree_body = b"100644 leaf\0".to_vec();
    tree_body.extend_from_slice(blob.id.as_bytes());
    let tree = Object {
        id: native(ObjectType::Tree, &tree_body),
        kind: ObjectType::Tree,
        body: tree_body,
        references: vec![blob.id],
        recency: 2,
    };
    let root = commit(tree.id, &[], 10, 10);
    let tip = commit(tree.id, &[root.id], 20, 20);
    let mut objects = BTreeMap::new();
    for object in [blob, tree, root.clone(), tip.clone()] {
        objects.insert(object.id, object);
    }
    (Source { objects }, root.id, tip.id)
}

fn materialized_pack(source: &Source, tip: ObjectId) -> fgit_pack::MaterializedPack {
    let mut live = || true;
    let plan = PackPlanner::new(
        ObjectFormat::Sha1,
        PackWriteProfile::STORED_V1,
        PackLimits::default(),
    )
    .plan(source, &[tip], &mut live)
    .expect("fixture is one closed canonical object graph");
    let mut write_live = || true;
    PackWriter::new(PackLimits::default())
        .materialize(&plan, &mut write_live)
        .expect("the plan promotes a real pack before bitmap materialization")
}

fn read_u16(input: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(
        input[offset..offset + 2]
            .try_into()
            .expect("fixture includes a complete u16"),
    )
}

fn read_u32(input: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(
        input[offset..offset + 4]
            .try_into()
            .expect("fixture includes a complete u32"),
    )
}

fn read_u64(input: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(
        input[offset..offset + 8]
            .try_into()
            .expect("fixture includes a complete u64"),
    )
}

const fn ewah_len(object_count: usize) -> usize {
    20 + 8 * object_count.div_ceil(64)
}

fn ewah_literal(input: &[u8], offset: usize, object_count: usize) -> u64 {
    let literal_words = object_count.div_ceil(64);
    assert_eq!(
        read_u32(input, offset),
        u32::try_from(object_count).expect("fixture object count fits u32")
    );
    assert_eq!(
        read_u32(input, offset + 4),
        u32::try_from(literal_words + 1).expect("fixture EWAH buffer fits u32"),
        "one RLW precedes every literal word"
    );
    assert_eq!(
        read_u64(input, offset + 8),
        u64::try_from(literal_words).expect("fixture literal count fits u64") << 33
    );
    assert_eq!(
        read_u32(input, offset + 16 + 8 * literal_words),
        0,
        "RLW position indexes the first word in the EWAH buffer"
    );
    read_u64(input, offset + 16)
}

fn exact_reaches(source: &Source, root: ObjectId, expected: ObjectId) -> bool {
    let mut pending = vec![root];
    let mut visited = BTreeSet::new();
    while let Some(current) = pending.pop() {
        if !visited.insert(current) {
            continue;
        }
        if current == expected {
            return true;
        }
        let object = source
            .objects
            .get(&current)
            .expect("the real source closure has every referenced object");
        pending.extend(object.references.iter().copied());
    }
    false
}

#[test]
fn bitmap_v1_binds_real_pack_order_and_encodes_full_commit_closure() {
    let (source, root, tip) = source_with_two_commits();
    let materialized = materialized_pack(&source, tip);
    let object_count = materialized.plan().entries().len();
    let mut live = || true;
    let bitmap = PackBitmapV1::write(
        bitmap_source(tip),
        &materialized,
        PackBitmapLimits::default(),
        &mut live,
    )
    .expect("writer-bound closed pack materializes a full-DAG bitmap");

    assert_eq!(&bitmap.bytes()[..4], b"BITM");
    assert_eq!(read_u16(bitmap.bytes(), 4), 1);
    assert_eq!(read_u16(bitmap.bytes(), 6), 1, "FULL_DAG is mandatory");
    assert_eq!(
        read_u32(bitmap.bytes(), 8),
        2,
        "header counts commit records, not all pack entries"
    );
    assert_eq!(
        &bitmap.bytes()[12..32],
        materialized.receipt().checksum.as_bytes(),
        "header names the exact writer-produced pack trailer"
    );
    assert_eq!(
        bitmap.receipt().checksum(),
        &sha1_digest(&bitmap.bytes()[..bitmap.bytes().len() - SHA1_BYTES])
    );
    assert_eq!(bitmap.receipt().object_count(), object_count);
    assert_eq!(bitmap.receipt().commit_count(), 2);

    let ewah = ewah_len(object_count);
    for (type_index, object_type) in [
        ObjectType::Commit,
        ObjectType::Tree,
        ObjectType::Blob,
        ObjectType::Tag,
    ]
    .iter()
    .enumerate()
    {
        let expected = materialized
            .plan()
            .entries()
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.object().object_type() == *object_type)
            .fold(0_u64, |bits, (position, _)| bits | (1_u64 << position));
        assert_eq!(
            ewah_literal(
                bitmap.bytes(),
                BITMAP_HEADER_BYTES + type_index * ewah,
                object_count
            ),
            expected,
            "type bitmap preserves writer pack-order positions"
        );
    }

    let entries = BITMAP_HEADER_BYTES + 4 * ewah;
    let commit_positions = materialized
        .plan()
        .entries()
        .iter()
        .enumerate()
        .filter_map(|(position, entry)| {
            (entry.object().object_type() == ObjectType::Commit)
                .then_some((position, entry.object().id()))
        })
        .collect::<Vec<_>>();
    let index_names = source.objects.keys().copied().collect::<Vec<_>>();
    assert!(
        commit_positions
            .iter()
            .any(|(position, commit)| index_names[*position] != *commit),
        "fixture must distinguish pack order from sorted index order"
    );
    for (row, (position, commit)) in commit_positions.iter().enumerate() {
        let offset = entries + row * (6 + ewah);
        assert_eq!(
            read_u32(bitmap.bytes(), offset),
            u32::try_from(
                index_names
                    .binary_search(commit)
                    .expect("index contains commit")
            )
            .expect("fixture index position fits u32"),
            "commit record names its sorted index position"
        );
        assert_eq!(bitmap.bytes()[offset + 4], 0, "no XOR dependency");
        assert_eq!(bitmap.bytes()[offset + 5], 1, "entry is reusable");
        let bits = ewah_literal(bitmap.bytes(), offset + 6, object_count);
        assert_ne!(bits & (1_u64 << position), 0, "a commit reaches itself");
        if commit_positions[row].1 == tip {
            assert_eq!(
                bits,
                (1_u64 << object_count) - 1,
                "tip closure reaches both commits, their tree, and blob"
            );
        }
    }
    assert!(
        commit_positions.iter().any(|(_, id)| *id == root),
        "fixture's parent commit remains non-vacuous"
    );
    for (_, commit) in &commit_positions {
        for entry in materialized.plan().entries() {
            let mut query_live = || true;
            assert_eq!(
                bitmap
                    .reaches(&materialized, commit, &entry.object().id(), &mut query_live)
                    .expect("writer-bound bitmap query accepts its exact pack"),
                Some(exact_reaches(&source, *commit, entry.object().id())),
                "accelerator result equals direct canonical-reference traversal"
            );
        }
    }
    let absent = ObjectId::from(fgit_types::GitOidSha1::from_bytes([0xee; SHA1_BYTES]));
    let mut absent_live = || true;
    assert_eq!(
        bitmap
            .reaches(&materialized, &tip, &absent, &mut absent_live)
            .expect("a missing identity is an ordinary non-answer"),
        None
    );
}

#[test]
fn bitmap_output_order_is_deterministic_and_output_bound_refuses_before_emit() {
    let (source, _, tip) = source_with_two_commits();
    let first_pack = materialized_pack(&source, tip);
    let second_pack = materialized_pack(&source, tip);
    let mut first_live = || true;
    let first = PackBitmapV1::write(
        bitmap_source(tip),
        &first_pack,
        PackBitmapLimits::default(),
        &mut first_live,
    )
    .expect("first writer-produced pack materializes");
    let mut second_live = || true;
    let second = PackBitmapV1::write(
        bitmap_source(tip),
        &second_pack,
        PackBitmapLimits::default(),
        &mut second_live,
    )
    .expect("same canonical plan/order materializes identical bytes");
    assert_eq!(first.bytes(), second.bytes());
    assert_eq!(first.receipt(), second.receipt());

    let limits = PackBitmapLimits {
        max_output_bytes: first.bytes().len() - 1,
        ..PackBitmapLimits::default()
    };
    let mut bounded_live = || true;
    assert!(matches!(
        PackBitmapV1::write(bitmap_source(tip), &first_pack, limits, &mut bounded_live),
        Err(PackBitmapRefusal::OutputBytesExceeded { .. })
    ));
}

#[test]
fn bitmap_refuses_source_coordinate_that_is_not_a_commit() {
    let (source, _, tip) = source_with_two_commits();
    let materialized = materialized_pack(&source, tip);
    let blob = materialized
        .plan()
        .entries()
        .iter()
        .find(|entry| entry.object().object_type() == ObjectType::Blob)
        .expect("fixture includes a blob")
        .object()
        .id();
    let mut live = || true;
    assert!(matches!(
        PackBitmapV1::write(
            bitmap_source(blob),
            &materialized,
            PackBitmapLimits::default(),
            &mut live,
        ),
        Err(PackBitmapRefusal::SourceCommitIsNotCommit { .. })
    ));
}

/// Two divergent branches, a merge and enough distinct blobs for a second
/// literal word. Both branches share the root but only the right has the new tree.
fn branched_source() -> (Source, [ObjectId; 4]) {
    let (mut source, root, left) = source_with_two_commits();
    let mut tree_body = Vec::new();
    let mut references = Vec::new();
    for number in 0..80 {
        let body = format!("leaf {number}\n").into_bytes();
        let id = native(ObjectType::Blob, &body);
        source.objects.insert(
            id,
            Object {
                id,
                kind: ObjectType::Blob,
                body,
                references: Vec::new(),
                recency: 1,
            },
        );
        tree_body.extend_from_slice(format!("100644 leaf-{number:02}\0").as_bytes());
        tree_body.extend_from_slice(id.as_bytes());
        references.push(id);
    }
    let tree = native(ObjectType::Tree, &tree_body);
    source.objects.insert(
        tree,
        Object {
            id: tree,
            kind: ObjectType::Tree,
            body: tree_body,
            references,
            recency: 2,
        },
    );
    let right = commit(tree, &[root], 30, 30);
    let merged = commit(tree, &[left, right.id], 40, 40);
    let commits = [root, left, right.id, merged.id];
    source.objects.insert(right.id, right);
    source.objects.insert(merged.id, merged);
    (source, commits)
}

#[test]
fn branched_bitmap_identifies_each_commits_exact_multiword_closure() {
    let (source, commits) = branched_source();
    let tip = commits[3];
    let pack = materialized_pack(&source, tip);
    let count = pack.plan().entries().len();
    assert!(count > 64);
    let bitmap = PackBitmapV1::write(
        bitmap_source(tip),
        &pack,
        PackBitmapLimits::default(),
        &mut || true,
    )
    .expect("write full-DAG bitmap");
    assert_eq!(read_u32(bitmap.bytes(), 8), 4);
    // Independent BITM V1 fixture: four type maps and four commit records
    // over 87 objects. Header and trailer are excluded so this pins the
    // coordinate spaces without coupling the test to pack compression.
    assert_eq!(
        sha1_digest(&bitmap.bytes()[BITMAP_HEADER_BYTES..bitmap.bytes().len() - SHA1_BYTES]),
        [
            0x64, 0x5e, 0x16, 0xa0, 0x4b, 0x7b, 0x59, 0x65, 0x36, 0xd8, 0xdb, 0x51, 0x8c, 0x0f,
            0xa1, 0x58, 0x65, 0x37, 0x4e, 0x38,
        ]
    );
    for commit in commits {
        for object in source.objects.keys() {
            assert_eq!(
                bitmap
                    .reaches(&pack, &commit, object, &mut || true)
                    .unwrap(),
                Some(exact_reaches(&source, commit, *object)),
                "{commit} -> {object}"
            );
        }
    }
}
