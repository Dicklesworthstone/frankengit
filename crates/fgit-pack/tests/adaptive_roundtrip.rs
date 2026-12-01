#![forbid(unsafe_code)]

//! Adaptive compression must reach the pack bytes and preserve real Git
//! identities through both whole-object and delta reconstruction paths.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use fgit_git_object::ObjectType;
use fgit_pack::{
    CanonicalObjectSource, CanonicalPackObject, NativeChecksumVerifier, ObjectFormat, ObjectId,
    PackLimits, PackPlanner, PackWriteError, PackWriteProfile, PackWriter, ScalarResolver,
    read_verified_pack,
};

struct Source {
    objects: BTreeMap<ObjectId, CanonicalPackObject>,
}

impl CanonicalObjectSource for Source {
    fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
        Ok(self
            .objects
            .get(id)
            .expect("selected corpus object")
            .clone())
    }
}

fn source(format: ObjectFormat) -> Source {
    let mut text = String::new();
    for index in 0..2_048 {
        writeln!(
            text,
            "pub fn decode_{index:04}(input: &[u8]) -> bool {{ input.starts_with(b\"version 2\") && input.ends_with(b\"\\n\") }}"
        )
        .unwrap();
    }
    let base = text.into_bytes();
    assert!(
        base.len() > 3 * 32_768,
        "the corpus must span DEFLATE blocks"
    );
    let mut bodies = Vec::new();
    for version in 0..4_usize {
        let mut body = base.clone();
        if version != 0 {
            for change in 0..8 {
                let position = (version * 977 + change * 16_381) % body.len();
                body[position] = b'A' + u8::try_from(version).unwrap();
            }
        }
        bodies.push(body);
    }
    bodies.push(Vec::new());
    bodies.push(b"short independent Git blob\n".to_vec());
    Source {
        objects: bodies
            .into_iter()
            .enumerate()
            .map(|(index, body)| {
                let id = fgit_crypto::git_object_id(format, ObjectType::Blob, &body);
                (
                    id,
                    CanonicalPackObject::new(
                        id,
                        ObjectType::Blob,
                        body,
                        Vec::new(),
                        index as u64,
                        // Related versions belong to one deterministic delta
                        // candidate group, independent of object-map order.
                        0x6164_6170_7469_7665,
                    ),
                )
            })
            .collect(),
    }
}

/// For a verified whole-object entry, skip the pack object's size header and
/// the RFC 1950 header to inspect its first RFC 1951 block. This assertion
/// catches accidentally routing an adaptive pack profile to the fixed codec.
fn first_full_block_type(pack: &[u8], offset: u64) -> u8 {
    let mut cursor = usize::try_from(offset).unwrap();
    loop {
        let byte = pack[cursor];
        cursor += 1;
        if byte & 0x80 == 0 {
            break;
        }
    }
    (pack[cursor + 2] >> 1) & 3
}

#[test]
fn adaptive_packs_preserve_sha1_and_sha256_objects_with_and_without_deltas() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let source = source(format);
        let ids = source.objects.keys().rev().copied().collect::<Vec<_>>();
        for (profile, expect_deltas) in [
            (PackWriteProfile::ADAPTIVE_V1, true),
            (PackWriteProfile::ADAPTIVE_NO_DELTA_V1, false),
        ] {
            let limits = PackLimits::default();
            let planner = PackPlanner::new(format, profile, limits.clone());
            let plan = planner.plan_selected(&source, &ids, &mut || true).unwrap();
            let writer = PackWriter::new(limits.clone());
            let (bytes, receipt) = writer.write(&plan, &mut || true).unwrap();
            let (repeated, repeated_receipt) = writer.write(&plan, &mut || true).unwrap();
            assert_eq!(bytes, repeated, "{format:?}, {}", profile.id);
            assert_eq!(receipt, repeated_receipt);
            assert_eq!(receipt.delta_count > 0, expect_deltas, "{}", profile.id);
            assert_eq!(
                plan.entries().iter().any(|entry| entry.delta().is_some()),
                expect_deltas,
                "{}",
                profile.id,
            );

            let pack = read_verified_pack(
                &bytes,
                format,
                &limits,
                &mut || true,
                &NativeChecksumVerifier,
            )
            .unwrap();
            assert_eq!(pack.entries().len(), source.objects.len());
            assert!(
                pack.entries()
                    .iter()
                    .zip(plan.entries())
                    .any(|(entry, planned)| {
                        entry.delta_base.is_none()
                            && planned.object().body().len() > 32_768
                            && first_full_block_type(&bytes, entry.offset) == 2
                    }),
                "{} must actually emit a dynamic Huffman block",
                profile.id,
            );
            let id_at_offset = pack
                .entries()
                .iter()
                .zip(plan.entries())
                .map(|(entry, planned)| (entry.offset, planned.object().id()))
                .collect::<BTreeMap<_, _>>();
            let objects = pack
                .into_scalar_objects(|offset| id_at_offset.get(&offset).copied())
                .unwrap();
            let resolver = ScalarResolver::new(&objects, &(), &limits, &mut || true).unwrap();
            let mut reconstructed_ids = BTreeSet::new();
            for (offset, expected_id) in id_at_offset {
                let body = resolver.resolve_offset(offset, &mut || true).unwrap();
                let recomputed = fgit_crypto::git_object_id(format, ObjectType::Blob, &body);
                assert_eq!(recomputed, expected_id, "{format:?}, {}", profile.id);
                assert_eq!(body.as_slice(), source.objects[&expected_id].body());
                assert!(reconstructed_ids.insert(recomputed));
            }
            assert_eq!(reconstructed_ids, source.objects.keys().copied().collect());
        }
    }
}
