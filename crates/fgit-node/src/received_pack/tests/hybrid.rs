//! Hybrid packs preserve independent native identity and dependency oracles.
use super::*;
use crate::pack_spool::{PackSpool, SpooledPack};
use fgit_pack::{
    CanonicalObjectSource, CanonicalPackObject, PackArtifactSink, PackPlanner, PackWriteProfile,
    PackWriteReceipt, PackWriter,
};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn oid(format: GitHashAlgorithm, body: &[u8]) -> GitOid {
    git_object_id(format, GitObjectKind::Blob, body)
}

fn keys(format: GitHashAlgorithm, bodies: &[&[u8]]) -> Vec<PackOrderKey> {
    bodies
        .iter()
        .map(|body| {
            let id = oid(format, body);
            (
                id,
                PackOrderKey {
                    id,
                    object_type: ObjectType::Blob,
                    recency: 0,
                    path_hash: 0,
                },
            )
        })
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect()
}

fn ids(keys: &[PackOrderKey]) -> Vec<GitOid> {
    keys.iter().map(|key| key.id).collect()
}

fn cache(source: &Fixture) -> ReceivedPackCache {
    let cache = ReceivedPackCache::new(512 * 1024);
    retain(&cache, source);
    assert_eq!(cache.retained_entries(), 1);
    cache
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fgit-hybrid-pack-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn assert_empty(&self) {
        assert_eq!(std::fs::read_dir(&self.0).unwrap().count(), 0);
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

struct NativeSource {
    bodies: BTreeMap<GitOid, Vec<u8>>,
    reads: RefCell<Vec<GitOid>>,
}
impl CanonicalObjectSource for NativeSource {
    fn load(&self, id: &GitOid) -> Result<CanonicalPackObject, PackWriteError> {
        self.reads.borrow_mut().push(*id);
        let body = self
            .bodies
            .get(id)
            .ok_or(PackWriteError::MissingCanonicalObject(*id))?;
        Ok(CanonicalPackObject::new(
            *id,
            ObjectType::Blob,
            body.clone(),
            Vec::new(),
            0,
            0,
        ))
    }
}

fn native_bytes(
    format: GitHashAlgorithm,
    plan: &super::super::PartialReceivedPack<'_>,
    bodies: &[&[u8]],
) -> Result<(Vec<u8>, PackWriteReceipt), PackWriteError> {
    native_bytes_with_profile(
        format,
        plan,
        bodies,
        PackWriteProfile::COMPRESSED_NO_DELTA_V1,
    )
}

fn native_bytes_with_profile(
    format: GitHashAlgorithm,
    plan: &super::super::PartialReceivedPack<'_>,
    bodies: &[&[u8]],
    profile: PackWriteProfile,
) -> Result<(Vec<u8>, PackWriteReceipt), PackWriteError> {
    let source = NativeSource {
        bodies: bodies
            .iter()
            .map(|body| (oid(format, body), body.to_vec()))
            .collect(),
        reads: RefCell::new(Vec::new()),
    };
    let selected = ids(plan.missing_keys());
    let planned = PackPlanner::new(format, profile, plan.native_limits().clone()).plan_selected(
        &source,
        &selected,
        &mut || true,
    )?;
    let result = PackWriter::new(plan.native_limits().clone()).write(&planned, &mut || true)?;
    assert_eq!(
        source
            .reads
            .borrow()
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        selected.into_iter().collect::<BTreeSet<_>>(),
        "only uncovered native objects may be loaded by the residual writer"
    );
    Ok(result)
}

fn spool(root: &Path, bytes: &[u8]) -> SpooledPack {
    let mut sink = PackSpool::new(root);
    let mut temporary = sink.create_temporary().unwrap();
    sink.write_temporary(&mut temporary, bytes).unwrap();
    sink.promote_temporary(&mut temporary).unwrap();
    sink.into_promoted().unwrap()
}

#[test]
fn partial_reuse_keeps_a_closed_delta_chain_and_only_encodes_the_missing_object() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let source = fixture(
            format,
            &[
                Input::Whole(b"base".to_vec()),
                Input::Ofs(0, literal_delta(4, b"child"), b"child".to_vec()),
            ],
        );
        let cache = cache(&source);
        let selected = keys(format, &[b"base", b"child", b"native"]);
        let limits = PackLimits::default();
        let plan = cache
            .try_reuse_partial(&selected, &limits, &[], &mut || true)
            .unwrap()
            .unwrap();
        assert_eq!(ids(plan.missing_keys()), ids(&keys(format, &[b"native"])));
        assert_eq!(plan.received().object_count(), 2);
        assert_eq!(plan.received().ref_delta_count(), 1);
        assert_eq!(plan.received().ofs_delta_count(), 0);
        assert_eq!(plan.received().external_base_count(), 0);
        let (native, written) = native_bytes(format, &plan, &[b"native"]).unwrap();
        let scratch = Scratch::new();
        let (output, receipt) = plan
            .finish(spool(&scratch.0, &native), written, &scratch.0, &mut || {
                true
            })
            .unwrap();
        let output = output.into_bytes().unwrap();
        assert_eq!(receipt.profile(), "received-pack-hybrid-v1");
        assert_eq!(receipt.object_count(), 3);
        assert_eq!(receipt.reused().object_count(), 2);
        assert_eq!(receipt.written().object_count, 1);
        assert_eq!(receipt.total_object_bytes(), 4 + 5 + 6);
        assert_eq!(receipt.output_bytes(), output.len());
        assert_eq!(receipt.sha256(), &sha256_digest(&output));
        selective::assert_objects(&output, format, &[b"base", b"child", b"native"], &[]);
        let base_member = zlib(b"base");
        let delta_member = zlib(&literal_delta(4, b"child"));
        assert!(
            output
                .windows(base_member.len())
                .any(|bytes| bytes == base_member),
            "the old stored DEFLATE member must survive byte-for-byte"
        );
        assert!(
            output
                .windows(delta_member.len())
                .any(|bytes| bytes == delta_member)
        );
        scratch.assert_empty();
    }
}

#[test]
fn relocating_a_real_native_ofs_delta_run_preserves_its_relative_base_distance() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let retained: &[u8] = b"retained independent blob";
        let source = fixture(format, &[Input::Whole(retained.to_vec())]);
        let cache = cache(&source);
        // Either native-ID order has a 48 KiB common prefix and an almost
        // 48 KiB common suffix. The frozen stored profile must therefore
        // choose one economical prefix/suffix delta against the other blob.
        // Its whole entry also crosses the joiner's 64 KiB copy boundary.
        let first: Vec<u8> = (0..96 * 1024)
            .map(|position| (position % 251) as u8)
            .collect();
        let mut second = first.clone();
        second[48 * 1024] ^= 0x80;
        let bodies = [first.as_slice(), second.as_slice()];
        let selected = keys(format, &[retained, bodies[0], bodies[1]]);
        let plan = cache
            .try_reuse_partial(&selected, &PackLimits::default(), &[], &mut || true)
            .unwrap()
            .unwrap();
        assert_eq!(plan.received().object_count(), 1);
        assert_eq!(ids(plan.missing_keys()), ids(&keys(format, &bodies)));
        let native_run_start = plan.received().output_bytes() - format.digest_len();
        let (native, written) =
            native_bytes_with_profile(format, &plan, &bodies, PackWriteProfile::STORED_V1).unwrap();
        assert_eq!(written.object_count, 2);
        assert_eq!(
            written.delta_count, 1,
            "fixture must exercise an actual OFS delta"
        );
        assert!(!written.profile.thin);
        assert!(native.len() > 64 * 1024);
        let parsed = fgit_pack::read_verified_pack(
            &native,
            format,
            plan.native_limits(),
            &mut || true,
            &fgit_pack::NativeChecksumVerifier,
        )
        .unwrap();
        assert_eq!(
            parsed
                .entries()
                .iter()
                .filter(|entry| entry.header.kind == fgit_pack::EntryKind::OfsDelta)
                .count(),
            1
        );
        let scratch = Scratch::new();
        let (output, receipt) = plan
            .finish(spool(&scratch.0, &native), written, &scratch.0, &mut || {
                true
            })
            .unwrap();
        let output = output.into_bytes().unwrap();
        assert_eq!(receipt.object_count(), 3);
        assert_eq!(receipt.reused().object_count(), 1);
        assert_eq!(receipt.written().delta_count, 1);
        assert_eq!(receipt.output_bytes(), output.len());
        assert_eq!(receipt.sha256(), &sha256_digest(&output));
        assert_eq!(
            &output[native_run_start..output.len() - format.digest_len()],
            &native[12..native.len() - format.digest_len()],
            "native entry bytes, including OFS distances, must survive relocation unchanged"
        );
        selective::assert_objects(&output, format, &[retained, bodies[0], bodies[1]], &[]);
        scratch.assert_empty();
    }
}

#[test]
fn warm_overlapping_custody_replays_the_self_contained_hybrid_without_rewriting_its_ofs_run() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // The thin push has an independent entry and a delta whose base is
        // missing. The native writer supplies BOTH the base and the child,
        // so no disjoint cover of the two whole packs exists.
        let mut bodies = [vec![b'x'; 120], vec![b'x'; 120]];
        bodies[1][60] = b'y';
        bodies.sort_by_key(|body| oid(format, body));
        let [base, child] = bodies.each_ref().map(Vec::as_slice);
        let retained = b"independent";
        let source = fixture(
            format,
            &[
                Input::Whole(retained.to_vec()),
                Input::Ref(
                    oid(format, base),
                    literal_delta(base.len(), child),
                    child.to_vec(),
                ),
            ],
        );
        let cache = cache(&source);
        let selected = keys(format, &[retained, base, child]);
        let limits = PackLimits::default();
        let plan = cache
            .try_reuse_partial(&selected, &limits, &[], &mut || true)
            .unwrap()
            .unwrap();
        assert_eq!(plan.received().object_count(), 1);
        assert_eq!(ids(plan.missing_keys()), ids(&keys(format, &[base, child])));
        let (native, written) =
            native_bytes_with_profile(format, &plan, &[base, child], PackWriteProfile::STORED_V1)
                .unwrap();
        assert_eq!(written.delta_count, 1);
        let parsed = read_verified_pack_owned(
            native.clone(),
            format,
            &limits,
            &mut || true,
            &NativeChecksumVerifier,
            DEFAULT_CAPTURE_BYTES,
        )
        .unwrap();
        let objects = plan
            .missing_keys()
            .iter()
            .map(|key| VerifiedReceivedObject {
                id: key.id,
                kind: key.object_type,
                bytes: base.len(),
            });
        // Equal recency and path hash put these two blobs in native ID order.
        let offsets = parsed
            .entries()
            .iter()
            .map(|entry| entry.offset)
            .zip(ids(plan.missing_keys()))
            .collect();
        cache
            .retain_verified(&parsed, objects, &offsets, &limits, &mut || true)
            .unwrap();
        assert_eq!(cache.retained_entries(), 2);
        let scratch = Scratch::new();
        let (output, original) = plan
            .finish(spool(&scratch.0, &native), written, &scratch.0, &mut || {
                true
            })
            .unwrap();
        let expected = output.into_bytes().unwrap();
        selective::assert_objects(&expected, format, &[retained, base, child], &[]);
        scratch.assert_empty();

        let mut calls = 0;
        let mut replay = cache
            .try_reuse(&selected, &limits, true, &mut || {
                calls += 1;
                true
            })
            .unwrap()
            .unwrap();
        let receipt = replay.receipt();
        assert_eq!(receipt.profile(), "received-pack-mixed-v1");
        assert_eq!(receipt.source_pack_count(), 2);
        assert_eq!(receipt.ofs_delta_count(), 1);
        assert_eq!(receipt.ref_delta_count(), 0);
        assert_eq!(receipt.maximum_delta_depth(), 1);
        assert_eq!(receipt.external_base_count(), 0);
        assert_eq!(receipt.total_object_bytes(), original.total_object_bytes());
        assert_eq!(receipt.output_bytes(), expected.len());
        assert_eq!(receipt.checksum(), original.checksum());
        assert_eq!(receipt.sha256(), original.sha256());
        let copy = replay.fresh_reader(&mut || true).unwrap().unwrap();
        let mut actual = Vec::new();
        while let Some(chunk) = replay.next_chunk(1).unwrap() {
            actual.extend(chunk);
        }
        assert_eq!(actual, expected);
        assert_eq!(copy.into_bytes().unwrap(), expected);
        drop(replay);
        for stop in 1..=calls {
            let mut at = 0;
            assert!(
                matches!(
                    cache.try_reuse(&selected, &limits, true, &mut || {
                        at += 1;
                        at < stop
                    }),
                    Err(PackWriteError::Pack(PackError::DeadlineExceeded))
                ),
                "checkpoint {stop}"
            );
            let state = cache.state.lock().unwrap();
            assert!(
                state
                    .entries
                    .iter()
                    .all(|entry| Arc::strong_count(entry) == 1)
            );
        }
        let converted = cache
            .try_reuse(&selected, &limits, false, &mut || true)
            .unwrap()
            .unwrap();
        assert_eq!(converted.receipt().ofs_delta_count(), 0);
        assert_eq!(converted.receipt().ref_delta_count(), 1);
        let converted = converted.into_bytes().unwrap();
        assert_ne!(converted, expected);
        selective::assert_objects(&converted, format, &[retained, base, child], &[]);
        // Ordinary selective output breaks equal-depth ties by FIFO source.
        // With the thin source first, its forward REF wins over the native OFS.
        let thin_first = fixture(
            format,
            &[
                Input::Whole(retained.to_vec()),
                Input::Ref(
                    oid(format, base),
                    literal_delta(base.len(), child),
                    child.to_vec(),
                ),
                Input::Whole(base.to_vec()),
            ],
        );
        assert_eq!(converted, thin_first.raw);
        // With native custody first, keep both native compressed members,
        // reframe the OFS as a REF, then append the independent thin entry.
        let second = &parsed.entries()[1];
        let start = usize::try_from(second.offset).unwrap();
        let (_, header) =
            fgit_pack::decode_entry_header(&native[start..], &limits, &mut || true).unwrap();
        let Some(ParsedDeltaBase::Ofs { consumed, .. }) = &second.delta_base else {
            panic!("expected an OFS delta in the native suffix");
        };
        let mut native_ref = native[..start + header].to_vec();
        native_ref[8..12].copy_from_slice(&3u32.to_be_bytes());
        native_ref[start] += 0x10; // type 6 -> 7, preserving every size bit
        native_ref.extend_from_slice(oid(format, base).as_bytes());
        native_ref.extend_from_slice(
            &native[start + header + *consumed..native.len() - format.digest_len()],
        );
        let independent_end = usize::try_from(source.pack.entries()[1].offset).unwrap();
        native_ref.extend_from_slice(&source.raw[12..independent_end]);
        match format {
            GitHashAlgorithm::Sha1 => native_ref.extend(sha1_digest(&native_ref)),
            GitHashAlgorithm::Sha256 => native_ref.extend(sha256_digest(&native_ref)),
        }
        assert_ne!(native_ref, converted);
        let exact = PackLimits {
            max_entries: original.object_count(),
            max_total_expanded_bytes: original.total_object_bytes(),
            max_input_bytes: expected.len(),
            max_object_bytes: base.len(),
            max_delta_depth: 1,
            max_delta_fanout: 1,
            ..limits.clone()
        };
        let bounded = cache
            .try_reuse(&selected, &exact, true, &mut || true)
            .unwrap()
            .unwrap();
        assert_eq!(bounded.into_bytes().unwrap(), expected);
        // A fresh process can restore the suffix in an earlier disk slot
        // than the original thin pack. Neither slot order carries authority.
        for native_first in [true, false] {
            let cold = ReceivedPackCache::new(cache.max_bytes());
            if !native_first {
                retain(&cold, &source);
            }
            let metadata = cache.state.lock().unwrap().entries[1].objects.clone();
            cold.retain_verified(
                &parsed,
                metadata.into_iter(),
                &offsets,
                &limits,
                &mut || true,
            )
            .unwrap();
            if native_first {
                assert!(
                    cold.try_reuse(&selected, &limits, true, &mut || true)
                        .unwrap()
                        .is_none()
                );
                retain(&cold, &source);
            }
            assert!(cold.state.lock().unwrap().last_hybrid.is_none());
            let mixed = cold
                .try_reuse(&selected, &exact, true, &mut || true)
                .unwrap()
                .unwrap();
            assert_eq!(mixed.receipt().profile(), "received-pack-mixed-v1");
            assert_eq!(mixed.into_bytes().unwrap(), expected);
            let plain = cold
                .try_reuse(&selected, &limits, false, &mut || true)
                .unwrap()
                .unwrap();
            assert_eq!(plain.receipt().ofs_delta_count(), 0);
            assert_eq!(plain.receipt().ref_delta_count(), 1);
            let plain = plain.into_bytes().unwrap();
            assert_eq!(
                &plain,
                if native_first {
                    &native_ref
                } else {
                    &converted
                }
            );
            selective::assert_objects(&plain, format, &[retained, base, child], &[]);
            let mut small = exact.clone();
            small.max_input_bytes -= 1;
            assert!(
                cold.try_reuse(&selected, &small, true, &mut || true)
                    .unwrap()
                    .is_none()
            );
            {
                let mut state = cold.state.lock().unwrap();
                let entry = Arc::get_mut(&mut state.entries[usize::from(!native_first)]).unwrap();
                entry.binding[0] ^= 1;
            }
            assert!(
                cold.try_reuse(&selected, &limits, true, &mut || true)
                    .unwrap()
                    .is_none()
            );
        }
        for case in 0..5 {
            let mut smaller = limits.clone();
            match case {
                0 => smaller.max_input_bytes = expected.len() - 1,
                1 => smaller.max_total_expanded_bytes = original.total_object_bytes() - 1,
                2 => smaller.max_object_bytes = base.len() - 1,
                3 => smaller.max_delta_fanout = 0,
                _ => smaller.max_delta_depth = 0,
            }
            assert!(
                cache
                    .try_reuse(&selected, &smaller, true, &mut || true)
                    .unwrap()
                    .is_none()
            );
        }
        let changed = keys(format, &[retained, base, b"unavailable"]);
        assert!(
            cache
                .try_reuse(&changed, &limits, true, &mut || true)
                .unwrap()
                .is_none()
        );
        let mut wrong_kind = selected.clone();
        wrong_kind
            .iter_mut()
            .find(|key| key.id == oid(format, child))
            .unwrap()
            .object_type = ObjectType::Tree;
        assert!(
            cache
                .try_reuse(&wrong_kind, &limits, true, &mut || true)
                .unwrap()
                .is_none()
        );
        // An invalid layout hint must lose only the replay opportunity.
        let change_digest = || {
            let mut state = cache.state.lock().unwrap();
            state.last_hybrid.as_mut().unwrap().sha256[0] ^= 1;
        };
        change_digest();
        let fallback = cache
            .try_reuse(&selected, &limits, true, &mut || true)
            .unwrap()
            .unwrap();
        assert_eq!(fallback.receipt().profile(), "received-pack-select-v1");
        assert_eq!(fallback.into_bytes().unwrap(), converted);
        change_digest();
        // Corrupting even the omitted overlapping entry invalidates that source.
        {
            let mut state = cache.state.lock().unwrap();
            let thin = Arc::get_mut(&mut state.entries[0]).unwrap();
            let omitted = thin
                .objects
                .iter_mut()
                .find(|object| object.id == oid(format, child))
                .unwrap();
            omitted.bytes += 1;
        }
        assert!(
            cache
                .try_reuse(&selected, &limits, true, &mut || true)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn an_unavailable_selected_parent_moves_its_delta_to_native_even_with_a_redundant_have() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let base = oid(format, b"base");
        let source = fixture(
            format,
            &[
                Input::Ref(base, literal_delta(4, b"child"), b"child".to_vec()),
                Input::Whole(b"independent".to_vec()),
            ],
        );
        let cache = cache(&source);
        let selected = keys(format, &[b"base", b"child", b"independent", b"native"]);
        for held in [Vec::new(), vec![(base, ObjectType::Blob)]] {
            let plan = cache
                .try_reuse_partial(&selected, &PackLimits::default(), &held, &mut || true)
                .unwrap()
                .unwrap();
            assert_eq!(
                ids(plan.missing_keys()),
                ids(&keys(format, &[b"base", b"child", b"native"]))
            );
            assert_eq!(plan.received().object_count(), 1);
            assert_eq!(plan.received().external_base_count(), 0);
            let (native, written) =
                native_bytes(format, &plan, &[b"base", b"child", b"native"]).unwrap();
            let scratch = Scratch::new();
            let (output, _) = plan
                .finish(spool(&scratch.0, &native), written, &scratch.0, &mut || {
                    true
                })
                .unwrap();
            selective::assert_objects(
                &output.into_bytes().unwrap(),
                format,
                &[b"base", b"child", b"independent", b"native"],
                &[],
            );
            scratch.assert_empty();
        }
    }
}

#[test]
fn thin_hybrid_requires_current_typed_proof_for_each_unselected_external_base() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let base = oid(format, b"base");
        let source = fixture(
            format,
            &[
                Input::Ref(base, literal_delta(4, b"child"), b"child".to_vec()),
                Input::Whole(b"independent".to_vec()),
            ],
        );
        let cache = cache(&source);
        let selected = keys(format, &[b"child", b"independent", b"native"]);
        for held in [Vec::new(), vec![(base, ObjectType::Tree)]] {
            let plan = cache
                .try_reuse_partial(&selected, &PackLimits::default(), &held, &mut || true)
                .unwrap()
                .unwrap();
            assert_eq!(
                ids(plan.missing_keys()),
                ids(&keys(format, &[b"child", b"native"]))
            );
            assert_eq!(plan.received().object_count(), 1);
            assert_eq!(plan.received().external_base_count(), 0);
        }
        let plan = cache
            .try_reuse_partial(
                &selected,
                &PackLimits::default(),
                &[(base, ObjectType::Blob)],
                &mut || true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(ids(plan.missing_keys()), ids(&keys(format, &[b"native"])));
        assert_eq!(plan.received().external_base_count(), 1);
        let (native, written) = native_bytes(format, &plan, &[b"native"]).unwrap();
        let scratch = Scratch::new();
        let (output, receipt) = plan
            .finish(spool(&scratch.0, &native), written, &scratch.0, &mut || {
                true
            })
            .unwrap();
        assert_eq!(receipt.profile(), "received-pack-hybrid-thin-v1");
        assert!(!receipt.written().profile.thin);
        selective::assert_objects(
            &output.into_bytes().unwrap(),
            format,
            &[b"child", b"independent", b"native"],
            &[b"base"],
        );
        scratch.assert_empty();
    }
}

#[test]
fn complete_hits_total_misses_and_invalid_selections_do_not_create_hybrid_plans() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let source = fixture(format, &[Input::Whole(b"cached".to_vec())]);
        let cache = cache(&source);
        let valid = keys(format, &[b"cached", b"native"]);
        let mut reversed = valid.clone();
        reversed.reverse();
        let repeated = vec![valid[0], valid[0]];
        let other = if format == GitHashAlgorithm::Sha1 {
            GitHashAlgorithm::Sha256
        } else {
            GitHashAlgorithm::Sha1
        };
        for selected in [
            Vec::new(),
            source.keys.clone(),
            keys(format, &[b"native"]),
            reversed,
            repeated,
            keys(other, &[b"cached", b"native"]),
        ] {
            assert!(
                cache
                    .try_reuse_partial(&selected, &PackLimits::default(), &[], &mut || true)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            cache
                .try_reuse_partial(&valid, &PackLimits::default(), &[], &mut || true)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn cached_and_native_entries_share_one_expanded_byte_and_object_count_budget() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let source = fixture(format, &[Input::Whole(b"cached".to_vec())]);
        let cache = cache(&source);
        let selected = keys(format, &[b"cached", b"native"]);
        let limits = PackLimits {
            max_entries: 2,
            max_total_expanded_bytes: 12,
            ..PackLimits::default()
        };
        let plan = cache
            .try_reuse_partial(&selected, &limits, &[], &mut || true)
            .unwrap()
            .unwrap();
        assert_eq!(plan.native_limits().max_entries, 1);
        assert_eq!(plan.native_limits().max_total_expanded_bytes, 6);
        assert!(native_bytes(format, &plan, &[b"native"]).is_ok());
        let short = PackLimits {
            max_total_expanded_bytes: 11,
            ..limits.clone()
        };
        let plan = cache
            .try_reuse_partial(&selected, &short, &[], &mut || true)
            .unwrap()
            .unwrap();
        assert!(native_bytes(format, &plan, &[b"native"]).is_err());
        let short = PackLimits {
            max_entries: 1,
            ..limits
        };
        assert!(
            cache
                .try_reuse_partial(&selected, &short, &[], &mut || true)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn corrupt_or_truncated_native_spool_never_becomes_a_completed_hybrid_artifact() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let source = fixture(format, &[Input::Whole(b"cached".to_vec())]);
        let cache = cache(&source);
        let selected = keys(format, &[b"cached", b"native"]);
        for fault in 0..3 {
            let plan = cache
                .try_reuse_partial(&selected, &PackLimits::default(), &[], &mut || true)
                .unwrap()
                .unwrap();
            let (mut native, written) = native_bytes(format, &plan, &[b"native"]).unwrap();
            match fault {
                0 => native[12] ^= 1,
                1 => {
                    native.pop();
                }
                _ => native[11] = 2,
            }
            let scratch = Scratch::new();
            assert!(
                plan.finish(spool(&scratch.0, &native), written, &scratch.0, &mut || {
                    true
                },)
                    .is_err()
            );
            scratch.assert_empty();
            assert_eq!(cache.retained_entries(), 1);
        }
    }
}

#[test]
fn cancellation_drops_partial_selection_pins_and_never_promotes_a_partial_join() {
    let format = GitHashAlgorithm::Sha256;
    let source = fixture(format, &[Input::Whole(b"cached".to_vec())]);
    let cache = cache(&source);
    let selected = keys(format, &[b"cached", b"native"]);
    let mut checkpoints = 0;
    drop(
        cache
            .try_reuse_partial(&selected, &PackLimits::default(), &[], &mut || {
                checkpoints += 1;
                true
            })
            .unwrap()
            .unwrap(),
    );
    for stop in 1..=checkpoints {
        let mut at = 0;
        assert!(matches!(
            cache.try_reuse_partial(&selected, &PackLimits::default(), &[], &mut || {
                at += 1;
                at < stop
            }),
            Err(PackWriteError::Pack(PackError::DeadlineExceeded))
        ));
        let state = cache.state.lock().unwrap();
        assert_eq!(state.reservations, 0);
        assert_eq!(state.reserved_bytes, 0);
        assert!(
            state
                .entries
                .iter()
                .all(|entry| Arc::strong_count(entry) == 1)
        );
    }
    let plan = cache
        .try_reuse_partial(&selected, &PackLimits::default(), &[], &mut || true)
        .unwrap()
        .unwrap();
    let (native, written) = native_bytes(format, &plan, &[b"native"]).unwrap();
    let scratch = Scratch::new();
    assert!(matches!(
        plan.finish(spool(&scratch.0, &native), written, &scratch.0, &mut || {
            false
        },),
        Err(PackWriteError::Pack(PackError::DeadlineExceeded))
    ));
    scratch.assert_empty();
    assert!(
        cache
            .try_reuse_partial(&selected, &PackLimits::default(), &[], &mut || true)
            .unwrap()
            .is_some()
    );
}
