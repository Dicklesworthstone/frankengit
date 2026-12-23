//! A complete cold-restoration owner uses recent results while preserving the
//! canonical body, current scope, native dependency and activation boundaries.

use super::*;

// The production writer's entry-header helper is private. Construct the two
// fixture entry kinds independently; the native pack reader verifies them.
fn append_entry_header(type_code: u8, mut size: usize, output: &mut Vec<u8>) {
    assert!(matches!(type_code, 3 | 6 | 7));
    output.push((type_code << 4) | u8::try_from(size & 0x0f).unwrap());
    size >>= 4;
    while size != 0 {
        *output.last_mut().unwrap() |= 0x80;
        output.push(u8::try_from(size & 0x7f).unwrap());
        size >>= 7;
    }
}

fn varint(mut value: usize, output: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap();
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn append_delta(length: usize, byte: u8) -> Vec<u8> {
    let mut program = Vec::new();
    varint(length, &mut program);
    varint(length + 1, &mut program);
    program.extend([
        0xb0,
        u8::try_from(length & 0xff).unwrap(),
        u8::try_from(length >> 8).unwrap(),
        1,
        byte,
    ]);
    program
}

fn ofs_distance(mut distance: usize) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(distance & 0x7f).unwrap()];
    while {
        distance >>= 7;
        distance != 0
    } {
        distance -= 1;
        bytes.push(0x80 | u8::try_from(distance & 0x7f).unwrap());
    }
    bytes.reverse();
    bytes
}

struct History {
    raw: Vec<u8>,
    pack: QuarantinedPack,
    hints: Vec<VerifiedReceivedObject>,
    authorized: BTreeSet<GitOid>,
    limits: PackLimits,
    depth: usize,
}

#[test]
fn cold_restore_accounts_for_completed_canonical_reads_before_later_delta_work_runs_out() {
    use crate::{
        CeiledFabricSource, FabricReadCeiling, GitDaemonSessionDeadline, GitDaemonSessionTimeout,
        GitDaemonSessionWorkScaling, VerifiedFabricPackSource,
    };
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node) = node_for(format);
        let history = retained_history(&node);
        let total: usize = history.hints.iter().map(|hint| hint.bytes).sum();
        for (limit, complete) in [(16 * 1024, false), (history.limits.max_delta_work, true)] {
            let mut limits = history.limits.clone();
            limits.max_delta_work = limit;
            let validator = ProductionQuarantineValidator::new(
                &node,
                selected_closure(history.authorized.clone()),
                limits,
                ParseLimits::default(),
            )
            .for_received_pack_restoration();
            let session = GitDaemonSessionDeadline::new(
                GitDaemonSessionTimeout::DEFAULT,
                GitDaemonSessionWorkScaling::DEFAULT,
            );
            let context = node.upload_request_context(&session);
            let exhausted = std::cell::Cell::new(None);
            let source = VerifiedFabricPackSource {
                fabric: &node.fabric,
                object_format: format,
                maximum_object_bytes: history.limits.max_object_bytes,
                database_context: context.authority(),
                database_exhaustion: &exhausted,
                session_is_live: None,
            };
            let ceiling =
                FabricReadCeiling::for_upload(&node, context.authority(), &session).unwrap();
            let reads = CeiledFabricSource {
                inner: &source,
                ceiling: Some(&ceiling),
            };
            let result = validator.restore_received_pack_bounded(
                &history.pack,
                &history.hints,
                &history.authorized,
                &mut ResolutionBudget::new(),
                &mut || true,
                crate::quarantine_validator::Restoration::Received(Some(&reads)),
            );
            let credited = session.shared.verified_fabric_bytes.load(Ordering::Relaxed);
            if complete {
                assert!(result.unwrap().is_some());
                assert_eq!(credited, total as u64);
            } else {
                assert!(matches!(result, Err(RefusalCode::ResourceBudgetExceeded)));
                assert!(
                    credited >= 2048 && credited < total as u64,
                    "verified bytes {credited}"
                );
            }
            assert_eq!(node.received_pack_cache().retained_entries(), 0);
        }
        node.shutdown().unwrap();
    }
}

fn retained_history(node: &OneNode) -> History {
    retained_history_in_order(node, false, false)
}

fn retained_history_in_order(node: &OneNode, use_ref_deltas: bool, reverse: bool) -> History {
    assert!(
        !reverse || use_ref_deltas,
        "OFS bases precede their children"
    );
    let depth = 24;
    let mut body = vec![b'h'; 2048];
    let mut bodies = Vec::new();
    let mut hints = Vec::new();
    for index in 0..=depth {
        if index != 0 {
            body.push(u8::try_from(index).unwrap());
        }
        let placed = node.put_git_object(ObjectType::Blob, body.clone()).unwrap();
        hints.push(VerifiedReceivedObject {
            id: placed.identity(),
            kind: ObjectType::Blob,
            bytes: body.len(),
        });
        bodies.push(body.clone());
    }
    let mut order: Vec<_> = (0..=depth).collect();
    if reverse {
        order.reverse();
    }
    let mut raw = b"PACK".to_vec();
    raw.extend(2_u32.to_be_bytes());
    raw.extend(u32::try_from(depth + 1).unwrap().to_be_bytes());
    let mut previous_offset = 0;
    for index in order {
        let offset = raw.len();
        if index == 0 {
            append_entry_header(3, bodies[0].len(), &mut raw);
            raw.extend(zlib_stored(&bodies[0]));
        } else {
            let delta = append_delta(bodies[index - 1].len(), u8::try_from(index).unwrap());
            append_entry_header(if use_ref_deltas { 7 } else { 6 }, delta.len(), &mut raw);
            if use_ref_deltas {
                raw.extend(hints[index - 1].id.as_bytes());
            } else {
                raw.extend(ofs_distance(offset - previous_offset));
            }
            raw.extend(zlib_stored(&delta));
        }
        previous_offset = offset;
    }
    match node.object_format {
        GitHashAlgorithm::Sha1 => raw.extend(fgit_crypto::sha1_digest(&raw)),
        GitHashAlgorithm::Sha256 => raw.extend(fgit_crypto::sha256_digest(&raw)),
    }
    hints.sort_by_key(|hint| hint.id);
    let expanded: usize = hints.iter().map(|hint| hint.bytes).sum();
    let limits = PackLimits {
        max_entries: u32::try_from(hints.len()).unwrap(),
        max_object_bytes: body.len(),
        max_delta_depth: depth,
        max_cached_bytes: 2 * body.len(),
        max_total_expanded_bytes: expanded,
        max_delta_work: expanded * 4 + raw.len() * 2 + hints.len(),
        ..PackLimits::default()
    };
    let pack = read_verified_pack_owned(
        raw.clone(),
        node.object_format,
        &limits,
        &mut || true,
        &NativeChecksumVerifier,
        node.received_pack_cache().capture_limit(),
    )
    .unwrap();
    let authorized = hints.iter().map(|hint| hint.id).collect();
    History {
        raw,
        pack,
        hints,
        authorized,
        limits,
        depth,
    }
}

#[test]
fn cold_history_recovers_within_the_original_envelope_and_keeps_all_integrity_gates() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for (use_ref_deltas, reverse) in [(false, false), (true, false), (true, true)] {
            let (_scratch, node) = node_for(format);
            let history = retained_history_in_order(&node, use_ref_deltas, reverse);
            let validator = || {
                ProductionQuarantineValidator::new(
                    &node,
                    selected_closure(history.authorized.clone()),
                    history.limits.clone(),
                    ParseLimits {
                        max_object_bytes: history.limits.max_object_bytes,
                        tree_reference_bytes: format.digest_len(),
                        ..ParseLimits::default()
                    },
                )
                .with_resident_budgets(0, history.limits.max_cached_bytes)
            };
            let restore = |validator: &ProductionQuarantineValidator<'_>,
                           authorized: &BTreeSet<GitOid>| {
                validator.restore_received_pack(
                    &history.pack,
                    &history.hints,
                    authorized,
                    &mut ResolutionBudget::new(),
                    &mut || true,
                )
            };

            assert!(matches!(
                restore(&validator(), &history.authorized),
                Err(RefusalCode::ResourceBudgetExceeded)
            ));
            let recent = validator().for_received_pack_restoration();
            drop(restore(&recent, &history.authorized).unwrap().unwrap());
            assert_eq!(node.received_pack_cache().retained_entries(), 0);

            // Previously canonical metadata cannot widen the current upload.
            let mut restricted = history.authorized.clone();
            restricted.remove(&history.hints[0].id);
            assert!(restore(&recent, &restricted).unwrap().is_none());

            // Retention shortcuts must not hide the actual native chain depth.
            let mut shallower = validator().for_received_pack_restoration();
            shallower.pack_limits.max_delta_depth = history.depth - 1;
            assert!(restore(&shallower, &history.authorized).unwrap().is_none());

            // Native identity discovery does not bypass the parser's independent
            // object bound, including its no-copy blob path.
            let mut smaller = validator().for_received_pack_restoration();
            smaller.parse_limits.max_object_bytes = history.limits.max_object_bytes - 1;
            assert!(restore(&smaller, &history.authorized).unwrap().is_none());

            // The expanded body is still reread and checked against its original
            // commitment even though the full history's compressed bytes survive.
            let path = stored_path(&node, history.hints[0].id);
            let original = fs::read(&path).unwrap();
            let mut corrupt = original.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            fs::write(&path, &corrupt).unwrap();
            assert!(restore(&recent, &history.authorized).unwrap().is_none());
            assert_eq!(fs::read(&path).unwrap(), corrupt);
            assert_eq!(node.received_pack_cache().retained_entries(), 0);
            fs::write(&path, original).unwrap();

            let pending = restore(&recent, &history.authorized).unwrap().unwrap();
            assert_eq!(node.received_pack_cache().retained_entries(), 0);
            pending.commit();
            let keys: Vec<_> = history.hints.iter().copied().map(key).collect();
            let reused = node
                .received_pack_cache()
                .try_reuse(&keys, &history.limits, true, &mut || true)
                .unwrap()
                .unwrap();
            assert_eq!(reused.receipt().maximum_delta_depth(), history.depth);
            assert_eq!(reused.into_bytes().unwrap(), history.raw);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn mixed_quarantine_discovery_preserves_the_native_consumer_order() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node) = node_for(format);
        let mut bodies = vec![vec![b'h'; 32]];
        for step in 1..=3_u8 {
            let mut body = bodies.last().unwrap().clone();
            body.push(step);
            bodies.push(body);
        }
        let ids: Vec<_> = bodies
            .iter()
            .map(|body| {
                node.put_git_object(ObjectType::Blob, body.clone())
                    .unwrap()
                    .identity()
            })
            .collect();
        let mut raw = b"PACK".to_vec();
        raw.extend(2_u32.to_be_bytes());
        raw.extend(4_u32.to_be_bytes());
        let mut offsets = [0_usize; 4];
        // Physical order P=REF(B), B=REF(root), C=OFS(P), root. When B
        // becomes known, C can be returned before P's own outer visit.
        for index in [2, 1, 3, 0] {
            offsets[index] = raw.len();
            if index == 0 {
                append_entry_header(3, bodies[index].len(), &mut raw);
                raw.extend(zlib_stored(&bodies[index]));
            } else {
                let delta = append_delta(bodies[index - 1].len(), u8::try_from(index).unwrap());
                if index == 3 {
                    append_entry_header(6, delta.len(), &mut raw);
                    raw.extend(ofs_distance(offsets[index] - offsets[index - 1]));
                } else {
                    append_entry_header(7, delta.len(), &mut raw);
                    raw.extend(ids[index - 1].as_bytes());
                }
                raw.extend(zlib_stored(&delta));
            }
        }
        match format {
            GitHashAlgorithm::Sha1 => raw.extend(fgit_crypto::sha1_digest(&raw)),
            GitHashAlgorithm::Sha256 => raw.extend(fgit_crypto::sha256_digest(&raw)),
        }
        let limits = PackLimits {
            max_entries: 4,
            max_object_bytes: bodies[3].len(),
            max_delta_depth: 3,
            max_cached_bytes: 2 * bodies[3].len(),
            max_total_expanded_bytes: bodies.iter().map(Vec::len).sum(),
            ..PackLimits::default()
        };
        let pack = read_verified_pack_owned(
            raw,
            format,
            &limits,
            &mut || true,
            &NativeChecksumVerifier,
            node.received_pack_cache().capture_limit(),
        )
        .unwrap();
        let validator = ProductionQuarantineValidator::new(
            &node,
            selected_closure(ids.iter().copied().collect()),
            limits.clone(),
            ParseLimits::default(),
        )
        .with_resident_budgets(0, limits.max_cached_bytes)
        .for_received_pack_restoration();
        let bases = ExternalBases {
            bases: BTreeMap::new(),
            read_bytes: 0,
        };
        let mut seen = Vec::new();
        let (verified, by_offset) = validator
            .visit_resolved_pack(
                &pack,
                &bases,
                &mut ResolutionBudget::new(),
                true,
                &mut || true,
                &map_pack_error,
                |screened, kind, body, parsed, _, _| {
                    let id = screened.as_oid();
                    assert_eq!(kind, ObjectType::Blob);
                    assert!(parsed.is_none());
                    assert_eq!(node.read_git_object(id).unwrap().payload(), body);
                    seen.push(id);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(seen, vec![ids[0], ids[1], ids[3], ids[2]]);
        assert_eq!(verified.len(), ids.len());
        for (offset, id) in offsets.into_iter().zip(ids) {
            assert_eq!(by_offset.get(&u64::try_from(offset).unwrap()), Some(&id));
        }
        assert_eq!(node.received_pack_cache().retained_entries(), 0);
        node.shutdown().unwrap();
    }
}
