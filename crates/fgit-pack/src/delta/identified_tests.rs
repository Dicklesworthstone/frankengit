//! Native wire fixtures exercise discovery through the real pack reader. Work
//! counters compare one persistent resolver against the previous pass-rebuild
//! algorithm; the scalar resolver supplies the independent native answer.

use super::*;
use crate::{NativeChecksumVerifier, ObjectFormat, read_verified_pack};
use fgit_crypto::git_object_id;
use std::collections::{BTreeMap, BTreeSet};

struct History {
    format: ObjectFormat,
    objects: Vec<PackObject>,
    expected: Vec<(ObjectId, Vec<u8>)>,
    limits: PackLimits,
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

fn append_program(length: usize, byte: u8) -> Vec<u8> {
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

fn entry_header(kind: u8, mut length: usize, output: &mut Vec<u8>) {
    output.push((kind << 4) | u8::try_from(length & 0x0f).unwrap());
    length >>= 4;
    while length != 0 {
        *output.last_mut().unwrap() |= 0x80;
        output.push(u8::try_from(length & 0x7f).unwrap());
        length >>= 7;
    }
}

fn zlib_stored(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap();
    let mut output = vec![0x78, 0x01, 0x01];
    output.extend(length.to_le_bytes());
    output.extend((!length).to_le_bytes());
    output.extend(bytes);
    let (a, b) = bytes.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65_521;
        (a, (b + a) % 65_521)
    });
    output.extend(((b << 16) | a).to_be_bytes());
    output
}

fn history(format: ObjectFormat, depth: usize, reverse: bool) -> History {
    let mut bodies = vec![vec![b'h'; 2048]];
    for step in 1..=depth {
        let mut next = bodies.last().unwrap().clone();
        next.push(u8::try_from(step).unwrap());
        bodies.push(next);
    }
    let ids: Vec<_> = bodies
        .iter()
        .map(|body| git_object_id(format, ObjectType::Blob, body))
        .collect();
    let mut order: Vec<_> = (0..=depth).collect();
    if reverse {
        order.reverse();
    }
    let mut raw = b"PACK".to_vec();
    raw.extend(2_u32.to_be_bytes());
    raw.extend(u32::try_from(bodies.len()).unwrap().to_be_bytes());
    for &at in &order {
        if at == 0 {
            entry_header(3, bodies[at].len(), &mut raw);
            raw.extend(zlib_stored(&bodies[at]));
        } else {
            let program = append_program(bodies[at - 1].len(), u8::try_from(at).unwrap());
            entry_header(7, program.len(), &mut raw);
            raw.extend(ids[at - 1].as_bytes());
            raw.extend(zlib_stored(&program));
        }
    }
    match format {
        ObjectFormat::Sha1 => raw.extend(fgit_crypto::sha1_digest(&raw)),
        ObjectFormat::Sha256 => raw.extend(fgit_crypto::sha256_digest(&raw)),
    }
    let unique: usize = bodies.iter().map(Vec::len).sum();
    let limits = PackLimits {
        max_entries: u32::try_from(bodies.len()).unwrap(),
        max_object_bytes: bodies.last().unwrap().len(),
        max_delta_depth: depth,
        max_cached_bytes: 2 * bodies.last().unwrap().len(),
        max_total_expanded_bytes: unique * bodies.len(),
        max_delta_work: unique * bodies.len() * 4,
        ..PackLimits::default()
    };
    let pack =
        read_verified_pack(&raw, format, &limits, &mut || true, &NativeChecksumVerifier).unwrap();
    let objects = pack.into_scalar_objects(|_| None).unwrap();
    assert!(objects.iter().all(|object| object.id().is_none()));
    let expected = order
        .into_iter()
        .map(|at| (ids[at], bodies[at].clone()))
        .collect();
    History {
        format,
        objects,
        expected,
        limits,
    }
}

fn set_id(object: &mut PackObject, native: ObjectId) {
    match object {
        PackObject::Base { id, .. } | PackObject::TypedBase { id, .. } => *id = Some(native),
        PackObject::Delta(delta) => delta.id = Some(native),
    }
}

#[derive(Debug)]
struct Run {
    bodies: BTreeMap<ObjectId, Vec<u8>>,
    passes: usize,
    attempts: usize,
    expanded: usize,
    work: usize,
}

fn assert_metadata_bounds<L: ExternalBaseLookup, S: CacheSpill>(
    resolver: &CachedResolver<'_, '_, L, S>,
    input_count: usize,
) {
    assert!(resolver.entries.len() <= input_count);
    assert!(resolver.cached_bytes <= resolver.scalar.limits.max_cached_bytes);
    assert!(resolver.resident_bytes <= resolver.resident_budget);
    assert!(
        resolver
            .discovered
            .as_ref()
            .is_none_or(|index| index.by_id.len() <= input_count)
    );
    if let Some(index) = &resolver.discovered {
        assert_eq!(index.by_id.len(), index.by_offset.len());
        for (id, object) in &index.by_id {
            assert_eq!(index.by_offset.get(&object.offset()), Some(id));
        }
    }
    let bytes: usize = resolver
        .entries
        .values()
        .map(|entry| entry.stored.len())
        .sum();
    assert_eq!(resolver.cached_bytes, bytes);
}

fn discover(history: &History, limits: &PackLimits) -> Result<Run, PackError> {
    let mut resolver = CachedResolver::with_resident_recency(
        &history.objects,
        &(),
        limits,
        ResidentCache,
        limits.max_cached_bytes,
        &mut || true,
    )?;
    let mut budget = ResolutionBudget::new();
    let mut done = BTreeSet::new();
    let mut bodies = BTreeMap::new();
    let mut attempts = 0;
    for pass in 0..=limits.max_delta_depth {
        let before = done.len();
        for object in &history.objects {
            if done.contains(&object.offset()) {
                continue;
            }
            attempts += 1;
            match resolver.resolve_offset_identified_with_budget(
                object.offset(),
                history.format,
                &mut budget,
                &mut || true,
            ) {
                Ok(identified) => {
                    assert_eq!(identified.kind(), ObjectType::Blob);
                    assert!(
                        bodies
                            .insert(identified.identity(), identified.into_body())
                            .is_none()
                    );
                    done.insert(object.offset());
                }
                Err(PackError::MissingDeltaBase) => {}
                Err(error) => return Err(error),
            }
            assert_metadata_bounds(&resolver, history.objects.len());
        }
        if done.len() == history.objects.len() {
            assert_eq!(
                resolver.discovered.as_ref().unwrap().by_id.len(),
                done.len()
            );
            return Ok(Run {
                bodies,
                passes: pass + 1,
                attempts,
                expanded: budget.accounting.expanded,
                work: budget.accounting.work,
            });
        }
        if done.len() == before {
            break;
        }
    }
    Err(PackError::MissingDeltaBase)
}

/// Reproduce the production algorithm before native identity discovery:
/// cache and indexes are rebuilt every pass, with IDs filled only afterwards.
fn rebuild_each_pass(history: &History, limits: &PackLimits) -> Result<Run, PackError> {
    let mut objects = history.objects.clone();
    let mut budget = ResolutionBudget::new();
    let mut done = BTreeSet::new();
    let mut bodies = BTreeMap::new();
    let mut attempts = 0;
    for pass in 0..=limits.max_delta_depth {
        let mut learned = Vec::new();
        {
            let mut resolver = CachedResolver::with_resident_recency(
                &objects,
                &(),
                limits,
                ResidentCache,
                limits.max_cached_bytes,
                &mut || true,
            )?;
            for (position, object) in objects.iter().enumerate() {
                if done.contains(&object.offset()) {
                    continue;
                }
                attempts += 1;
                match resolver.resolve_offset_typed_with_budget(
                    object.offset(),
                    &mut budget,
                    &mut || true,
                ) {
                    Ok((kind, body)) => {
                        let id = git_object_id(history.format, kind, &body);
                        assert!(bodies.insert(id, body).is_none());
                        learned.push((position, object.offset(), id));
                    }
                    Err(PackError::MissingDeltaBase) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        if learned.is_empty() {
            break;
        }
        for (position, offset, id) in learned {
            set_id(&mut objects[position], id);
            done.insert(offset);
        }
        if done.len() == objects.len() {
            return Ok(Run {
                bodies,
                passes: pass + 1,
                attempts,
                expanded: budget.accounting.expanded,
                work: budget.accounting.work,
            });
        }
    }
    Err(PackError::MissingDeltaBase)
}

#[test]
fn native_ref_histories_avoid_rebuilt_passes_and_repeated_expansion() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        for reverse in [false, true] {
            let history = history(format, 32, reverse);
            let candidate = discover(&history, &history.limits).unwrap();
            let baseline = rebuild_each_pass(&history, &history.limits).unwrap();
            let expected: BTreeMap<_, _> = history.expected.iter().cloned().collect();
            assert_eq!(candidate.bodies, expected);
            assert_eq!(candidate.bodies, baseline.bodies);
            let unique: usize = expected.values().map(Vec::len).sum();
            assert_eq!(candidate.expanded, unique);
            assert!(baseline.expanded > candidate.expanded * 8);
            assert!(baseline.work > candidate.work * 4);
            assert_eq!(baseline.passes, history.objects.len());
            if reverse {
                assert_eq!(candidate.passes, history.objects.len());
            } else {
                assert_eq!(candidate.passes, 1);
                assert_eq!(candidate.attempts, history.objects.len());
                assert!(baseline.attempts > candidate.attempts * 8);
            }

            let mut identified = history.objects.clone();
            for (object, (id, _)) in identified.iter_mut().zip(&history.expected) {
                set_id(object, *id);
            }
            let scalar =
                ScalarResolver::new(&identified, &(), &history.limits, &mut || true).unwrap();
            for (object, (id, bytes)) in identified.iter().zip(&history.expected) {
                let (kind, actual) = scalar
                    .resolve_offset_typed(object.offset(), &mut || true)
                    .unwrap();
                assert_eq!(actual, *bytes);
                assert_eq!(git_object_id(format, kind, &actual), *id);
            }

            let mut tight = history.limits.clone();
            tight.max_total_expanded_bytes = unique;
            tight.max_delta_work = unique * 4;
            assert_eq!(discover(&history, &tight).unwrap().bodies, expected);
            assert!(matches!(
                rebuild_each_pass(&history, &tight),
                Err(PackError::TotalExpandedLimit { .. } | PackError::DeltaWorkLimit { .. })
            ));
            tight.max_total_expanded_bytes -= 1;
            assert!(matches!(
                discover(&history, &tight),
                Err(PackError::TotalExpandedLimit { .. })
            ));
            tight.max_total_expanded_bytes = unique;
            tight.max_delta_work = candidate.work - 1;
            assert!(matches!(
                discover(&history, &tight),
                Err(PackError::DeltaWorkLimit { .. })
            ));
        }
    }
}

#[derive(Default)]
struct MemorySpill(Vec<Vec<u8>>);

impl CacheSpill for MemorySpill {
    fn spill(&mut self, bytes: &[u8]) -> Result<SpillHandle, PackError> {
        let offset = u64::try_from(self.0.len()).unwrap();
        self.0.push(bytes.to_vec());
        Ok(SpillHandle {
            offset,
            length: bytes.len(),
        })
    }

    fn read(&mut self, handle: SpillHandle) -> Result<Vec<u8>, PackError> {
        Ok(self.0[usize::try_from(handle.offset).unwrap()].clone())
    }
}

fn depth_refusal<S: CacheSpill>(
    resolver: &mut CachedResolver<'_, '_, (), S>,
    history: &History,
) -> PackError {
    let mut budget = ResolutionBudget::new();
    for object in &history.objects[..history.objects.len() - 1] {
        resolver
            .resolve_offset_identified_with_budget(
                object.offset(),
                history.format,
                &mut budget,
                &mut || true,
            )
            .unwrap();
    }
    let result = resolver
        .resolve_offset_identified_with_budget(
            history.objects.last().unwrap().offset(),
            history.format,
            &mut budget,
            &mut || true,
        )
        .unwrap_err();
    assert_metadata_bounds(resolver, history.objects.len());
    result
}

#[test]
fn learned_parents_cannot_hide_depth_after_cache_hits_eviction_or_spill() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let history = history(format, 6, false);
        let mut limits = history.limits.clone();
        limits.max_delta_depth = 5;
        let mut identified = history.objects.clone();
        for (object, (id, _)) in identified.iter_mut().zip(&history.expected) {
            set_id(object, *id);
        }
        let expected = ScalarResolver::new(&identified, &(), &limits, &mut || true)
            .unwrap()
            .resolve_offset_typed(identified.last().unwrap().offset(), &mut || true)
            .unwrap_err();
        assert_eq!(expected, PackError::DeltaDepthLimit { depth: 6, limit: 5 });
        for resident in [0, limits.max_object_bytes, limits.max_cached_bytes] {
            let mut resolver = CachedResolver::with_resident_recency(
                &history.objects,
                &(),
                &limits,
                ResidentCache,
                resident,
                &mut || true,
            )
            .unwrap();
            assert_eq!(depth_refusal(&mut resolver, &history), expected);
        }
        limits.max_cached_bytes = limits.max_total_expanded_bytes;
        let mut spilled = CachedResolver::with_spill(
            &history.objects,
            &(),
            &limits,
            MemorySpill::default(),
            0,
            &mut || true,
        )
        .unwrap();
        assert_eq!(depth_refusal(&mut spilled, &history), expected);
        assert_eq!(spilled.resident_bytes, 0);
        assert!(!spilled.spill.0.is_empty());
    }
}

struct External {
    id: ObjectId,
    body: Vec<u8>,
    typed: bool,
}

impl ExternalBaseLookup for External {
    fn lookup(&self, id: &ObjectId) -> Option<&[u8]> {
        (*id == self.id).then_some(self.body.as_slice())
    }

    fn lookup_typed(&self, id: &ObjectId) -> Option<(ObjectType, &[u8])> {
        if self.typed {
            self.lookup(id).map(|bytes| (ObjectType::Blob, bytes))
        } else {
            None
        }
    }
}

#[test]
fn external_base_fallback_remains_typed_and_stable_after_learning_an_equal_id() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let body = b"thin base".to_vec();
        let id = git_object_id(format, ObjectType::Blob, &body);
        let length = u8::try_from(body.len()).unwrap();
        // A legitimate thin delta copies its external base exactly, so the
        // newly discovered local identity equals the base identity.
        let objects = [PackObject::Delta(DeltaObject {
            offset: 12,
            id: None,
            base: DeltaBase::Ref(id),
            program: vec![length, length, 0x90, length],
        })];
        let limits = PackLimits {
            max_cached_bytes: 0,
            ..PackLimits::default()
        };
        let external = External {
            id,
            body: body.clone(),
            typed: true,
        };
        let mut resolver = CachedResolver::new(&objects, &external, &limits, &mut || true).unwrap();
        let mut budget = ResolutionBudget::new();
        for _ in 0..2 {
            let actual = resolver
                .resolve_offset_identified_with_budget(12, format, &mut budget, &mut || true)
                .unwrap();
            assert_eq!(actual.identity(), id);
            assert_eq!(actual.body(), body);
            assert!(resolver.entries.is_empty());
        }
        assert_eq!(
            resolver.resolve_id_typed(&id, &mut || true).unwrap(),
            (ObjectType::Blob, body.clone())
        );
        assert_eq!(resolver.discovered.as_ref().unwrap().by_id.len(), 1);

        let mut missing = CachedResolver::new(&objects, &(), &limits, &mut || true).unwrap();
        assert_eq!(
            missing.resolve_offset_identified_with_budget(
                12,
                format,
                &mut ResolutionBudget::new(),
                &mut || true,
            ),
            Err(PackError::MissingDeltaBase)
        );
        let untyped = External {
            id,
            body,
            typed: false,
        };
        let mut missing_type =
            CachedResolver::new(&objects, &untyped, &limits, &mut || true).unwrap();
        assert_eq!(
            missing_type.resolve_offset_identified_with_budget(
                12,
                format,
                &mut ResolutionBudget::new(),
                &mut || true,
            ),
            Err(PackError::UntypedExternalDeltaBase)
        );
    }
}

#[test]
fn discovery_refuses_duplicate_or_forged_ids_offsets_and_format_changes() {
    let format = ObjectFormat::Sha1;
    let base = PackObject::TypedBase {
        offset: 12,
        id: None,
        kind: EntryKind::Blob,
        data: b"native proof".to_vec(),
    };
    let mut duplicate = base.clone();
    let PackObject::TypedBase { offset, .. } = &mut duplicate else {
        unreachable!()
    };
    *offset = 80;
    let objects = [base.clone(), duplicate];
    let limits = PackLimits::default();
    let mut resolver = CachedResolver::new(&objects, &(), &limits, &mut || true).unwrap();
    let mut budget = ResolutionBudget::new();
    resolver
        .resolve_offset_identified_with_budget(12, format, &mut budget, &mut || true)
        .unwrap();
    assert_eq!(
        resolver.resolve_offset_identified_with_budget(80, format, &mut budget, &mut || true),
        Err(PackError::DuplicateObjectId)
    );
    assert_eq!(resolver.discovered.as_ref().unwrap().by_id.len(), 1);
    assert_eq!(
        resolver.resolve_offset_identified_with_budget(
            12,
            ObjectFormat::Sha256,
            &mut budget,
            &mut || true,
        ),
        Err(PackError::ObjectFormatMismatch {
            expected: format,
            actual: ObjectFormat::Sha256,
        })
    );

    let duplicate_offsets = [base.clone(), base.clone()];
    let mut resolver = CachedResolver::new(&duplicate_offsets, &(), &limits, &mut || true).unwrap();
    assert_eq!(
        resolver.resolve_offset_identified_with_budget(
            12,
            format,
            &mut ResolutionBudget::new(),
            &mut || true,
        ),
        Err(PackError::DuplicateObjectOffset(12))
    );
    let mut forged = base;
    set_id(
        &mut forged,
        git_object_id(format, ObjectType::Blob, b"other bytes"),
    );
    let objects = [forged];
    let mut resolver = CachedResolver::new(&objects, &(), &limits, &mut || true).unwrap();
    assert_eq!(
        resolver.resolve_offset_identified_with_budget(
            12,
            format,
            &mut ResolutionBudget::new(),
            &mut || true,
        ),
        Err(PackError::NativeObjectIdMismatch)
    );
    assert!(resolver.discovered.as_ref().unwrap().by_id.is_empty());
}

#[test]
fn cancellation_never_registers_a_partially_verified_identity() {
    let mut history = history(ObjectFormat::Sha256, 0, false);
    history.limits.max_total_expanded_bytes *= 2;
    let run = |stop: usize| {
        let mut resolver =
            CachedResolver::new(&history.objects, &(), &history.limits, &mut || true).unwrap();
        let mut budget = ResolutionBudget::new();
        let mut checkpoints = 0;
        let result = resolver.resolve_offset_identified_with_budget(
            history.objects[0].offset(),
            history.format,
            &mut budget,
            &mut || {
                checkpoints += 1;
                checkpoints <= stop
            },
        );
        assert_metadata_bounds(&resolver, history.objects.len());
        if result.is_err() {
            assert!(
                resolver
                    .discovered
                    .as_ref()
                    .is_none_or(|index| index.by_id.is_empty())
            );
            // Earlier cache work is harmless: the retry must still establish
            // the native identity and publish only its exact verified hint.
            assert_eq!(
                resolver
                    .resolve_offset_identified_with_budget(
                        history.objects[0].offset(),
                        history.format,
                        &mut budget,
                        &mut || true,
                    )
                    .unwrap()
                    .identity(),
                history.expected[0].0
            );
        }
        (result, checkpoints)
    };
    let (complete, checkpoints) = run(usize::MAX);
    assert!(complete.is_ok());
    for stop in 0..checkpoints {
        assert_eq!(run(stop).0, Err(PackError::DeadlineExceeded));
    }
}

#[test]
fn learned_lookup_does_not_mask_cycles_or_fanout_refusals() {
    let format = ObjectFormat::Sha1;
    let base = b"base";
    let base_id = git_object_id(format, ObjectType::Blob, base);
    let a = git_object_id(format, ObjectType::Blob, b"cycle a");
    let b = git_object_id(format, ObjectType::Blob, b"cycle b");
    let mut objects = vec![PackObject::TypedBase {
        offset: 12,
        id: None,
        kind: EntryKind::Blob,
        data: base.to_vec(),
    }];
    objects.extend([
        PackObject::Delta(DeltaObject {
            offset: 20,
            id: Some(a),
            base: DeltaBase::Ref(b),
            program: append_program(base.len(), b'a'),
        }),
        PackObject::Delta(DeltaObject {
            offset: 30,
            id: Some(b),
            base: DeltaBase::Ref(a),
            program: append_program(base.len(), b'b'),
        }),
    ]);
    let limits = PackLimits {
        max_cached_bytes: 4,
        ..PackLimits::default()
    };
    let mut resolver = CachedResolver::with_resident_recency(
        &objects,
        &(),
        &limits,
        ResidentCache,
        4,
        &mut || true,
    )
    .unwrap();
    let mut budget = ResolutionBudget::new();
    resolver
        .resolve_offset_identified_with_budget(12, format, &mut budget, &mut || true)
        .unwrap();
    assert_eq!(
        resolver.resolve_offset_identified_with_budget(20, format, &mut budget, &mut || true),
        Err(PackError::DeltaCycle)
    );
    resolver.remove_recent(12).unwrap();
    assert_eq!(
        resolver.resolve_offset_identified_with_budget(20, format, &mut budget, &mut || true),
        Err(PackError::DeltaCycle)
    );

    for object in &mut objects[1..] {
        let PackObject::Delta(delta) = object else {
            unreachable!()
        };
        delta.id = None;
        delta.base = DeltaBase::Ref(base_id);
    }
    let limits = PackLimits {
        max_delta_fanout: 1,
        ..limits
    };
    let mut resolver = CachedResolver::new(&objects, &(), &limits, &mut || true).unwrap();
    let mut budget = ResolutionBudget::new();
    resolver
        .resolve_offset_identified_with_budget(12, format, &mut budget, &mut || true)
        .unwrap();
    assert_eq!(
        resolver.resolve_offset_identified_with_budget(20, format, &mut budget, &mut || true),
        Err(PackError::DeltaFanoutLimit {
            fanout: 2,
            limit: 1
        })
    );
}

#[test]
fn changed_spill_bytes_cannot_rebind_an_offset_or_authorize_a_ref_base() {
    let history = history(ObjectFormat::Sha256, 1, false);
    let mut resolver = CachedResolver::with_spill(
        &history.objects,
        &(),
        &history.limits,
        MemorySpill::default(),
        0,
        &mut || true,
    )
    .unwrap();
    let mut budget = ResolutionBudget::new();
    resolver
        .resolve_offset_identified_with_budget(
            history.objects[0].offset(),
            history.format,
            &mut budget,
            &mut || true,
        )
        .unwrap();
    resolver.spill.0[0][0] ^= 1;
    for object in &history.objects {
        assert_eq!(
            resolver.resolve_offset_identified_with_budget(
                object.offset(),
                history.format,
                &mut budget,
                &mut || true,
            ),
            Err(PackError::NativeObjectIdMismatch)
        );
        assert_metadata_bounds(&resolver, history.objects.len());
        assert_eq!(resolver.discovered.as_ref().unwrap().by_id.len(), 1);
    }
    assert_eq!(
        resolver.resolve_id_typed(&history.expected[0].0, &mut || true),
        Err(PackError::NativeObjectIdMismatch)
    );
    resolver.spill.0[0][0] ^= 1;
    let target = resolver
        .resolve_offset_identified_with_budget(
            history.objects[1].offset(),
            history.format,
            &mut budget,
            &mut || true,
        )
        .unwrap();
    assert_eq!(target.identity(), history.expected[1].0);
    assert_eq!(target.body(), history.expected[1].1);
    assert_metadata_bounds(&resolver, history.objects.len());
}
