use super::*;
use crate::delta::{DeltaObject, PackObject};
use crate::{EntryKind, NativeChecksumVerifier, PackLimits, read_verified_pack};
use fgit_crypto::git_object_id;
use fgit_git_object::ObjectType;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
enum Base {
    Root,
    Ref(usize),
    Ofs(usize),
}

struct Fixture {
    objects: Vec<PackObject>,
    expected: BTreeMap<u64, (ObjectId, Vec<u8>)>,
    limits: PackLimits,
}

fn varint(mut value: usize, bytes: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(value & 127).unwrap();
        value >>= 7;
        if value != 0 {
            byte |= 128;
        }
        bytes.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn program(length: usize, suffix: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    varint(length, &mut bytes);
    varint(length + suffix.len(), &mut bytes);
    bytes.extend([
        0xb0,
        u8::try_from(length & 255).unwrap(),
        u8::try_from(length >> 8).unwrap(),
    ]);
    bytes.push(u8::try_from(suffix.len()).unwrap());
    bytes.extend(suffix);
    bytes
}

fn header(kind: u8, mut length: usize, bytes: &mut Vec<u8>) {
    bytes.push((kind << 4) | u8::try_from(length & 15).unwrap());
    length >>= 4;
    while length != 0 {
        *bytes.last_mut().unwrap() |= 128;
        bytes.push(u8::try_from(length & 127).unwrap());
        length >>= 7;
    }
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap();
    let mut output = vec![0x78, 1, 1];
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

fn ofs_distance(mut distance: usize) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(distance & 127).unwrap()];
    while {
        distance >>= 7;
        distance != 0
    } {
        distance -= 1;
        bytes.push(128 | u8::try_from(distance & 127).unwrap());
    }
    bytes.reverse();
    bytes
}

/// Real PACK v2 framing, independent stored-DEFLATE members, native hashes and
/// trailer. The reader, not this fixture, establishes quarantined entry bounds.
fn fixture(format: ObjectFormat, bases: &[Base], order: &[usize]) -> Fixture {
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    let mut depths = Vec::new();
    for (position, base) in bases.iter().enumerate() {
        let suffix = u32::try_from(position).unwrap().to_be_bytes();
        let (mut body, depth) = match *base {
            Base::Root => (vec![b'h'; 64], 0),
            Base::Ref(parent) | Base::Ofs(parent) => (bodies[parent].clone(), depths[parent] + 1),
        };
        body.extend(suffix);
        bodies.push(body);
        depths.push(depth);
    }
    let ids: Vec<_> = bodies
        .iter()
        .map(|body| git_object_id(format, ObjectType::Blob, body))
        .collect();
    let mut raw = b"PACK".to_vec();
    raw.extend(2_u32.to_be_bytes());
    raw.extend(u32::try_from(order.len()).unwrap().to_be_bytes());
    let mut offsets = vec![None; bodies.len()];
    let mut expected = BTreeMap::new();
    for &position in order {
        let offset = raw.len();
        offsets[position] = Some(offset);
        match bases[position] {
            Base::Root => {
                header(3, bodies[position].len(), &mut raw);
                raw.extend(zlib(&bodies[position]));
            }
            Base::Ref(parent) | Base::Ofs(parent) => {
                let delta = program(
                    bodies[parent].len(),
                    &u32::try_from(position).unwrap().to_be_bytes(),
                );
                match bases[position] {
                    Base::Ref(_) => {
                        header(7, delta.len(), &mut raw);
                        raw.extend(ids[parent].as_bytes());
                    }
                    Base::Ofs(_) => {
                        let parent_offset =
                            offsets[parent].expect("OFS fixture must point backwards");
                        assert!(parent_offset < offset);
                        header(6, delta.len(), &mut raw);
                        raw.extend(ofs_distance(offset - parent_offset));
                    }
                    Base::Root => unreachable!(),
                }
                raw.extend(zlib(&delta));
            }
        }
        expected.insert(
            u64::try_from(offset).unwrap(),
            (ids[position], bodies[position].clone()),
        );
    }
    match format {
        ObjectFormat::Sha1 => raw.extend(fgit_crypto::sha1_digest(&raw)),
        ObjectFormat::Sha256 => raw.extend(fgit_crypto::sha256_digest(&raw)),
    }
    let limits = PackLimits {
        max_entries: u32::try_from(bases.len()).unwrap(),
        max_object_bytes: bodies.iter().map(Vec::len).max().unwrap_or(0),
        max_delta_depth: depths.iter().copied().max().unwrap_or(0),
        max_cached_bytes: 2 * bodies.iter().map(Vec::len).max().unwrap_or(0),
        ..PackLimits::default()
    };
    let pack =
        read_verified_pack(&raw, format, &limits, &mut || true, &NativeChecksumVerifier).unwrap();
    let objects = pack.into_scalar_objects(|_| None).unwrap();
    Fixture {
        objects,
        expected,
        limits,
    }
}

type Output = (u64, ObjectId, ObjectType, Vec<u8>);

#[derive(Debug)]
struct Run {
    output: Vec<Output>,
    error: Option<PackError>,
    attempts: usize,
    examined: usize,
    expanded: usize,
    work: usize,
    cached: Vec<u64>,
}

fn bounds<L: ExternalBaseLookup, S: CacheSpill>(walk: &IdentifiedPackEntries<'_, '_, '_, L, S>) {
    let count = walk.states.len();
    assert!(walk.ready.len() <= count);
    assert!(walk.waiting.len() <= count);
    let mut queued = BTreeSet::new();
    for Reverse((_, position)) in &walk.ready {
        assert!(queued.insert(*position));
        assert!(matches!(
            walk.states[*position],
            EntryState::FirstAttempt | EntryState::Awakened
        ));
    }
    let mut parked = BTreeSet::new();
    for positions in walk.waiting.values() {
        for position in positions {
            assert!(parked.insert(*position));
            assert!(!queued.contains(position));
            assert!(walk.states[*position] == EntryState::Waiting);
        }
    }
    let unseen = count - walk.next_initial;
    assert!(queued.len() + parked.len() + walk.completed + unseen <= count);
    assert!(walk.attempts <= 2 * count);
    assert!(walk.resolver.cached_bytes <= walk.resolver.scalar.limits.max_cached_bytes);
    assert!(walk.resolver.resident_bytes <= walk.resolver.resident_budget);
}

fn run<L: ExternalBaseLookup>(
    objects: &[PackObject],
    format: ObjectFormat,
    limits: &PackLimits,
    external: &L,
    scheduled: bool,
    ascending_ofs: bool,
) -> Run {
    let mut resolver = CachedResolver::with_resident_recency(
        objects,
        external,
        limits,
        ResidentCache,
        limits.max_cached_bytes,
        &mut || true,
    )
    .unwrap();
    let mut budget = ResolutionBudget::new();
    if ascending_ofs {
        resolver
            .prepare_ascending_ofs_restoration(&mut budget, &mut || true)
            .unwrap();
    }
    let mut output = Vec::new();
    let mut attempts = 0;
    let mut examined = 0;
    let error = if scheduled {
        match resolver.identified_entries(format, &mut budget, &mut || true) {
            Err(error) => Some(error),
            Ok(mut walk) => loop {
                bounds(&walk);
                let result = walk.next_with_budget(&mut budget, &mut || true);
                bounds(&walk);
                attempts = walk.attempts;
                examined = attempts;
                match result {
                    Ok(Some((offset, identified))) => output.push((
                        offset,
                        identified.identity(),
                        identified.kind(),
                        identified.into_body(),
                    )),
                    Ok(None) => break None,
                    Err(error) => break Some(error),
                }
            },
        }
    } else {
        let mut done = BTreeSet::new();
        'scan: {
            for _ in 0..=limits.max_delta_depth {
                let before = done.len();
                for object in objects {
                    examined += 1;
                    if done.contains(&object.offset()) {
                        continue;
                    }
                    attempts += 1;
                    match resolver.resolve_offset_identified_with_budget(
                        object.offset(),
                        format,
                        &mut budget,
                        &mut || true,
                    ) {
                        Ok(identified) => {
                            done.insert(object.offset());
                            output.push((
                                object.offset(),
                                identified.identity(),
                                identified.kind(),
                                identified.into_body(),
                            ));
                        }
                        Err(PackError::MissingDeltaBase) => {}
                        Err(error) => break 'scan Some(error),
                    }
                }
                if done.len() == objects.len() {
                    break 'scan None;
                }
                if done.len() == before {
                    break;
                }
            }
            Some(PackError::MissingDeltaBase)
        }
    };
    let mut cached: Vec<_> = resolver.entries.keys().copied().collect();
    cached.sort_unstable();
    Run {
        output,
        error,
        attempts,
        examined,
        expanded: budget.accounting.expanded,
        work: budget.accounting.work,
        cached,
    }
}

fn equivalent(candidate: &Run, scan: &Run) {
    assert_eq!(candidate.output, scan.output);
    assert_eq!(candidate.error, scan.error);
    assert_eq!(candidate.expanded, scan.expanded);
    assert_eq!(candidate.cached, scan.cached);
}

#[test]
fn reverse_ref_history_wakes_once_instead_of_rescanning_the_pack() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let mut bases = vec![Base::Root];
        bases.extend((0..48).map(Base::Ref));
        bases.extend((0..160).map(|_| Base::Root));
        let mut order: Vec<_> = (0..49).rev().collect();
        order.extend(49..bases.len());
        let fixture = fixture(format, &bases, &order);
        let scan = run(&fixture.objects, format, &fixture.limits, &(), false, false);
        let candidate = run(&fixture.objects, format, &fixture.limits, &(), true, false);
        equivalent(&candidate, &scan);
        assert!(candidate.error.is_none());
        assert_eq!(candidate.output.len(), bases.len());
        assert!(candidate.attempts <= 2 * bases.len());
        assert_eq!(candidate.attempts, bases.len() + 48);
        assert!(scan.attempts > candidate.attempts * 4);
        assert!(scan.examined > candidate.examined * 30);
        assert!(candidate.work < scan.work);
        for (offset, id, kind, body) in &candidate.output {
            assert_eq!(*kind, ObjectType::Blob);
            assert_eq!(fixture.expected.get(offset), Some(&(*id, body.clone())));
        }
        let mut tight = fixture.limits.clone();
        tight.max_delta_work = candidate.work;
        assert!(
            run(&fixture.objects, format, &tight, &(), true, false)
                .error
                .is_none()
        );
        assert!(matches!(
            run(&fixture.objects, format, &tight, &(), false, false).error,
            Some(PackError::DeltaWorkLimit { .. })
        ));
        tight.max_delta_work -= 1;
        assert!(matches!(
            run(&fixture.objects, format, &tight, &(), true, false).error,
            Some(PackError::DeltaWorkLimit { .. })
        ));
    }
}

#[test]
fn deepest_missing_base_preserves_mixed_chain_order_and_cache_behavior() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let bases = [Base::Root, Base::Ref(0), Base::Ref(1), Base::Ofs(2)];
        let fixture = fixture(format, &bases, &[2, 1, 3, 0]);
        for capacity in [
            0,
            fixture.limits.max_object_bytes,
            fixture.limits.max_cached_bytes,
        ] {
            let mut limits = fixture.limits.clone();
            limits.max_cached_bytes = capacity;
            let scan = run(&fixture.objects, format, &limits, &(), false, false);
            let candidate = run(&fixture.objects, format, &limits, &(), true, false);
            equivalent(&candidate, &scan);
            assert!(candidate.error.is_none());
            let offsets: Vec<_> = fixture.objects.iter().map(PackObject::offset).collect();
            assert_eq!(
                candidate
                    .output
                    .iter()
                    .map(|entry| entry.0)
                    .collect::<Vec<_>>(),
                vec![offsets[3], offsets[1], offsets[2], offsets[0]]
            );
            assert_eq!(candidate.attempts, 7);
            assert_eq!(scan.attempts, 8);
        }
    }
}

fn permutations(values: &mut [usize], at: usize, visit: &mut impl FnMut(&[usize])) {
    if at == values.len() {
        visit(values);
        return;
    }
    for next in at..values.len() {
        values.swap(at, next);
        permutations(values, at + 1, visit);
        values.swap(at, next);
    }
}

#[test]
fn every_small_mixed_wire_order_matches_the_repeated_scan() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let bases = [
            Base::Root,
            Base::Ref(0),
            Base::Ofs(1),
            Base::Ref(1),
            Base::Ofs(3),
        ];
        let mut values = [0, 1, 2, 3, 4];
        let mut count = 0;
        permutations(&mut values, 0, &mut |order| {
            let position = |logical| order.iter().position(|value| *value == logical).unwrap();
            if position(1) > position(2) || position(3) > position(4) {
                return;
            }
            count += 1;
            let fixture = fixture(format, &bases, order);
            for cache in [0, fixture.limits.max_cached_bytes] {
                let mut limits = fixture.limits.clone();
                limits.max_cached_bytes = cache;
                let scan = run(&fixture.objects, format, &limits, &(), false, false);
                let candidate = run(&fixture.objects, format, &limits, &(), true, false);
                equivalent(&candidate, &scan);
                assert!(candidate.error.is_none());
                assert!(candidate.attempts <= 2 * bases.len());
                let repeated = run(&fixture.objects, format, &limits, &(), true, false);
                equivalent(&candidate, &repeated);
                assert_eq!(candidate.work, repeated.work);
            }
        });
        assert_eq!(count, 30);
    }
}

#[test]
fn ascending_ofs_retirement_still_completes_under_its_original_expansion_bound() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let mut bases = vec![Base::Root];
        bases.extend((0..16).map(Base::Ofs));
        let fixture = fixture(format, &bases, &(0..bases.len()).collect::<Vec<_>>());
        let mut limits = fixture.limits.clone();
        limits.max_total_expanded_bytes =
            fixture.expected.values().map(|(_, body)| body.len()).sum();
        let scan = run(&fixture.objects, format, &limits, &(), false, true);
        let candidate = run(&fixture.objects, format, &limits, &(), true, true);
        equivalent(&candidate, &scan);
        assert!(candidate.error.is_none());
        assert_eq!(candidate.attempts, bases.len());
        assert!(candidate.cached.is_empty());
        limits.max_total_expanded_bytes -= 1;
        assert!(matches!(
            run(&fixture.objects, format, &limits, &(), true, true).error,
            Some(PackError::TotalExpandedLimit { .. })
        ));
    }
}

#[test]
fn malformed_twins_preserve_refusals_and_successful_prefixes() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let fixture = fixture(
            format,
            &[Base::Root, Base::Ref(0), Base::Ofs(1)],
            &[1, 2, 0],
        );
        let mut variants = Vec::new();
        let mut invalid_program = fixture.objects.clone();
        let PackObject::Delta(delta) = &mut invalid_program[1] else {
            unreachable!()
        };
        *delta.program.last_mut().unwrap() = 0;
        delta.program.push(0);
        variants.push(invalid_program);
        let mut absent = fixture.objects.clone();
        let PackObject::Delta(delta) = &mut absent[0] else {
            unreachable!()
        };
        delta.base = DeltaBase::Ref(git_object_id(format, ObjectType::Blob, b"absent"));
        variants.push(absent);
        let mut missing_offset = fixture.objects.clone();
        let PackObject::Delta(delta) = &mut missing_offset[1] else {
            unreachable!()
        };
        delta.base = DeltaBase::Ofs(11);
        variants.push(missing_offset);
        let mut duplicate = fixture.objects.clone();
        let PackObject::TypedBase { data, .. } = &duplicate[2] else {
            unreachable!()
        };
        duplicate[0] = PackObject::TypedBase {
            offset: duplicate[0].offset(),
            id: None,
            kind: EntryKind::Blob,
            data: data.clone(),
        };
        duplicate.remove(1);
        variants.push(duplicate);
        let mut cycle = fixture.objects.clone();
        let a = git_object_id(format, ObjectType::Blob, b"cycle a");
        let b = git_object_id(format, ObjectType::Blob, b"cycle b");
        for (position, id, base) in [(0, a, b), (1, b, a)] {
            let PackObject::Delta(delta) = &mut cycle[position] else {
                unreachable!()
            };
            delta.id = Some(id);
            delta.base = DeltaBase::Ref(base);
        }
        variants.push(cycle);
        for objects in variants {
            let scan = run(&objects, format, &fixture.limits, &(), false, false);
            let candidate = run(&objects, format, &fixture.limits, &(), true, false);
            equivalent(&candidate, &scan);
            assert!(candidate.error.is_some());
            assert!(candidate.attempts <= 2 * objects.len());
        }
        let mut depth = fixture.limits.clone();
        depth.max_delta_depth = 1;
        equivalent(
            &run(&fixture.objects, format, &depth, &(), true, false),
            &run(&fixture.objects, format, &depth, &(), false, false),
        );
        let mut fanout = fixture.limits.clone();
        fanout.max_delta_fanout = 0;
        equivalent(
            &run(&fixture.objects, format, &fanout, &(), true, false),
            &run(&fixture.objects, format, &fanout, &(), false, false),
        );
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
            self.lookup(id).map(|body| (ObjectType::Blob, body))
        } else {
            None
        }
    }
}

#[test]
fn thin_bases_keep_external_precedence_including_equal_native_identity() {
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let body = b"external".to_vec();
        let id = git_object_id(format, ObjectType::Blob, &body);
        let length = u8::try_from(body.len()).unwrap();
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
        for typed in [false, true] {
            let external = External {
                id,
                body: body.clone(),
                typed,
            };
            let candidate = run(&objects, format, &limits, &external, true, false);
            let scan = run(&objects, format, &limits, &external, false, false);
            equivalent(&candidate, &scan);
            assert_eq!(candidate.error.is_none(), typed);
        }
        equivalent(
            &run(&objects, format, &limits, &(), true, false),
            &run(&objects, format, &limits, &(), false, false),
        );
    }
}

#[test]
fn every_scheduling_checkpoint_is_terminal_on_cancellation() {
    let format = ObjectFormat::Sha256;
    let fixture = fixture(
        format,
        &[Base::Root, Base::Ref(0), Base::Ref(1), Base::Ofs(2)],
        &[2, 1, 3, 0],
    );
    let execute = |stop: usize| {
        let mut resolver =
            CachedResolver::new(&fixture.objects, &(), &fixture.limits, &mut || true).unwrap();
        let mut budget = ResolutionBudget::new();
        let mut calls = 0;
        let mut live = || {
            calls += 1;
            calls <= stop
        };
        let result = match resolver.identified_entries(format, &mut budget, &mut live) {
            Err(error) => Err(error),
            Ok(mut walk) => {
                let result = loop {
                    match walk.next_with_budget(&mut budget, &mut live) {
                        Ok(Some(_)) => bounds(&walk),
                        Ok(None) => break Ok(()),
                        Err(error) => break Err(error),
                    }
                };
                bounds(&walk);
                if let Err(error) = &result {
                    assert_eq!(
                        walk.next_with_budget(&mut budget, &mut || true),
                        Err(error.clone())
                    );
                }
                result
            }
        };
        (result, calls)
    };
    let (complete, calls) = execute(usize::MAX);
    assert_eq!(complete, Ok(()));
    for stop in 0..calls {
        assert_eq!(execute(stop).0, Err(PackError::DeadlineExceeded));
    }
}

#[test]
fn empty_input_completes_without_an_invented_missing_dependency() {
    let limits = PackLimits::default();
    let mut resolver = CachedResolver::new(&[], &(), &limits, &mut || true).unwrap();
    let mut budget = ResolutionBudget::new();
    let mut walk = resolver
        .identified_entries(ObjectFormat::Sha1, &mut budget, &mut || true)
        .unwrap();
    assert_eq!(walk.next_with_budget(&mut budget, &mut || true), Ok(None));
    assert_eq!(walk.attempts, 0);
}
