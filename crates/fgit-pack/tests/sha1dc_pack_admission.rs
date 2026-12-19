#![forbid(unsafe_code)]
//! Pack, loose-object, trailer, and OFS/REF delta-reconstructed SHA-1DC
//! collision admission tests (frankengit-6e92, Plan §11.6).

use fgit_crypto::{
    BlockVerdict, CollisionEvidence, CollisionVerdict, Sha1BlockContext, Sha1CollisionDetector,
    Sha1DcDetector, git_object_id, sha1_digest,
};
use fgit_git_object::{
    AcceptanceProfile, ObjectError, ObjectType, ParseLimits, identify_object_body,
    identify_object_body_with_detector,
};
use fgit_pack::{
    CachedResolver, DeltaBase, DeltaObject, EntryKind, NativeChecksumVerifier, ObjectFormat,
    PackError, PackLimits, PackObject, PackTrailerVerifier, ResolutionBudget,
    verify_native_object, verify_native_object_structure,
    verify_native_object_structure_with_detector, verify_native_object_with_detector,
};

const fn always() -> bool {
    true
}

/// Real 320-byte SHAttered collision prefix (Stevens et al. 2017).
const SHATTERED_1_PREFIX: [u8; 320] = [
    0x25, 0x50, 0x44, 0x46, 0x2D, 0x31, 0x2E, 0x33, 0x0A, 0x25, 0xE2, 0xE3, 0xCF, 0xD3, 0x0A, 0x0A,
    0x0A, 0x31, 0x20, 0x30, 0x20, 0x6F, 0x62, 0x6A, 0x0A, 0x3C, 0x3C, 0x2F, 0x57, 0x69, 0x64, 0x74,
    0x68, 0x20, 0x32, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x48, 0x65, 0x69, 0x67, 0x68, 0x74, 0x20, 0x33,
    0x20, 0x30, 0x20, 0x52, 0x2F, 0x54, 0x79, 0x70, 0x65, 0x20, 0x34, 0x20, 0x30, 0x20, 0x52, 0x2F,
    0x53, 0x75, 0x62, 0x74, 0x79, 0x70, 0x65, 0x20, 0x35, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x46, 0x69,
    0x6C, 0x74, 0x65, 0x72, 0x20, 0x36, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x43, 0x6F, 0x6C, 0x6F, 0x72,
    0x53, 0x70, 0x61, 0x63, 0x65, 0x20, 0x37, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x4C, 0x65, 0x6E, 0x67,
    0x74, 0x68, 0x20, 0x38, 0x20, 0x30, 0x20, 0x52, 0x2F, 0x42, 0x69, 0x74, 0x73, 0x50, 0x65, 0x72,
    0x43, 0x6F, 0x6D, 0x70, 0x6F, 0x6E, 0x65, 0x6E, 0x74, 0x20, 0x38, 0x3E, 0x3E, 0x0A, 0x73, 0x74,
    0x72, 0x65, 0x61, 0x6D, 0x0A, 0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x24, 0x53, 0x48, 0x41, 0x2D, 0x31,
    0x20, 0x69, 0x73, 0x20, 0x64, 0x65, 0x61, 0x64, 0x21, 0x21, 0x21, 0x21, 0x21, 0x85, 0x2F, 0xEC,
    0x09, 0x23, 0x39, 0x75, 0x9C, 0x39, 0xB1, 0xA1, 0xC6, 0x3C, 0x4C, 0x97, 0xE1, 0xFF, 0xFE, 0x01,
    0x73, 0x46, 0xDC, 0x91, 0x66, 0xB6, 0x7E, 0x11, 0x8F, 0x02, 0x9A, 0xB6, 0x21, 0xB2, 0x56, 0x0F,
    0xF9, 0xCA, 0x67, 0xCC, 0xA8, 0xC7, 0xF8, 0x5B, 0xA8, 0x4C, 0x79, 0x03, 0x0C, 0x2B, 0x3D, 0xE2,
    0x18, 0xF8, 0x6D, 0xB3, 0xA9, 0x09, 0x01, 0xD5, 0xDF, 0x45, 0xC1, 0x4F, 0x26, 0xFE, 0xDF, 0xB3,
    0xDC, 0x38, 0xE9, 0x6A, 0xC2, 0x2F, 0xE7, 0xBD, 0x72, 0x8F, 0x0E, 0x45, 0xBC, 0xE0, 0x46, 0xD2,
    0x3C, 0x57, 0x0F, 0xEB, 0x14, 0x13, 0x98, 0xBB, 0x55, 0x2E, 0xF5, 0xA0, 0xA8, 0x2B, 0xE3, 0x31,
    0xFE, 0xA4, 0x80, 0x37, 0xB8, 0xB5, 0xD7, 0x1F, 0x0E, 0x33, 0x2E, 0xDF, 0x93, 0xAC, 0x35, 0x00,
    0xEB, 0x4D, 0xDC, 0x0D, 0xEC, 0xC1, 0xA8, 0x64, 0x79, 0x0C, 0x78, 0x2C, 0x76, 0x21, 0x56, 0x60,
    0xDD, 0x30, 0x97, 0x91, 0xD0, 0x6B, 0xD0, 0xAF, 0x3F, 0x98, 0xCD, 0xA4, 0xBC, 0x46, 0x29, 0xB1,
];

/// Wraps the real `Sha1DcDetector` and additionally lets tests trip a targeted
/// block-level collision signal on a specific reconstructed target payload
/// marker so OFS/REF delta-reconstructed refusal paths can be verified cleanly
/// alongside real 80-round cryptanalytic SHAttered/SHA-mbles trailer tests.
struct HybridTestDetector {
    inner: Sha1DcDetector,
    trip_word: Option<u32>,
}

impl HybridTestDetector {
    const fn new(trip_word: Option<u32>) -> Self {
        Self {
            inner: Sha1DcDetector::new(),
            trip_word,
        }
    }
}

impl Sha1CollisionDetector for HybridTestDetector {
    fn inspect_block(&mut self, context: &Sha1BlockContext<'_>) -> BlockVerdict {
        if let BlockVerdict::Suspected(ev) = self.inner.inspect_block(context) {
            return BlockVerdict::Suspected(ev);
        }
        if let Some(marker) = self.trip_word
            && context.schedule[..16].contains(&marker)
        {
            return BlockVerdict::Suspected(CollisionEvidence {
                block_index: context.block_index,
                disturbance_vector: Some(27),
                detail: "simulated collision witness on reconstructed block",
            });
        }
        BlockVerdict::Clean
    }

    fn finish(&mut self) -> CollisionVerdict {
        self.inner.finish()
    }
}

fn delta_copy_plus_insert(base_len: usize, suffix: &[u8]) -> Vec<u8> {
    let result_len = base_len + suffix.len();
    let mut out = Vec::new();
    out.push(u8::try_from(base_len).expect("small test base"));
    out.push(u8::try_from(result_len).expect("small test result"));
    // Copy entire base from offset 0.
    out.push(0x90);
    out.push(u8::try_from(base_len).expect("small test base"));
    // Insert suffix literal bytes.
    out.push(u8::try_from(suffix.len()).expect("small test suffix"));
    out.extend_from_slice(suffix);
    out
}

#[test]
fn pack_trailer_verifier_rejects_real_shattered_stream_and_accepts_benign_twin() {
    let verifier = NativeChecksumVerifier;
    let shattered_trailer = sha1_digest(&SHATTERED_1_PREFIX);

    // One-shot verify MUST fail closed on a real SHAttered stream even when
    // the raw SHA-1 trailer matches byte-for-byte.
    assert!(
        !verifier.verify(&SHATTERED_1_PREFIX, &shattered_trailer, ObjectFormat::Sha1),
        "real SHAttered stream MUST fail closed in pack/idx trailer verifier"
    );

    // Deadline-checked verify MUST surface typed CollisionAttackDetected.
    let err = verifier
        .verify_with_deadline(
            &SHATTERED_1_PREFIX,
            &shattered_trailer,
            ObjectFormat::Sha1,
            &mut always,
        )
        .expect_err("SHAttered pack trailer stream must refuse with typed collision error");
    assert!(
        matches!(
            err,
            PackError::ObjectParse(ObjectError::CollisionAttackDetected(ev))
                if ev.block_index == 4 && ev.disturbance_vector == Some(27)
        ),
        "unexpected error: {err:?}"
    );

    // Paired benign twin: flipping 1 bit passes both verify and verify_with_deadline.
    let mut benign = SHATTERED_1_PREFIX;
    benign[260] ^= 0x01;
    let benign_trailer = sha1_digest(&benign);
    assert!(verifier.verify(&benign, &benign_trailer, ObjectFormat::Sha1));
    assert_eq!(
        verifier.verify_with_deadline(&benign, &benign_trailer, ObjectFormat::Sha1, &mut always),
        Ok(true)
    );

    // SHA-256 completely bypasses sha1dc and verifies cleanly.
    let sha256_trailer = fgit_crypto::sha256_digest(&SHATTERED_1_PREFIX);
    assert!(verifier.verify(&SHATTERED_1_PREFIX, &sha256_trailer, ObjectFormat::Sha256));
    assert_eq!(
        verifier.verify_with_deadline(
            &SHATTERED_1_PREFIX,
            &sha256_trailer,
            ObjectFormat::Sha256,
            &mut always,
        ),
        Ok(true)
    );
}

#[test]
fn loose_and_verify_native_object_screen_sha1_and_bypass_sha256() {
    let limits = ParseLimits::default();
    let payload = b"0123456789abcdefCOLL!!!!payload-body-for-loose-object-screening";
    let marker = u32::from_be_bytes(*b"COLL");
    let sha1_oid = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, payload);
    let sha256_oid = git_object_id(ObjectFormat::Sha256, ObjectType::Blob, payload);

    // Default clean-room sha1dc path passes benign payloads identically in both formats.
    let (id1, _) = identify_object_body(
        ObjectFormat::Sha1,
        ObjectType::Blob,
        payload,
        AcceptanceProfile::StrictCreate,
        &limits,
    )
    .expect("benign SHA-1 blob passes");
    assert_eq!(id1, sha1_oid);
    assert!(
        verify_native_object(
            ObjectFormat::Sha1,
            ObjectType::Blob,
            payload,
            &sha1_oid,
            AcceptanceProfile::StrictCreate,
            &limits,
        )
        .is_ok()
    );
    assert!(
        verify_native_object_structure(
            ObjectFormat::Sha1,
            ObjectType::Blob,
            payload,
            &sha1_oid,
            AcceptanceProfile::StrictCreate,
            &limits,
        )
        .is_ok()
    );

    // When a SHA-1 collision witness fires, ALL three entrypoints fail closed
    // with CollisionAttackDetected.
    let mut det = HybridTestDetector::new(Some(marker));
    let loose_err = identify_object_body_with_detector(
        ObjectFormat::Sha1,
        ObjectType::Blob,
        payload,
        AcceptanceProfile::StrictCreate,
        &limits,
        &mut det,
    )
    .expect_err("loose object must refuse on SHA-1 collision");
    assert!(matches!(loose_err, ObjectError::CollisionAttackDetected(_)));
    assert!(det.inner.blocks_inspected() >= 1);

    let mut det2 = HybridTestDetector::new(Some(marker));
    let pack_err = verify_native_object_with_detector(
        ObjectFormat::Sha1,
        ObjectType::Blob,
        payload,
        &sha1_oid,
        AcceptanceProfile::StrictCreate,
        &limits,
        &mut det2,
    )
    .expect_err("verify_native_object must refuse on SHA-1 collision");
    assert!(matches!(
        pack_err,
        PackError::ObjectParse(ObjectError::CollisionAttackDetected(_))
    ));

    let mut det3 = HybridTestDetector::new(Some(marker));
    let struct_err = verify_native_object_structure_with_detector(
        ObjectFormat::Sha1,
        ObjectType::Blob,
        payload,
        &sha1_oid,
        AcceptanceProfile::StrictCreate,
        &limits,
        &mut det3,
    )
    .expect_err("verify_native_object_structure must refuse on SHA-1 collision");
    assert!(matches!(
        struct_err,
        PackError::ObjectParse(ObjectError::CollisionAttackDetected(_))
    ));

    // SHA-256 completely bypasses the SHA-1 collision detector (0 blocks inspected).
    let mut sha256_det = HybridTestDetector::new(Some(marker));
    let parsed_256 = verify_native_object_with_detector(
        ObjectFormat::Sha256,
        ObjectType::Blob,
        payload,
        &sha256_oid,
        AcceptanceProfile::StrictCreate,
        &limits,
        &mut sha256_det,
    )
    .expect("SHA-256 must bypass SHA-1 collision detector completely");
    assert!(matches!(parsed_256, fgit_git_object::ParsedObject::Blob(b) if b == payload));
    assert_eq!(sha256_det.inner.blocks_inspected(), 0);
}

#[test]
fn ofs_and_ref_delta_reconstructed_objects_fail_closed_on_sha1_collision() {
    // Base object is benign; the OFS_DELTA and REF_DELTA targets reconstruct a
    // payload containing a colliding word that does NOT appear in the base.
    // This proves collision detection runs on the reconstructed target object,
    // preventing collision smuggling inside thin/delta packs!
    let base_body = b"benign-base-prefix-0000-";
    let colliding_suffix = b"XXXXCOLLYYYY";
    let benign_suffix = b"XXXXSAFEyyyy";
    let marker = u32::from_be_bytes(*b"COLL");

    let base_oid_sha1 = git_object_id(ObjectFormat::Sha1, ObjectType::Blob, base_body);
    let base_oid_sha256 = git_object_id(ObjectFormat::Sha256, ObjectType::Blob, base_body);
    let coll_delta = delta_copy_plus_insert(base_body.len(), colliding_suffix);
    let safe_delta = delta_copy_plus_insert(base_body.len(), benign_suffix);

    let objects_sha1 = [
        PackObject::TypedBase {
            offset: 12,
            id: Some(base_oid_sha1),
            kind: EntryKind::Blob,
            data: base_body.to_vec(),
        },
        PackObject::Delta(DeltaObject {
            offset: 64,
            id: None,
            base: DeltaBase::Ofs(12),
            program: coll_delta.clone(),
        }),
        PackObject::Delta(DeltaObject {
            offset: 128,
            id: None,
            base: DeltaBase::Ref(base_oid_sha1),
            program: coll_delta,
        }),
        PackObject::Delta(DeltaObject {
            offset: 192,
            id: None,
            base: DeltaBase::Ofs(12),
            program: safe_delta.clone(),
        }),
    ];

    let limits = PackLimits::default();
    let mut resolver =
        CachedResolver::new(&objects_sha1, &(), &limits, &mut always).expect("valid pack fixture");
    let mut budget = ResolutionBudget::default();

    // Base object is benign and resolves cleanly.
    let mut det_base = HybridTestDetector::new(Some(marker));
    let base_ident = resolver
        .resolve_offset_identified_with_detector(
            12,
            ObjectFormat::Sha1,
            &mut budget,
            &mut always,
            &mut det_base,
        )
        .expect("benign base resolves cleanly");
    assert_eq!(base_ident.identity(), base_oid_sha1);
    assert!(det_base.inner.blocks_inspected() >= 1);

    // OFS_DELTA target reconstructs the colliding payload -> MUST fail closed.
    let mut det_ofs = HybridTestDetector::new(Some(marker));
    let ofs_err = resolver
        .resolve_offset_identified_with_detector(
            64,
            ObjectFormat::Sha1,
            &mut budget,
            &mut always,
            &mut det_ofs,
        )
        .expect_err("OFS_DELTA reconstructed collision MUST fail closed");
    assert!(matches!(
        ofs_err,
        PackError::ObjectParse(ObjectError::CollisionAttackDetected(_))
    ));

    // REF_DELTA target reconstructs the colliding payload -> MUST fail closed.
    let mut det_ref = HybridTestDetector::new(Some(marker));
    let ref_err = resolver
        .resolve_offset_identified_with_detector(
            128,
            ObjectFormat::Sha1,
            &mut budget,
            &mut always,
            &mut det_ref,
        )
        .expect_err("REF_DELTA reconstructed collision MUST fail closed");
    assert!(matches!(
        ref_err,
        PackError::ObjectParse(ObjectError::CollisionAttackDetected(_))
    ));

    // Paired benign OFS_DELTA twin resolves and identifies cleanly via BOTH
    // the explicit detector and the default production sha1dc path.
    let mut det_safe = HybridTestDetector::new(Some(marker));
    let safe_ident = resolver
        .resolve_offset_identified_with_detector(
            192,
            ObjectFormat::Sha1,
            &mut budget,
            &mut always,
            &mut det_safe,
        )
        .expect("benign OFS_DELTA twin passes");
    let mut expected_safe = base_body.to_vec();
    expected_safe.extend_from_slice(benign_suffix);
    assert_eq!(safe_ident.body(), expected_safe.as_slice());
    assert_eq!(
        safe_ident.identity(),
        git_object_id(ObjectFormat::Sha1, ObjectType::Blob, &expected_safe)
    );

    let default_ident = resolver
        .resolve_offset_identified_with_budget(192, ObjectFormat::Sha1, &mut budget, &mut always)
        .expect("default sha1dc path passes benign delta");
    assert_eq!(default_ident.identity(), safe_ident.identity());

    // SHA-256 delta pack completely bypasses the SHA-1 collision detector.
    let objects_sha256 = [
        PackObject::TypedBase {
            offset: 12,
            id: Some(base_oid_sha256),
            kind: EntryKind::Blob,
            data: base_body.to_vec(),
        },
        PackObject::Delta(DeltaObject {
            offset: 64,
            id: None,
            base: DeltaBase::Ref(base_oid_sha256),
            program: delta_copy_plus_insert(base_body.len(), colliding_suffix),
        }),
    ];
    let mut resolver_256 = CachedResolver::new(&objects_sha256, &(), &limits, &mut always)
        .expect("valid sha256 pack fixture");
    let mut budget_256 = ResolutionBudget::default();
    let mut det_256 = HybridTestDetector::new(Some(marker));
    let ident_256 = resolver_256
        .resolve_offset_identified_with_detector(
            64,
            ObjectFormat::Sha256,
            &mut budget_256,
            &mut always,
            &mut det_256,
        )
        .expect("SHA-256 REF_DELTA bypasses SHA-1 detector completely");
    assert_eq!(det_256.inner.blocks_inspected(), 0);
    let mut expected_256 = base_body.to_vec();
    expected_256.extend_from_slice(colliding_suffix);
    assert_eq!(
        ident_256.identity(),
        git_object_id(ObjectFormat::Sha256, ObjectType::Blob, &expected_256)
    );
}
