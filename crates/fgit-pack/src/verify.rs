use fgit_crypto::{
    CollisionDefenseError, CollisionEvidence, DigestHasher, Sha1CollisionDetector, Sha1DcHasher,
    Sha256Hasher,
};
use fgit_git_object::{AcceptanceProfile, ObjectError, ObjectType, ParseLimits, ParsedObject};

use crate::{
    Deadline, EntryKind, IdxChecksumVerifier, ObjectFormat, ObjectId, PackError,
    PackTrailerVerifier, QuarantinedEntry, checkpoint,
};

pub const fn map_collision_defense_to_pack(error: CollisionDefenseError) -> PackError {
    let evidence = match error {
        CollisionDefenseError::Suspected(evidence) => evidence,
        CollisionDefenseError::DetectorUnavailable => CollisionEvidence {
            block_index: 0,
            disturbance_vector: None,
            detail: "SHA-1 collision detector unavailable",
        },
    };
    PackError::ObjectParse(ObjectError::CollisionAttackDetected(evidence))
}

#[derive(Clone)]
pub enum NativeHasher {
    Sha1(Sha1DcHasher),
    Sha256(Sha256Hasher),
}
impl NativeHasher {
    pub const fn new(format: ObjectFormat) -> Self {
        match format {
            ObjectFormat::Sha1 => Self::Sha1(Sha1DcHasher::strict()),
            ObjectFormat::Sha256 => Self::Sha256(Sha256Hasher::new()),
        }
    }
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), PackError> {
        match self {
            Self::Sha1(h) => h.update(bytes).map_err(map_collision_defense_to_pack),
            Self::Sha256(h) => {
                h.update(bytes);
                Ok(())
            }
        }
    }
    pub fn finish(self) -> Result<ObjectId, PackError> {
        match self {
            Self::Sha1(h) => h
                .finish()
                .map(|digest| fgit_types::native::GitOidSha1::from_bytes(digest).into())
                .map_err(map_collision_defense_to_pack),
            Self::Sha256(h) => Ok(fgit_types::native::GitOidSha256::from_bytes(h.finish()).into()),
        }
    }
}

/// Native Git SHA trailer verifier backed exclusively by `fgit-crypto`.
/// It is suitable for both pack and idx v2 checksum boundaries.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeChecksumVerifier;

impl PackTrailerVerifier for NativeChecksumVerifier {
    fn verify(&self, body: &[u8], trailer: &[u8], format: ObjectFormat) -> bool {
        digest_matches(body, trailer, format)
    }

    fn verify_with_deadline(
        &self,
        body: &[u8],
        trailer: &[u8],
        format: ObjectFormat,
        deadline: &mut dyn Deadline,
    ) -> Result<bool, PackError> {
        let mut hash = NativeHasher::new(format);
        for chunk in body.chunks(crate::STREAM_PACK_CHUNK_BYTES) {
            checkpoint(deadline)?;
            hash.update(chunk)?;
        }
        checkpoint(deadline)?;
        Ok(hash.finish()?.as_bytes() == trailer)
    }
}

impl IdxChecksumVerifier for NativeChecksumVerifier {
    fn verify(&self, body: &[u8], trailer: &[u8], format: ObjectFormat) -> bool {
        digest_matches(body, trailer, format)
    }
}

fn digest_matches(body: &[u8], trailer: &[u8], format: ObjectFormat) -> bool {
    match format {
        ObjectFormat::Sha1 => fgit_crypto::sha1dc_digest(body)
            .map(|digest| digest.as_slice() == trailer)
            .unwrap_or(false),
        ObjectFormat::Sha256 => fgit_crypto::sha256_digest(body).as_slice() == trailer,
    }
}

/// Resolves the native Git type carried by a non-delta pack entry. Delta
/// entries intentionally refuse here: their type belongs to the resolved
/// base chain, never to their delta instruction bytes.
pub const fn object_type_from_base_entry(kind: EntryKind) -> Result<ObjectType, PackError> {
    match kind {
        EntryKind::Commit => Ok(ObjectType::Commit),
        EntryKind::Tree => Ok(ObjectType::Tree),
        EntryKind::Blob => Ok(ObjectType::Blob),
        EntryKind::Tag => Ok(ObjectType::Tag),
        EntryKind::OfsDelta | EntryKind::RefDelta => Err(PackError::DeltaObjectTypeUnavailable),
    }
}

/// Parses and authenticates a native Git object before returning it.
/// SHA-1 objects are screened through the default clean-room `sha1dc`
/// collision detector; SHA-256 objects bypass collision detection entirely.
///
/// A caller resolving a delta supplies its inherited base type; this function
/// never guesses it from delta bytes.
pub fn verify_native_object(
    format: ObjectFormat,
    object_type: ObjectType,
    content: &[u8],
    expected_oid: &ObjectId,
    profile: AcceptanceProfile,
    limits: &ParseLimits,
) -> Result<ParsedObject, PackError> {
    authenticate(format, expected_oid, || {
        let parsed = fgit_git_object::parse_object_body(object_type, content, profile, limits)?;
        let oid =
            fgit_crypto::screened_git_object_id(format, object_type, content).map_err(|err| {
                match err {
                    CollisionDefenseError::Suspected(ev) => {
                        ObjectError::CollisionAttackDetected(ev)
                    }
                    CollisionDefenseError::DetectorUnavailable => {
                        ObjectError::CollisionAttackDetected(CollisionEvidence {
                            block_index: 0,
                            disturbance_vector: None,
                            detail: "SHA-1 collision detector unavailable",
                        })
                    }
                }
            })?;
        Ok((oid, parsed))
    })
}

/// Parses and authenticates a native Git object with an explicit SHA-1
/// collision detector. SHA-256 bypasses the detector completely.
pub fn verify_native_object_with_detector(
    format: ObjectFormat,
    object_type: ObjectType,
    content: &[u8],
    expected_oid: &ObjectId,
    profile: AcceptanceProfile,
    limits: &ParseLimits,
    detector: &mut dyn Sha1CollisionDetector,
) -> Result<ParsedObject, PackError> {
    authenticate(format, expected_oid, || {
        let parsed = fgit_git_object::parse_object_body(object_type, content, profile, limits)?;
        let oid = fgit_crypto::screened_git_object_id_with_detector(
            format,
            object_type,
            content,
            detector,
        )
        .map_err(|err| match err {
            CollisionDefenseError::Suspected(ev) => ObjectError::CollisionAttackDetected(ev),
            CollisionDefenseError::DetectorUnavailable => {
                ObjectError::CollisionAttackDetected(CollisionEvidence {
                    block_index: 0,
                    disturbance_vector: None,
                    detail: "SHA-1 collision detector unavailable",
                })
            }
        })?;
        Ok((oid, parsed))
    })
}

/// Verify native format, structure and identity while borrowing the payload.
/// Blobs have no structural fields and return `None` without copying their
/// bytes. Other objects return the same parsed view as [`verify_native_object`].
pub fn verify_native_object_structure(
    format: ObjectFormat,
    object_type: ObjectType,
    content: &[u8],
    expected_oid: &ObjectId,
    profile: AcceptanceProfile,
    limits: &ParseLimits,
) -> Result<Option<ParsedObject>, PackError> {
    authenticate(format, expected_oid, || {
        fgit_git_object::identify_object_body(format, object_type, content, profile, limits)
    })
}

/// Verify native format, structure and identity while borrowing the payload,
/// screening SHA-1 through an explicit collision detector.
pub fn verify_native_object_structure_with_detector(
    format: ObjectFormat,
    object_type: ObjectType,
    content: &[u8],
    expected_oid: &ObjectId,
    profile: AcceptanceProfile,
    limits: &ParseLimits,
    detector: &mut dyn Sha1CollisionDetector,
) -> Result<Option<ParsedObject>, PackError> {
    authenticate(format, expected_oid, || {
        fgit_git_object::identify_object_body_with_detector(
            format,
            object_type,
            content,
            profile,
            limits,
            detector,
        )
    })
}

fn authenticate<T>(
    format: ObjectFormat,
    expected_oid: &ObjectId,
    identify: impl FnOnce() -> Result<(ObjectId, T), ObjectError>,
) -> Result<T, PackError> {
    let actual_format = expected_oid.algorithm();
    if actual_format != format {
        return Err(PackError::ObjectFormatMismatch {
            expected: format,
            actual: actual_format,
        });
    }
    let (actual, parsed) = identify().map_err(PackError::ObjectParse)?;
    if &actual != expected_oid {
        return Err(PackError::NativeObjectIdMismatch);
    }
    Ok(parsed)
}

/// Verifies a base (non-delta) entry's claimed type and native identity. Delta
/// callers must resolve their base chain and use [`verify_native_object`]
/// with that inherited type instead.
pub fn verify_base_entry(
    entry: &QuarantinedEntry,
    format: ObjectFormat,
    expected_oid: &ObjectId,
    profile: AcceptanceProfile,
    limits: &ParseLimits,
) -> Result<ParsedObject, PackError> {
    let object_type = object_type_from_base_entry(entry.header.kind)?;
    verify_native_object(
        format,
        object_type,
        &entry.inflated,
        expected_oid,
        profile,
        limits,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PackEntryHeader;

    #[test]
    fn native_trailer_hash_checks_deadline_between_chunks_in_both_formats() {
        use crate::{NativeChecksumVerifier, ObjectFormat, PackError};

        let body = vec![0x5a; 3 * crate::STREAM_PACK_CHUNK_BYTES + 7];
        let limits = crate::PackLimits::default();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let mut pack = body.clone();
            match format {
                ObjectFormat::Sha1 => pack.extend(fgit_crypto::sha1_digest(&body)),
                ObjectFormat::Sha256 => pack.extend(fgit_crypto::sha256_digest(&body)),
            }
            assert_eq!(
                crate::validate_pack_trailer_with_deadline(
                    &pack,
                    format,
                    &limits,
                    &NativeChecksumVerifier,
                    &mut || true,
                ),
                Ok(body.as_slice())
            );
            pack[3] ^= 1;
            assert_eq!(
                crate::validate_pack_trailer_with_deadline(
                    &pack,
                    format,
                    &limits,
                    &NativeChecksumVerifier,
                    &mut || true,
                ),
                Err(PackError::TrailerChecksumMismatch)
            );

            // Expire during the digest. A one-shot hash returns the checksum
            // mismatch instead and never stops inside this malformed input.
            let mut checkpoints = 0;
            let result = crate::read_verified_pack(
                &pack,
                format,
                &limits,
                &mut || {
                    checkpoints += 1;
                    checkpoints < 3
                },
                &NativeChecksumVerifier,
            );
            assert_eq!(result, Err(PackError::DeadlineExceeded));
            assert_eq!(checkpoints, 3);
        }
    }

    #[test]
    fn verifies_object_type_and_native_oid_without_accepting_deltas_as_typed() {
        let bytes = b"payload";
        let expected = fgit_crypto::git_object_id(ObjectFormat::Sha1, ObjectType::Blob, bytes);
        let parsed = verify_native_object(
            ObjectFormat::Sha1,
            ObjectType::Blob,
            bytes,
            &expected,
            AcceptanceProfile::GitCompatibleImport,
            &ParseLimits::default(),
        )
        .expect("crypto-owned native identity");
        assert!(matches!(parsed, ParsedObject::Blob(body) if body == bytes));
        assert_eq!(
            object_type_from_base_entry(EntryKind::RefDelta),
            Err(PackError::DeltaObjectTypeUnavailable)
        );
    }

    #[test]
    fn refuses_a_native_oid_mismatch_before_object_is_returned() {
        let entry = QuarantinedEntry {
            offset: 12,
            header: PackEntryHeader {
                kind: EntryKind::Blob,
                declared_size: 7,
            },
            delta_base: None,
            inflated: b"payload".to_vec(),
        };
        let wrong = fgit_crypto::git_object_id(ObjectFormat::Sha1, ObjectType::Blob, b"other");
        assert_eq!(
            verify_base_entry(
                &entry,
                ObjectFormat::Sha1,
                &wrong,
                AcceptanceProfile::GitCompatibleImport,
                &ParseLimits::default(),
            ),
            Err(PackError::NativeObjectIdMismatch)
        );
    }

    #[test]
    fn crypto_checksum_adapter_authenticates_both_native_domains() {
        let verifier = NativeChecksumVerifier;
        let body = b"pack checksum adapter";
        assert!(PackTrailerVerifier::verify(
            &verifier,
            body,
            &fgit_crypto::sha1_digest(body),
            ObjectFormat::Sha1,
        ));
        assert!(IdxChecksumVerifier::verify(
            &verifier,
            body,
            &fgit_crypto::sha256_digest(body),
            ObjectFormat::Sha256,
        ));
        assert!(!PackTrailerVerifier::verify(
            &verifier,
            body,
            &[0; 20],
            ObjectFormat::Sha1,
        ));
    }
}
