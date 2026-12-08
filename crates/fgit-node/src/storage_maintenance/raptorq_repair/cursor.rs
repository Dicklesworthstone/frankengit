//! Canonical selectors for bounded repair windows.
//!
//! A cursor is neither a credential nor evidence that earlier targets were
//! inspected or repaired. Every caller must authenticate the current authority,
//! rebuild the complete custody selection, and check all cursor bindings before
//! using its position. The selected page size may change between requests.

use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, RepositoryAuthorityHeadId,
    SegmentManifestId,
};

use core::fmt;

/// Maximum accepted UTF-8 byte length of a repair continuation selector.
pub const MAX_NODE_REPAIR_CURSOR_BYTES: usize = 512;

// The fgrq1 profile uses the same complete-inventory position bound on every
// target, including targets that cannot open the native Unix custody profile.
const MAX_CURSOR_POSITION: usize = 65_536;

/// A malformed, unsupported, or noncanonical repair-window selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeRepairCursorRefusal(&'static str);

impl NodeRepairCursorRefusal {
    /// Stable bounded reason suitable for the node's typed query refusal.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for NodeRepairCursorRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason())
    }
}

impl std::error::Error for NodeRepairCursorRefusal {}

/// A head-, custody-, mode-, and position-bound repair-window selector.
///
/// Its textual profile is
/// `fgrq1/alg:<head-alg>:<head-hex>/<inventory-hex>/alg:<manifest-alg>:<manifest-hex>/<skipped>/<apply|dry-run>/<drop-source-symbols>`.
/// Identity domains and the current canonical codec version are implicit in
/// the profile. Parsing establishes canonical syntax only; the node must check
/// the identities and inventory digest against its authenticated selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRepairCursor {
    authority_head: RepositoryAuthorityHeadId,
    inventory_digest: [u8; 32],
    after: SegmentManifestId,
    skipped: usize,
    apply: bool,
    drop_source_symbols_for_drill: usize,
}

impl NodeRepairCursor {
    /// Creates a selector from the production walk's exact authenticated basis.
    /// The cursor itself does not prove that any previous window ran.
    pub(crate) fn new(
        authority_head: RepositoryAuthorityHeadId,
        inventory_digest: [u8; 32],
        after: SegmentManifestId,
        skipped: usize,
        apply: bool,
        drop_source_symbols_for_drill: usize,
    ) -> Result<Self, NodeRepairCursorRefusal> {
        if skipped == 0
            || skipped > MAX_CURSOR_POSITION
            || authority_head.as_internal_object_id().codec_version() != CANONICAL_CODEC_VERSION
            || after.as_internal_object_id().codec_version() != CANONICAL_CODEC_VERSION
        {
            return Err(invalid_cursor());
        }
        Ok(Self {
            authority_head,
            inventory_digest,
            after,
            skipped,
            apply,
            drop_source_symbols_for_drill,
        })
    }

    /// Parses the bounded canonical fgrq1 form, without trusting its claims.
    pub fn parse(value: &str) -> Result<Self, NodeRepairCursorRefusal> {
        if value.len() > MAX_NODE_REPAIR_CURSOR_BYTES {
            return Err(invalid_cursor());
        }
        let mut fields = value.split('/');
        if fields.next() != Some("fgrq1") {
            return Err(invalid_cursor());
        }
        let (head_algorithm, head_digest) =
            parse_identity(fields.next().ok_or_else(invalid_cursor)?)?;
        let inventory_digest = unhex(fields.next().ok_or_else(invalid_cursor)?, 32)?;
        let inventory_digest: [u8; 32] =
            inventory_digest.try_into().map_err(|_| invalid_cursor())?;
        let (manifest_algorithm, manifest_digest) =
            parse_identity(fields.next().ok_or_else(invalid_cursor)?)?;
        let skipped = decimal(fields.next().ok_or_else(invalid_cursor)?)?;
        let apply = match fields.next() {
            Some("apply") => true,
            Some("dry-run") => false,
            _ => return Err(invalid_cursor()),
        };
        let drill = decimal(fields.next().ok_or_else(invalid_cursor)?)?;
        if fields.next().is_some() {
            return Err(invalid_cursor());
        }
        let cursor = Self::new(
            RepositoryAuthorityHeadId::from_digest(
                head_algorithm,
                CANONICAL_CODEC_VERSION,
                head_digest,
            ),
            inventory_digest,
            SegmentManifestId::from_digest(
                manifest_algorithm,
                CANONICAL_CODEC_VERSION,
                manifest_digest,
            ),
            skipped,
            apply,
            drill,
        )?;
        if cursor.encode() != value {
            return Err(invalid_cursor());
        }
        Ok(cursor)
    }

    /// Emits the unique canonical representation of this validated selector.
    #[must_use]
    pub fn encode(&self) -> String {
        let head = self.authority_head.as_internal_object_id();
        let after = self.after.as_internal_object_id();
        format!(
            "fgrq1/alg:{}:{}/{}/alg:{}:{}/{}/{}/{}",
            head.algorithm().code_point(),
            head.digest(),
            hex(&self.inventory_digest),
            after.algorithm().code_point(),
            after.digest(),
            self.skipped,
            if self.apply { "apply" } else { "dry-run" },
            self.drop_source_symbols_for_drill,
        )
    }

    /// Authority head the next request must authenticate exactly.
    #[must_use]
    pub const fn authority_head(&self) -> RepositoryAuthorityHeadId {
        self.authority_head
    }

    /// Digest the node must reproduce from its complete selected custody.
    #[must_use]
    pub const fn inventory_digest(&self) -> [u8; 32] {
        self.inventory_digest
    }

    /// Last selected manifest before the requested window.
    #[must_use]
    pub const fn after(&self) -> SegmentManifestId {
        self.after
    }

    /// Number of selected targets before the requested window, not work credit.
    #[must_use]
    pub const fn skipped(&self) -> usize {
        self.skipped
    }

    /// Whether the continuation belongs to an applying rather than dry walk.
    #[must_use]
    pub const fn apply(&self) -> bool {
        self.apply
    }

    /// Exact source-symbol erasure selector for this drill or ordinary walk.
    #[must_use]
    pub const fn drop_source_symbols_for_drill(&self) -> usize {
        self.drop_source_symbols_for_drill
    }
}

fn parse_identity(
    value: &str,
) -> Result<(DigestAlgorithmId, DigestBytes), NodeRepairCursorRefusal> {
    let (algorithm, digest) = value
        .strip_prefix("alg:")
        .and_then(|value| value.split_once(':'))
        .ok_or_else(invalid_cursor)?;
    let algorithm = u16::try_from(decimal(algorithm)?).map_err(|_| invalid_cursor())?;
    let algorithm = DigestAlgorithmId::try_new(algorithm).map_err(|_| invalid_cursor())?;
    let digest = DigestBytes::try_new(&unhex(digest, 64)?).map_err(|_| invalid_cursor())?;
    Ok((algorithm, digest))
}

fn decimal(value: &str) -> Result<usize, NodeRepairCursorRefusal> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid_cursor());
    }
    value.parse().map_err(|_| invalid_cursor())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &str, maximum: usize) -> Result<Vec<u8>, NodeRepairCursorRefusal> {
    if value.is_empty()
        || value.len() > maximum * 2
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid_cursor());
    }
    let digit = |byte: u8| {
        if byte <= b'9' {
            byte - b'0'
        } else {
            byte - b'a' + 10
        }
    };
    Ok(value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| digit(pair[0]) * 16 + digit(pair[1]))
        .collect())
}

const fn invalid_cursor() -> NodeRepairCursorRefusal {
    NodeRepairCursorRefusal("invalid repair cursor")
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_types::CodecVersion;

    fn head(algorithm: u16, length: usize) -> RepositoryAuthorityHeadId {
        RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(algorithm).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&vec![0xab; length]).unwrap(),
        )
    }

    fn manifest(algorithm: u16, length: usize) -> SegmentManifestId {
        SegmentManifestId::from_digest(
            DigestAlgorithmId::try_new(algorithm).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&vec![0xef; length]).unwrap(),
        )
    }

    fn cursor() -> NodeRepairCursor {
        NodeRepairCursor::new(head(2, 32), [0xcd; 32], manifest(2, 32), 17, false, 0).unwrap()
    }

    fn field(value: &str, index: usize, replacement: &str) -> String {
        let mut parts: Vec<_> = value.split('/').collect();
        parts[index] = replacement;
        parts.join("/")
    }

    fn refuses(value: &str) {
        let error = NodeRepairCursor::parse(value).expect_err("malformed cursor must refuse");
        assert_eq!(
            error,
            NodeRepairCursorRefusal("invalid repair cursor"),
            "{value:?}"
        );
        assert_eq!(error.reason(), "invalid repair cursor");
        assert_eq!(error.to_string(), error.reason());
        let standard_error: &dyn std::error::Error = &error;
        assert!(standard_error.source().is_none());
    }

    #[test]
    fn canonical_golden_preserves_every_binding_and_accessor() {
        const GOLDEN: &str = concat!(
            "fgrq1/alg:2:",
            "abababababababababababababababababababababababababababababababab/",
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd/",
            "alg:2:efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef/",
            "17/dry-run/0",
        );
        let original = cursor();
        assert_eq!(original.encode(), GOLDEN);
        let parsed = NodeRepairCursor::parse(GOLDEN).unwrap();
        assert_eq!(parsed, original);
        assert_eq!(parsed.authority_head(), head(2, 32));
        assert_eq!(parsed.inventory_digest(), [0xcd; 32]);
        assert_eq!(parsed.after(), manifest(2, 32));
        assert_eq!(parsed.skipped(), 17);
        assert!(!parsed.apply());
        assert_eq!(parsed.drop_source_symbols_for_drill(), 0);
    }

    #[test]
    fn bounded_identity_and_position_extremes_round_trip_in_both_modes() {
        for (algorithm, length) in [(1, 16), (2, 32), (u16::MAX, 64)] {
            for skipped in [1, MAX_CURSOR_POSITION] {
                for apply in [false, true] {
                    for drill in [0, 72, usize::MAX] {
                        let cursor = NodeRepairCursor::new(
                            head(algorithm, length),
                            [0; 32],
                            manifest(algorithm, length),
                            skipped,
                            apply,
                            drill,
                        )
                        .unwrap();
                        let encoded = cursor.encode();
                        assert!(encoded.len() <= MAX_NODE_REPAIR_CURSOR_BYTES);
                        assert_eq!(NodeRepairCursor::parse(&encoded).unwrap(), cursor);
                    }
                }
            }
        }
    }

    #[test]
    fn selectors_reject_missing_extra_overlong_and_unknown_fields() {
        let canonical = cursor().encode();
        for value in ["", "fgrq1", "fgrq1/", "fgrq2", " fgrq1", "FGRQ1"] {
            refuses(value);
        }
        for version in ["fgrq0", "fgrq2", "FGRQ1", "fgfp1"] {
            refuses(&field(&canonical, 0, version));
        }
        refuses(&format!("{canonical}/"));
        refuses(&format!("{canonical}/extra"));
        refuses(&format!("{canonical}\n"));
        let mut missing: Vec<_> = canonical.split('/').collect();
        missing.pop();
        refuses(&missing.join("/"));
        refuses(&"a".repeat(MAX_NODE_REPAIR_CURSOR_BYTES + 1));
        for mode in [
            "", "true", "false", "1", "0", "APPLY", "dry_run", "dry-run ",
        ] {
            refuses(&field(&canonical, 5, mode));
        }
        assert_eq!(NodeRepairCursor::parse(&canonical).unwrap(), cursor());
    }

    #[test]
    fn decimal_aliases_zero_positions_and_overflows_are_refused() {
        let canonical = cursor().encode();
        for position in [
            "",
            "0",
            "00",
            "01",
            "+1",
            "-1",
            "1.0",
            "1 ",
            "65537",
            "99999999999999999999999999999999999999999999",
        ] {
            refuses(&field(&canonical, 4, position));
        }
        for drill in [
            "",
            "00",
            "01",
            "+0",
            "-1",
            "1.0",
            " 1",
            "99999999999999999999999999999999999999999999",
        ] {
            refuses(&field(&canonical, 6, drill));
        }
        assert_eq!(
            NodeRepairCursor::parse(&field(&canonical, 4, "1"))
                .unwrap()
                .skipped(),
            1
        );
        assert_eq!(
            NodeRepairCursor::parse(&field(&canonical, 4, "65536"))
                .unwrap()
                .skipped(),
            65_536
        );
        assert_eq!(
            NodeRepairCursor::parse(&field(&canonical, 6, "0"))
                .unwrap()
                .drop_source_symbols_for_drill(),
            0
        );
    }

    #[test]
    fn identity_and_inventory_encodings_must_be_exact_lowercase_hex() {
        let canonical = cursor().encode();
        for index in [1, 3] {
            for algorithm in ["0", "00", "02", "+2", "-2", "65536", "2 ", ""] {
                refuses(&field(
                    &canonical,
                    index,
                    &format!("alg:{algorithm}:{}", "ab".repeat(32)),
                ));
            }
            for digest in [
                "ab".repeat(15),
                "ab".repeat(65),
                "AB".repeat(32),
                "0".repeat(63),
                "zz".repeat(32),
                "é".repeat(32),
                String::new(),
            ] {
                refuses(&field(&canonical, index, &format!("alg:2:{digest}")));
            }
            refuses(&field(&canonical, index, &"ab".repeat(32)));
            refuses(&field(
                &canonical,
                index,
                &format!("alg:2:{}:extra", "ab".repeat(32)),
            ));
        }
        for digest in [
            "cd".repeat(31),
            "cd".repeat(33),
            "CD".repeat(32),
            "0".repeat(63),
            "gg".repeat(32),
            String::new(),
        ] {
            refuses(&field(&canonical, 2, &digest));
        }
        assert_eq!(
            NodeRepairCursor::parse(&canonical)
                .unwrap()
                .inventory_digest(),
            [0xcd; 32]
        );
    }

    #[test]
    fn constructors_cannot_silently_erase_a_different_identity_codec() {
        let old_head = head(2, 32).into_internal_object_id();
        let future_head = RepositoryAuthorityHeadId::from_digest(
            old_head.algorithm(),
            CodecVersion::new(2, 0),
            *old_head.digest(),
        );
        let old_manifest = manifest(2, 32).into_internal_object_id();
        let future_manifest = SegmentManifestId::from_digest(
            old_manifest.algorithm(),
            CodecVersion::new(2, 0),
            *old_manifest.digest(),
        );
        assert!(NodeRepairCursor::new(future_head, [0; 32], manifest(2, 32), 1, false, 0).is_err());
        assert!(NodeRepairCursor::new(head(2, 32), [0; 32], future_manifest, 1, false, 0).is_err());
        for skipped in [0, MAX_CURSOR_POSITION + 1] {
            assert!(
                NodeRepairCursor::new(head(2, 32), [0; 32], manifest(2, 32), skipped, false, 0)
                    .is_err()
            );
        }
        assert!(NodeRepairCursor::new(head(2, 32), [0; 32], manifest(2, 32), 1, false, 0).is_ok());
    }

    #[test]
    fn canonical_forged_selectors_remain_untrusted_input() {
        let canonical = cursor().encode();
        let changed = field(&canonical, 2, &"12".repeat(32));
        let parsed = NodeRepairCursor::parse(&changed).unwrap();
        assert_eq!(parsed.inventory_digest(), [0x12; 32]);
        assert_ne!(parsed, cursor());
        // Syntax parsing intentionally cannot authorize this changed selector.
        // The node must reproduce and compare this digest and every other field.
        assert_ne!(parsed.encode(), canonical);
    }
}
