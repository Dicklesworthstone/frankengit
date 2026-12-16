//! Read either native pack index version without manufacturing entry CRCs.
//! The signature selects v2. Unversioned indexes start directly with fanout.

use super::{
    Deadline, FANOUT_BYTES, IDX_SIGNATURE, IdxChecksumVerifier, IdxEntry, IdxV2, ObjectFormat,
    ObjectId, PackError, PackHeader, PackLimits, checkpoint, object_id_from_bytes, parse_fanout,
    validate_fanout, validate_idx_checksum, validate_index_len,
};

enum Rows {
    V1(Vec<(ObjectId, u32)>),
    V2(Vec<IdxEntry>),
}

/// Checksum-verified index for looking up native objects in a source pack.
/// Each offset must still be bound to its pack member and reconstructed ID.
pub struct SourcePackIndex {
    rows: Rows,
    pack_checksum: ObjectId,
}

/// A sorted index row. Git added per-member CRC-32 in version 2.
#[derive(Clone, Copy)]
pub struct SourcePackIndexEntry {
    pub oid: ObjectId,
    pub pack_offset: u64,
    pub crc32: Option<u32>,
}

impl SourcePackIndex {
    /// Authenticate the complete input and validate its layout before lookup.
    pub fn parse_verified(
        input: &[u8],
        format: ObjectFormat,
        limits: &PackLimits,
        deadline: &mut impl Deadline,
        verifier: &impl IdxChecksumVerifier,
    ) -> Result<Self, PackError> {
        checkpoint(deadline)?;
        validate_idx_checksum(input, format, limits, verifier)?;
        if input.starts_with(&IDX_SIGNATURE) {
            let index = IdxV2::parse(input, format, limits, deadline)?;
            return Ok(Self {
                rows: Rows::V2(index.entries),
                pack_checksum: index.pack_checksum,
            });
        }
        let (fanout, count) = parse_fanout(input, limits, deadline)?;
        let count = usize::try_from(count).map_err(|_| PackError::IntegerOverflow {
            context: "v1 idx object count",
        })?;
        let width = 4 + format.digest_len();
        let rows_end = count
            .checked_mul(width)
            .and_then(|bytes| FANOUT_BYTES.checked_add(bytes))
            .ok_or(PackError::IntegerOverflow {
                context: "v1 idx rows",
            })?;
        let footer = input.get(rows_end..).ok_or(PackError::Truncated {
            context: "v1 idx rows",
        })?;
        if footer.len() < 2 * format.digest_len() {
            return Err(PackError::Truncated {
                context: "v1 idx checksums",
            });
        }
        if footer.len() != 2 * format.digest_len() {
            return Err(PackError::TrailingIndexBytes);
        }

        let mut rows = Vec::<(ObjectId, u32)>::new();
        rows.try_reserve_exact(count)
            .map_err(|_| PackError::AllocationFailed { requested: count })?;
        let mut observed = [0_u32; 256];
        for row in input[FANOUT_BYTES..rows_end].chunks_exact(width) {
            checkpoint(deadline)?;
            let (offset, raw_oid) = row.split_at(4);
            let offset = super::read_u32(offset, 0, "v1 idx offset")?;
            let oid = object_id_from_bytes(format, raw_oid)?;
            if rows
                .last()
                .is_some_and(|(last, _)| last.as_bytes() >= raw_oid)
            {
                return Err(PackError::InvalidIndexOrdering);
            }
            // Count is bounded by the u32 fanout total before allocation.
            observed[usize::from(raw_oid[0])] += 1;
            rows.push((oid, offset));
        }
        validate_fanout(&fanout, &observed)?;
        Ok(Self {
            rows: Rows::V1(rows),
            pack_checksum: object_id_from_bytes(format, &footer[..format.digest_len()])?,
        })
    }

    /// Whether this index names the requested native ID.
    #[must_use]
    pub fn contains(&self, oid: &ObjectId) -> bool {
        match &self.rows {
            Rows::V1(rows) => rows.binary_search_by_key(oid, |row| row.0).is_ok(),
            Rows::V2(rows) => rows.binary_search_by_key(oid, |row| row.oid).is_ok(),
        }
    }

    const fn len(&self) -> usize {
        match &self.rows {
            Rows::V1(rows) => rows.len(),
            Rows::V2(rows) => rows.len(),
        }
    }

    /// Iterate in native object ID order, without copying the parsed tables.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = SourcePackIndexEntry> + '_ {
        (0..self.len()).map(|index| match &self.rows {
            Rows::V1(rows) => {
                let (oid, offset) = rows[index];
                SourcePackIndexEntry {
                    oid,
                    pack_offset: u64::from(offset),
                    crc32: None,
                }
            }
            Rows::V2(rows) => {
                let row = &rows[index];
                SourcePackIndexEntry {
                    oid: row.oid,
                    pack_offset: row.pack_offset,
                    crc32: Some(row.crc32),
                }
            }
        })
    }

    /// Digest the pack trailer must match in addition to authenticating its bytes.
    #[must_use]
    pub const fn pack_checksum(&self) -> ObjectId {
        self.pack_checksum
    }

    /// Compare the index count with the header before starting decompression.
    pub fn validate_pack_count(&self, header: PackHeader) -> Result<(), PackError> {
        validate_index_len(self.len(), header)
    }
}
