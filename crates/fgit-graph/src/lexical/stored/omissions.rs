//! Authenticated source coverage, independent of result pagination. The native
//! source owner verifies each omitted blob and supplies its actual byte count;
//! these records never prove authorization, source absence, or reusable content.

use super::{
    GitHashAlgorithm, GitOid, IndexError, IndexedDocument, LexicalError, MAX_FILE_BYTES,
    MAX_INDEX_DOCUMENTS, MAX_RESULT_BYTES, MAX_SEGMENT_BYTES, MAX_SOURCE_BYTES, MAX_TERMS,
    bounded_add, check, path_valid,
};
use crate::lexical::encoding::oid_read;
use fgit_codec::{Decoder, Encoder};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LexicalOmissionReason {
    /// The blob exceeds the selected per-file byte bound.
    FileBytes,
    /// The file alone holds more distinct terms than one segment's dictionary
    /// admits (`MAX_TERMS`), so no bisection can place it (frankengit-1v5k).
    SegmentTerms,
    /// The file alone encodes past one segment's byte bound
    /// (`MAX_SEGMENT_BYTES`), so no bisection can place it (frankengit-1v5k).
    SegmentBytes,
}
impl LexicalOmissionReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileBytes => "file_bytes",
            Self::SegmentTerms => "segment_terms",
            Self::SegmentBytes => "segment_bytes",
        }
    }

    /// The fixed segment bound a capacity reason names; `None` for the
    /// operator-selected per-file bound.
    #[must_use]
    pub const fn segment_limit(self) -> Option<usize> {
        match self {
            Self::FileBytes => None,
            Self::SegmentTerms => Some(MAX_TERMS),
            Self::SegmentBytes => Some(MAX_SEGMENT_BYTES),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::FileBytes => 1,
            Self::SegmentTerms => 2,
            Self::SegmentBytes => 3,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, IndexError> {
        Ok(match tag {
            1 => Self::FileBytes,
            2 => Self::SegmentTerms,
            3 => Self::SegmentBytes,
            _ => return Err(LexicalError::Invalid("omission reason").into()),
        })
    }
}

/// One verified current native blob excluded by the selected per-file bound,
/// or by a segment bound it exceeds alone.
/// Raw-byte paths preserve non-UTF-8 names. A later build must enumerate and
/// verify the current blob again; this receipt is not a shortcut around reads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LexicalOmission {
    pub path: Vec<u8>,
    pub blob: GitOid,
    pub source_bytes: usize,
    pub reason: LexicalOmissionReason,
    pub limit: usize,
}
impl LexicalOmission {
    /// The omission for one document that a segment refused by itself, when
    /// that refusal is a per-document capacity bound. Every other refusal
    /// (malformed content, identity mismatch, shared budgets, cancellation)
    /// returns `None` and must still fail the whole build. The segment builder
    /// verifies the blob's native identity before it tokenizes, so a capacity
    /// refusal is only ever raised for a verified blob (frankengit-1v5k).
    #[must_use]
    pub fn for_segment_capacity(
        error: &LexicalError,
        path: &[u8],
        blob: GitOid,
        source_bytes: usize,
    ) -> Option<Self> {
        let reason = match error {
            LexicalError::Limit("dictionary terms") => LexicalOmissionReason::SegmentTerms,
            LexicalError::Limit("segment bytes") => LexicalOmissionReason::SegmentBytes,
            _ => return None,
        };
        Some(Self {
            path: path.to_vec(),
            blob,
            source_bytes,
            reason,
            limit: reason.segment_limit()?,
        })
    }

    pub fn validate(&self, format: GitHashAlgorithm) -> Result<(), IndexError> {
        if !path_valid(&self.path)
            || self.blob.is_zero()
            || self.blob.algorithm() != format
            || self.source_bytes > MAX_SOURCE_BYTES
        {
            return Err(LexicalError::Invalid("omission source").into());
        }
        match self.reason {
            LexicalOmissionReason::FileBytes => {
                if !(1..=MAX_FILE_BYTES).contains(&self.limit) || self.source_bytes <= self.limit {
                    return Err(LexicalError::Invalid("omission diagnostics").into());
                }
            }
            // An admitted file within the per-file bound whose own terms or
            // encoding exceed the segment's fixed bound; an empty file cannot.
            LexicalOmissionReason::SegmentTerms | LexicalOmissionReason::SegmentBytes => {
                if Some(self.limit) != self.reason.segment_limit()
                    || self.source_bytes == 0
                    || self.source_bytes > MAX_FILE_BYTES
                {
                    return Err(LexicalError::Invalid("omission diagnostics").into());
                }
            }
        }
        Ok(())
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), IndexError> {
        out.write_bytes("omitted path", &self.path)?;
        out.write_raw(self.blob.as_bytes());
        out.write_scalar(self.source_bytes as u64);
        out.write_scalar(self.reason.tag());
        out.write_scalar(self.limit as u64);
        Ok(())
    }

    pub(super) fn read(
        input: &mut Decoder<'_>,
        format: GitHashAlgorithm,
    ) -> Result<Self, IndexError> {
        let path = input.read_bytes("omitted path")?.to_vec();
        let blob = oid_read(input, format)?;
        let source_bytes = usize::try_from(input.read_scalar::<u64>("omitted source bytes")?)
            .map_err(|_| LexicalError::Limit("omission integer width"))?;
        let reason = LexicalOmissionReason::from_tag(input.read_scalar::<u8>("omission reason")?)?;
        let limit = usize::try_from(input.read_scalar::<u64>("omission limit")?)
            .map_err(|_| LexicalError::Limit("omission integer width"))?;
        let value = Self {
            path,
            blob,
            source_bytes,
            reason,
            limit,
        };
        value.validate(format)?;
        Ok(value)
    }
}

pub(super) fn validate(
    omissions: &[LexicalOmission],
    format: GitHashAlgorithm,
    indexed_documents: usize,
    indexed_source_bytes: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<usize, IndexError> {
    check(live)?;
    if indexed_documents
        .checked_add(omissions.len())
        .is_none_or(|n| n > MAX_INDEX_DOCUMENTS)
        || indexed_source_bytes > MAX_SOURCE_BYTES
    {
        return Err(LexicalError::Limit("index source coverage").into());
    }
    let mut bytes = indexed_source_bytes;
    let mut previous: Option<&[u8]> = None;
    for omission in omissions {
        check(live)?;
        omission.validate(format)?;
        if previous.is_some_and(|path| path >= omission.path.as_slice()) {
            return Err(LexicalError::Invalid("omission path order").into());
        }
        bounded_add(
            &mut bytes,
            omission.source_bytes,
            MAX_SOURCE_BYTES,
            "source bytes",
        )?;
        previous = Some(&omission.path);
    }
    // Every query must retain the whole inventory, even when it has no hits.
    // Refuse an unqueryable generation during preparation and manifest decode,
    // before it can replace an active index. Hits still share this allowance
    // when a particular query runs.
    charge_results(omissions, &mut 0, live)?;
    Ok(bytes - indexed_source_bytes)
}

pub(super) fn disjoint(
    omissions: &[LexicalOmission],
    documents: &[IndexedDocument],
    live: &mut impl FnMut() -> bool,
) -> Result<(), IndexError> {
    for document in documents {
        check(live)?;
        if omissions
            .binary_search_by(|row| row.path.cmp(&document.path))
            .is_ok()
        {
            return Err(LexicalError::Invalid("omission overlaps indexed document").into());
        }
    }
    Ok(())
}

/// Omission receipts and hits share one retained-result allowance. Charge the
/// receipts before scanning, including when there are no posting segments.
pub(super) fn charge_results(
    omissions: &[LexicalOmission],
    bytes: &mut usize,
    live: &mut impl FnMut() -> bool,
) -> Result<(), IndexError> {
    for omission in omissions {
        check(live)?;
        bounded_add(
            bytes,
            omission.path.len() + 96,
            MAX_RESULT_BYTES,
            "result bytes",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
