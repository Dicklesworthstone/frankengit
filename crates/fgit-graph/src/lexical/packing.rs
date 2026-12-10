//! Deterministic first-fit packing of raw-path-ordered documents into lexical
//! segments, shared by the full build and the incremental refresh so both cut
//! a corpus identically (frankengit-1v5k).
//!
//! Each attempt offers the segment builder a window of at most
//! [`MAX_DOCUMENTS`] documents from the current position. A capacity refusal
//! at document `k` means the first `k` fit together, so the next attempt is
//! exactly those `k`; packing then resumes at `k`. Only a document refused with
//! nothing before it exceeds a segment by itself, and only that refusal may
//! become a typed omission. Every other refusal fails the whole build.
//!
//! Left-first bisection, used before, offered a large document again at every
//! halving level until it was isolated: about 12 times for a 2,048-document
//! window. The beads_rust tree (21 files of 1-8 MiB, 86.8 MiB) then needed more
//! than the 1 GiB build-work budget. First-fit processes a document at most
//! three times: as the refused document that ends the previous window, in the
//! window that is refused after it, and in the rebuild that places it. The work
//! therefore stays within three times the corpus.

use super::{
    IndexError, LexicalError, LexicalOmission, LexicalSegment, MAX_DOCUMENTS,
    MAX_SEGMENT_BUILD_ATTEMPTS, MAX_SEGMENTS,
};

/// A refused segment build and how many leading documents it had completely
/// admitted. When the final encoding refuses, every document was admitted.
#[derive(Debug)]
pub struct SegmentRefusal {
    pub error: LexicalError,
    pub admitted: usize,
}

/// Segments in position order plus the documents that exceed a segment alone.
/// Omissions are in position order; callers merging other omissions re-sort
/// by raw path.
#[derive(Debug, Default)]
pub struct SegmentPacking {
    pub segments: Vec<LexicalSegment>,
    pub omissions: Vec<LexicalOmission>,
}

/// The bounds a smaller segment can satisfy. Path order, identity, file size,
/// shared budgets and cancellation are not among them.
#[must_use]
pub fn is_segment_capacity_refusal(error: &LexicalError) -> bool {
    matches!(
        error,
        LexicalError::Limit("documents" | "dictionary terms" | "postings" | "segment bytes")
    )
}

/// Packs `items` first-fit. `build(window, position)` builds one segment from
/// `window`, whose first document sits at absolute `position` (so its ID is
/// `position + 1`). `omit` decides whether a document refused alone becomes an
/// omission; `None` fails the build with that refusal.
pub fn pack_segments<T>(
    items: &[T],
    mut build: impl FnMut(&[T], usize) -> Result<LexicalSegment, SegmentRefusal>,
    mut omit: impl FnMut(&T, &LexicalError) -> Option<LexicalOmission>,
) -> Result<SegmentPacking, IndexError> {
    let mut packing = SegmentPacking::default();
    let (mut position, mut cap, mut attempts) = (0usize, MAX_DOCUMENTS, 0usize);
    while position < items.len() {
        attempts += 1;
        if attempts > MAX_SEGMENT_BUILD_ATTEMPTS {
            return Err(LexicalError::Limit("segment build attempts").into());
        }
        let window = &items[position..items.len().min(position.saturating_add(cap))];
        match build(window, position) {
            Ok(segment) => {
                if packing.segments.len() == MAX_SEGMENTS {
                    return Err(LexicalError::Limit("index segments").into());
                }
                packing.segments.push(segment);
                position += window.len();
                cap = MAX_DOCUMENTS;
            }
            Err(SegmentRefusal { error, admitted }) => {
                if !is_segment_capacity_refusal(&error) {
                    return Err(error.into());
                }
                // A refused final encoding admitted every document: cut one.
                let fit = admitted.min(window.len() - 1);
                if fit > 0 {
                    cap = fit;
                    continue;
                }
                match omit(&window[0], &error) {
                    Some(omission) => packing.omissions.push(omission),
                    None => return Err(error.into()),
                }
                position += 1;
                cap = MAX_DOCUMENTS;
            }
        }
    }
    Ok(packing)
}

#[cfg(test)]
#[path = "packing_tests.rs"]
mod tests;
