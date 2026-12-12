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
//! Keep sparse prefixes open across such omissions. Join their posting columns
//! once, without hashing/tokenizing the prefix again or changing absolute IDs.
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
    MAX_SEGMENT_BUILD_ATTEMPTS, MAX_SEGMENT_BYTES, MAX_SEGMENTS, MAX_SOURCE_BYTES,
    SEGMENT_FRAME_BYTES, check, document_frame_bytes, term_frame_bytes,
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
    omit: impl FnMut(&T, &LexicalError) -> Option<LexicalOmission>,
) -> Result<SegmentPacking, IndexError> {
    pack_segments_with_live(
        items,
        |window, position, _| build(window, position),
        omit,
        &mut || true,
    )
}

/// Concatenation keeps the input columns alive while creating the output.
/// Charge both against one segment of encoded work space. The sum of the
/// frames is an upper bound for the output (shared terms are encoded once).
/// A dense prefix retains its original cut and never needs a second copy.
#[derive(Default)]
struct OpenGroup {
    parts: Vec<LexicalSegment>,
    documents: usize,
    source: usize,
    bytes: usize,
}

impl OpenGroup {
    fn measure(
        part: &LexicalSegment,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(usize, usize), LexicalError> {
        let mut bytes = SEGMENT_FRAME_BYTES;
        let mut source = 0;
        for document in &part.documents {
            check(live)?;
            bytes += document_frame_bytes(&document.path, &document.blob);
            source += document.content_bytes as usize;
        }
        for (term, postings) in &part.terms {
            check(live)?;
            bytes += term_frame_bytes(&term.bytes)
                + postings.documents.len() * part.token_profile.posting_bytes();
        }
        Ok((source, bytes))
    }

    fn push(
        &mut self,
        part: LexicalSegment,
        completed: &mut Vec<LexicalSegment>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), LexicalError> {
        check(live)?;
        // The common case has no gap. Avoid walking its dictionary again.
        let (source, bytes) = if let Some(first) = self.parts.first() {
            if self.bytes == 0 {
                (self.source, self.bytes) = Self::measure(first, live)?;
            }
            Self::measure(&part, live)?
        } else {
            (0, 0)
        };
        // The minimum term and posting widths (22 and 12 bytes) also
        // bound their counts below MAX_TERMS and MAX_POSTINGS at half size.
        if self.bytes + bytes > MAX_SEGMENT_BYTES / 2
            || self.documents + part.documents.len() > MAX_DOCUMENTS
            || self.source + source > MAX_SOURCE_BYTES
        {
            self.finish(completed, live)?;
        }
        if completed.len() == MAX_SEGMENTS {
            return Err(LexicalError::Limit("index segments"));
        }
        self.documents += part.documents.len();
        self.source += source;
        self.bytes += bytes;
        self.parts.push(part);
        Ok(())
    }

    fn finish(
        &mut self,
        completed: &mut Vec<LexicalSegment>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), LexicalError> {
        match self.parts.len() {
            0 => return Ok(()),
            1 => completed.append(&mut self.parts),
            _ => {
                completed.push(LexicalSegment::concatenate(&self.parts, live)?);
                self.parts.clear();
            }
        }
        self.documents = 0;
        self.source = 0;
        self.bytes = 0;
        Ok(())
    }
}

/// Cancellable packing for the node and incremental refresh. The builder and
/// the posting merger use the same operation liveness check.
pub fn pack_segments_with_live<T, F: FnMut() -> bool>(
    items: &[T],
    mut build: impl FnMut(&[T], usize, &mut F) -> Result<LexicalSegment, SegmentRefusal>,
    mut omit: impl FnMut(&T, &LexicalError) -> Option<LexicalOmission>,
    live: &mut F,
) -> Result<SegmentPacking, IndexError> {
    let mut packing = SegmentPacking::default();
    let mut open = OpenGroup::default();
    let mut probe = false;
    let mut bridge = false;
    let (mut position, mut cap, mut attempts) = (0usize, MAX_DOCUMENTS, 0usize);
    while position < items.len() {
        check(live)?;
        attempts += 1;
        if attempts > MAX_SEGMENT_BUILD_ATTEMPTS {
            return Err(LexicalError::Limit("segment build attempts").into());
        }
        let window = &items[position..items.len().min(position.saturating_add(cap))];
        match build(window, position, live) {
            Ok(segment) => {
                // Preserve ordinary cuts. Only a verified omission or the
                // end of a probe permits joining consecutive fragments.
                if !bridge {
                    open.finish(&mut packing.segments, live)?;
                }
                open.push(segment, &mut packing.segments, live)?;
                position += window.len();
                cap = MAX_DOCUMENTS;
                bridge = probe;
                probe = false;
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
                // Try the previous run length after a separator. In a tree
                // alternating small/large files this avoids a failed window
                // and prefix rebuild at every gap. Resume normal windows
                // immediately on success. Adjacent omissions cost one each.
                cap = open
                    .parts
                    .last()
                    .map_or(MAX_DOCUMENTS, |p| p.documents.len());
                probe = true;
                bridge = true;
            }
        }
    }
    open.finish(&mut packing.segments, live)?;
    check(live)?;
    Ok(packing)
}

#[cfg(test)]
#[path = "packing_tests.rs"]
mod tests;
