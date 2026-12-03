//! Versioned, bounded token semantics shared by indexing, queries and hydration.
//!
//! Unicode v1 uses Unicode 17.0.0 alphanumeric scalars, marks and underscore,
//! with scalar lowercase expansion. It does not normalize, stem, case-fold or
//! implement language-dependent word segmentation. Invalid UTF-8 bytes delimit
//! tokens; they do not discard the valid text elsewhere in a Git blob or path.
use super::{LexicalError, MAX_TERM_BYTES, check, tokens};

#[path = "unicode_marks.rs"]
mod unicode_marks;

pub const UNICODE_PROFILE: &str = "unicode-word-postings-v1";
pub const UNICODE_OMISSION_PROFILE: &str = "unicode-word-postings-omissions-v1";
pub const UNICODE_VERSION: (u8, u8, u8) = (17, 0, 0);
/// Normalized UTF-8 storage bound; original query inputs remain <=128 bytes.
pub const MAX_NORMALIZED_TERM_BYTES: usize = MAX_TERM_BYTES * 3;
/// Unicode 17 lowercase shrinks UTF-8 by at most 3:1. Keeping this larger
/// original span prevents a long spelling from losing a legal shorter match.
pub const MAX_UNICODE_SOURCE_TERM_BYTES: usize = MAX_NORMALIZED_TERM_BYTES * 3;

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum LexicalTokenProfile {
    #[default]
    AsciiWordV1,
    UnicodeWordV1,
}

impl LexicalTokenProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AsciiWordV1 => super::PROFILE,
            Self::UnicodeWordV1 => UNICODE_PROFILE,
        }
    }

    #[must_use]
    pub const fn omission_profile(self) -> &'static str {
        match self {
            Self::AsciiWordV1 => super::OMISSION_PROFILE,
            Self::UnicodeWordV1 => UNICODE_OMISSION_PROFILE,
        }
    }

    #[must_use]
    pub const fn max_source_token_bytes(self) -> usize {
        match self {
            Self::AsciiWordV1 => MAX_TERM_BYTES,
            Self::UnicodeWordV1 => MAX_UNICODE_SOURCE_TERM_BYTES,
        }
    }

    pub(super) fn validate(self) -> Result<(), LexicalError> {
        // A compiler upgrade must not silently reinterpret existing evidence.
        if self == Self::UnicodeWordV1 && char::UNICODE_VERSION != UNICODE_VERSION {
            return Err(LexicalError::Invalid("Unicode tokenizer table version"));
        }
        Ok(())
    }

    pub(super) const fn posting_bytes(self) -> usize {
        match self {
            Self::AsciiWordV1 => 12,
            Self::UnicodeWordV1 => 14,
        }
    }

    fn word(self, value: char) -> bool {
        match self {
            Self::AsciiWordV1 => value.is_ascii_alphanumeric() || value == '_',
            Self::UnicodeWordV1 => {
                value.is_alphanumeric() || value == '_' || unicode_marks::is_mark(value)
            }
        }
    }

    /// Normalize one complete query token, rejecting delimiters and
    /// oversized inputs rather than inventing a prefix or suffix match.
    pub fn normalize(self, bytes: &[u8]) -> Result<Vec<u8>, LexicalError> {
        self.validate()?;
        if bytes.is_empty() || bytes.len() > MAX_TERM_BYTES {
            return Err(LexicalError::Invalid("query tokens"));
        }
        self.normalize_inner(bytes)
    }

    fn normalize_inner(self, bytes: &[u8]) -> Result<Vec<u8>, LexicalError> {
        let text = std::str::from_utf8(bytes).map_err(|_| LexicalError::Invalid("query tokens"))?;
        if !text.chars().all(|value| self.word(value)) {
            return Err(LexicalError::Invalid("query tokens"));
        }
        let normalized = match self {
            Self::AsciiWordV1 => bytes.iter().map(u8::to_ascii_lowercase).collect(),
            Self::UnicodeWordV1 => text
                .chars()
                .flat_map(char::to_lowercase)
                .collect::<String>()
                .into_bytes(),
        };
        if normalized.len() > MAX_NORMALIZED_TERM_BYTES {
            return Err(LexicalError::Limit("normalized token bytes"));
        }
        Ok(normalized)
    }

    pub(super) fn canonical(self, bytes: &[u8]) -> bool {
        let maximum = match self {
            Self::AsciiWordV1 => MAX_TERM_BYTES,
            Self::UnicodeWordV1 => MAX_NORMALIZED_TERM_BYTES,
        };
        !bytes.is_empty()
            && bytes.len() <= maximum
            && self.validate().is_ok()
            && self
                .normalize_inner(bytes)
                .is_ok_and(|normal| normal == bytes)
    }

    /// Cheap structural check before opening the original source. Unicode
    /// lowercase can expand or shrink UTF-8, so its original span need not
    /// have the normalized term's byte length. `matches_span` checks content.
    #[must_use]
    pub const fn valid_span_length(self, normalized_len: usize, original_len: u16) -> bool {
        original_len > 0
            && original_len as usize <= self.max_source_token_bytes()
            && normalized_len > 0
            && match self {
                Self::AsciiWordV1 => normalized_len == original_len as usize,
                Self::UnicodeWordV1 => normalized_len <= MAX_NORMALIZED_TERM_BYTES,
            }
    }

    /// Revalidate the exact original byte span and both token boundaries.
    /// This is a witness check, not authorization to read `source`.
    #[must_use]
    pub fn matches_span(self, source: &[u8], from: usize, length: u16, expected: &[u8]) -> bool {
        if !self.valid_span_length(expected.len(), length) {
            return false;
        }
        let Some(end) = from.checked_add(usize::from(length)) else {
            return false;
        };
        let Some(actual) = source.get(from..end) else {
            return false;
        };
        if self.validate().is_err()
            || !self
                .normalize_inner(actual)
                .is_ok_and(|normal| normal == expected)
        {
            return false;
        }
        let previous = (from.saturating_sub(4)..from).find_map(|at| {
            scalar(source, at)
                .filter(|(_, size)| at + size == from)
                .map(|(value, _)| value)
        });
        !previous.is_some_and(|value| self.word(value))
            && !scalar(source, end).is_some_and(|(value, _)| self.word(value))
    }

    pub(super) fn tokenize(
        self,
        bytes: &[u8],
        live: &mut impl FnMut() -> bool,
        mut consume: impl FnMut(Vec<u8>, u32, u16) -> Result<(), LexicalError>,
    ) -> Result<(), LexicalError> {
        self.validate()?;
        if self == Self::AsciiWordV1 {
            return tokens(bytes, live, |token, offset| {
                consume(self.normalize(token)?, offset, token.len() as u16)
            });
        }
        let mut emit = |from: usize, to: usize| {
            if to - from > self.max_source_token_bytes() {
                return Ok(());
            }
            match self.normalize_inner(&bytes[from..to]) {
                Ok(normal) => consume(normal, from as u32, (to - from) as u16),
                // No accepted query has a normalization beyond this bound.
                Err(LexicalError::Limit("normalized token bytes")) => Ok(()),
                Err(error) => Err(error),
            }
        };
        let (mut at, mut start, mut checked_at) = (0, None, 0);
        check(live)?;
        while at < bytes.len() {
            if at - checked_at >= 4096 {
                check(live)?;
                checked_at = at;
            }
            let decoded = scalar(bytes, at);
            if decoded.is_some_and(|(value, _)| self.word(value)) {
                start.get_or_insert(at);
            } else if let Some(from) = start.take() {
                emit(from, at)?;
            }
            at += decoded.map_or(1, |(_, size)| size);
        }
        if let Some(from) = start {
            emit(from, at)?;
        }
        check(live)
    }
}

/// Decode at most one scalar without allocating or requiring a valid whole
/// blob. Invalid lead/continuation bytes are consumed as individual delimiters.
fn scalar(bytes: &[u8], at: usize) -> Option<(char, usize)> {
    let first = *bytes.get(at)?;
    let length = match first {
        0..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    std::str::from_utf8(bytes.get(at..at.checked_add(length)?)?)
        .ok()?
        .chars()
        .next()
        .map(|value| (value, length))
}
