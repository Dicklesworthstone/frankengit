//! Pure linear byte matcher, with bounded cancellation checkpoints. Kept free
//! of runtime dependencies so the exact production matcher is independently
//! executable with `rustc --test` as well as the owning crate's test suite.

pub(crate) struct Matcher<'a> {
    needle: &'a [u8],
    prefix: Vec<usize>,
}
impl<'a> Matcher<'a> {
    pub(crate) fn new(needle: &'a [u8]) -> Option<Self> {
        if needle.is_empty() {
            return None;
        }
        let mut prefix = vec![0; needle.len()];
        let mut matched = 0;
        for at in 1..needle.len() {
            while matched > 0 && needle[matched] != needle[at] {
                matched = prefix[matched - 1];
            }
            if needle[matched] == needle[at] {
                matched += 1;
            }
            prefix[at] = matched;
        }
        Some(Self { needle, prefix })
    }

    pub(crate) fn contains<E>(
        &self,
        body: &[u8],
        mut checkpoint: impl FnMut() -> Result<(), E>,
    ) -> Result<bool, E> {
        checkpoint()?;
        // This is the native parser's framing, including GitCompatibleImport
        // acceptance of separator-free commits with an empty message. No
        // header content is interpreted as part of the searchable message.
        let mut offset = 0;
        let mut previous_lf = false;
        let mut message_start = None;
        'headers: for chunk in body.chunks(4096) {
            checkpoint()?;
            for byte in chunk {
                offset += 1;
                if previous_lf && *byte == b'\n' {
                    message_start = Some(offset);
                    break 'headers;
                }
                previous_lf = *byte == b'\n';
            }
        }
        let Some(message_start) = message_start else {
            checkpoint()?;
            return Ok(false);
        };
        let mut matched = 0;
        for chunk in body[message_start..].chunks(4096) {
            checkpoint()?;
            for byte in chunk {
                while matched > 0 && self.needle[matched] != *byte {
                    matched = self.prefix[matched - 1];
                }
                if self.needle[matched] == *byte {
                    matched += 1;
                }
                if matched == self.needle.len() {
                    checkpoint()?;
                    return Ok(true);
                }
            }
        }
        checkpoint()?;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains(body: &[u8], needle: &[u8]) -> bool {
        Matcher::new(needle)
            .unwrap()
            .contains(body, || Ok::<_, ()>(()))
            .unwrap()
    }

    #[test]
    fn message_framing_raw_bytes_case_and_multiline_are_exact() {
        let body = b"author needle\ngpgsig needle\n continued needle\n\nTitle\nbody\xff\0tail\n";
        assert!(!contains(body, b"needle"));
        assert!(!contains(body, b"title"));
        assert!(contains(body, b"Title\nbody\xff\0"));
        assert!(contains(body, b"tail\n"));
        assert!(!contains(b"author needle\ncommitter needle\n", b"needle"));
        assert!(!contains(b"author needle\n\n", b"needle"));
        assert!(Matcher::new(b"").is_none());
    }

    #[test]
    fn overlap_and_chunk_boundaries_match_a_simple_oracle() {
        for length in 0..=10 {
            for bits in 0..(1_usize << length) {
                let body: Vec<_> = b"headers\n\n"
                    .iter()
                    .copied()
                    .chain((0..length).map(|n| if bits & (1 << n) == 0 { b'a' } else { b'b' }))
                    .collect();
                for needle in [b"a".as_slice(), b"b", b"aaa", b"aba", b"abab", b"baab"] {
                    let oracle = body[9..].windows(needle.len()).any(|part| part == needle);
                    assert_eq!(contains(&body, needle), oracle, "{body:?} {needle:?}");
                }
            }
        }
        let mut body = b"h\n\n".to_vec();
        body.extend(vec![b'a'; 60 * 1024]);
        assert!(!contains(&body, &[vec![b'a'; 4095], vec![b'b']].concat()));
        body[4098] = b'b';
        assert!(contains(&body, b"aaabaaa"));
    }

    #[test]
    fn scanning_can_be_cancelled_between_bounded_chunks() {
        let body = [b"h\n\n".as_slice(), &vec![b'a'; 60 * 1024]].concat();
        let mut checkpoints = 0;
        let result = Matcher::new(b"absent").unwrap().contains(&body, || {
            checkpoints += 1;
            if checkpoints == 4 {
                Err("cancelled")
            } else {
                Ok(())
            }
        });
        assert_eq!(result, Err("cancelled"));
        assert_eq!(checkpoints, 4);
    }

    #[test]
    fn header_scanning_is_cancellable_and_preserves_a_split_separator() {
        let mut body = vec![b'h'; 4095];
        body.extend_from_slice(b"\n\nneedle");
        assert!(contains(&body, b"needle"));
        assert!(!contains(&body, b"hhhh"));
        let mut checkpoints = 0;
        let result = Matcher::new(b"needle")
            .unwrap()
            .contains(&vec![b'h'; 60 * 1024], || {
                checkpoints += 1;
                if checkpoints == 3 {
                    Err("cancelled")
                } else {
                    Ok(())
                }
            });
        assert_eq!(result, Err("cancelled"));
        assert_eq!(checkpoints, 3);
    }
}
