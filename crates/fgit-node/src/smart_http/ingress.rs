//! Pull-driven HTTP ingress shared by upload-pack and receive-pack.
//!
//! Framing and Git grammar remain in the wire RPC machine. This adapter owns
//! only bounded reads and exact consumption checks; it never retains a second
//! copy of the request body or calls a quarantine/publication handoff.

use std::io::{self, Read};

use fgit_pack::PackError;
use fgit_wire::receive::{ReceiveCancellation, ReceiveError};
use fgit_wire::smart_http::rpc::{RpcError, RpcProgress};
use fgit_wire::smart_http::{BodyDecoder, BodyFraming, HttpError, HttpLimits};

use super::NodeSmartHttpRefusal;

const READ_BYTES: usize = 16 * 1024;

/// Longest refused push that is taken in to its end: the largest value of
/// `--receive-max-input-mib`, so that a push which some setting would accept
/// is told why this one does not.
const LONGEST_REFUSED_PUSH: u64 = 1024 * 1024 * 1024;

/// A request body that knows how much of itself is still to come.
///
/// Git reads the answer to a push only when it has sent all of it, and it shows
/// the text of a 200 answer only. If the server closes the connection earlier,
/// the client reports a broken pipe, or the bare number of a 4xx status, and
/// nobody learns which limit stopped the push. So the rest of a refused push is
/// read and dropped, in one small buffer, on the clock of the connection.
pub(super) struct Followed<'a> {
    reader: &'a mut dyn Read,
    /// `None` when the end cannot be found: broken framing, or a longer push.
    framing: Option<BodyDecoder>,
}

impl<'a> Followed<'a> {
    pub(super) fn new(reader: &'a mut dyn Read, framing: BodyFraming) -> Self {
        Self::up_to(reader, framing, LONGEST_REFUSED_PUSH)
    }

    fn up_to(reader: &'a mut dyn Read, framing: BodyFraming, longest: u64) -> Self {
        // Chunk headers come on top. Their number needs no bound of its own.
        let wire = longest.saturating_add(longest / 16).saturating_add(1024);
        let limits = HttpLimits {
            max_body_bytes: longest,
            max_body_wire_bytes: wire,
            max_chunks: wire,
            ..HttpLimits::default()
        };
        Self {
            reader,
            framing: BodyDecoder::new(framing, limits).ok(),
        }
    }

    /// The length of the body, once the client has sent all of it.
    fn discard(&mut self, cancellation: &mut impl ReceiveCancellation) -> Option<u64> {
        let mut buffer = [0_u8; READ_BYTES];
        loop {
            let framing = self.framing.as_ref()?;
            if framing.is_complete() {
                return Some(framing.decoded_bytes());
            }
            if !cancellation.checkpoint() {
                return None;
            }
            match self.read(&mut buffer) {
                Ok(0) => return None,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
    }
}

impl Read for Followed<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.reader.read(output)?;
        let mut bytes = &output[..count];
        while !bytes.is_empty()
            && let Some(framing) = &mut self.framing
            && !framing.is_complete()
        {
            match framing.push(bytes) {
                Ok(step) if step.consumed > 0 => bytes = &bytes[step.consumed..],
                _ => self.framing = None,
            }
        }
        Ok(count)
    }
}

/// Whether the pack itself is the reason, so that Git is still sending it.
fn stopped_in_the_pack(error: &NodeSmartHttpRefusal) -> bool {
    let receive = match error {
        NodeSmartHttpRefusal::Receive(error) => error.as_ref(),
        NodeSmartHttpRefusal::Rpc(error) => match error.as_ref() {
            RpcError::Receive(error) => error,
            _ => return false,
        },
        _ => return false,
    };
    matches!(
        receive,
        ReceiveError::Pack(_) | ReceiveError::QuarantineBytesExceeded { .. }
    )
}

/// Prepares a push for its refusal. When the size or the content of the pack is
/// the reason and the answer is a text that the client has to read, everything
/// it still sends is taken in first. A body above the input limit then gets the
/// same cause as a pack above it; if its end does not arrive, it keeps the 413
/// status.
///
/// A refusal that follows from the list of commands is answered at once: the
/// server never takes in a pack that it need not look at (frankengit-p9b5).
pub(super) fn refused(
    error: NodeSmartHttpRefusal,
    body: Option<&mut Followed<'_>>,
    limit: usize,
    cancellation: &mut impl ReceiveCancellation,
) -> NodeSmartHttpRefusal {
    let too_large = match &error {
        NodeSmartHttpRefusal::Http(error) => matches!(**error, HttpError::BodyTooLarge),
        NodeSmartHttpRefusal::Rpc(error) => {
            matches!(**error, RpcError::Http(HttpError::BodyTooLarge))
        }
        _ => false,
    };
    let told_in_words =
        stopped_in_the_pack(&error) && crate::receive_refusal::request_cause(&error).is_some();
    if !too_large && !told_in_words {
        return error;
    }
    let least = limit.saturating_add(1);
    // Bytes that the caller holds already have arrived.
    let length = body.map_or(Some(least as u64), |body| body.discard(cancellation));
    match length {
        Some(length) if too_large => {
            NodeSmartHttpRefusal::Receive(Box::new(ReceiveError::Pack(PackError::InputLimit {
                actual: usize::try_from(length).unwrap_or(usize::MAX).max(least),
                limit,
            })))
        }
        _ => error,
    }
}

pub(super) enum BodyInput<'a> {
    /// An already-delimited request: every supplied byte must be consumed.
    Slice(&'a [u8]),
    /// A live transport: stop at HTTP completion, not transport EOF.
    Reader(&'a mut dyn Read),
}

impl BodyInput<'_> {
    /// Returns decoded payload bytes only after the complete HTTP envelope.
    /// The caller still owns RPC finalization and quarantine verification.
    pub(super) fn consume<C: ReceiveCancellation, E>(
        self,
        cancellation: &mut C,
        mut push: impl FnMut(&[u8], &mut C) -> Result<RpcProgress, E>,
    ) -> Result<u64, NodeSmartHttpRefusal>
    where
        NodeSmartHttpRefusal: From<E>,
    {
        checkpoint(cancellation)?;
        match self {
            Self::Slice(bytes) => {
                let progress = push(bytes, cancellation)?;
                exact_consumption(bytes.len(), progress)?;
                if !progress.body_complete {
                    return Err(RpcError::IncompleteRequest.into());
                }
                Ok(progress.decoded_body_bytes)
            }
            Self::Reader(reader) => {
                // Content-Length: 0 is already complete. Do not wait for a
                // socket EOF the peer cannot send before receiving its reply.
                let initial = push(&[], cancellation)?;
                if initial.body_complete {
                    return Ok(initial.decoded_body_bytes);
                }
                let mut buffer = [0_u8; READ_BYTES];
                loop {
                    checkpoint(cancellation)?;
                    let count = match reader.read(&mut buffer) {
                        Ok(0) => return Err(RpcError::IncompleteRequest.into()),
                        Ok(count) => count,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(source) => {
                            return Err(NodeSmartHttpRefusal::Io {
                                operation: "read smart HTTP body",
                                source,
                            });
                        }
                    };
                    checkpoint(cancellation)?;
                    let progress = push(&buffer[..count], cancellation)?;
                    exact_consumption(count, progress)?;
                    if progress.body_complete {
                        return Ok(progress.decoded_body_bytes);
                    }
                }
            }
        }
    }
}

fn checkpoint(cancellation: &mut impl ReceiveCancellation) -> Result<(), NodeSmartHttpRefusal> {
    if cancellation.checkpoint() {
        Ok(())
    } else {
        Err(RpcError::Cancelled.into())
    }
}

const fn exact_consumption(
    offered: usize,
    progress: RpcProgress,
) -> Result<(), NodeSmartHttpRefusal> {
    if progress.consumed != offered {
        return Err(NodeSmartHttpRefusal::TrailingRequestBytes {
            count: offered.saturating_sub(progress.consumed),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(
        decoder: &mut BodyDecoder,
        input: &[u8],
        _live: &mut impl ReceiveCancellation,
    ) -> Result<RpcProgress, RpcError> {
        let mut consumed = 0;
        while consumed < input.len() && !decoder.is_complete() {
            consumed += decoder.push(&input[consumed..])?.consumed;
        }
        Ok(RpcProgress {
            consumed,
            body_complete: decoder.is_complete(),
            decoded_body_bytes: decoder.decoded_bytes(),
        })
    }

    struct Fragments<'a> {
        bytes: &'a [u8],
        width: usize,
        interrupt: bool,
    }
    impl Read for Fragments<'_> {
        fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
            assert!(target.len() <= READ_BYTES);
            if self.interrupt {
                self.interrupt = false;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let count = self.bytes.len().min(self.width).min(target.len());
            target[..count].copy_from_slice(&self.bytes[..count]);
            self.bytes = &self.bytes[count..];
            self.interrupt = true;
            Ok(count)
        }
    }

    #[test]
    fn fixed_and_chunked_bodies_survive_every_small_fragment_width_and_interrupts() {
        for (framing, bytes) in [
            (BodyFraming::ContentLength(5), b"hello".as_slice()),
            (
                BodyFraming::Chunked,
                b"2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n".as_slice(),
            ),
        ] {
            for width in 1..=bytes.len() {
                let mut reader = Fragments {
                    bytes,
                    width,
                    interrupt: true,
                };
                let mut decoder = BodyDecoder::new(framing, HttpLimits::default()).unwrap();
                let decoded = BodyInput::Reader(&mut reader)
                    .consume(&mut || true, |bytes, live| push(&mut decoder, bytes, live))
                    .unwrap();
                assert_eq!(decoded, 5);
                assert!(reader.bytes.is_empty());
                decoder.finish().unwrap();
            }
        }
    }

    #[test]
    fn truncation_and_read_ahead_suffix_never_complete_ingress() {
        for (bytes, trailing) in [(b"hell".as_slice(), false), (b"helloNEXT".as_slice(), true)] {
            let mut reader = io::Cursor::new(bytes);
            let mut decoder =
                BodyDecoder::new(BodyFraming::ContentLength(5), HttpLimits::default()).unwrap();
            let result = BodyInput::Reader(&mut reader)
                .consume(&mut || true, |bytes, live| push(&mut decoder, bytes, live));
            if trailing {
                assert!(matches!(
                    result,
                    Err(NodeSmartHttpRefusal::TrailingRequestBytes { count: 4 })
                ));
            } else {
                assert!(matches!(result, Err(NodeSmartHttpRefusal::Rpc(error))
                    if matches!(*error, RpcError::IncompleteRequest)));
            }
        }
    }

    struct NoRead;
    impl Read for NoRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("an empty or cancelled request must not touch the transport");
        }
    }

    #[test]
    fn completion_does_not_require_socket_eof_and_cancellation_precedes_reads() {
        let mut decoder =
            BodyDecoder::new(BodyFraming::ContentLength(0), HttpLimits::default()).unwrap();
        assert_eq!(
            BodyInput::Reader(&mut NoRead)
                .consume(&mut || true, |bytes, live| push(&mut decoder, bytes, live))
                .unwrap(),
            0
        );
        let result = BodyInput::Reader(&mut NoRead)
            .consume(&mut || false, |_, _| -> Result<_, RpcError> {
                panic!("cancelled before parser work")
            });
        assert!(matches!(result, Err(NodeSmartHttpRefusal::Rpc(error))
            if matches!(*error, RpcError::Cancelled)));
        // The same guarantee after a non-empty complete body: another read
        // would block on a real Git client's still-open request connection.
        let mut reader = io::Cursor::new(b"hello").chain(NoRead);
        let mut decoder =
            BodyDecoder::new(BodyFraming::ContentLength(5), HttpLimits::default()).unwrap();
        assert_eq!(
            BodyInput::Reader(&mut reader)
                .consume(&mut || true, |bytes, live| push(&mut decoder, bytes, live))
                .unwrap(),
            5
        );
    }

    fn too_large() -> NodeSmartHttpRefusal {
        RpcError::Http(HttpError::BodyTooLarge).into()
    }

    /// The limit that a refusal names, and the length it saw.
    fn named(error: &NodeSmartHttpRefusal) -> Option<(usize, usize)> {
        match error {
            NodeSmartHttpRefusal::Receive(error) => match **error {
                ReceiveError::Pack(PackError::InputLimit { actual, limit }) => {
                    Some((actual, limit))
                }
                _ => None,
            },
            _ => None,
        }
    }

    #[test]
    fn a_refused_push_is_taken_in_to_its_end_and_not_a_byte_further() {
        let long = vec![b'x'; 3 * READ_BYTES];
        let mut chunked = format!("{:x}\r\n", long.len()).into_bytes();
        chunked.extend_from_slice(&long);
        chunked.extend_from_slice(b"\r\n2\r\nyz\r\n0\r\n\r\n");
        for (framing, bytes, length) in [
            (
                BodyFraming::ContentLength(long.len() as u64),
                &long,
                long.len(),
            ),
            (BodyFraming::Chunked, &chunked, long.len() + 2),
        ] {
            // Nothing read yet, a part of the first chunk, and everything.
            for before in [0, 5, bytes.len()] {
                let mut reader = io::Cursor::new(bytes).chain(NoRead);
                let mut body = Followed::new(&mut reader, framing);
                body.read_exact(&mut vec![0; before]).unwrap();
                let error = refused(too_large(), Some(&mut body), 100, &mut || true);
                assert_eq!(named(&error), Some((length, 100)), "{framing:?} {before}");
                assert!(
                    crate::receive_refusal::request_cause(&error)
                        .is_some_and(|text| text.contains("--receive-max-input-mib"))
                );
            }
        }
        // A request that the caller holds as a whole has arrived.
        assert_eq!(
            named(&refused(too_large(), None, 100, &mut || true)),
            Some((101, 100))
        );
    }

    #[test]
    fn a_push_whose_end_does_not_arrive_keeps_its_status() {
        let ended = |framing, bytes: &[u8], longest, live: bool| {
            let mut reader = io::Cursor::new(bytes);
            let mut body = Followed::up_to(&mut reader, framing, longest);
            let error = refused(too_large(), Some(&mut body), 1, &mut || live);
            named(&error).is_some()
        };
        let whole = BodyFraming::ContentLength(5);
        assert!(ended(whole, b"hello", 5, true));
        assert!(!ended(whole, b"hell", 5, true), "the client went away");
        assert!(!ended(whole, b"hello", 5, false), "the server stops");
        assert!(
            !ended(whole, b"hello", 4, true),
            "longer than any setting allows"
        );
        assert!(ended(
            BodyFraming::Chunked,
            b"5\r\nhello\r\n0\r\n\r\n",
            5,
            true
        ));
        assert!(!ended(
            BodyFraming::Chunked,
            b"5\r\nhello\r\n0\r\n\r\n",
            4,
            true
        ));
        assert!(
            !ended(BodyFraming::Chunked, b"zz\r\nhello", 5, true),
            "no framing"
        );
    }

    #[test]
    fn only_a_refusal_because_of_the_pack_waits_for_the_rest() {
        let mut reader = NoRead;
        let mut body = Followed::new(&mut reader, BodyFraming::ContentLength(5));
        // NoRead panics if the body is read. The first four keep a status of
        // their own; the others follow from the commands before the pack.
        for error in [
            RpcError::Http(HttpError::InvalidChunk),
            RpcError::Http(HttpError::TooManyChunks),
            RpcError::IncompleteRequest,
            RpcError::Cancelled,
            RpcError::Receive(ReceiveError::TooManyCommands { limit: 1 }),
            RpcError::Receive(ReceiveError::TooManyPushOptions { limit: 1 }),
        ] {
            let error = refused(error.into(), Some(&mut body), 1, &mut || true);
            assert!(matches!(error, NodeSmartHttpRefusal::Rpc(_)));
        }
        // These are told in words while Git still sends the pack.
        for error in [
            ReceiveError::Pack(PackError::InputLimit {
                actual: 2,
                limit: 1,
            }),
            ReceiveError::Pack(PackError::ObjectSizeLimit {
                actual: 2,
                limit: 1,
            }),
        ] {
            let mut reader = io::Cursor::new(b"hello");
            let mut body = Followed::new(&mut reader, BodyFraming::ContentLength(5));
            let error = refused(
                RpcError::Receive(error).into(),
                Some(&mut body),
                1,
                &mut || true,
            );
            assert!(matches!(error, NodeSmartHttpRefusal::Rpc(_)));
            assert_eq!(body.discard(&mut || true), Some(5));
            assert_eq!(reader.position(), 5);
        }
    }

    #[test]
    fn large_ingress_never_requests_a_body_sized_read() {
        let length = 1024 * 1024;
        let mut reader = io::repeat(b'x').take(length);
        let mut decoder =
            BodyDecoder::new(BodyFraming::ContentLength(length), HttpLimits::default()).unwrap();
        let mut pushes = 0;
        let decoded = BodyInput::Reader(&mut reader)
            .consume(&mut || true, |bytes, live| {
                assert!(bytes.len() <= READ_BYTES);
                pushes += usize::from(!bytes.is_empty());
                push(&mut decoder, bytes, live)
            })
            .unwrap();
        assert_eq!(decoded, length);
        assert_eq!(pushes, 64);
    }
}
