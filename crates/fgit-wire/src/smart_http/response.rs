//! Pull-driven native Git response bodies for an authenticated HTTP gateway.
//!
//! The caller writes each returned chunk before asking for another. The pack
//! producer is borrowed: a gateway still owns its runtime region, cancellation,
//! deadlines and drain obligations. A transport write failure must call `abort`
//! and close the HTTP stream; it must never append a successful HTTP terminator.

use super::ProtocolVersion;
use super::rpc::{RpcError, UploadReply};
use crate::receive::ReceiveCancellation;
use crate::{
    PackPayloadSource, Packet, SidebandBand, WireError, WireLimits, encode_packet, encode_packets,
    encode_sideband_64k,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Prefix,
    Pack,
    Flush,
    Complete,
    Failed,
}

/// A bounded Git body, not an HTTP encoder or canonical publication receipt.
/// Feed its chunks to `super::ResponseEncoder` and finish that encoder only
/// after this producer returns `Ok(None)`. Prefix, sideband headers, payloads
/// and the final Git flush all consume one aggregate body-byte budget.
pub struct UploadResponse<'source, Source: PackPayloadSource + ?Sized> {
    prefix: Vec<u8>,
    prefix_offset: usize,
    source: Option<&'source mut Source>,
    phase: Phase,
    limits: WireLimits,
    maximum_chunk_bytes: usize,
    maximum_response_bytes: u64,
    emitted_bytes: u64,
    sideband: bool,
    wants_pack: bool,
    saw_pack_bytes: bool,
}

/// The reply of a complete upload RPC whose pack is still being prepared
/// (frankengit-bqhn).
///
/// Upstream upload-pack writes the negotiation result and the start of the
/// packfile section, then keeps an otherwise quiet connection open with an
/// empty band-1 packet every `uploadpack.keepAlive` seconds while pack-objects
/// works. A host whose pack takes longer than that to prepare may release this
/// prefix early with [`Self::next_prefix_chunk`], send [`Self::keepalive`]
/// packets while it waits, and then [`Self::bind`] the prepared pack, or end
/// the response with [`Self::fatal`] if preparation refuses. A host that binds
/// before releasing anything produces exactly the bytes of
/// [`UploadReply::into_response`].
///
/// Only a pack that travels in sideband (protocol v2, or `side-band-64k` for
/// v0/v1) can be preceded by keepalives. Without sideband nothing may be
/// written before the pack itself, as upstream. Every released byte,
/// keepalives included, is charged to the same aggregate body budget, which
/// keeps the final flush reserved.
pub struct PendingUploadResponse {
    prefix: Vec<u8>,
    prefix_offset: usize,
    limits: WireLimits,
    maximum_chunk_bytes: usize,
    maximum_response_bytes: u64,
    emitted_bytes: u64,
    sideband: bool,
    wants_pack: bool,
    failed: bool,
}

impl UploadReply {
    /// Bind exactly the pack requested by this complete HTTP RPC. The source
    /// must be selected from the same authorized immutable repository view.
    /// It retains responsibility for pack identity, checksums and closure.
    pub fn into_response<Source: PackPayloadSource + ?Sized>(
        self,
        source: Option<&mut Source>,
        limits: WireLimits,
        maximum_response_bytes: u64,
    ) -> Result<UploadResponse<'_, Source>, RpcError> {
        limits.validate()?;
        let wants_pack = self.pack_request.is_some();
        match (wants_pack, source.is_some()) {
            (true, false) => return Err(RpcError::MissingPack),
            (false, true) => return Err(RpcError::UnexpectedPack),
            _ => {}
        }
        self.into_pending_response(limits, maximum_response_bytes)?
            .bind(source)
    }

    /// Validate this reply's response envelope before its pack exists. The
    /// pack, when one was requested, is bound later with
    /// [`PendingUploadResponse::bind`].
    pub fn into_pending_response(
        self,
        limits: WireLimits,
        maximum_response_bytes: u64,
    ) -> Result<PendingUploadResponse, RpcError> {
        limits.validate()?;
        let wants_pack = self.pack_request.is_some();
        let sideband = self.pack_request.as_ref().is_some_and(|request| {
            self.version == ProtocolVersion::V2 || request.options.sideband_64k()
        });
        // A producer sees at most one packet's worth of native bytes per poll.
        let maximum_chunk_bytes = limits
            .max_packet_bytes
            .checked_sub(5)
            .filter(|count| *count != 0)
            .ok_or(WireError::InvalidLimit {
                field: "max_packet_bytes for HTTP pack response",
            })?;
        if self.prefix.len() > limits.max_outbound_bytes {
            return Err(RpcError::OutputLimit);
        }
        let minimum = (self.prefix.len() as u64)
            .checked_add(if sideband { 4 } else { 0 })
            .ok_or(RpcError::OutputLimit)?;
        if minimum > maximum_response_bytes {
            return Err(RpcError::OutputLimit);
        }
        Ok(PendingUploadResponse {
            prefix: self.prefix,
            prefix_offset: 0,
            limits,
            maximum_chunk_bytes,
            maximum_response_bytes,
            emitted_bytes: 0,
            sideband,
            wants_pack,
            failed: false,
        })
    }
}

/// The largest band-3 message [`PendingUploadResponse::fatal`] sends. This is
/// the same bound the git-daemon session applies to its own fatal message.
const FATAL_MESSAGE_BYTES: usize = 512;

impl PendingUploadResponse {
    /// Whether keepalive packets may precede the pack: a pack was requested
    /// and travels in sideband.
    #[must_use]
    pub const fn supports_keepalive(&self) -> bool {
        self.wants_pack && self.sideband
    }

    /// Whether any byte of this response has been released.
    #[must_use]
    pub const fn started(&self) -> bool {
        self.emitted_bytes != 0
    }

    /// Bytes released for the host to write, not a socket delivery receipt.
    #[must_use]
    pub const fn emitted_bytes(&self) -> u64 {
        self.emitted_bytes
    }

    /// Release the next chunk of the negotiation prefix (ACK/NAK, or the v2
    /// sections up to `packfile`), at most one packet's worth, exactly as
    /// [`UploadResponse`] would. `Ok(None)` once the whole prefix is out.
    /// Refused with [`RpcError::KeepaliveUnavailable`] unless
    /// [`Self::supports_keepalive`].
    pub fn next_prefix_chunk(&mut self) -> Result<Option<Vec<u8>>, RpcError> {
        self.usable()?;
        if self.prefix_offset >= self.prefix.len() {
            self.prefix = Vec::new();
            return Ok(None);
        }
        let count = (self.prefix.len() - self.prefix_offset).min(self.limits.max_packet_bytes);
        self.charge(count, true)?;
        let end = self.prefix_offset + count;
        let mut output = Vec::new();
        if output.try_reserve_exact(count).is_err() {
            self.failed = true;
            return Err(WireError::AllocationFailure.into());
        }
        output.extend_from_slice(&self.prefix[self.prefix_offset..end]);
        self.prefix_offset = end;
        if end == self.prefix.len() {
            self.prefix = Vec::new();
        }
        Ok(Some(output))
    }

    /// One empty band-1 packet (`0005\x01`), upstream's keepalive. It is valid
    /// only after the whole prefix has been released.
    pub fn keepalive(&mut self) -> Result<Vec<u8>, RpcError> {
        self.released()?;
        let packet = encode_packet(&Packet::Data(vec![1]), &self.limits)?;
        self.charge(packet.len(), true)?;
        Ok(packet)
    }

    /// End a released response whose pack could not be prepared. Upstream
    /// does this when pack-objects fails: one band-3 message, which a stock
    /// client reports as a remote error, then the closing flush. NUL, CR and
    /// LF become spaces, and the text is cut to 512 bytes. The response is
    /// spent afterwards and cannot bind a pack.
    pub fn fatal(&mut self, message: &[u8]) -> Result<Vec<u8>, RpcError> {
        self.released()?;
        let sanitized: Vec<u8> = message
            .iter()
            .map(|byte| match byte {
                0 | b'\r' | b'\n' => b' ',
                other => *other,
            })
            .take(FATAL_MESSAGE_BYTES)
            .collect();
        let mut packets = encode_sideband_64k(SidebandBand::Fatal, &sanitized, &self.limits)?;
        packets.push(Packet::Flush);
        let bytes = encode_packets(&packets, &self.limits)?;
        self.charge(bytes.len(), false)?;
        self.failed = true;
        Ok(bytes)
    }

    /// Bind the prepared pack, continuing exactly where the released prefix
    /// stopped. The source must come from the same authorized immutable
    /// repository view as the reply.
    pub fn bind<Source: PackPayloadSource + ?Sized>(
        self,
        source: Option<&mut Source>,
    ) -> Result<UploadResponse<'_, Source>, RpcError> {
        if self.failed {
            return Err(RpcError::FailedRequest);
        }
        match (self.wants_pack, source.is_some()) {
            (true, false) => return Err(RpcError::MissingPack),
            (false, true) => return Err(RpcError::UnexpectedPack),
            _ => {}
        }
        Ok(UploadResponse {
            prefix: self.prefix,
            prefix_offset: self.prefix_offset,
            source,
            phase: Phase::Prefix,
            limits: self.limits,
            maximum_chunk_bytes: self.maximum_chunk_bytes,
            maximum_response_bytes: self.maximum_response_bytes,
            emitted_bytes: self.emitted_bytes,
            sideband: self.sideband,
            wants_pack: self.wants_pack,
            saw_pack_bytes: false,
        })
    }

    const fn usable(&self) -> Result<(), RpcError> {
        if self.failed {
            return Err(RpcError::FailedRequest);
        }
        if !self.supports_keepalive() {
            return Err(RpcError::KeepaliveUnavailable);
        }
        Ok(())
    }

    fn released(&self) -> Result<(), RpcError> {
        self.usable()?;
        if self.prefix_offset < self.prefix.len() || self.emitted_bytes == 0 {
            return Err(RpcError::KeepaliveUnavailable);
        }
        Ok(())
    }

    fn charge(&mut self, count: usize, reserve_flush: bool) -> Result<(), RpcError> {
        let charged = charge(
            self.emitted_bytes,
            self.maximum_response_bytes,
            count,
            reserve_flush,
        );
        match charged {
            Ok(next) => {
                self.emitted_bytes = next;
                Ok(())
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }
}

/// The aggregate body budget shared by a pending and a bound response.
fn charge(
    emitted_bytes: u64,
    maximum_response_bytes: u64,
    count: usize,
    reserve_flush: bool,
) -> Result<u64, RpcError> {
    let next = emitted_bytes
        .checked_add(count as u64)
        .ok_or(RpcError::OutputLimit)?;
    let required = next
        .checked_add(if reserve_flush { 4 } else { 0 })
        .ok_or(RpcError::OutputLimit)?;
    if required > maximum_response_bytes {
        return Err(RpcError::OutputLimit);
    }
    Ok(next)
}

impl<Source: PackPayloadSource + ?Sized> UploadResponse<'_, Source> {
    /// Bytes released for the host to write, not a socket delivery receipt.
    #[must_use]
    pub const fn emitted_bytes(&self) -> u64 {
        self.emitted_bytes
    }

    /// Explicitly poison the response after a transport write failure. This
    /// releases the source borrow but does not discharge its owner's runtime
    /// obligations. No later poll can produce a successful Git trailer.
    pub fn abort(&mut self) {
        self.phase = Phase::Failed;
        self.prefix = Vec::new();
        self.source = None;
    }

    /// Pull one bounded body chunk with cooperative cancellation. The pack
    /// source is never polled while prefix bytes are still pending and is not
    /// polled again until the caller requests another chunk.
    pub fn next_chunk<C: ReceiveCancellation>(
        &mut self,
        cancellation: &mut C,
    ) -> Result<Option<Vec<u8>>, RpcError> {
        let previously_emitted = self.emitted_bytes;
        let result = self.next_inner(cancellation);
        if result.is_err() {
            self.emitted_bytes = previously_emitted;
            self.abort();
        }
        result
    }

    fn next_inner<C: ReceiveCancellation>(
        &mut self,
        cancellation: &mut C,
    ) -> Result<Option<Vec<u8>>, RpcError> {
        if self.phase == Phase::Failed {
            return Err(RpcError::FailedRequest);
        }
        if self.phase == Phase::Complete {
            return Ok(None);
        }
        if !cancellation.checkpoint() {
            return Err(RpcError::Cancelled);
        }
        if self.phase == Phase::Prefix {
            if self.prefix_offset < self.prefix.len() {
                let count =
                    (self.prefix.len() - self.prefix_offset).min(self.limits.max_packet_bytes);
                self.charge(count, self.sideband)?;
                let end = self.prefix_offset + count;
                let mut output = Vec::new();
                output
                    .try_reserve_exact(count)
                    .map_err(|_| WireError::AllocationFailure)?;
                output.extend_from_slice(&self.prefix[self.prefix_offset..end]);
                self.prefix_offset = end;
                if end == self.prefix.len() {
                    self.prefix = Vec::new();
                }
                return Ok(Some(output));
            }
            self.prefix = Vec::new();
            self.phase = if self.wants_pack {
                Phase::Pack
            } else {
                Phase::Complete
            };
        }
        if self.phase == Phase::Pack {
            let source = self.source.as_mut().ok_or(RpcError::MissingPack)?;
            let next = source.next_chunk(self.maximum_chunk_bytes)?;
            if !cancellation.checkpoint() {
                return Err(RpcError::Cancelled);
            }
            if let Some(chunk) = next {
                if chunk.is_empty() {
                    return Err(RpcError::EmptyPackChunk);
                }
                if chunk.len() > self.maximum_chunk_bytes {
                    return Err(WireError::PackChunkTooLarge {
                        observed: chunk.len(),
                        limit: self.maximum_chunk_bytes,
                    }
                    .into());
                }
                self.saw_pack_bytes = true;
                if self.sideband {
                    let count = chunk.len().checked_add(5).ok_or(RpcError::OutputLimit)?;
                    self.charge(count, true)?;
                    let mut payload = Vec::new();
                    payload
                        .try_reserve_exact(chunk.len() + 1)
                        .map_err(|_| WireError::AllocationFailure)?;
                    payload.push(1);
                    payload.extend(chunk);
                    return Ok(Some(encode_packet(&Packet::Data(payload), &self.limits)?));
                }
                self.charge(chunk.len(), false)?;
                return Ok(Some(chunk));
            }
            self.source = None;
            if !self.saw_pack_bytes {
                return Err(RpcError::MissingPack);
            }
            self.phase = if self.sideband {
                Phase::Flush
            } else {
                Phase::Complete
            };
        }
        if self.phase == Phase::Flush {
            self.charge(4, false)?;
            self.phase = Phase::Complete;
            // HTTP carries the native flush. The 0002 marker belongs to the
            // remote helper's IPC boundary, not this HTTP response body.
            return Ok(Some(encode_packet(&Packet::Flush, &self.limits)?));
        }
        Ok(None)
    }

    fn charge(&mut self, count: usize, reserve_flush: bool) -> Result<(), RpcError> {
        self.emitted_bytes = charge(
            self.emitted_bytes,
            self.maximum_response_bytes,
            count,
            reserve_flush,
        )?;
        Ok(())
    }
}
