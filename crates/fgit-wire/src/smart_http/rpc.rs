//! Native Git services over bounded, decoded HTTP request bodies.
//!
//! The gateway authenticates and resolves an immutable repository view BEFORE
//! constructing either adapter. These types do not own a listener, credentials,
//! route authority or runtime. Every RPC gets a new machine; no Git protocol
//! state leaks between HTTP requests. Pack construction and receive admission
//! are withheld until both HTTP framing and Git request grammar are complete.

mod gzip;

use std::fmt::{self, Display, Formatter};

use super::{
    BodyDecoder, BodyFraming, ContentEncoding, HttpError, HttpLimits, Operation, ProtocolVersion,
    RequestHead, Service, discovery_prefix,
};
use crate::receive::{
    ReceiveCancellation, ReceiveCompletion, ReceiveContext, ReceiveError, ReceiveEvent,
    ReceivePack, ReceiveQuarantine, ReceiveQuarantineHandoff, ReceiveRequest,
    advertise_receive_pack,
};
use crate::{
    AdvertisedRef, Capabilities, LegacyUploadPack, PackRequest, Packet, PktLineDecoder, Transition,
    UploadPackRepository, UploadPackVersion, V1Advertisement, V2UploadPack, WireError, WireEvent,
    WireLimits, encode_packet,
};

/// The structured error retains its owning protocol's refusal. HTTP-facing
/// diagnostics must not reflect the nested client text before authorization.
#[derive(Debug)]
pub enum RpcError {
    Http(HttpError),
    Wire(WireError),
    Receive(ReceiveError),
    WrongOperation,
    IncompleteRequest,
    MultipleCommands,
    FailedRequest,
    Cancelled,
    OutputLimit,
    MissingPack,
    UnexpectedPack,
    EmptyPackChunk,
    /// A pending response was asked for early output it cannot carry: its
    /// pack does not travel in sideband, or keepalive or fatal output was
    /// requested before the whole prefix had been released (frankengit-bqhn).
    KeepaliveUnavailable,
}
impl Display for RpcError {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        out.write_str("smart HTTP Git service refused the operation")
    }
}
impl std::error::Error for RpcError {}
impl From<HttpError> for RpcError {
    fn from(e: HttpError) -> Self {
        Self::Http(e)
    }
}
impl From<WireError> for RpcError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}
impl From<ReceiveError> for RpcError {
    fn from(e: ReceiveError) -> Self {
        Self::Receive(e)
    }
}

/// Only framing progress escapes a still-unvalidated request. `consumed` stops
/// at this HTTP message's boundary; any pipelined suffix remains the host's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcProgress {
    pub consumed: usize,
    pub body_complete: bool,
    pub decoded_body_bytes: u64,
}

fn checkpoint<C: ReceiveCancellation>(cancellation: &mut C) -> Result<(), RpcError> {
    if cancellation.checkpoint() {
        Ok(())
    } else {
        Err(RpcError::Cancelled)
    }
}
fn body_for(
    request: &RequestHead<'_>,
    service: Service,
    limits: HttpLimits,
) -> Result<BodyDecoder, RpcError> {
    if request.operation != Operation::Rpc(service) {
        return Err(RpcError::WrongOperation);
    }
    if request.body == BodyFraming::Empty {
        return Err(HttpError::LengthRequired.into());
    }
    if service != Service::UploadPack && request.content_encoding != ContentEncoding::Identity {
        return Err(HttpError::UnsupportedContentEncoding.into());
    }
    Ok(BodyDecoder::new(request.body, limits)?)
}
fn append_packets(
    output: &mut Vec<u8>,
    packets: &[Packet],
    limits: &WireLimits,
) -> Result<(), RpcError> {
    for packet in packets {
        let count = match packet {
            Packet::Data(data) => data.len().checked_add(4),
            _ => Some(4),
        }
        .ok_or(RpcError::OutputLimit)?;
        let next = output
            .len()
            .checked_add(count)
            .ok_or(RpcError::OutputLimit)?;
        if next > limits.max_outbound_bytes {
            return Err(RpcError::OutputLimit);
        }
        output
            .try_reserve(count)
            .map_err(|_| WireError::AllocationFailure)?;
        output.extend_from_slice(&encode_packet(packet, limits)?);
    }
    Ok(())
}

enum UploadMachine {
    Legacy(LegacyUploadPack),
    V2(V2UploadPack),
    Failed,
}

/// Git's remote-curl probes either service with one flush packet before a
/// large RPC. Hold only a matching prefix, independently of transport/inflate
/// fragmentation. A mismatch or any suffix releases the original bytes to
/// the ordinary parser; only a fully validated HTTP body can be a probe.
struct ProbeBody {
    matched: Option<usize>,
}

const PROBE_BODY: &[u8] = b"0000";

impl ProbeBody {
    const fn new() -> Self {
        Self { matched: Some(0) }
    }

    fn push<'input>(&mut self, input: &'input [u8]) -> Option<(&'static [u8], &'input [u8])> {
        let Some(matched) = self.matched else {
            return Some((&[], input));
        };
        if PROBE_BODY[matched..].starts_with(input) {
            self.matched = Some(matched + input.len());
            return None;
        }
        self.matched = None;
        Some((&PROBE_BODY[..matched], input))
    }

    const fn is_probe(&self) -> bool {
        matches!(self.matched, Some(4))
    }

    fn take_prefix(&mut self) -> &'static [u8] {
        &PROBE_BODY[..self.matched.take().unwrap_or(0)]
    }
}

/// One HTTP upload-pack request over one immutable, pre-authorized view.
/// No outer fetch-pack IPC envelope is parsed here: HTTP carries raw Git
/// pkt-lines. The returned reply contains no pack until the caller builds it.
pub struct UploadRpc<'repo, R: UploadPackRepository> {
    repository: &'repo R,
    body: BodyDecoder,
    gzip: Option<gzip::GzipDecoder>,
    decoder: PktLineDecoder,
    machine: UploadMachine,
    version: ProtocolVersion,
    limits: WireLimits,
    output: Vec<u8>,
    pack_request: Option<PackRequest>,
    command_complete: bool,
    probe: ProbeBody,
}
impl<'repo, R: UploadPackRepository> UploadRpc<'repo, R> {
    /// `selected_version` is the host's negotiated version. Capabilities must
    /// match its discovery response and the exact repository profile.
    pub fn new(
        request: &RequestHead<'_>,
        selected_version: ProtocolVersion,
        capabilities: Capabilities,
        repository: &'repo R,
        wire_limits: WireLimits,
        http_limits: HttpLimits,
    ) -> Result<Self, RpcError> {
        let body = body_for(request, Service::UploadPack, http_limits)?;
        let decoder = PktLineDecoder::new(wire_limits.clone())?;
        let gzip = match request.content_encoding {
            ContentEncoding::Identity => None,
            ContentEncoding::Gzip => Some(gzip::GzipDecoder::new(http_limits)?),
        };
        let machine = match selected_version {
            ProtocolVersion::V0 | ProtocolVersion::V1 => {
                let version = if selected_version == ProtocolVersion::V0 {
                    UploadPackVersion::V0
                } else {
                    UploadPackVersion::V1
                };
                UploadMachine::Legacy(
                    LegacyUploadPack::new(version, capabilities, wire_limits.clone())?
                        .with_stateless_http_rounds()
                        .with_shallow_updates(),
                )
            }
            ProtocolVersion::V2 => UploadMachine::V2(
                V2UploadPack::new(capabilities, wire_limits.clone())?
                    .with_stateless_http_rounds()
                    .with_shallow_updates(),
            ),
        };
        Ok(Self {
            repository,
            body,
            gzip,
            decoder,
            machine,
            version: selected_version,
            limits: wire_limits,
            output: Vec::new(),
            pack_request: None,
            command_complete: false,
            probe: ProbeBody::new(),
        })
    }

    /// Feed HTTP body bytes, including chunk framing when selected. No pack
    /// request, ref response, or mutation handoff escapes this method.
    pub fn push<C: ReceiveCancellation>(
        &mut self,
        input: &[u8],
        cancellation: &mut C,
    ) -> Result<RpcProgress, RpcError> {
        let result = self.push_inner(input, cancellation);
        if result.is_err() {
            self.machine = UploadMachine::Failed;
            self.output = Vec::new();
            self.pack_request = None;
            self.gzip = None;
        }
        result
    }

    fn push_inner<C: ReceiveCancellation>(
        &mut self,
        input: &[u8],
        cancellation: &mut C,
    ) -> Result<RpcProgress, RpcError> {
        if matches!(self.machine, UploadMachine::Failed) {
            return Err(RpcError::FailedRequest);
        }
        checkpoint(cancellation)?;
        let mut consumed = 0;
        while consumed < input.len() && !self.body.is_complete() {
            checkpoint(cancellation)?;
            let step = self.body.push(&input[consumed..])?;
            consumed += step.consumed;
            if !step.data.is_empty() {
                self.accept_encoded_payload(step.data, cancellation)?;
            }
        }
        if self.body.is_complete()
            && let Some(gzip) = &mut self.gzip
        {
            gzip.finish(cancellation)?;
        }
        checkpoint(cancellation)?;
        Ok(RpcProgress {
            consumed,
            body_complete: self.body.is_complete(),
            decoded_body_bytes: self.gzip.as_ref().map_or_else(
                || self.body.decoded_bytes(),
                gzip::GzipDecoder::decoded_bytes,
            ),
        })
    }

    fn accept_encoded_payload<C: ReceiveCancellation>(
        &mut self,
        payload: &[u8],
        cancellation: &mut C,
    ) -> Result<(), RpcError> {
        if self.gzip.is_none() {
            return self.accept_payload(payload, cancellation);
        }
        // A caller can offer an entire HTTP body in one push. Bound inflater
        // input and drain each tentative output before accepting more input.
        for fragment in payload.chunks(gzip::INPUT_CHUNK_BYTES) {
            checkpoint(cancellation)?;
            let decoded = self
                .gzip
                .as_mut()
                .ok_or(RpcError::FailedRequest)?
                .push(fragment, cancellation)?;
            if !decoded.is_empty() {
                self.accept_payload(&decoded, cancellation)?;
            }
        }
        Ok(())
    }

    fn accept_payload<C: ReceiveCancellation>(
        &mut self,
        payload: &[u8],
        cancellation: &mut C,
    ) -> Result<(), RpcError> {
        let Some((prefix, payload)) = self.probe.push(payload) else {
            return Ok(());
        };
        if !prefix.is_empty() {
            self.accept_command_payload(prefix, cancellation)?;
        }
        if !payload.is_empty() {
            self.accept_command_payload(payload, cancellation)?;
        }
        Ok(())
    }

    fn accept_command_payload<C: ReceiveCancellation>(
        &mut self,
        payload: &[u8],
        cancellation: &mut C,
    ) -> Result<(), RpcError> {
        if self.command_complete {
            return Err(RpcError::MultipleCommands);
        }
        // Bound each decoder push regardless of the HTTP framework's chunk size.
        // A many-megabyte HTTP chunk never becomes one packet-decoder allocation.
        let decoder_chunk_bytes = self
            .limits
            .max_packet_bytes
            .min(self.limits.max_packets_per_push.saturating_mul(4));
        for fragment in payload.chunks(decoder_chunk_bytes) {
            checkpoint(cancellation)?;
            let packets = self.decoder.push(fragment)?;
            for packet in packets {
                checkpoint(cancellation)?;
                if self.command_complete {
                    return Err(RpcError::MultipleCommands);
                }
                let transition = match &mut self.machine {
                    UploadMachine::Legacy(machine) => {
                        machine.push_packet(&packet, self.repository)?
                    }
                    UploadMachine::V2(machine) => machine.push_packet(&packet, self.repository)?,
                    UploadMachine::Failed => return Err(RpcError::FailedRequest),
                };
                self.accept_transition(transition)?;
                let negotiation_complete = match &self.machine {
                    UploadMachine::Legacy(machine) => machine.is_http_negotiation_complete(),
                    UploadMachine::V2(machine) => machine.is_http_negotiation_complete(),
                    UploadMachine::Failed => false,
                };
                self.command_complete |= negotiation_complete;
            }
            // Reject even a partial second command following a complete first
            // one. A successful first command cannot hide a trailing bad frame.
            if self.command_complete {
                self.decoder.finish()?;
            }
        }
        Ok(())
    }

    fn accept_transition(&mut self, transition: Transition) -> Result<(), RpcError> {
        let sideband_all = matches!(&self.machine, UploadMachine::V2(machine)
            if machine.options.sideband_all());
        if sideband_all {
            for packet in transition.output {
                let packet = match packet {
                    Packet::Data(data) => {
                        let count = data.len().checked_add(1).ok_or(RpcError::OutputLimit)?;
                        let mut framed = Vec::new();
                        framed
                            .try_reserve_exact(count)
                            .map_err(|_| WireError::AllocationFailure)?;
                        framed.push(1);
                        framed.extend_from_slice(&data);
                        Packet::Data(framed)
                    }
                    control => control,
                };
                append_packets(&mut self.output, &[packet], &self.limits)?;
            }
        } else {
            append_packets(&mut self.output, &transition.output, &self.limits)?;
        }
        for event in transition.events {
            match event {
                WireEvent::PackRequested(request) => {
                    if self.command_complete {
                        return Err(RpcError::MultipleCommands);
                    }
                    self.pack_request = Some(request);
                    self.command_complete = true;
                }
                WireEvent::LsRefs { .. } | WireEvent::ObjectInfo { .. } => {
                    if self.command_complete {
                        return Err(RpcError::MultipleCommands);
                    }
                    self.command_complete = true;
                }
                WireEvent::Common(_) => {}
            }
        }
        Ok(())
    }

    /// Consume the request exactly once. HTTP termination is checked before
    /// producing a pack request or making any response bytes available.
    pub fn finish<C: ReceiveCancellation>(
        mut self,
        cancellation: &mut C,
    ) -> Result<UploadReply, RpcError> {
        if matches!(self.machine, UploadMachine::Failed) {
            return Err(RpcError::FailedRequest);
        }
        checkpoint(cancellation)?;
        self.body.finish()?;
        if let Some(gzip) = &mut self.gzip {
            gzip.finish(cancellation)?;
        }
        let is_probe = self.probe.is_probe();
        if !is_probe {
            let prefix = self.probe.take_prefix();
            if !prefix.is_empty() {
                self.accept_command_payload(prefix, cancellation)?;
            }
        }
        self.decoder.finish()?;
        if !is_probe {
            match &self.machine {
                UploadMachine::Legacy(machine) => machine.finish_stateless_http_round()?,
                UploadMachine::V2(_) if self.command_complete => {}
                UploadMachine::V2(_) => return Err(RpcError::IncompleteRequest),
                UploadMachine::Failed => return Err(RpcError::FailedRequest),
            }
        }
        checkpoint(cancellation)?;
        Ok(UploadReply {
            version: self.version,
            prefix: self.output,
            pack_request: self.pack_request,
        })
    }
}

/// A complete, bounded request. A successful reply is not repository authority;
/// the caller must build any requested pack from the same authorized snapshot.
#[derive(Debug)]
pub struct UploadReply {
    pub(super) version: ProtocolVersion,
    pub(super) prefix: Vec<u8>,
    pub(super) pack_request: Option<PackRequest>,
}
impl UploadReply {
    #[must_use]
    pub const fn version(&self) -> ProtocolVersion {
        self.version
    }
    #[must_use]
    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }
    #[must_use]
    pub const fn pack_request(&self) -> Option<&PackRequest> {
        self.pack_request.as_ref()
    }
}

/// HTTP receive-pack body decoder composed with the real native quarantine.
/// Parsing may stage only the native transaction-local quarantine; the caller's
/// handoff is unavailable until `finish_with_handoff` or `into_quarantine`
/// validates the complete HTTP message boundary.
pub struct ReceiveRpc {
    body: BodyDecoder,
    machine: Option<ReceivePack>,
    chunk_bytes: usize,
    /// The parsed command list. It is disclosed only once the handoff has
    /// refused the fully received request (frankengit-87c7).
    request: Option<Box<ReceiveRequest>>,
    refused: bool,
    probe: ProbeBody,
}

impl ReceiveRpc {
    pub fn new(
        request: &RequestHead<'_>,
        selected_version: ProtocolVersion,
        context: ReceiveContext,
        http_limits: HttpLimits,
    ) -> Result<Self, RpcError> {
        if selected_version == ProtocolVersion::V2 {
            return Err(HttpError::UnsupportedVersion.into());
        }
        let body = body_for(request, Service::ReceivePack, http_limits)?;
        let chunk_bytes = context
            .limits
            .wire
            .max_packet_bytes
            .min(context.limits.wire.max_packets_per_push.saturating_mul(4));
        let machine = Some(ReceivePack::new(context)?);
        Ok(Self {
            body,
            machine,
            chunk_bytes,
            request: None,
            refused: false,
            probe: ProbeBody::new(),
        })
    }

    /// Applies the native receive parser's optional bounded raw-pack custody
    /// policy. HTTP framing must still finish before any handoff sees it.
    #[must_use]
    pub fn with_pack_retention(mut self, max_bytes: usize) -> Self {
        self.machine = self
            .machine
            .map(|machine| machine.with_pack_retention(max_bytes));
        self
    }

    /// Whether the complete body was exactly one flush packet: git's
    /// remote-curl sends it alone before any request larger than
    /// http.postBuffer and requires HTTP 200. git-http-backend's receive-pack
    /// reads no command and answers with an empty result, so the host answers
    /// it without quarantine, admission or any binding (frankengit-wh86).
    #[must_use]
    pub const fn is_probe(&self) -> bool {
        self.machine.is_some() && self.probe.is_probe() && self.body.is_complete()
    }

    pub fn push<C: ReceiveCancellation>(
        &mut self,
        input: &[u8],
        cancellation: &mut C,
    ) -> Result<RpcProgress, RpcError> {
        self.push_with_intake(input, cancellation, || Ok(()))
    }

    /// Runs the host's intake check once, when decoded payload first differs
    /// from a flush-only probe, before feeding any bytes to the Git parser.
    /// A refusal invalidates the machine exactly like a framing error.
    pub fn push_with_intake<C, E>(
        &mut self,
        input: &[u8],
        cancellation: &mut C,
        intake: impl FnMut() -> Result<(), E>,
    ) -> Result<RpcProgress, E>
    where
        C: ReceiveCancellation,
        E: From<RpcError>,
    {
        let result = self.push_inner(input, cancellation, intake);
        if result.is_err() {
            self.machine = None;
        }
        result
    }
    fn push_inner<C: ReceiveCancellation, E: From<RpcError>>(
        &mut self,
        input: &[u8],
        cancellation: &mut C,
        mut intake: impl FnMut() -> Result<(), E>,
    ) -> Result<RpcProgress, E> {
        let machine = self.machine.as_mut().ok_or(RpcError::FailedRequest)?;
        checkpoint(cancellation)?;
        let mut consumed = 0;
        while consumed < input.len() && !self.body.is_complete() {
            checkpoint(cancellation)?;
            let step = self.body.push(&input[consumed..]).map_err(RpcError::from)?;
            consumed += step.consumed;
            for fragment in step.data.chunks(self.chunk_bytes) {
                checkpoint(cancellation)?;
                let checking_probe = self.probe.matched.is_some();
                let Some((prefix, fragment)) = self.probe.push(fragment) else {
                    continue;
                };
                if checking_probe {
                    intake()?;
                }
                // The parsed request stays private until HTTP and pack
                // validation, and is disclosed only to report a refusal.
                let mut feed = |bytes: &[u8]| -> Result<(), RpcError> {
                    if bytes.is_empty() {
                        return Ok(());
                    }
                    for event in machine.push_bytes(bytes).map_err(RpcError::from)?.events {
                        if let ReceiveEvent::RequestReady(request) = event {
                            self.request = Some(request);
                        }
                    }
                    Ok(())
                };
                feed(prefix)?;
                feed(fragment)?;
            }
        }
        checkpoint(cancellation)?;
        Ok(RpcProgress {
            consumed,
            body_complete: self.body.is_complete(),
            decoded_body_bytes: self.body.decoded_bytes(),
        })
    }
    /// The original handoff's outcome is returned unchanged. In particular,
    /// cancellation after a publishing handoff is not rewritten as non-commit.
    /// A request finishes at most once; a second call is a failed request.
    pub fn finish_with_handoff<H: ReceiveQuarantineHandoff, C: ReceiveCancellation>(
        &mut self,
        handoff: &mut H,
        cancellation: &mut C,
    ) -> Result<ReceiveCompletion, RpcError> {
        let mut machine = self.machine.take().ok_or(RpcError::FailedRequest)?;
        checkpoint(cancellation)?;
        self.body.finish()?;
        let prefix = self.probe.take_prefix();
        if !prefix.is_empty() {
            // A caller that does not answer probes refuses one as before.
            machine.push_bytes(prefix)?;
        }
        checkpoint(cancellation)?;
        let finished = machine.finish_with_handoff(handoff, cancellation);
        self.refused = matches!(finished, Err(ReceiveError::AuthoritativeRefusal(_)));
        Ok(finished?)
    }

    /// Finish the HTTP envelope and native structural quarantine before the
    /// host acquires writer capacity or selects an authority basis.
    ///
    /// This consumes the RPC, preserving one owner for the decoded pack.
    /// Incomplete HTTP framing, corrupt packs, resource refusals and
    /// cancellation cannot yield a handoff owner. The returned command list
    /// is non-authoritative; only its later native handoff may validate it.
    pub fn into_quarantine<C: ReceiveCancellation>(
        mut self,
        cancellation: &mut C,
    ) -> Result<ReceiveQuarantine, RpcError> {
        let mut machine = self.machine.take().ok_or(RpcError::FailedRequest)?;
        checkpoint(cancellation)?;
        self.body.finish()?;
        let prefix = self.probe.take_prefix();
        if !prefix.is_empty() {
            // A caller that does not answer probes refuses one as before.
            machine.push_bytes(prefix)?;
        }
        checkpoint(cancellation)?;
        Ok(machine.into_quarantine(cancellation)?)
    }

    /// The fully received request that the handoff refused with an
    /// authoritative verdict, so the caller can report that verdict per
    /// command. `None` before [`Self::finish_with_handoff`] and after every
    /// other outcome: framing, cancellation and success disclose nothing.
    #[must_use]
    pub fn refused_request(&self) -> Option<&ReceiveRequest> {
        self.request.as_deref().filter(|_| self.refused)
    }
}

/// Generate discovery through the native advertisement encoders. The complete
/// body, including service/version preludes, shares one outbound byte ceiling.
pub fn upload_discovery(
    repository: &impl UploadPackRepository,
    capabilities: Capabilities,
    version: ProtocolVersion,
    limits: &WireLimits,
) -> Result<Vec<u8>, RpcError> {
    let _ = PktLineDecoder::new(limits.clone())?;
    let packets = if version == ProtocolVersion::V2 {
        capabilities.encode_v2_advertisement(limits)?
    } else {
        // Validate count/identity/order before cloning potentially large refs.
        crate::validate_advertised_refs(
            repository.advertised_refs(),
            repository.object_format(),
            limits,
        )?;
        let mut refs = Vec::new();
        refs.try_reserve_exact(repository.advertised_refs().len())
            .map_err(|_| WireError::AllocationFailure)?;
        refs.extend_from_slice(repository.advertised_refs());
        let mut advertisement =
            V1Advertisement::new(refs, capabilities, repository.object_format(), limits)?;
        advertisement.version_one_prelude = version == ProtocolVersion::V1;
        advertisement.encode(limits)?
    };
    discovery_body(Service::UploadPack, version, &packets, limits)
}

pub fn receive_discovery(
    refs: Vec<AdvertisedRef>,
    context: &ReceiveContext,
    version: ProtocolVersion,
) -> Result<Vec<u8>, RpcError> {
    if version == ProtocolVersion::V2 {
        return Err(HttpError::UnsupportedVersion.into());
    }
    let mut packets = Vec::new();
    if version == ProtocolVersion::V1 {
        packets.push(Packet::Data(b"version 1\n".to_vec()));
    }
    packets.extend(advertise_receive_pack(refs, context)?);
    discovery_body(
        Service::ReceivePack,
        version,
        &packets,
        &context.limits.wire,
    )
}
fn discovery_body(
    service: Service,
    version: ProtocolVersion,
    packets: &[Packet],
    limits: &WireLimits,
) -> Result<Vec<u8>, RpcError> {
    let prefix = discovery_prefix(service, version)?;
    if prefix.len() > limits.max_outbound_bytes {
        return Err(RpcError::OutputLimit);
    }
    let mut output = Vec::new();
    output
        .try_reserve(prefix.len())
        .map_err(|_| WireError::AllocationFailure)?;
    output.extend_from_slice(prefix);
    append_packets(&mut output, packets, limits)?;
    Ok(output)
}
