#![forbid(unsafe_code)]
//! Canonical length-prefixed binary RPC framing (`FGAD` v1) with SHA-256
//! frame integrity verification for peer consensus and client authority RPCs.

use std::io::{self, Read, Write};

use fgit_authority::{
    AmbiguityReason, AuthenticatedHead, AuthorityFailure, AuthorityRefusal, AuthorityVersionToken,
    CasOutcome, HeadInit, HeadKey, HeadRead, HeadReadReceipt, ImmutableKey, ImmutableRead,
    KeyError, PutOutcome, StoreInstanceId, VERSION_TOKEN_BYTES,
};
use fgit_crypto::sha256_digest;
use fgit_types::HeadGeneration;

use crate::state_machine::ReplicatedCommand;
use crate::wal::LogEntry;

/// Wire magic identifying `fgit-authorityd` v1 binary RPC frames.
pub const FRAME_MAGIC: [u8; 4] = *b"FGAD";
/// Wire protocol version.
pub const FRAME_VERSION: u16 = 1;
/// Hard per-frame byte ceiling (32 MiB) enforced before allocation.
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
/// Maximum number of log entries per `AppendEntries` RPC.
pub const MAX_APPEND_ENTRIES: usize = 1024;
/// Maximum number of outcome keys in one atomic `PublishHeadWithOutcomes`.
pub const MAX_OUTCOMES_PER_PUBLISH: usize = 4096;

/// Explicit §5.4 publication epoch status reported for cluster writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationEpoch {
    /// Entry appended locally before quorum replication completes.
    Staged,
    /// Entry replicated to majority quorum and applied to state machine.
    Visible,
    /// Majority quorum WAL `fsync` confirmed and acknowledged to caller.
    Durable,
}

impl PublicationEpoch {
    /// Stable lowercase string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Visible => "visible",
            Self::Durable => "durable",
        }
    }
}

/// Read-only operational snapshot returned by `ClusterStatus`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClusterStatusSnapshot {
    pub node_id: u64,
    pub term: u64,
    pub role_code: u8, // 0=follower, 1=candidate, 2=leader
    pub leader_id: Option<u64>,
    pub commit_index: u64,
    pub last_log_index: u64,
    pub last_applied: u64,
    pub last_epoch: PublicationEpoch,
    pub highest_acked_head_generation: u64,
}

/// Envelope multiplexing peer consensus RPCs and client authority RPCs on one port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireRequest {
    Peer(PeerRequest),
    Client(ClientRequest),
}

/// Response envelope corresponding to [`WireRequest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireResponse {
    Peer(PeerResponse),
    Client(ClientResponse),
}

/// Consensus peer RPC requests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerRequest {
    RequestVote {
        term: u64,
        candidate_id: u64,
        last_log_index: u64,
        last_log_term: u64,
    },
    AppendEntries {
        term: u64,
        leader_id: u64,
        prev_log_index: u64,
        prev_log_term: u64,
        entries: Vec<LogEntry>,
        leader_commit: u64,
        highest_acked_generations: Vec<(HeadKey, HeadGeneration)>,
    },
}

/// Consensus peer RPC responses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerResponse {
    RequestVoteReply {
        term: u64,
        vote_granted: bool,
    },
    AppendEntriesReply {
        term: u64,
        success: bool,
        match_index: u64,
    },
}

/// Client `AuthorityStore` RPC requests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientRequest {
    PutIfAbsent {
        key: ImmutableKey,
        body: Vec<u8>,
    },
    ReadImmutable {
        key: ImmutableKey,
    },
    InitializeHead {
        key: HeadKey,
        generation: HeadGeneration,
        body: Vec<u8>,
    },
    ReadHead {
        key: HeadKey,
    },
    CompareExchangeHead {
        key: HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: Vec<u8>,
    },
    PublishHeadWithOutcomes {
        key: HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: Vec<u8>,
        outcomes: Vec<(ImmutableKey, Vec<u8>)>,
        witness_bound_to: AuthorityVersionToken,
    },
    AuthenticateHeadReceipt {
        receipt: HeadReadReceipt,
    },
    ClusterStatus,
    GracefulDrain,
}

/// Client `AuthorityStore` RPC responses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientResponse {
    PutIfAbsent(PutOutcome),
    ReadImmutable(ImmutableRead),
    InitializeHead(HeadInit),
    ReadHead(HeadRead),
    CompareExchangeHead(CasOutcome),
    PublishHeadWithOutcomes(CasOutcome),
    AuthenticateHeadReceipt(AuthenticatedHead),
    NotLeader {
        term: u64,
        leader_id: Option<u64>,
    },
    HigherAcknowledgedRootUnresolved {
        key: HeadKey,
        acknowledged: HeadGeneration,
        observable: u64,
    },
    Failure(AuthorityFailure),
    Status(ClusterStatusSnapshot),
    Drained,
}

/// Codec/IO error for `FGAD` framing.
#[derive(Debug)]
pub enum WireError {
    Io(io::Error),
    BadMagic,
    UnsupportedVersion(u16),
    FrameTooLarge(usize),
    ChecksumMismatch,
    Malformed(&'static str),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "wire I/O error: {e}"),
            Self::BadMagic => f.write_str("invalid FGAD frame magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported FGAD frame version {v}"),
            Self::FrameTooLarge(n) => write!(f, "FGAD frame size {n} exceeds {MAX_FRAME_BYTES}"),
            Self::ChecksumMismatch => f.write_str("FGAD frame SHA-256 checksum mismatch"),
            Self::Malformed(msg) => write!(f, "malformed FGAD payload: {msg}"),
        }
    }
}
impl std::error::Error for WireError {}
impl From<io::Error> for WireError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Writes one checksummed `FGAD` frame to `writer`.
pub fn write_frame(writer: &mut impl Write, payload: &[u8]) -> Result<(), WireError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| WireError::FrameTooLarge(payload.len()))?;
    let digest = sha256_digest(payload);
    writer.write_all(&FRAME_MAGIC)?;
    writer.write_all(&FRAME_VERSION.to_be_bytes())?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.write_all(&digest)?;
    writer.flush()?;
    Ok(())
}

/// Reads and verifies one checksummed `FGAD` frame from `reader`.
pub fn read_frame(reader: &mut impl Read) -> Result<Vec<u8>, WireError> {
    let mut header = [0_u8; 10];
    reader.read_exact(&mut header)?;
    if header[0..4] != FRAME_MAGIC {
        return Err(WireError::BadMagic);
    }
    let version = u16::from_be_bytes([header[4], header[5]]);
    if version != FRAME_VERSION {
        return Err(WireError::UnsupportedVersion(version));
    }
    let len = u32::from_be_bytes([header[6], header[7], header[8], header[9]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge(len));
    }
    let mut payload = vec![0_u8; len];
    reader.read_exact(&mut payload)?;
    let mut expected = [0_u8; 32];
    reader.read_exact(&mut expected)?;
    if sha256_digest(&payload) != expected {
        return Err(WireError::ChecksumMismatch);
    }
    Ok(payload)
}

// ------------------------------------------------------------------ Encoders

pub(crate) struct BufWriter {
    out: Vec<u8>,
}

impl BufWriter {
    pub(crate) fn new() -> Self {
        Self {
            out: Vec::with_capacity(256),
        }
    }
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.out
    }
    pub(crate) fn u8(&mut self, v: u8) {
        self.out.push(v);
    }
    pub(crate) fn bool(&mut self, v: bool) {
        self.out.push(u8::from(v));
    }
    pub(crate) fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn u64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn bytes(&mut self, data: &[u8]) -> Result<(), WireError> {
        let len = u32::try_from(data.len()).map_err(|_| WireError::FrameTooLarge(data.len()))?;
        self.u32(len);
        self.out.extend_from_slice(data);
        Ok(())
    }
    pub(crate) fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.u8(0),
            Some(n) => {
                self.u8(1);
                self.u64(n);
            }
        }
    }
    pub(crate) fn token(&mut self, t: AuthorityVersionToken) {
        self.out.extend_from_slice(&t.to_opaque_bytes());
    }
    pub(crate) fn receipt(&mut self, r: &HeadReadReceipt) -> Result<(), WireError> {
        self.bytes(r.key().as_bytes())?;
        self.token(r.token());
        self.u64(r.generation().get());
        self.bytes(r.body())
    }
}

pub(crate) struct BufReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BufReader<'a> {
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(WireError::Malformed("overflow"))?;
        if end > self.data.len() {
            return Err(WireError::Malformed("unexpected eof"));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn bool(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::Malformed("invalid bool")),
        }
    }
    pub(crate) fn u32(&mut self) -> Result<u32, WireError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, WireError> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
    pub(crate) fn bytes(&mut self, max: usize) -> Result<Vec<u8>, WireError> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(WireError::FrameTooLarge(len));
        }
        Ok(self.take(len)?.to_vec())
    }
    pub(crate) fn opt_u64(&mut self) -> Result<Option<u64>, WireError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err(WireError::Malformed("invalid option tag")),
        }
    }
    pub(crate) fn token(&mut self) -> Result<AuthorityVersionToken, WireError> {
        let s = self.take(VERSION_TOKEN_BYTES)?;
        let mut raw = [0_u8; VERSION_TOKEN_BYTES];
        raw.copy_from_slice(s);
        Ok(AuthorityVersionToken::from_opaque_bytes(raw))
    }
    pub(crate) fn head_key(&mut self) -> Result<HeadKey, WireError> {
        let raw = self.bytes(4096)?;
        HeadKey::new(raw).map_err(|_| WireError::Malformed("invalid head key"))
    }
    pub(crate) fn immutable_key(&mut self) -> Result<ImmutableKey, WireError> {
        let raw = self.bytes(4096)?;
        ImmutableKey::new(raw).map_err(|_| WireError::Malformed("invalid immutable key"))
    }
    pub(crate) fn generation(&mut self) -> Result<HeadGeneration, WireError> {
        HeadGeneration::try_new(self.u64()?)
            .map_err(|_| WireError::Malformed("zero head generation"))
    }
    pub(crate) fn receipt(&mut self) -> Result<HeadReadReceipt, WireError> {
        let key = self.head_key()?;
        let token = self.token()?;
        let generation = self.generation()?;
        let body = self.bytes(MAX_FRAME_BYTES)?;
        Ok(HeadReadReceipt::new(key, token, generation, body))
    }
    pub(crate) fn finish(&self) -> Result<(), WireError> {
        if self.pos != self.data.len() {
            return Err(WireError::Malformed("trailing bytes"));
        }
        Ok(())
    }
}

pub(crate) fn encode_command(w: &mut BufWriter, cmd: &ReplicatedCommand) -> Result<(), WireError> {
    match cmd {
        ReplicatedCommand::NoOp => w.u8(0),
        ReplicatedCommand::PutIfAbsent { key, body } => {
            w.u8(1);
            w.bytes(key.as_bytes())?;
            w.bytes(body)?;
        }
        ReplicatedCommand::InitializeHead {
            key,
            generation,
            body,
        } => {
            w.u8(2);
            w.bytes(key.as_bytes())?;
            w.u64(generation.get());
            w.bytes(body)?;
        }
        ReplicatedCommand::CompareExchangeHead {
            key,
            expected,
            new_generation,
            new_body,
        } => {
            w.u8(3);
            w.bytes(key.as_bytes())?;
            w.token(*expected);
            w.u64(new_generation.get());
            w.bytes(new_body)?;
        }
        ReplicatedCommand::PublishHeadWithOutcomes {
            key,
            expected,
            new_generation,
            new_body,
            outcomes,
            witness_bound_to,
        } => {
            w.u8(4);
            w.bytes(key.as_bytes())?;
            w.token(*expected);
            w.u64(new_generation.get());
            w.bytes(new_body)?;
            w.token(*witness_bound_to);
            let n = u32::try_from(outcomes.len())
                .map_err(|_| WireError::FrameTooLarge(outcomes.len()))?;
            w.u32(n);
            for (k, b) in outcomes {
                w.bytes(k.as_bytes())?;
                w.bytes(b)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn decode_command(r: &mut BufReader<'_>) -> Result<ReplicatedCommand, WireError> {
    match r.u8()? {
        0 => Ok(ReplicatedCommand::NoOp),
        1 => Ok(ReplicatedCommand::PutIfAbsent {
            key: r.immutable_key()?,
            body: r.bytes(MAX_FRAME_BYTES)?,
        }),
        2 => Ok(ReplicatedCommand::InitializeHead {
            key: r.head_key()?,
            generation: r.generation()?,
            body: r.bytes(MAX_FRAME_BYTES)?,
        }),
        3 => Ok(ReplicatedCommand::CompareExchangeHead {
            key: r.head_key()?,
            expected: r.token()?,
            new_generation: r.generation()?,
            new_body: r.bytes(MAX_FRAME_BYTES)?,
        }),
        4 => {
            let key = r.head_key()?;
            let expected = r.token()?;
            let new_generation = r.generation()?;
            let new_body = r.bytes(MAX_FRAME_BYTES)?;
            let witness_bound_to = r.token()?;
            let count = r.u32()? as usize;
            if count > MAX_OUTCOMES_PER_PUBLISH {
                return Err(WireError::FrameTooLarge(count));
            }
            let mut outcomes = Vec::with_capacity(count);
            for _ in 0..count {
                let k = r.immutable_key()?;
                let b = r.bytes(MAX_FRAME_BYTES)?;
                outcomes.push((k, b));
            }
            Ok(ReplicatedCommand::PublishHeadWithOutcomes {
                key,
                expected,
                new_generation,
                new_body,
                outcomes,
                witness_bound_to,
            })
        }
        _ => Err(WireError::Malformed("unknown command tag")),
    }
}

pub(crate) fn encode_log_entry(w: &mut BufWriter, entry: &LogEntry) -> Result<(), WireError> {
    w.u64(entry.index);
    w.u64(entry.term);
    encode_command(w, &entry.command)
}

pub(crate) fn decode_log_entry(r: &mut BufReader<'_>) -> Result<LogEntry, WireError> {
    let index = r.u64()?;
    let term = r.u64()?;
    let command = decode_command(r)?;
    Ok(LogEntry {
        index,
        term,
        command,
    })
}

fn encode_failure(w: &mut BufWriter, failure: AuthorityFailure) {
    match failure {
        AuthorityFailure::Refused(refusal) => {
            w.u8(0);
            match refusal {
                AuthorityRefusal::InvalidKey(KeyError::Empty) => w.u8(1),
                AuthorityRefusal::InvalidKey(KeyError::TooLong { len, limit }) => {
                    w.u8(2);
                    w.u64(len as u64);
                    w.u64(limit as u64);
                }
                AuthorityRefusal::BodyTooLarge { len, limit } => {
                    w.u8(4);
                    w.u64(len as u64);
                    w.u64(limit as u64);
                }
                AuthorityRefusal::CapacityExhausted { occupancy, limit } => {
                    w.u8(5);
                    w.u64(occupancy as u64);
                    w.u64(limit as u64);
                }
                AuthorityRefusal::UnknownVersionToken => w.u8(6),
                AuthorityRefusal::TokenKeyMismatch => w.u8(7),
                AuthorityRefusal::TokenGenerationMismatch => w.u8(8),
                AuthorityRefusal::TokenBodyMismatch => w.u8(9),
                AuthorityRefusal::HeadAbsent => w.u8(10),
                AuthorityRefusal::NonMonotoneGeneration { current, proposed } => {
                    w.u8(11);
                    w.u64(current.get());
                    w.u64(proposed.get());
                }
                AuthorityRefusal::Throttled => w.u8(12),
                AuthorityRefusal::Unavailable => w.u8(13),
                AuthorityRefusal::OperationUnsupported => w.u8(14),
            }
        }
        AuthorityFailure::Ambiguous(reason) => {
            w.u8(1);
            match reason {
                AmbiguityReason::NoResponse => w.u8(1),
                AmbiguityReason::Timeout => w.u8(2),
                AmbiguityReason::Cancelled => w.u8(3),
            }
        }
    }
}

fn decode_failure(r: &mut BufReader<'_>) -> Result<AuthorityFailure, WireError> {
    match r.u8()? {
        0 => {
            let refusal = match r.u8()? {
                1 => AuthorityRefusal::InvalidKey(KeyError::Empty),
                2 => AuthorityRefusal::InvalidKey(KeyError::TooLong {
                    len: r.u64()? as usize,
                    limit: r.u64()? as usize,
                }),
                4 => AuthorityRefusal::BodyTooLarge {
                    len: r.u64()? as usize,
                    limit: r.u64()? as usize,
                },
                5 => AuthorityRefusal::CapacityExhausted {
                    occupancy: r.u64()? as usize,
                    limit: r.u64()? as usize,
                },
                6 => AuthorityRefusal::UnknownVersionToken,
                7 => AuthorityRefusal::TokenKeyMismatch,
                8 => AuthorityRefusal::TokenGenerationMismatch,
                9 => AuthorityRefusal::TokenBodyMismatch,
                10 => AuthorityRefusal::HeadAbsent,
                11 => AuthorityRefusal::NonMonotoneGeneration {
                    current: r.generation()?,
                    proposed: r.generation()?,
                },
                12 => AuthorityRefusal::Throttled,
                13 => AuthorityRefusal::Unavailable,
                14 => AuthorityRefusal::OperationUnsupported,
                _ => return Err(WireError::Malformed("unknown refusal variant")),
            };
            Ok(AuthorityFailure::Refused(refusal))
        }
        1 => {
            let reason = match r.u8()? {
                1 => AmbiguityReason::NoResponse,
                2 => AmbiguityReason::Timeout,
                3 => AmbiguityReason::Cancelled,
                _ => return Err(WireError::Malformed("unknown ambiguity variant")),
            };
            Ok(AuthorityFailure::Ambiguous(reason))
        }
        _ => Err(WireError::Malformed("unknown failure kind")),
    }
}

/// Encodes a [`WireRequest`] into payload bytes.
pub fn encode_request(req: &WireRequest) -> Result<Vec<u8>, WireError> {
    let mut w = BufWriter::new();
    match req {
        WireRequest::Peer(PeerRequest::RequestVote {
            term,
            candidate_id,
            last_log_index,
            last_log_term,
        }) => {
            w.u8(1);
            w.u64(*term);
            w.u64(*candidate_id);
            w.u64(*last_log_index);
            w.u64(*last_log_term);
        }
        WireRequest::Peer(PeerRequest::AppendEntries {
            term,
            leader_id,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit,
            highest_acked_generations,
        }) => {
            w.u8(2);
            w.u64(*term);
            w.u64(*leader_id);
            w.u64(*prev_log_index);
            w.u64(*prev_log_term);
            let n = u32::try_from(entries.len())
                .map_err(|_| WireError::FrameTooLarge(entries.len()))?;
            w.u32(n);
            for e in entries {
                encode_log_entry(&mut w, e)?;
            }
            w.u64(*leader_commit);
            let hn = u32::try_from(highest_acked_generations.len())
                .map_err(|_| WireError::FrameTooLarge(highest_acked_generations.len()))?;
            w.u32(hn);
            for (k, g) in highest_acked_generations {
                w.bytes(k.as_bytes())?;
                w.u64(g.get());
            }
        }
        WireRequest::Client(ClientRequest::PutIfAbsent { key, body }) => {
            w.u8(10);
            w.bytes(key.as_bytes())?;
            w.bytes(body)?;
        }
        WireRequest::Client(ClientRequest::ReadImmutable { key }) => {
            w.u8(11);
            w.bytes(key.as_bytes())?;
        }
        WireRequest::Client(ClientRequest::InitializeHead {
            key,
            generation,
            body,
        }) => {
            w.u8(12);
            w.bytes(key.as_bytes())?;
            w.u64(generation.get());
            w.bytes(body)?;
        }
        WireRequest::Client(ClientRequest::ReadHead { key }) => {
            w.u8(13);
            w.bytes(key.as_bytes())?;
        }
        WireRequest::Client(ClientRequest::CompareExchangeHead {
            key,
            expected,
            new_generation,
            new_body,
        }) => {
            w.u8(14);
            w.bytes(key.as_bytes())?;
            w.token(*expected);
            w.u64(new_generation.get());
            w.bytes(new_body)?;
        }
        WireRequest::Client(ClientRequest::PublishHeadWithOutcomes {
            key,
            expected,
            new_generation,
            new_body,
            outcomes,
            witness_bound_to,
        }) => {
            w.u8(15);
            w.bytes(key.as_bytes())?;
            w.token(*expected);
            w.u64(new_generation.get());
            w.bytes(new_body)?;
            w.token(*witness_bound_to);
            let n = u32::try_from(outcomes.len())
                .map_err(|_| WireError::FrameTooLarge(outcomes.len()))?;
            w.u32(n);
            for (k, b) in outcomes {
                w.bytes(k.as_bytes())?;
                w.bytes(b)?;
            }
        }
        WireRequest::Client(ClientRequest::AuthenticateHeadReceipt { receipt }) => {
            w.u8(16);
            w.receipt(receipt)?;
        }
        WireRequest::Client(ClientRequest::ClusterStatus) => w.u8(17),
        WireRequest::Client(ClientRequest::GracefulDrain) => w.u8(18),
    }
    Ok(w.into_bytes())
}

/// Decodes a [`WireRequest`] from payload bytes.
pub fn decode_request(payload: &[u8]) -> Result<WireRequest, WireError> {
    let mut r = BufReader::new(payload);
    let req = match r.u8()? {
        1 => WireRequest::Peer(PeerRequest::RequestVote {
            term: r.u64()?,
            candidate_id: r.u64()?,
            last_log_index: r.u64()?,
            last_log_term: r.u64()?,
        }),
        2 => {
            let term = r.u64()?;
            let leader_id = r.u64()?;
            let prev_log_index = r.u64()?;
            let prev_log_term = r.u64()?;
            let count = r.u32()? as usize;
            if count > MAX_APPEND_ENTRIES {
                return Err(WireError::FrameTooLarge(count));
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                entries.push(decode_log_entry(&mut r)?);
            }
            let leader_commit = r.u64()?;
            let hcount = r.u32()? as usize;
            if hcount > 4096 {
                return Err(WireError::FrameTooLarge(hcount));
            }
            let mut highest_acked_generations = Vec::with_capacity(hcount);
            for _ in 0..hcount {
                let k = r.head_key()?;
                let g = r.generation()?;
                highest_acked_generations.push((k, g));
            }
            WireRequest::Peer(PeerRequest::AppendEntries {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                highest_acked_generations,
            })
        }
        10 => WireRequest::Client(ClientRequest::PutIfAbsent {
            key: r.immutable_key()?,
            body: r.bytes(MAX_FRAME_BYTES)?,
        }),
        11 => WireRequest::Client(ClientRequest::ReadImmutable {
            key: r.immutable_key()?,
        }),
        12 => WireRequest::Client(ClientRequest::InitializeHead {
            key: r.head_key()?,
            generation: r.generation()?,
            body: r.bytes(MAX_FRAME_BYTES)?,
        }),
        13 => WireRequest::Client(ClientRequest::ReadHead { key: r.head_key()? }),
        14 => WireRequest::Client(ClientRequest::CompareExchangeHead {
            key: r.head_key()?,
            expected: r.token()?,
            new_generation: r.generation()?,
            new_body: r.bytes(MAX_FRAME_BYTES)?,
        }),
        15 => {
            let key = r.head_key()?;
            let expected = r.token()?;
            let new_generation = r.generation()?;
            let new_body = r.bytes(MAX_FRAME_BYTES)?;
            let witness_bound_to = r.token()?;
            let count = r.u32()? as usize;
            if count > MAX_OUTCOMES_PER_PUBLISH {
                return Err(WireError::FrameTooLarge(count));
            }
            let mut outcomes = Vec::with_capacity(count);
            for _ in 0..count {
                let k = r.immutable_key()?;
                let b = r.bytes(MAX_FRAME_BYTES)?;
                outcomes.push((k, b));
            }
            WireRequest::Client(ClientRequest::PublishHeadWithOutcomes {
                key,
                expected,
                new_generation,
                new_body,
                outcomes,
                witness_bound_to,
            })
        }
        16 => WireRequest::Client(ClientRequest::AuthenticateHeadReceipt {
            receipt: r.receipt()?,
        }),
        17 => WireRequest::Client(ClientRequest::ClusterStatus),
        18 => WireRequest::Client(ClientRequest::GracefulDrain),
        _ => return Err(WireError::Malformed("unknown request tag")),
    };
    r.finish()?;
    Ok(req)
}

/// Encodes a [`WireResponse`] into payload bytes.
pub fn encode_response(resp: &WireResponse) -> Result<Vec<u8>, WireError> {
    let mut w = BufWriter::new();
    match resp {
        WireResponse::Peer(PeerResponse::RequestVoteReply { term, vote_granted }) => {
            w.u8(1);
            w.u64(*term);
            w.bool(*vote_granted);
        }
        WireResponse::Peer(PeerResponse::AppendEntriesReply {
            term,
            success,
            match_index,
        }) => {
            w.u8(2);
            w.u64(*term);
            w.bool(*success);
            w.u64(*match_index);
        }
        WireResponse::Client(ClientResponse::PutIfAbsent(o)) => {
            w.u8(10);
            w.u8(match o {
                PutOutcome::Created => 1,
                PutOutcome::IdenticalRetry => 2,
                PutOutcome::Conflict => 3,
            });
        }
        WireResponse::Client(ClientResponse::ReadImmutable(res)) => {
            w.u8(11);
            match res {
                ImmutableRead::Absent => w.u8(0),
                ImmutableRead::Present(b) => {
                    w.u8(1);
                    w.bytes(b)?;
                }
            }
        }
        WireResponse::Client(ClientResponse::InitializeHead(res)) => {
            w.u8(12);
            match res {
                HeadInit::Created(rc) => {
                    w.u8(1);
                    w.receipt(rc)?;
                }
                HeadInit::IdenticalRetry(rc) => {
                    w.u8(2);
                    w.receipt(rc)?;
                }
                HeadInit::Conflict => w.u8(3),
            }
        }
        WireResponse::Client(ClientResponse::ReadHead(res)) => {
            w.u8(13);
            match res {
                HeadRead::Absent => w.u8(0),
                HeadRead::Present(rc) => {
                    w.u8(1);
                    w.receipt(rc)?;
                }
            }
        }
        WireResponse::Client(ClientResponse::CompareExchangeHead(res)) => {
            w.u8(14);
            match res {
                CasOutcome::Committed(rc) => {
                    w.u8(1);
                    w.receipt(rc)?;
                }
                CasOutcome::PredecessorMismatch => w.u8(2),
            }
        }
        WireResponse::Client(ClientResponse::PublishHeadWithOutcomes(res)) => {
            w.u8(15);
            match res {
                CasOutcome::Committed(rc) => {
                    w.u8(1);
                    w.receipt(rc)?;
                }
                CasOutcome::PredecessorMismatch => w.u8(2),
            }
        }
        WireResponse::Client(ClientResponse::AuthenticateHeadReceipt(auth)) => {
            w.u8(16);
            w.receipt(auth.receipt())?;
            w.u64(auth.verified_against().raw());
        }
        WireResponse::Client(ClientResponse::NotLeader { term, leader_id }) => {
            w.u8(17);
            w.u64(*term);
            w.opt_u64(*leader_id);
        }
        WireResponse::Client(ClientResponse::HigherAcknowledgedRootUnresolved {
            key,
            acknowledged,
            observable,
        }) => {
            w.u8(18);
            w.bytes(key.as_bytes())?;
            w.u64(acknowledged.get());
            w.u64(*observable);
        }
        WireResponse::Client(ClientResponse::Failure(f)) => {
            w.u8(19);
            encode_failure(&mut w, *f);
        }
        WireResponse::Client(ClientResponse::Status(s)) => {
            w.u8(20);
            w.u64(s.node_id);
            w.u64(s.term);
            w.u8(s.role_code);
            w.opt_u64(s.leader_id);
            w.u64(s.commit_index);
            w.u64(s.last_log_index);
            w.u64(s.last_applied);
            w.u8(match s.last_epoch {
                PublicationEpoch::Staged => 0,
                PublicationEpoch::Visible => 1,
                PublicationEpoch::Durable => 2,
            });
            w.u64(s.highest_acked_head_generation);
        }
        WireResponse::Client(ClientResponse::Drained) => w.u8(21),
    }
    Ok(w.into_bytes())
}

/// Decodes a [`WireResponse`] from payload bytes.
pub fn decode_response(payload: &[u8]) -> Result<WireResponse, WireError> {
    let mut r = BufReader::new(payload);
    let resp = match r.u8()? {
        1 => WireResponse::Peer(PeerResponse::RequestVoteReply {
            term: r.u64()?,
            vote_granted: r.bool()?,
        }),
        2 => WireResponse::Peer(PeerResponse::AppendEntriesReply {
            term: r.u64()?,
            success: r.bool()?,
            match_index: r.u64()?,
        }),
        10 => WireResponse::Client(ClientResponse::PutIfAbsent(match r.u8()? {
            1 => PutOutcome::Created,
            2 => PutOutcome::IdenticalRetry,
            3 => PutOutcome::Conflict,
            _ => return Err(WireError::Malformed("bad put outcome")),
        })),
        11 => WireResponse::Client(ClientResponse::ReadImmutable(match r.u8()? {
            0 => ImmutableRead::Absent,
            1 => ImmutableRead::Present(r.bytes(MAX_FRAME_BYTES)?),
            _ => return Err(WireError::Malformed("bad read immutable")),
        })),
        12 => WireResponse::Client(ClientResponse::InitializeHead(match r.u8()? {
            1 => HeadInit::Created(r.receipt()?),
            2 => HeadInit::IdenticalRetry(r.receipt()?),
            3 => HeadInit::Conflict,
            _ => return Err(WireError::Malformed("bad head init")),
        })),
        13 => WireResponse::Client(ClientResponse::ReadHead(match r.u8()? {
            0 => HeadRead::Absent,
            1 => HeadRead::Present(r.receipt()?),
            _ => return Err(WireError::Malformed("bad head read")),
        })),
        14 => WireResponse::Client(ClientResponse::CompareExchangeHead(match r.u8()? {
            1 => CasOutcome::Committed(r.receipt()?),
            2 => CasOutcome::PredecessorMismatch,
            _ => return Err(WireError::Malformed("bad cas outcome")),
        })),
        15 => WireResponse::Client(ClientResponse::PublishHeadWithOutcomes(match r.u8()? {
            1 => CasOutcome::Committed(r.receipt()?),
            2 => CasOutcome::PredecessorMismatch,
            _ => return Err(WireError::Malformed("bad publish outcome")),
        })),
        16 => {
            let receipt = r.receipt()?;
            let inst = StoreInstanceId::from_raw(r.u64()?);
            WireResponse::Client(ClientResponse::AuthenticateHeadReceipt(
                AuthenticatedHead::new(receipt, inst),
            ))
        }
        17 => WireResponse::Client(ClientResponse::NotLeader {
            term: r.u64()?,
            leader_id: r.opt_u64()?,
        }),
        18 => WireResponse::Client(ClientResponse::HigherAcknowledgedRootUnresolved {
            key: r.head_key()?,
            acknowledged: r.generation()?,
            observable: r.u64()?,
        }),
        19 => WireResponse::Client(ClientResponse::Failure(decode_failure(&mut r)?)),
        20 => WireResponse::Client(ClientResponse::Status(ClusterStatusSnapshot {
            node_id: r.u64()?,
            term: r.u64()?,
            role_code: r.u8()?,
            leader_id: r.opt_u64()?,
            commit_index: r.u64()?,
            last_log_index: r.u64()?,
            last_applied: r.u64()?,
            last_epoch: match r.u8()? {
                0 => PublicationEpoch::Staged,
                1 => PublicationEpoch::Visible,
                2 => PublicationEpoch::Durable,
                _ => return Err(WireError::Malformed("bad epoch")),
            },
            highest_acked_head_generation: r.u64()?,
        })),
        21 => WireResponse::Client(ClientResponse::Drained),
        _ => return Err(WireError::Malformed("unknown response tag")),
    };
    r.finish()?;
    Ok(resp)
}
