//! Authenticated `Noise_IK_25519_XChaChaPoly_SHA256` transport channel for
//! ATP-Git (`frankengit-h12z`).
//!
//! Pure Rust (`#![forbid(unsafe_code)]`), zero new external dependencies:
//! - X25519 DH via promoted `fgit_crypto::x25519::x25519_checked` (constant-time
//!   all-zero low-order point refusal);
//! - AEAD via `fgit_crypto::{xchacha20_poly1305_seal, xchacha20_poly1305_open}`
//!   (`DEP-031`, 192-bit nonces = 16-byte session salt || 8-byte monotonic
//!   counter);
//! - KDF & transcript hashing via `fgit_crypto::{derive_key, extract, expand,
//!   sha256_digest}`;
//! - Strict frame ceiling (`<= 64 KiB` plaintext per authenticated frame),
//!   transparent chunking for larger ATP messages, monotonic 64-bit counter
//!   nonces (replay and out-of-order rejection), explicit rekeying & session
//!   frame caps, bounded handshake replay cache, drop-time key zeroization,
//!   and fail-closed non-loopback plaintext refusal.

use core::fmt;
use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;

use fgit_crypto::{
    AEAD_TAG_BYTES, EnvelopeError, NONCE_BYTES, TAG_BYTES, X25519Error, X25519PublicKey,
    X25519SecretKey, derive_key, expand, extract, sha256_digest, xchacha20_poly1305_open,
    xchacha20_poly1305_seal, zeroize_bytes_best_effort,
};
use fgit_types::{GitHashAlgorithm, RepositoryId};

/// Protocol label hashed into the initial Noise symmetric state.
pub const NOISE_PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_XChaChaPoly_SHA256";

/// Wire magic prefix for `Noise_IK` handshake message 1 (`-> e, es, s, ss`).
pub const NOISE_MSG1_MAGIC: &[u8; 8] = b"FGATPK01";

/// Wire magic prefix for `Noise_IK` handshake message 2 (`<- e, ee, se`).
pub const NOISE_MSG2_MAGIC: &[u8; 8] = b"FGATPK02";

/// Wire version of the authenticated ATP-Git `Noise_IK` channel.
pub const NOISE_WIRE_VERSION: u16 = 1;

/// Maximum plaintext bytes carried in a single authenticated transport frame
/// (`64 KiB`, enforced fail-closed on both encrypt and decrypt).
pub const MAX_NOISE_FRAME_PLAINTEXT_BYTES: usize = 64 * 1024;

/// Maximum handshake payload bytes carried inside Message 1 or Message 2.
pub const MAX_HANDSHAKE_PAYLOAD_BYTES: usize = 4 * 1024;

/// Maximum transport frames sent or received under one key epoch before
/// automatic/explicit rekeying is required.
pub const DEFAULT_MAX_FRAMES_BEFORE_REKEY: u64 = 1_048_576;

/// Hard session lifetime ceiling (total frames in one direction) after which
/// the session refuses further encryption/decryption and must reconnect.
pub const DEFAULT_MAX_TOTAL_FRAMES: u64 = 16 * 1_048_576;

/// Default bounded capacity for [`HandshakeReplayCache`].
pub const DEFAULT_REPLAY_CACHE_CAPACITY: usize = 4096;

/// Transport frame flags encoded inside the authenticated header.
pub const FRAME_FLAG_FINAL: u8 = 0x00;
/// Indicates more encrypted chunks follow for the same logical ATP message.
pub const FRAME_FLAG_MORE: u8 = 0x01;
/// Explicit in-band key-ratchet control frame (empty plaintext).
pub const FRAME_FLAG_REKEY: u8 = 0x02;

/// Fixed wire header size for one encrypted transport frame:
/// `flags(1) + counter(8) + ct_len(4) + tag(16) = 29 bytes`.
pub const TRANSPORT_FRAME_OVERHEAD_BYTES: usize = 1 + 8 + 4 + AEAD_TAG_BYTES;

/// Maximum serialized bytes of a single encrypted transport frame.
pub const MAX_TRANSPORT_FRAME_WIRE_BYTES: usize =
    TRANSPORT_FRAME_OVERHEAD_BYTES + MAX_NOISE_FRAME_PLAINTEXT_BYTES;

/// Maximum reassembled logical message size (matches `MAX_ATP_WIRE_BYTES`: 128 MiB).
pub const MAX_ASSEMBLED_MESSAGE_BYTES: usize = 128 * 1024 * 1024;

const HANDSHAKE_NONCE_ZERO: [u8; NONCE_BYTES] = [0_u8; NONCE_BYTES];
const REKEY_SALT: &[u8] = b"frankengit/atp-noise-rekey/v1";
const SPLIT_INFO_I2R: &[u8] = b"frankengit/atp-noise-split/i2r/v1";
const SPLIT_INFO_R2I: &[u8] = b"frankengit/atp-noise-split/r2i/v1";

/// Operator-selected ATP-Git transport security posture.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum AtpTransportSecurityPolicy {
    /// Mandatory mutual `Noise_IK` + `XChaCha20-Poly1305` AEAD encryption
    /// (`--atp-security encrypted`, the default for all production links).
    #[default]
    Encrypted,
    /// Legacy plaintext TCP permitted strictly on loopback (`127.0.0.0/8`,
    /// `::1`) when explicitly opted in via `--insecure-loopback-only`.
    /// Any non-loopback address fails closed immediately.
    InsecureLoopbackOnly,
}

impl AtpTransportSecurityPolicy {
    /// Stable CLI/telemetry label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Encrypted => "encrypted",
            Self::InsecureLoopbackOnly => "insecure-loopback-only",
        }
    }

    /// Enforce that plaintext is never permitted on a non-loopback address.
    pub const fn validate_endpoint_ip(self, ip: IpAddr) -> Result<(), NoiseError> {
        match self {
            Self::Encrypted => Ok(()),
            Self::InsecureLoopbackOnly => {
                if ip.is_loopback() {
                    Ok(())
                } else {
                    Err(NoiseError::NonLoopbackPlaintextRefused)
                }
            }
        }
    }
}

/// Session parameters bound into the `Noise_IK` transcript prologue so neither
/// side can cross-replay handshakes across protocols, repositories, hash
/// algorithms, or sessions.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NoiseSessionBinding {
    /// Wire protocol version (`NOISE_WIRE_VERSION`).
    pub protocol_version: u16,
    /// Target repository identity.
    pub repository_id: RepositoryId,
    /// Repository Git object format (SHA-1 vs SHA-256).
    pub object_format: GitHashAlgorithm,
    /// Caller-chosen 16-byte session nonce/ID binding this handshake attempt.
    pub session_id: [u8; 16],
}

impl NoiseSessionBinding {
    /// Construct a binding for the current protocol version.
    #[must_use]
    pub const fn new(
        repository_id: RepositoryId,
        object_format: GitHashAlgorithm,
        session_id: [u8; 16],
    ) -> Self {
        Self {
            protocol_version: NOISE_WIRE_VERSION,
            repository_id,
            object_format,
            session_id,
        }
    }

    /// Canonical length-prefixed prologue bytes mixed into the handshake hash.
    #[must_use]
    pub fn canonical_prologue(&self) -> Vec<u8> {
        let format_tag: u8 = match self.object_format {
            GitHashAlgorithm::Sha1 => 1,
            GitHashAlgorithm::Sha256 => 2,
        };
        let repo_bytes = self.repository_id.as_bytes();
        let mut out = Vec::with_capacity(32 + 2 + 4 + repo_bytes.len() + 1 + 16);
        out.extend_from_slice(b"frankengit/atp-noise-prologue/v1");
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(repo_bytes.len())
                .expect("repository id fits in u32")
                .to_be_bytes(),
        );
        out.extend_from_slice(repo_bytes);
        out.push(format_tag);
        out.extend_from_slice(&self.session_id);
        out
    }
}

/// Typed fail-closed errors emitted by the `Noise_IK` handshake and transport
/// cipher state.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum NoiseError {
    /// Plaintext ATP transport was requested on a non-loopback IP address.
    NonLoopbackPlaintextRefused,
    /// Handshake message magic or wire version did not match.
    InvalidHandshakeMagic,
    /// Handshake message was truncated, malformed, or had trailing bytes.
    MalformedHandshake,
    /// Handshake payload exceeded `MAX_HANDSHAKE_PAYLOAD_BYTES`.
    HandshakePayloadTooLarge {
        /// Offered payload length.
        offered: usize,
        /// Allowed maximum.
        maximum: usize,
    },
    /// X25519 Diffie-Hellman rejected a low-order / all-zero point.
    LowOrderKey(X25519Error),
    /// Handshake or transport AEAD authentication failed (wrong static key,
    /// tampered ciphertext, tampered header, or binding mismatch).
    AuthenticationFailed,
    /// Responder detected a replayed `(ephemeral_pub, session_id)` handshake.
    HandshakeReplayDetected,
    /// Initiator's decrypted static key is not in the responder's allowlist.
    UnauthorizedStaticPeer,
    /// Plaintext or ciphertext frame exceeded `MAX_NOISE_FRAME_PLAINTEXT_BYTES`.
    FrameTooLarge {
        /// Offered length.
        offered: usize,
        /// Allowed ceiling.
        maximum: usize,
    },
    /// Reassembled multi-frame message exceeded `MAX_ASSEMBLED_MESSAGE_BYTES`.
    MessageTooLarge {
        /// Offered accumulated length.
        offered: usize,
        /// Allowed ceiling.
        maximum: usize,
    },
    /// Transport frame was truncated or had invalid flags.
    MalformedFrame,
    /// Received frame counter did not equal the strictly monotonic expected
    /// counter (replay, reordering, or dropped frame).
    NonceReplayOrOutOfOrder {
        /// Expected counter value.
        expected: u64,
        /// Counter carried on the wire.
        observed: u64,
    },
    /// Rekey frame carried unexpected non-empty payload.
    InvalidRekeyFrame,
    /// Key epoch reached its frame ceiling; caller must rekey before sending.
    RekeyRequired,
    /// Session reached its hard lifetime ceiling and is permanently closed.
    SessionClosed,
}

impl fmt::Display for NoiseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackPlaintextRefused => formatter.write_str(
                "plaintext ATP transport is refused on non-loopback addresses; use --atp-security encrypted",
            ),
            Self::InvalidHandshakeMagic => {
                formatter.write_str("invalid Noise_IK handshake magic or wire version")
            }
            Self::MalformedHandshake => formatter.write_str("malformed Noise_IK handshake message"),
            Self::HandshakePayloadTooLarge { offered, maximum } => write!(
                formatter,
                "Noise_IK handshake payload {offered} bytes exceeds limit {maximum}"
            ),
            Self::LowOrderKey(err) => err.fmt(formatter),
            Self::AuthenticationFailed => {
                formatter.write_str("Noise_IK AEAD authentication failed")
            }
            Self::HandshakeReplayDetected => {
                formatter.write_str("replayed Noise_IK handshake rejected")
            }
            Self::UnauthorizedStaticPeer => {
                formatter.write_str("initiator static X25519 key is not authorized")
            }
            Self::FrameTooLarge { offered, maximum } => write!(
                formatter,
                "Noise transport frame {offered} bytes exceeds {maximum}-byte ceiling"
            ),
            Self::MessageTooLarge { offered, maximum } => write!(
                formatter,
                "reassembled ATP message {offered} bytes exceeds {maximum}-byte ceiling"
            ),
            Self::MalformedFrame => formatter.write_str("malformed encrypted ATP transport frame"),
            Self::NonceReplayOrOutOfOrder { expected, observed } => write!(
                formatter,
                "ATP transport nonce out of order or replayed: expected {expected}, observed {observed}"
            ),
            Self::InvalidRekeyFrame => {
                formatter.write_str("Noise rekey control frame must carry an empty payload")
            }
            Self::RekeyRequired => {
                formatter.write_str("ATP transport key epoch exhausted; rekey required")
            }
            Self::SessionClosed => {
                formatter.write_str("ATP transport session lifetime exhausted and closed")
            }
        }
    }
}

impl std::error::Error for NoiseError {}

impl From<X25519Error> for NoiseError {
    fn from(err: X25519Error) -> Self {
        Self::LowOrderKey(err)
    }
}

impl From<EnvelopeError> for NoiseError {
    fn from(_: EnvelopeError) -> Self {
        Self::AuthenticationFailed
    }
}

/// Deterministic bounded FIFO replay cache for `Noise_IK` Message 1 tokens
/// (`SHA-256(ephemeral_pub || session_id || prologue_hash)`).
#[derive(Clone, Debug)]
pub struct HandshakeReplayCache {
    capacity: usize,
    order: VecDeque<[u8; 32]>,
    seen: BTreeSet<[u8; 32]>,
}

impl Default for HandshakeReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_CACHE_CAPACITY)
    }
}

impl HandshakeReplayCache {
    /// Construct a replay cache holding up to `capacity` recent handshake tags.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let bounded = capacity.max(1);
        Self {
            capacity: bounded,
            order: VecDeque::with_capacity(bounded.min(4096)),
            seen: BTreeSet::new(),
        }
    }

    /// Record `token`, failing closed with [`NoiseError::HandshakeReplayDetected`]
    /// if the token has already been observed within the bounded window.
    pub fn check_and_insert(&mut self, token: [u8; 32]) -> Result<(), NoiseError> {
        if self.seen.contains(&token) {
            return Err(NoiseError::HandshakeReplayDetected);
        }
        if self.order.len() == self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.seen.remove(&evicted);
        }
        self.seen.insert(token);
        self.order.push_back(token);
        Ok(())
    }

    /// Number of tracked handshake replay tokens.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }
}

/// Internal Noise symmetric state (`chaining_key`, `handshake_hash`, current
/// handshake `cipher_key`, and key presence flag). All secret buffers are
/// overwritten on [`Drop`].
struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    k: [u8; 32],
    has_key: bool,
}

impl SymmetricState {
    fn initialize(binding: &NoiseSessionBinding, responder_static_pub: &X25519PublicKey) -> Self {
        let initial_h = sha256_digest(NOISE_PROTOCOL_NAME);
        let mut state = Self {
            ck: initial_h,
            h: initial_h,
            k: [0_u8; 32],
            has_key: false,
        };
        state.mix_hash(&binding.canonical_prologue());
        // Noise_IK pre-message `<- s`: bind responder's static public key.
        state.mix_hash(responder_static_pub.as_bytes());
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + data.len());
        buf.extend_from_slice(&self.h);
        buf.extend_from_slice(data);
        self.h = sha256_digest(&buf);
    }

    fn mix_key(&mut self, ikm: &[u8; 32]) {
        let prk = extract(&self.ck, ikm);
        let mut out = [0_u8; 64];
        expand(&prk, b"frankengit/atp-noise-mixkey/v1", &mut out)
            .expect("64 bytes is within HKDF-SHA256 output limit");
        self.ck.copy_from_slice(&out[..32]);
        self.k.copy_from_slice(&out[32..64]);
        self.has_key = true;
        zeroize_bytes_best_effort(&mut out);
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Vec<u8> {
        if !self.has_key {
            self.mix_hash(plaintext);
            return plaintext.to_vec();
        }
        let (ct, tag) =
            xchacha20_poly1305_seal(&self.k, &HANDSHAKE_NONCE_ZERO, &self.h, plaintext);
        let mut combined = Vec::with_capacity(ct.len() + AEAD_TAG_BYTES);
        combined.extend_from_slice(&ct);
        combined.extend_from_slice(&tag);
        self.mix_hash(&combined);
        combined
    }

    fn decrypt_and_hash(&mut self, ciphertext_and_tag: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if !self.has_key {
            self.mix_hash(ciphertext_and_tag);
            return Ok(ciphertext_and_tag.to_vec());
        }
        if ciphertext_and_tag.len() < AEAD_TAG_BYTES {
            return Err(NoiseError::MalformedHandshake);
        }
        let split_at = ciphertext_and_tag.len() - AEAD_TAG_BYTES;
        let ct = &ciphertext_and_tag[..split_at];
        let tag: [u8; AEAD_TAG_BYTES] = ciphertext_and_tag[split_at..]
            .try_into()
            .map_err(|_| NoiseError::MalformedHandshake)?;
        let pt = xchacha20_poly1305_open(&self.k, &HANDSHAKE_NONCE_ZERO, &self.h, ct, &tag)?;
        self.mix_hash(ciphertext_and_tag);
        Ok(pt)
    }

    fn split(&self, is_initiator: bool) -> (CipherDirection, CipherDirection, [u8; 32]) {
        let prk = extract(&self.ck, &self.h);
        let mut i2r = [0_u8; 48];
        let mut r2i = [0_u8; 48];
        expand(&prk, SPLIT_INFO_I2R, &mut i2r).expect("48 bytes within HKDF limit");
        expand(&prk, SPLIT_INFO_R2I, &mut r2i).expect("48 bytes within HKDF limit");

        let mut i2r_key = [0_u8; 32];
        let mut i2r_salt = [0_u8; 16];
        i2r_key.copy_from_slice(&i2r[..32]);
        i2r_salt.copy_from_slice(&i2r[32..48]);

        let mut r2i_key = [0_u8; 32];
        let mut r2i_salt = [0_u8; 16];
        r2i_key.copy_from_slice(&r2i[..32]);
        r2i_salt.copy_from_slice(&r2i[32..48]);

        zeroize_bytes_best_effort(&mut i2r);
        zeroize_bytes_best_effort(&mut r2i);

        let dir_i2r = CipherDirection::new(i2r_key, i2r_salt);
        let dir_r2i = CipherDirection::new(r2i_key, r2i_salt);
        zeroize_bytes_best_effort(&mut i2r_key);
        zeroize_bytes_best_effort(&mut i2r_salt);
        zeroize_bytes_best_effort(&mut r2i_key);
        zeroize_bytes_best_effort(&mut r2i_salt);

        if is_initiator {
            (dir_i2r, dir_r2i, self.h)
        } else {
            (dir_r2i, dir_i2r, self.h)
        }
    }
}

impl Drop for SymmetricState {
    fn drop(&mut self) {
        zeroize_bytes_best_effort(&mut self.ck);
        zeroize_bytes_best_effort(&mut self.k);
    }
}

/// Unidirectional transport AEAD cipher state with strictly monotonic 64-bit
/// counter nonces, rekey ratcheting, and drop-time secret wiping.
struct CipherDirection {
    key: [u8; TAG_BYTES],
    nonce_salt: [u8; 16],
    counter: u64,
    total_frames: u64,
    rekey_count: u64,
    max_frames_before_rekey: u64,
    max_total_frames: u64,
}

impl CipherDirection {
    const fn new(key: [u8; TAG_BYTES], nonce_salt: [u8; 16]) -> Self {
        Self {
            key,
            nonce_salt,
            counter: 0,
            total_frames: 0,
            rekey_count: 0,
            max_frames_before_rekey: DEFAULT_MAX_FRAMES_BEFORE_REKEY,
            max_total_frames: DEFAULT_MAX_TOTAL_FRAMES,
        }
    }

    fn nonce_for(&self, counter: u64) -> [u8; NONCE_BYTES] {
        let mut nonce = [0_u8; NONCE_BYTES];
        nonce[..16].copy_from_slice(&self.nonce_salt);
        nonce[16..24].copy_from_slice(&counter.to_le_bytes());
        nonce
    }

    fn frame_aad(transcript_hash: &[u8; 32], flags: u8, counter: u64, pt_len: u32) -> [u8; 45] {
        let mut aad = [0_u8; 45];
        aad[..32].copy_from_slice(transcript_hash);
        aad[32] = flags;
        aad[33..41].copy_from_slice(&counter.to_be_bytes());
        aad[41..45].copy_from_slice(&pt_len.to_be_bytes());
        aad
    }

    fn ratchet_key(&mut self, transcript_hash: &[u8; 32]) {
        let mut info = [0_u8; 48];
        info[..32].copy_from_slice(transcript_hash);
        info[32..40].copy_from_slice(&self.rekey_count.to_be_bytes());
        info[40..48].copy_from_slice(&self.total_frames.to_be_bytes());
        let next_key = derive_key(REKEY_SALT, &self.key, &info);
        let next_salt_full = derive_key(b"frankengit/atp-noise-rekey-salt/v1", &next_key, &info);
        self.key = next_key;
        self.nonce_salt.copy_from_slice(&next_salt_full[..16]);
        self.counter = 0;
        self.rekey_count = self.rekey_count.saturating_add(1);
    }
}

impl Drop for CipherDirection {
    fn drop(&mut self) {
        zeroize_bytes_best_effort(&mut self.key);
        zeroize_bytes_best_effort(&mut self.nonce_salt);
    }
}

/// Pending initiator handshake waiting for Responder's Message 2.
///
/// Drops and wipes its ephemeral secret key, chaining key, and handshake key
/// immediately if cancelled mid-handshake (`AGENTS.md` §3.2).
pub struct NoiseInitiatorHandshake {
    state: SymmetricState,
    initiator_static_pub: X25519PublicKey,
    responder_static_pub: X25519PublicKey,
    initiator_static: X25519SecretKey,
    ephemeral: X25519SecretKey,
}

impl fmt::Debug for NoiseInitiatorHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NoiseInitiatorHandshake")
            .field("initiator_static_pub", &self.initiator_static_pub)
            .field("responder_static_pub", &self.responder_static_pub)
            .finish_non_exhaustive()
    }
}

impl NoiseInitiatorHandshake {
    /// Start a `Noise_IK` handshake (`-> e, es, s, ss`) and produce the exact
    /// Message 1 wire bytes.
    ///
    /// Both `initiator_static` and `ephemeral` are caller-supplied so unit tests
    /// can verify exact KATs while production callers draw CSPRNG scalars.
    pub fn initiate(
        binding: &NoiseSessionBinding,
        initiator_static: X25519SecretKey,
        ephemeral: X25519SecretKey,
        responder_static_pub: X25519PublicKey,
        payload: &[u8],
    ) -> Result<(Self, Vec<u8>), NoiseError> {
        if payload.len() > MAX_HANDSHAKE_PAYLOAD_BYTES {
            return Err(NoiseError::HandshakePayloadTooLarge {
                offered: payload.len(),
                maximum: MAX_HANDSHAKE_PAYLOAD_BYTES,
            });
        }

        let mut state = SymmetricState::initialize(binding, &responder_static_pub);
        let e_pub = ephemeral.public_key();
        let s_pub = initiator_static.public_key();

        // -> e
        state.mix_hash(e_pub.as_bytes());
        // -> es
        let es = ephemeral.diffie_hellman(&responder_static_pub)?;
        state.mix_key(es.as_bytes());
        drop(es);
        // -> s (encrypted)
        let enc_s = state.encrypt_and_hash(s_pub.as_bytes());
        debug_assert_eq!(enc_s.len(), 32 + AEAD_TAG_BYTES);
        // -> ss
        let ss = initiator_static.diffie_hellman(&responder_static_pub)?;
        state.mix_key(ss.as_bytes());
        drop(ss);
        // -> encrypted payload
        let enc_payload = state.encrypt_and_hash(payload);

        let payload_wire_len = u16::try_from(enc_payload.len()).map_err(|_| {
            NoiseError::HandshakePayloadTooLarge {
                offered: payload.len(),
                maximum: MAX_HANDSHAKE_PAYLOAD_BYTES,
            }
        })?;
        let mut wire = Vec::with_capacity(8 + 2 + 32 + enc_s.len() + 2 + enc_payload.len());
        wire.extend_from_slice(NOISE_MSG1_MAGIC);
        wire.extend_from_slice(&NOISE_WIRE_VERSION.to_be_bytes());
        wire.extend_from_slice(e_pub.as_bytes());
        wire.extend_from_slice(&enc_s);
        wire.extend_from_slice(&payload_wire_len.to_be_bytes());
        wire.extend_from_slice(&enc_payload);

        Ok((
            Self {
                state,
                initiator_static_pub: s_pub,
                responder_static_pub,
                initiator_static,
                ephemeral,
            },
            wire,
        ))
    }

    /// Complete the handshake by authenticating Responder's Message 2
    /// (`<- e, ee, se`), returning the decrypted responder payload and the
    /// active [`NoiseTransportSession`]. Consumes and zeroizes `self`.
    pub fn finish(mut self, msg2: &[u8]) -> Result<(Vec<u8>, NoiseTransportSession), NoiseError> {
        let min_len = 8 + 2 + 32 + 2 + AEAD_TAG_BYTES;
        if msg2.len() < min_len {
            return Err(NoiseError::MalformedHandshake);
        }
        if &msg2[0..8] != NOISE_MSG2_MAGIC {
            return Err(NoiseError::InvalidHandshakeMagic);
        }
        let version = u16::from_be_bytes([msg2[8], msg2[9]]);
        if version != NOISE_WIRE_VERSION {
            return Err(NoiseError::InvalidHandshakeMagic);
        }
        let re_bytes: [u8; 32] = msg2[10..42]
            .try_into()
            .map_err(|_| NoiseError::MalformedHandshake)?;
        let re_pub = X25519PublicKey::from_bytes(re_bytes);
        let payload_wire_len = usize::from(u16::from_be_bytes([msg2[42], msg2[43]]));
        if !(AEAD_TAG_BYTES..=MAX_HANDSHAKE_PAYLOAD_BYTES + AEAD_TAG_BYTES)
            .contains(&payload_wire_len)
            || msg2.len() != 44 + payload_wire_len
        {
            return Err(NoiseError::MalformedHandshake);
        }
        let enc_payload = &msg2[44..];

        // <- e
        self.state.mix_hash(re_pub.as_bytes());
        // <- ee
        let ee = self.ephemeral.diffie_hellman(&re_pub)?;
        self.state.mix_key(ee.as_bytes());
        drop(ee);
        // <- se
        let se = self.initiator_static.diffie_hellman(&re_pub)?;
        self.state.mix_key(se.as_bytes());
        drop(se);
        // <- encrypted responder payload
        let resp_payload = self.state.decrypt_and_hash(enc_payload)?;

        let (tx, rx, transcript_hash) = self.state.split(true);
        let session = NoiseTransportSession {
            tx,
            rx,
            transcript_hash,
            local_static_pub: self.initiator_static_pub,
            remote_static_pub: self.responder_static_pub,
            closed: false,
        };
        Ok((resp_payload, session))
    }
}

/// Outcome of accepting a `Noise_IK` Message 1 and emitting Message 2 on the
/// responder side.
pub struct ResponderAccepted {
    /// Authenticated remote initiator static public key.
    pub remote_static_pub: X25519PublicKey,
    /// Decrypted initiator handshake payload (e.g., bearer auth digest).
    pub initiator_payload: Vec<u8>,
    /// Wire bytes of Message 2 (`<- e, ee, se`) to transmit back to initiator.
    pub msg2_wire: Vec<u8>,
    /// Active authenticated transport session.
    pub session: NoiseTransportSession,
}

/// Authenticate Message 1 (`-> e, es, s, ss`), enforce replay protection and
/// optional static-key allowlist, and produce Message 2 (`<- e, ee, se`) plus
/// the active [`NoiseTransportSession`].
///
/// The responder's `ephemeral` key and intermediate `SymmetricState` are
/// dropped and zeroized before returning.
pub fn respond_noise_ik(
    binding: &NoiseSessionBinding,
    responder_static: &X25519SecretKey,
    responder_ephemeral: X25519SecretKey,
    msg1: &[u8],
    response_payload: &[u8],
    allowed_initiators: Option<&BTreeSet<X25519PublicKey>>,
    replay_cache: &mut HandshakeReplayCache,
) -> Result<ResponderAccepted, NoiseError> {
    if response_payload.len() > MAX_HANDSHAKE_PAYLOAD_BYTES {
        return Err(NoiseError::HandshakePayloadTooLarge {
            offered: response_payload.len(),
            maximum: MAX_HANDSHAKE_PAYLOAD_BYTES,
        });
    }
    let min_len = 8 + 2 + 32 + (32 + AEAD_TAG_BYTES) + 2 + AEAD_TAG_BYTES;
    if msg1.len() < min_len {
        return Err(NoiseError::MalformedHandshake);
    }
    if &msg1[0..8] != NOISE_MSG1_MAGIC {
        return Err(NoiseError::InvalidHandshakeMagic);
    }
    let version = u16::from_be_bytes([msg1[8], msg1[9]]);
    if version != NOISE_WIRE_VERSION {
        return Err(NoiseError::InvalidHandshakeMagic);
    }
    let ie_bytes: [u8; 32] = msg1[10..42]
        .try_into()
        .map_err(|_| NoiseError::MalformedHandshake)?;
    let ie_pub = X25519PublicKey::from_bytes(ie_bytes);
    let enc_s = &msg1[42..90];
    let payload_wire_len = usize::from(u16::from_be_bytes([msg1[90], msg1[91]]));
    if !(AEAD_TAG_BYTES..=MAX_HANDSHAKE_PAYLOAD_BYTES + AEAD_TAG_BYTES)
        .contains(&payload_wire_len)
        || msg1.len() != 92 + payload_wire_len
    {
        return Err(NoiseError::MalformedHandshake);
    }
    let enc_payload = &msg1[92..];

    let responder_static_pub = responder_static.public_key();
    let mut state = SymmetricState::initialize(binding, &responder_static_pub);

    // -> e
    state.mix_hash(ie_pub.as_bytes());
    // Compute replay token bound to prologue + initiator ephemeral key.
    let replay_token = state.h;

    // -> es
    let es = responder_static.diffie_hellman(&ie_pub)?;
    state.mix_key(es.as_bytes());
    drop(es);

    // -> s (decrypt initiator static key)
    let s_bytes = state.decrypt_and_hash(enc_s)?;
    let is_arr: [u8; 32] = s_bytes
        .try_into()
        .map_err(|_| NoiseError::MalformedHandshake)?;
    let remote_static_pub = X25519PublicKey::from_bytes(is_arr);

    // -> ss
    let ss = responder_static.diffie_hellman(&remote_static_pub)?;
    state.mix_key(ss.as_bytes());
    drop(ss);

    // -> decrypt initiator payload BEFORE recording replay token so unauthenticated
    // garbage cannot evict legitimate entries from the replay cache!
    let initiator_payload = state.decrypt_and_hash(enc_payload)?;

    if let Some(allowlist) = allowed_initiators
        && !allowlist.contains(&remote_static_pub)
    {
        return Err(NoiseError::UnauthorizedStaticPeer);
    }

    replay_cache.check_and_insert(replay_token)?;

    // <- e
    let re_pub = responder_ephemeral.public_key();
    state.mix_hash(re_pub.as_bytes());
    // <- ee
    let ee = responder_ephemeral.diffie_hellman(&ie_pub)?;
    state.mix_key(ee.as_bytes());
    drop(ee);
    // <- se
    let se = responder_ephemeral.diffie_hellman(&remote_static_pub)?;
    state.mix_key(se.as_bytes());
    drop(se);
    // <- encrypted responder payload
    let enc_resp = state.encrypt_and_hash(response_payload);

    let resp_wire_len = u16::try_from(enc_resp.len()).map_err(|_| {
        NoiseError::HandshakePayloadTooLarge {
            offered: response_payload.len(),
            maximum: MAX_HANDSHAKE_PAYLOAD_BYTES,
        }
    })?;
    let mut msg2_wire = Vec::with_capacity(8 + 2 + 32 + 2 + enc_resp.len());
    msg2_wire.extend_from_slice(NOISE_MSG2_MAGIC);
    msg2_wire.extend_from_slice(&NOISE_WIRE_VERSION.to_be_bytes());
    msg2_wire.extend_from_slice(re_pub.as_bytes());
    msg2_wire.extend_from_slice(&resp_wire_len.to_be_bytes());
    msg2_wire.extend_from_slice(&enc_resp);

    let (tx, rx, transcript_hash) = state.split(false);
    let session = NoiseTransportSession {
        tx,
        rx,
        transcript_hash,
        local_static_pub: responder_static_pub,
        remote_static_pub,
        closed: false,
    };

    Ok(ResponderAccepted {
        remote_static_pub,
        initiator_payload,
        msg2_wire,
        session,
    })
}

/// Authenticated full-duplex `XChaCha20-Poly1305` transport session produced by
/// a completed `Noise_IK` handshake.
///
/// Enforces:
/// - `<= 64 KiB` plaintext ceiling per frame;
/// - strictly monotonic 64-bit counter nonces (replay / reordering fails closed);
/// - explicit key-ratchet frames and lifetime caps;
/// - best-effort zeroization of all transport keys and nonce salts on [`Drop`].
pub struct NoiseTransportSession {
    tx: CipherDirection,
    rx: CipherDirection,
    transcript_hash: [u8; 32],
    local_static_pub: X25519PublicKey,
    remote_static_pub: X25519PublicKey,
    closed: bool,
}

impl fmt::Debug for NoiseTransportSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NoiseTransportSession")
            .field("local_static_pub", &self.local_static_pub)
            .field("remote_static_pub", &self.remote_static_pub)
            .field("tx_counter", &self.tx.counter)
            .field("rx_counter", &self.rx.counter)
            .field("tx_rekeys", &self.tx.rekey_count)
            .field("rx_rekeys", &self.rx.rekey_count)
            .field("transcript_hash", &self.transcript_hash)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl NoiseTransportSession {
    /// Final SHA-256 `Noise_IK` handshake transcript hash (channel binding).
    #[must_use]
    pub const fn transcript_hash(&self) -> &[u8; 32] {
        &self.transcript_hash
    }

    /// Local static X25519 public key.
    #[must_use]
    pub const fn local_static_pub(&self) -> X25519PublicKey {
        self.local_static_pub
    }

    /// Authenticated remote peer static X25519 public key.
    #[must_use]
    pub const fn remote_static_pub(&self) -> X25519PublicKey {
        self.remote_static_pub
    }

    /// Current transmit monotonic counter within this key epoch.
    #[must_use]
    pub const fn tx_counter(&self) -> u64 {
        self.tx.counter
    }

    /// Current expected receive monotonic counter within this key epoch.
    #[must_use]
    pub const fn rx_counter(&self) -> u64 {
        self.rx.counter
    }

    /// Number of completed transmit key ratchets.
    #[must_use]
    pub const fn tx_rekey_count(&self) -> u64 {
        self.tx.rekey_count
    }

    /// Number of completed receive key ratchets.
    #[must_use]
    pub const fn rx_rekey_count(&self) -> u64 {
        self.rx.rekey_count
    }

    /// Override per-epoch rekey and total session frame ceilings (useful for
    /// deterministic rekey/close limit testing without sending 2^20 frames).
    pub const fn set_frame_limits(&mut self, max_before_rekey: u64, max_total: u64) {
        let rekey = if max_before_rekey == 0 {
            1
        } else {
            max_before_rekey
        };
        let total = if max_total < rekey { rekey } else { max_total };
        self.tx.max_frames_before_rekey = rekey;
        self.rx.max_frames_before_rekey = rekey;
        self.tx.max_total_frames = total;
        self.rx.max_total_frames = total;
    }

    /// Permanently close the session and wipe transport key material.
    pub fn close(&mut self) {
        self.closed = true;
        zeroize_bytes_best_effort(&mut self.tx.key);
        zeroize_bytes_best_effort(&mut self.tx.nonce_salt);
        zeroize_bytes_best_effort(&mut self.rx.key);
        zeroize_bytes_best_effort(&mut self.rx.nonce_salt);
    }

    /// Encrypt one frame (`plaintext.len() <= 64 KiB`) with `flags`.
    pub fn encrypt_frame(&mut self, flags: u8, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if self.closed || self.tx.total_frames >= self.tx.max_total_frames {
            self.closed = true;
            return Err(NoiseError::SessionClosed);
        }
        if flags != FRAME_FLAG_REKEY && self.tx.counter >= self.tx.max_frames_before_rekey {
            return Err(NoiseError::RekeyRequired);
        }
        if flags == FRAME_FLAG_REKEY && !plaintext.is_empty() {
            return Err(NoiseError::InvalidRekeyFrame);
        }
        if plaintext.len() > MAX_NOISE_FRAME_PLAINTEXT_BYTES {
            return Err(NoiseError::FrameTooLarge {
                offered: plaintext.len(),
                maximum: MAX_NOISE_FRAME_PLAINTEXT_BYTES,
            });
        }
        let pt_len = u32::try_from(plaintext.len()).expect("frame length <= 64 KiB fits in u32");
        let counter = self.tx.counter;
        let nonce = self.tx.nonce_for(counter);
        let aad = CipherDirection::frame_aad(&self.transcript_hash, flags, counter, pt_len);
        let (ct, tag) = xchacha20_poly1305_seal(&self.tx.key, &nonce, &aad, plaintext);

        self.tx.counter = self.tx.counter.saturating_add(1);
        self.tx.total_frames = self.tx.total_frames.saturating_add(1);
        if flags == FRAME_FLAG_REKEY {
            self.tx.ratchet_key(&self.transcript_hash);
        }

        let mut wire = Vec::with_capacity(TRANSPORT_FRAME_OVERHEAD_BYTES + ct.len());
        wire.push(flags);
        wire.extend_from_slice(&counter.to_be_bytes());
        wire.extend_from_slice(&pt_len.to_be_bytes());
        wire.extend_from_slice(&ct);
        wire.extend_from_slice(&tag);
        Ok(wire)
    }

    /// Emit an explicit in-band rekey control frame and ratchet the transmit
    /// cipher key + nonce salt immediately afterward.
    pub fn emit_rekey_frame(&mut self) -> Result<Vec<u8>, NoiseError> {
        self.encrypt_frame(FRAME_FLAG_REKEY, &[])
    }

    /// Decrypt and authenticate one wire frame, enforcing the strictly
    /// monotonic receive counter and handling in-band rekey frames.
    pub fn decrypt_frame(&mut self, wire: &[u8]) -> Result<(u8, Vec<u8>), NoiseError> {
        if self.closed || self.rx.total_frames >= self.rx.max_total_frames {
            self.closed = true;
            return Err(NoiseError::SessionClosed);
        }
        if wire.len() < TRANSPORT_FRAME_OVERHEAD_BYTES {
            return Err(NoiseError::MalformedFrame);
        }
        let flags = wire[0];
        if flags != FRAME_FLAG_FINAL && flags != FRAME_FLAG_MORE && flags != FRAME_FLAG_REKEY {
            return Err(NoiseError::MalformedFrame);
        }
        let counter = u64::from_be_bytes([
            wire[1], wire[2], wire[3], wire[4], wire[5], wire[6], wire[7], wire[8],
        ]);
        let ct_len = usize::try_from(u32::from_be_bytes([wire[9], wire[10], wire[11], wire[12]]))
            .map_err(|_| NoiseError::MalformedFrame)?;
        if ct_len > MAX_NOISE_FRAME_PLAINTEXT_BYTES {
            return Err(NoiseError::FrameTooLarge {
                offered: ct_len,
                maximum: MAX_NOISE_FRAME_PLAINTEXT_BYTES,
            });
        }
        if wire.len() != TRANSPORT_FRAME_OVERHEAD_BYTES + ct_len {
            return Err(NoiseError::MalformedFrame);
        }
        if counter != self.rx.counter {
            return Err(NoiseError::NonceReplayOrOutOfOrder {
                expected: self.rx.counter,
                observed: counter,
            });
        }
        if flags != FRAME_FLAG_REKEY && self.rx.counter >= self.rx.max_frames_before_rekey {
            return Err(NoiseError::RekeyRequired);
        }
        if flags == FRAME_FLAG_REKEY && ct_len != 0 {
            return Err(NoiseError::InvalidRekeyFrame);
        }

        let ct = &wire[13..13 + ct_len];
        let tag: [u8; AEAD_TAG_BYTES] = wire[13 + ct_len..]
            .try_into()
            .map_err(|_| NoiseError::MalformedFrame)?;
        let nonce = self.rx.nonce_for(counter);
        let aad = CipherDirection::frame_aad(
            &self.transcript_hash,
            flags,
            counter,
            u32::try_from(ct_len).expect("ct_len <= 64 KiB fits u32"),
        );
        let pt = xchacha20_poly1305_open(&self.rx.key, &nonce, &aad, ct, &tag)?;

        self.rx.counter = self.rx.counter.saturating_add(1);
        self.rx.total_frames = self.rx.total_frames.saturating_add(1);
        if flags == FRAME_FLAG_REKEY {
            self.rx.ratchet_key(&self.transcript_hash);
        }
        Ok((flags, pt))
    }

    /// Segment a logical ATP message (up to [`MAX_ASSEMBLED_MESSAGE_BYTES`])
    /// into authenticated `<= 64 KiB` frames, emitting automatic rekey frames
    /// whenever the epoch ceiling is reached.
    pub fn seal_message(&mut self, message: &[u8]) -> Result<Vec<Vec<u8>>, NoiseError> {
        if message.len() > MAX_ASSEMBLED_MESSAGE_BYTES {
            return Err(NoiseError::MessageTooLarge {
                offered: message.len(),
                maximum: MAX_ASSEMBLED_MESSAGE_BYTES,
            });
        }
        if message.is_empty() {
            let mut frames = Vec::with_capacity(2);
            if self.tx.counter >= self.tx.max_frames_before_rekey {
                frames.push(self.emit_rekey_frame()?);
            }
            frames.push(self.encrypt_frame(FRAME_FLAG_FINAL, &[])?);
            return Ok(frames);
        }
        let chunk_count = message.len().div_ceil(MAX_NOISE_FRAME_PLAINTEXT_BYTES);
        let mut frames = Vec::with_capacity(chunk_count);
        for (idx, chunk) in message.chunks(MAX_NOISE_FRAME_PLAINTEXT_BYTES).enumerate() {
            if self.tx.counter >= self.tx.max_frames_before_rekey {
                frames.push(self.emit_rekey_frame()?);
            }
            let flags = if idx + 1 == chunk_count {
                FRAME_FLAG_FINAL
            } else {
                FRAME_FLAG_MORE
            };
            frames.push(self.encrypt_frame(flags, chunk)?);
        }
        Ok(frames)
    }
}
