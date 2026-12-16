//! SSH-2.0 protocol session state machine and channel management.
//!
//! Provides a pure-Rust, SANS-I/O SSH server state machine that executes
//! identification exchange, initial and subsequent key exchanges (with OpenSSH
//! strict-KEX and RFC 8308 `ext-info-s` extension negotiation), pluggable or
//! deploy-key authentication, and single-channel Git or concurrent multi-channel
//! connection handling with forwarding/global requests.
//!
//! Host signing always runs through [`SshHostSigner`], so the session never
//! needs access to raw host-key secret bytes.

mod guard;
mod ingress;
mod negotiation;
mod rekey;
use rekey::{RekeyPhase, RekeyState};
#[cfg(test)]
mod ingress_tests;
#[cfg(test)]
mod protocol_tests;

use core::fmt::{self, Display, Formatter};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use asupersync::util::EntropySource;
use ed25519_dalek::SigningKey;
use fgit_crypto::sha256_digest;
use fgit_identity::deploy_key::DeployKeyBinding;
use fgit_types::PrincipalId;
#[cfg(test)]
use fgit_types::RepositoryId;

use crate::auth::{
    AuthRefusal, SshCommandAuthorizer, SshCommandGrant, StaticDeployKeyAuthorizer,
    verify_client_signature,
};
use crate::command::{CommandParseRefusal, SshGitCommand};
use crate::crypto::{
    CIPHER_CHACHA20_POLY1305, CryptoError, Curve25519Kex, KEX_CURVE25519_SHA256,
    KEX_CURVE25519_SHA256_LIBSSH, OpenSshChaCha20Poly1305, SSH_ED25519_ALGORITHM, derive_key,
};
#[cfg(test)]
use crate::crypto::{encode_ed25519_public_key, sign_ed25519};
use crate::handlers::{
    ChannelOpenDecision, ChannelOpenKind, ChannelOpenRequest, ChannelRequestDecision,
    ChannelRequestPayload, DEFAULT_MAX_AUTH_ATTEMPTS, GlobalRequestDecision, GlobalRequestKind,
    MAX_CONCURRENT_CHANNELS, MAX_EXT_INFO_ENTRIES, MAX_EXT_INFO_FIELD_BYTES, SshConnectionHandler,
    SshServerConfig, SshUserAuthHandler, UserAuthDecision, UserAuthMethod, UserAuthRequest,
    open_failure,
};
use crate::signer::{Ed25519HostSigner, SshHostSigner};
use crate::wire::{
    MAX_PACKET_BYTES, WireError, WireReader, WireWriter, decode_cleartext_packet,
    encode_cleartext_packet,
};

/// FrankenGit SSH identification string.
pub const SERVER_IDENTIFICATION: &str = "SSH-2.0-FrankenGit-0.1";

/// Maximum window size for SSH channel flow control (2 MiB).
pub const DEFAULT_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
/// Maximum channel packet size (32 KiB).
pub const DEFAULT_MAX_PACKET_SIZE: u32 = 32 * 1024;
/// RFC 4253 section 4.2: the identification line, including CR LF, is at most
/// 255 bytes. Anything longer is refused before it can grow the input buffer.
pub const MAX_IDENTIFICATION_BYTES: usize = 255;
/// Bound on a client's `GIT_PROTOCOL` environment value. Git sends a few
/// bytes (`version=2`); a longer value is refused, never stored.
pub const MAX_GIT_PROTOCOL_BYTES: usize = 256;
/// OpenSSH strict key exchange markers (Terrapin mitigation, CVE-2023-48795).
pub const KEX_STRICT_SERVER: &str = "kex-strict-s-v00@openssh.com";
/// The client-side strict key exchange marker.
pub const KEX_STRICT_CLIENT: &str = "kex-strict-c-v00@openssh.com";
/// RFC 8308 section 2.1 server extension-negotiation pseudo-algorithm marker.
pub const EXT_INFO_SERVER: &str = "ext-info-s";
/// RFC 8308 section 2.1 client extension-negotiation pseudo-algorithm marker.
pub const EXT_INFO_CLIENT: &str = "ext-info-c";
/// Bytes of CHANNEL_DATA framing around the data string: type, channel, length.
const CHANNEL_DATA_OVERHEAD: u32 = 1 + 4 + 4;
/// Bound on retained closed-channel IDs for status queries in long sessions.
const MAX_CLOSED_CHANNEL_HISTORY: usize = 4_096;

/// SSH message type codes (RFC 4250 / RFC 4253 / RFC 4254 / RFC 8308).
pub mod msg {
    pub const DISCONNECT: u8 = 1;
    pub const IGNORE: u8 = 2;
    pub const UNIMPLEMENTED: u8 = 3;
    pub const SERVICE_REQUEST: u8 = 5;
    pub const SERVICE_ACCEPT: u8 = 6;
    pub const EXT_INFO: u8 = 7;
    pub const KEXINIT: u8 = 20;
    pub const NEWKEYS: u8 = 21;
    pub const KEX_ECDH_INIT: u8 = 30;
    pub const KEX_ECDH_REPLY: u8 = 31;
    pub const USERAUTH_REQUEST: u8 = 50;
    pub const USERAUTH_FAILURE: u8 = 51;
    pub const USERAUTH_SUCCESS: u8 = 52;
    pub const USERAUTH_PK_OK: u8 = 60;
    pub const GLOBAL_REQUEST: u8 = 80;
    pub const REQUEST_SUCCESS: u8 = 81;
    pub const REQUEST_FAILURE: u8 = 82;
    pub const CHANNEL_OPEN: u8 = 90;
    pub const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
    pub const CHANNEL_OPEN_FAILURE: u8 = 92;
    pub const CHANNEL_WINDOW_ADJUST: u8 = 93;
    pub const CHANNEL_DATA: u8 = 94;
    pub const CHANNEL_EXTENDED_DATA: u8 = 95;
    pub const CHANNEL_EOF: u8 = 96;
    pub const CHANNEL_CLOSE: u8 = 97;
    pub const CHANNEL_REQUEST: u8 = 98;
    pub const CHANNEL_SUCCESS: u8 = 99;
    pub const CHANNEL_FAILURE: u8 = 100;
}

/// Errors occurring during SSH session protocol operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SshSessionError {
    Wire(WireError),
    Crypto(CryptoError),
    Auth(AuthRefusal),
    Command(CommandParseRefusal),
    ProtocolViolation { reason: String },
    Disconnected { reason: String },
}

impl Display for SshSessionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(err) => write!(formatter, "SSH wire error: {err}"),
            Self::Crypto(err) => write!(formatter, "SSH crypto error: {err}"),
            Self::Auth(err) => write!(formatter, "SSH authentication refusal: {err}"),
            Self::Command(err) => write!(formatter, "SSH command refusal: {err}"),
            Self::ProtocolViolation { reason } => {
                write!(formatter, "SSH protocol violation: {reason}")
            }
            Self::Disconnected { reason } => {
                write!(formatter, "SSH session disconnected: {reason}")
            }
        }
    }
}

impl core::error::Error for SshSessionError {}

impl From<WireError> for SshSessionError {
    fn from(err: WireError) -> Self {
        Self::Wire(err)
    }
}

impl From<CryptoError> for SshSessionError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<AuthRefusal> for SshSessionError {
    fn from(err: AuthRefusal) -> Self {
        Self::Auth(err)
    }
}

impl From<CommandParseRefusal> for SshSessionError {
    fn from(err: CommandParseRefusal) -> Self {
        Self::Command(err)
    }
}

/// Phase in the SSH session lifecycle.
#[derive(Debug, PartialEq, Eq)]
pub enum SessionPhase {
    /// Reading/writing identification strings.
    Identification,
    /// Exchanging KEXINIT and Curve25519 ECDH keys.
    KeyExchange,
    /// Authenticating user via publickey or pluggable auth handler.
    UserAuth,
    /// Authenticated and ready for channels / global requests.
    ChannelReady,
    /// At least one channel is open / active.
    ActiveChannel,
    /// Session closed or disconnected.
    Closed,
}

/// RFC 4254 section 5.3 end-of-channel progress for one channel.
#[derive(Clone, Copy, Debug, Default)]
struct ChannelTeardown {
    eof_received: bool,
    close_received: bool,
    /// Whether our CHANNEL_CLOSE was sent; a peer's CLOSE is answered only
    /// when ours has not been sent yet.
    close_sent: bool,
}

/// Independent per-channel window, framing, buffer, and teardown state.
struct ChannelSlot {
    client_channel_id: u32,
    channel_type: String,
    client_window_size: u32,
    client_max_packet: u32,
    server_window_size: u32,
    initial_server_window: u32,
    server_max_packet: u32,
    input_data: Vec<u8>,
    teardown: ChannelTeardown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KexStrictness {
    Standard,
    Strict,
}

impl KexStrictness {
    const fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ChannelClosePolicy {
    CloseSession,
    KeepSessionOpen,
}

impl ChannelClosePolicy {
    const fn closes_session(self) -> bool {
        matches!(self, Self::CloseSession)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ExtInfoFlags(u8);

impl ExtInfoFlags {
    const NONE: Self = Self(0);
    const PEER_OFFERED: u8 = 1 << 0;
    const SERVER_SENT: u8 = 1 << 1;
    const PEER_RECEIVED: u8 = 1 << 2;
    const PEER_ALLOWED: u8 = 1 << 3;

    const fn has(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }

    const fn enable(&mut self, flag: u8) {
        self.0 |= flag;
    }

    const fn clear(&mut self, flag: u8) {
        self.0 &= !flag;
    }

    const fn set(&mut self, flag: u8, enabled: bool) {
        if enabled {
            self.enable(flag);
        } else {
            self.clear(flag);
        }
    }
}

/// A server-side SANS-I/O SSH session.
pub struct SshServerSession {
    phase: SessionPhase,
    rekey: RekeyState,
    terminal_error: Option<SshSessionError>,
    /// Runtime-owned entropy for the ephemeral key, KEXINIT cookie and padding.
    entropy: Arc<dyn EntropySource>,
    /// Whether both sides negotiated OpenSSH strict key exchange.
    kex_strictness: KexStrictness,
    /// RFC 8308 `ext-info` negotiation and one-shot receipt flags.
    ext_info: ExtInfoFlags,
    /// Extensions advertised in our RFC 8308 `SSH_MSG_EXT_INFO`.
    server_extensions: Vec<(String, String)>,
    /// Extensions received in the peer's RFC 8308 `SSH_MSG_EXT_INFO`.
    peer_extensions: Vec<(String, String)>,
    /// Discard exactly one incorrectly guessed first KEX packet (RFC 4253).
    discard_next_kex_packet: bool,
    /// Host-key signer boundary (session never needs raw host-key secret bytes).
    host_signer: Arc<dyn SshHostSigner>,
    /// Git command authorizer (present in default single-channel Git mode).
    authorizer: Option<Arc<dyn SshCommandAuthorizer>>,
    /// Pluggable user-auth handler (present in `with_config` mode).
    user_auth: Option<Arc<dyn SshUserAuthHandler>>,
    /// Pluggable multi-channel / forwarding handler (present in `with_config` mode).
    connection_handler: Option<Arc<dyn SshConnectionHandler>>,
    /// Maximum failed/total authentication attempts before disconnect.
    max_auth_attempts: u32,
    auth_attempts: u32,
    /// Single-channel Git mode closes the session when channel 0 closes;
    /// multi-channel pluggable sessions stay open across individual channel closes.
    channel_close_policy: ChannelClosePolicy,
    server_ident: String,
    client_ident: Option<String>,
    server_kexinit_payload: Option<Vec<u8>>,
    client_kexinit_payload: Option<Vec<u8>>,
    ephemeral_kex: Option<Curve25519Kex>,
    session_id: Option<[u8; 32]>,
    inbound_cipher: Option<OpenSshChaCha20Poly1305>,
    pending_inbound_key: Option<[u8; 64]>,
    outbound_cipher: Option<OpenSshChaCha20Poly1305>,
    inbound_packet_count: u64,
    outbound_packet_count: u64,
    incoming_buffer: Vec<u8>,
    userauth_service_accepted: bool,
    authenticated: bool,
    authenticated_identity: Option<String>,
    authenticated_key: Option<[u8; 32]>,
    authenticated_grant: Option<SshCommandGrant>,
    channels: BTreeMap<u32, ChannelSlot>,
    closed_channels: BTreeSet<u32>,
    next_server_channel_id: u32,
    active_command: Option<SshGitCommand>,
    /// The `GIT_PROTOCOL` value from an `env` request before exec.
    git_protocol: Option<Vec<u8>>,
    outgoing_bytes: Vec<u8>,
}

impl SshServerSession {
    /// Creates a Git single-channel session with explicit fixed deploy-key grants.
    ///
    /// These bindings remain the authorization source for this session. Use
    /// [`Self::with_authorizer`] for a live source checked when exec arrives, or
    /// [`Self::with_config`] for pluggable auth, external host signing, and
    /// concurrent channels.
    #[must_use]
    pub fn new(
        server_signing_key: SigningKey,
        deploy_keys: Vec<DeployKeyBinding>,
        entropy: Arc<dyn EntropySource>,
    ) -> Self {
        Self::with_authorizer(
            server_signing_key,
            Arc::new(StaticDeployKeyAuthorizer::new(deploy_keys)),
            entropy,
        )
    }

    /// Creates a Git single-channel session using an in-process Ed25519 key and
    /// a live [`SshCommandAuthorizer`].
    #[must_use]
    pub fn with_authorizer(
        server_signing_key: SigningKey,
        authorizer: Arc<dyn SshCommandAuthorizer>,
        entropy: Arc<dyn EntropySource>,
    ) -> Self {
        Self::with_signer_and_authorizer(
            Arc::new(Ed25519HostSigner::new(server_signing_key)),
            authorizer,
            entropy,
        )
    }

    /// Creates a Git single-channel session backed by an external
    /// [`SshHostSigner`] so the session never holds raw host-key bytes.
    #[must_use]
    pub fn with_signer_and_authorizer(
        host_signer: Arc<dyn SshHostSigner>,
        authorizer: Arc<dyn SshCommandAuthorizer>,
        entropy: Arc<dyn EntropySource>,
    ) -> Self {
        let sig_alg = host_signer.algorithm().to_owned();
        Self {
            phase: SessionPhase::Identification,
            rekey: RekeyState::default(),
            terminal_error: None,
            entropy,
            kex_strictness: KexStrictness::Standard,
            ext_info: ExtInfoFlags::NONE,
            server_extensions: vec![("server-sig-algs".to_owned(), sig_alg)],
            peer_extensions: Vec::new(),
            discard_next_kex_packet: false,
            host_signer,
            authorizer: Some(authorizer),
            user_auth: None,
            connection_handler: None,
            max_auth_attempts: DEFAULT_MAX_AUTH_ATTEMPTS,
            auth_attempts: 0,
            channel_close_policy: ChannelClosePolicy::CloseSession,
            server_ident: SERVER_IDENTIFICATION.to_owned(),
            client_ident: None,
            server_kexinit_payload: None,
            client_kexinit_payload: None,
            ephemeral_kex: None,
            session_id: None,
            inbound_cipher: None,
            pending_inbound_key: None,
            outbound_cipher: None,
            inbound_packet_count: 0,
            outbound_packet_count: 0,
            incoming_buffer: Vec::new(),
            userauth_service_accepted: false,
            authenticated: false,
            authenticated_identity: None,
            authenticated_key: None,
            authenticated_grant: None,
            channels: BTreeMap::new(),
            closed_channels: BTreeSet::new(),
            next_server_channel_id: 0,
            active_command: None,
            git_protocol: None,
            outgoing_bytes: Vec::new(),
        }
    }

    /// Creates a pluggable multi-channel SSH session with an external host
    /// signer, pluggable user authentication, concurrent channels, forwarding /
    /// global requests, and RFC 8308 `ext-info-s` extension negotiation.
    #[must_use]
    pub fn with_config(config: SshServerConfig) -> Self {
        let server_extensions: Vec<(String, String)> = config
            .server_extensions
            .into_iter()
            .filter(|(k, v)| {
                !k.is_empty()
                    && k.len() <= MAX_EXT_INFO_FIELD_BYTES
                    && v.len() <= MAX_EXT_INFO_FIELD_BYTES
            })
            .take(MAX_EXT_INFO_ENTRIES)
            .collect();
        Self {
            phase: SessionPhase::Identification,
            rekey: RekeyState::default(),
            terminal_error: None,
            entropy: config.entropy,
            kex_strictness: KexStrictness::Standard,
            ext_info: ExtInfoFlags::NONE,
            server_extensions,
            peer_extensions: Vec::new(),
            discard_next_kex_packet: false,
            host_signer: config.host_signer,
            authorizer: None,
            user_auth: Some(config.user_auth),
            connection_handler: Some(config.connection),
            max_auth_attempts: config.max_auth_attempts.max(1),
            auth_attempts: 0,
            channel_close_policy: ChannelClosePolicy::KeepSessionOpen,
            server_ident: config.server_ident,
            client_ident: None,
            server_kexinit_payload: None,
            client_kexinit_payload: None,
            ephemeral_kex: None,
            session_id: None,
            inbound_cipher: None,
            pending_inbound_key: None,
            outbound_cipher: None,
            inbound_packet_count: 0,
            outbound_packet_count: 0,
            incoming_buffer: Vec::new(),
            userauth_service_accepted: false,
            authenticated: false,
            authenticated_identity: None,
            authenticated_key: None,
            authenticated_grant: None,
            channels: BTreeMap::new(),
            closed_channels: BTreeSet::new(),
            next_server_channel_id: 0,
            active_command: None,
            git_protocol: None,
            outgoing_bytes: Vec::new(),
        }
    }

    /// The current lifecycle phase.
    #[must_use]
    pub const fn phase(&self) -> &SessionPhase {
        &self.phase
    }

    /// The session identifier: the first key exchange's hash `H`, which the
    /// client signs during publickey authentication. It is transcript-derived
    /// and public, not key material.
    #[must_use]
    pub const fn session_id(&self) -> Option<[u8; 32]> {
        self.session_id
    }

    /// Whether OpenSSH strict key exchange (Terrapin mitigation) is in force.
    #[must_use]
    pub const fn strict_kex(&self) -> bool {
        self.kex_strictness.is_strict()
    }

    /// Whether the client offered RFC 8308 `ext-info-c` in its initial KEXINIT.
    #[must_use]
    pub const fn peer_ext_info(&self) -> bool {
        self.ext_info.has(ExtInfoFlags::PEER_OFFERED)
    }

    /// Whether the server emitted `SSH_MSG_EXT_INFO` after initial `NEWKEYS`.
    #[must_use]
    pub const fn ext_info_sent(&self) -> bool {
        self.ext_info.has(ExtInfoFlags::SERVER_SENT)
    }

    /// Extensions advertised by this server in `SSH_MSG_EXT_INFO`.
    #[must_use]
    pub fn server_extensions(&self) -> &[(String, String)] {
        &self.server_extensions
    }

    /// Extensions received in the client's `SSH_MSG_EXT_INFO`, if any.
    #[must_use]
    pub fn peer_extensions(&self) -> &[(String, String)] {
        &self.peer_extensions
    }

    /// Draws `N` fresh bytes from the session's entropy source.
    fn random_bytes<const N: usize>(&self) -> [u8; N] {
        let mut bytes = [0u8; N];
        self.entropy.fill_bytes(&mut bytes);
        bytes
    }

    /// Canonical identity accepted by the user authentication boundary.
    #[must_use]
    pub fn authenticated_identity(&self) -> Option<&str> {
        self.authenticated_identity.as_deref()
    }

    /// The verified 32-byte Ed25519 client public key, if authenticated by key.
    #[must_use]
    pub const fn authenticated_key(&self) -> Option<[u8; 32]> {
        self.authenticated_key
    }

    /// The principal selected by successful Git command authorization.
    /// This identity alone is not a write grant: receive consumers must retain
    /// the complete [`Self::authenticated_grant`] including its ref ceiling.
    #[must_use]
    pub const fn authenticated_principal(&self) -> Option<PrincipalId> {
        match &self.authenticated_grant {
            Some(grant) => Some(grant.principal()),
            None => None,
        }
    }

    /// The exact grant selected at exec, retained unchanged across rekey.
    #[must_use]
    pub const fn authenticated_grant(&self) -> Option<&SshCommandGrant> {
        self.authenticated_grant.as_ref()
    }

    /// The active Git command, if authorized and running.
    #[must_use]
    pub const fn active_command(&self) -> Option<&SshGitCommand> {
        self.active_command.as_ref()
    }

    /// The client's `GIT_PROTOCOL` value, sent by an `env` request before
    /// exec, if any. It is untrusted data for the Git service to interpret.
    #[must_use]
    pub fn git_protocol(&self) -> Option<&[u8]> {
        self.git_protocol.as_deref()
    }

    /// Server-side IDs of all currently open (non-closed) channels, in ascending order.
    #[must_use]
    pub fn open_channel_ids(&self) -> Vec<u32> {
        self.channels
            .iter()
            .filter(|(_, slot)| !slot.teardown.close_sent && !slot.teardown.close_received)
            .map(|(&id, _)| id)
            .collect()
    }

    /// Peer-assigned channel ID for `server_channel_id`, if open or closing.
    #[must_use]
    pub fn channel_peer_id(&self, server_channel_id: u32) -> Option<u32> {
        self.channels
            .get(&server_channel_id)
            .map(|slot| slot.client_channel_id)
    }

    /// Channel type string (e.g. `"session"`, `"direct-tcpip"`) for `server_channel_id`.
    #[must_use]
    pub fn channel_type(&self, server_channel_id: u32) -> Option<&str> {
        self.channels
            .get(&server_channel_id)
            .map(|slot| slot.channel_type.as_str())
    }

    /// Remaining bytes the client allows us to send on `server_channel_id`.
    #[must_use]
    pub fn channel_client_window(&self, server_channel_id: u32) -> Option<u32> {
        self.channels
            .get(&server_channel_id)
            .map(|slot| slot.client_window_size)
    }

    /// Whether the peer sent EOF on `server_channel_id`.
    #[must_use]
    pub fn is_channel_eof_received_on(&self, server_channel_id: u32) -> bool {
        self.channels
            .get(&server_channel_id)
            .is_some_and(|slot| slot.teardown.eof_received)
    }

    /// Whether `server_channel_id` has received a peer close or finished closing.
    #[must_use]
    pub fn is_channel_closed_on(&self, server_channel_id: u32) -> bool {
        self.channels
            .get(&server_channel_id)
            .is_some_and(|slot| slot.teardown.close_received)
            || self.closed_channels.contains(&server_channel_id)
    }

    /// The client channel ID of channel 0, if opened (single-channel Git convenience).
    #[must_use]
    pub fn client_channel_id(&self) -> Option<u32> {
        self.channel_peer_id(0)
    }

    /// Whether the client sent EOF on channel 0.
    #[must_use]
    pub fn is_channel_eof_received(&self) -> bool {
        self.is_channel_eof_received_on(0)
    }

    /// Whether the client sent close on channel 0.
    #[must_use]
    pub fn is_channel_closed(&self) -> bool {
        self.is_channel_closed_on(0)
    }

    /// Takes queued outgoing bytes to send to the network transport.
    pub fn take_outgoing_bytes(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outgoing_bytes)
    }

    /// Takes queued input bytes for `server_channel_id`, issuing a per-channel
    /// `SSH_MSG_CHANNEL_WINDOW_ADJUST` when half its receive window has been
    /// consumed.
    pub fn take_channel_input_on(&mut self, server_channel_id: u32) -> Vec<u8> {
        let (taken, adjust_packet) = {
            let Some(slot) = self.channels.get_mut(&server_channel_id) else {
                return Vec::new();
            };
            let taken = core::mem::take(&mut slot.input_data);
            let adjust = if !taken.is_empty()
                && self.phase != SessionPhase::Closed
                && !slot.teardown.eof_received
                && !slot.teardown.close_received
                && !slot.teardown.close_sent
                && slot.server_window_size <= slot.initial_server_window / 2
            {
                let increment = slot.initial_server_window - slot.server_window_size;
                slot.server_window_size = slot.initial_server_window;
                Some((slot.client_channel_id, increment))
            } else {
                None
            };
            (taken, adjust)
        };
        if let Some((peer_channel, increment)) = adjust_packet {
            let mut adjust = WireWriter::new();
            adjust.write_u8(msg::CHANNEL_WINDOW_ADJUST);
            adjust.write_u32(peer_channel);
            adjust.write_u32(increment);
            self.send_packet(&adjust.into_bytes());
        }
        taken
    }

    /// Takes queued channel data on channel 0 (stdin to Git).
    pub fn take_channel_input(&mut self) -> Vec<u8> {
        self.take_channel_input_on(0)
    }

    /// Begins the session by emitting the identification banner.
    pub fn start(&mut self) {
        let banner = format!("{}\r\n", self.server_ident);
        self.outgoing_bytes.extend_from_slice(banner.as_bytes());
    }

    /// Feeds incoming raw wire bytes into the session engine.
    ///
    /// # Errors
    ///
    /// Returns [`SshSessionError`] if a wire error, cryptographic failure,
    /// or protocol violation occurs.
    pub fn handle_incoming_bytes(&mut self, input: &[u8]) -> Result<(), SshSessionError> {
        if self.phase == SessionPhase::Closed {
            return Err(SshSessionError::Disconnected {
                reason: "session is closed".to_owned(),
            });
        }
        let result = self.process_incoming_bytes(input);
        // Preserve the original bounded-output refusal even if more bytes in
        // the same burst subsequently encounter the already-closed session.
        let result = self.terminal_error.clone().map_or(result, Err);
        if let Err(error) = &result {
            self.fail_session(error.clone());
        }
        result
    }

    /// Decodes a packet from incoming slice, returning payload and bytes consumed.
    fn decode_packet(
        inbound_cipher: &mut Option<OpenSshChaCha20Poly1305>,
        input: &[u8],
    ) -> Result<(Vec<u8>, usize), SshSessionError> {
        if let Some(cipher) = inbound_cipher {
            if input.len() < 20 {
                return Err(WireError::UnexpectedEof {
                    expected: 20,
                    available: input.len(),
                }
                .into());
            }
            let mut len_arr = [0u8; 4];
            len_arr.copy_from_slice(&input[0..4]);
            let packet_len = cipher.decrypt_packet_length(&len_arr) as usize;
            if packet_len > MAX_PACKET_BYTES {
                return Err(WireError::PacketTooLarge {
                    observed: packet_len,
                    limit: MAX_PACKET_BYTES,
                }
                .into());
            }
            let total = 4 + packet_len + 16;
            if input.len() < total {
                return Err(WireError::UnexpectedEof {
                    expected: total,
                    available: input.len(),
                }
                .into());
            }
            let payload = cipher.decrypt_packet(&input[..total])?;
            Ok((payload, total))
        } else {
            if input.len() < 4 {
                return Err(WireError::UnexpectedEof {
                    expected: 4,
                    available: input.len(),
                }
                .into());
            }
            let packet_len = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
            if packet_len > MAX_PACKET_BYTES {
                return Err(WireError::PacketTooLarge {
                    observed: packet_len,
                    limit: MAX_PACKET_BYTES,
                }
                .into());
            }
            let total = (4 + packet_len).max(5);
            if input.len() < total {
                return Err(WireError::UnexpectedEof {
                    expected: total,
                    available: input.len(),
                }
                .into());
            }
            let payload = decode_cleartext_packet(&input[..total])?.to_vec();
            Ok((payload, total))
        }
    }

    /// Sends a packet with payload.
    fn send_packet(&mut self, payload: &[u8]) {
        if self.phase == SessionPhase::Closed {
            return;
        }
        match self.defer_rekey_output(payload) {
            Ok(true) => return,
            Err(error) => {
                self.fail_session(error);
                return;
            }
            Ok(false) => {}
        }
        // RFC 4253 section 6: padding SHOULD be random.
        let padding: [u8; 16] = self.random_bytes();
        if let Some(ref mut cipher) = self.outbound_cipher {
            let wire = cipher.encrypt_packet(payload, &padding);
            self.outgoing_bytes.extend_from_slice(&wire);
        } else {
            let wire = encode_cleartext_packet(payload, &padding);
            self.outgoing_bytes.extend_from_slice(&wire);
        }
        self.outbound_packet_count = self.outbound_packet_count.wrapping_add(1);
    }

    /// Sends server KEXINIT packet.
    fn send_kexinit(&mut self) {
        let mut writer = WireWriter::new();
        writer.write_u8(msg::KEXINIT);
        // 16-byte random cookie (RFC 4253 section 7.1)
        let cookie: [u8; 16] = self.random_bytes();
        writer.write_raw(&cookie);
        // KEX algorithms; strict-KEX and RFC 8308 ext-info-s markers appear ONLY
        // in the initial KEXINIT and are never selected as KEX algorithms.
        if self.session_id.is_none() {
            writer.write_name_list(&[
                KEX_CURVE25519_SHA256,
                KEX_CURVE25519_SHA256_LIBSSH,
                KEX_STRICT_SERVER,
                EXT_INFO_SERVER,
            ]);
        } else {
            writer.write_name_list(&[KEX_CURVE25519_SHA256, KEX_CURVE25519_SHA256_LIBSSH]);
        }
        // Server host key algorithms (derived from external signer boundary)
        writer.write_name_list(&[self.host_signer.algorithm()]);
        // Ciphers
        writer.write_name_list(&[CIPHER_CHACHA20_POLY1305]);
        writer.write_name_list(&[CIPHER_CHACHA20_POLY1305]);
        // MACs
        writer.write_name_list(&["none"]);
        writer.write_name_list(&["none"]);
        // Compression
        writer.write_name_list(&["none"]);
        writer.write_name_list(&["none"]);
        // Languages
        writer.write_name_list(&[]);
        writer.write_name_list(&[]);
        // first_kex_packet_follows
        writer.write_bool(false);
        // reserved
        writer.write_u32(0);

        let payload = writer.into_bytes();
        self.server_kexinit_payload = Some(payload.clone());
        self.send_packet(&payload);
    }

    /// Emits RFC 8308 `SSH_MSG_EXT_INFO` immediately after initial `NEWKEYS`.
    fn send_ext_info(&mut self) {
        if self.server_extensions.is_empty() {
            return;
        }
        let mut writer = WireWriter::new();
        writer.write_u8(msg::EXT_INFO);
        writer.write_u32(self.server_extensions.len() as u32);
        for (name, value) in &self.server_extensions {
            writer.write_utf8(name);
            writer.write_utf8(value);
        }
        self.send_packet(&writer.into_bytes());
        self.ext_info.enable(ExtInfoFlags::SERVER_SENT);
    }

    /// Handles a decrypted packet payload.
    fn handle_packet(&mut self, payload: &[u8]) -> Result<(), SshSessionError> {
        // The guessed packet is consumed at the transport layer only: it
        // cannot authenticate, open a channel, or execute application work.
        if core::mem::take(&mut self.discard_next_kex_packet)
            && payload.first() != Some(&msg::DISCONNECT)
        {
            return Ok(());
        }
        self.validate_packet(payload)?;
        let mut reader = WireReader::new(payload);
        let msg_type = reader.read_u8()?;
        // RFC 8308 §2.4: peer EXT_INFO is only permitted as the immediate packet
        // following the peer's first NEWKEYS; any packet other than NEWKEYS closes
        // that one-shot window permanently.
        if msg_type != msg::NEWKEYS {
            self.ext_info.clear(ExtInfoFlags::PEER_ALLOWED);
        }
        if (50..80).contains(&msg_type) && self.authenticated {
            return Ok(());
        }

        // Strict KEX: until the client's first NEWKEYS, only key-exchange
        // messages are legal. A stray IGNORE/DEBUG/EXT_INFO injected there is
        // refused to prevent Terrapin sequence-number shifts.
        if self.kex_strictness.is_strict()
            && self.inbound_cipher.is_none()
            && !matches!(
                msg_type,
                msg::KEXINIT | msg::KEX_ECDH_INIT | msg::NEWKEYS | msg::DISCONNECT
            )
        {
            return Err(SshSessionError::ProtocolViolation {
                reason: format!("message {msg_type} is not allowed during strict key exchange"),
            });
        }

        match msg_type {
            msg::DISCONNECT => {
                let reason_code = reader.read_u32().unwrap_or(0);
                let desc = reader.read_utf8().unwrap_or("");
                self.phase = SessionPhase::Closed;
                return Err(SshSessionError::Disconnected {
                    reason: format!("peer sent disconnect ({reason_code}): {desc}"),
                });
            }
            msg::IGNORE => {}
            msg::EXT_INFO => {
                let count = reader.read_u32()? as usize;
                let mut parsed = Vec::with_capacity(count);
                for _ in 0..count {
                    let name = reader.read_utf8()?.to_owned();
                    let value = reader.read_utf8()?.to_owned();
                    parsed.push((name, value));
                }
                self.peer_extensions = parsed;
                self.ext_info.enable(ExtInfoFlags::PEER_RECEIVED);
            }
            msg::KEXINIT => self.accept_kexinit(payload)?,
            msg::KEX_ECDH_INIT => {
                let client_pub = reader.read_string()?;
                if client_pub.len() != 32 {
                    return Err(CryptoError::InvalidPublicKeyLength {
                        observed: client_pub.len(),
                    }
                    .into());
                }
                let mut client_pub_arr = [0u8; 32];
                client_pub_arr.copy_from_slice(client_pub);

                // The ephemeral secret is single-use: taking it here means a
                // replayed KEX_ECDH_INIT cannot reuse it.
                let kex = self.ephemeral_kex.take().ok_or_else(|| {
                    SshSessionError::ProtocolViolation {
                        reason: "KEX_ECDH_INIT received before KEXINIT".to_owned(),
                    }
                })?;

                let shared_secret = kex.compute_shared_secret(&client_pub_arr)?;

                // Format shared secret as mpint
                let mut mpint_writer = WireWriter::new();
                mpint_writer.write_mpint(&shared_secret);
                let k_mpint = mpint_writer.into_bytes();

                // Query external host signer for public key blob and exchange-hash signature.
                let host_key_blob = self.host_signer.public_key_blob();

                let mut hash_writer = WireWriter::new();
                hash_writer.write_string(self.client_ident.as_ref().unwrap().as_bytes());
                hash_writer.write_string(self.server_ident.as_bytes());
                hash_writer.write_string(self.client_kexinit_payload.as_ref().unwrap());
                hash_writer.write_string(self.server_kexinit_payload.as_ref().unwrap());
                hash_writer.write_string(&host_key_blob);
                hash_writer.write_string(&client_pub_arr);
                hash_writer.write_string(kex.public_key());
                hash_writer.write_raw(&k_mpint);

                let hash_h = sha256_digest(&hash_writer.into_bytes());

                // Sign exchange hash H through the external host signer BEFORE
                // emitting KEX_ECDH_REPLY or advancing session_id/keys.
                let sig_blob = self.host_signer.sign(&hash_h)?;

                let initial_kex = self.session_id.is_none();
                if initial_kex {
                    self.session_id = Some(hash_h);
                }
                let session_id = self.session_id.unwrap();

                // Send KEX_ECDH_REPLY
                let mut reply = WireWriter::new();
                reply.write_u8(msg::KEX_ECDH_REPLY);
                reply.write_string(&host_key_blob);
                reply.write_string(kex.public_key());
                reply.write_string(&sig_blob);
                self.send_packet(&reply.into_bytes());

                // Derive keys per RFC 4253 section 7.2
                let client_key = derive_key(&k_mpint, &hash_h, b'C', &session_id, 64);
                let server_key = derive_key(&k_mpint, &hash_h, b'D', &session_id, 64);

                let mut c_key_arr = [0u8; 64];
                let mut s_key_arr = [0u8; 64];
                c_key_arr.copy_from_slice(&client_key);
                s_key_arr.copy_from_slice(&server_key);

                // Send NEWKEYS
                let mut newkeys = WireWriter::new();
                newkeys.write_u8(msg::NEWKEYS);
                self.send_packet(&newkeys.into_bytes());

                // Activate outbound cipher. Strict KEX resets sequence number
                // to zero after NEWKEYS; otherwise it continues.
                let outbound_sequence = if self.kex_strictness.is_strict() {
                    0
                } else {
                    self.outbound_cipher.as_ref().map_or(
                        self.outbound_packet_count,
                        OpenSshChaCha20Poly1305::sequence_number,
                    )
                };
                self.outbound_cipher = Some(OpenSshChaCha20Poly1305::new_with_sequence(
                    &s_key_arr,
                    outbound_sequence,
                ));

                // Stash inbound key to activate upon receiving client NEWKEYS
                self.pending_inbound_key = Some(c_key_arr);
                if self.rekey.phase == RekeyPhase::AwaitEcdh {
                    self.rekey.phase = RekeyPhase::AwaitNewkeys;
                    self.flush_rekey_output();
                } else {
                    self.phase = SessionPhase::UserAuth;
                    // RFC 8308 section 2.4: send EXT_INFO immediately after the
                    // first NEWKEYS (under the new cipher) when client offered ext-info-c.
                    if initial_kex && self.ext_info.has(ExtInfoFlags::PEER_OFFERED) {
                        self.send_ext_info();
                    }
                }
            }
            msg::NEWKEYS => {
                if let Some(c_key) = self.pending_inbound_key.take() {
                    let initial_inbound_newkeys = self.inbound_cipher.is_none();
                    let inbound_sequence = if self.kex_strictness.is_strict() {
                        0
                    } else {
                        self.inbound_cipher.as_ref().map_or(
                            self.inbound_packet_count,
                            OpenSshChaCha20Poly1305::sequence_number,
                        )
                    };
                    self.inbound_cipher = Some(OpenSshChaCha20Poly1305::new_with_sequence(
                        &c_key,
                        inbound_sequence,
                    ));
                    if initial_inbound_newkeys {
                        self.ext_info.enable(ExtInfoFlags::PEER_ALLOWED);
                    }
                    self.rekey.phase = RekeyPhase::Idle;
                    if self.channel_close_policy.closes_session() && self.is_channel_closed() {
                        self.phase = SessionPhase::Closed;
                    }
                }
            }
            msg::SERVICE_REQUEST => {
                let service = reader.read_utf8()?;
                if service == "ssh-userauth" {
                    self.userauth_service_accepted = true;
                    let mut accept = WireWriter::new();
                    accept.write_u8(msg::SERVICE_ACCEPT);
                    accept.write_utf8("ssh-userauth");
                    self.send_packet(&accept.into_bytes());
                } else {
                    let mut disc = WireWriter::new();
                    disc.write_u8(msg::DISCONNECT);
                    disc.write_u32(2); // SSH_DISCONNECT_PROTOCOL_ERROR
                    disc.write_utf8("unsupported service");
                    disc.write_utf8("");
                    self.send_packet(&disc.into_bytes());
                }
            }
            msg::USERAUTH_REQUEST => self.handle_userauth_request(&mut reader)?,
            msg::GLOBAL_REQUEST => self.handle_global_request(&mut reader)?,
            msg::CHANNEL_OPEN => self.handle_channel_open(&mut reader)?,
            msg::CHANNEL_REQUEST => self.handle_channel_request(&mut reader)?,
            msg::CHANNEL_DATA => {
                let local_id = reader.read_u32()?;
                let data = reader.read_string()?;
                let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                let slot = self.channels.get_mut(&local_id).ok_or_else(|| {
                    SshSessionError::ProtocolViolation {
                        reason: "channel data addressed to an unknown local channel".to_owned(),
                    }
                })?;
                if len > slot.server_window_size {
                    return Err(SshSessionError::ProtocolViolation {
                        reason: "client sent channel data beyond the advertised window".to_owned(),
                    });
                }
                slot.server_window_size -= len;
                slot.input_data.extend_from_slice(data);
            }
            msg::CHANNEL_WINDOW_ADJUST => {
                let local_id = reader.read_u32()?;
                let bytes_to_add = reader.read_u32()?;
                let slot = self.channels.get_mut(&local_id).ok_or_else(|| {
                    SshSessionError::ProtocolViolation {
                        reason: "window adjust addressed to an unknown local channel".to_owned(),
                    }
                })?;
                slot.client_window_size = slot.client_window_size.saturating_add(bytes_to_add);
            }
            msg::CHANNEL_EOF => {
                let local_id = reader.read_u32()?;
                if let Some(slot) = self.channels.get_mut(&local_id) {
                    slot.teardown.eof_received = true;
                }
            }
            msg::CHANNEL_CLOSE => {
                let local_id = reader.read_u32()?;
                let reply_peer = {
                    let Some(slot) = self.channels.get_mut(&local_id) else {
                        return Err(SshSessionError::ProtocolViolation {
                            reason: "channel close addressed to an unknown local channel"
                                .to_owned(),
                        });
                    };
                    slot.teardown.close_received = true;
                    if slot.teardown.close_sent {
                        None
                    } else {
                        slot.teardown.close_sent = true;
                        Some(slot.client_channel_id)
                    }
                };
                if let Some(peer_channel) = reply_peer {
                    let mut close = WireWriter::new();
                    close.write_u8(msg::CHANNEL_CLOSE);
                    close.write_u32(peer_channel);
                    self.send_packet(&close.into_bytes());
                }
                if self.channel_close_policy.closes_session() {
                    if !self.is_rekeying() {
                        self.phase = SessionPhase::Closed;
                    }
                } else {
                    self.channels.remove(&local_id);
                    if self.closed_channels.len() < MAX_CLOSED_CHANNEL_HISTORY {
                        self.closed_channels.insert(local_id);
                    }
                    if self.open_channel_ids().is_empty()
                        && self.phase == SessionPhase::ActiveChannel
                    {
                        self.phase = SessionPhase::ChannelReady;
                    }
                }
            }
            _ => {
                let mut unimpl = WireWriter::new();
                unimpl.write_u8(msg::UNIMPLEMENTED);
                unimpl.write_u32(0);
                self.send_packet(&unimpl.into_bytes());
            }
        }

        Ok(())
    }

    fn handle_userauth_request(
        &mut self,
        reader: &mut WireReader<'_>,
    ) -> Result<(), SshSessionError> {
        let user_name = reader.read_utf8()?;
        let service_name = reader.read_utf8()?;
        let method_name = reader.read_utf8()?;

        let session_id = self
            .session_id
            .ok_or_else(|| SshSessionError::ProtocolViolation {
                reason: "session ID unavailable during userauth".to_owned(),
            })?;

        if let Some(handler) = self.user_auth.clone() {
            let method = match method_name {
                "publickey" => {
                    let has_sig = reader.read_bool()?;
                    let algorithm = reader.read_utf8()?;
                    let key_blob = reader.read_string()?;
                    let signature = if has_sig {
                        Some(reader.read_string()?)
                    } else {
                        None
                    };
                    UserAuthMethod::PublicKey {
                        algorithm,
                        key_blob,
                        signature,
                    }
                }
                "password" => {
                    let change = reader.read_bool()?;
                    let password = reader.read_string()?;
                    let new_password = if change {
                        Some(reader.read_string()?)
                    } else {
                        None
                    };
                    UserAuthMethod::Password {
                        password,
                        new_password,
                    }
                }
                "none" => UserAuthMethod::None,
                other => UserAuthMethod::Other {
                    method: other,
                    payload: reader.read_rest(),
                },
            };
            let is_probe = matches!(
                method,
                UserAuthMethod::PublicKey {
                    signature: None,
                    ..
                }
            );
            if !is_probe {
                if self.auth_attempts >= self.max_auth_attempts {
                    let mut disc = WireWriter::new();
                    disc.write_u8(msg::DISCONNECT);
                    disc.write_u32(14); // SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE
                    disc.write_utf8("too many authentication failures");
                    disc.write_utf8("");
                    self.send_packet(&disc.into_bytes());
                    return Err(SshSessionError::Disconnected {
                        reason: "too many authentication failures".to_owned(),
                    });
                }
                self.auth_attempts = self.auth_attempts.saturating_add(1);
            }
            let req = UserAuthRequest {
                session_id: &session_id,
                username: user_name,
                service: service_name,
                method,
            };
            match handler.authenticate(&req) {
                Ok(UserAuthDecision::Accept {
                    authenticated_identity,
                    authenticated_key,
                }) => {
                    self.authenticated = true;
                    self.authenticated_identity = Some(authenticated_identity);
                    self.authenticated_key = authenticated_key;
                    self.phase = SessionPhase::ChannelReady;
                    self.send_packet(&[msg::USERAUTH_SUCCESS]);
                }
                Ok(UserAuthDecision::PublicKeyOk {
                    algorithm,
                    key_blob,
                }) => {
                    let mut ok = WireWriter::new();
                    ok.write_u8(msg::USERAUTH_PK_OK);
                    ok.write_utf8(&algorithm);
                    ok.write_string(&key_blob);
                    self.send_packet(&ok.into_bytes());
                }
                Ok(UserAuthDecision::Reject {
                    remaining_methods,
                    partial_success,
                }) => {
                    let refs: Vec<&str> = remaining_methods.iter().map(String::as_str).collect();
                    self.send_auth_failure_with(&refs, partial_success);
                }
                Err(_) => {
                    self.send_auth_failure_with(handler.advertised_methods(), false);
                }
            }
            return Ok(());
        }

        // Default Git publickey path (preserves exact historical contract).
        if method_name == "publickey" {
            let has_sig = reader.read_bool()?;
            let algo = reader.read_utf8()?;
            let key_blob = reader.read_string()?;

            if algo != SSH_ED25519_ALGORITHM {
                self.send_auth_failure();
                return Ok(());
            }

            if has_sig {
                let sig_blob = reader.read_string()?;
                match verify_client_signature(
                    &session_id,
                    user_name,
                    service_name,
                    key_blob,
                    sig_blob,
                ) {
                    Ok(pub_key_bytes) => {
                        self.authenticated = true;
                        self.authenticated_identity = Some(user_name.to_owned());
                        self.authenticated_key = Some(pub_key_bytes);
                        self.phase = SessionPhase::ChannelReady;
                        self.send_packet(&[msg::USERAUTH_SUCCESS]);
                    }
                    Err(_) => {
                        self.send_auth_failure();
                    }
                }
            } else {
                let mut ok = WireWriter::new();
                ok.write_u8(msg::USERAUTH_PK_OK);
                ok.write_utf8(SSH_ED25519_ALGORITHM);
                ok.write_string(key_blob);
                self.send_packet(&ok.into_bytes());
            }
        } else {
            self.send_auth_failure();
        }
        Ok(())
    }

    fn handle_global_request(
        &mut self,
        reader: &mut WireReader<'_>,
    ) -> Result<(), SshSessionError> {
        let name = reader.read_utf8()?;
        let want_reply = reader.read_bool()?;
        if let Some(handler) = self.connection_handler.clone() {
            let kind = match name {
                "keepalive@openssh.com" => GlobalRequestKind::Keepalive,
                "tcpip-forward" => {
                    let bind_address = reader.read_utf8()?.to_owned();
                    let bind_port = reader.read_u32()?;
                    GlobalRequestKind::TcpIpForward {
                        bind_address,
                        bind_port,
                    }
                }
                "cancel-tcpip-forward" => {
                    let bind_address = reader.read_utf8()?.to_owned();
                    let bind_port = reader.read_u32()?;
                    GlobalRequestKind::CancelTcpIpForward {
                        bind_address,
                        bind_port,
                    }
                }
                other => GlobalRequestKind::Custom {
                    name: other.to_owned(),
                    payload: reader.read_rest().to_vec(),
                },
            };
            let decision = handler.global_request(self.authenticated_identity.as_deref(), &kind);
            if want_reply {
                match decision {
                    GlobalRequestDecision::Success { response_data } => {
                        let mut reply = WireWriter::new();
                        reply.write_u8(msg::REQUEST_SUCCESS);
                        reply.write_raw(&response_data);
                        self.send_packet(&reply.into_bytes());
                    }
                    GlobalRequestDecision::Failure => {
                        self.send_packet(&[msg::REQUEST_FAILURE]);
                    }
                }
            }
            return Ok(());
        }

        if want_reply {
            let reply = if name == "keepalive@openssh.com" {
                msg::REQUEST_SUCCESS
            } else {
                msg::REQUEST_FAILURE
            };
            self.send_packet(&[reply]);
        }
        Ok(())
    }

    fn handle_channel_open(&mut self, reader: &mut WireReader<'_>) -> Result<(), SshSessionError> {
        let channel_type = reader.read_utf8()?;
        let sender_channel = reader.read_u32()?;
        let initial_window = reader.read_u32()?;
        let max_packet = reader.read_u32()?;

        if let Some(handler) = self.connection_handler.clone() {
            let kind = match channel_type {
                "session" => ChannelOpenKind::Session,
                "direct-tcpip" => {
                    let host_to_connect = reader.read_utf8()?.to_owned();
                    let port_to_connect = reader.read_u32()?;
                    let originator_address = reader.read_utf8()?.to_owned();
                    let originator_port = reader.read_u32()?;
                    ChannelOpenKind::DirectTcpIp {
                        host_to_connect,
                        port_to_connect,
                        originator_address,
                        originator_port,
                    }
                }
                "forwarded-tcpip" => {
                    let connected_address = reader.read_utf8()?.to_owned();
                    let connected_port = reader.read_u32()?;
                    let originator_address = reader.read_utf8()?.to_owned();
                    let originator_port = reader.read_u32()?;
                    ChannelOpenKind::ForwardedTcpIp {
                        connected_address,
                        connected_port,
                        originator_address,
                        originator_port,
                    }
                }
                other => ChannelOpenKind::Custom {
                    channel_type: other.to_owned(),
                    extra_data: reader.read_rest().to_vec(),
                },
            };

            let max_channels = handler
                .max_concurrent_channels()
                .clamp(1, MAX_CONCURRENT_CHANNELS);
            if self.channels.len() >= max_channels {
                self.send_channel_open_failure(
                    sender_channel,
                    open_failure::RESOURCE_SHORTAGE,
                    "concurrent channel limit reached",
                );
                return Ok(());
            }
            if max_packet <= CHANNEL_DATA_OVERHEAD {
                self.send_channel_open_failure(
                    sender_channel,
                    open_failure::ADMINISTRATIVELY_PROHIBITED,
                    "channel maximum packet size is too small",
                );
                return Ok(());
            }
            let Some(server_channel_id) = self.peek_next_channel_id() else {
                self.send_channel_open_failure(
                    sender_channel,
                    open_failure::RESOURCE_SHORTAGE,
                    "channel identifier space exhausted",
                );
                return Ok(());
            };
            let request = ChannelOpenRequest {
                kind: kind.clone(),
                peer_channel: sender_channel,
                initial_window,
                max_packet_size: max_packet,
            };
            match handler.open_channel(
                server_channel_id,
                self.authenticated_identity.as_deref(),
                self.authenticated_key.as_ref(),
                &request,
            ) {
                ChannelOpenDecision::Accept {
                    initial_window: server_window,
                    max_packet_size: server_max_packet,
                    extra_data,
                } => {
                    self.next_server_channel_id = server_channel_id.wrapping_add(1);
                    let bounded_max_packet = server_max_packet.clamp(1, DEFAULT_MAX_PACKET_SIZE);
                    self.channels.insert(
                        server_channel_id,
                        ChannelSlot {
                            client_channel_id: sender_channel,
                            channel_type: kind.as_str().to_owned(),
                            client_window_size: initial_window,
                            client_max_packet: max_packet,
                            server_window_size: server_window,
                            initial_server_window: server_window,
                            server_max_packet: bounded_max_packet,
                            input_data: Vec::new(),
                            teardown: ChannelTeardown::default(),
                        },
                    );
                    if self.phase == SessionPhase::ChannelReady {
                        self.phase = SessionPhase::ActiveChannel;
                    }
                    let mut confirm = WireWriter::new();
                    confirm.write_u8(msg::CHANNEL_OPEN_CONFIRMATION);
                    confirm.write_u32(sender_channel);
                    confirm.write_u32(server_channel_id);
                    confirm.write_u32(server_window);
                    confirm.write_u32(bounded_max_packet);
                    confirm.write_raw(&extra_data);
                    self.send_packet(&confirm.into_bytes());
                }
                ChannelOpenDecision::Reject {
                    reason_code,
                    description,
                } => {
                    self.send_channel_open_failure(sender_channel, reason_code, &description);
                }
            }
            return Ok(());
        }

        // Default Git single-channel path (preserves exact historical contract).
        if !self.channels.is_empty()
            || (channel_type == "session" && max_packet <= CHANNEL_DATA_OVERHEAD)
        {
            self.send_channel_open_failure(
                sender_channel,
                open_failure::ADMINISTRATIVELY_PROHIBITED,
                "one session channel with a usable packet size is required",
            );
            return Ok(());
        }
        if channel_type == "session" {
            self.channels.insert(
                0,
                ChannelSlot {
                    client_channel_id: sender_channel,
                    channel_type: "session".to_owned(),
                    client_window_size: initial_window,
                    client_max_packet: max_packet,
                    server_window_size: DEFAULT_WINDOW_SIZE,
                    initial_server_window: DEFAULT_WINDOW_SIZE,
                    server_max_packet: DEFAULT_MAX_PACKET_SIZE,
                    input_data: Vec::new(),
                    teardown: ChannelTeardown::default(),
                },
            );
            self.next_server_channel_id = 1;
            let mut confirm = WireWriter::new();
            confirm.write_u8(msg::CHANNEL_OPEN_CONFIRMATION);
            confirm.write_u32(sender_channel);
            confirm.write_u32(0);
            confirm.write_u32(DEFAULT_WINDOW_SIZE);
            confirm.write_u32(DEFAULT_MAX_PACKET_SIZE);
            self.send_packet(&confirm.into_bytes());
        } else {
            self.send_channel_open_failure(
                sender_channel,
                open_failure::UNKNOWN_CHANNEL_TYPE,
                "only session channels supported",
            );
        }
        Ok(())
    }

    fn handle_channel_request(
        &mut self,
        reader: &mut WireReader<'_>,
    ) -> Result<(), SshSessionError> {
        let local_id = reader.read_u32()?;
        let (recipient_channel, channel_type) = self
            .channels
            .get(&local_id)
            .map(|slot| (slot.client_channel_id, slot.channel_type.clone()))
            .ok_or_else(|| SshSessionError::ProtocolViolation {
                reason: "channel request without an open channel".to_owned(),
            })?;
        let request_type = reader.read_utf8()?;
        let want_reply = reader.read_bool()?;

        if let Some(handler) = self.connection_handler.clone() {
            let payload = ChannelRequestPayload {
                request_type: request_type.to_owned(),
                want_reply,
                payload: reader.read_rest().to_vec(),
            };
            match handler.channel_request(
                local_id,
                &channel_type,
                self.authenticated_identity.as_deref(),
                self.authenticated_key.as_ref(),
                &payload,
            ) {
                ChannelRequestDecision::Success => {
                    if want_reply {
                        let mut succ = WireWriter::new();
                        succ.write_u8(msg::CHANNEL_SUCCESS);
                        succ.write_u32(recipient_channel);
                        self.send_packet(&succ.into_bytes());
                    }
                }
                ChannelRequestDecision::Failure => {
                    if want_reply {
                        self.send_channel_failure(recipient_channel);
                    }
                }
                ChannelRequestDecision::CloseWithStatus {
                    stderr,
                    exit_status,
                } => {
                    if want_reply {
                        self.send_channel_failure(recipient_channel);
                    }
                    if let Some(bytes) = stderr {
                        self.send_channel_extended_data_on(local_id, 1, &bytes);
                    }
                    self.send_channel_close_on(local_id, Some(exit_status));
                }
            }
            return Ok(());
        }

        // Default Git single-channel path.
        if request_type == "exec" {
            if self.active_command.is_some() || self.phase != SessionPhase::ChannelReady {
                if want_reply {
                    self.send_channel_failure(recipient_channel);
                }
                return Ok(());
            }
            let command_str = reader.read_utf8()?;
            let parsed_command = match SshGitCommand::parse(command_str) {
                Ok(cmd) => cmd,
                Err(refusal) => {
                    if want_reply {
                        self.send_channel_failure(recipient_channel);
                    }
                    self.send_channel_extended_data(
                        recipient_channel,
                        format!("ERR: {refusal}\n").as_bytes(),
                    );
                    self.send_channel_close(recipient_channel, 1);
                    return Ok(());
                }
            };

            let pub_key = match self.authenticated_key {
                Some(ref k) => k,
                None => {
                    if want_reply {
                        self.send_channel_failure(recipient_channel);
                    }
                    self.send_channel_extended_data(
                        recipient_channel,
                        b"ERR: unauthenticated session\n",
                    );
                    self.send_channel_close(recipient_channel, 1);
                    return Ok(());
                }
            };

            let Some(authorizer) = self.authorizer.as_ref() else {
                if want_reply {
                    self.send_channel_failure(recipient_channel);
                }
                self.send_channel_close(recipient_channel, 1);
                return Ok(());
            };

            match authorizer.authorize_repository_command(pub_key, &parsed_command) {
                Ok(grant) => {
                    self.authenticated_grant = Some(grant);
                    self.active_command = Some(parsed_command);
                    self.phase = SessionPhase::ActiveChannel;
                    if want_reply {
                        let mut succ = WireWriter::new();
                        succ.write_u8(msg::CHANNEL_SUCCESS);
                        succ.write_u32(recipient_channel);
                        self.send_packet(&succ.into_bytes());
                    }
                }
                Err(refusal) => {
                    if want_reply {
                        self.send_channel_failure(recipient_channel);
                    }
                    self.send_channel_extended_data(
                        recipient_channel,
                        format!("ERR: {refusal}\n").as_bytes(),
                    );
                    self.send_channel_close(recipient_channel, 1);
                }
            }
        } else if request_type == "env" {
            let name = reader.read_utf8()?;
            let value = reader.read_string()?;
            let accepted = name == "GIT_PROTOCOL"
                && self.phase == SessionPhase::ChannelReady
                && self.channels.contains_key(&local_id)
                && value.len() <= MAX_GIT_PROTOCOL_BYTES;
            if accepted {
                self.git_protocol = Some(value.to_vec());
            }
            if want_reply {
                if accepted {
                    let mut success = WireWriter::new();
                    success.write_u8(msg::CHANNEL_SUCCESS);
                    success.write_u32(recipient_channel);
                    self.send_packet(&success.into_bytes());
                } else {
                    self.send_channel_failure(recipient_channel);
                }
            }
        } else if want_reply {
            self.send_channel_failure(recipient_channel);
        }
        Ok(())
    }

    fn peek_next_channel_id(&self) -> Option<u32> {
        let candidate = self.next_server_channel_id;
        if self.channels.contains_key(&candidate) || candidate == u32::MAX {
            return None;
        }
        Some(candidate)
    }

    fn send_channel_open_failure(
        &mut self,
        peer_channel: u32,
        reason_code: u32,
        description: &str,
    ) {
        let mut fail = WireWriter::new();
        fail.write_u8(msg::CHANNEL_OPEN_FAILURE);
        fail.write_u32(peer_channel);
        fail.write_u32(reason_code);
        fail.write_utf8(description);
        fail.write_utf8("");
        self.send_packet(&fail.into_bytes());
    }

    /// Sends standard user authentication failure.
    fn send_auth_failure(&mut self) {
        self.send_auth_failure_with(&["publickey"], false);
    }

    fn send_auth_failure_with(&mut self, methods: &[&str], partial_success: bool) {
        let mut fail = WireWriter::new();
        fail.write_u8(msg::USERAUTH_FAILURE);
        fail.write_name_list(methods);
        fail.write_bool(partial_success);
        self.send_packet(&fail.into_bytes());
    }

    /// Sends channel failure for `recipient_channel`.
    fn send_channel_failure(&mut self, recipient_channel: u32) {
        let mut fail = WireWriter::new();
        fail.write_u8(msg::CHANNEL_FAILURE);
        fail.write_u32(recipient_channel);
        self.send_packet(&fail.into_bytes());
    }

    /// Sends channel extended data (e.g. `data_type = 1` for stderr) on `server_channel_id`.
    pub fn send_channel_extended_data_on(
        &mut self,
        server_channel_id: u32,
        data_type: u32,
        data: &[u8],
    ) {
        if self.phase == SessionPhase::Closed {
            return;
        }
        let Some(peer_channel) = self
            .channels
            .get(&server_channel_id)
            .filter(|slot| !slot.teardown.close_sent)
            .map(|slot| slot.client_channel_id)
        else {
            return;
        };
        let mut ext = WireWriter::new();
        ext.write_u8(msg::CHANNEL_EXTENDED_DATA);
        ext.write_u32(peer_channel);
        ext.write_u32(data_type);
        ext.write_string(data);
        self.send_packet(&ext.into_bytes());
    }

    /// Sends channel extended data (stderr) on channel 0 when its peer ID matches `recipient_channel`.
    pub fn send_channel_extended_data(&mut self, recipient_channel: u32, data: &[u8]) {
        if self.channel_peer_id(0) == Some(recipient_channel) {
            self.send_channel_extended_data_on(0, 1, data);
        }
    }

    /// Queues as much of `data` as the peer's channel window allows on
    /// `server_channel_id`, in `CHANNEL_DATA` packets bounded by the peer's
    /// maximum packet size, returning how many bytes were accepted.
    pub fn send_channel_data_on(&mut self, server_channel_id: u32, data: &[u8]) -> usize {
        if self.phase == SessionPhase::Closed || self.rekey.blocks_output() {
            return 0;
        }
        let Some((peer_channel, chunk_limit, mut remaining_window)) = self
            .channels
            .get(&server_channel_id)
            .filter(|slot| !slot.teardown.close_sent)
            .map(|slot| {
                (
                    slot.client_channel_id,
                    slot.client_max_packet
                        .min(DEFAULT_MAX_PACKET_SIZE)
                        .saturating_sub(CHANNEL_DATA_OVERHEAD)
                        .max(1) as usize,
                    slot.client_window_size,
                )
            })
        else {
            return 0;
        };
        let mut accepted = 0;
        while accepted < data.len() && remaining_window > 0 {
            let len = (data.len() - accepted)
                .min(chunk_limit)
                .min(remaining_window as usize);
            let mut message = WireWriter::new();
            message.write_u8(msg::CHANNEL_DATA);
            message.write_u32(peer_channel);
            message.write_string(&data[accepted..accepted + len]);
            self.send_packet(&message.into_bytes());
            remaining_window -= len as u32;
            accepted += len;
        }
        if let Some(slot) = self.channels.get_mut(&server_channel_id) {
            slot.client_window_size = remaining_window;
        }
        accepted
    }

    /// Queues channel data on channel 0 (single-channel Git convenience).
    pub fn send_channel_data(&mut self, data: &[u8]) -> usize {
        self.send_channel_data_on(0, data)
    }

    /// Remaining bytes the client allows us to send on channel 0.
    #[must_use]
    pub fn client_window(&self) -> u32 {
        self.channel_client_window(0).unwrap_or(DEFAULT_WINDOW_SIZE)
    }

    /// Sends channel EOF on `server_channel_id`.
    pub fn send_channel_eof_on(&mut self, server_channel_id: u32) {
        if self.phase == SessionPhase::Closed {
            return;
        }
        let Some(peer_channel) = self
            .channels
            .get(&server_channel_id)
            .filter(|slot| !slot.teardown.close_sent)
            .map(|slot| slot.client_channel_id)
        else {
            return;
        };
        let mut eof = WireWriter::new();
        eof.write_u8(msg::CHANNEL_EOF);
        eof.write_u32(peer_channel);
        self.send_packet(&eof.into_bytes());
    }

    /// Sends channel EOF on channel 0.
    pub fn send_channel_eof(&mut self) {
        self.send_channel_eof_on(0);
    }

    /// Closes `server_channel_id`, optionally sending `exit-status` first,
    /// without affecting any other concurrent channels on the connection.
    pub fn send_channel_close_on(&mut self, server_channel_id: u32, exit_status: Option<u32>) {
        if self.phase == SessionPhase::Closed {
            return;
        }
        let Some(peer_channel) = self
            .channels
            .get_mut(&server_channel_id)
            .filter(|slot| !slot.teardown.close_sent)
            .map(|slot| {
                slot.teardown.close_sent = true;
                slot.client_channel_id
            })
        else {
            return;
        };
        if let Some(code) = exit_status {
            let mut status = WireWriter::new();
            status.write_u8(msg::CHANNEL_REQUEST);
            status.write_u32(peer_channel);
            status.write_utf8("exit-status");
            status.write_bool(false);
            status.write_u32(code);
            self.send_packet(&status.into_bytes());
        }
        let mut close = WireWriter::new();
        close.write_u8(msg::CHANNEL_CLOSE);
        close.write_u32(peer_channel);
        self.send_packet(&close.into_bytes());
    }

    /// Closes channel 0 with an exit status code when its peer ID matches `recipient_channel`.
    pub fn send_channel_close(&mut self, recipient_channel: u32, exit_status: u32) {
        if self.channel_peer_id(0) == Some(recipient_channel) {
            self.send_channel_close_on(0, Some(exit_status));
        }
    }

    /// Closes channel 0 with an exit status code.
    pub fn send_channel_exit_and_close(&mut self, exit_status: u32) {
        self.send_channel_close_on(0, Some(exit_status));
    }

    #[cfg(test)]
    fn insert_test_channel(&mut self, server_channel_id: u32, client_channel_id: u32) {
        self.channels.insert(
            server_channel_id,
            ChannelSlot {
                client_channel_id,
                channel_type: "session".to_owned(),
                client_window_size: DEFAULT_WINDOW_SIZE,
                client_max_packet: DEFAULT_MAX_PACKET_SIZE,
                server_window_size: DEFAULT_WINDOW_SIZE,
                initial_server_window: DEFAULT_WINDOW_SIZE,
                server_max_packet: DEFAULT_MAX_PACKET_SIZE,
                input_data: Vec::new(),
                teardown: ChannelTeardown::default(),
            },
        );
    }
}
