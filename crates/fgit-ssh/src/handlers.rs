//! Pluggable user-authentication, concurrent-channel, and global-request
//! boundaries for embedding `fgit-ssh` outside Git-only single-channel servers.
//!
//! Every callback runs synchronously inside the SANS-I/O state machine after
//! wire framing and bounds checks pass. Callers own policy, authentication
//! stores, forwarding listeners, and downstream execution; rejecting one
//! channel or request never disrupts other active channels on the same
//! authenticated SSH connection.

use std::sync::Arc;

use asupersync::util::EntropySource;

use crate::auth::AuthRefusal;
use crate::session::{DEFAULT_MAX_PACKET_SIZE, DEFAULT_WINDOW_SIZE, SERVER_IDENTIFICATION};
use crate::signer::SshHostSigner;

/// Hard upper bound on simultaneous open channels per SSH session.
pub const MAX_CONCURRENT_CHANNELS: usize = 1024;
/// Default simultaneous open channel limit for pluggable sessions.
pub const DEFAULT_MAX_CONCURRENT_CHANNELS: usize = 64;
/// Default authentication attempt ceiling before disconnecting a peer.
pub const DEFAULT_MAX_AUTH_ATTEMPTS: u32 = 20;
/// Maximum RFC 8308 extension entries accepted or advertised per session.
pub const MAX_EXT_INFO_ENTRIES: usize = 32;
/// Maximum byte length of one RFC 8308 extension name or value.
pub const MAX_EXT_INFO_FIELD_BYTES: usize = 1024;

/// RFC 4254 `SSH_MSG_CHANNEL_OPEN_FAILURE` reason codes.
pub mod open_failure {
    pub const ADMINISTRATIVELY_PROHIBITED: u32 = 1;
    pub const CONNECT_FAILED: u32 = 2;
    pub const UNKNOWN_CHANNEL_TYPE: u32 = 3;
    pub const RESOURCE_SHORTAGE: u32 = 4;
}

/// Decoded authentication method inside `SSH_MSG_USERAUTH_REQUEST`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UserAuthMethod<'a> {
    /// RFC 4252 section 7 `"publickey"` query (`signature: None`) or signed
    /// authentication (`signature: Some(..)`).
    PublicKey {
        algorithm: &'a str,
        key_blob: &'a [u8],
        signature: Option<&'a [u8]>,
    },
    /// RFC 4252 section 8 `"password"` authentication.
    Password {
        password: &'a [u8],
        new_password: Option<&'a [u8]>,
    },
    /// RFC 4252 section 5.2 `"none"` authentication probe.
    None,
    /// Any other method name plus its raw remaining method-specific payload.
    Other { method: &'a str, payload: &'a [u8] },
}

/// One validated `SSH_MSG_USERAUTH_REQUEST` delivered to [`SshUserAuthHandler`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserAuthRequest<'a> {
    /// Transcript-derived session identifier (`H` from the initial KEX).
    pub session_id: &'a [u8; 32],
    /// Requested SSH username (untrusted until accepted by the handler).
    pub username: &'a str,
    /// Requested post-auth service name (validated to be `"ssh-connection"`).
    pub service: &'a str,
    /// Decoded authentication method and payload.
    pub method: UserAuthMethod<'a>,
}

/// Decision returned by [`SshUserAuthHandler::authenticate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UserAuthDecision {
    /// Authentication succeeded; transitions the session to connection mode.
    Accept {
        /// Canonical authenticated identity string owned by the caller.
        authenticated_identity: String,
        /// Optional verified 32-byte Ed25519 client public key.
        authenticated_key: Option<[u8; 32]>,
    },
    /// Public-key query succeeded (`SSH_MSG_USERAUTH_PK_OK`); client should
    /// follow up with a signed request.
    PublicKeyOk {
        algorithm: String,
        key_blob: Vec<u8>,
    },
    /// Authentication rejected (`SSH_MSG_USERAUTH_FAILURE`).
    Reject {
        /// Methods the client may continue with.
        remaining_methods: Vec<String>,
        /// RFC 4252 multi-factor partial success flag.
        partial_success: bool,
    },
}

/// Pluggable user-authentication policy for `SSH_MSG_USERAUTH_REQUEST`.
pub trait SshUserAuthHandler: Send + Sync {
    /// Method names advertised when authentication fails with an error.
    fn advertised_methods(&self) -> &[&str] {
        &["publickey"]
    }

    /// Evaluates one client authentication request.
    fn authenticate(&self, request: &UserAuthRequest<'_>) -> Result<UserAuthDecision, AuthRefusal>;
}

/// Typed RFC 4254 `SSH_MSG_CHANNEL_OPEN` kind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChannelOpenKind {
    /// Interactive or exec `"session"` channel (RFC 4254 section 6.1).
    Session,
    /// Outbound TCP forwarding `"direct-tcpip"` channel (RFC 4254 section 7.2).
    DirectTcpIp {
        host_to_connect: String,
        port_to_connect: u32,
        originator_address: String,
        originator_port: u32,
    },
    /// Inbound TCP forwarding `"forwarded-tcpip"` channel (RFC 4254 section 7.2).
    ForwardedTcpIp {
        connected_address: String,
        connected_port: u32,
        originator_address: String,
        originator_port: u32,
    },
    /// Any other application-specific channel type and its raw trailing bytes.
    Custom {
        channel_type: String,
        extra_data: Vec<u8>,
    },
}

impl ChannelOpenKind {
    /// Returns the SSH wire channel-type name.
    #[must_use]
    pub const fn as_str(&self) -> &str {
        match self {
            Self::Session => "session",
            Self::DirectTcpIp { .. } => "direct-tcpip",
            Self::ForwardedTcpIp { .. } => "forwarded-tcpip",
            Self::Custom { channel_type, .. } => channel_type.as_str(),
        }
    }
}

/// Validated `SSH_MSG_CHANNEL_OPEN` request passed to [`SshConnectionHandler`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelOpenRequest {
    pub kind: ChannelOpenKind,
    pub peer_channel: u32,
    pub initial_window: u32,
    pub max_packet_size: u32,
}

/// Decision returned by [`SshConnectionHandler::open_channel`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChannelOpenDecision {
    /// Accept the channel and emit `SSH_MSG_CHANNEL_OPEN_CONFIRMATION`.
    Accept {
        initial_window: u32,
        max_packet_size: u32,
        /// Optional channel-type-specific bytes appended to confirmation.
        extra_data: Vec<u8>,
    },
    /// Refuse ONLY this channel (`SSH_MSG_CHANNEL_OPEN_FAILURE`) without
    /// affecting any other open channels on the session.
    Reject {
        reason_code: u32,
        description: String,
    },
}

impl ChannelOpenDecision {
    /// Accepts a channel with standard window (2 MiB) and max packet (32 KiB).
    #[must_use]
    pub const fn accept_default() -> Self {
        Self::Accept {
            initial_window: DEFAULT_WINDOW_SIZE,
            max_packet_size: DEFAULT_MAX_PACKET_SIZE,
            extra_data: Vec::new(),
        }
    }

    /// Rejects a channel open with an RFC 4254 reason code and diagnostic text.
    #[must_use]
    pub fn reject(reason_code: u32, description: impl Into<String>) -> Self {
        Self::Reject {
            reason_code,
            description: description.into(),
        }
    }
}

/// Validated `SSH_MSG_CHANNEL_REQUEST` delivered to [`SshConnectionHandler`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelRequestPayload {
    pub request_type: String,
    pub want_reply: bool,
    /// Raw request-type-specific bytes following `want_reply`.
    pub payload: Vec<u8>,
}

/// Decision returned by [`SshConnectionHandler::channel_request`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChannelRequestDecision {
    /// Emit `SSH_MSG_CHANNEL_SUCCESS` when `want_reply` is true.
    Success,
    /// Emit `SSH_MSG_CHANNEL_FAILURE` when `want_reply` is true; channel stays open.
    Failure,
    /// Reject the request (if `want_reply`), emit optional stderr extended data
    /// and `exit-status`, and close ONLY this channel.
    CloseWithStatus {
        stderr: Option<Vec<u8>>,
        exit_status: u32,
    },
}

/// Typed RFC 4254 `SSH_MSG_GLOBAL_REQUEST` payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GlobalRequestKind {
    /// RFC 4254 section 7.1 `"tcpip-forward"`.
    TcpIpForward {
        bind_address: String,
        bind_port: u32,
    },
    /// RFC 4254 section 7.1 `"cancel-tcpip-forward"`.
    CancelTcpIpForward {
        bind_address: String,
        bind_port: u32,
    },
    /// OpenSSH `"keepalive@openssh.com"`.
    Keepalive,
    /// Any other global request name plus its raw remaining payload.
    Custom { name: String, payload: Vec<u8> },
}

/// Decision returned by [`SshConnectionHandler::global_request`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GlobalRequestDecision {
    /// Emit `SSH_MSG_REQUEST_SUCCESS` (plus optional request-specific bytes,
    /// e.g. big-endian `u32` bound port for `tcpip-forward` with port 0).
    Success { response_data: Vec<u8> },
    /// Emit `SSH_MSG_REQUEST_FAILURE` when `want_reply` is true.
    Failure,
}

/// Pluggable connection-layer handler for concurrent channels and global requests.
pub trait SshConnectionHandler: Send + Sync {
    /// Maximum simultaneous open channels permitted on one session
    /// (clamped to `1..=MAX_CONCURRENT_CHANNELS`).
    fn max_concurrent_channels(&self) -> usize {
        DEFAULT_MAX_CONCURRENT_CHANNELS
    }

    /// Evaluates one `SSH_MSG_CHANNEL_OPEN`.
    fn open_channel(
        &self,
        server_channel_id: u32,
        authenticated_identity: Option<&str>,
        authenticated_key: Option<&[u8; 32]>,
        request: &ChannelOpenRequest,
    ) -> ChannelOpenDecision;

    /// Evaluates one `SSH_MSG_CHANNEL_REQUEST` on an already open channel.
    fn channel_request(
        &self,
        server_channel_id: u32,
        channel_type: &str,
        authenticated_identity: Option<&str>,
        authenticated_key: Option<&[u8; 32]>,
        request: &ChannelRequestPayload,
    ) -> ChannelRequestDecision;

    /// Evaluates one `SSH_MSG_GLOBAL_REQUEST` (forwarding, keepalive, custom).
    fn global_request(
        &self,
        _authenticated_identity: Option<&str>,
        request: &GlobalRequestKind,
    ) -> GlobalRequestDecision {
        match request {
            GlobalRequestKind::Keepalive => GlobalRequestDecision::Success {
                response_data: Vec::new(),
            },
            _ => GlobalRequestDecision::Failure,
        }
    }
}

/// Complete configuration for a pluggable, multi-channel [`SshServerSession`](crate::session::SshServerSession).
///
/// The session holds an [`SshHostSigner`] trait object rather than raw private
/// key bytes, supports RFC 8308 `ext-info-s` extension negotiation, and delegates
/// user authentication, concurrent channels, and global/forwarding requests to
/// caller-owned handlers.
pub struct SshServerConfig {
    pub host_signer: Arc<dyn SshHostSigner>,
    pub user_auth: Arc<dyn SshUserAuthHandler>,
    pub connection: Arc<dyn SshConnectionHandler>,
    pub entropy: Arc<dyn EntropySource>,
    pub server_ident: String,
    pub server_extensions: Vec<(String, String)>,
    pub max_auth_attempts: u32,
}

impl SshServerConfig {
    /// Builds a pluggable multi-channel configuration with default banner
    /// (`SSH-2.0-FrankenGit-0.1`), RFC 8308 `server-sig-algs` matching the
    /// supplied host signer, and bounded authentication attempts.
    #[must_use]
    pub fn new(
        host_signer: Arc<dyn SshHostSigner>,
        user_auth: Arc<dyn SshUserAuthHandler>,
        connection: Arc<dyn SshConnectionHandler>,
        entropy: Arc<dyn EntropySource>,
    ) -> Self {
        let sig_alg = host_signer.algorithm().to_owned();
        Self {
            host_signer,
            user_auth,
            connection,
            entropy,
            server_ident: SERVER_IDENTIFICATION.to_owned(),
            server_extensions: vec![("server-sig-algs".to_owned(), sig_alg)],
            max_auth_attempts: DEFAULT_MAX_AUTH_ATTEMPTS,
        }
    }

    /// Overrides the SSH-2.0 server identification banner.
    #[must_use]
    pub fn with_server_ident(mut self, ident: impl Into<String>) -> Self {
        self.server_ident = ident.into();
        self
    }

    /// Overrides the RFC 8308 `SSH_MSG_EXT_INFO` extension pairs sent after
    /// initial `NEWKEYS` when the client offers `ext-info-c`.
    #[must_use]
    pub fn with_server_extensions(mut self, extensions: Vec<(String, String)>) -> Self {
        self.server_extensions = extensions;
        self
    }

    /// Sets the maximum authentication attempts allowed before disconnecting.
    #[must_use]
    pub const fn with_max_auth_attempts(mut self, max_attempts: u32) -> Self {
        self.max_auth_attempts = max_attempts;
        self
    }
}
