#![forbid(unsafe_code)]

//! `fgit-ssh` — Pure-Rust SANS-I/O SSH-2.0 transport and connection service.
//!
//! Implements:
//! - RFC 8731 Curve25519 key exchange with OpenSSH strict-KEX (Terrapin mitigation)
//! - RFC 8308 `ext-info-s` / `ext-info-c` extension negotiation (`SSH_MSG_EXT_INFO`)
//! - OpenSSH `chacha20-poly1305@openssh.com` packet encryption and authentication
//! - Pluggable external host signer ([`SshHostSigner`]) so the session never needs
//!   raw host-key secret bytes, plus in-process [`Ed25519HostSigner`]
//! - Pluggable user authentication ([`SshUserAuthHandler`]), concurrent channels and
//!   forwarding/global requests ([`SshConnectionHandler`], [`SshServerConfig`])
//! - Shell-free typed Git command dispatch (`git-upload-pack` / `git-receive-pack`)
//!   bound to `fgit-identity` deploy keys and scopes

pub mod auth;
pub mod command;
pub mod crypto;
pub mod handlers;
pub mod session;
pub mod signer;
pub mod wire;
pub mod x25519;

pub use auth::{
    AuthRefusal, SshCommandAuthorizer, SshCommandGrant, StaticDeployKeyAuthorizer,
    authorize_deploy_key, verify_client_signature,
};
pub use command::{CommandParseRefusal, SshGitCommand, SshGitService};
pub use crypto::{
    CIPHER_CHACHA20_POLY1305, CryptoError, Curve25519Kex, KEX_CURVE25519_SHA256,
    KEX_CURVE25519_SHA256_LIBSSH, OpenSshChaCha20Poly1305, SSH_ED25519_ALGORITHM,
};
pub use ed25519_dalek::SigningKey;
pub use handlers::{
    ChannelOpenDecision, ChannelOpenKind, ChannelOpenRequest, ChannelRequestDecision,
    ChannelRequestPayload, DEFAULT_MAX_AUTH_ATTEMPTS, DEFAULT_MAX_CONCURRENT_CHANNELS,
    GlobalRequestDecision, GlobalRequestKind, MAX_CONCURRENT_CHANNELS, MAX_EXT_INFO_ENTRIES,
    MAX_EXT_INFO_FIELD_BYTES, SshConnectionHandler, SshServerConfig, SshUserAuthHandler,
    UserAuthDecision, UserAuthMethod, UserAuthRequest, open_failure,
};
pub use session::{
    EXT_INFO_CLIENT, EXT_INFO_SERVER, KEX_STRICT_CLIENT, KEX_STRICT_SERVER, SERVER_IDENTIFICATION,
    SessionPhase, SshServerSession, SshSessionError,
};
pub use signer::{Ed25519HostSigner, SshHostSigner};
