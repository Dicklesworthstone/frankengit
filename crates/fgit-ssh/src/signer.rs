//! Pluggable SSH host-key signing boundary.
//!
//! [`SshServerSession`](crate::session::SshServerSession) depends only on this
//! trait and never requires raw host-key secret bytes inside the transport
//! state machine. Callers that hold an in-process Ed25519 key can use
//! [`Ed25519HostSigner`]; callers backed by an isolated signing service,
//! hardware key, or FrankenOS capability proxy implement [`SshHostSigner`]
//! directly.

use ed25519_dalek::SigningKey;

use crate::crypto::{CryptoError, SSH_ED25519_ALGORITHM, encode_ed25519_public_key, sign_ed25519};

/// External or in-process host-key signer invoked during SSH key exchange.
///
/// The session requests only the wire algorithm name, the RFC 4253 public-key
/// blob (`K_S`), and a wire-encoded signature blob over the 32-byte exchange
/// hash (`H`). Implementations must never mutate session state or retain
/// unrelated session secrets.
pub trait SshHostSigner: Send + Sync {
    /// SSH public-key algorithm identifier advertised in `KEXINIT` and
    /// `server-sig-algs` (for example `"ssh-ed25519"`).
    fn algorithm(&self) -> &'static str;

    /// Wire-encoded public host key blob (`K_S` per RFC 4253 section 8).
    fn public_key_blob(&self) -> Vec<u8>;

    /// Produces an RFC 4253 wire-encoded signature blob over `exchange_hash`.
    ///
    /// Returning `Err` aborts key exchange and closes the session fail-closed.
    fn sign(&self, exchange_hash: &[u8; 32]) -> Result<Vec<u8>, CryptoError>;
}

/// Standard in-process `ssh-ed25519` host signer wrapping an
/// [`ed25519_dalek::SigningKey`].
pub struct Ed25519HostSigner {
    signing_key: SigningKey,
}

impl Ed25519HostSigner {
    /// Creates an in-process Ed25519 host signer from a `SigningKey`.
    #[must_use]
    pub const fn new(signing_key: SigningKey) -> Self {
        Self { signing_key }
    }

    /// Returns the 32-byte Ed25519 verifying key bytes.
    #[must_use]
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
}

impl SshHostSigner for Ed25519HostSigner {
    fn algorithm(&self) -> &'static str {
        SSH_ED25519_ALGORITHM
    }

    fn public_key_blob(&self) -> Vec<u8> {
        encode_ed25519_public_key(&self.signing_key.verifying_key().to_bytes())
    }

    fn sign(&self, exchange_hash: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        Ok(sign_ed25519(&self.signing_key, exchange_hash))
    }
}
