//! Signed offline entitlements (`frankengit-entitlement-v1`) using DSSE v1
//! Ed25519 delegation certificates.
//!
//! # Display-only boundary (`frankengit-epic-zy8q.65`)
//!
//! Support entitlements (`EntitlementKind::SupportDisplay`) are strictly
//! **display-only** operator metadata for `fg entitlement show`,
//! `fg doctor --installation`, and `GET /api/v1/installation/entitlement` (plus
//! `/ui/` after Connect). No admission, serving, upgrade, quota, or maintenance
//! path may branch on [`SupportEntitlementReport`] or
//! [`SupportEntitlementStatus`]. An installation with no file, or with an
//! invalid or expired file, behaves identically to one with a valid file, and
//! verification performs zero network I/O.
//!
//! # Shared delegation core and domain separation (`frankengit-epic-zy8q.39`)
//!
//! Hosted capacity entitlements (`EntitlementKind::HostedCapacity`) share the
//! exact DSSE delegation chain and window-checking logic in
//! [`verify_delegated_envelope`], but use distinct DSSE `payloadType` strings
//! and an independent pinned root. Each verifier refuses the other kind's
//! envelope even before root lookup, so a display-only file can never set
//! hosted capacity caps.

mod json;
#[cfg(test)]
mod tests;

use core::fmt;

use fgit_crypto::{
    MAX_DSSE_PAYLOAD_BYTES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, VerifyingKey, sha256_digest,
    verify_dsse_ed25519,
};

pub use json::json_quote;
use json::{
    decode_base64_strict, decode_lower_hex_fixed, encode_lower_hex, parse_strict_json,
    reject_unknown_keys, take_required,
};

#[cfg(any(test, feature = "test-root"))]
use fgit_crypto::DsseEd25519SigningKey;
#[cfg(any(test, feature = "test-root"))]
use json::encode_base64_standard;

/// Format tag carried at the root of every `frankengit-entitlement-v1` file.
pub const ENTITLEMENT_FORMAT: &str = "frankengit-entitlement-v1";
/// Maximum accepted size of an entitlement file in bytes (64 KiB).
pub const MAX_ENTITLEMENT_FILE_BYTES: usize = 64 * 1024;

/// DSSE `payloadType` for a self-hosted display-only delegation certificate.
pub const SUPPORT_DELEGATION_PAYLOAD_TYPE: &str =
    "application/vnd.frankengit.support-entitlement-delegation.v1+json";
/// DSSE `payloadType` for a self-hosted display-only entitlement body.
pub const SUPPORT_ENTITLEMENT_PAYLOAD_TYPE: &str =
    "application/vnd.frankengit.support-entitlement.v1+json";

/// DSSE `payloadType` for a hosted capacity delegation certificate
/// (`frankengit-epic-zy8q.39`).
pub const CAPACITY_DELEGATION_PAYLOAD_TYPE: &str =
    "application/vnd.frankengit.capacity-entitlement-delegation.v1+json";
/// DSSE `payloadType` for a hosted capacity entitlement body
/// (`frankengit-epic-zy8q.39`).
pub const CAPACITY_ENTITLEMENT_PAYLOAD_TYPE: &str =
    "application/vnd.frankengit.capacity-entitlement.v1+json";

const MAX_KEY_ID_BYTES: usize = 128;
const MAX_DISPLAY_TEXT_BYTES: usize = 256;

/// One pinned Ed25519 root public key and its identifier compiled into source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinnedEntitlementRoot {
    /// Stable identifier for the pinned root key.
    pub key_id: &'static str,
    /// Raw 32-byte Ed25519 verifying key.
    pub verifying_key: VerifyingKey,
}

/// Source-pinned root key for display-only support entitlements.
///
/// Remains `None` until the repository owner supplies the production root key;
/// while `None`, every well-formed support entitlement reports
/// [`SupportEntitlementStatus::RootNotConfigured`]. Release builds expose no
/// flag, configuration field, or environment variable to substitute this root.
pub const PINNED_SUPPORT_ENTITLEMENT_ROOT: Option<PinnedEntitlementRoot> = None;

/// Source-pinned root key for hosted capacity entitlements
/// (`frankengit-epic-zy8q.39`), kept distinct from
/// [`PINNED_SUPPORT_ENTITLEMENT_ROOT`].
pub const PINNED_CAPACITY_ENTITLEMENT_ROOT: Option<PinnedEntitlementRoot> = None;

/// Which entitlement domain a verifier accepts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntitlementKind {
    /// Self-hosted display-only support entitlement (`frankengit-epic-zy8q.65`).
    SupportDisplay,
    /// Hosted capacity entitlement (`frankengit-epic-zy8q.39`).
    HostedCapacity,
}

impl EntitlementKind {
    /// Expected DSSE `payloadType` for the delegation certificate.
    #[must_use]
    pub const fn delegation_payload_type(self) -> &'static str {
        match self {
            Self::SupportDisplay => SUPPORT_DELEGATION_PAYLOAD_TYPE,
            Self::HostedCapacity => CAPACITY_DELEGATION_PAYLOAD_TYPE,
        }
    }

    /// Expected DSSE `payloadType` for the entitlement body.
    #[must_use]
    pub const fn body_payload_type(self) -> &'static str {
        match self {
            Self::SupportDisplay => SUPPORT_ENTITLEMENT_PAYLOAD_TYPE,
            Self::HostedCapacity => CAPACITY_ENTITLEMENT_PAYLOAD_TYPE,
        }
    }

    const fn other(self) -> Self {
        match self {
            Self::SupportDisplay => Self::HostedCapacity,
            Self::HostedCapacity => Self::SupportDisplay,
        }
    }
}

/// Borrowed root trust anchor supplied to the shared delegation verifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntitlementRootRef<'a> {
    /// Expected root key identifier.
    pub key_id: &'a str,
    /// Trusted Ed25519 root public key.
    pub verifying_key: VerifyingKey,
}

impl PinnedEntitlementRoot {
    /// Borrows this pinned root as an [`EntitlementRootRef`].
    #[must_use]
    pub const fn as_ref(&self) -> EntitlementRootRef<'static> {
        EntitlementRootRef {
            key_id: self.key_id,
            verifying_key: self.verifying_key,
        }
    }
}

/// Verified delegation certificate metadata extracted by the shared verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDelegation {
    /// Delegated signing public key certified by the root.
    pub signing_public_key: VerifyingKey,
    /// Identifier of the delegated signing key.
    pub key_id: String,
    /// Inclusive lower bound (Unix seconds) during which this key may issue.
    pub not_before: u64,
    /// Inclusive upper bound (Unix seconds) during which this key may issue.
    pub not_after: u64,
    /// Root key identifier that certified this delegation.
    pub root_key_id: String,
}

/// Verified outer DSSE chain and authenticated body payload bytes produced by
/// [`verify_delegated_envelope`] for either entitlement kind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDelegatedBody {
    /// SHA-256 lowercase hex digest of the raw file bytes.
    pub file_digest: String,
    /// Verified delegation certificate.
    pub delegation: VerifiedDelegation,
    /// Exact authenticated body payload bytes signed by `delegation.signing_public_key`.
    pub body_payload: Vec<u8>,
}

/// Typed failure from the shared delegation/envelope verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegationVerificationError {
    /// Failure category shared by support and capacity verifiers.
    pub kind: DelegationFailureKind,
    /// SHA-256 lowercase hex digest of the raw input bytes (when within bounds).
    pub file_digest: Option<String>,
    /// Unauthenticated or parsed signing key ID hint for operator logs.
    pub key_id: Option<String>,
    /// Unauthenticated or parsed root key ID hint for operator logs.
    pub root_key_id: Option<String>,
    /// Concise, safe refusal explanation.
    pub detail: &'static str,
}

/// Failure category returned by [`verify_delegated_envelope`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DelegationFailureKind {
    /// Size bound, JSON structure, Base64/hex encoding, or wrong entitlement kind.
    Malformed,
    /// No pinned root is configured in this build.
    RootNotConfigured,
    /// Unknown root or signing key ID, or delegation signature verification failed.
    WrongKey,
    /// Body Ed25519 signature verification failed against the delegated key.
    Tampered,
}

/// Closed status enumeration for display-only support entitlements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupportEntitlementStatus {
    /// Delegation, signature, issuance window, and validity window all verified.
    Valid,
    /// Signatures verified, but `now > valid_until`.
    Expired,
    /// Signatures verified, but `now < valid_from`.
    NotYetValid,
    /// Unknown root or signing key ID, or delegation signature failed against root.
    WrongKey,
    /// Signatures verified, but `issued_at` is outside `[not_before, not_after]`.
    DelegationExpired,
    /// Delegation verified, but the entitlement body signature failed.
    Tampered,
    /// File exceeds 64 KiB, fails private-file rules, failed to parse, or has wrong kind.
    Malformed,
    /// Build carries no source-pinned support entitlement root key.
    RootNotConfigured,
    /// No entitlement file is configured or the configured file does not exist.
    Absent,
}

impl SupportEntitlementStatus {
    /// Stable wire and log token for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::WrongKey => "wrong_key",
            Self::DelegationExpired => "delegation_expired",
            Self::Tampered => "tampered",
            Self::Malformed => "malformed",
            Self::RootNotConfigured => "root_not_configured",
            Self::Absent => "absent",
        }
    }
}

impl fmt::Display for SupportEntitlementStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Authenticated support-entitlement display fields.
///
/// Populated only when both the delegation certificate and the entitlement body
/// signature verified against the pinned root. `support_level` is an opaque
/// label displayed verbatim and never interpreted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedSupportFields {
    /// Holder identifier.
    pub holder_id: String,
    /// Target installation identifier.
    pub installation_id: String,
    /// Opaque support-level label displayed verbatim and never interpreted.
    pub support_level: String,
    /// Inclusive validity start (Unix seconds).
    pub valid_from: u64,
    /// Inclusive validity end (Unix seconds).
    pub valid_until: u64,
    /// Issuance timestamp (Unix seconds), verified inside delegation window.
    pub issued_at: u64,
}

/// Complete display-only verification report for `fg entitlement show`,
/// `fg doctor --installation`, and `GET /api/v1/installation/entitlement`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupportEntitlementReport {
    /// Verification status.
    pub status: SupportEntitlementStatus,
    /// Lowercase hex SHA-256 digest of the raw file bytes, if read.
    pub file_digest: Option<String>,
    /// Delegated signing key ID, if parsed.
    pub key_id: Option<String>,
    /// Root key ID, if parsed.
    pub root_key_id: Option<String>,
    /// Verified delegation window start, if delegation verified.
    pub delegation_not_before: Option<u64>,
    /// Verified delegation window end, if delegation verified.
    pub delegation_not_after: Option<u64>,
    /// Authenticated display fields (only for `Valid`, `Expired`, `NotYetValid`).
    pub fields: Option<VerifiedSupportFields>,
    /// Concise, safe operator explanation when status is not `Valid`.
    pub detail: Option<String>,
    /// Verification wall time in milliseconds.
    pub elapsed_ms: u64,
}

impl SupportEntitlementReport {
    /// Formats this report as the canonical `installation_entitlement` JSON
    /// document shared by `fg entitlement show --json`,
    /// `fg doctor --installation --json`, and `GET /api/v1/installation/entitlement`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"type\":\"installation_entitlement\",\"schema_version\":1");
        out.push_str(",\"format\":");
        out.push_str(&json_quote(ENTITLEMENT_FORMAT));
        out.push_str(",\"display_only\":true");
        out.push_str(",\"status\":");
        out.push_str(&json_quote(self.status.as_str()));
        push_opt_str(&mut out, "file_digest", self.file_digest.as_deref());
        push_opt_str(&mut out, "key_id", self.key_id.as_deref());
        push_opt_str(&mut out, "root_key_id", self.root_key_id.as_deref());
        push_opt_u64(
            &mut out,
            "delegation_not_before",
            self.delegation_not_before,
        );
        push_opt_u64(&mut out, "delegation_not_after", self.delegation_not_after);
        if let Some(fields) = &self.fields {
            push_opt_str(&mut out, "holder_id", Some(&fields.holder_id));
            push_opt_str(&mut out, "installation_id", Some(&fields.installation_id));
            push_opt_str(&mut out, "support_level", Some(&fields.support_level));
            push_opt_u64(&mut out, "valid_from", Some(fields.valid_from));
            push_opt_u64(&mut out, "valid_until", Some(fields.valid_until));
            push_opt_u64(&mut out, "issued_at", Some(fields.issued_at));
        } else {
            push_opt_str(&mut out, "holder_id", None);
            push_opt_str(&mut out, "installation_id", None);
            push_opt_str(&mut out, "support_level", None);
            push_opt_u64(&mut out, "valid_from", None);
            push_opt_u64(&mut out, "valid_until", None);
            push_opt_u64(&mut out, "issued_at", None);
        }
        push_opt_str(&mut out, "detail", self.detail.as_deref());
        out.push_str(",\"elapsed_ms\":");
        out.push_str(&self.elapsed_ms.to_string());
        out.push('}');
        out
    }

    /// Formats one structured NDJSON log record containing every required
    /// `frankengit-epic-zy8q.65` log field: `sha`, `file_digest`, `status`,
    /// `key_id`, `root_key_id`, `surface`, `outcome`, `elapsed_ms`.
    #[must_use]
    pub fn to_log_json(&self, sha: &str, surface: &str, outcome: &str) -> String {
        let mut out = String::from("{\"type\":\"entitlement_observation\",\"schema_version\":1");
        out.push_str(",\"sha\":");
        out.push_str(&json_quote(sha));
        push_opt_str(&mut out, "file_digest", self.file_digest.as_deref());
        out.push_str(",\"status\":");
        out.push_str(&json_quote(self.status.as_str()));
        push_opt_str(&mut out, "key_id", self.key_id.as_deref());
        push_opt_str(&mut out, "root_key_id", self.root_key_id.as_deref());
        out.push_str(",\"surface\":");
        out.push_str(&json_quote(surface));
        out.push_str(",\"outcome\":");
        out.push_str(&json_quote(outcome));
        out.push_str(",\"elapsed_ms\":");
        out.push_str(&self.elapsed_ms.to_string());
        out.push('}');
        out
    }

    /// Renders a human-readable summary suitable for `fg entitlement show` and
    /// `fg doctor --installation`.
    #[must_use]
    pub fn to_human_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!("entitlement_status: {}", self.status));
        lines.push("display_only: true".to_owned());
        if let Some(digest) = &self.file_digest {
            lines.push(format!("file_digest: {digest}"));
        }
        if let Some(root_key_id) = &self.root_key_id {
            lines.push(format!("root_key_id: {root_key_id}"));
        }
        if let Some(key_id) = &self.key_id {
            lines.push(format!("key_id: {key_id}"));
        }
        if let Some(fields) = &self.fields {
            lines.push(format!("holder_id: {}", fields.holder_id));
            lines.push(format!("installation_id: {}", fields.installation_id));
            lines.push(format!("support_level: {}", fields.support_level));
            lines.push(format!("valid_from: {}", fields.valid_from));
            lines.push(format!("valid_until: {}", fields.valid_until));
            lines.push(format!("issued_at: {}", fields.issued_at));
        }
        if let Some(detail) = &self.detail {
            lines.push(format!("detail: {detail}"));
        }
        lines.join("\n")
    }
}

/// Display-only support entitlement verifier.
///
/// Production callers must construct this exclusively via [`Self::pinned`].
/// There is no production setter, flag, or environment variable to override the
/// pinned root key.
#[derive(Clone, Debug)]
pub struct SupportEntitlementVerifier {
    root: Option<OwnedRoot>,
}

#[derive(Clone, Debug)]
struct OwnedRoot {
    key_id: String,
    verifying_key: VerifyingKey,
}

impl SupportEntitlementVerifier {
    /// Constructs the production verifier using [`PINNED_SUPPORT_ENTITLEMENT_ROOT`].
    #[must_use]
    pub fn pinned() -> Self {
        Self {
            root: PINNED_SUPPORT_ENTITLEMENT_ROOT.map(|pinned| OwnedRoot {
                key_id: pinned.key_id.to_owned(),
                verifying_key: pinned.verifying_key,
            }),
        }
    }

    /// Test-only constructor supplying a test root key. Never available in
    /// default/release production builds of `fg`.
    #[cfg(any(test, feature = "test-root"))]
    #[must_use]
    pub fn with_test_root(key_id: impl Into<String>, verifying_key: VerifyingKey) -> Self {
        Self {
            root: Some(OwnedRoot {
                key_id: key_id.into(),
                verifying_key,
            }),
        }
    }

    /// Reports whether this verifier currently holds a configured root key.
    #[must_use]
    pub const fn has_configured_root(&self) -> bool {
        self.root.is_some()
    }

    /// Builds an [`SupportEntitlementStatus::Absent`] report.
    #[must_use]
    pub fn report_absent(&self, elapsed_ms: u64) -> SupportEntitlementReport {
        SupportEntitlementReport {
            status: SupportEntitlementStatus::Absent,
            file_digest: None,
            key_id: None,
            root_key_id: None,
            delegation_not_before: None,
            delegation_not_after: None,
            fields: None,
            detail: Some("no entitlement file present".to_owned()),
            elapsed_ms,
        }
    }

    /// Builds a [`SupportEntitlementStatus::Malformed`] report when filesystem
    /// private-file or size-bound checks refuse the file before parsing.
    #[must_use]
    pub fn report_malformed(
        &self,
        detail: impl Into<String>,
        file_digest: Option<String>,
        elapsed_ms: u64,
    ) -> SupportEntitlementReport {
        SupportEntitlementReport {
            status: SupportEntitlementStatus::Malformed,
            file_digest,
            key_id: None,
            root_key_id: None,
            delegation_not_before: None,
            delegation_not_after: None,
            fields: None,
            detail: Some(detail.into()),
            elapsed_ms,
        }
    }

    /// Verifies optional raw entitlement file bytes at `now_unix_secs`.
    #[must_use]
    pub fn verify_bytes(
        &self,
        bytes: Option<&[u8]>,
        now_unix_secs: u64,
        elapsed_ms: u64,
    ) -> SupportEntitlementReport {
        let Some(bytes) = bytes else {
            return self.report_absent(elapsed_ms);
        };
        let root_ref = self.root.as_ref().map(|root| EntitlementRootRef {
            key_id: &root.key_id,
            verifying_key: root.verifying_key,
        });
        let verified =
            match verify_delegated_envelope(bytes, EntitlementKind::SupportDisplay, root_ref) {
                Ok(verified) => verified,
                Err(error) => {
                    // Even when root is unconfigured, ensure the support body
                    // itself is structurally valid so garbage/malformed bodies
                    // always surface as `malformed` rather than `root_not_configured`.
                    if error.kind == DelegationFailureKind::RootNotConfigured
                        && let Err(body_err) = parse_support_body_from_outer(bytes)
                    {
                        return SupportEntitlementReport {
                            status: SupportEntitlementStatus::Malformed,
                            file_digest: error.file_digest,
                            key_id: error.key_id,
                            root_key_id: error.root_key_id,
                            delegation_not_before: None,
                            delegation_not_after: None,
                            fields: None,
                            detail: Some(body_err.to_owned()),
                            elapsed_ms,
                        };
                    }
                    let status = match error.kind {
                        DelegationFailureKind::Malformed => SupportEntitlementStatus::Malformed,
                        DelegationFailureKind::RootNotConfigured => {
                            SupportEntitlementStatus::RootNotConfigured
                        }
                        DelegationFailureKind::WrongKey => SupportEntitlementStatus::WrongKey,
                        DelegationFailureKind::Tampered => SupportEntitlementStatus::Tampered,
                    };
                    return SupportEntitlementReport {
                        status,
                        file_digest: error.file_digest,
                        key_id: error.key_id,
                        root_key_id: error.root_key_id,
                        delegation_not_before: None,
                        delegation_not_after: None,
                        fields: None,
                        detail: Some(error.detail.to_owned()),
                        elapsed_ms,
                    };
                }
            };

        let body = match parse_support_body(&verified.body_payload) {
            Ok(body) => body,
            Err(detail) => {
                return SupportEntitlementReport {
                    status: SupportEntitlementStatus::Malformed,
                    file_digest: Some(verified.file_digest),
                    key_id: Some(verified.delegation.key_id),
                    root_key_id: Some(verified.delegation.root_key_id),
                    delegation_not_before: Some(verified.delegation.not_before),
                    delegation_not_after: Some(verified.delegation.not_after),
                    fields: None,
                    detail: Some(detail.to_owned()),
                    elapsed_ms,
                };
            }
        };

        if body.signing_key_id != verified.delegation.key_id {
            return SupportEntitlementReport {
                status: SupportEntitlementStatus::WrongKey,
                file_digest: Some(verified.file_digest),
                key_id: Some(body.signing_key_id),
                root_key_id: Some(verified.delegation.root_key_id),
                delegation_not_before: Some(verified.delegation.not_before),
                delegation_not_after: Some(verified.delegation.not_after),
                fields: None,
                detail: Some("body signing_key_id does not match delegated key_id".to_owned()),
                elapsed_ms,
            };
        }

        if body.issued_at < verified.delegation.not_before
            || body.issued_at > verified.delegation.not_after
        {
            return SupportEntitlementReport {
                status: SupportEntitlementStatus::DelegationExpired,
                file_digest: Some(verified.file_digest),
                key_id: Some(verified.delegation.key_id),
                root_key_id: Some(verified.delegation.root_key_id),
                delegation_not_before: Some(verified.delegation.not_before),
                delegation_not_after: Some(verified.delegation.not_after),
                fields: None,
                detail: Some("entitlement issued_at falls outside delegation window".to_owned()),
                elapsed_ms,
            };
        }

        let (status, detail) = if now_unix_secs < body.valid_from {
            (
                SupportEntitlementStatus::NotYetValid,
                Some("entitlement validity window has not started yet".to_owned()),
            )
        } else if now_unix_secs > body.valid_until {
            (
                SupportEntitlementStatus::Expired,
                Some("entitlement validity window has expired".to_owned()),
            )
        } else {
            (SupportEntitlementStatus::Valid, None)
        };

        SupportEntitlementReport {
            status,
            file_digest: Some(verified.file_digest),
            key_id: Some(verified.delegation.key_id),
            root_key_id: Some(verified.delegation.root_key_id),
            delegation_not_before: Some(verified.delegation.not_before),
            delegation_not_after: Some(verified.delegation.not_after),
            fields: Some(VerifiedSupportFields {
                holder_id: body.holder_id,
                installation_id: body.installation_id,
                support_level: body.support_level,
                valid_from: body.valid_from,
                valid_until: body.valid_until,
                issued_at: body.issued_at,
            }),
            detail,
            elapsed_ms,
        }
    }
}

/// Shared DSSE delegation and envelope verifier for both
/// [`EntitlementKind::SupportDisplay`] (`frankengit-epic-zy8q.65`) and
/// [`EntitlementKind::HostedCapacity`] (`frankengit-epic-zy8q.39`).
///
/// Enforces the 64 KiB file bound, strict JSON/Base64/hex decoding, domain
/// separation between support and capacity payload types, pinned-root lookup,
/// root-to-delegation Ed25519 verification, signing-key binding, and
/// delegation-to-body Ed25519 verification.
pub fn verify_delegated_envelope(
    bytes: &[u8],
    expected_kind: EntitlementKind,
    root: Option<EntitlementRootRef<'_>>,
) -> Result<VerifiedDelegatedBody, DelegationVerificationError> {
    if bytes.is_empty() || bytes.len() > MAX_ENTITLEMENT_FILE_BYTES {
        return Err(DelegationVerificationError {
            kind: DelegationFailureKind::Malformed,
            file_digest: None,
            key_id: None,
            root_key_id: None,
            detail: "entitlement file is empty or exceeds 64 KiB limit",
        });
    }
    let file_digest = encode_lower_hex(&sha256_digest(bytes));
    let parsed = parse_outer_file(bytes).map_err(|detail| DelegationVerificationError {
        kind: DelegationFailureKind::Malformed,
        file_digest: Some(file_digest.clone()),
        key_id: None,
        root_key_id: None,
        detail,
    })?;

    // Strict domain separation between display-only support entitlements and
    // hosted capacity entitlements, enforced before root lookup.
    let other = expected_kind.other();
    if parsed.delegation_env.payload_type == other.delegation_payload_type()
        || parsed.body_env.payload_type == other.body_payload_type()
    {
        return Err(DelegationVerificationError {
            kind: DelegationFailureKind::Malformed,
            file_digest: Some(file_digest),
            key_id: Some(parsed.body_env.key_id),
            root_key_id: Some(parsed.delegation_env.key_id),
            detail: "entitlement payloadType belongs to a different entitlement kind",
        });
    }
    if parsed.delegation_env.payload_type != expected_kind.delegation_payload_type() {
        return Err(DelegationVerificationError {
            kind: DelegationFailureKind::Malformed,
            file_digest: Some(file_digest),
            key_id: Some(parsed.body_env.key_id),
            root_key_id: Some(parsed.delegation_env.key_id),
            detail: "unexpected delegation DSSE payloadType",
        });
    }
    if parsed.body_env.payload_type != expected_kind.body_payload_type() {
        return Err(DelegationVerificationError {
            kind: DelegationFailureKind::Malformed,
            file_digest: Some(file_digest),
            key_id: Some(parsed.body_env.key_id),
            root_key_id: Some(parsed.delegation_env.key_id),
            detail: "unexpected entitlement body DSSE payloadType",
        });
    }

    let delegation =
        parse_delegation_payload(&parsed.delegation_env.payload).map_err(|detail| {
            DelegationVerificationError {
                kind: DelegationFailureKind::Malformed,
                file_digest: Some(file_digest.clone()),
                key_id: Some(parsed.body_env.key_id.clone()),
                root_key_id: Some(parsed.delegation_env.key_id.clone()),
                detail,
            }
        })?;

    let Some(root) = root else {
        return Err(DelegationVerificationError {
            kind: DelegationFailureKind::RootNotConfigured,
            file_digest: Some(file_digest),
            key_id: Some(delegation.key_id),
            root_key_id: Some(delegation.root_key_id),
            detail: "no pinned entitlement root key is configured in this build",
        });
    };

    if parsed.delegation_env.key_id != root.key_id || delegation.root_key_id != root.key_id {
        return Err(DelegationVerificationError {
            kind: DelegationFailureKind::WrongKey,
            file_digest: Some(file_digest),
            key_id: Some(delegation.key_id),
            root_key_id: Some(delegation.root_key_id),
            detail: "delegation root_key_id does not match pinned root",
        });
    }

    if verify_dsse_ed25519(
        &root.verifying_key,
        expected_kind.delegation_payload_type(),
        &parsed.delegation_env.payload,
        &parsed.delegation_env.signature,
    )
    .is_err()
    {
        return Err(DelegationVerificationError {
            kind: DelegationFailureKind::WrongKey,
            file_digest: Some(file_digest),
            key_id: Some(delegation.key_id),
            root_key_id: Some(delegation.root_key_id),
            detail: "delegation signature failed verification against pinned root",
        });
    }

    if parsed.body_env.key_id != delegation.key_id {
        return Err(DelegationVerificationError {
            kind: DelegationFailureKind::WrongKey,
            file_digest: Some(file_digest),
            key_id: Some(parsed.body_env.key_id),
            root_key_id: Some(delegation.root_key_id),
            detail: "entitlement envelope keyid does not match delegated key_id",
        });
    }

    if verify_dsse_ed25519(
        &delegation.signing_public_key,
        expected_kind.body_payload_type(),
        &parsed.body_env.payload,
        &parsed.body_env.signature,
    )
    .is_err()
    {
        return Err(DelegationVerificationError {
            kind: DelegationFailureKind::Tampered,
            file_digest: Some(file_digest),
            key_id: Some(delegation.key_id),
            root_key_id: Some(delegation.root_key_id),
            detail: "entitlement body signature failed verification",
        });
    }

    Ok(VerifiedDelegatedBody {
        file_digest,
        delegation,
        body_payload: parsed.body_env.payload,
    })
}

struct ParsedOuterFile {
    delegation_env: ParsedDsseEnvelope,
    body_env: ParsedDsseEnvelope,
}

struct ParsedDsseEnvelope {
    payload_type: String,
    payload: Vec<u8>,
    key_id: String,
    signature: [u8; SIGNATURE_BYTES],
}

struct ParsedSupportBody {
    holder_id: String,
    installation_id: String,
    support_level: String,
    valid_from: u64,
    valid_until: u64,
    issued_at: u64,
    signing_key_id: String,
}

fn parse_support_body_from_outer(bytes: &[u8]) -> Result<ParsedSupportBody, &'static str> {
    let parsed = parse_outer_file(bytes)?;
    parse_support_body(&parsed.body_env.payload)
}

fn parse_outer_file(bytes: &[u8]) -> Result<ParsedOuterFile, &'static str> {
    let mut root = parse_strict_json(bytes, MAX_ENTITLEMENT_FILE_BYTES)?.into_object()?;
    let format = take_required(&mut root, "format")?.into_string()?;
    if format != ENTITLEMENT_FORMAT {
        return Err("unsupported entitlement format tag");
    }
    let delegation_env = parse_dsse_envelope(take_required(&mut root, "delegation")?)?;
    let body_env = parse_dsse_envelope(take_required(&mut root, "entitlement")?)?;
    reject_unknown_keys(&root)?;
    Ok(ParsedOuterFile {
        delegation_env,
        body_env,
    })
}

fn parse_dsse_envelope(value: json::JsonValue) -> Result<ParsedDsseEnvelope, &'static str> {
    let mut map = value.into_object()?;
    let payload_type = take_required(&mut map, "payloadType")?.into_string()?;
    if payload_type.is_empty() || payload_type.len() > fgit_crypto::MAX_DSSE_PAYLOAD_TYPE_BYTES {
        return Err("DSSE payloadType length out of range");
    }
    let payload_b64 = take_required(&mut map, "payload")?.into_string()?;
    let payload = decode_base64_strict(&payload_b64, MAX_DSSE_PAYLOAD_BYTES)?;
    let signatures = take_required(&mut map, "signatures")?.into_array()?;
    reject_unknown_keys(&map)?;
    if signatures.len() != 1 {
        return Err("DSSE envelope must carry exactly one signature");
    }
    let mut sig_obj = signatures
        .into_iter()
        .next()
        .ok_or("missing DSSE signature")?
        .into_object()?;
    let key_id = take_required(&mut sig_obj, "keyid")?.into_string()?;
    validate_key_id(&key_id)?;
    let sig_b64 = take_required(&mut sig_obj, "sig")?.into_string()?;
    reject_unknown_keys(&sig_obj)?;
    let sig_bytes = decode_base64_strict(&sig_b64, SIGNATURE_BYTES)?;
    let signature: [u8; SIGNATURE_BYTES] = sig_bytes
        .try_into()
        .map_err(|_| "DSSE Ed25519 signature must be exactly 64 bytes")?;
    Ok(ParsedDsseEnvelope {
        payload_type,
        payload,
        key_id,
        signature,
    })
}

fn parse_delegation_payload(bytes: &[u8]) -> Result<VerifiedDelegation, &'static str> {
    let mut map = parse_strict_json(bytes, MAX_DSSE_PAYLOAD_BYTES)?.into_object()?;
    let key_hex = take_required(&mut map, "signing_public_key")?.into_string()?;
    let key_bytes: [u8; PUBLIC_KEY_BYTES] = decode_lower_hex_fixed(&key_hex)?;
    let key_id = take_required(&mut map, "key_id")?.into_string()?;
    validate_key_id(&key_id)?;
    let not_before = take_required(&mut map, "not_before")?.into_u64()?;
    let not_after = take_required(&mut map, "not_after")?.into_u64()?;
    let root_key_id = take_required(&mut map, "root_key_id")?.into_string()?;
    validate_key_id(&root_key_id)?;
    reject_unknown_keys(&map)?;
    if not_before == 0 || not_after <= not_before {
        return Err("delegation validity window is invalid");
    }
    Ok(VerifiedDelegation {
        signing_public_key: VerifyingKey::from_bytes(key_bytes),
        key_id,
        not_before,
        not_after,
        root_key_id,
    })
}

fn parse_support_body(bytes: &[u8]) -> Result<ParsedSupportBody, &'static str> {
    let mut map = parse_strict_json(bytes, MAX_DSSE_PAYLOAD_BYTES)?.into_object()?;
    let holder_id = take_required(&mut map, "holder_id")?.into_string()?;
    validate_display_text(&holder_id)?;
    let installation_id = take_required(&mut map, "installation_id")?.into_string()?;
    validate_display_text(&installation_id)?;
    let support_level = take_required(&mut map, "support_level")?.into_string()?;
    validate_display_text(&support_level)?;
    let valid_from = take_required(&mut map, "valid_from")?.into_u64()?;
    let valid_until = take_required(&mut map, "valid_until")?.into_u64()?;
    let issued_at = take_required(&mut map, "issued_at")?.into_u64()?;
    let signing_key_id = take_required(&mut map, "signing_key_id")?.into_string()?;
    validate_key_id(&signing_key_id)?;
    reject_unknown_keys(&map)?;
    if valid_from == 0 || valid_until <= valid_from || issued_at == 0 {
        return Err("entitlement body timestamps are invalid");
    }
    Ok(ParsedSupportBody {
        holder_id,
        installation_id,
        support_level,
        valid_from,
        valid_until,
        issued_at,
        signing_key_id,
    })
}

fn validate_key_id(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > MAX_KEY_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err("invalid key identifier");
    }
    Ok(())
}

fn validate_display_text(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > MAX_DISPLAY_TEXT_BYTES
        || value.chars().any(char::is_control)
    {
        return Err("invalid entitlement text field");
    }
    Ok(())
}

fn push_opt_str(out: &mut String, key: &str, value: Option<&str>) {
    out.push(',');
    out.push_str(&json_quote(key));
    out.push(':');
    match value {
        Some(text) => out.push_str(&json_quote(text)),
        None => out.push_str("null"),
    }
}

fn push_opt_u64(out: &mut String, key: &str, value: Option<u64>) {
    out.push(',');
    out.push_str(&json_quote(key));
    out.push(':');
    match value {
        Some(number) => out.push_str(&number.to_string()),
        None => out.push_str("null"),
    }
}

/// Test-only specification for issuing a signed `frankengit-entitlement-v1`
/// support entitlement file.
#[cfg(any(test, feature = "test-root"))]
#[derive(Clone, Debug)]
pub struct TestSupportEntitlementSpec<'a> {
    /// Root key ID named in the delegation certificate.
    pub root_key_id: &'a str,
    /// Root key ID placed in the delegation DSSE signature entry.
    pub delegation_sig_key_id: &'a str,
    /// Delegated signing key ID named in the delegation certificate.
    pub signing_key_id: &'a str,
    /// Delegated signing key ID placed in the body DSSE signature entry.
    pub body_sig_key_id: &'a str,
    /// Delegated signing key ID named inside the entitlement body JSON.
    pub body_field_signing_key_id: &'a str,
    /// Delegation window start (Unix seconds).
    pub delegation_not_before: u64,
    /// Delegation window end (Unix seconds).
    pub delegation_not_after: u64,
    /// Holder ID.
    pub holder_id: &'a str,
    /// Installation ID.
    pub installation_id: &'a str,
    /// Opaque support-level label.
    pub support_level: &'a str,
    /// Entitlement validity start (Unix seconds).
    pub valid_from: u64,
    /// Entitlement validity end (Unix seconds).
    pub valid_until: u64,
    /// Entitlement issuance timestamp (Unix seconds).
    pub issued_at: u64,
}

/// Test-only helper that signs a valid `frankengit-entitlement-v1` support
/// entitlement file using caller-generated Ed25519 test keys.
#[cfg(any(test, feature = "test-root"))]
#[must_use]
pub fn issue_test_support_entitlement(
    root_key: &DsseEd25519SigningKey,
    signing_key: &DsseEd25519SigningKey,
    spec: &TestSupportEntitlementSpec<'_>,
) -> Vec<u8> {
    let delegation_payload = format!(
        "{{\"signing_public_key\":{},\"key_id\":{},\"not_before\":{},\"not_after\":{},\"root_key_id\":{}}}",
        json_quote(&encode_lower_hex(signing_key.verifying_key().as_bytes())),
        json_quote(spec.signing_key_id),
        spec.delegation_not_before,
        spec.delegation_not_after,
        json_quote(spec.root_key_id),
    );
    let body_payload = format!(
        "{{\"holder_id\":{},\"installation_id\":{},\"support_level\":{},\"valid_from\":{},\"valid_until\":{},\"issued_at\":{},\"signing_key_id\":{}}}",
        json_quote(spec.holder_id),
        json_quote(spec.installation_id),
        json_quote(spec.support_level),
        spec.valid_from,
        spec.valid_until,
        spec.issued_at,
        json_quote(spec.body_field_signing_key_id),
    );
    encode_signed_entitlement_file(
        DsseSignInput {
            payload_type: SUPPORT_DELEGATION_PAYLOAD_TYPE,
            payload: delegation_payload.as_bytes(),
            key_id: spec.delegation_sig_key_id,
            key: root_key,
        },
        DsseSignInput {
            payload_type: SUPPORT_ENTITLEMENT_PAYLOAD_TYPE,
            payload: body_payload.as_bytes(),
            key_id: spec.body_sig_key_id,
            key: signing_key,
        },
    )
}

/// Test-only helper that signs a `frankengit-entitlement-v1` envelope carrying
/// hosted capacity DSSE payload types, used to verify cross-kind refusal.
#[cfg(any(test, feature = "test-root"))]
#[must_use]
pub fn issue_test_capacity_entitlement(
    root_key: &DsseEd25519SigningKey,
    signing_key: &DsseEd25519SigningKey,
    root_key_id: &str,
    signing_key_id: &str,
    not_before: u64,
    not_after: u64,
    body_json: &str,
) -> Vec<u8> {
    let delegation_payload = format!(
        "{{\"signing_public_key\":{},\"key_id\":{},\"not_before\":{},\"not_after\":{},\"root_key_id\":{}}}",
        json_quote(&encode_lower_hex(signing_key.verifying_key().as_bytes())),
        json_quote(signing_key_id),
        not_before,
        not_after,
        json_quote(root_key_id),
    );
    encode_signed_entitlement_file(
        DsseSignInput {
            payload_type: CAPACITY_DELEGATION_PAYLOAD_TYPE,
            payload: delegation_payload.as_bytes(),
            key_id: root_key_id,
            key: root_key,
        },
        DsseSignInput {
            payload_type: CAPACITY_ENTITLEMENT_PAYLOAD_TYPE,
            payload: body_json.as_bytes(),
            key_id: signing_key_id,
            key: signing_key,
        },
    )
}

#[cfg(any(test, feature = "test-root"))]
struct DsseSignInput<'a> {
    payload_type: &'a str,
    payload: &'a [u8],
    key_id: &'a str,
    key: &'a DsseEd25519SigningKey,
}

#[cfg(any(test, feature = "test-root"))]
fn encode_signed_entitlement_file(
    delegation: DsseSignInput<'_>,
    body: DsseSignInput<'_>,
) -> Vec<u8> {
    let delegation_sig = delegation
        .key
        .sign(delegation.payload_type, delegation.payload)
        .expect("test delegation payload fits DSSE limits");
    let body_sig = body
        .key
        .sign(body.payload_type, body.payload)
        .expect("test entitlement payload fits DSSE limits");
    format!(
        "{{\"format\":{},\"delegation\":{{\"payloadType\":{},\"payload\":{},\"signatures\":[{{\"keyid\":{},\"sig\":{}}}]}},\"entitlement\":{{\"payloadType\":{},\"payload\":{},\"signatures\":[{{\"keyid\":{},\"sig\":{}}}]}}}}",
        json_quote(ENTITLEMENT_FORMAT),
        json_quote(delegation.payload_type),
        json_quote(&encode_base64_standard(delegation.payload)),
        json_quote(delegation.key_id),
        json_quote(&encode_base64_standard(&delegation_sig)),
        json_quote(body.payload_type),
        json_quote(&encode_base64_standard(body.payload)),
        json_quote(body.key_id),
        json_quote(&encode_base64_standard(&body_sig)),
    )
    .into_bytes()
}
