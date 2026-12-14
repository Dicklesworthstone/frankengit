//! Bounded signed requests for credentials that only fg may mint.
//!
//! Bodies contain exact account/token identifiers and a public fingerprint of
//! the fg-owned minting key. They never contain a credential secret or its
//! chosen digest. The node supplies the digest only after authenticating the
//! sender and selecting the configured private minting key.
//!
//! All scalars are big-endian, strings have a u16 byte length, and no trailing
//! bytes are allowed. Fields follow each public struct's declaration order.
//! Token scopes start with a u16 count. Optional expiry is a single 0/1 byte,
//! followed by a u64 only for 1. Every body is at most 2,048 bytes.

use fgit_forge::event::account::{AccountAction, AccountCommand};
use fgit_forge::event::principal_token::{
    MAX_TOKEN_SCOPES, PrincipalTokenAction, PrincipalTokenCommand,
};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion, PrincipalTokenNumber};
use fgit_types::PrincipalId;

use super::accounts::{get_string, malformed, put_string};
use super::{
    MAX_INTENT_BODY_BYTES, PlaneChannelRefusal, take_array_16, take_array_32, take_slice, take_u16,
    take_u64,
};

// Used only to invoke the existing canonical field validators. It is never
// serialized by these codecs or returned as a command for admission.
const VALIDATION_DIGEST: [u8; 32] = [1; 32];

/// Exact-version request for a server-minted account session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartAccountSessionIntent {
    pub actor: PrincipalId,
    pub account_number: AccountNumber,
    pub expected_version: AggregateVersion,
    pub session_id: u64,
    pub strength_tag: u8,
    pub issued_at: u64,
    pub expires_at: u64,
    pub label: String,
    pub credential_key_id: [u8; 32],
}

impl StartAccountSessionIntent {
    pub fn encode(&self) -> Result<Vec<u8>, PlaneChannelRefusal> {
        self.validate()?;
        let mut out = Vec::with_capacity(91 + self.label.len());
        write_header(&mut out, self.actor, self.account_number);
        out.extend_from_slice(&self.expected_version.get().to_be_bytes());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.push(self.strength_tag);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        put_string(&mut out, &self.label)?;
        out.extend_from_slice(&self.credential_key_id);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        check_length(bytes.len())?;
        let mut cursor = 0;
        let (actor, account_number) = read_header(bytes, &mut cursor)?;
        let expected_version = read_version(bytes, &mut cursor)?;
        let session_id = take_u64(bytes, &mut cursor, "session.id")?;
        let strength_tag = take_slice(bytes, &mut cursor, 1, "session.strength")?[0];
        let issued_at = take_u64(bytes, &mut cursor, "session.issued_at")?;
        let expires_at = take_u64(bytes, &mut cursor, "session.expires_at")?;
        let label = get_string(bytes, &mut cursor, "session.label")?;
        let credential_key_id = take_array_32(bytes, &mut cursor, "credential.key_id")?;
        require_end(bytes, cursor)?;
        let intent = Self {
            actor,
            account_number,
            expected_version,
            session_id,
            strength_tag,
            issued_at,
            expires_at,
            label,
            credential_key_id,
        };
        intent.validate()?;
        Ok(intent)
    }

    fn validate(&self) -> Result<(), PlaneChannelRefusal> {
        check_length(91_usize.saturating_add(self.label.len()))?;
        validate_actor(self.actor)?;
        validate_key_id(&self.credential_key_id)?;
        AccountCommand {
            number: self.account_number,
            expected_version: ExpectedVersion::Exactly(self.expected_version),
            action: AccountAction::StartSession {
                session_id: self.session_id,
                token_sha256: VALIDATION_DIGEST,
                strength_tag: u32::from(self.strength_tag),
                issued_at: self.issued_at,
                expires_at: self.expires_at,
                label: self.label.clone(),
            },
        }
        .proposed_event(self.actor)
        .map(|_| ())
        .map_err(|_| malformed("invalid account session request"))
    }
}

/// Request for a new server-minted PAT whose principal is resolved from the
/// canonical account, never selected by this body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateAccountTokenIntent {
    pub actor: PrincipalId,
    pub account_number: AccountNumber,
    pub token_number: PrincipalTokenNumber,
    pub scopes: Vec<String>,
    pub ref_scope_spec: String,
    pub expires_at: Option<u64>,
    pub label: String,
    pub credential_key_id: [u8; 32],
}

impl CreateAccountTokenIntent {
    pub fn encode(&self) -> Result<Vec<u8>, PlaneChannelRefusal> {
        self.validate()?;
        let mut out = Vec::new();
        write_header(&mut out, self.actor, self.account_number);
        out.extend_from_slice(&self.token_number.get().to_be_bytes());
        let count = u16::try_from(self.scopes.len())
            .map_err(|_| malformed("token scope count exceeds wire bound"))?;
        out.extend_from_slice(&count.to_be_bytes());
        for scope in &self.scopes {
            put_string(&mut out, scope)?;
        }
        put_string(&mut out, &self.ref_scope_spec)?;
        match self.expires_at {
            Some(expires_at) => {
                out.push(1);
                out.extend_from_slice(&expires_at.to_be_bytes());
            }
            None => out.push(0),
        }
        put_string(&mut out, &self.label)?;
        out.extend_from_slice(&self.credential_key_id);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        check_length(bytes.len())?;
        let mut cursor = 0;
        let (actor, account_number) = read_header(bytes, &mut cursor)?;
        let token_number = read_token_number(bytes, &mut cursor)?;
        let count = usize::from(take_u16(bytes, &mut cursor, "token.scopes.count")?);
        validate_scope_count(count)?;
        let mut scopes = Vec::with_capacity(count);
        for _ in 0..count {
            scopes.push(get_string(bytes, &mut cursor, "token.scope")?);
        }
        let ref_scope_spec = get_string(bytes, &mut cursor, "token.ref_scope")?;
        let expires_at = match take_slice(bytes, &mut cursor, 1, "token.has_expires_at")?[0] {
            0 => None,
            1 => Some(take_u64(bytes, &mut cursor, "token.expires_at")?),
            _ => return Err(malformed("invalid token expiry option tag")),
        };
        let label = get_string(bytes, &mut cursor, "token.label")?;
        let credential_key_id = take_array_32(bytes, &mut cursor, "credential.key_id")?;
        require_end(bytes, cursor)?;
        let intent = Self {
            actor,
            account_number,
            token_number,
            scopes,
            ref_scope_spec,
            expires_at,
            label,
            credential_key_id,
        };
        intent.validate()?;
        Ok(intent)
    }

    fn validate(&self) -> Result<(), PlaneChannelRefusal> {
        validate_scope_count(self.scopes.len())?;
        let size = self.scopes.iter().fold(
            71_usize
                .saturating_add(if self.expires_at.is_some() { 8 } else { 0 })
                .saturating_add(self.ref_scope_spec.len())
                .saturating_add(self.label.len()),
            |size, scope| size.saturating_add(2).saturating_add(scope.len()),
        );
        check_length(size)?;
        validate_actor(self.actor)?;
        validate_key_id(&self.credential_key_id)?;
        PrincipalTokenCommand {
            number: self.token_number,
            expected_version: ExpectedVersion::NewStream,
            action: PrincipalTokenAction::Create {
                // Only a nonzero placeholder for field validation. The node
                // resolves the actual principal from account_number at admission.
                principal: self.actor,
                token_sha256: VALIDATION_DIGEST,
                scopes: self.scopes.clone(),
                ref_scope_spec: self.ref_scope_spec.clone(),
                expires_at: self.expires_at,
                label: self.label.clone(),
            },
        }
        .proposed_event(self.actor)
        .map(|_| ())
        .map_err(|_| malformed("invalid account token request"))
    }
}

/// Revoke an exact canonical token version after checking account ownership.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokeAccountTokenIntent {
    pub actor: PrincipalId,
    pub account_number: AccountNumber,
    pub token_number: PrincipalTokenNumber,
    pub expected_version: AggregateVersion,
    pub reason: String,
}

impl RevokeAccountTokenIntent {
    pub fn encode(&self) -> Result<Vec<u8>, PlaneChannelRefusal> {
        self.validate()?;
        let mut out = Vec::with_capacity(42 + self.reason.len());
        write_header(&mut out, self.actor, self.account_number);
        out.extend_from_slice(&self.token_number.get().to_be_bytes());
        out.extend_from_slice(&self.expected_version.get().to_be_bytes());
        put_string(&mut out, &self.reason)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        check_length(bytes.len())?;
        let mut cursor = 0;
        let (actor, account_number) = read_header(bytes, &mut cursor)?;
        let token_number = read_token_number(bytes, &mut cursor)?;
        let expected_version = read_version(bytes, &mut cursor)?;
        let reason = get_string(bytes, &mut cursor, "token.reason")?;
        require_end(bytes, cursor)?;
        let intent = Self {
            actor,
            account_number,
            token_number,
            expected_version,
            reason,
        };
        intent.validate()?;
        Ok(intent)
    }

    fn validate(&self) -> Result<(), PlaneChannelRefusal> {
        check_length(42_usize.saturating_add(self.reason.len()))?;
        validate_actor(self.actor)?;
        PrincipalTokenCommand {
            number: self.token_number,
            expected_version: ExpectedVersion::Exactly(self.expected_version),
            action: PrincipalTokenAction::Revoke {
                reason: self.reason.clone(),
            },
        }
        .proposed_event(self.actor)
        .map(|_| ())
        .map_err(|_| malformed("invalid account token revocation"))
    }
}

fn write_header(out: &mut Vec<u8>, actor: PrincipalId, account: AccountNumber) {
    out.extend_from_slice(actor.as_bytes());
    out.extend_from_slice(&account.get().to_be_bytes());
}

fn read_header(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<(PrincipalId, AccountNumber), PlaneChannelRefusal> {
    let actor = PrincipalId::from_bytes(take_array_16(bytes, cursor, "credential.actor")?);
    let account = AccountNumber::try_new(take_u64(bytes, cursor, "credential.account")?)
        .ok_or_else(|| malformed("account number must be positive"))?;
    Ok((actor, account))
}

fn read_version(bytes: &[u8], cursor: &mut usize) -> Result<AggregateVersion, PlaneChannelRefusal> {
    AggregateVersion::try_new(take_u64(bytes, cursor, "credential.expected_version")?)
        .ok_or_else(|| malformed("expected version must be positive"))
}

fn read_token_number(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<PrincipalTokenNumber, PlaneChannelRefusal> {
    PrincipalTokenNumber::try_new(take_u64(bytes, cursor, "token.number")?)
        .ok_or_else(|| malformed("token number must be positive"))
}

fn validate_actor(actor: PrincipalId) -> Result<(), PlaneChannelRefusal> {
    if actor.as_bytes() == &[0; 16] {
        return Err(malformed("credential actor must be nonzero"));
    }
    Ok(())
}

fn validate_key_id(key_id: &[u8; 32]) -> Result<(), PlaneChannelRefusal> {
    if key_id == &[0; 32] {
        return Err(malformed("credential key ID must be nonzero"));
    }
    Ok(())
}

fn validate_scope_count(count: usize) -> Result<(), PlaneChannelRefusal> {
    if count == 0 || count > MAX_TOKEN_SCOPES {
        return Err(malformed("token scope count outside canonical bound"));
    }
    Ok(())
}

fn require_end(bytes: &[u8], cursor: usize) -> Result<(), PlaneChannelRefusal> {
    if cursor != bytes.len() {
        return Err(malformed("trailing bytes after credential intent"));
    }
    Ok(())
}

fn check_length(observed: usize) -> Result<(), PlaneChannelRefusal> {
    if observed > MAX_INTENT_BODY_BYTES {
        return Err(PlaneChannelRefusal::OversizedBody {
            observed,
            limit: MAX_INTENT_BODY_BYTES,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_forge::event::account::{
        MAX_ACCOUNT_LABEL_BYTES, MAX_ACCOUNT_SESSION_LIFETIME_SECONDS,
    };

    const ACTOR: PrincipalId = PrincipalId::from_bytes([0x11; 16]);

    fn session() -> StartAccountSessionIntent {
        StartAccountSessionIntent {
            actor: ACTOR,
            account_number: AccountNumber::try_new(7).unwrap(),
            expected_version: AggregateVersion::try_new(3).unwrap(),
            session_id: 9,
            strength_tag: 1,
            issued_at: 100,
            expires_at: 160,
            label: "browser".to_owned(),
            credential_key_id: [0x22; 32],
        }
    }

    fn token() -> CreateAccountTokenIntent {
        CreateAccountTokenIntent {
            actor: ACTOR,
            account_number: AccountNumber::try_new(7).unwrap(),
            token_number: PrincipalTokenNumber::try_new(13).unwrap(),
            scopes: vec!["read".to_owned(), "source-read".to_owned()],
            ref_scope_spec: "none".to_owned(),
            expires_at: Some(200),
            label: "ci".to_owned(),
            credential_key_id: [0x22; 32],
        }
    }

    fn revoke() -> RevokeAccountTokenIntent {
        RevokeAccountTokenIntent {
            actor: ACTOR,
            account_number: AccountNumber::try_new(7).unwrap(),
            token_number: PrincipalTokenNumber::try_new(13).unwrap(),
            expected_version: AggregateVersion::try_new(2).unwrap(),
            reason: "done".to_owned(),
        }
    }

    fn hex(raw: &str) -> Vec<u8> {
        assert_eq!(raw.len() % 2, 0);
        raw.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn session_matches_independent_wire_bytes() {
        let wire = hex(concat!(
            "11111111111111111111111111111111",
            "00000000000000070000000000000003000000000000000901",
            "000000000000006400000000000000a0000762726f77736572",
            "2222222222222222222222222222222222222222222222222222222222222222"
        ));
        assert_eq!(StartAccountSessionIntent::decode(&wire).unwrap(), session());
        assert_eq!(session().encode().unwrap(), wire);
    }

    #[test]
    fn token_matches_independent_wire_bytes() {
        let wire = hex(concat!(
            "11111111111111111111111111111111",
            "0000000000000007000000000000000d0002",
            "000472656164000b736f757263652d7265616400046e6f6e65",
            "0100000000000000c800026369",
            "2222222222222222222222222222222222222222222222222222222222222222"
        ));
        assert_eq!(CreateAccountTokenIntent::decode(&wire).unwrap(), token());
        assert_eq!(token().encode().unwrap(), wire);
    }

    #[test]
    fn revocation_matches_independent_wire_bytes() {
        let wire = hex(concat!(
            "11111111111111111111111111111111",
            "0000000000000007000000000000000d00000000000000020004646f6e65"
        ));
        assert_eq!(RevokeAccountTokenIntent::decode(&wire).unwrap(), revoke());
        assert_eq!(revoke().encode().unwrap(), wire);
    }

    #[test]
    fn every_truncation_and_trailing_secret_is_refused() {
        let session = session().encode().unwrap();
        let token = token().encode().unwrap();
        let revoke = revoke().encode().unwrap();
        for end in 0..session.len() {
            assert!(StartAccountSessionIntent::decode(&session[..end]).is_err());
        }
        for end in 0..token.len() {
            assert!(CreateAccountTokenIntent::decode(&token[..end]).is_err());
        }
        for end in 0..revoke.len() {
            assert!(RevokeAccountTokenIntent::decode(&revoke[..end]).is_err());
        }
        let append = |mut bytes: Vec<u8>| {
            bytes.extend_from_slice(&[0x33; 32]);
            bytes
        };
        assert!(StartAccountSessionIntent::decode(&append(session)).is_err());
        assert!(CreateAccountTokenIntent::decode(&append(token)).is_err());
        assert!(RevokeAccountTokenIntent::decode(&append(revoke)).is_err());
    }

    #[test]
    fn nonpositive_identity_and_zero_minting_key_are_refused() {
        let session = session().encode().unwrap();
        for (start, end) in [(0, 16), (16, 24), (24, 32), (32, 40), (66, 98)] {
            let mut invalid = session.clone();
            invalid[start..end].fill(0);
            assert!(StartAccountSessionIntent::decode(&invalid).is_err());
        }
        let token = token().encode().unwrap();
        for (start, end) in [(0, 16), (16, 24), (24, 32), (72, 104)] {
            let mut invalid = token.clone();
            invalid[start..end].fill(0);
            assert!(CreateAccountTokenIntent::decode(&invalid).is_err());
        }
        let revoke = revoke().encode().unwrap();
        for (start, end) in [(0, 16), (16, 24), (24, 32), (32, 40)] {
            let mut invalid = revoke.clone();
            invalid[start..end].fill(0);
            assert!(RevokeAccountTokenIntent::decode(&invalid).is_err());
        }
    }

    #[test]
    fn canonical_session_limits_apply_on_encode_and_decode() {
        let mut valid = session();
        valid.expires_at = valid.issued_at + MAX_ACCOUNT_SESSION_LIFETIME_SECONDS;
        valid.label = "é".repeat(MAX_ACCOUNT_LABEL_BYTES / 2);
        let wire = valid.encode().unwrap();
        assert_eq!(StartAccountSessionIntent::decode(&wire).unwrap(), valid);

        let mut too_long = valid.clone();
        too_long.expires_at += 1;
        assert!(too_long.encode().is_err());
        let mut invalid_wire = wire.clone();
        invalid_wire[49..57].copy_from_slice(&too_long.expires_at.to_be_bytes());
        assert!(StartAccountSessionIntent::decode(&invalid_wire).is_err());
        valid.label.push('x');
        assert!(valid.encode().is_err());
        for (strength, issued, expires) in
            [(0, 100, 160), (255, 100, 160), (1, 0, 160), (1, 100, 100)]
        {
            let mut invalid = session();
            invalid.strength_tag = strength;
            invalid.issued_at = issued;
            invalid.expires_at = expires;
            assert!(invalid.encode().is_err());
        }
    }

    #[test]
    fn token_scopes_are_known_sorted_unique_and_bounded_before_allocation() {
        for scopes in [
            vec![],
            vec!["unknown".to_owned()],
            vec!["read".to_owned(), "read".to_owned()],
            vec!["source-read".to_owned(), "read".to_owned()],
            vec!["read".to_owned(); MAX_TOKEN_SCOPES + 1],
        ] {
            let mut invalid = token();
            invalid.scopes = scopes;
            assert!(invalid.encode().is_err());
        }
        let valid = token().encode().unwrap();
        for count in [0_u16, (MAX_TOKEN_SCOPES + 1) as u16, u16::MAX] {
            let mut invalid = valid.clone();
            invalid[32..34].copy_from_slice(&count.to_be_bytes());
            assert!(CreateAccountTokenIntent::decode(&invalid).is_err());
        }
        assert_eq!(CreateAccountTokenIntent::decode(&valid).unwrap(), token());
    }

    #[test]
    fn expiry_option_encoding_has_no_implicit_or_unknown_variant() {
        let mut no_expiry = token();
        no_expiry.expires_at = None;
        assert_eq!(
            CreateAccountTokenIntent::decode(&no_expiry.encode().unwrap()).unwrap(),
            no_expiry
        );
        let mut invalid = token().encode().unwrap();
        invalid[59] = 2;
        assert!(CreateAccountTokenIntent::decode(&invalid).is_err());
        invalid[59] = 1;
        invalid[60..68].fill(0);
        assert!(CreateAccountTokenIntent::decode(&invalid).is_err());
    }

    #[test]
    fn malformed_utf8_and_domain_text_are_refused() {
        let mut session_wire = session().encode().unwrap();
        session_wire[59] = 0xff;
        assert!(StartAccountSessionIntent::decode(&session_wire).is_err());
        let mut token_wire = token().encode().unwrap();
        token_wire[36] = 0xff;
        assert!(CreateAccountTokenIntent::decode(&token_wire).is_err());
        let mut revoke_wire = revoke().encode().unwrap();
        revoke_wire[42] = 0xff;
        assert!(RevokeAccountTokenIntent::decode(&revoke_wire).is_err());
        let mut token = token();
        token.ref_scope_spec.push('\0');
        assert!(token.encode().is_err());
        let mut revoke = revoke();
        revoke.reason.push('\n');
        assert!(revoke.encode().is_err());
    }

    #[test]
    fn total_wire_bound_is_enforced_before_encoding_or_parsing() {
        let oversized = vec![0; MAX_INTENT_BODY_BYTES + 1];
        assert!(matches!(
            StartAccountSessionIntent::decode(&oversized),
            Err(PlaneChannelRefusal::OversizedBody { .. })
        ));
        assert!(matches!(
            CreateAccountTokenIntent::decode(&oversized),
            Err(PlaneChannelRefusal::OversizedBody { .. })
        ));
        assert!(matches!(
            RevokeAccountTokenIntent::decode(&oversized),
            Err(PlaneChannelRefusal::OversizedBody { .. })
        ));

        let mut valid = token();
        let fixed = valid.encode().unwrap().len() - valid.ref_scope_spec.len();
        valid.ref_scope_spec = "x".repeat(MAX_INTENT_BODY_BYTES - fixed);
        let wire = valid.encode().unwrap();
        assert_eq!(wire.len(), MAX_INTENT_BODY_BYTES);
        assert_eq!(CreateAccountTokenIntent::decode(&wire).unwrap(), valid);
        valid.ref_scope_spec.push('x');
        assert!(matches!(
            valid.encode(),
            Err(PlaneChannelRefusal::OversizedBody { .. })
        ));
    }
}
