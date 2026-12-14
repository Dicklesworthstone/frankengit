//! Signed requests for node-minted sponsored agent credentials.
//!
//! The sender selects an account, agent, lifetime and finite operation ceiling.
//! It supplies neither a bearer secret nor a credential digest, sponsor kind or
//! grant root. Admission must resolve the sponsor from that canonical account,
//! require the actor to be its principal, check its lifecycle and capacity, and
//! use the ordinary agent-credential validator and coupled plane publication.
//!
//! All integers are big-endian. The body follows the public struct's field
//! order. An optional source scope has a one-byte 0/1 tag; a present scope holds
//! a u16-length UTF-8 ref selector, a u16 path count, then u16-length native-byte
//! path prefixes. Its exact canonical ordering is mandatory. The 32-byte mint
//! key commitment comes last. The complete body remains bounded to 2,048 bytes.

use fgit_forge::AccountNumber;
use fgit_forge::event::agent_credential::{
    AgentCredentialAction, AgentCredentialGrant, MAX_SOURCE_PATH_BYTES, MAX_SOURCE_PATH_PREFIXES,
    NativeAgentCredentialEvent, SourcePublicationScope, SponsorKind,
};
use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};

use super::accounts::{get_string, malformed, put_string};
use super::{
    MAX_INTENT_BODY_BYTES, PlaneChannelRefusal, take_array_16, take_array_32, take_slice, take_u16,
    take_u32, take_u64,
};

const UNSCOPED_BODY_BYTES: usize = 109;

/// Request for one new canonical sponsored agent credential.
///
/// The selected account's principal must equal `actor`; a repository
/// administrator cannot silently sponsor on behalf of another account. The
/// node derives `Human -> Human` and `Organisation -> Service` sponsor kinds,
/// exactly as the ordinary account credential API does. Current administrator,
/// lifecycle, anti-delegation and capacity checks remain admission obligations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateAgentCredentialIntent {
    pub actor: PrincipalId,
    pub account_number: AccountNumber,
    pub agent_principal: PrincipalId,
    pub expected_incarnation: RepositoryIncarnationId,
    pub issued_at: u64,
    pub expires_at: u64,
    pub operations: u32,
    pub source_scope: Option<SourcePublicationScope>,
    pub credential_key_id: [u8; 32],
}

impl CreateAgentCredentialIntent {
    pub fn encode(&self) -> Result<Vec<u8>, PlaneChannelRefusal> {
        self.validate()?;
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(self.actor.as_bytes());
        out.extend_from_slice(&self.account_number.get().to_be_bytes());
        out.extend_from_slice(self.agent_principal.as_bytes());
        out.extend_from_slice(self.expected_incarnation.as_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.operations.to_be_bytes());
        match &self.source_scope {
            None => out.push(0),
            Some(scope) => {
                out.push(1);
                put_string(&mut out, scope.ref_scope())?;
                let count = u16::try_from(scope.path_prefixes().len())
                    .map_err(|_| malformed("agent source path count exceeds wire bound"))?;
                out.extend_from_slice(&count.to_be_bytes());
                for path in scope.path_prefixes() {
                    let length = u16::try_from(path.len())
                        .map_err(|_| malformed("agent source path exceeds wire bound"))?;
                    out.extend_from_slice(&length.to_be_bytes());
                    out.extend_from_slice(path);
                }
            }
        }
        out.extend_from_slice(&self.credential_key_id);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        check_length(bytes.len())?;
        let mut cursor = 0;
        let actor = PrincipalId::from_bytes(take_array_16(bytes, &mut cursor, "agent.actor")?);
        let account_number = AccountNumber::try_new(take_u64(bytes, &mut cursor, "agent.account")?)
            .ok_or_else(|| malformed("agent sponsor account number must be positive"))?;
        let agent_principal =
            PrincipalId::from_bytes(take_array_16(bytes, &mut cursor, "agent.principal")?);
        let expected_incarnation = RepositoryIncarnationId::from_bytes(take_array_16(
            bytes,
            &mut cursor,
            "agent.expected_incarnation",
        )?);
        let issued_at = take_u64(bytes, &mut cursor, "agent.issued_at")?;
        let expires_at = take_u64(bytes, &mut cursor, "agent.expires_at")?;
        let operations = take_u32(bytes, &mut cursor, "agent.operations")?;
        let source_scope = match take_slice(bytes, &mut cursor, 1, "agent.has_source_scope")?[0] {
            0 => None,
            1 => Some(read_source_scope(bytes, &mut cursor)?),
            _ => return Err(malformed("invalid agent source scope option tag")),
        };
        let credential_key_id = take_array_32(bytes, &mut cursor, "credential.key_id")?;
        if cursor != bytes.len() {
            return Err(malformed("trailing bytes after agent credential intent"));
        }
        let intent = Self {
            actor,
            account_number,
            agent_principal,
            expected_incarnation,
            issued_at,
            expires_at,
            operations,
            source_scope,
            credential_key_id,
        };
        intent.validate()?;
        Ok(intent)
    }

    fn encoded_len(&self) -> usize {
        self.source_scope
            .as_ref()
            .map_or(UNSCOPED_BODY_BYTES, |scope| {
                scope.path_prefixes().iter().fold(
                    UNSCOPED_BODY_BYTES
                        .saturating_add(4)
                        .saturating_add(scope.ref_scope().len()),
                    |length, path| length.saturating_add(2).saturating_add(path.len()),
                )
            })
    }

    fn validate(&self) -> Result<(), PlaneChannelRefusal> {
        check_length(self.encoded_len())?;
        if self.credential_key_id == [0; 32] {
            return Err(malformed("agent credential key ID must be nonzero"));
        }
        // Invoke the existing canonical grant/scope validators for all supplied
        // fields. The outer signed frame and selected account supply tenant,
        // repository and sponsor kind only at admission. These validation-only
        // nonzero bindings never leave the codec or become an admitted command.
        let grant = AgentCredentialGrant {
            agent: self.agent_principal,
            sponsor: self.actor,
            sponsor_kind: SponsorKind::Human,
            tenant: TenantId::from_bytes([1; 16]),
            repository: RepositoryId::from_bytes([1; 16]),
            incarnation: self.expected_incarnation,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            operations: self.operations,
        };
        NativeAgentCredentialEvent {
            actor: self.actor,
            action: AgentCredentialAction::issuance(grant, self.source_scope.clone()),
        }
        .validate()
        .map_err(|_| malformed("invalid agent credential grant or source scope"))
    }
}

fn read_source_scope(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<SourcePublicationScope, PlaneChannelRefusal> {
    let ref_scope = get_string(bytes, cursor, "agent.source_ref_scope")?;
    let count = usize::from(take_u16(bytes, cursor, "agent.source_path_count")?);
    if count == 0 || count > MAX_SOURCE_PATH_PREFIXES {
        return Err(malformed("agent source path count outside canonical bound"));
    }
    let mut paths = Vec::with_capacity(count);
    let mut total_path_bytes = 0usize;
    for _ in 0..count {
        let length = usize::from(take_u16(bytes, cursor, "agent.source_path_length")?);
        total_path_bytes = total_path_bytes
            .checked_add(length)
            .filter(|total| *total <= MAX_SOURCE_PATH_BYTES)
            .ok_or_else(|| malformed("agent source paths exceed canonical byte bound"))?;
        paths.push(take_slice(bytes, cursor, length, "agent.source_path")?.to_vec());
    }
    let scope = SourcePublicationScope::new(&ref_scope, paths.clone())
        .map_err(|_| malformed("invalid agent source reference or path ceiling"))?;
    if scope.ref_scope() != ref_scope || scope.path_prefixes() != paths.as_slice() {
        return Err(malformed("agent source scope is not canonically ordered"));
    }
    Ok(scope)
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
    use fgit_crypto::lowercase_hex;
    use fgit_forge::event::agent_credential::{
        ALL_OPERATIONS, ISSUES_READ, MAX_LIFETIME_SECONDS, OUTCOMES_READ, PULLS_WRITE,
        SOURCE_BRANCH_CREATE, SOURCE_CANDIDATES, SOURCE_PUBLISH,
    };
    use fgit_types::RefName;

    use super::*;

    fn metadata_intent() -> CreateAgentCredentialIntent {
        CreateAgentCredentialIntent {
            actor: PrincipalId::from_bytes([0x11; 16]),
            account_number: AccountNumber::try_new(7).unwrap(),
            agent_principal: PrincipalId::from_bytes([0x22; 16]),
            expected_incarnation: RepositoryIncarnationId::from_bytes([0x33; 16]),
            issued_at: 100,
            expires_at: 160,
            operations: ISSUES_READ | PULLS_WRITE | OUTCOMES_READ,
            source_scope: None,
            credential_key_id: [0x44; 32],
        }
    }

    fn ref_scope() -> String {
        format!("exact:{}", lowercase_hex(b"refs/heads/agent"))
    }

    fn source_intent() -> CreateAgentCredentialIntent {
        CreateAgentCredentialIntent {
            operations: ISSUES_READ | SOURCE_CANDIDATES | SOURCE_PUBLISH | SOURCE_BRANCH_CREATE,
            source_scope: Some(
                SourcePublicationScope::new(
                    &ref_scope(),
                    vec![b"data/\xff".to_vec(), b"src".to_vec()],
                )
                .unwrap(),
            ),
            ..metadata_intent()
        }
    }

    fn hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn raw_scope(ref_scope: &str, paths: &[&[u8]]) -> Vec<u8> {
        // Preserve the independent fixed header, then deliberately bypass the
        // canonical source-scope constructor to exercise malformed wire input.
        let mut out = source_intent().encode().unwrap()[..76].to_vec();
        out.push(1);
        put_string(&mut out, ref_scope).unwrap();
        out.extend_from_slice(&u16::try_from(paths.len()).unwrap().to_be_bytes());
        for path in paths {
            out.extend_from_slice(&u16::try_from(path.len()).unwrap().to_be_bytes());
            out.extend_from_slice(path);
        }
        out.extend_from_slice(&[0x44; 32]);
        out
    }

    #[test]
    fn metadata_body_matches_independent_wire_bytes() {
        let wire = hex(concat!(
            "11111111111111111111111111111111",
            "0000000000000007",
            "22222222222222222222222222222222",
            "33333333333333333333333333333333",
            "000000000000006400000000000000a0",
            "0000004900",
            "4444444444444444444444444444444444444444444444444444444444444444"
        ));
        assert_eq!(wire.len(), UNSCOPED_BODY_BYTES);
        assert_eq!(metadata_intent().encode().unwrap(), wire);
        assert_eq!(
            CreateAgentCredentialIntent::decode(&wire).unwrap(),
            metadata_intent()
        );
    }

    #[test]
    fn source_body_matches_independent_wire_bytes_and_preserves_native_ceilings() {
        let wire = hex(concat!(
            "11111111111111111111111111111111",
            "0000000000000007",
            "22222222222222222222222222222222",
            "33333333333333333333333333333333",
            "000000000000006400000000000000a0",
            "0001120101",
            "002665786163743a3732363536363733326636383635363136343733326636313637363536653734",
            "00020006646174612fff0003737263",
            "4444444444444444444444444444444444444444444444444444444444444444"
        ));
        assert_eq!(source_intent().encode().unwrap(), wire);
        let decoded = CreateAgentCredentialIntent::decode(&wire).unwrap();
        assert_eq!(decoded, source_intent());
        let scope = decoded.source_scope.unwrap();
        assert_eq!(
            scope.path_prefixes(),
            &[b"data/\xff".to_vec(), b"src".to_vec()]
        );
        assert!(scope.permits_ref(&RefName::try_new(b"refs/heads/agent").unwrap()));
        assert!(!scope.permits_ref(&RefName::try_new(b"refs/heads/main").unwrap()));
        assert!(scope.permits_path(b"data/\xff/object"));
        assert!(scope.permits_path(b"src/lib.rs"));
        assert!(!scope.permits_path(b"src-other/lib.rs"));
    }

    #[test]
    fn every_known_operation_bit_round_trips_without_implied_permissions() {
        for operations in (0..ALL_OPERATIONS.count_ones())
            .map(|shift| 1 << shift)
            .chain(std::iter::once(ALL_OPERATIONS))
        {
            let mut intent = metadata_intent();
            intent.operations = operations;
            if operations & (SOURCE_PUBLISH | SOURCE_BRANCH_CREATE) != 0 {
                intent.source_scope = source_intent().source_scope;
            }
            let decoded = CreateAgentCredentialIntent::decode(&intent.encode().unwrap()).unwrap();
            assert_eq!(decoded.operations, operations);
            assert_eq!(decoded, intent);
        }
        for operations in [0, ALL_OPERATIONS + 1, u32::MAX] {
            let mut intent = metadata_intent();
            intent.operations = operations;
            assert!(intent.encode().is_err());
            let mut wire = metadata_intent().encode().unwrap();
            wire[72..76].copy_from_slice(&operations.to_be_bytes());
            assert!(CreateAgentCredentialIntent::decode(&wire).is_err());
        }
    }

    #[test]
    fn every_truncation_and_extra_caller_selected_secret_is_refused() {
        for intent in [metadata_intent(), source_intent()] {
            let wire = intent.encode().unwrap();
            for end in 0..wire.len() {
                assert!(CreateAgentCredentialIntent::decode(&wire[..end]).is_err());
            }
            let mut with_secret = wire;
            with_secret.extend_from_slice(&[0x99; 32]);
            assert!(CreateAgentCredentialIntent::decode(&with_secret).is_err());
        }
    }

    #[test]
    fn reserved_identities_invalid_lifetimes_and_scope_mismatches_are_refused() {
        let wire = metadata_intent().encode().unwrap();
        for (start, end) in [(0, 16), (16, 24), (24, 40), (40, 56), (77, 109)] {
            let mut invalid = wire.clone();
            invalid[start..end].fill(0);
            assert!(CreateAgentCredentialIntent::decode(&invalid).is_err());
        }
        let mut same_principal = wire.clone();
        same_principal[24..40].fill(0x11);
        assert!(CreateAgentCredentialIntent::decode(&same_principal).is_err());
        for (issued, expires) in [
            (0, 160),
            (100, 100),
            (101, 100),
            (100, 100 + MAX_LIFETIME_SECONDS + 1),
            (u64::MAX, u64::MAX),
        ] {
            let mut invalid = metadata_intent();
            invalid.issued_at = issued;
            invalid.expires_at = expires;
            assert!(invalid.encode().is_err());
            let mut encoded = wire.clone();
            encoded[56..64].copy_from_slice(&issued.to_be_bytes());
            encoded[64..72].copy_from_slice(&expires.to_be_bytes());
            assert!(CreateAgentCredentialIntent::decode(&encoded).is_err());
        }
        let mut boundary = metadata_intent();
        boundary.expires_at = boundary.issued_at + MAX_LIFETIME_SECONDS;
        assert!(CreateAgentCredentialIntent::decode(&boundary.encode().unwrap()).is_ok());
        let mut missing_scope = metadata_intent();
        missing_scope.operations = SOURCE_PUBLISH;
        assert!(missing_scope.encode().is_err());
        let mut unexpected_scope = source_intent();
        unexpected_scope.operations = ISSUES_READ;
        assert!(unexpected_scope.encode().is_err());
        let mut unknown_tag = wire;
        unknown_tag[76] = 2;
        assert!(CreateAgentCredentialIntent::decode(&unknown_tag).is_err());
    }

    #[test]
    fn noncanonical_or_unbounded_reference_and_path_ceilings_are_refused() {
        let exact = ref_scope();
        let prefix = format!("prefix:{}", lowercase_hex(b"refs/heads/agent/"));
        for references in [
            "".to_owned(),
            "all".to_owned(),
            "none".to_owned(),
            "exact:00".to_owned(),
            format!("prefix:{}", lowercase_hex(b"refs/heads/agent")),
            format!("{exact},{exact}"),
            format!("{prefix},{exact}"),
            exact.to_uppercase(),
        ] {
            assert!(
                CreateAgentCredentialIntent::decode(&raw_scope(&references, &[b"src"])).is_err()
            );
        }
        for paths in [
            vec![],
            vec![b"tests".as_slice(), b"src"],
            vec![b"src".as_slice(), b"src"],
            vec![b"".as_slice(), b"src"],
            vec![b"/src".as_slice()],
            vec![b"src/".as_slice()],
            vec![b"src//file".as_slice()],
            vec![b"src/./file".as_slice()],
            vec![b"src/../file".as_slice()],
            vec![b"src/.GIT/config".as_slice()],
            vec![b"src/\0file".as_slice()],
        ] {
            assert!(CreateAgentCredentialIntent::decode(&raw_scope(&exact, &paths)).is_err());
        }
        let canonical = format!("{exact},{prefix}");
        let whole_tree =
            CreateAgentCredentialIntent::decode(&raw_scope(&canonical, &[b""])).unwrap();
        assert!(whole_tree.source_scope.unwrap().permits_path(b"README.md"));
        let mut invalid_utf8 = raw_scope(&exact, &[b"src"]);
        invalid_utf8[79] = 0xff;
        assert!(CreateAgentCredentialIntent::decode(&invalid_utf8).is_err());
    }

    #[test]
    fn path_count_is_bounded_before_allocating_and_native_limits_still_apply() {
        let mut intent = source_intent();
        intent.source_scope = Some(
            SourcePublicationScope::new(
                &ref_scope(),
                (0..MAX_SOURCE_PATH_PREFIXES)
                    .map(|index| format!("p{index:02}").into_bytes())
                    .collect(),
            )
            .unwrap(),
        );
        let wire = intent.encode().unwrap();
        assert_eq!(CreateAgentCredentialIntent::decode(&wire).unwrap(), intent);
        let count_offset = 79 + ref_scope().len();
        for count in [0, 65, u16::MAX] {
            let mut invalid = wire.clone();
            invalid[count_offset..count_offset + 2].copy_from_slice(&count.to_be_bytes());
            assert!(CreateAgentCredentialIntent::decode(&invalid).is_err());
        }
        let mut path_length = source_intent().encode().unwrap();
        let first_path_offset = count_offset + 2;
        path_length[first_path_offset..first_path_offset + 2]
            .copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(CreateAgentCredentialIntent::decode(&path_length).is_err());
    }

    #[test]
    fn whole_body_limit_is_enforced_on_both_encode_and_decode() {
        let fixed = UNSCOPED_BODY_BYTES + 4 + ref_scope().len() + 2;
        let largest_path = MAX_INTENT_BODY_BYTES - fixed;
        let make = |length| CreateAgentCredentialIntent {
            source_scope: Some(
                SourcePublicationScope::new(&ref_scope(), vec![vec![b'x'; length]]).unwrap(),
            ),
            ..source_intent()
        };
        let boundary = make(largest_path);
        let wire = boundary.encode().unwrap();
        assert_eq!(wire.len(), MAX_INTENT_BODY_BYTES);
        assert_eq!(
            CreateAgentCredentialIntent::decode(&wire).unwrap(),
            boundary
        );
        assert!(matches!(
            make(largest_path + 1).encode(),
            Err(PlaneChannelRefusal::OversizedBody { .. })
        ));
        assert!(matches!(
            CreateAgentCredentialIntent::decode(&vec![0; MAX_INTENT_BODY_BYTES + 1]),
            Err(PlaneChannelRefusal::OversizedBody { .. })
        ));
    }
}
