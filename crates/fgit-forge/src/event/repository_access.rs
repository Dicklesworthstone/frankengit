//! Canonical repository visibility and owner-granted collaborator access
//! (`frankengit-epic-zy8q.28`).
//!
//! Each repository has at most one canonical access stream
//! `AggregateId::RepositoryAccess(RepositoryId)` (`repo-access/<32hex>`),
//! separate from the immutable single-write ownership stream
//! `AggregateId::RepositoryOwnership(RepositoryId)` (`repo-owner/<32hex>`).
//! Only the canonical repository owner may admit visibility changes or
//! collaborator grants and revocations.
//!
//! Fail-closed default:
//! - A repository with neither `RepositoryOwnership` nor `RepositoryAccess`
//!   operates in legacy uncontrolled mode (`AccessDecision::Uncontrolled`).
//! - Once canonical `RepositoryOwnership` exists, the repository defaults to
//!   [`RepositoryVisibility::Private`] until the owner admits
//!   `SetVisibility { visibility: RepositoryVisibility::Public }`.
//! - Revoking a collaborator removes that account from `collaborators` in the
//!   same authority-head publication, so every subsequent request evaluates
//!   the caller as unauthorized without waiting for any cache or projection.

use std::collections::BTreeMap;

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode, RepositoryId};

use super::repository_ownership::RepositoryOwnershipSnapshot;
use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AccountNumber, AggregateId, AggregateVersion, ExpectedVersion};

/// Upper bound on active collaborators stored in one canonical repository
/// access aggregate so replay stays bounded.
pub const MAX_COLLABORATORS_PER_REPOSITORY: usize = 256;

/// Canonical visibility of an owned repository.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum RepositoryVisibility {
    /// Only the owner and active collaborators may observe existence or content.
    Private,
    /// Anonymous and non-collaborator reads are allowed; writes remain restricted.
    Public,
}

impl RepositoryVisibility {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Public => "public",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "private" => Some(Self::Private),
            "public" => Some(Self::Public),
            _ => None,
        }
    }

    fn write(self, out: &mut Encoder) {
        let tag = match self {
            Self::Private => 1_u32,
            Self::Public => 2_u32,
        };
        out.write_scalar(tag);
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        match input.read_scalar::<u32>("repository_access.visibility")? {
            1 => Ok(Self::Private),
            2 => Ok(Self::Public),
            observed => Err(CodecRefusal::VariantUnknown {
                field: "repository_access.visibility",
                observed,
                offset,
            }),
        }
    }
}

/// Permission level granted by a repository owner to a named collaborator account.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum CollaboratorPermission {
    /// Read Git objects/refs, UI, source APIs, search, events, and read-scoped agent ops.
    Read,
    /// Read plus Git push and write-scoped forge/agent mutations, never owner-only admin.
    Write,
}

impl CollaboratorPermission {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            _ => None,
        }
    }

    #[must_use]
    pub const fn satisfies(self, requirement: AccessRequirement) -> bool {
        match (self, requirement) {
            (Self::Read, AccessRequirement::Read) => true,
            (Self::Write, AccessRequirement::Read | AccessRequirement::Write) => true,
            (Self::Read, AccessRequirement::Write | AccessRequirement::Admin)
            | (Self::Write, AccessRequirement::Admin) => false,
        }
    }

    fn write(self, out: &mut Encoder) {
        let tag = match self {
            Self::Read => 1_u32,
            Self::Write => 2_u32,
        };
        out.write_scalar(tag);
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        match input.read_scalar::<u32>("repository_access.permission")? {
            1 => Ok(Self::Read),
            2 => Ok(Self::Write),
            observed => Err(CodecRefusal::VariantUnknown {
                field: "repository_access.permission",
                observed,
                offset,
            }),
        }
    }
}

/// Active canonical collaborator grant materialized on a repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CollaboratorGrant {
    pub account: AccountNumber,
    pub principal: PrincipalId,
    pub permission: CollaboratorPermission,
    pub granted_by: PrincipalId,
}

/// Canonical owner-only mutation on one repository's access stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RepositoryAccessAction {
    SetVisibility {
        visibility: RepositoryVisibility,
    },
    GrantCollaborator {
        account: AccountNumber,
        principal: PrincipalId,
        permission: CollaboratorPermission,
    },
    RevokeCollaborator {
        account: AccountNumber,
    },
}

impl RepositoryAccessAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::SetVisibility { .. } | Self::RevokeCollaborator { .. } => Ok(()),
            Self::GrantCollaborator { principal, .. } => {
                if principal.as_bytes() == &[0; 16] {
                    return Err(invalid_native("repository_access.principal"));
                }
                Ok(())
            }
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::SetVisibility { visibility } => {
                out.write_scalar(1_u32);
                visibility.write(out);
            }
            Self::GrantCollaborator {
                account,
                principal,
                permission,
            } => {
                out.write_scalar(2_u32);
                out.write_scalar(account.get());
                out.write_opaque_id(principal.as_bytes());
                permission.write(out);
            }
            Self::RevokeCollaborator { account } => {
                out.write_scalar(3_u32);
                out.write_scalar(account.get());
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("repository_access.action")? {
            1 => Self::SetVisibility {
                visibility: RepositoryVisibility::read(input)?,
            },
            2 => {
                let raw_account = input.read_scalar::<u64>("repository_access.account")?;
                let account = AccountNumber::try_new(raw_account)
                    .ok_or_else(|| invalid_native("repository_access.account"))?;
                let principal =
                    PrincipalId::from_bytes(input.read_opaque_id("repository_access.principal")?);
                let permission = CollaboratorPermission::read(input)?;
                Self::GrantCollaborator {
                    account,
                    principal,
                    permission,
                }
            }
            3 => {
                let raw_account = input.read_scalar::<u64>("repository_access.account")?;
                let account = AccountNumber::try_new(raw_account)
                    .ok_or_else(|| invalid_native("repository_access.account"))?;
                Self::RevokeCollaborator { account }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "repository_access.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload recording one repository access change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeRepositoryAccessEvent {
    pub actor: PrincipalId,
    pub action: RepositoryAccessAction,
}

impl NativeRepositoryAccessEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.actor.as_bytes() == &[0; 16] {
            return Err(invalid_native("repository_access.actor"));
        }
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("repository_access.actor")?);
        let action = RepositoryAccessAction::read(input)?;
        let event = Self { actor, action };
        event.validate()?;
        Ok(event)
    }
}

/// Exact-version command mutating one repository's canonical visibility or
/// collaborator grants.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryAccessCommand {
    pub repository_id: RepositoryId,
    pub expected_version: ExpectedVersion,
    pub action: RepositoryAccessAction,
}

impl RepositoryAccessCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        if self.repository_id.as_bytes() == &[0; 16] || actor.as_bytes() == &[0; 16] {
            return Err(RefusalCode::CanonicalFramingInvalid);
        }
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, RepositoryAccessAction::RevokeCollaborator { .. }) => {
                return Err(RefusalCode::EvidenceStale);
            }
            (ExpectedVersion::NewStream, _) => AggregateVersion::FIRST,
            (ExpectedVersion::Exactly(prev), _) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::RepositoryAccess(self.repository_id),
            version,
            payload: ForgeEventPayload::RepositoryAccessChangedNative(
                NativeRepositoryAccessEvent {
                    actor,
                    action: self.action.clone(),
                },
            ),
        })
    }
}

/// Materialized canonical access snapshot for one repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryAccessSnapshot {
    pub repository_id: RepositoryId,
    pub version: AggregateVersion,
    pub visibility: RepositoryVisibility,
    pub collaborators: BTreeMap<AccountNumber, CollaboratorGrant>,
    pub last_updated_by: PrincipalId,
}

impl RepositoryAccessSnapshot {
    #[must_use]
    pub fn collaborator_by_account(&self, account: AccountNumber) -> Option<&CollaboratorGrant> {
        self.collaborators.get(&account)
    }

    #[must_use]
    pub fn collaborator_by_principal(&self, principal: PrincipalId) -> Option<&CollaboratorGrant> {
        self.collaborators
            .values()
            .find(|grant| grant.principal == principal)
    }
}

/// Pure deterministic state transition for repository visibility and
/// collaborator access.
pub fn apply_event(
    previous: Option<&RepositoryAccessSnapshot>,
    event: &ForgeEvent,
) -> Result<RepositoryAccessSnapshot, RefusalCode> {
    let (
        AggregateId::RepositoryAccess(repository_id),
        ForgeEventPayload::RepositoryAccessChangedNative(ev),
    ) = (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    if repository_id.as_bytes() == &[0; 16] {
        return Err(RefusalCode::CanonicalFramingInvalid);
    }
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    let (mut visibility, mut collaborators) = match previous {
        None => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            (RepositoryVisibility::Private, BTreeMap::new())
        }
        Some(prev) => {
            if prev.repository_id != repository_id {
                return Err(RefusalCode::EvidenceInvalid);
            }
            if !prev.version.is_immediate_predecessor_of(event.version) {
                return Err(RefusalCode::EvidenceStale);
            }
            (prev.visibility, prev.collaborators.clone())
        }
    };
    match &ev.action {
        RepositoryAccessAction::SetVisibility { visibility: next } => {
            visibility = *next;
        }
        RepositoryAccessAction::GrantCollaborator {
            account,
            principal,
            permission,
        } => {
            if collaborators.iter().any(|(existing_account, grant)| {
                existing_account != account && grant.principal == *principal
            }) {
                return Err(RefusalCode::EvidenceInvalid);
            }
            if !collaborators.contains_key(account)
                && collaborators.len() >= MAX_COLLABORATORS_PER_REPOSITORY
            {
                return Err(RefusalCode::ResourceBudgetExceeded);
            }
            collaborators.insert(
                *account,
                CollaboratorGrant {
                    account: *account,
                    principal: *principal,
                    permission: *permission,
                    granted_by: ev.actor,
                },
            );
        }
        RepositoryAccessAction::RevokeCollaborator { account } => {
            if collaborators.remove(account).is_none() {
                return Err(RefusalCode::EvidenceStale);
            }
        }
    }
    Ok(RepositoryAccessSnapshot {
        repository_id,
        version: event.version,
        visibility,
        collaborators,
        last_updated_by: ev.actor,
    })
}

pub fn validate_event_shape(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::RepositoryAccess(_));
    let is_payload = matches!(
        event.payload,
        ForgeEventPayload::RepositoryAccessChangedNative(_)
    );
    if is_agg != is_payload {
        return Err(invalid_native("repository_access.aggregate"));
    }
    if let AggregateId::RepositoryAccess(repo_id) = event.aggregate
        && repo_id.as_bytes() == &[0; 16]
    {
        return Err(invalid_native("repository_access.repository_id"));
    }
    if let ForgeEventPayload::RepositoryAccessChangedNative(ev) = &event.payload {
        ev.validate()?;
        if event.version == AggregateVersion::FIRST
            && matches!(ev.action, RepositoryAccessAction::RevokeCollaborator { .. })
        {
            return Err(invalid_native("repository_access.initial_action"));
        }
    }
    Ok(())
}

/// Level of repository access required by one `fg` operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessRequirement {
    /// Read objects, refs, UI, source APIs, search, events, releases, or visibility.
    Read,
    /// Push refs or mutate repository forge entities (issues, PRs, releases, etc.).
    Write,
    /// Owner-only repository administration (visibility, collaborators, protection).
    Admin,
}

/// Deterministic canonical access decision shared across Git transport, HTTP
/// APIs, UI, search, discovery, events, SSH, and sponsored agent credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessDecision {
    /// Neither canonical ownership nor canonical access exists (legacy operator mode).
    Uncontrolled,
    /// Actor is the canonical repository owner.
    AllowOwner,
    /// Actor holds an active canonical collaborator grant satisfying the requirement.
    AllowCollaborator(CollaboratorPermission),
    /// Repository is canonically `Public` and the operation is read-only.
    AllowPublicRead,
    /// Repository is canonically `Private` and the caller is neither the owner
    /// nor an active collaborator. Must fail closed identically to an absent repo.
    DenyPrivate,
    /// Repository is canonically `Public`, the operation requires `Write` or
    /// `Admin`, and no actor authenticated (challenge with 401).
    DenyUnauthenticated,
    /// Caller is allowed to observe repository existence (e.g. `Read` collaborator
    /// or authenticated non-collaborator on a `Public` repository) but lacks the
    /// required write or admin authority (refuse with 403).
    DenyInsufficientPermission,
}

impl AccessDecision {
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(
            self,
            Self::Uncontrolled
                | Self::AllowOwner
                | Self::AllowCollaborator(_)
                | Self::AllowPublicRead
        )
    }

    /// True when the caller is allowed to learn that this repository exists.
    #[must_use]
    pub const fn may_disclose_existence(self) -> bool {
        !matches!(self, Self::DenyPrivate)
    }
}

/// Effective canonical visibility for a repository, or `None` when the
/// repository is uncontrolled (no ownership and no access stream).
///
/// Any owned repository without an explicit `RepositoryAccess` stream fails
/// closed as [`RepositoryVisibility::Private`].
#[must_use]
pub const fn effective_visibility(
    ownership: Option<&RepositoryOwnershipSnapshot>,
    access: Option<&RepositoryAccessSnapshot>,
) -> Option<RepositoryVisibility> {
    match (ownership, access) {
        (None, None) => None,
        (_, Some(acc)) => Some(acc.visibility),
        (Some(_), None) => Some(RepositoryVisibility::Private),
    }
}

/// Evaluate canonical repository authorization before disclosing any bytes,
/// names, counts, search snippets, events, outcomes, or existence.
#[must_use]
pub fn evaluate_repository_access(
    ownership: Option<&RepositoryOwnershipSnapshot>,
    access: Option<&RepositoryAccessSnapshot>,
    actor: Option<PrincipalId>,
    requirement: AccessRequirement,
) -> AccessDecision {
    let Some(visibility) = effective_visibility(ownership, access) else {
        return AccessDecision::Uncontrolled;
    };
    if let (Some(own), Some(principal)) = (ownership, actor)
        && own.owner_principal == principal
    {
        return AccessDecision::AllowOwner;
    }
    if let (Some(acc), Some(principal)) = (access, actor)
        && let Some(grant) = acc.collaborator_by_principal(principal)
    {
        return if grant.permission.satisfies(requirement) {
            AccessDecision::AllowCollaborator(grant.permission)
        } else {
            AccessDecision::DenyInsufficientPermission
        };
    }
    match visibility {
        RepositoryVisibility::Private => AccessDecision::DenyPrivate,
        RepositoryVisibility::Public => match requirement {
            AccessRequirement::Read => AccessDecision::AllowPublicRead,
            AccessRequirement::Write | AccessRequirement::Admin => {
                if actor.is_none() {
                    AccessDecision::DenyUnauthenticated
                } else {
                    AccessDecision::DenyInsufficientPermission
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_codec::DecodeLimits;
    use fgit_codec::wire::{decode_body, encode_body};

    fn sample_ownership(repo: RepositoryId, owner: PrincipalId) -> RepositoryOwnershipSnapshot {
        RepositoryOwnershipSnapshot {
            repository_id: repo,
            version: AggregateVersion::FIRST,
            owner_account: AccountNumber::FIRST,
            owner_principal: owner,
            route: "/alice/repo.git".into(),
            assigned_by: owner,
        }
    }

    #[test]
    fn visibility_and_collaborator_lifecycle_round_trips_and_enforces_invariants() {
        let repo = RepositoryId::from_bytes([0x55; 16]);
        let owner = PrincipalId::from_bytes([1; 16]);
        let bob_principal = PrincipalId::from_bytes([2; 16]);
        let bob_account = AccountNumber::try_new(2).unwrap();
        let carol_principal = PrincipalId::from_bytes([3; 16]);
        let carol_account = AccountNumber::try_new(3).unwrap();

        // Revoking on a brand-new stream is refused before encoding.
        assert_eq!(
            RepositoryAccessCommand {
                repository_id: repo,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryAccessAction::RevokeCollaborator {
                    account: bob_account,
                },
            }
            .proposed_event(owner),
            Err(RefusalCode::EvidenceStale)
        );

        // First event granting a collaborator leaves visibility fail-closed Private.
        let e1 = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::NewStream,
            action: RepositoryAccessAction::GrantCollaborator {
                account: bob_account,
                principal: bob_principal,
                permission: CollaboratorPermission::Read,
            },
        }
        .proposed_event(owner)
        .unwrap();
        let decoded1: ForgeEvent =
            decode_body(&encode_body(&e1).unwrap(), DecodeLimits::DEFAULT).unwrap();
        assert_eq!(e1, decoded1);
        let s1 = apply_event(None, &decoded1).unwrap();
        assert_eq!(s1.visibility, RepositoryVisibility::Private);
        assert_eq!(
            s1.collaborator_by_account(bob_account).unwrap().permission,
            CollaboratorPermission::Read
        );

        // Second event upgrades Bob to Write.
        let e2 = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(s1.version),
            action: RepositoryAccessAction::GrantCollaborator {
                account: bob_account,
                principal: bob_principal,
                permission: CollaboratorPermission::Write,
            },
        }
        .proposed_event(owner)
        .unwrap();
        let s2 = apply_event(Some(&s1), &e2).unwrap();
        assert_eq!(
            s2.collaborator_by_principal(bob_principal)
                .unwrap()
                .permission,
            CollaboratorPermission::Write
        );

        // Binding Bob's principal under another account number is refused.
        let duplicate_principal = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(s2.version),
            action: RepositoryAccessAction::GrantCollaborator {
                account: carol_account,
                principal: bob_principal,
                permission: CollaboratorPermission::Read,
            },
        }
        .proposed_event(owner)
        .unwrap();
        assert_eq!(
            apply_event(Some(&s2), &duplicate_principal),
            Err(RefusalCode::EvidenceInvalid)
        );

        // Third event flips visibility to Public.
        let e3 = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(s2.version),
            action: RepositoryAccessAction::SetVisibility {
                visibility: RepositoryVisibility::Public,
            },
        }
        .proposed_event(owner)
        .unwrap();
        let decoded3: ForgeEvent =
            decode_body(&encode_body(&e3).unwrap(), DecodeLimits::DEFAULT).unwrap();
        assert_eq!(e3, decoded3);
        let s3 = apply_event(Some(&s2), &decoded3).unwrap();
        assert_eq!(s3.visibility, RepositoryVisibility::Public);

        // Fourth event revokes Bob; a stale replay or second revoke is refused.
        let e4 = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(s3.version),
            action: RepositoryAccessAction::RevokeCollaborator {
                account: bob_account,
            },
        }
        .proposed_event(owner)
        .unwrap();
        let decoded4: ForgeEvent =
            decode_body(&encode_body(&e4).unwrap(), DecodeLimits::DEFAULT).unwrap();
        assert_eq!(e4, decoded4);
        let s4 = apply_event(Some(&s3), &decoded4).unwrap();
        assert!(s4.collaborators.is_empty());
        assert_eq!(apply_event(Some(&s4), &e4), Err(RefusalCode::EvidenceStale));

        let e5_dup_revoke = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(s4.version),
            action: RepositoryAccessAction::RevokeCollaborator {
                account: bob_account,
            },
        }
        .proposed_event(owner)
        .unwrap();
        assert_eq!(
            apply_event(Some(&s4), &e5_dup_revoke),
            Err(RefusalCode::EvidenceStale)
        );

        // Fifth event grants Carol and flips back to Private.
        let e5 = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(s4.version),
            action: RepositoryAccessAction::GrantCollaborator {
                account: carol_account,
                principal: carol_principal,
                permission: CollaboratorPermission::Read,
            },
        }
        .proposed_event(owner)
        .unwrap();
        let s5 = apply_event(Some(&s4), &e5).unwrap();
        let e6 = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(s5.version),
            action: RepositoryAccessAction::SetVisibility {
                visibility: RepositoryVisibility::Private,
            },
        }
        .proposed_event(owner)
        .unwrap();
        let s6 = apply_event(Some(&s5), &e6).unwrap();
        assert_eq!(s6.visibility, RepositoryVisibility::Private);
        assert_eq!(s6.collaborators.len(), 1);
    }

    #[test]
    fn evaluate_repository_access_pairs_every_refusal_with_its_permitted_twin() {
        let repo = RepositoryId::from_bytes([0x77; 16]);
        let owner = PrincipalId::from_bytes([1; 16]);
        let reader = PrincipalId::from_bytes([2; 16]);
        let writer = PrincipalId::from_bytes([3; 16]);
        let stranger = PrincipalId::from_bytes([4; 16]);
        let own = sample_ownership(repo, owner);

        // Uncontrolled legacy repository allows fallback to legacy credential checks.
        assert_eq!(
            evaluate_repository_access(None, None, None, AccessRequirement::Read),
            AccessDecision::Uncontrolled
        );

        // Owned repository with no RepositoryAccess stream fails closed as Private:
        // stranger/anonymous denied, owner permitted.
        assert_eq!(
            effective_visibility(Some(&own), None),
            Some(RepositoryVisibility::Private)
        );
        assert_eq!(
            evaluate_repository_access(Some(&own), None, None, AccessRequirement::Read),
            AccessDecision::DenyPrivate
        );
        assert_eq!(
            evaluate_repository_access(Some(&own), None, Some(stranger), AccessRequirement::Read),
            AccessDecision::DenyPrivate
        );
        assert_eq!(
            evaluate_repository_access(Some(&own), None, Some(owner), AccessRequirement::Admin),
            AccessDecision::AllowOwner
        );

        // Explicit Private repository with Read and Write collaborators.
        let mut collaborators = BTreeMap::new();
        collaborators.insert(
            AccountNumber::try_new(2).unwrap(),
            CollaboratorGrant {
                account: AccountNumber::try_new(2).unwrap(),
                principal: reader,
                permission: CollaboratorPermission::Read,
                granted_by: owner,
            },
        );
        collaborators.insert(
            AccountNumber::try_new(3).unwrap(),
            CollaboratorGrant {
                account: AccountNumber::try_new(3).unwrap(),
                principal: writer,
                permission: CollaboratorPermission::Write,
                granted_by: owner,
            },
        );
        let private_access = RepositoryAccessSnapshot {
            repository_id: repo,
            version: AggregateVersion::FIRST,
            visibility: RepositoryVisibility::Private,
            collaborators: collaborators.clone(),
            last_updated_by: owner,
        };

        // Private: anonymous & stranger denied existence on Read/Write/Admin.
        for req in [
            AccessRequirement::Read,
            AccessRequirement::Write,
            AccessRequirement::Admin,
        ] {
            let anon = evaluate_repository_access(Some(&own), Some(&private_access), None, req);
            let out =
                evaluate_repository_access(Some(&own), Some(&private_access), Some(stranger), req);
            assert_eq!(anon, AccessDecision::DenyPrivate);
            assert_eq!(out, AccessDecision::DenyPrivate);
            assert!(!anon.may_disclose_existence());
            // Paired owner twin is permitted on the exact same requirement.
            assert_eq!(
                evaluate_repository_access(Some(&own), Some(&private_access), Some(owner), req),
                AccessDecision::AllowOwner
            );
        }

        // Read collaborator: Read permitted, Write/Admin refused (403, not 404/absent).
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&private_access),
                Some(reader),
                AccessRequirement::Read,
            ),
            AccessDecision::AllowCollaborator(CollaboratorPermission::Read)
        );
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&private_access),
                Some(reader),
                AccessRequirement::Write,
            ),
            AccessDecision::DenyInsufficientPermission
        );
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&private_access),
                Some(reader),
                AccessRequirement::Admin,
            ),
            AccessDecision::DenyInsufficientPermission
        );

        // Write collaborator: Read/Write permitted, Admin refused.
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&private_access),
                Some(writer),
                AccessRequirement::Write,
            ),
            AccessDecision::AllowCollaborator(CollaboratorPermission::Write)
        );
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&private_access),
                Some(writer),
                AccessRequirement::Admin,
            ),
            AccessDecision::DenyInsufficientPermission
        );

        // Public repository paired twin: anonymous and stranger READ permitted,
        // anonymous WRITE challenges (DenyUnauthenticated), stranger WRITE refused (403),
        // owner and write collaborator permitted.
        let public_access = RepositoryAccessSnapshot {
            visibility: RepositoryVisibility::Public,
            collaborators,
            ..private_access
        };
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&public_access),
                None,
                AccessRequirement::Read,
            ),
            AccessDecision::AllowPublicRead
        );
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&public_access),
                Some(stranger),
                AccessRequirement::Read,
            ),
            AccessDecision::AllowPublicRead
        );
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&public_access),
                None,
                AccessRequirement::Write,
            ),
            AccessDecision::DenyUnauthenticated
        );
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&public_access),
                Some(stranger),
                AccessRequirement::Write,
            ),
            AccessDecision::DenyInsufficientPermission
        );
        assert_eq!(
            evaluate_repository_access(
                Some(&own),
                Some(&public_access),
                Some(writer),
                AccessRequirement::Write,
            ),
            AccessDecision::AllowCollaborator(CollaboratorPermission::Write)
        );
    }

    #[test]
    fn collaborator_cap_refuses_overflow_while_allowing_in_place_permission_update() {
        let repo = RepositoryId::from_bytes([0x88; 16]);
        let owner = PrincipalId::from_bytes([1; 16]);
        let mut snap: Option<RepositoryAccessSnapshot> = None;
        for idx in 1..=MAX_COLLABORATORS_PER_REPOSITORY {
            let mut principal_bytes = [0_u8; 16];
            principal_bytes[0..8].copy_from_slice(&(idx as u64 + 10).to_be_bytes());
            let event = RepositoryAccessCommand {
                repository_id: repo,
                expected_version: match &snap {
                    None => ExpectedVersion::NewStream,
                    Some(prev) => ExpectedVersion::Exactly(prev.version),
                },
                action: RepositoryAccessAction::GrantCollaborator {
                    account: AccountNumber::try_new(idx as u64 + 10).unwrap(),
                    principal: PrincipalId::from_bytes(principal_bytes),
                    permission: CollaboratorPermission::Read,
                },
            }
            .proposed_event(owner)
            .unwrap();
            snap = Some(apply_event(snap.as_ref(), &event).unwrap());
        }
        let full = snap.unwrap();
        assert_eq!(full.collaborators.len(), MAX_COLLABORATORS_PER_REPOSITORY);

        // Adding a 257th collaborator is refused.
        let overflow = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(full.version),
            action: RepositoryAccessAction::GrantCollaborator {
                account: AccountNumber::try_new(9999).unwrap(),
                principal: PrincipalId::from_bytes([0xEE; 16]),
                permission: CollaboratorPermission::Read,
            },
        }
        .proposed_event(owner)
        .unwrap();
        assert_eq!(
            apply_event(Some(&full), &overflow),
            Err(RefusalCode::ResourceBudgetExceeded)
        );

        // Updating an existing collaborator in-place still succeeds at capacity.
        let mut existing_bytes = [0_u8; 16];
        existing_bytes[0..8].copy_from_slice(&11_u64.to_be_bytes());
        let update_existing = RepositoryAccessCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(full.version),
            action: RepositoryAccessAction::GrantCollaborator {
                account: AccountNumber::try_new(11).unwrap(),
                principal: PrincipalId::from_bytes(existing_bytes),
                permission: CollaboratorPermission::Write,
            },
        }
        .proposed_event(owner)
        .unwrap();
        let updated = apply_event(Some(&full), &update_existing).unwrap();
        assert_eq!(
            updated
                .collaborator_by_account(AccountNumber::try_new(11).unwrap())
                .unwrap()
                .permission,
            CollaboratorPermission::Write
        );
    }
}
