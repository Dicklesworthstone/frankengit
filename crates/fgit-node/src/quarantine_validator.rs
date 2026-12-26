//! Production validation from a receive quarantine into immutable object fabric.
//!
//! A [`ProductionQuarantineValidator`] does not treat the local object fabric
//! as authority.  Its only external delta bases are members of an
//! [`AuthoritySelectedClosure`], which was reconstructed from one authenticated
//! authority basis.  Newly verified objects are staged first, then returned as
//! the exact closure witness for admission; staging itself never publishes a
//! ref.

#[cfg(unix)]
mod lfs;
mod received_pack_restore;
pub use received_pack_restore::Restoration;
mod reused_targets;
mod typed_closure;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

#[cfg(test)]
use fgit_admission::validate_receive_at_basis;
use fgit_admission::{
    AdmissionError, BasisBoundValidatedReceive, CommandScopedValidation, PermittedObjectClosure,
    QuarantineValidator, ReceiveValidationAuthority, ValidatedClosure,
    permitted_object_closure_root, validate_receive_with_shallows_at_basis,
};
use fgit_chronicle::PublicationBasis;
use fgit_git_object::{AcceptanceProfile, ObjectType, ParseLimits, ParsedObject};
use fgit_object_fabric::fabric::{StoreRefusal, VerifiedObject as FabricObject};
use fgit_object_fabric::local::{
    BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES, BATCH_SEGMENT_MAX_PAYLOAD_BYTES,
    BATCH_SEGMENT_MAX_RECORDS,
};
use fgit_pack::{
    CachedResolver, Deadline, ExternalBaseLookup, ObjectId, PackError, PackLimits, ParsedDeltaBase,
    QuarantinedPack, ResolutionBudget, verify_native_object_structure,
};
#[cfg(test)]
use fgit_types::GitHashAlgorithm;
use fgit_types::{GitOid, RefusalCode};
use fgit_wire::AnyGitOid;
use fgit_wire::receive::{
    QuarantineReceipt, ReceiveError, ReceiveQuarantineHandoff, ReceiveRequest,
};

use crate::pack_spool::ObjectSpool;
use crate::receive_blob_ceiling::ReceiveBlobCeiling;
use crate::receive_staging::{ReceiveStaging, SEGMENT_BATCH_MIN_OBJECTS};
use crate::{
    AuthoritySelectedClosure, MaterializedAdmission, NodeReceiveTransportRefusal, NodeRefusal,
    OneNode,
};

/// Preserves the receive core's single refusal vocabulary when an asynchronous
/// node transport reports a failed handoff.
///
/// The conversion contains the complete [`ReceiveError`] rather than selecting
/// a lossy node-local category.  Consequently new receive refusal arms remain
/// exact until the transport chooses to expose a distinct additional surface.
impl From<ReceiveError> for NodeReceiveTransportRefusal {
    fn from(error: ReceiveError) -> Self {
        Self::Admission(Box::new(AdmissionError::from(error)))
    }
}

/// Synchronous production handoff from structural pack quarantine to one
/// validated receive.
///
/// This object owns only the deterministic verification half of receive-pack.
/// It runs while the quarantine and its transport deadline are still live,
/// stores no raw pack bytes, and retains the private `ValidatedReceive` proof
/// for the node's asynchronous durable-admission surface to consume later.
#[derive(Debug)]
pub struct ProductionReceiveQuarantineHandoff<'node> {
    validator: ProductionQuarantineValidator<'node>,
    validation_basis: PublicationBasis,
    validated: Option<BasisBoundValidatedReceive>,
}

impl<'node> ProductionReceiveQuarantineHandoff<'node> {
    /// Binds this one handoff to the validator reconstructed from one
    /// authenticated materialization.
    #[must_use]
    pub(crate) const fn new(
        validator: ProductionQuarantineValidator<'node>,
        validation_basis: PublicationBasis,
    ) -> Self {
        Self {
            validator,
            validation_basis,
            validated: None,
        }
    }

    /// The proof of an earlier handoff for the same quarantined request, moved
    /// to this handoff's basis if this validator would read the same authority.
    pub(crate) fn rebind(
        &self,
        earlier: BasisBoundValidatedReceive,
    ) -> Option<BasisBoundValidatedReceive> {
        earlier.rebound_at(&self.validation_basis, &self.validator)
    }

    /// Transfers the one validated proof to the asynchronous durable-admission
    /// phase after the synchronous handoff completed.
    ///
    /// A successful implementation of [`ReceiveQuarantineHandoff`] must have
    /// retained this proof.  Preserve a typed core refusal instead of exposing
    /// an unchecked optional value at the sync-to-async boundary.
    pub(crate) fn into_validated_receive(self) -> Result<BasisBoundValidatedReceive, ReceiveError> {
        self.validated.ok_or(ReceiveError::HandoffProofMissing)
    }

    fn validate(
        &mut self,
        request: &ReceiveRequest,
        pack: Option<&QuarantinedPack>,
        receipt: &QuarantineReceipt,
        client_shallows: &[AnyGitOid],
        deadline: &mut impl Deadline,
    ) -> Result<(), ReceiveError> {
        if self.validated.is_some() {
            return Err(ReceiveError::TerminalState {
                state: fgit_wire::receive::ReceivePhase::Complete,
            });
        }
        let validated = validate_receive_with_shallows_at_basis(
            request,
            pack,
            receipt,
            client_shallows,
            &self.validation_basis,
            &self.validator,
            deadline,
        )
        .map_err(|code| self.validator.receive_refusal(code))?;
        self.validated = Some(validated);
        Ok(())
    }
}

impl ProductionQuarantineValidator<'_> {
    /// The receive refusal for `code`. An object above a size bound is told
    /// as that bound, exactly as the framing scan tells a declared size, so
    /// the pusher learns the limit and the flag that raises it; every other
    /// code is unchanged (frankengit-8llu).
    fn receive_refusal(&self, code: RefusalCode) -> ReceiveError {
        match (code, self.oversized.get()) {
            (RefusalCode::ResourceBudgetExceeded, Some(object)) => {
                ReceiveError::Pack(PackError::ObjectSizeLimit {
                    actual: object.actual,
                    limit: object.limit,
                })
            }
            _ => ReceiveError::AuthoritativeRefusal(code),
        }
    }

    /// Records that an object of `actual` bytes exceeded `limit` and returns
    /// the resource refusal it is.
    fn oversized(&self, actual: usize, limit: usize) -> RefusalCode {
        // The first bound met is the one validation stopped at.
        let _first = self.oversized.set(OversizedObject { actual, limit });
        RefusalCode::ResourceBudgetExceeded
    }

    /// [`map_pack_error`] for this validator's own resolution: an object or
    /// delta result above the per-object bound is recorded for the pusher.
    fn pack_refusal(&self, error: PackError) -> RefusalCode {
        match error {
            PackError::ObjectSizeLimit { actual, limit } => self.oversized(actual, limit),
            PackError::DeltaResultSizeLimit { declared, limit } => self.oversized(declared, limit),
            other => map_pack_error(other),
        }
    }

    /// The largest `object_type` body this validator admits under the
    /// receive blob ceiling, or `None` without one.
    fn ceiling_bound(&self, object_type: ObjectType) -> Option<usize> {
        self.blob_ceiling.map(|ceiling| {
            if object_type == ObjectType::Blob {
                ceiling.blob
            } else {
                ceiling.metadata
            }
        })
    }

    /// Refuses a body above its type's bound under the receive blob ceiling.
    fn check_ceiling(&self, object_type: ObjectType, length: usize) -> Result<(), RefusalCode> {
        match self.ceiling_bound(object_type) {
            Some(limit) if length > limit => Err(self.oversized(length, limit)),
            _ => Ok(()),
        }
    }

    /// The placement bound for one verified object: blobs up to the receive
    /// blob ceiling, everything else at the node's buffered object ceiling.
    fn placement_limit(&self, object_type: ObjectType) -> u64 {
        match (self.blob_ceiling, object_type) {
            (Some(ceiling), ObjectType::Blob) => self
                .node
                .max_object_bytes
                .max(u64::try_from(ceiling.blob).unwrap_or(u64::MAX)),
            _ => self.node.max_object_bytes,
        }
    }
}

impl ReceiveQuarantineHandoff for ProductionReceiveQuarantineHandoff<'_> {
    fn handoff(
        &mut self,
        request: &ReceiveRequest,
        pack: Option<&QuarantinedPack>,
        receipt: &QuarantineReceipt,
    ) -> Result<(), ReceiveError> {
        // This legacy structural method has no cancellation owner. The raw
        // receive path uses handoff_with_deadline below; direct deterministic
        // verification remains bounded by the validator's resource limits.
        let mut continuing = || true;
        self.validate(request, pack, receipt, &[], &mut continuing)
    }

    fn handoff_with_deadline(
        &mut self,
        request: &ReceiveRequest,
        pack: Option<&QuarantinedPack>,
        receipt: &QuarantineReceipt,
        deadline: &mut dyn Deadline,
    ) -> Result<(), ReceiveError> {
        let mut forwarded = ForwardedDeadline { deadline };
        self.validate(request, pack, receipt, &[], &mut forwarded)
    }

    fn handoff_with_deadline_and_shallows(
        &mut self,
        request: &ReceiveRequest,
        pack: Option<&QuarantinedPack>,
        receipt: &QuarantineReceipt,
        client_shallows: &[AnyGitOid],
        deadline: &mut dyn Deadline,
    ) -> Result<(), ReceiveError> {
        let mut forwarded = ForwardedDeadline { deadline };
        self.validate(request, pack, receipt, client_shallows, &mut forwarded)
    }
}

/// Sized adapter for the generic admission and pack APIs while preserving the
/// transport-owned dynamic deadline identity.
struct ForwardedDeadline<'deadline> {
    deadline: &'deadline mut dyn Deadline,
}

impl Deadline for ForwardedDeadline<'_> {
    fn checkpoint(&mut self) -> bool {
        self.deadline.checkpoint()
    }
}

/// Pack/object-fabric validator bound to an authenticated object closure.
///
/// The caller obtains `selected_closure` from
/// [`crate::MaterializedAdmission::selected_closure`], rather than constructing
/// a mutable local reachability hint.  This prevents a thin delta from using a
/// merely-present (and potentially unauthorized) fabric object as its base.
#[derive(Debug)]
pub struct ProductionQuarantineValidator<'node> {
    node: &'node OneNode,
    selected_closure: AuthoritySelectedClosure,
    // Only canonical visible refs authorize any reused original dependency.
    visible_roots: BTreeSet<GitOid>,
    pack_limits: PackLimits,
    parse_limits: ParseLimits,
    /// Commitment to `selected_closure` and `visible_roots`; `None` only for
    /// the unit-fixture constructor, which is not bound to a basis.
    authority: Option<ReceiveValidationAuthority>,
    // Only the reviewed-candidate owner opts into immutable blob-edge reuse.
    // Ordinary receive and complete-prerequisite validation remain full-body.
    reuse_admitted_blobs: bool,
    /// A receive's holder for staged, unpublished objects (frankengit-tz5z).
    /// `None` links each verified object during validation.
    staging: Option<&'node ReceiveStaging>,
    /// Bytes kept in memory before spilling to the object spool.
    resident: ResidentBudgets,
    /// Only optional cold custody replaces old resolver results in memory.
    /// Receive validation retains its original first-results/spill policy.
    recent_resolver_results: bool,
    /// The operator's receive blob ceiling, applied only by receive
    /// transports (frankengit-8llu). `None` keeps every type at the pack,
    /// parse and buffered placement bounds.
    blob_ceiling: Option<ReceiveBlobCeiling>,
    /// The first object-size bound that refused this validation, so the
    /// handoff can tell the pusher which limit it met (frankengit-8llu).
    oversized: OnceLock<OversizedObject>,
}

/// An object larger than the bound that refused it.
#[derive(Clone, Copy, Debug)]
struct OversizedObject {
    actual: usize,
    limit: usize,
}

/// The visible ref roots of one materialized basis: every canonical ref the
/// basis's hidden-ref policy does not hide, including the all-hidden case.
fn visible_roots(materialized: &MaterializedAdmission) -> BTreeSet<GitOid> {
    materialized
        .snapshot()
        .refs
        .iter()
        .filter(|(name, _)| !materialized.snapshot().hidden_refs.hides(name.as_bytes()))
        .map(|(_, id)| *id)
        .collect()
}

/// The receive-validation authority of one materialized basis. The validator
/// factory and the admission projection both use this, so a basis prepared
/// for publication commits to exactly what a validator built from it would.
pub fn receive_validation_authority(
    materialized: &MaterializedAdmission,
) -> ReceiveValidationAuthority {
    ReceiveValidationAuthority::new(
        materialized.basis(),
        &materialized.selected_closure().root(),
        &visible_roots(materialized),
    )
}

/// One native object verified from the transaction-local pack before the
/// reachability walk decides whether it belongs in the admitted closure.
#[derive(Debug)]
struct VerifiedObject {
    screened: fgit_crypto::ScreenedGitOid,
    object_type: ObjectType,
    body: ObjectBody,
    /// Commit, tree and tag structure. A blob's parse is a second copy of its
    /// bytes that nothing reads, so it is not retained (frankengit-88fk).
    parsed: Option<ParsedObject>,
}

/// A verified object's bytes. Commits, trees and tags stay in memory for the
/// closure walk. Blobs stay in memory until [`VERIFIED_RESIDENT_BLOB_BYTES`],
/// then wait on disk in the receive's object spool until they are staged, so
/// a receive's memory no longer grows with its expanded content: a push of
/// 5.4 GB of content held every body in memory (frankengit-88fk).
#[derive(Debug)]
enum ObjectBody {
    Resident(Vec<u8>),
    Spooled(fgit_pack::SpillHandle),
}

/// Verified blob bytes one receive keeps in memory before spooling the rest.
const VERIFIED_RESIDENT_BLOB_BYTES: usize = 64 * 1024 * 1024;
/// Delta-resolver cache bytes one resolution pass keeps in memory; later
/// entries are spilled with every charge unchanged (frankengit-88fk).
const RESOLVER_RESIDENT_BYTES: usize = 64 * 1024 * 1024;

/// What one receive keeps in memory before it spills (frankengit-88fk).
#[derive(Clone, Copy, Debug)]
struct ResidentBudgets {
    verified_blobs: usize,
    resolver: usize,
}

impl ResidentBudgets {
    const DEFAULT: Self = Self {
        verified_blobs: VERIFIED_RESIDENT_BLOB_BYTES,
        resolver: RESOLVER_RESIDENT_BYTES,
    };
}

type VerifiedPackObjects = (
    BTreeMap<GitOid, VerifiedObject>,
    BTreeMap<u64, GitOid>,
    ObjectSpool,
);
type ResolvedPackEntries<T> = (BTreeMap<GitOid, T>, BTreeMap<u64, GitOid>);

#[cfg(test)]
impl<'node> ProductionQuarantineValidator<'node> {
    /// Unit-fixture constructor with explicit object-level source permission.
    /// Production MUST use the authenticated materialization factory below,
    /// which derives visible roots from real refs even when that set is empty.
    /// Visibility tests narrow these synthetic roots explicitly.
    #[must_use]
    pub(crate) fn new(
        node: &'node OneNode,
        selected_closure: AuthoritySelectedClosure,
        pack_limits: PackLimits,
        parse_limits: ParseLimits,
    ) -> Self {
        Self {
            node,
            visible_roots: selected_closure.closure().objects().clone(),
            selected_closure,
            pack_limits,
            parse_limits,
            authority: None,
            reuse_admitted_blobs: false,
            staging: None,
            resident: ResidentBudgets::DEFAULT,
            recent_resolver_results: false,
            blob_ceiling: None,
            oversized: OnceLock::new(),
        }
    }

    /// Spill thresholds for tests that must exercise the spool paths.
    #[must_use]
    pub(crate) const fn with_resident_budgets(
        mut self,
        verified_blobs: usize,
        resolver: usize,
    ) -> Self {
        self.resident = ResidentBudgets {
            verified_blobs,
            resolver,
        };
        self
    }
}

impl<'node> ProductionQuarantineValidator<'node> {
    /// Stages this validator's verified objects into `staging`, synced but
    /// not linked, instead of placing them; the receive publishes them only
    /// when it commits (frankengit-tz5z). An object `staging` already holds
    /// (from a waiting pre-stage) is not staged again.
    #[must_use]
    pub(crate) fn with_receive_staging<'staging>(
        self,
        staging: &'staging ReceiveStaging,
    ) -> ProductionQuarantineValidator<'staging>
    where
        'node: 'staging,
    {
        ProductionQuarantineValidator {
            node: self.node,
            selected_closure: self.selected_closure,
            visible_roots: self.visible_roots,
            pack_limits: self.pack_limits,
            parse_limits: self.parse_limits,
            authority: self.authority,
            reuse_admitted_blobs: self.reuse_admitted_blobs,
            staging: Some(staging),
            resident: self.resident,
            recent_resolver_results: self.recent_resolver_results,
            blob_ceiling: self.blob_ceiling,
            oversized: self.oversized,
        }
    }

    /// Applies this node's receive blob ceiling, when the operator selected
    /// one (frankengit-8llu). Receive transports call this; imports and
    /// workspace publication keep their own envelopes. Blobs remain bounded by
    /// this validator's pack limits too, which the node widened to the
    /// ceiling for its receive envelope.
    #[must_use]
    pub(crate) fn with_receive_blob_ceiling(mut self) -> Self {
        self.blob_ceiling = self.node.receive_blob_ceiling();
        self
    }
}

impl ProductionQuarantineValidator<'_> {
    /// Cold restoration may traverse a long history after its small resolver
    /// cache fills. Replacing old resident results avoids repeated delta-chain
    /// reconstruction without changing the shared work or expansion envelope.
    /// Canonical EOF checks and current upload authorization remain mandatory.
    pub(crate) const fn for_received_pack_restoration(mut self) -> Self {
        self.recent_resolver_results = true;
        self
    }

    /// Reuse already-admitted blob commitments only after the current visible
    /// graph proves their typed native edges. This is not a payload scrub and
    /// does not bypass body verification for uploaded bytes or external deltas.
    /// Kept crate-private: untrusted commands cannot select this policy.
    pub(crate) const fn for_reviewed_candidate(mut self) -> Self {
        self.reuse_admitted_blobs = true;
        self
    }

    fn empty_closure() -> Result<ValidatedClosure, RefusalCode> {
        let objects = BTreeSet::new();
        Ok(ValidatedClosure {
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::new(
                objects.clone(),
            ))?,
            objects,
        })
    }

    /// Loads an authority-selected external base when one is actually named by
    /// the selected closure.
    ///
    /// A `REF_DELTA` name is not, by itself, evidence that its base is external:
    /// a later bounded pack-local identity pass may prove that the same name
    /// belongs to an uploaded entry.  Returning `None` for an unselected name
    /// lets that pass establish the pack-local edge without consulting merely
    /// present fabric state.  A name that remains unresolved after the bounded
    /// pass is refused as a thin base.
    fn load_selected_external_base(
        &self,
        id: ObjectId,
        remaining_bytes: usize,
        deadline: &mut impl Deadline,
    ) -> Result<Option<ExternalBase>, RefusalCode> {
        checkpoint(deadline)?;
        if !self.selected_closure.closure().objects().contains(&id) {
            return Ok(None);
        }

        let read = if self.blob_ceiling.is_some() {
            // A thin pack may name an existing blob above the buffered ceiling
            // as its base (frankengit-8llu). The kind's own bound is checked
            // below, before any copy.
            self.node
                .read_git_object_within(id, self.placement_limit(ObjectType::Blob))
        } else {
            self.node.read_git_object(id)
        };
        checkpoint(deadline)?;
        let verified = read.map_err(|error| match error {
            NodeRefusal::Fabric(failure)
                if matches!(
                    failure.as_ref(),
                    fgit_object_fabric::fabric::StoreRefusal::ObjectAbsent
                ) =>
            {
                // The authenticated basis selected this object, so a missing
                // placement is evidence loss, not permission to fall back to
                // another local source.
                RefusalCode::EvidenceMissing
            }
            _ => RefusalCode::EvidenceInvalid,
        })?;
        // The fabric owns its bounded read allocation. Refuse before making
        // an additional quarantine copy or accumulating another base body.
        let length = verified.payload().len();
        if length > remaining_bytes {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        if length > self.pack_limits.max_object_bytes {
            return Err(self.oversized(length, self.pack_limits.max_object_bytes));
        }
        if self.blob_ceiling.is_none() && length > self.parse_limits.max_object_bytes {
            return Err(self.oversized(length, self.parse_limits.max_object_bytes));
        }
        let object_type = match verified.envelope().object_kind() {
            fgit_object_fabric::ObjectKind::Commit => ObjectType::Commit,
            fgit_object_fabric::ObjectKind::Tree => ObjectType::Tree,
            fgit_object_fabric::ObjectKind::Blob => ObjectType::Blob,
            fgit_object_fabric::ObjectKind::Tag => ObjectType::Tag,
            fgit_object_fabric::ObjectKind::Internal => return Err(RefusalCode::EvidenceInvalid),
        };
        self.check_ceiling(object_type, length)?;
        let body = copy_bytes(verified.payload(), deadline)?;
        // Under the ceiling a blob base may exceed the parse bound, which
        // only sizes structured commit, tree and tag bodies.
        let blob_parse_limits;
        let parse_limits = match (self.blob_ceiling, object_type) {
            (Some(ceiling), ObjectType::Blob) => {
                blob_parse_limits = ParseLimits {
                    max_object_bytes: self.parse_limits.max_object_bytes.max(ceiling.blob),
                    ..self.parse_limits.clone()
                };
                &blob_parse_limits
            }
            _ => &self.parse_limits,
        };
        verify_native_object_structure(
            self.node.object_format,
            object_type,
            &body,
            &id,
            AcceptanceProfile::GitCompatibleImport,
            parse_limits,
        )
        .map_err(map_pack_error)?;
        Ok(Some(ExternalBase { object_type, body }))
    }

    fn external_bases(
        &self,
        pack: &QuarantinedPack,
        deadline: &mut impl Deadline,
    ) -> Result<ExternalBases, RefusalCode> {
        self.external_bases_with_initial_bytes(pack, 0, None, deadline)
    }

    fn external_bases_with_initial_bytes(
        &self,
        pack: &QuarantinedPack,
        initial_bytes: usize,
        permitted: Option<&BTreeSet<GitOid>>,
        deadline: &mut impl Deadline,
    ) -> Result<ExternalBases, RefusalCode> {
        let mut bases = BTreeMap::new();
        let mut read_bytes = initial_bytes;
        let limit = self.external_read_limit();
        if read_bytes > limit {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        for entry in pack.entries() {
            checkpoint(deadline)?;
            let Some(ParsedDeltaBase::Ref { base, .. }) = &entry.delta_base else {
                continue;
            };
            if permitted.is_some_and(|scope| !scope.contains(base)) {
                continue;
            }
            if bases.contains_key(base) {
                continue;
            }
            let remaining = limit
                .checked_sub(read_bytes)
                .ok_or(RefusalCode::ResourceBudgetExceeded)?;
            if let Some(loaded) = self.load_selected_external_base(*base, remaining, deadline)? {
                read_bytes = read_bytes
                    .checked_add(loaded.body.len())
                    .filter(|bytes| *bytes <= limit)
                    .ok_or(RefusalCode::ResourceBudgetExceeded)?;
                bases.insert(*base, loaded);
            }
        }
        Ok(ExternalBases { bases, read_bytes })
    }

    /// Original bodies are an independent, finite input to reconstruction.
    /// A tiny thin pack cannot allocate an unbounded set of selected bases
    /// before the delta resolver gets a chance to enforce its own budgets.
    fn external_read_limit(&self) -> usize {
        self.pack_limits
            .max_cached_bytes
            .min(self.pack_limits.max_total_expanded_bytes)
    }

    #[cfg(test)]
    fn verify_resolved_object(
        &self,
        object_type: ObjectType,
        body: Vec<u8>,
    ) -> Result<(GitOid, VerifiedObject), RefusalCode> {
        let (id, parsed) = self.identify_resolved_object(object_type, &body)?;
        let kind = match object_type {
            ObjectType::Commit => fgit_crypto::GitObjectKind::Commit,
            ObjectType::Tree => fgit_crypto::GitObjectKind::Tree,
            ObjectType::Blob => fgit_crypto::GitObjectKind::Blob,
            ObjectType::Tag => fgit_crypto::GitObjectKind::Tag,
        };
        let screened = fgit_crypto::ScreenedGitOid::screen(self.node.object_format, kind, &body)
            .map_err(|_| RefusalCode::EvidenceInvalid)?;
        Ok((
            id,
            VerifiedObject {
                screened,
                object_type,
                body: ObjectBody::Resident(body),
                parsed,
            },
        ))
    }

    #[cfg(test)]
    fn identify_resolved_object(
        &self,
        object_type: ObjectType,
        body: &[u8],
    ) -> Result<(GitOid, Option<ParsedObject>), RefusalCode> {
        fgit_git_object::identify_object_body(
            self.node.object_format,
            object_type,
            body,
            AcceptanceProfile::GitCompatibleImport,
            &self.parse_limits,
        )
        .map_err(|error| map_pack_error(PackError::ObjectParse(error)))
    }

    /// Checks structure after the resolver established the exact native
    /// identity. Blobs have no structural fields; avoid copying or hashing
    /// their potentially large body a second time.
    fn parse_identified_object(
        &self,
        object_type: ObjectType,
        body: &[u8],
    ) -> Result<Option<ParsedObject>, RefusalCode> {
        // Under the receive blob ceiling, blobs and metadata have their own
        // bounds, and a blob is not sized by the parse limit.
        self.check_ceiling(object_type, body.len())?;
        if object_type == ObjectType::Blob {
            if self.blob_ceiling.is_none() && body.len() > self.parse_limits.max_object_bytes {
                return Err(map_pack_error(PackError::ObjectParse(
                    fgit_git_object::ObjectError::ObjectTooLarge {
                        limit: self.parse_limits.max_object_bytes,
                    },
                )));
            }
            return Ok(None);
        }
        fgit_git_object::parse_object_body(
            object_type,
            body,
            AcceptanceProfile::GitCompatibleImport,
            &self.parse_limits,
        )
        .map(Some)
        .map_err(|error| map_pack_error(PackError::ObjectParse(error)))
    }

    /// Reconstructs and verifies every pack-local object identity before an
    /// unresolved `REF_DELTA` is classified as a missing external base.
    ///
    /// One resolver retains native-verified identities and its bounded byte
    /// cache. Its dependency cursor retries only entries whose actual missing
    /// base has just been verified, preserving ascending scan success order
    /// without rescanning every unresolved entry. The existing delta depth
    /// bound still caps logical passes, and one `ResolutionBudget` charges the
    /// entire discovery operation.
    fn verified_pack_objects(
        &self,
        pack: &QuarantinedPack,
        bases: &ExternalBases,
        deadline: &mut impl Deadline,
    ) -> Result<VerifiedPackObjects, RefusalCode> {
        let mut spool = ObjectSpool::new(self.node.storage_root());
        let mut resident_blob_bytes = 0;
        let (verified, offsets) = self.visit_resolved_pack(
            pack,
            bases,
            &mut ResolutionBudget::new(),
            false,
            deadline,
            &|error| self.pack_refusal(error),
            |screened, object_type, body, parsed, _, deadline| {
                let object = VerifiedObject {
                    screened,
                    object_type,
                    body: ObjectBody::Resident(body),
                    parsed,
                };
                spool_blob(
                    object,
                    &mut spool,
                    &mut resident_blob_bytes,
                    self.resident.verified_blobs,
                    deadline,
                )
            },
        )?;
        Ok((verified, offsets, spool))
    }

    /// A caller restoring several optional representations keeps one budget
    /// across all candidates, including work spent on a failed candidate.
    fn visit_resolved_pack<T, D: Deadline>(
        &self,
        pack: &QuarantinedPack,
        bases: &ExternalBases,
        budget: &mut ResolutionBudget,
        cold_custody: bool,
        deadline: &mut D,
        pack_refusal: &dyn Fn(PackError) -> RefusalCode,
        mut consume: impl FnMut(
            fgit_crypto::ScreenedGitOid,
            ObjectType,
            Vec<u8>,
            Option<ParsedObject>,
            &mut ResolutionBudget,
            &mut D,
        ) -> Result<T, RefusalCode>,
    ) -> Result<ResolvedPackEntries<T>, RefusalCode> {
        checkpoint(deadline)?;
        // An empty, checksum-verified pack is real wire evidence. It is not a
        // missing pack or an unresolved thin delta. Root reuse is established
        // separately from the exact authenticated visible-ref graph below.
        if pack.entries().is_empty() {
            return Ok((BTreeMap::new(), BTreeMap::new()));
        }
        let mut cache_spool = ObjectSpool::new(self.node.storage_root());
        let objects = pack
            .clone()
            .into_scalar_objects(|_| None)
            .map_err(pack_refusal)?;
        let mut verified = BTreeMap::new();
        let mut ids_at_offset = BTreeMap::new();
        let mut pack_resolver = if self.recent_resolver_results {
            CachedResolver::with_resident_recency(
                &objects,
                bases,
                &self.pack_limits,
                &mut cache_spool,
                self.resident.resolver,
                deadline,
            )
        } else {
            CachedResolver::with_spill(
                &objects,
                bases,
                &self.pack_limits,
                &mut cache_spool,
                self.resident.resolver,
                deadline,
            )
        }
        .map_err(pack_refusal)?;
        if cold_custody && self.recent_resolver_results {
            pack_resolver
                .prepare_ascending_ofs_restoration(budget, deadline)
                .map_err(pack_refusal)?;
        }

        let mut entries = pack_resolver
            .identified_entries(self.node.object_format, budget, deadline)
            .map_err(pack_refusal)?;
        loop {
            let next = entries
                .next_with_budget(budget, deadline)
                .map_err(|error| match error {
                    // Duplicate native bodies retain their framing refusal.
                    PackError::DuplicateObjectId => RefusalCode::PackFramingInvalid,
                    other => pack_refusal(other),
                })?;
            let Some((offset, identified)) = next else {
                return Ok((verified, ids_at_offset));
            };
            // Only exact native reconstructions wake dependent entries. The
            // cursor resumes after these structure, scope and canonical checks,
            // and retains the repeated scan's successful object order.
            let screened = identified
                .screened_identity()
                .ok_or(RefusalCode::EvidenceInvalid)?;
            let id = screened.as_oid();
            let object_type = identified.kind();
            let parsed = self.parse_identified_object(object_type, identified.body())?;
            let std::collections::btree_map::Entry::Vacant(slot) = verified.entry(id) else {
                return Err(RefusalCode::PackFramingInvalid);
            };
            slot.insert(consume(
                screened,
                object_type,
                identified.into_body(),
                parsed,
                budget,
                deadline,
            )?);
            if ids_at_offset.insert(offset, id).is_some() {
                return Err(RefusalCode::PackFramingInvalid);
            }
        }
    }

    fn stage(
        &self,
        screened: fgit_crypto::ScreenedGitOid,
        object_type: ObjectType,
        body: Vec<u8>,
        deadline: &mut impl Deadline,
    ) -> Result<(), RefusalCode> {
        checkpoint(deadline)?;
        let limit = self.placement_limit(object_type);
        let placed = self
            .node
            .verified_prescreened_git_object_within(object_type, screened, body, limit)
            .map_err(staging_refusal)?;
        if placed.identity() != screened.as_oid() {
            return Err(RefusalCode::NativeObjectIdMismatch);
        }
        if let Some(staging) = self.staging {
            return staging
                .stage(self.node, &[placed], &mut || deadline.checkpoint())
                .map_err(placement_refusal);
        }
        self.node
            .put_verified_git_objects(&[placed], &mut || deadline.checkpoint())
            .map_err(placement_refusal)
    }

    /// Stages every newly uploaded member of the validated closure, in
    /// identity order, through batched placement. One directory sync per
    /// batch replaces one per object, which dominated receive time: a 3,000
    /// object push spent most of its samples in per-object directory and file
    /// syncs (frankengit-pc9g). Reused roots were independently verified by
    /// the closure walk; they stay in the admission witness and are never
    /// restaged.
    fn stage_closure(
        &self,
        closure: &BTreeSet<GitOid>,
        verified: &mut BTreeMap<GitOid, VerifiedObject>,
        spool: &mut ObjectSpool,
        deadline: &mut impl Deadline,
    ) -> Result<(), RefusalCode> {
        let mut batch = StagingBatch::default();
        for id in closure {
            checkpoint(deadline)?;
            if let Some(object) = verified.remove(id) {
                if self.staging.is_some_and(|staging| staging.contains(*id)) {
                    // A waiting pre-stage already staged and synced it.
                    continue;
                }
                let body = match object.body {
                    ObjectBody::Resident(body) => body,
                    // Spooled bytes left memory: re-verify plain native object ID
                    // against the already-screened identity without paying SHA-1DC
                    // collision screening a second time.
                    ObjectBody::Spooled(handle) => {
                        checkpoint(deadline)?;
                        let body = spool
                            .read(handle)
                            .map_err(|_| RefusalCode::DurabilityProfileUnavailable)?;
                        let kind = match object.object_type {
                            ObjectType::Commit => fgit_crypto::GitObjectKind::Commit,
                            ObjectType::Tree => fgit_crypto::GitObjectKind::Tree,
                            ObjectType::Blob => fgit_crypto::GitObjectKind::Blob,
                            ObjectType::Tag => fgit_crypto::GitObjectKind::Tag,
                        };
                        if fgit_crypto::git_object_id(self.node.object_format, kind, &body)
                            != object.screened.as_oid()
                        {
                            return Err(RefusalCode::NativeObjectIdMismatch);
                        }
                        body
                    }
                };
                if body.len() > STAGING_BATCH_BYTES {
                    // Alone, as import places a large object. The batch stays
                    // identity-sorted because nothing is inserted into it.
                    self.stage(object.screened, object.object_type, body, deadline)?;
                    continue;
                }
                if batch.objects.len() == STAGING_BATCH_OBJECTS
                    || body.len() > STAGING_BATCH_BYTES - batch.bytes
                {
                    self.flush_staging(&mut batch, deadline)?;
                }
                let limit = self.placement_limit(object.object_type);
                let placed = self
                    .node
                    .verified_prescreened_git_object_within(
                        object.object_type,
                        object.screened,
                        body,
                        limit,
                    )
                    .map_err(staging_refusal)?;
                if placed.identity() != *id {
                    return Err(RefusalCode::NativeObjectIdMismatch);
                }
                batch.bytes += placed.payload().len();
                batch
                    .objects
                    .try_reserve(1)
                    .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
                batch.objects.push(placed);
            } else if !self.selected_closure.closure().objects().contains(id) {
                return Err(RefusalCode::ObjectClosureIncomplete);
            }
        }
        self.flush_staging(&mut batch, deadline)
    }

    fn flush_staging(
        &self,
        batch: &mut StagingBatch,
        deadline: &mut impl Deadline,
    ) -> Result<(), RefusalCode> {
        checkpoint(deadline)?;
        let placed = match self.staging {
            Some(staging) if batch.fits_segment() => {
                staging.stage_segment(self.node, &batch.objects, &mut || deadline.checkpoint())
            }
            Some(staging) => {
                staging.stage(self.node, &batch.objects, &mut || deadline.checkpoint())
            }
            None => self
                .node
                .put_verified_git_objects(&batch.objects, &mut || deadline.checkpoint()),
        };
        batch.objects.clear();
        batch.bytes = 0;
        placed.map_err(placement_refusal)
    }

    /// Maps each reconstructed in-pack object to the verified pack-local
    /// bases required to reconstruct it.
    ///
    /// A `REF_DELTA` begins with an untrusted native identity rather than an
    /// offset. After [`Self::verified_pack_objects`] has reconstructed native
    /// IDs under bounded resolution, matching that identity to an uploaded
    /// entry proves an exact pack-local edge. An `OFS_DELTA` already commits
    /// directly to a prior offset and follows the same closure rule after
    /// native verification maps that offset to its actual OID.
    fn in_pack_delta_bases(
        pack: &QuarantinedPack,
        ids_at_offset: &BTreeMap<u64, GitOid>,
        deadline: &mut impl Deadline,
    ) -> Result<BTreeMap<GitOid, BTreeSet<GitOid>>, RefusalCode> {
        let mut offsets_by_id = BTreeMap::new();
        for (offset, id) in ids_at_offset {
            if offsets_by_id.insert(*id, *offset).is_some() {
                return Err(RefusalCode::PackFramingInvalid);
            }
        }
        let mut dependencies = BTreeMap::new();
        for entry in pack.entries() {
            checkpoint(deadline)?;
            let Some(delta_base) = &entry.delta_base else {
                continue;
            };
            let id = ids_at_offset
                .get(&entry.offset)
                .copied()
                .ok_or(RefusalCode::PackFramingInvalid)?;
            let base = match delta_base {
                ParsedDeltaBase::Ofs { base_offset, .. } => ids_at_offset
                    .get(base_offset)
                    .copied()
                    .ok_or(RefusalCode::PackFramingInvalid)?,
                ParsedDeltaBase::Ref { base, .. } => {
                    if !offsets_by_id.contains_key(base) {
                        continue;
                    }
                    *base
                }
            };
            dependencies
                .entry(id)
                .or_insert_with(BTreeSet::new)
                .insert(base);
        }
        Ok(dependencies)
    }
}

impl OneNode {
    /// Creates a receive validator from the same authenticated materialization
    /// that selected the external-base closure.
    ///
    /// This rejects a materialization from another repository before it can
    /// read object-fabric bytes.  The returned validator still only stages
    /// immutable objects; callers must pass its closure through admission for
    /// a ref transition to become authoritative.
    pub fn production_quarantine_validator(
        &self,
        materialized: &MaterializedAdmission,
        pack_limits: PackLimits,
        parse_limits: ParseLimits,
    ) -> Result<ProductionQuarantineValidator<'_>, RefusalCode> {
        let head = materialized
            .authenticated()
            .body()
            .map_err(|_| RefusalCode::AuthorityReceiptInvalid)?;
        if head.repository_id != self.repository_id || materialized.basis().body() != &head {
            return Err(RefusalCode::AuthorityReceiptStale);
        }
        let selected_closure = materialized.selected_closure().clone();
        if permitted_object_closure_root(selected_closure.closure())? != selected_closure.root() {
            return Err(RefusalCode::EvidenceInvalid);
        }
        if selected_closure
            .closure()
            .objects()
            .iter()
            .any(|id| id.algorithm() != self.object_format)
        {
            return Err(RefusalCode::HashAlgorithmDomainMismatch);
        }
        // This production path never substitutes cumulative membership for
        // visibility, including the all-hidden/no-visible-ref case. The fixture
        // constructor is not compiled into the production library.
        Ok(ProductionQuarantineValidator {
            node: self,
            selected_closure,
            visible_roots: visible_roots(materialized),
            pack_limits,
            parse_limits,
            authority: Some(receive_validation_authority(materialized)),
            reuse_admitted_blobs: false,
            staging: None,
            resident: ResidentBudgets::DEFAULT,
            recent_resolver_results: false,
            blob_ceiling: None,
            oversized: OnceLock::new(),
        })
    }
}

impl QuarantineValidator for ProductionQuarantineValidator<'_> {
    fn validation_authority(&self) -> Option<ReceiveValidationAuthority> {
        self.authority
    }

    fn validate(
        &self,
        request: &ReceiveRequest,
        pack: Option<&QuarantinedPack>,
        receipt: &QuarantineReceipt,
        deadline: &mut impl Deadline,
    ) -> Result<ValidatedClosure, RefusalCode> {
        let validated = self.validate_receive_commands(request, pack, receipt, &[], deadline)?;
        if !validated.command_refusals.is_empty() {
            return Err(RefusalCode::ObjectClosureIncomplete);
        }
        Ok(validated.closure)
    }

    fn validate_receive_commands(
        &self,
        request: &ReceiveRequest,
        pack: Option<&QuarantinedPack>,
        receipt: &QuarantineReceipt,
        client_shallows: &[AnyGitOid],
        deadline: &mut impl Deadline,
    ) -> Result<CommandScopedValidation, RefusalCode> {
        checkpoint(deadline)?;
        if receipt.delete_only != request.deletes_only() {
            return Err(RefusalCode::PackFramingInvalid);
        }
        let Some(pack) = pack else {
            if receipt.object_count != 0 || receipt.pack_bytes != 0 {
                return Err(RefusalCode::PackFramingInvalid);
            }
            return if request.requires_pack() {
                Err(RefusalCode::ObjectClosureIncomplete)
            } else {
                Ok(CommandScopedValidation {
                    closure: Self::empty_closure()?,
                    command_refusals: BTreeMap::new(),
                })
            };
        };
        if pack.format != receipt.object_format || pack.format != self.node.object_format {
            return Err(RefusalCode::HashAlgorithmDomainMismatch);
        }
        if u32::try_from(pack.entries().len()).ok() != Some(receipt.object_count) {
            return Err(RefusalCode::PackFramingInvalid);
        }

        let bases = self.external_bases(pack, deadline)?;
        if bases.read_bytes > self.external_read_limit() {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        let (mut verified, ids_at_offset, mut spool) =
            self.verified_pack_objects(pack, &bases, deadline)?;
        let in_pack_delta_bases = Self::in_pack_delta_bases(pack, &ids_at_offset, deadline)?;
        let independent = reused_targets::independent_uploads(pack, &ids_at_offset, deadline)?;
        let (mut closure, command_refusals) = match self.reachable_uploaded_closure(
            request,
            &verified,
            &in_pack_delta_bases,
            &bases,
            &independent,
            deadline,
        ) {
            Ok(closure) => (closure, BTreeMap::new()),
            Err(RefusalCode::ObjectClosureIncomplete) if !client_shallows.is_empty() => self
                .per_command_shallow_closures(
                    request,
                    &verified,
                    &in_pack_delta_bases,
                    &bases,
                    &independent,
                    deadline,
                )?,
            Err(error) => return Err(error),
        };
        // For an atomic push with any shallow-refusal command, refuse the whole
        // transaction without staging any object from the pack.
        let atomic_refused = request.has_capability(b"atomic") && !command_refusals.is_empty();
        if atomic_refused {
            closure.clear();
        }
        // The complete requested graph has passed native-kind and original
        // visibility checks. An operator may additionally require verified LFS
        // payload custody before any of this receive's objects are staged.
        if !atomic_refused {
            #[cfg(unix)]
            if command_refusals.is_empty() {
                self.validate_lfs_payloads(request, &verified, &mut spool, deadline)?;
            } else {
                let accepted_request = ReceiveRequest {
                    commands: request
                        .commands
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| !command_refusals.contains_key(index))
                        .map(|(_, cmd)| cmd.clone())
                        .collect(),
                    capabilities: request.capabilities.clone(),
                    push_options: request.push_options.clone(),
                    certificate: request.certificate.clone(),
                };
                self.validate_lfs_payloads(&accepted_request, &verified, &mut spool, deadline)?;
            }
            #[cfg(not(unix))]
            if self.node.service_config.receive_lfs_root().is_some() {
                return Err(RefusalCode::DurabilityProfileUnavailable);
            }
        }
        // Native-verified custody remains ineligible until placement's strong
        // payload collision defense succeeds, including its final concurrent
        // link check. Unreachable raw extras never pass placement and therefore
        // make this optional representation capture miss.
        let mut all_objects_placed = command_refusals.is_empty() && pack.retained_bytes().is_some();
        if all_objects_placed {
            for id in verified.keys() {
                checkpoint(deadline)?;
                if !closure.contains(id) {
                    all_objects_placed = false;
                    break;
                }
            }
        }
        let pending_pack = if all_objects_placed {
            self.node
                .received_pack_cache()
                .prepare_verified(
                    pack,
                    verified.iter().map(|(id, object)| {
                        crate::received_pack::VerifiedReceivedObject {
                            id: *id,
                            kind: object.object_type,
                            bytes: match &object.body {
                                ObjectBody::Resident(body) => body.len(),
                                ObjectBody::Spooled(handle) => handle.length,
                            },
                        }
                    }),
                    &ids_at_offset,
                    &self.pack_limits,
                    deadline,
                )
                .map_err(map_pack_error)?
        } else {
            None
        };
        // This second phase keeps a later malformed delta from leaving earlier
        // reachable objects in fabric.  Immutable placement remains
        // non-authority, but only the fully validated exact closure may
        // acquire that responsibility.
        if !closure.is_empty() {
            self.stage_closure(&closure, &mut verified, &mut spool, deadline)?;
        }
        if let Some(pending) = pending_pack {
            let pending = pending.with_persistence(self.node.durable_received_pack_store());
            if let Some(staging) = self.staging {
                staging.retain_received_pack(pending)?;
            } else {
                // Direct validation completed durable placement. Raw receive
                // staging activates only after successful batch publication.
                pending
                    .commit_with_deadline(deadline)
                    .map_err(map_pack_error)?;
            }
        }
        Ok(CommandScopedValidation {
            closure: ValidatedClosure {
                object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::new(
                    closure.clone(),
                ))?,
                objects: closure,
            },
            command_refusals,
        })
    }
}

/// At most 1,024 objects and 32 MiB per placement batch. Eligible private
/// batches use one synced segment. Loose placement syncs in groups of 256.
const STAGING_BATCH_OBJECTS: usize = 1024;
const STAGING_BATCH_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default)]
struct StagingBatch {
    objects: Vec<FabricObject>,
    bytes: usize,
}

impl StagingBatch {
    /// Choose the representation before staging. Batches outside the
    /// narrower Tier 0 limits keep the existing loose receive envelope.
    fn fits_segment(&self) -> bool {
        fits_segment(&self.objects, self.bytes)
    }
}

/// Whether `objects`, holding `bytes` of payload together, can be staged as one
/// segment file: enough of them to be worth it, and within the segment limits.
pub fn fits_segment(objects: &[FabricObject], bytes: usize) -> bool {
    (SEGMENT_BATCH_MIN_OBJECTS..=BATCH_SEGMENT_MAX_RECORDS).contains(&objects.len())
        && bytes as u64 <= BATCH_SEGMENT_MAX_PAYLOAD_BYTES
        && objects
            .iter()
            .all(|object| object.payload().len() <= BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES)
}

/// One placement refusal vocabulary for single and batched staging.
/// The refusal for a failed batch placement or staging: an observed
/// cancellation stays one, anything else is classified by [`staging_refusal`].
fn placement_refusal(error: NodeRefusal) -> RefusalCode {
    match error {
        NodeRefusal::Fabric(refusal)
            if matches!(*refusal, StoreRefusal::RuntimeCheckpointRejected) =>
        {
            RefusalCode::CancellationInProgress
        }
        other => staging_refusal(other),
    }
}

fn staging_refusal(error: NodeRefusal) -> RefusalCode {
    match error {
        NodeRefusal::ObjectTooLarge { .. }
        | NodeRefusal::ObjectLengthOverflow
        | NodeRefusal::Resource(_) => RefusalCode::ResourceBudgetExceeded,
        // The server could not write or sync objects that already verified: a
        // full disk, a descriptor or quota limit, an I/O error. That is a
        // durability failure of this node, not a verdict on the pushed
        // evidence (frankengit-vp29).
        NodeRefusal::Fabric(refusal) if matches!(*refusal, StoreRefusal::StorageIo { .. }) => {
            RefusalCode::DurabilityProfileUnavailable
        }
        NodeRefusal::Sha1CollisionDetected(_) => RefusalCode::Sha1CollisionDetected,
        _ => RefusalCode::EvidenceInvalid,
    }
}

#[derive(Debug)]
struct ExternalBase {
    object_type: ObjectType,
    body: Vec<u8>,
}

#[derive(Debug)]
struct ExternalBases {
    bases: BTreeMap<ObjectId, ExternalBase>,
    read_bytes: usize,
}

impl ExternalBaseLookup for ExternalBases {
    fn lookup(&self, id: &ObjectId) -> Option<&[u8]> {
        self.bases.get(id).map(|base| base.body.as_slice())
    }

    fn lookup_typed(&self, id: &ObjectId) -> Option<(ObjectType, &[u8])> {
        self.bases
            .get(id)
            .map(|base| (base.object_type, base.body.as_slice()))
    }
}

fn checkpoint(deadline: &mut impl Deadline) -> Result<(), RefusalCode> {
    if deadline.checkpoint() {
        Ok(())
    } else {
        Err(RefusalCode::CancellationInProgress)
    }
}

/// Copies one bounded body, polling cancellation once per MiB. A poll per
/// byte made a 32 MiB thin-pack base cost 33 million cancellation probes.
fn copy_bytes(bytes: &[u8], deadline: &mut impl Deadline) -> Result<Vec<u8>, RefusalCode> {
    let mut copied = Vec::new();
    copied
        .try_reserve_exact(bytes.len())
        .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
    checkpoint(deadline)?;
    for chunk in bytes.chunks(1024 * 1024) {
        checkpoint(deadline)?;
        copied.extend_from_slice(chunk);
    }
    Ok(copied)
}

/// Keeps a verified blob in memory while the receive's resident blob budget
/// lasts, and spools it to disk after that (frankengit-88fk).
fn spool_blob(
    object: VerifiedObject,
    spool: &mut ObjectSpool,
    resident_blob_bytes: &mut usize,
    budget: usize,
    deadline: &mut impl Deadline,
) -> Result<VerifiedObject, RefusalCode> {
    let ObjectBody::Resident(bytes) = &object.body else {
        return Ok(object);
    };
    if object.object_type != ObjectType::Blob {
        return Ok(object);
    }
    if let Some(resident) = resident_blob_bytes
        .checked_add(bytes.len())
        .filter(|resident| *resident <= budget)
    {
        *resident_blob_bytes = resident;
        return Ok(object);
    }
    checkpoint(deadline)?;
    let handle = spool
        .append(bytes)
        .map_err(|_| RefusalCode::DurabilityProfileUnavailable)?;
    Ok(VerifiedObject {
        body: ObjectBody::Spooled(handle),
        ..object
    })
}

const fn map_pack_error(error: PackError) -> RefusalCode {
    match error {
        PackError::DeadlineExceeded => RefusalCode::CancellationInProgress,
        PackError::InputLimit { .. }
        | PackError::EntryCountLimit { .. }
        | PackError::ObjectSizeLimit { .. }
        | PackError::TotalExpandedLimit { .. }
        | PackError::DeltaResultSizeLimit { .. }
        | PackError::AllocationFailed { .. } => RefusalCode::ResourceBudgetExceeded,
        PackError::Inflate(_) | PackError::InflatedEntrySizeMismatch { .. } => {
            RefusalCode::DecompressionBudgetExceeded
        }
        PackError::InvalidDeltaInstruction
        | PackError::InvalidOfsDelta
        | PackError::DeltaBaseSizeMismatch { .. }
        | PackError::DeltaResultSizeMismatch { .. }
        | PackError::DeltaCopyOutOfRange { .. }
        | PackError::DeltaDepthLimit { .. }
        | PackError::DeltaFanoutLimit { .. }
        | PackError::DeltaCycle
        | PackError::DeltaWorkLimit { .. }
        | PackError::DuplicateObjectOffset(_)
        | PackError::DuplicateObjectId => RefusalCode::DeltaBudgetExceeded,
        PackError::MissingDeltaBase => RefusalCode::ThinPackBaseMissing,
        PackError::NativeObjectIdMismatch => RefusalCode::NativeObjectIdMismatch,
        PackError::ObjectFormatMismatch { .. } => RefusalCode::HashAlgorithmDomainMismatch,
        PackError::ObjectParse(fgit_git_object::ObjectError::CollisionAttackDetected(_)) => {
            RefusalCode::Sha1CollisionDetected
        }
        PackError::ObjectParse(_) | PackError::InvalidEntryType(_) => {
            RefusalCode::ObjectHeaderInvalid
        }
        PackError::DeltaObjectTypeUnavailable
        | PackError::UntypedInPackBase
        | PackError::UntypedExternalDeltaBase => RefusalCode::ObjectClosureIncomplete,
        PackError::ObjectIdLength { .. }
        | PackError::Truncated { .. }
        | PackError::InvalidPackSignature
        | PackError::UnsupportedPackVersion(_)
        | PackError::InvalidVarint { .. }
        | PackError::IntegerOverflow { .. }
        | PackError::TrailerChecksumMismatch
        | PackError::IndexChecksumMismatch
        | PackError::IndexEntryCrcMismatch { .. }
        | PackError::ObjectCountMismatch { .. }
        | PackError::TrailingPackData
        | PackError::InvalidIndexSignature
        | PackError::UnsupportedIndexVersion(_)
        | PackError::InvalidIndexFanout
        | PackError::InvalidIndexOrdering
        | PackError::InvalidLargeOffset { .. }
        | PackError::TrailingIndexBytes => RefusalCode::PackFramingInvalid,
    }
}

#[cfg(test)]
mod tests;
