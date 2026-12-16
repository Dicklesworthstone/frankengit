//! Visible-source proofs for every original dependency consumed by a receive.
//!
//! Prior admission is necessary, not sufficient: every reused root and
//! dependency must be reachable from visible refs at the materialization selecting
//! this validator. The per-call reader shares its original-input ledger and
//! verified-kind cache with ordinary uploaded-graph frontier checks.

#[cfg(test)]
use super::QuarantineValidator;
use super::{
    AcceptanceProfile, BTreeMap, BTreeSet, Deadline, ExternalBases, GitOid, ObjectType,
    ParsedDeltaBase, ProductionQuarantineValidator, QuarantinedPack, RefusalCode, StoreRefusal,
    checkpoint,
};
#[cfg(test)]
use super::{
    AuthoritySelectedClosure, BasisBoundValidatedReceive, GitHashAlgorithm, OneNode, PackLimits,
    ParseLimits, PermittedObjectClosure, ProductionReceiveQuarantineHandoff, QuarantineReceipt,
    ReceiveRequest, ValidatedClosure, permitted_object_closure_root, validate_receive_at_basis,
};

pub(super) const MAX_ORIGINAL_OBJECTS: usize = 1_000_000;

pub(super) struct OriginalFrontier<'a, 'node> {
    validator: &'a ProductionQuarantineValidator<'node>,
    bases: &'a ExternalBases,
    bytes: usize,
    kinds: BTreeMap<GitOid, ObjectType>,
    authorized: BTreeSet<GitOid>,
}

impl<'a, 'node> OriginalFrontier<'a, 'node> {
    pub(super) fn new(
        validator: &'a ProductionQuarantineValidator<'node>,
        bases: &'a ExternalBases,
    ) -> Result<Self, RefusalCode> {
        if bases.read_bytes > validator.external_read_limit() {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        Ok(Self {
            validator,
            bases,
            bytes: bases.read_bytes,
            kinds: BTreeMap::new(),
            authorized: BTreeSet::new(),
        })
    }

    pub(super) const fn read_bytes(&self) -> usize {
        self.bytes
    }

    /// Require the complete local history of a currently visible prerequisite.
    /// Every original body is checked, including leaf blobs; a damaged or
    /// shallow local placement cannot masquerade as an available prerequisite.
    pub(super) fn prerequisite_closure(
        &mut self,
        roots: &BTreeSet<GitOid>,
        edges_left: &mut usize,
        deadline: &mut impl Deadline,
    ) -> Result<BTreeSet<GitOid>, RefusalCode> {
        self.authorize(roots, edges_left, deadline)?;
        let mut pending = Vec::new();
        let mut requirements = BTreeMap::new();
        for id in roots.iter().rev() {
            enqueue(
                *id,
                Some(ObjectType::Commit),
                &mut pending,
                &mut requirements,
                &self.kinds,
                deadline,
            )?;
        }
        let mut complete = BTreeSet::new();
        while let Some(id) = pending.pop() {
            checkpoint(deadline)?;
            let format = self.validator.node.object_format;
            let limits = self.validator.parse_limits.clone();
            let (kind, edges) = self.with_object(id, deadline, |kind, bytes, deadline| {
                let parsed = fgit_git_object::parse_object_body(
                    kind,
                    bytes,
                    AcceptanceProfile::GitCompatibleImport,
                    &limits,
                )
                .map_err(|_| RefusalCode::ObjectHeaderInvalid)?;
                crate::loose_import::graph::references(
                    format, &parsed, bytes, &limits, edges_left, deadline,
                )
                .map(|edges| (kind, edges))
            })?;
            check_kind(kind, requirements.get(&id).copied().flatten())?;
            complete.insert(id);
            for (child, expected) in edges {
                enqueue(
                    child,
                    Some(expected),
                    &mut pending,
                    &mut requirements,
                    &self.kinds,
                    deadline,
                )?;
            }
        }
        checkpoint(deadline)?;
        Ok(complete)
    }

    pub(super) fn kind(
        &mut self,
        id: GitOid,
        deadline: &mut impl Deadline,
    ) -> Result<ObjectType, RefusalCode> {
        checkpoint(deadline)?;
        if !self.authorized.contains(&id) {
            return Err(RefusalCode::ObjectClosureIncomplete);
        }
        self.read_kind(id, deadline)
    }

    fn read_kind(
        &mut self,
        id: GitOid,
        deadline: &mut impl Deadline,
    ) -> Result<ObjectType, RefusalCode> {
        checkpoint(deadline)?;
        self.require_selected(id)?;
        if let Some(kind) = self.kinds.get(&id) {
            return Ok(*kind);
        }
        self.with_object(id, deadline, |kind, _, _| Ok(kind))
    }

    /// Called only for an identity reached through a verified original Blob
    /// edge, never for a guessed/uploaded edge or an untyped ref root. The
    /// envelope binds namespace, identity, kind and exact local length; actual
    /// consumed bodies still use with_object and its shared byte ledger.
    fn reused_blob_kind(
        &mut self,
        id: GitOid,
        deadline: &mut impl Deadline,
    ) -> Result<ObjectType, RefusalCode> {
        checkpoint(deadline)?;
        self.require_selected(id)?;
        if let Some(kind) = self.kinds.get(&id) {
            check_kind(*kind, Some(ObjectType::Blob))?;
            return Ok(*kind);
        }
        if self.bases.bases.contains_key(&id) {
            let kind = self.read_kind(id, deadline)?;
            check_kind(kind, Some(ObjectType::Blob))?;
            return Ok(kind);
        }
        if self.kinds.len() >= MAX_ORIGINAL_OBJECTS {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        // This method is reached only by reviewed-candidate reuse after a
        // verified original Blob edge. Bodies and external delta bases retain
        // their separate buffered limits in with_object.
        let mut maximum = self.validator.node.reused_merge_blob_limit();
        if self
            .validator
            .node
            .service_config
            .selected_pack_blob_limit
            .is_none()
        {
            // Without an explicit separate blob policy, preserve the caller's
            // existing per-object narrowing. The opt-in only separates typed
            // inherited blob lengths from buffered candidate/parser limits.
            maximum = maximum
                .min(self.validator.pack_limits.max_object_bytes)
                .min(self.validator.parse_limits.max_object_bytes);
        }
        let maximum = maximum as u64;
        let result = self.validator.node.fabric.read_header_bounded(id, maximum);
        checkpoint(deadline)?;
        let header = result.map_err(|error| match error {
            StoreRefusal::ObjectAbsent => RefusalCode::EvidenceMissing,
            StoreRefusal::StreamingBudgetExceeded { .. } => RefusalCode::ResourceBudgetExceeded,
            _ => RefusalCode::EvidenceInvalid,
        })?;
        if header.kind != fgit_object_fabric::ObjectKind::Blob {
            return Err(RefusalCode::EvidenceInvalid);
        }
        self.kinds.insert(id, ObjectType::Blob);
        checkpoint(deadline)?;
        Ok(ObjectType::Blob)
    }

    fn require_selected(&self, id: GitOid) -> Result<(), RefusalCode> {
        if id.is_zero() || id.algorithm() != self.validator.node.object_format {
            return Err(RefusalCode::ObjectHeaderInvalid);
        }
        if !self
            .validator
            .selected_closure
            .closure()
            .objects()
            .contains(&id)
        {
            return Err(RefusalCode::ObjectClosureIncomplete);
        }
        Ok(())
    }

    fn with_object<D: Deadline, R>(
        &mut self,
        id: GitOid,
        deadline: &mut D,
        inspect: impl FnOnce(ObjectType, &[u8], &mut D) -> Result<R, RefusalCode>,
    ) -> Result<R, RefusalCode> {
        checkpoint(deadline)?;
        self.require_selected(id)?;
        if !self.kinds.contains_key(&id) && self.kinds.len() >= MAX_ORIGINAL_OBJECTS {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        // Delta bases were already verified and charged before reconstruction.
        // Borrow their bodies, never make or charge another original copy.
        let result = if let Some(base) = self.bases.bases.get(&id) {
            self.kinds.insert(id, base.object_type);
            inspect(base.object_type, &base.body, deadline)
        } else {
            let limit = self.validator.external_read_limit();
            let remaining = limit
                .checked_sub(self.bytes)
                .ok_or(RefusalCode::ResourceBudgetExceeded)?;
            let object = self
                .validator
                .load_selected_external_base(id, remaining, deadline)?
                .ok_or(RefusalCode::ObjectClosureIncomplete)?;
            self.bytes = self
                .bytes
                .checked_add(object.body.len())
                .filter(|bytes| *bytes <= limit)
                .ok_or(RefusalCode::ResourceBudgetExceeded)?;
            self.kinds.insert(id, object.object_type);
            inspect(object.object_type, &object.body, deadline)
        };
        checkpoint(deadline)?;
        result
    }

    /// Establish all requested original inputs together, before any of their
    /// kinds can be consumed by admission. Upload edges are never proof paths:
    /// only previously authenticated visible roots seed this walk. A failed
    /// proof grants no partial set and cannot publish or stage any upload.
    pub(super) fn authorize(
        &mut self,
        required: &BTreeSet<GitOid>,
        edges_left: &mut usize,
        deadline: &mut impl Deadline,
    ) -> Result<(), RefusalCode> {
        self.authorized.clear();
        checkpoint(deadline)?;
        if required.len() > MAX_ORIGINAL_OBJECTS {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        for id in required {
            checkpoint(deadline)?;
            self.require_selected(*id)?;
        }
        if required.is_empty() {
            return Ok(());
        }
        let mut wanted = required.clone();
        // Direct visible roots need no traversal, but their actual bodies
        // must exist, reproduce their native IDs and fit the shared budget.
        if wanted
            .iter()
            .all(|id| self.validator.visible_roots.contains(id))
        {
            for id in &wanted {
                self.read_kind(*id, deadline)?;
            }
            checkpoint(deadline)?;
            self.authorized.clone_from(required);
            return Ok(());
        }
        // The walk has two phases over one stack. Phase one expands only the
        // visible roots that are themselves required, such as the old tip of
        // a fast-forward: a root commit's tree is walked at once, and its
        // parents are parked in `history`, one group per commit. When that
        // stack empties, phase two pushes the remaining roots and then the
        // parked groups, so the first parked group pops first. Phase two
        // visits every reachable commit before any tree, which keeps file
        // bodies out of the usual existing-ancestor branch creation path: a
        // commit's tree is set aside in `trees`, and those are walked, the
        // ones nearest the roots first, only once no commit is left. The stack
        // alone does not order them so. When a merge's side line has been
        // walked to its end, the trees it passed would pop before the merge's
        // first parent, and a side line forking near the start of history
        // brought every tree below it along. A commit that is itself required
        // is the exception: its tree is walked at once, as a required root's
        // is in phase one. With no required root, phase one is empty.
        //
        // An ordinary push reuses objects of the snapshot it extends: the old
        // tip and the unchanged entries of its new trees. Walking history
        // first read every commit and nearly every tree ever written before
        // reaching that snapshot, so the proof's cost grew with the
        // repository's age until it passed the edge budget and refused every
        // push. A branch that forks below every visible tip reuses the fork
        // point's snapshot in the same way, and the fork point is a required
        // commit but no root. The proof is unchanged: only objects reached
        // from visible roots count, under the same edge and byte budgets, and
        // a walk that finds nothing visits the same objects in either order.
        let mut pending = Vec::new();
        let mut history: Vec<Vec<GitOid>> = Vec::new();
        let mut trees: Vec<GitOid> = Vec::new();
        let mut snapshots = true;
        let mut requirements = BTreeMap::new();
        let (wanted_roots, later_roots): (Vec<&GitOid>, Vec<&GitOid>) = self
            .validator
            .visible_roots
            .iter()
            .partition(|id| wanted.contains(*id));
        for id in wanted_roots.into_iter().rev() {
            enqueue(
                *id,
                None,
                &mut pending,
                &mut requirements,
                &self.kinds,
                deadline,
            )?;
        }
        // A root is visited once. Every subsequently discovered kind
        // requirement is nevertheless checked, including after that visit.
        loop {
            let Some(id) = pending.pop() else {
                if !trees.is_empty() {
                    // No commit is left: walk the trees set aside, with the
                    // first one set aside on top.
                    pending
                        .try_reserve(trees.len())
                        .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
                    while let Some(tree) = trees.pop() {
                        pending.push(tree);
                    }
                    continue;
                }
                if !snapshots {
                    break;
                }
                snapshots = false;
                for id in later_roots.iter().rev() {
                    enqueue(
                        **id,
                        None,
                        &mut pending,
                        &mut requirements,
                        &self.kinds,
                        deadline,
                    )?;
                }
                while let Some(group) = history.pop() {
                    pending
                        .try_reserve(group.len())
                        .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
                    pending.extend(group);
                }
                continue;
            };
            checkpoint(deadline)?;
            let expected = requirements.get(&id).copied().flatten();
            if self.validator.reuse_admitted_blobs
                && expected == Some(ObjectType::Blob)
                && wanted.contains(&id)
            {
                self.reused_blob_kind(id, deadline)?;
                wanted.remove(&id);
                if wanted.is_empty() {
                    checkpoint(deadline)?;
                    self.authorized.clone_from(required);
                    return Ok(());
                }
                continue;
            }
            if wanted.len() == 1 && wanted.contains(&id) {
                let actual = self.read_kind(id, deadline)?;
                check_kind(actual, expected)?;
                checkpoint(deadline)?;
                self.authorized.clone_from(required);
                return Ok(());
            }
            // Irrelevant file contents cannot lead to a wanted object. Do not
            // read/copy their bodies just to prove reachability elsewhere.
            // Their edge constraints still live in `requirements`; no claim
            // of a complete historical fsck is made by this proof.
            if expected == Some(ObjectType::Blob) && !wanted.contains(&id) {
                continue;
            }
            let format = self.validator.node.object_format;
            let limits = self.validator.parse_limits.clone();
            let (actual, edges) = self.with_object(id, deadline, |kind, body, deadline| {
                let parsed = fgit_git_object::parse_object_body(
                    kind,
                    body,
                    AcceptanceProfile::GitCompatibleImport,
                    &limits,
                )
                .map_err(|_| RefusalCode::ObjectHeaderInvalid)?;
                let edges = crate::loose_import::graph::references(
                    format, &parsed, body, &limits, edges_left, deadline,
                )?;
                Ok((kind, edges))
            })?;
            check_kind(actual, expected)?;
            // A required commit that phase two reaches is a snapshot the push
            // extends just as a required root is: typically the fork point of
            // a branch that leaves history below every visible tip, whose
            // unchanged entries the new commits reuse. Its tree is walked
            // next, ahead of its parents, rather than after every older tree.
            let extends = wanted.remove(&id) && !snapshots && actual == ObjectType::Commit;
            // Stored edges are traversed deterministically (see the phases
            // above). While snapshots are expanded, a commit's parents wait;
            // afterwards, its tree waits for every other commit.
            let mut parked = Vec::new();
            for (child, kind) in &edges {
                if extends && *kind != ObjectType::Commit {
                    continue;
                }
                let stack = match (actual, *kind) {
                    (ObjectType::Commit, ObjectType::Commit) if snapshots => &mut parked,
                    (ObjectType::Commit, ObjectType::Tree) if !snapshots => &mut trees,
                    _ => &mut pending,
                };
                enqueue(
                    *child,
                    Some(*kind),
                    stack,
                    &mut requirements,
                    &self.kinds,
                    deadline,
                )?;
            }
            if extends {
                for (child, kind) in edges {
                    if kind == ObjectType::Commit {
                        continue;
                    }
                    let queued = requirements.contains_key(&child);
                    enqueue(
                        child,
                        Some(kind),
                        &mut pending,
                        &mut requirements,
                        &self.kinds,
                        deadline,
                    )?;
                    if queued {
                        // Another commit with the same tree already queued it
                        // beneath history. Walk it now as well; a repeated
                        // visit re-reads one tree under the same budgets and
                        // happens at most once per required commit.
                        pending
                            .try_reserve(1)
                            .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
                        pending.push(child);
                    }
                }
            }
            if !parked.is_empty() {
                history
                    .try_reserve(1)
                    .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
                history.push(parked);
            }
        }
        // An uploaded wrapper commit/tree or a delta program cannot revive
        // hidden-only/disconnected input any more than an omitted root can.
        Err(RefusalCode::ObjectClosureIncomplete)
    }
}

fn check_kind(actual: ObjectType, expected: Option<ObjectType>) -> Result<(), RefusalCode> {
    if expected.is_some_and(|kind| kind != actual) {
        Err(RefusalCode::EvidenceInvalid)
    } else {
        Ok(())
    }
}

fn enqueue(
    id: GitOid,
    expected: Option<ObjectType>,
    pending: &mut Vec<GitOid>,
    requirements: &mut BTreeMap<GitOid, Option<ObjectType>>,
    kinds: &BTreeMap<GitOid, ObjectType>,
    deadline: &mut impl Deadline,
) -> Result<(), RefusalCode> {
    checkpoint(deadline)?;
    if let Some(actual) = kinds.get(&id) {
        check_kind(*actual, expected)?;
    }
    if let Some(previous) = requirements.get_mut(&id) {
        if let (Some(previous), Some(expected)) = (*previous, expected)
            && previous != expected
        {
            return Err(RefusalCode::EvidenceInvalid);
        }
        if previous.is_none() {
            *previous = expected;
        }
        return Ok(());
    }
    if requirements.len() >= MAX_ORIGINAL_OBJECTS {
        return Err(RefusalCode::ResourceBudgetExceeded);
    }
    pending
        .try_reserve(1)
        .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
    requirements.insert(id, expected);
    pending.push(id);
    Ok(())
}

/// Identify bodies derivable wholly from uploaded bytes, without originals.
/// Hash equality with an uploaded RESULT alone is insufficient: a delta may
/// copy its hidden external base verbatim and produce that very same OID.
/// Full entries seed this dependency walk; unseeded REF cycles do not.
pub(super) fn independent_uploads(
    pack: &QuarantinedPack,
    ids: &BTreeMap<u64, GitOid>,
    deadline: &mut impl Deadline,
) -> Result<BTreeSet<GitOid>, RefusalCode> {
    let mut independent = BTreeSet::new();
    let mut pending = Vec::new();
    let mut dependents: BTreeMap<GitOid, Vec<GitOid>> = BTreeMap::new();
    for entry in pack.entries() {
        checkpoint(deadline)?;
        let id = *ids
            .get(&entry.offset)
            .ok_or(RefusalCode::PackFramingInvalid)?;
        let base = match entry.delta_base.as_ref() {
            None => {
                if independent.insert(id) {
                    pending
                        .try_reserve(1)
                        .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
                    pending.push(id);
                }
                continue;
            }
            Some(ParsedDeltaBase::Ofs { base_offset, .. }) => *ids
                .get(base_offset)
                .ok_or(RefusalCode::PackFramingInvalid)?,
            Some(ParsedDeltaBase::Ref { base, .. }) => *base,
        };
        let children = dependents.entry(base).or_default();
        children
            .try_reserve(1)
            .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
        children.push(id);
    }
    while let Some(base) = pending.pop() {
        checkpoint(deadline)?;
        if let Some(children) = dependents.remove(&base) {
            for child in children {
                checkpoint(deadline)?;
                if independent.insert(child) {
                    pending
                        .try_reserve(1)
                        .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
                    pending.push(child);
                }
            }
        }
    }
    checkpoint(deadline)?;
    Ok(independent)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod visibility_tests;
