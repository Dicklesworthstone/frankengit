use fgit_crypto::sha256_digest;
use fgit_types::{Digest, DigestBytes, PrincipalId, RepositoryId, hash::DigestAlgorithmId};

use super::{
    MAX_DEFINITION_BYTES, MAX_RECORD_BYTES, NativeTaskDefinition, NativeTaskPosition,
    NativeTaskRefusal,
};
use crate::{
    AgentChangePlanId, AgentHandoffAcceptanceId, AuthorityBoundTaskProjectionSnapshot,
    AuthorityReadReceipt, CrossHeadTaskTransferEnvelope, CrossHeadTaskTransferEnvelopeId,
    CrossHeadTaskTransferPersistedState, IntentRunCommitment, LogicalTime, PlanSurface,
    PlanSurfaceKind, RunId, TaskPhase, TaskProjectionAssignment, TaskProjectionLease,
    TaskProjectionMutationEnvelope, TaskProjectionPersistedState, WorkTaskId,
};
use fgit_authority::AuthorityHeadAncestryReceiptId;

pub(super) const MAGIC: &[u8; 8] = b"FGTASK01";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Row {
    pub generation: [u8; 32],
    pub phase: TaskPhase,
    pub assignment: TaskProjectionAssignment,
    pub lease: Option<TaskProjectionLease>,
}
impl Row {
    pub fn from_snapshot(
        snapshot: &AuthorityBoundTaskProjectionSnapshot,
    ) -> Result<Self, NativeTaskRefusal> {
        if let Some(lease) = snapshot.lease() {
            let expected =
                TaskProjectionAssignment::assigned(lease.assignee(), lease.run_commitment());
            if snapshot.assignment() != expected {
                return Err(NativeTaskRefusal::Binding);
            }
        } else {
            let valid = match snapshot.assignment() {
                TaskProjectionAssignment::Unassigned => snapshot.phase() != TaskPhase::InProgress,
                TaskProjectionAssignment::Assigned { .. } => {
                    matches!(snapshot.phase(), TaskPhase::InProgress | TaskPhase::Rework)
                }
            };
            if !valid {
                return Err(NativeTaskRefusal::Binding);
            }
        }
        Ok(Self {
            generation: *snapshot.generation(),
            phase: snapshot.phase(),
            assignment: snapshot.assignment(),
            lease: snapshot.lease().cloned(),
        })
    }
    pub fn snapshot(
        &self,
        authority: &AuthorityReadReceipt,
        task: WorkTaskId,
        at: LogicalTime,
    ) -> Result<AuthorityBoundTaskProjectionSnapshot, NativeTaskRefusal> {
        let result = match &self.lease {
            Some(lease) => AuthorityBoundTaskProjectionSnapshot::observed_with_lease(
                authority,
                task,
                self.generation,
                self.phase,
                lease.clone(),
                at,
            ),
            None => AuthorityBoundTaskProjectionSnapshot::observed(
                authority,
                task,
                self.generation,
                self.phase,
                self.assignment,
                at,
            ),
        };
        result.map_err(|_| NativeTaskRefusal::Corrupt)
    }
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), NativeTaskRefusal> {
        out.extend_from_slice(&self.generation);
        out.push(phase(self.phase)?);
        match (&self.lease, self.assignment) {
            (None, TaskProjectionAssignment::Unassigned) => {
                out.push(0);
            }
            (Some(lease), _) => {
                out.push(1);
                out.extend_from_slice(lease.plan_id().as_bytes());
                out.extend_from_slice(&lease.assignee().value().to_be_bytes());
                out.extend_from_slice(lease.run_commitment().as_bytes());
                out.extend_from_slice(lease.previous_generation());
                out.extend_from_slice(lease.claimed_generation());
                out.extend_from_slice(&lease.claimed_at().value().to_be_bytes());
                out.extend_from_slice(&lease.expires_at().value().to_be_bytes());
                out.push(
                    u8::try_from(lease.reserved_surfaces().len())
                        .map_err(|_| NativeTaskRefusal::Limit)?,
                );
                for surface in lease.reserved_surfaces() {
                    if surface.kind() != PlanSurfaceKind::RepositoryPath {
                        return Err(NativeTaskRefusal::Binding);
                    }
                    put_digest(out, surface.selector())?;
                }
            }
            (
                None,
                TaskProjectionAssignment::Assigned {
                    run_id,
                    run_commitment,
                },
            ) => {
                out.push(2);
                out.extend_from_slice(&run_id.value().to_be_bytes());
                out.extend_from_slice(run_commitment.as_bytes());
            }
        }
        Ok(())
    }
    pub fn decode(input: &mut Input<'_>) -> Result<Self, NativeTaskRefusal> {
        let generation = input.array()?;
        if generation == [0; 32] {
            return Err(NativeTaskRefusal::Corrupt);
        }
        let phase = read_phase(input.byte()?)?;
        let (assignment, lease) = match input.byte()? {
            0 => (TaskProjectionAssignment::Unassigned, None),
            1 => {
                let plan = AgentChangePlanId::from_record(input.array()?);
                let run = RunId::new(u128::from_be_bytes(input.array()?));
                let commitment = IntentRunCommitment::from_record(input.array()?);
                let previous = input.array()?;
                let claimed = input.array()?;
                let at = LogicalTime::new(input.u64()?);
                let expiry = LogicalTime::new(input.u64()?);
                let count = usize::from(input.byte()?);
                if count == 0 || count > 64 {
                    return Err(NativeTaskRefusal::Corrupt);
                }
                let mut surfaces = Vec::with_capacity(count);
                for _ in 0..count {
                    surfaces.push(PlanSurface::new(
                        PlanSurfaceKind::RepositoryPath,
                        input.digest()?,
                    ));
                }
                let lease = TaskProjectionLease::observed(
                    plan, run, commitment, previous, claimed, surfaces, at, expiry,
                )
                .map_err(|_| NativeTaskRefusal::Corrupt)?;
                if claimed != generation {
                    return Err(NativeTaskRefusal::Corrupt);
                }
                (
                    TaskProjectionAssignment::assigned(run, commitment),
                    Some(lease),
                )
            }
            2 => {
                let run = RunId::new(u128::from_be_bytes(input.array()?));
                let raw_commitment = input.array()?;
                if raw_commitment == [0; 32] {
                    return Err(NativeTaskRefusal::Corrupt);
                }
                let commitment = IntentRunCommitment::from_record(raw_commitment);
                if !matches!(phase, TaskPhase::InProgress | TaskPhase::Rework) {
                    return Err(NativeTaskRefusal::Corrupt);
                }
                (TaskProjectionAssignment::assigned(run, commitment), None)
            }
            _ => return Err(NativeTaskRefusal::Corrupt),
        };
        if (phase == TaskPhase::Open
            && (lease.is_some() || assignment != TaskProjectionAssignment::Unassigned))
            || (phase == TaskPhase::InProgress
                && lease.is_none()
                && assignment == TaskProjectionAssignment::Unassigned)
        {
            return Err(NativeTaskRefusal::Corrupt);
        }
        Ok(Self {
            generation,
            phase,
            assignment,
            lease,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EntryKind {
    Standard,
    CrossHeadTransfer,
}

#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub kind: EntryKind,
    pub before: Row,
    pub after: Row,
    pub envelope: [u8; 32],
    pub transition: [u8; 32],
    pub inner_transition: [u8; 32],
    pub evidence: Digest,
    pub at: LogicalTime,
}
impl Entry {
    pub fn from_envelope(
        envelope: &TaskProjectionMutationEnvelope,
    ) -> Result<Self, NativeTaskRefusal> {
        Ok(Self {
            kind: EntryKind::Standard,
            before: Row::from_snapshot(envelope.before_snapshot())?,
            after: Row::from_snapshot(envelope.after_snapshot())?,
            envelope: *envelope.envelope_id().as_bytes(),
            transition: *envelope.transition_id().as_bytes(),
            inner_transition: envelope.inner_transition_id(),
            evidence: envelope.evidence_root(),
            at: envelope.transition_observed_at(),
        })
    }
    pub fn from_cross_head_transfer(
        envelope: &CrossHeadTaskTransferEnvelope,
    ) -> Result<Self, NativeTaskRefusal> {
        Ok(Self {
            kind: EntryKind::CrossHeadTransfer,
            before: Row::from_snapshot(envelope.receiver_predecessor())?,
            after: Row::from_snapshot(envelope.receiver_successor())?,
            envelope: *envelope.envelope_id().as_bytes(),
            transition: *envelope.acceptance_id().as_bytes(),
            inner_transition: *envelope.ancestry_receipt_id().as_bytes(),
            evidence: envelope.evidence_root(),
            at: envelope.transferred_at(),
        })
    }
    pub fn observation(
        &self,
        authority: &AuthorityReadReceipt,
        task: WorkTaskId,
        at: LogicalTime,
    ) -> Result<TaskProjectionPersistedState, NativeTaskRefusal> {
        if at < self.at {
            return Err(NativeTaskRefusal::Binding);
        }
        let snapshot = self.after.snapshot(authority, task, at)?;
        match self.kind {
            EntryKind::Standard => Ok(TaskProjectionPersistedState::new(
                snapshot,
                Some(self.transition),
                Some(self.inner_transition),
                Some(self.evidence),
            )),
            EntryKind::CrossHeadTransfer => Ok(TaskProjectionPersistedState::new(
                snapshot, None, None, None,
            )),
        }
    }
    pub fn cross_head_observation(
        &self,
        authority: &AuthorityReadReceipt,
        task: WorkTaskId,
        at: LogicalTime,
    ) -> Result<CrossHeadTaskTransferPersistedState, NativeTaskRefusal> {
        if at < self.at {
            return Err(NativeTaskRefusal::Binding);
        }
        let snapshot = self.after.snapshot(authority, task, at)?;
        match self.kind {
            EntryKind::Standard => Ok(CrossHeadTaskTransferPersistedState::new(
                snapshot, None, None, None, None,
            )),
            EntryKind::CrossHeadTransfer => Ok(CrossHeadTaskTransferPersistedState::new(
                snapshot,
                Some(CrossHeadTaskTransferEnvelopeId::from_record(self.envelope)),
                Some(AgentHandoffAcceptanceId::from_record(self.transition)),
                Some(
                    AuthorityHeadAncestryReceiptId::from_record(self.inner_transition)
                        .ok_or(NativeTaskRefusal::Corrupt)?,
                ),
                Some(self.evidence),
            )),
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, NativeTaskRefusal> {
        self.validate()?;
        let mut out = Vec::new();
        self.before.encode(&mut out)?;
        self.after.encode(&mut out)?;
        out.extend_from_slice(&self.envelope);
        out.extend_from_slice(&self.transition);
        out.extend_from_slice(&self.inner_transition);
        put_digest(&mut out, self.evidence)?;
        out.extend_from_slice(&self.at.value().to_be_bytes());
        if self.kind == EntryKind::CrossHeadTransfer {
            out.push(1);
        }
        if out.len() > MAX_RECORD_BYTES {
            return Err(NativeTaskRefusal::Limit);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, NativeTaskRefusal> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(NativeTaskRefusal::Limit);
        }
        let mut input = Input(bytes);
        let before = Row::decode(&mut input)?;
        let after = Row::decode(&mut input)?;
        let envelope = input.array()?;
        let transition = input.array()?;
        let inner_transition = input.array()?;
        let evidence = input.digest()?;
        let at = LogicalTime::new(input.u64()?);
        let kind = if after.lease.is_none()
            && matches!(after.assignment, TaskProjectionAssignment::Assigned { .. })
        {
            match input.byte()? {
                1 => EntryKind::CrossHeadTransfer,
                _ => return Err(NativeTaskRefusal::Corrupt),
            }
        } else {
            EntryKind::Standard
        };
        let value = Self {
            kind,
            before,
            after,
            envelope,
            transition,
            inner_transition,
            evidence,
            at,
        };
        input.finish()?;
        value.validate()?;
        if value.encode()? != bytes {
            return Err(NativeTaskRefusal::Corrupt);
        }
        Ok(value)
    }
    fn validate(&self) -> Result<(), NativeTaskRefusal> {
        if self.before.generation == self.after.generation
            || self.envelope == [0; 32]
            || self.transition == [0; 32]
            || self.inner_transition == [0; 32]
        {
            return Err(NativeTaskRefusal::Corrupt);
        }
        match (self.kind, &self.before.lease, &self.after.lease) {
            (EntryKind::Standard, None, Some(lease))
                if lease.previous_generation() == &self.before.generation
                    && lease.claimed_generation() == &self.after.generation
                    && lease.claimed_at() == self.at =>
            {
                match self.before.assignment {
                    TaskProjectionAssignment::Unassigned
                        if (self.before.phase == TaskPhase::Open
                            && self.after.phase == TaskPhase::InProgress)
                            || (self.before.phase == TaskPhase::Rework
                                && self.after.phase == TaskPhase::Rework) =>
                    {
                        Ok(())
                    }
                    TaskProjectionAssignment::Assigned {
                        run_id,
                        run_commitment,
                    } if lease.assignee() == run_id
                        && lease.run_commitment() == run_commitment
                        && self.before.phase == self.after.phase
                        && matches!(
                            self.before.phase,
                            TaskPhase::InProgress | TaskPhase::Rework
                        ) =>
                    {
                        Ok(())
                    }
                    _ => Err(NativeTaskRefusal::Corrupt),
                }
            }
            (EntryKind::Standard, Some(lease), None)
                if self.after.assignment == TaskProjectionAssignment::Unassigned
                    && self.at >= lease.claimed_at()
                    && matches!(self.after.phase, TaskPhase::Open | TaskPhase::Rework) =>
            {
                Ok(())
            }
            (EntryKind::CrossHeadTransfer, Some(lease), None)
                if self.at >= lease.claimed_at()
                    && self.after.phase == self.before.phase
                    && matches!(self.after.phase, TaskPhase::InProgress | TaskPhase::Rework) =>
            {
                match self.after.assignment {
                    TaskProjectionAssignment::Assigned {
                        run_id,
                        run_commitment,
                    } if lease.assignee() != run_id || lease.run_commitment() != run_commitment => {
                        Ok(())
                    }
                    _ => Err(NativeTaskRefusal::Corrupt),
                }
            }
            _ => Err(NativeTaskRefusal::Corrupt),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Header {
    pub repository: RepositoryId,
    pub sponsor: PrincipalId,
    pub definition: NativeTaskDefinition,
    pub created_at: LogicalTime,
}
impl Header {
    pub fn encode(&self) -> Result<Vec<u8>, NativeTaskRefusal> {
        let mut body = Vec::new();
        body.extend_from_slice(self.repository.as_bytes());
        body.extend_from_slice(self.sponsor.as_bytes());
        body.extend_from_slice(&self.created_at.value().to_be_bytes());
        put_bytes(&mut body, self.definition.encode())?;
        let mut out = MAGIC.to_vec();
        put_bytes(&mut out, &body)?;
        let root = sha256_digest(&out);
        out.extend_from_slice(&root);
        Ok(out)
    }
    pub fn decode(input: &mut Input<'_>) -> Result<(Self, NativeTaskPosition), NativeTaskRefusal> {
        if input.take(8)? != MAGIC {
            return Err(NativeTaskRefusal::Corrupt);
        }
        let body = input.bytes(MAX_DEFINITION_BYTES + 64)?;
        let root = input.array()?;
        let mut original = MAGIC.to_vec();
        put_bytes(&mut original, body)?;
        if sha256_digest(&original) != root {
            return Err(NativeTaskRefusal::Corrupt);
        }
        original.extend_from_slice(&root);
        let mut fields = Input(body);
        let header = Self {
            repository: RepositoryId::from_bytes(fields.array()?),
            sponsor: PrincipalId::from_bytes(fields.array()?),
            created_at: LogicalTime::new(fields.u64()?),
            definition: NativeTaskDefinition::parse(fields.bytes(MAX_DEFINITION_BYTES)?)?,
        };
        fields.finish()?;
        let encoded = header.encode()?;
        if encoded != original {
            return Err(NativeTaskRefusal::Corrupt);
        }
        Ok((
            header,
            NativeTaskPosition {
                entries: 0,
                bytes: encoded.len() as u64,
                digest: root,
            },
        ))
    }
    pub fn task_id(&self) -> WorkTaskId {
        let mut bytes = b"frankengit.native-task-id/v1\0".to_vec();
        bytes.extend_from_slice(self.repository.as_bytes());
        bytes.extend_from_slice(self.definition.name().as_bytes());
        WorkTaskId::from_bytes(sha256_digest(&bytes))
    }
    pub const fn initial(origin: [u8; 32]) -> Row {
        Row {
            generation: origin,
            phase: TaskPhase::Open,
            assignment: TaskProjectionAssignment::Unassigned,
            lease: None,
        }
    }
}

pub(super) fn frame(
    position: NativeTaskPosition,
    payload: &[u8],
) -> Result<(Vec<u8>, NativeTaskPosition), NativeTaskRefusal> {
    if payload.len() > MAX_RECORD_BYTES {
        return Err(NativeTaskRefusal::Limit);
    }
    let entries = position
        .entries
        .checked_add(1)
        .ok_or(NativeTaskRefusal::Limit)?;
    let mut preimage = b"frankengit.native-task-frame/v1\0".to_vec();
    preimage.extend_from_slice(&position.digest);
    preimage.extend_from_slice(&entries.to_be_bytes());
    preimage.extend_from_slice(payload);
    let digest = sha256_digest(&preimage);
    let mut bytes = Vec::with_capacity(payload.len() + 68);
    put_bytes(&mut bytes, payload)?;
    bytes.extend_from_slice(&position.digest);
    bytes.extend_from_slice(&digest);
    let count = position
        .bytes
        .checked_add(bytes.len() as u64)
        .ok_or(NativeTaskRefusal::Limit)?;
    Ok((
        bytes,
        NativeTaskPosition {
            entries,
            bytes: count,
            digest,
        },
    ))
}

pub(super) const fn phase(phase: TaskPhase) -> Result<u8, NativeTaskRefusal> {
    match phase {
        TaskPhase::Open => Ok(1),
        TaskPhase::InProgress => Ok(2),
        TaskPhase::Rework => Ok(3),
        _ => Err(NativeTaskRefusal::Binding),
    }
}
pub(super) const fn read_phase(byte: u8) -> Result<TaskPhase, NativeTaskRefusal> {
    match byte {
        1 => Ok(TaskPhase::Open),
        2 => Ok(TaskPhase::InProgress),
        3 => Ok(TaskPhase::Rework),
        _ => Err(NativeTaskRefusal::Corrupt),
    }
}
pub(super) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), NativeTaskRefusal> {
    out.extend_from_slice(
        &u32::try_from(bytes.len())
            .map_err(|_| NativeTaskRefusal::Limit)?
            .to_be_bytes(),
    );
    out.extend_from_slice(bytes);
    Ok(())
}
pub(super) fn put_digest(out: &mut Vec<u8>, digest: Digest) -> Result<(), NativeTaskRefusal> {
    if digest.algorithm() != fgit_crypto::DigestAlgorithm::Sha256.id()
        || digest.bytes().as_bytes().len() != 32
    {
        return Err(NativeTaskRefusal::Binding);
    }
    out.extend_from_slice(&digest.algorithm().code_point().to_be_bytes());
    put_bytes(out, digest.bytes().as_bytes())
}
pub(super) struct Input<'a>(pub &'a [u8]);
impl<'a> Input<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], NativeTaskRefusal> {
        let bytes = self.0.get(..n).ok_or(NativeTaskRefusal::Corrupt)?;
        self.0 = &self.0[n..];
        Ok(bytes)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], NativeTaskRefusal> {
        self.take(N)?
            .try_into()
            .map_err(|_| NativeTaskRefusal::Corrupt)
    }
    pub fn byte(&mut self) -> Result<u8, NativeTaskRefusal> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u64(&mut self) -> Result<u64, NativeTaskRefusal> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8], NativeTaskRefusal> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > max {
            return Err(NativeTaskRefusal::Limit);
        }
        self.take(n)
    }
    pub fn digest(&mut self) -> Result<Digest, NativeTaskRefusal> {
        let algorithm = DigestAlgorithmId::try_new(u16::from_be_bytes(self.array()?))
            .map_err(|_| NativeTaskRefusal::Corrupt)?;
        let bytes =
            DigestBytes::try_new(self.bytes(64)?).map_err(|_| NativeTaskRefusal::Corrupt)?;
        if algorithm != fgit_crypto::DigestAlgorithm::Sha256.id() || bytes.as_bytes().len() != 32 {
            return Err(NativeTaskRefusal::Corrupt);
        }
        Ok(Digest::new(algorithm, bytes))
    }
    pub const fn finish(self) -> Result<(), NativeTaskRefusal> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(NativeTaskRefusal::Corrupt)
        }
    }
}
