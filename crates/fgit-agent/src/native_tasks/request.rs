use super::codec::{self, Entry, Input, put_bytes, put_digest};
use super::{
    MAX_DEFINITION_BYTES, MAX_REQUEST_BYTES, NativeTaskDefinition, NativeTaskPosition,
    NativeTaskRefusal, NativeTaskStore,
};
use crate::{
    IntentRun, IntentRunCommitment, LogicalTime, RunId, TaskPhase, TaskProjectionAssignment,
    TaskProjectionMutationEnvelope, run_checkpoint::RunCheckpoint,
};
use fgit_authority::AuthenticatedHead;
use fgit_crypto::sha256_digest;
use fgit_types::{Digest, PrincipalId, RepositoryId};

/// Immutable original request, saved separately before task mutation. Decoding
/// is not authentication: the host must check independent request/run pins and
/// restore the original RunCheckpoint against its actual authority backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTaskClaimRequest {
    pub(super) definition: NativeTaskDefinition,
    pub(super) repository: RepositoryId,
    pub(super) sponsor: PrincipalId,
    pub(super) origin: [u8; 32],
    pub(super) before_position: NativeTaskPosition,
    pub(super) claimed_position: NativeTaskPosition,
    pub(super) previous_generation: [u8; 32],
    pub(super) previous_phase: TaskPhase,
    pub(super) previous_assignment: TaskProjectionAssignment,
    pub(super) claimed_at: LogicalTime,
    pub(super) expires_at: LogicalTime,
    pub(super) approval: Digest,
    pub(super) checkpoint: RunCheckpoint,
    pub(super) envelope: [u8; 32],
    identity: [u8; 32],
}
impl NativeTaskClaimRequest {
    pub fn encode(&self) -> Result<Vec<u8>, NativeTaskRefusal> {
        let mut bytes = match self.previous_assignment {
            TaskProjectionAssignment::Unassigned => b"FGTREQ01".to_vec(),
            TaskProjectionAssignment::Assigned { .. } => b"FGTREQ02".to_vec(),
        };
        bytes.extend_from_slice(self.repository.as_bytes());
        bytes.extend_from_slice(self.sponsor.as_bytes());
        bytes.extend_from_slice(&self.origin);
        position(&mut bytes, self.before_position);
        position(&mut bytes, self.claimed_position);
        bytes.extend_from_slice(&self.previous_generation);
        bytes.push(codec::phase(self.previous_phase)?);
        if let TaskProjectionAssignment::Assigned {
            run_id,
            run_commitment,
        } = self.previous_assignment
        {
            bytes.extend_from_slice(&run_id.value().to_be_bytes());
            bytes.extend_from_slice(run_commitment.as_bytes());
        }
        bytes.extend_from_slice(&self.claimed_at.value().to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.value().to_be_bytes());
        put_digest(&mut bytes, self.approval)?;
        put_bytes(&mut bytes, self.definition.encode())?;
        put_bytes(
            &mut bytes,
            &self
                .checkpoint
                .encode()
                .map_err(|_| NativeTaskRefusal::Control("run checkpoint"))?,
        )?;
        bytes.extend_from_slice(&self.envelope);
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(NativeTaskRefusal::Limit);
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, NativeTaskRefusal> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(NativeTaskRefusal::Limit);
        }
        let mut input = Input(bytes);
        let assigned_v2 = match input.take(8)? {
            b"FGTREQ01" => false,
            b"FGTREQ02" => true,
            _ => return Err(NativeTaskRefusal::Corrupt),
        };
        let repository = RepositoryId::from_bytes(input.array()?);
        let sponsor = PrincipalId::from_bytes(input.array()?);
        let origin = input.array()?;
        let before_position = read_position(&mut input)?;
        let claimed_position = read_position(&mut input)?;
        let previous_generation = input.array()?;
        let previous_phase = codec::read_phase(input.byte()?)?;
        let previous_assignment = if assigned_v2 {
            let run_id = RunId::new(u128::from_be_bytes(input.array()?));
            let raw_commitment = input.array()?;
            if raw_commitment == [0; 32] {
                return Err(NativeTaskRefusal::Corrupt);
            }
            TaskProjectionAssignment::assigned(
                run_id,
                IntentRunCommitment::from_record(raw_commitment),
            )
        } else {
            TaskProjectionAssignment::Unassigned
        };
        let value = Self {
            repository,
            sponsor,
            origin,
            before_position,
            claimed_position,
            previous_generation,
            previous_phase,
            previous_assignment,
            claimed_at: LogicalTime::new(input.u64()?),
            expires_at: LogicalTime::new(input.u64()?),
            approval: input.digest()?,
            definition: NativeTaskDefinition::parse(input.bytes(MAX_DEFINITION_BYTES)?)?,
            checkpoint: RunCheckpoint::decode(input.bytes(MAX_REQUEST_BYTES)?)
                .map_err(|_| NativeTaskRefusal::Corrupt)?,
            envelope: input.array()?,
            identity: sha256_digest(bytes),
        };
        input.finish()?;
        let valid_phase = if assigned_v2 {
            matches!(
                value.previous_phase,
                TaskPhase::InProgress | TaskPhase::Rework
            )
        } else {
            matches!(value.previous_phase, TaskPhase::Open | TaskPhase::Rework)
        };
        if !valid_phase
            || value.expires_at <= value.claimed_at
            || value.previous_generation == [0; 32]
            || value.origin == [0; 32]
            || value.envelope == [0; 32]
            || value.before_position.entries.checked_add(1) != Some(value.claimed_position.entries)
            || value.before_position.bytes >= value.claimed_position.bytes
            || value.encode()? != bytes
        {
            return Err(NativeTaskRefusal::Corrupt);
        }
        Ok(value)
    }
    #[must_use]
    pub const fn request_id(&self) -> [u8; 32] {
        self.identity
    }
    #[must_use]
    pub fn expected_run(&self) -> [u8; 32] {
        *self.checkpoint.claimed_run_commitment()
    }
    #[must_use]
    pub const fn checkpoint(&self) -> &RunCheckpoint {
        &self.checkpoint
    }
    #[must_use]
    pub const fn before_position(&self) -> NativeTaskPosition {
        self.before_position
    }
    #[must_use]
    pub const fn claimed_position(&self) -> NativeTaskPosition {
        self.claimed_position
    }
    #[must_use]
    pub const fn sponsor(&self) -> PrincipalId {
        self.sponsor
    }
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }
    #[must_use]
    pub const fn claimed_at(&self) -> LogicalTime {
        self.claimed_at
    }
    #[must_use]
    pub const fn expires_at(&self) -> LogicalTime {
        self.expires_at
    }
    #[must_use]
    pub fn definition(&self) -> &NativeTaskDefinition {
        &self.definition
    }
}
impl NativeTaskStore<'_> {
    pub fn prepare_claim(
        &mut self,
        run: &IntentRun,
        authenticated: &AuthenticatedHead,
        expected_generation: [u8; 32],
        approval_root: Digest,
        expires_at: LogicalTime,
    ) -> Result<NativeTaskClaimRequest, NativeTaskRefusal> {
        self.reload()?;
        let row = self.row();
        if row.generation != expected_generation {
            return Err(NativeTaskRefusal::Generation);
        }
        if row.lease.is_some() {
            return Err(NativeTaskRefusal::Claimed);
        }
        if let TaskProjectionAssignment::Assigned {
            run_id,
            run_commitment,
        } = row.assignment
        {
            let actual_commitment = run.commitment().map_err(|_| NativeTaskRefusal::Binding)?;
            if run.run_id() != run_id || actual_commitment != run_commitment {
                return Err(NativeTaskRefusal::Binding);
            }
        }
        if run.authority_read_receipt() != Some(&self.authority) {
            return Err(NativeTaskRefusal::Binding);
        }
        let claimed_at = (self.clock)()?;
        let checkpoint = RunCheckpoint::capture(run, authenticated)
            .map_err(|_| NativeTaskRefusal::Control("run checkpoint"))?;
        let mut request = NativeTaskClaimRequest {
            definition: self.header.definition.clone(),
            repository: self.header.repository,
            sponsor: self.header.sponsor,
            origin: self.origin,
            before_position: self.position,
            claimed_position: self.position,
            previous_generation: row.generation,
            previous_phase: row.phase,
            previous_assignment: row.assignment,
            claimed_at,
            expires_at,
            approval: approval_root,
            checkpoint,
            envelope: [0; 32],
            identity: [0; 32],
        };
        let control = super::control::build(&request, run)?;
        let envelope = TaskProjectionMutationEnvelope::from_claim(&control.application)
            .map_err(|_| NativeTaskRefusal::Control("claim envelope"))?;
        request.envelope = *envelope.envelope_id().as_bytes();
        let (_, position) =
            codec::frame(self.position, &Entry::from_envelope(&envelope)?.encode()?)?;
        if position.entries > super::MAX_JOURNAL_ENTRIES
            || position.bytes > super::MAX_JOURNAL_BYTES as u64
        {
            return Err(NativeTaskRefusal::Limit);
        }
        request.claimed_position = position;
        request.identity = sha256_digest(&request.encode()?);
        Ok(request)
    }
}
fn position(out: &mut Vec<u8>, value: NativeTaskPosition) {
    out.extend_from_slice(&value.entries.to_be_bytes());
    out.extend_from_slice(&value.bytes.to_be_bytes());
    out.extend_from_slice(&value.digest);
}
fn read_position(input: &mut Input<'_>) -> Result<NativeTaskPosition, NativeTaskRefusal> {
    let value = NativeTaskPosition {
        entries: input.u64()?,
        bytes: input.u64()?,
        digest: input.array()?,
    };
    if value.entries > super::MAX_JOURNAL_ENTRIES
        || value.bytes > super::MAX_JOURNAL_BYTES as u64
        || value.digest == [0; 32]
    {
        return Err(NativeTaskRefusal::Limit);
    }
    Ok(value)
}
