use super::codec::{self, Entry, Input, put_bytes, put_digest};
use super::context::{self, RetainedContext};
use super::{
    MAX_CLAIM_CONTEXT_BYTES, MAX_DEFINITION_BYTES, MAX_REQUEST_BYTES, NativeTaskDefinition,
    NativeTaskPosition, NativeTaskRefusal, NativeTaskStore,
};
use crate::{
    ContextPacket, IntentRun, IntentRunCommitment, LogicalTime, RunId, TaskPhase,
    TaskProjectionAssignment, TaskProjectionMutationEnvelope, run_checkpoint::RunCheckpoint,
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
    pub(super) contexts: Vec<RetainedContext>,
    pub(super) envelope: [u8; 32],
    identity: [u8; 32],
}
impl NativeTaskClaimRequest {
    pub fn encode(&self) -> Result<Vec<u8>, NativeTaskRefusal> {
        // One tag per field layout, so each request has one canonical encoding:
        // v1 is the legacy form; v2 adds a non-empty context set; v3 adds the
        // previous assignment; v4 adds both. An empty context set never uses v2/v4.
        let assigned = matches!(
            self.previous_assignment,
            TaskProjectionAssignment::Assigned { .. }
        );
        let mut bytes = match (assigned, self.contexts.is_empty()) {
            (false, true) => b"FGTREQ01".to_vec(),
            (false, false) => b"FGTREQ02".to_vec(),
            (true, true) => b"FGTREQ03".to_vec(),
            (true, false) => b"FGTREQ04".to_vec(),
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
        if !self.contexts.is_empty() {
            put_bytes(&mut bytes, &context::encode(&self.contexts)?)?;
        }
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
        let (assigned, with_context) = match input.take(8)? {
            b"FGTREQ01" => (false, false),
            b"FGTREQ02" => (false, true),
            b"FGTREQ03" => (true, false),
            b"FGTREQ04" => (true, true),
            _ => return Err(NativeTaskRefusal::Corrupt),
        };
        let repository = RepositoryId::from_bytes(input.array()?);
        let sponsor = PrincipalId::from_bytes(input.array()?);
        let origin = input.array()?;
        let before_position = read_position(&mut input)?;
        let claimed_position = read_position(&mut input)?;
        let previous_generation = input.array()?;
        let previous_phase = codec::read_phase(input.byte()?)?;
        let previous_assignment = if assigned {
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
            contexts: if with_context {
                context::decode(input.bytes(MAX_CLAIM_CONTEXT_BYTES)?)?
            } else {
                Vec::new()
            },
            envelope: input.array()?,
            identity: sha256_digest(bytes),
        };
        input.finish()?;
        let valid_phase = if assigned {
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
    /// Rebuilds the retained packets only under the exact original restored
    /// run. A decoded request alone is not an authenticated source receipt;
    /// callers must independently check request/run pins and restore checkpoint
    /// custody before presenting these packets as authorized observations.
    pub fn context_packets(
        &self,
        run: &IntentRun,
    ) -> Result<Vec<ContextPacket>, NativeTaskRefusal> {
        if run.run_id() != self.checkpoint.run_id()
            || run
                .commitment()
                .map_err(|_| NativeTaskRefusal::Binding)?
                .as_bytes()
                != &self.expected_run()
        {
            return Err(NativeTaskRefusal::Binding);
        }
        if self.contexts.is_empty() {
            Ok(Vec::new())
        } else {
            context::restore(run, &self.contexts)
        }
    }
    #[must_use]
    pub const fn context_packet_count(&self) -> usize {
        self.contexts.len()
    }
    /// Claimed packet IDs in canonical order; authentication requires the
    /// original run and context_packets, not these transport-level labels.
    #[must_use]
    pub fn context_packet_ids(&self) -> Vec<[u8; 32]> {
        self.contexts.iter().map(|value| value.packet_id).collect()
    }
    /// Exact native lineage/generation/span/omission evidence bytes, paired
    /// with context_packet_ids. Bytes remain untrusted after decoding alone.
    #[must_use]
    pub fn context_evidence(&self) -> Vec<&[u8]> {
        self.contexts
            .iter()
            .map(|value| value.evidence.as_slice())
            .collect()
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
        self.prepare_claim_retained(
            run,
            authenticated,
            expected_generation,
            approval_root,
            expires_at,
            Vec::new(),
        )
    }

    /// Prepares a claim grounded in already authorized, original-run context.
    /// Retrieval is a separate bounded host read: this API never acquires a new
    /// run, read grant, budget, source generation, or effect. Every packet must
    /// name the complete original run as its request intent and commit to the
    /// corresponding exact native evidence bytes. Save the resulting request
    /// and independent identity before attempting any task mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_claim_with_context(
        &mut self,
        run: &IntentRun,
        authenticated: &AuthenticatedHead,
        expected_generation: [u8; 32],
        approval_root: Digest,
        expires_at: LogicalTime,
        packets: &[ContextPacket],
        evidence: &[Vec<u8>],
    ) -> Result<NativeTaskClaimRequest, NativeTaskRefusal> {
        (self.clock)()?;
        let retained = context::capture(run, packets, evidence)?;
        self.prepare_claim_retained(
            run,
            authenticated,
            expected_generation,
            approval_root,
            expires_at,
            retained,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_claim_retained(
        &mut self,
        run: &IntentRun,
        authenticated: &AuthenticatedHead,
        expected_generation: [u8; 32],
        approval_root: Digest,
        expires_at: LogicalTime,
        contexts: Vec<RetainedContext>,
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
            contexts,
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
