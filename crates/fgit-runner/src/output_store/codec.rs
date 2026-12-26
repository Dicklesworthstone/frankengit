//! Bounded operation codec. Decoding never accepts a serialized cache map.
use super::{
    Operation, OutputStoreLimits, OutputStoreRefusal, RetainedOutputExecution, checkpoint,
};
use crate::{
    BuildCommand, BuildInputCapsule, CacheNamespace, CheckOutcome, CheckReceipt,
    CheckReceiptFormat, Commitment, ContainmentFailureKind, DeterminismDeclaration,
    EnvironmentBinding, ExecutionRunId, LogRedactionReceipt, LoweredWorkflowStep, MAX_ARTIFACTS,
    MAX_COMMAND_ARGUMENTS, MAX_ENVIRONMENT_BINDINGS, MAX_RUNNER_TEXT_BYTES, MAX_SECRET_LEASES,
    MAX_SOURCE_OBJECTS, ResourceDimension, ResourceMeasurement, ResourceUsage, ReuseClass,
    ReuseKey, ReusePolicy, RunnerText, SourceObject, SpotCheckSchedule, SubstrateObservation,
    SubstrateRefusal, TrustDomain, VerificationLane, WorkflowStepDeclaration,
    has_duplicate_commitment, receipt_evidence_parts,
};
use fgit_codec::{DecodeLimits, decode_body};
use fgit_crypto::{Digest, DigestAlgorithm, DigestBytes};
use fgit_evidence::{EvidenceRecord, EvidenceRecordBody};
use fgit_resource::OpaqueHandle;
use fgit_resource::kinds::{
    ContainmentClass, NetworkPolicy, RunnerFinished, RunnerReaped, RunnerRequest, SandboxProfile,
};
use std::io::ErrorKind;

const MAX_POLICY_STEPS: usize = 1024;
const RECEIPT_SIDECAR_MAGIC: &[u8; 8] = b"FGRC0001";

pub(super) fn validate_policy(policy: &ReusePolicy) -> Result<(), OutputStoreRefusal> {
    if policy.permitted_steps.len() > MAX_POLICY_STEPS {
        return Err(OutputStoreRefusal::JournalFull);
    }
    Ok(())
}

pub(super) fn policy_bytes(policy: &ReusePolicy) -> usize {
    64 + policy
        .permitted_steps
        .iter()
        .map(|step| 4 + step.as_str().len())
        .sum::<usize>()
}

// Conservative allocation preflight before cloning a caller's complete batch.
pub(super) fn execution_bytes(
    capsule: &BuildInputCapsule,
    run: &ExecutionRunId,
    receipt: &CheckReceipt,
) -> usize {
    512 + capsule.source_objects().len() * 40
        + capsule.toolchain().as_str().len()
        + capsule.command().program().as_str().len()
        + capsule
            .command()
            .arguments()
            .iter()
            .map(|s| 4 + s.as_str().len())
            .sum::<usize>()
        + capsule
            .environment()
            .iter()
            .map(|binding| 8 + binding.name().as_str().len() + binding.value().as_str().len())
            .sum::<usize>()
        + run.as_text().as_str().len()
        + receipt.artifacts().len() * 32
        + receipt.evidence().frame().len()
}

const fn is_v1_receipt(receipt: &CheckReceipt) -> bool {
    receipt.is_legacy_v1()
        && matches!(receipt.sandbox_profile(), SandboxProfile::ProcessIsolated)
        && matches!(receipt.network_policy(), NetworkPolicy::Denied)
        && receipt.usage().all_measured()
}

#[cfg(test)]
pub(super) fn encode_legacy_v1_for_test(
    operation: &Operation,
    limits: OutputStoreLimits,
    live: &dyn Fn() -> bool,
) -> Result<Vec<u8>, OutputStoreRefusal> {
    let mut out = Output {
        bytes: Vec::new(),
        maximum: limits.record_bytes,
        live,
    };
    match operation {
        Operation::Record {
            trust,
            step,
            policy,
            execution,
        } => {
            out.byte(1)?;
            out.text(trust.name())?;
            out.step(step)?;
            out.policy(policy)?;
            out.execution(execution, trust, false)?;
        }
        Operation::SpotCheck { key, execution } => {
            out.byte(2)?;
            out.text(key.trust_domain().name())?;
            out.commitment(key.capsule_id().commitment())?;
            out.text(key.step_id())?;
            out.execution(execution, key.trust_domain(), false)?;
        }
        Operation::Reverify {
            class,
            expected_negative,
            step,
            policy,
            executions,
        } => {
            out.byte(3)?;
            out.text(class.trust_domain().name())?;
            out.text(class.step_id())?;
            out.commitment(*expected_negative)?;
            out.step(step)?;
            out.policy(policy)?;
            out.count(executions.len(), limits.entries)?;
            for execution in executions {
                out.execution(execution, class.trust_domain(), false)?;
            }
        }
    }
    Ok(out.bytes)
}

pub(super) fn encode(
    operation: &Operation,
    limits: OutputStoreLimits,
    live: &dyn Fn() -> bool,
) -> Result<Vec<u8>, OutputStoreRefusal> {
    let mut out = Output {
        bytes: Vec::new(),
        maximum: limits.record_bytes,
        live,
    };
    match operation {
        Operation::Record {
            trust,
            step,
            policy,
            execution,
        } => {
            let v2 = !is_v1_receipt(&execution.receipt);
            out.byte(if v2 { 4 } else { 1 })?;
            out.text(trust.name())?;
            out.step(step)?;
            out.policy(policy)?;
            out.execution(execution, trust, v2)?;
        }
        Operation::SpotCheck { key, execution } => {
            let v2 = !is_v1_receipt(&execution.receipt);
            out.byte(if v2 { 5 } else { 2 })?;
            out.text(key.trust_domain().name())?;
            out.commitment(key.capsule_id().commitment())?;
            out.text(key.step_id())?;
            out.execution(execution, key.trust_domain(), v2)?;
        }
        Operation::Reverify {
            class,
            expected_negative,
            step,
            policy,
            executions,
        } => {
            let v2 = executions.iter().any(|e| !is_v1_receipt(&e.receipt));
            out.byte(if v2 { 6 } else { 3 })?;
            out.text(class.trust_domain().name())?;
            out.text(class.step_id())?;
            out.commitment(*expected_negative)?;
            out.step(step)?;
            out.policy(policy)?;
            out.count(executions.len(), limits.entries)?;
            for execution in executions {
                out.execution(execution, class.trust_domain(), v2)?;
            }
        }
    }
    Ok(out.bytes)
}

pub(super) fn decode(
    bytes: &[u8],
    limits: OutputStoreLimits,
    live: &dyn Fn() -> bool,
) -> Result<Operation, OutputStoreRefusal> {
    let mut input = Input { bytes, live };
    let operation = match input.byte()? {
        tag @ (1 | 4) => {
            let v2 = tag == 4;
            let trust = TrustDomain::new(input.text()?);
            let step = input.step()?;
            let policy = input.policy()?;
            let execution = input.execution(&trust, v2)?;
            Operation::Record {
                trust,
                step,
                policy,
                execution,
            }
        }
        tag @ (2 | 5) => {
            let v2 = tag == 5;
            let trust = TrustDomain::new(input.text()?);
            let capsule = crate::CapsuleId(input.commitment()?);
            let step = input.text()?;
            let execution = input.execution(&trust, v2)?;
            Operation::SpotCheck {
                key: ReuseKey::new(trust, capsule, step),
                execution,
            }
        }
        tag @ (3 | 6) => {
            let v2 = tag == 6;
            let class = ReuseClass {
                trust_domain: TrustDomain::new(input.text()?),
                step_id: input.text()?,
            };
            let expected_negative = input.commitment()?;
            let step = input.step()?;
            let policy = input.policy()?;
            let count = input.count(limits.entries, 1)?;
            let mut executions = Vec::with_capacity(count);
            for _ in 0..count {
                executions.push(input.execution(class.trust_domain(), v2)?);
            }
            Operation::Reverify {
                class,
                expected_negative,
                step,
                policy,
                executions,
            }
        }
        _ => return Err(OutputStoreRefusal::CorruptJournal),
    };
    if !input.bytes.is_empty() || encode(&operation, limits, live)? != bytes {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    Ok(operation)
}

/// Encodes one verified [`RetainedOutputExecution`] into a self-contained,
/// canonical, trust-domain-bound sidecar payload (`FGRC0001`).
///
/// Used to retain honest [`CheckReceipt`] evidence for non-cacheable
/// observations (failed/cancelled/timed-out runs and log-stream receipts
/// companion to artifact runs) without admitting them into [`OutputStore`]
/// reuse state.
pub(super) fn encode_retained_receipt(
    trust: &TrustDomain,
    execution: &RetainedOutputExecution,
    limits: OutputStoreLimits,
    live: &dyn Fn() -> bool,
) -> Result<Vec<u8>, OutputStoreRefusal> {
    let mut out = Output {
        bytes: Vec::new(),
        maximum: limits.record_bytes,
        live,
    };
    let v2 = !is_v1_receipt(&execution.receipt);
    out.raw(RECEIPT_SIDECAR_MAGIC)?;
    out.byte(if v2 { 2 } else { 1 })?;
    out.text(trust.name())?;
    out.execution(execution, trust, v2)?;
    Ok(out.bytes)
}

/// Decodes and verifies a canonical [`encode_retained_receipt`] sidecar payload
/// against `expected_trust`, refusing trust-domain mismatches, non-canonical
/// bytes, trailing data, or tampered evidence commitments.
pub(super) fn decode_retained_receipt(
    expected_trust: &TrustDomain,
    bytes: &[u8],
    limits: OutputStoreLimits,
    live: &dyn Fn() -> bool,
) -> Result<RetainedOutputExecution, OutputStoreRefusal> {
    if bytes.len() > limits.record_bytes {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    let mut input = Input { bytes, live };
    if input.take(RECEIPT_SIDECAR_MAGIC.len())? != RECEIPT_SIDECAR_MAGIC {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    let v2 = match input.byte()? {
        1 => false,
        2 => true,
        _ => return Err(OutputStoreRefusal::CorruptJournal),
    };
    let trust = TrustDomain::new(input.text()?);
    if &trust != expected_trust {
        return Err(OutputStoreRefusal::ScopeMismatch);
    }
    let execution = input.execution(&trust, v2)?;
    if !input.bytes.is_empty()
        || encode_retained_receipt(&trust, &execution, limits, live)? != bytes
    {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    Ok(execution)
}

struct Output<'a> {
    bytes: Vec<u8>,
    maximum: usize,
    live: &'a dyn Fn() -> bool,
}
impl Output<'_> {
    fn raw(&mut self, bytes: &[u8]) -> Result<(), OutputStoreRefusal> {
        checkpoint(self.live)?;
        if bytes.len() > self.maximum.saturating_sub(self.bytes.len()) {
            return Err(OutputStoreRefusal::JournalFull);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    fn byte(&mut self, value: u8) -> Result<(), OutputStoreRefusal> {
        self.raw(&[value])
    }
    fn u16(&mut self, value: u16) -> Result<(), OutputStoreRefusal> {
        self.raw(&value.to_be_bytes())
    }
    fn u32(&mut self, value: u32) -> Result<(), OutputStoreRefusal> {
        self.raw(&value.to_be_bytes())
    }
    fn u64(&mut self, value: u64) -> Result<(), OutputStoreRefusal> {
        self.raw(&value.to_be_bytes())
    }
    fn count(&mut self, count: usize, maximum: usize) -> Result<(), OutputStoreRefusal> {
        if count > maximum {
            return Err(OutputStoreRefusal::JournalFull);
        }
        self.u32(u32::try_from(count).map_err(|_| OutputStoreRefusal::JournalFull)?)
    }
    fn blob(&mut self, bytes: &[u8], maximum: usize) -> Result<(), OutputStoreRefusal> {
        self.count(bytes.len(), maximum)?;
        self.raw(bytes)
    }
    fn text(&mut self, text: &RunnerText) -> Result<(), OutputStoreRefusal> {
        self.blob(text.as_str().as_bytes(), MAX_RUNNER_TEXT_BYTES)
    }
    fn commitment(&mut self, value: Commitment) -> Result<(), OutputStoreRefusal> {
        self.raw(value.digest().bytes().as_bytes())
    }
    fn step(&mut self, step: &LoweredWorkflowStep) -> Result<(), OutputStoreRefusal> {
        self.text(step.step_id())?;
        self.byte(match step.determinism() {
            DeterminismDeclaration::DeclaredDeterministic => 0,
            DeterminismDeclaration::DeclaredNondeterministic => 1,
        })
    }
    fn policy(&mut self, policy: &ReusePolicy) -> Result<(), OutputStoreRefusal> {
        validate_policy(policy)?;
        self.byte(match policy.verification_lane() {
            VerificationLane::Incremental => 0,
            VerificationLane::ReleaseVerification => 1,
        })?;
        self.count(policy.permitted_steps.len(), MAX_POLICY_STEPS)?;
        for step in &policy.permitted_steps {
            self.text(step)?;
        }
        self.u16(policy.spot_checks.numerator)?;
        self.u16(policy.spot_checks.denominator)?;
        self.commitment(policy.spot_checks.selection_seed)
    }
    fn capsule(&mut self, capsule: &BuildInputCapsule) -> Result<(), OutputStoreRefusal> {
        self.commitment(capsule.authority_head())?;
        self.count(capsule.source_objects().len(), MAX_SOURCE_OBJECTS)?;
        for source in capsule.source_objects() {
            self.commitment(source.commitment())?;
            self.u64(source.byte_len())?;
        }
        self.commitment(capsule.dependency_lock())?;
        self.text(capsule.toolchain())?;
        self.text(capsule.command().program())?;
        self.count(capsule.command().arguments().len(), MAX_COMMAND_ARGUMENTS)?;
        for argument in capsule.command().arguments() {
            self.text(argument)?;
        }
        self.count(capsule.environment().len(), MAX_ENVIRONMENT_BINDINGS)?;
        for binding in capsule.environment() {
            self.text(binding.name())?;
            self.text(binding.value())?;
        }
        Ok(())
    }
    fn execution(
        &mut self,
        execution: &RetainedOutputExecution,
        trust: &TrustDomain,
        v2: bool,
    ) -> Result<(), OutputStoreRefusal> {
        validate_receipt(&execution.capsule, trust, &execution.receipt)?;
        self.capsule(&execution.capsule)?;
        self.text(execution.run_id.as_text())?;
        self.receipt(&execution.receipt, v2)
    }
    fn receipt(&mut self, receipt: &CheckReceipt, v2: bool) -> Result<(), OutputStoreRefusal> {
        if v2 {
            self.byte(sandbox_code(receipt.sandbox_profile()))?;
            self.byte(network_code(receipt.network_policy()))?;
        }
        self.u64(receipt.logical_order())?;
        self.outcome(receipt.outcome())?;
        let usage = receipt.usage();
        if v2 {
            let mut mask = 0_u8;
            if usage.cpu_micros.is_measured() {
                mask |= 1 << 0;
            }
            if usage.memory_bytes.is_measured() {
                mask |= 1 << 1;
            }
            if usage.disk_bytes.is_measured() {
                mask |= 1 << 2;
            }
            if usage.network_bytes.is_measured() {
                mask |= 1 << 3;
            }
            if usage.processes.is_measured() {
                mask |= 1 << 4;
            }
            if usage.wall_clock_millis.is_measured() {
                mask |= 1 << 5;
            }
            self.byte(mask)?;
            if let ResourceMeasurement::Measured(value) = usage.cpu_micros {
                self.u64(value)?;
            }
            if let ResourceMeasurement::Measured(value) = usage.memory_bytes {
                self.u64(value)?;
            }
            if let ResourceMeasurement::Measured(value) = usage.disk_bytes {
                self.u64(value)?;
            }
            if let ResourceMeasurement::Measured(value) = usage.network_bytes {
                self.u64(value)?;
            }
            if let ResourceMeasurement::Measured(value) = usage.processes {
                self.u32(value)?;
            }
            if let ResourceMeasurement::Measured(value) = usage.wall_clock_millis {
                self.u64(value)?;
            }
        } else {
            let (
                ResourceMeasurement::Measured(cpu_micros),
                ResourceMeasurement::Measured(memory_bytes),
                ResourceMeasurement::Measured(disk_bytes),
                ResourceMeasurement::Measured(network_bytes),
                ResourceMeasurement::Measured(processes),
                ResourceMeasurement::Measured(wall_clock_millis),
            ) = (
                usage.cpu_micros,
                usage.memory_bytes,
                usage.disk_bytes,
                usage.network_bytes,
                usage.processes,
                usage.wall_clock_millis,
            )
            else {
                return Err(OutputStoreRefusal::UnsupportedReceipt);
            };
            for value in [cpu_micros, memory_bytes, disk_bytes, network_bytes] {
                self.u64(value)?;
            }
            self.u32(processes)?;
            self.u64(wall_clock_millis)?;
        }
        self.count(receipt.artifacts().len(), MAX_ARTIFACTS)?;
        for artifact in receipt.artifacts() {
            self.commitment(*artifact)?;
        }
        self.u32(receipt.reaped().processes_reaped)?;
        self.byte(match receipt.reaped().containment {
            ContainmentClass::Cooperative => 0,
            ContainmentClass::NonCooperative => 1,
        })?;
        self.commitment(receipt.log_redaction().log_root())?;
        self.u64(receipt.log_redaction().source_bytes())?;
        self.u16(receipt.log_redaction().replacements())?;
        self.u16(receipt.revoked_secrets())?;
        self.blob(receipt.evidence().frame(), self.maximum)
    }
    fn outcome(&mut self, value: CheckOutcome) -> Result<(), OutputStoreRefusal> {
        match value {
            CheckOutcome::Succeeded => self.byte(0),
            CheckOutcome::Failed => self.byte(1),
            CheckOutcome::Cancelled => self.byte(2),
            CheckOutcome::ResourceCeiling { dimension } => {
                self.byte(3)?;
                self.byte(dimension_code(dimension))
            }
            CheckOutcome::ContainmentFailure {
                kind: ContainmentFailureKind::MissingResourceTermination { dimension },
            } => {
                self.byte(4)?;
                self.byte(dimension_code(dimension))
            }
            CheckOutcome::ContainmentFailure {
                kind: ContainmentFailureKind::UnmeasuredResourceTermination,
            } => self.byte(5),
            CheckOutcome::SubstrateRefused { refusal } => {
                self.byte(6)?;
                match refusal {
                    SubstrateRefusal::UnsupportedPolicy => self.byte(0),
                    SubstrateRefusal::TrustedHostOnly => self.byte(1),
                    SubstrateRefusal::NoCapacity => self.byte(2),
                    SubstrateRefusal::IsolationUnavailable => self.byte(3),
                    SubstrateRefusal::ReapingUnverifiable => self.byte(4),
                    SubstrateRefusal::SpawnFailed { kind } => {
                        let code = ERROR_KINDS
                            .iter()
                            .position(|candidate| *candidate == kind)
                            .ok_or(OutputStoreRefusal::UnsupportedReceipt)?;
                        self.byte(5)?;
                        self.byte(code as u8)
                    }
                    SubstrateRefusal::OutputCaptureLimitExceeded => self.byte(6),
                }
            }
            CheckOutcome::ContainmentFailure {
                kind: ContainmentFailureKind::UnmeasuredResourceDimension { dimension },
            } => {
                self.byte(7)?;
                self.byte(dimension_code(dimension))
            }
        }
    }
}

struct Input<'a> {
    bytes: &'a [u8],
    live: &'a dyn Fn() -> bool,
}
impl<'a> Input<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], OutputStoreRefusal> {
        checkpoint(self.live)?;
        if count > self.bytes.len() {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        let (value, rest) = self.bytes.split_at(count);
        self.bytes = rest;
        Ok(value)
    }
    fn byte(&mut self) -> Result<u8, OutputStoreRefusal> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, OutputStoreRefusal> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("fixed width"),
        ))
    }
    fn u32(&mut self) -> Result<u32, OutputStoreRefusal> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("fixed width"),
        ))
    }
    fn u64(&mut self) -> Result<u64, OutputStoreRefusal> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("fixed width"),
        ))
    }
    fn count(&mut self, maximum: usize, minimum_width: usize) -> Result<usize, OutputStoreRefusal> {
        let count = self.u32()? as usize;
        if count > maximum
            || count
                .checked_mul(minimum_width)
                .is_none_or(|bytes| bytes > self.bytes.len())
        {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        Ok(count)
    }
    fn blob(&mut self, maximum: usize) -> Result<&'a [u8], OutputStoreRefusal> {
        let count = self.count(maximum, 1)?;
        self.take(count)
    }
    fn text(&mut self) -> Result<RunnerText, OutputStoreRefusal> {
        let bytes = self.blob(MAX_RUNNER_TEXT_BYTES)?;
        let value = std::str::from_utf8(bytes).map_err(|_| OutputStoreRefusal::CorruptJournal)?;
        RunnerText::parse("output-custody-text", value)
            .map_err(|_| OutputStoreRefusal::CorruptJournal)
    }
    fn commitment(&mut self) -> Result<Commitment, OutputStoreRefusal> {
        let digest =
            DigestBytes::try_new(self.take(32)?).map_err(|_| OutputStoreRefusal::CorruptJournal)?;
        Ok(Commitment(Digest::new(
            DigestAlgorithm::Sha256.id(),
            digest,
        )))
    }
    fn step(&mut self) -> Result<LoweredWorkflowStep, OutputStoreRefusal> {
        let id = self.text()?;
        let determinism = match self.byte()? {
            0 => DeterminismDeclaration::DeclaredDeterministic,
            1 => DeterminismDeclaration::DeclaredNondeterministic,
            _ => return Err(OutputStoreRefusal::CorruptJournal),
        };
        Ok(WorkflowStepDeclaration::new(id, determinism).lower())
    }
    fn policy(&mut self) -> Result<ReusePolicy, OutputStoreRefusal> {
        let lane = self.byte()?;
        let count = self.count(MAX_POLICY_STEPS, 5)?;
        let mut steps = Vec::with_capacity(count);
        for _ in 0..count {
            steps.push(self.text()?);
        }
        let schedule = SpotCheckSchedule::new(self.u16()?, self.u16()?, self.commitment()?)
            .map_err(|_| OutputStoreRefusal::CorruptJournal)?;
        match lane {
            0 => ReusePolicy::new(steps, schedule).map_err(|_| OutputStoreRefusal::CorruptJournal),
            1 if steps.is_empty() => Ok(ReusePolicy::release_verification(schedule)),
            _ => Err(OutputStoreRefusal::CorruptJournal),
        }
    }
    fn capsule(&mut self) -> Result<BuildInputCapsule, OutputStoreRefusal> {
        let authority = self.commitment()?;
        let count = self.count(MAX_SOURCE_OBJECTS, 40)?;
        let mut sources = Vec::with_capacity(count);
        for _ in 0..count {
            sources.push(SourceObject::new(self.commitment()?, self.u64()?));
        }
        let dependency = self.commitment()?;
        let toolchain = self.text()?;
        let program = self.text()?;
        let count = self.count(MAX_COMMAND_ARGUMENTS, 5)?;
        let mut arguments = Vec::with_capacity(count);
        for _ in 0..count {
            arguments.push(self.text()?);
        }
        let command = BuildCommand::new(program, arguments)
            .map_err(|_| OutputStoreRefusal::CorruptJournal)?;
        let count = self.count(MAX_ENVIRONMENT_BINDINGS, 10)?;
        let mut environment = Vec::with_capacity(count);
        for _ in 0..count {
            environment.push(
                EnvironmentBinding::new(self.text()?, self.text()?)
                    .map_err(|_| OutputStoreRefusal::CorruptJournal)?,
            );
        }
        BuildInputCapsule::new(
            authority,
            sources,
            dependency,
            toolchain,
            command,
            environment,
        )
        .map_err(|_| OutputStoreRefusal::CorruptJournal)
    }
    fn execution(
        &mut self,
        trust: &TrustDomain,
        v2: bool,
    ) -> Result<RetainedOutputExecution, OutputStoreRefusal> {
        let capsule = self.capsule()?;
        let run_id = ExecutionRunId(self.text()?);
        let receipt = self.receipt(&capsule, trust, v2)?;
        Ok(RetainedOutputExecution {
            capsule,
            run_id,
            receipt,
        })
    }
    fn receipt(
        &mut self,
        capsule: &BuildInputCapsule,
        trust: &TrustDomain,
        v2: bool,
    ) -> Result<CheckReceipt, OutputStoreRefusal> {
        let (sandbox, network) = if v2 {
            (self.sandbox()?, self.network()?)
        } else {
            (SandboxProfile::ProcessIsolated, NetworkPolicy::Denied)
        };
        let logical_order = self.u64()?;
        let outcome = self.outcome()?;
        let usage = if v2 {
            let mask = self.byte()?;
            if (mask & !0b0011_1111) != 0 {
                return Err(OutputStoreRefusal::CorruptJournal);
            }
            let cpu_micros = if (mask & (1 << 0)) != 0 {
                ResourceMeasurement::Measured(self.u64()?)
            } else {
                ResourceMeasurement::NotMeasured
            };
            let memory_bytes = if (mask & (1 << 1)) != 0 {
                ResourceMeasurement::Measured(self.u64()?)
            } else {
                ResourceMeasurement::NotMeasured
            };
            let disk_bytes = if (mask & (1 << 2)) != 0 {
                ResourceMeasurement::Measured(self.u64()?)
            } else {
                ResourceMeasurement::NotMeasured
            };
            let network_bytes = if (mask & (1 << 3)) != 0 {
                ResourceMeasurement::Measured(self.u64()?)
            } else {
                ResourceMeasurement::NotMeasured
            };
            let processes = if (mask & (1 << 4)) != 0 {
                ResourceMeasurement::Measured(self.u32()?)
            } else {
                ResourceMeasurement::NotMeasured
            };
            let wall_clock_millis = if (mask & (1 << 5)) != 0 {
                ResourceMeasurement::Measured(self.u64()?)
            } else {
                ResourceMeasurement::NotMeasured
            };
            ResourceUsage {
                cpu_micros,
                memory_bytes,
                disk_bytes,
                network_bytes,
                processes,
                wall_clock_millis,
            }
        } else {
            ResourceUsage::measured(
                self.u64()?,
                self.u64()?,
                self.u64()?,
                self.u64()?,
                self.u32()?,
                self.u64()?,
            )
        };
        let count = self.count(MAX_ARTIFACTS, 32)?;
        let mut artifacts = Vec::with_capacity(count);
        for _ in 0..count {
            artifacts.push(self.commitment()?);
        }
        let reaped = RunnerReaped {
            processes_reaped: self.u32()?,
            containment: match self.byte()? {
                0 => ContainmentClass::Cooperative,
                1 => ContainmentClass::NonCooperative,
                _ => return Err(OutputStoreRefusal::CorruptJournal),
            },
        };
        let log_redaction = LogRedactionReceipt::new(self.commitment()?, self.u64()?, self.u16()?);
        let revoked_secrets = self.u16()?;
        let frame = self.blob(self.bytes.len())?;
        let body = decode_body::<EvidenceRecordBody>(frame, DecodeLimits::default())
            .map_err(|_| OutputStoreRefusal::CorruptJournal)?;
        let evidence = EvidenceRecord::new(body).map_err(|_| OutputStoreRefusal::CorruptJournal)?;
        if evidence.frame() != frame {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        let receipt = CheckReceipt {
            capsule_id: capsule.id(),
            command: capsule.command().clone(),
            cache_namespace: CacheNamespace::for_capsule(trust, capsule),
            logical_order,
            runner_request: expected_request(capsule, trust, sandbox, network)?,
            outcome,
            usage,
            artifacts,
            runner_finished: RunnerFinished {
                exit_class: outcome.exit_class(),
                artifacts: count as u32,
                log_root: evidence.id(),
            },
            reaped,
            log_redaction,
            revoked_secrets,
            evidence,
            receipt_format: if v2 {
                CheckReceiptFormat::V2Explicit
            } else {
                CheckReceiptFormat::LegacyV1UnverifiedIsolation
            },
        };
        validate_receipt(capsule, trust, &receipt)?;
        Ok(receipt)
    }
    fn sandbox(&mut self) -> Result<SandboxProfile, OutputStoreRefusal> {
        Ok(match self.byte()? {
            0 => SandboxProfile::ProcessIsolated,
            1 => SandboxProfile::VirtualMachine,
            2 => SandboxProfile::EphemeralImage,
            3 => SandboxProfile::UnsandboxedTrustedHost,
            _ => return Err(OutputStoreRefusal::CorruptJournal),
        })
    }
    fn network(&mut self) -> Result<NetworkPolicy, OutputStoreRefusal> {
        Ok(match self.byte()? {
            0 => NetworkPolicy::Denied,
            1 => NetworkPolicy::Allowlisted,
            2 => NetworkPolicy::Unrestricted,
            _ => return Err(OutputStoreRefusal::CorruptJournal),
        })
    }
    fn outcome(&mut self) -> Result<CheckOutcome, OutputStoreRefusal> {
        Ok(match self.byte()? {
            0 => CheckOutcome::Succeeded,
            1 => CheckOutcome::Failed,
            2 => CheckOutcome::Cancelled,
            3 => CheckOutcome::ResourceCeiling {
                dimension: self.dimension()?,
            },
            4 => CheckOutcome::ContainmentFailure {
                kind: ContainmentFailureKind::MissingResourceTermination {
                    dimension: self.dimension()?,
                },
            },
            5 => CheckOutcome::ContainmentFailure {
                kind: ContainmentFailureKind::UnmeasuredResourceTermination,
            },
            6 => CheckOutcome::SubstrateRefused {
                refusal: match self.byte()? {
                    0 => SubstrateRefusal::UnsupportedPolicy,
                    1 => SubstrateRefusal::TrustedHostOnly,
                    2 => SubstrateRefusal::NoCapacity,
                    3 => SubstrateRefusal::IsolationUnavailable,
                    4 => SubstrateRefusal::ReapingUnverifiable,
                    5 => SubstrateRefusal::SpawnFailed {
                        kind: *ERROR_KINDS
                            .get(usize::from(self.byte()?))
                            .ok_or(OutputStoreRefusal::CorruptJournal)?,
                    },
                    6 => SubstrateRefusal::OutputCaptureLimitExceeded,
                    _ => return Err(OutputStoreRefusal::CorruptJournal),
                },
            },
            7 => CheckOutcome::ContainmentFailure {
                kind: ContainmentFailureKind::UnmeasuredResourceDimension {
                    dimension: self.dimension()?,
                },
            },
            _ => return Err(OutputStoreRefusal::CorruptJournal),
        })
    }
    fn dimension(&mut self) -> Result<ResourceDimension, OutputStoreRefusal> {
        Ok(match self.byte()? {
            0 => ResourceDimension::CpuMicros,
            1 => ResourceDimension::MemoryBytes,
            2 => ResourceDimension::DiskBytes,
            3 => ResourceDimension::NetworkBytes,
            4 => ResourceDimension::Processes,
            5 => ResourceDimension::WallClockMillis,
            _ => return Err(OutputStoreRefusal::CorruptJournal),
        })
    }
}

const fn dimension_code(dimension: ResourceDimension) -> u8 {
    match dimension {
        ResourceDimension::CpuMicros => 0,
        ResourceDimension::MemoryBytes => 1,
        ResourceDimension::DiskBytes => 2,
        ResourceDimension::NetworkBytes => 3,
        ResourceDimension::Processes => 4,
        ResourceDimension::WallClockMillis => 5,
    }
}

const fn sandbox_code(profile: SandboxProfile) -> u8 {
    match profile {
        SandboxProfile::ProcessIsolated => 0,
        SandboxProfile::VirtualMachine => 1,
        SandboxProfile::EphemeralImage => 2,
        SandboxProfile::UnsandboxedTrustedHost => 3,
    }
}

const fn network_code(network: NetworkPolicy) -> u8 {
    match network {
        NetworkPolicy::Denied => 0,
        NetworkPolicy::Allowlisted => 1,
        NetworkPolicy::Unrestricted => 2,
    }
}

fn expected_request(
    capsule: &BuildInputCapsule,
    trust: &TrustDomain,
    sandbox: SandboxProfile,
    network: NetworkPolicy,
) -> Result<RunnerRequest, OutputStoreRefusal> {
    let opaque = |commitment: Commitment| {
        OpaqueHandle::new(commitment.digest().bytes().as_bytes())
            .map_err(|_| OutputStoreRefusal::ReceiptBindingMismatch)
    };
    Ok(RunnerRequest {
        sandbox,
        toolchain: opaque(capsule.toolchain_commitment())?,
        network,
        cache_namespace: opaque(CacheNamespace::for_capsule(trust, capsule).commitment())?,
    })
}

/// Redundant fields may be elided only when they equal the original receipt's
/// deterministic values. Replay reconstructs those exact values, never placeholders.
pub(super) fn validate_receipt(
    capsule: &BuildInputCapsule,
    trust: &TrustDomain,
    receipt: &CheckReceipt,
) -> Result<(), OutputStoreRefusal> {
    if receipt.capsule_id() != capsule.id()
        || receipt.command() != capsule.command()
        || receipt.cache_namespace() != CacheNamespace::for_capsule(trust, capsule)
        || receipt.runner_request()
            != expected_request(
                capsule,
                trust,
                receipt.sandbox_profile(),
                receipt.network_policy(),
            )?
        || receipt.artifacts().len() > MAX_ARTIFACTS
        || has_duplicate_commitment(receipt.artifacts())
        || usize::from(receipt.revoked_secrets()) > MAX_SECRET_LEASES
        || receipt.runner_finished()
            != (RunnerFinished {
                exit_class: receipt.outcome().exit_class(),
                artifacts: receipt.artifacts().len() as u32,
                log_root: receipt.evidence().id(),
            })
    {
        return Err(OutputStoreRefusal::ReceiptBindingMismatch);
    }
    let observation = SubstrateObservation {
        exit: receipt.outcome().exit_class(),
        usage: receipt.usage(),
        reaped: receipt.reaped(),
        log_redaction: receipt.log_redaction(),
        artifacts: receipt.artifacts().to_vec(),
    };
    let expected = receipt_evidence_parts(
        capsule,
        receipt.logical_order(),
        receipt.sandbox_profile(),
        receipt.network_policy(),
        receipt.outcome(),
        &observation,
    )
    .map_err(|_| OutputStoreRefusal::ReceiptBindingMismatch)?;
    if &expected != receipt.evidence() {
        return Err(OutputStoreRefusal::ReceiptBindingMismatch);
    }
    Ok(())
}

// Explicit wire tags, not Rust enum discriminants. Unknown future variants are
// refused rather than silently changing the original substrate observation.
const ERROR_KINDS: &[ErrorKind] = &[
    ErrorKind::NotFound,
    ErrorKind::PermissionDenied,
    ErrorKind::ConnectionRefused,
    ErrorKind::ConnectionReset,
    ErrorKind::HostUnreachable,
    ErrorKind::NetworkUnreachable,
    ErrorKind::ConnectionAborted,
    ErrorKind::NotConnected,
    ErrorKind::AddrInUse,
    ErrorKind::AddrNotAvailable,
    ErrorKind::NetworkDown,
    ErrorKind::BrokenPipe,
    ErrorKind::AlreadyExists,
    ErrorKind::WouldBlock,
    ErrorKind::NotADirectory,
    ErrorKind::IsADirectory,
    ErrorKind::DirectoryNotEmpty,
    ErrorKind::ReadOnlyFilesystem,
    ErrorKind::StaleNetworkFileHandle,
    ErrorKind::InvalidInput,
    ErrorKind::InvalidData,
    ErrorKind::TimedOut,
    ErrorKind::WriteZero,
    ErrorKind::StorageFull,
    ErrorKind::NotSeekable,
    ErrorKind::QuotaExceeded,
    ErrorKind::FileTooLarge,
    ErrorKind::ResourceBusy,
    ErrorKind::ExecutableFileBusy,
    ErrorKind::Deadlock,
    ErrorKind::CrossesDevices,
    ErrorKind::TooManyLinks,
    ErrorKind::InvalidFilename,
    ErrorKind::ArgumentListTooLong,
    ErrorKind::Interrupted,
    ErrorKind::Unsupported,
    ErrorKind::UnexpectedEof,
    ErrorKind::OutOfMemory,
    ErrorKind::Other,
];
