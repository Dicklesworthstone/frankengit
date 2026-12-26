//! Durable, private custody for the existing exact-capsule output cache.
//!
//! This Unix single-owner profile retains original execution receipts and
//! quarantines, not artifact payloads, repository authority, or new executions.
//! Every record is replayed through [`OutputStore`]'s existing transitions.
//! Original capsule inputs and receipt evidence are checked together on reopen.
//! A lookup still consults the caller's current declaration and reuse policy.
//!
//! The caller owns a stable, private parent directory and its ancestors. The
//! advisory lock excludes cooperating writers; hostile same-user mutation and
//! storage that lies about synchronization are outside this profile. Keep a
//! minimum [`OutputStorePin`] independently to detect rollback of known records,
//! particularly quarantine. A pin read from this file proves no anti-rollback
//! property. Missing files and damaged tails are never recreated or repaired.
//!
//! This does not enable caching for the trusted shell-workflow profile or
//! supply a containment substrate. Receipts originate at the existing runner
//! boundary. Restoring one preserves its original provenance and does not
//! authorize a new check, process, secret, or artifact payload.

use super::{
    BuildInputCapsule, CheckReceipt, Commitment, ExecutionRunId, LoweredWorkflowStep, OutputStore,
    ReuseClass, ReuseDecision, ReuseKey, ReuseNegativeEvidence, ReusePolicy, ReuseReceipt,
    ReuseRefusal, ReuseReverification, SpotCheckResult, TrustDomain,
};
use fgit_types::{RepositoryId, TenantId};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

mod codec;
#[cfg(all(test, target_os = "linux"))]
mod tests;

const HEADER: &[u8; 8] = b"FGOS0001";
const HEADER_BYTES: u64 = 72;
const FRAME_DOMAIN: &[u8] = b"frankengit/output-custody-frame/v1\0";

/// Independently selected owner scope, never discovered from an untrusted file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutputStoreScope {
    pub tenant: TenantId,
    pub repository: RepositoryId,
    /// Stable identity of this cache instance, distinct from repository truth.
    pub store_id: Commitment,
}
impl OutputStoreScope {
    fn header(self) -> Vec<u8> {
        let mut bytes = HEADER.to_vec();
        bytes.extend_from_slice(self.tenant.as_bytes());
        bytes.extend_from_slice(self.repository.as_bytes());
        bytes.extend_from_slice(self.store_id.digest().bytes().as_bytes());
        bytes
    }
}

/// Complete finite custody envelope. Historical records count toward capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutputStoreLimits {
    pub journal_bytes: u64,
    pub records: usize,
    pub record_bytes: usize,
    pub entries: usize,
}
impl Default for OutputStoreLimits {
    fn default() -> Self {
        Self {
            journal_bytes: 128 * 1024 * 1024,
            records: 4096,
            record_bytes: 4 * 1024 * 1024,
            entries: 1024,
        }
    }
}
impl OutputStoreLimits {
    fn validate(self) -> Result<(), OutputStoreRefusal> {
        if !(HEADER_BYTES..=4 * 1024 * 1024 * 1024).contains(&self.journal_bytes)
            || !(1..=65_536).contains(&self.records)
            || !(1..=64 * 1024 * 1024).contains(&self.record_bytes)
            || !(1..=16_384).contains(&self.entries)
        {
            return Err(OutputStoreRefusal::InvalidLimits);
        }
        Ok(())
    }
}

/// A synchronized prefix. Retain it outside the cache to detect known rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutputStorePin {
    bytes: u64,
    tail: Commitment,
}
impl OutputStorePin {
    #[must_use]
    pub const fn new(bytes: u64, tail: Commitment) -> Self {
        Self { bytes, tail }
    }
    #[must_use]
    pub const fn byte_len(self) -> u64 {
        self.bytes
    }
    #[must_use]
    pub const fn tail(self) -> Commitment {
        self.tail
    }
}

/// Original inputs and execution evidence retained in private cache custody.
/// The receipt remains the producing run's receipt, never a fresh execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedOutputExecution {
    capsule: BuildInputCapsule,
    run_id: ExecutionRunId,
    receipt: CheckReceipt,
}
impl RetainedOutputExecution {
    /// Constructs a verified retained execution after checking that `receipt`
    /// matches `capsule`, `trust`, and its exact canonical evidence commitment.
    pub fn new(
        trust: &TrustDomain,
        capsule: BuildInputCapsule,
        run_id: ExecutionRunId,
        receipt: CheckReceipt,
    ) -> Result<Self, OutputStoreRefusal> {
        codec::validate_receipt(&capsule, trust, &receipt)?;
        Ok(Self {
            capsule,
            run_id,
            receipt,
        })
    }
    #[must_use]
    pub const fn capsule(&self) -> &BuildInputCapsule {
        &self.capsule
    }
    #[must_use]
    pub const fn run_id(&self) -> &ExecutionRunId {
        &self.run_id
    }
    #[must_use]
    pub const fn receipt(&self) -> &CheckReceipt {
        &self.receipt
    }
}

/// Encodes one verified [`RetainedOutputExecution`] into a canonical,
/// trust-domain-bound sidecar frame (`FGRC0001`) for durable inspection of
/// non-reusable receipts (such as failed, cancelled, timed-out, or companion
/// log observations) without admitting them into [`FileOutputStore`] cache
/// state.
pub fn encode_retained_receipt(
    trust: &TrustDomain,
    execution: &RetainedOutputExecution,
    limits: OutputStoreLimits,
    live: &dyn Fn() -> bool,
) -> Result<Vec<u8>, OutputStoreRefusal> {
    codec::encode_retained_receipt(trust, execution, limits, live)
}

/// Decodes and cryptographically verifies a canonical [`encode_retained_receipt`]
/// sidecar frame against `expected_trust`.
pub fn decode_retained_receipt(
    expected_trust: &TrustDomain,
    bytes: &[u8],
    limits: OutputStoreLimits,
    live: &dyn Fn() -> bool,
) -> Result<RetainedOutputExecution, OutputStoreRefusal> {
    codec::decode_retained_receipt(expected_trust, bytes, limits, live)
}

/// Storage failures never turn an unconfirmed write into reusable output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputStoreRefusal {
    InvalidLimits,
    StorageUnavailable,
    LockUnavailable,
    ScopeMismatch,
    CheckpointMismatch,
    CorruptJournal,
    JournalFull,
    Cancelled,
    FailedJournal,
    /// A receipt disagreed with its exact capsule, evidence, or derived fields.
    ReceiptBindingMismatch,
    /// A future substrate error kind is outside this fixed encoding profile.
    UnsupportedReceipt,
    Reuse(ReuseRefusal),
}
impl fmt::Display for OutputStoreRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "output custody refused: {self:?}")
    }
}
impl std::error::Error for OutputStoreRefusal {}
impl From<ReuseRefusal> for OutputStoreRefusal {
    fn from(value: ReuseRefusal) -> Self {
        Self::Reuse(value)
    }
}

// Store operations, rather than unchecked maps, are the persistence format.
#[derive(Clone)]
enum Operation {
    Record {
        trust: TrustDomain,
        step: LoweredWorkflowStep,
        policy: ReusePolicy,
        execution: RetainedOutputExecution,
    },
    SpotCheck {
        key: ReuseKey,
        execution: RetainedOutputExecution,
    },
    Reverify {
        class: ReuseClass,
        expected_negative: Commitment,
        step: LoweredWorkflowStep,
        policy: ReusePolicy,
        executions: Vec<RetainedOutputExecution>,
    },
}
/// Replayed in-memory state detached from its open file descriptor and lock.
///
/// Allows a long-running workflow session to release the exclusive advisory
/// lock immediately after each job record so concurrent readers (`fg artifact
/// inspect`) and concurrent workflow runs are never blocked while jobs run.
/// Reattaching checks `(dev, ino)` and replays only frames appended after
/// `pin.byte_len()` (O(1) when uncontended; full reopen if rotated).
pub struct DetachedOutputStore {
    scope: OutputStoreScope,
    limits: OutputStoreLimits,
    pin: OutputStorePin,
    records: usize,
    dev: u64,
    ino: u64,
    store: OutputStore,
    producers: BTreeMap<ReuseKey, RetainedOutputExecution>,
}
impl DetachedOutputStore {
    #[must_use]
    pub const fn scope(&self) -> OutputStoreScope {
        self.scope
    }
    #[must_use]
    pub const fn pin(&self) -> OutputStorePin {
        self.pin
    }

    /// Re-acquire the exclusive advisory lock on `path` and catch up with any
    /// frames appended since detaching. If the file was replaced by a segment
    /// rotation (`(dev, ino)` changed), falls back cleanly to a full open of
    /// the fresh active segment. Shrinkage/rollback still fails closed with
    /// [`OutputStoreRefusal::CheckpointMismatch`].
    pub fn reattach(
        self,
        path: &Path,
        minimum: Option<OutputStorePin>,
        live: &dyn Fn() -> bool,
    ) -> Result<FileOutputStore, OutputStoreRefusal> {
        self.limits.validate()?;
        checkpoint(live)?;
        check_parent(path)?;
        let mut file = private_file(path, false, false, live)?;
        let meta = file.metadata().map_err(storage)?;
        let end = meta.len();
        if end < HEADER_BYTES {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        if end > self.limits.journal_bytes {
            return Err(OutputStoreRefusal::JournalFull);
        }
        if (meta.dev(), meta.ino()) != (self.dev, self.ino)
            || minimum.is_some_and(|pin| pin.byte_len() < self.pin.bytes)
        {
            drop(file);
            return FileOutputStore::open(path, self.scope, self.limits, minimum, live);
        }
        if end < self.pin.bytes {
            return Err(OutputStoreRefusal::CheckpointMismatch);
        }
        let mut header = [0; HEADER_BYTES as usize];
        file.read_exact(&mut header).map_err(read_error)?;
        if header.as_slice() != self.scope.header() {
            return Err(OutputStoreRefusal::ScopeMismatch);
        }
        file.seek(SeekFrom::Start(self.pin.bytes))
            .map_err(storage)?;
        let mut journal = FileOutputStore {
            file,
            scope: self.scope,
            limits: self.limits,
            pin: self.pin,
            records: self.records,
            failed: false,
            read_only: false,
            dev: self.dev,
            ino: self.ino,
            store: self.store,
            producers: self.producers,
        };
        let mut pin_seen = minimum.is_none() || minimum == Some(journal.pin);
        replay_frames(&mut journal, end, minimum, &mut pin_seen, live)?;
        checkpoint(live)?;
        if !pin_seen {
            return Err(OutputStoreRefusal::CheckpointMismatch);
        }
        if journal.file.metadata().map_err(storage)?.len() != end {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        journal.file.sync_all().map_err(storage)?;
        Ok(journal)
    }
}

/// Locked append log plus indexes reconstructed only from validated operations.
pub struct FileOutputStore {
    file: File,
    scope: OutputStoreScope,
    limits: OutputStoreLimits,
    pin: OutputStorePin,
    records: usize,
    failed: bool,
    read_only: bool,
    dev: u64,
    ino: u64,
    store: OutputStore,
    producers: BTreeMap<ReuseKey, RetainedOutputExecution>,
}
impl FileOutputStore {
    /// Create a new private file without replacing an existing path. Both the
    /// header and its parent-directory entry are synchronized before return.
    pub fn create(
        path: &Path,
        scope: OutputStoreScope,
        limits: OutputStoreLimits,
    ) -> Result<Self, OutputStoreRefusal> {
        limits.validate()?;
        check_parent(path)?;
        let mut file = private_file(path, true, false, &|| true)?;
        file.write_all(&scope.header())
            .and_then(|()| file.sync_all())
            .map_err(storage)?;
        File::open(
            path.parent()
                .ok_or(OutputStoreRefusal::StorageUnavailable)?,
        )
        .and_then(|parent| parent.sync_all())
        .map_err(storage)?;
        let meta = file.metadata().map_err(storage)?;
        Ok(Self::empty(
            file,
            scope,
            limits,
            false,
            meta.dev(),
            meta.ino(),
        ))
    }

    /// Reopen the selected instance and replay every bounded operation. A
    /// supplied minimum must name an exact prefix in this complete log; an
    /// absent minimum accepts any complete valid history, including an older
    /// one. Independently retain a pin to protect known quarantine from rollback.
    /// Cancellation or corrupt/torn data causes refusal without modifying bytes.
    /// A complete response-lost append is synchronized again before disclosure.
    pub fn open(
        path: &Path,
        scope: OutputStoreScope,
        limits: OutputStoreLimits,
        minimum: Option<OutputStorePin>,
        live: &dyn Fn() -> bool,
    ) -> Result<Self, OutputStoreRefusal> {
        Self::open_with_mode(path, scope, limits, minimum, false, live)
    }

    /// Reopen the selected instance read-only under a shared advisory lock so
    /// concurrent inspections never block one another and never mutate files.
    pub fn open_readonly(
        path: &Path,
        scope: OutputStoreScope,
        limits: OutputStoreLimits,
        minimum: Option<OutputStorePin>,
        live: &dyn Fn() -> bool,
    ) -> Result<Self, OutputStoreRefusal> {
        Self::open_with_mode(path, scope, limits, minimum, true, live)
    }

    fn open_with_mode(
        path: &Path,
        scope: OutputStoreScope,
        limits: OutputStoreLimits,
        minimum: Option<OutputStorePin>,
        read_only: bool,
        live: &dyn Fn() -> bool,
    ) -> Result<Self, OutputStoreRefusal> {
        limits.validate()?;
        checkpoint(live)?;
        check_parent(path)?;
        let mut file = private_file(path, false, read_only, live)?;
        let meta = file.metadata().map_err(storage)?;
        let end = meta.len();
        if end < HEADER_BYTES {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        if end > limits.journal_bytes {
            return Err(OutputStoreRefusal::JournalFull);
        }
        let mut header = [0; HEADER_BYTES as usize];
        file.read_exact(&mut header).map_err(read_error)?;
        if header.as_slice() != scope.header() {
            return Err(OutputStoreRefusal::ScopeMismatch);
        }
        let mut journal = Self::empty(file, scope, limits, read_only, meta.dev(), meta.ino());
        let mut pin_seen = minimum.is_none() || minimum == Some(journal.pin);
        replay_frames(&mut journal, end, minimum, &mut pin_seen, live)?;
        checkpoint(live)?;
        if !pin_seen {
            return Err(OutputStoreRefusal::CheckpointMismatch);
        }
        if journal.file.metadata().map_err(storage)?.len() != end {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        if !read_only {
            journal.file.sync_all().map_err(storage)?;
        }
        Ok(journal)
    }

    /// Release the file descriptor and advisory lock while retaining the
    /// validated in-memory replay state for O(1) incremental reattachment.
    pub fn detach(self) -> Result<DetachedOutputStore, OutputStoreRefusal> {
        self.healthy_writable()?;
        Ok(DetachedOutputStore {
            scope: self.scope,
            limits: self.limits,
            pin: self.pin,
            records: self.records,
            dev: self.dev,
            ino: self.ino,
            store: self.store,
            producers: self.producers,
        })
    }

    fn empty(
        file: File,
        scope: OutputStoreScope,
        limits: OutputStoreLimits,
        read_only: bool,
        dev: u64,
        ino: u64,
    ) -> Self {
        Self {
            file,
            scope,
            limits,
            pin: OutputStorePin {
                bytes: HEADER_BYTES,
                tail: Commitment::of_bytes(&scope.header()),
            },
            records: 0,
            failed: false,
            read_only,
            dev,
            ino,
            store: OutputStore::new(),
            producers: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn scope(&self) -> OutputStoreScope {
        self.scope
    }
    #[must_use]
    pub const fn pin(&self) -> OutputStorePin {
        self.pin
    }
    #[must_use]
    pub const fn is_failed(&self) -> bool {
        self.failed
    }

    /// Consult current policy, declaration, exact inputs and durable quarantine.
    /// An output hit names commitments; it does not prove payload availability.
    pub fn decide(
        &self,
        trust: TrustDomain,
        capsule: &BuildInputCapsule,
        step: &LoweredWorkflowStep,
        policy: &ReusePolicy,
    ) -> Result<ReuseDecision, OutputStoreRefusal> {
        self.healthy()?;
        Ok(self.store.decide(trust, capsule, step, policy))
    }

    /// Inspect original producer inputs and its exact historical receipt. This
    /// read grants no reuse permission; use `decide` with current policy for that.
    pub fn retained_execution(
        &self,
        trust: &TrustDomain,
        capsule: &BuildInputCapsule,
        step: &LoweredWorkflowStep,
    ) -> Result<Option<&RetainedOutputExecution>, OutputStoreRefusal> {
        self.retained_execution_by_commitment(trust, capsule.id().commitment(), step)
    }

    /// Inspect an exact historical receipt by its recorded capsule commitment
    /// (for example, from an artifact or log provenance manifest). This read
    /// grants no reuse permission; callers requiring containment must still
    /// enforce [`CheckReceipt::require_isolation`].
    pub fn retained_execution_by_commitment(
        &self,
        trust: &TrustDomain,
        capsule_commitment: Commitment,
        step: &LoweredWorkflowStep,
    ) -> Result<Option<&RetainedOutputExecution>, OutputStoreRefusal> {
        self.healthy()?;
        let key = ReuseKey::new(
            trust.clone(),
            crate::CapsuleId(capsule_commitment),
            step.step_id().clone(),
        );
        Ok(self.producers.get(&key))
    }

    /// Inspect an exact historical receipt by its canonical SHA-256 evidence
    /// digest within `trust` (for example, from `fg artifact inspect`). This
    /// read grants no reuse permission; callers requiring containment must
    /// still enforce [`CheckReceipt::require_isolation`].
    pub fn retained_execution_by_receipt_digest(
        &self,
        trust: &TrustDomain,
        receipt_digest: fgit_types::Digest,
    ) -> Result<Option<&RetainedOutputExecution>, OutputStoreRefusal> {
        self.healthy()?;
        Ok(self.producers.iter().find_map(|(key, execution)| {
            if key.trust_domain() != trust {
                return None;
            }
            let id = execution.receipt.evidence().id();
            let internal = id.as_internal_object_id();
            let observed = fgit_types::Digest::new(internal.algorithm(), *internal.digest());
            (observed == receipt_digest).then_some(execution)
        }))
    }

    /// Retain an eligible successful execution without replacing its producer.
    /// A validated exact replay returns the existing pin without another append.
    pub fn record_execution(
        &mut self,
        trust: TrustDomain,
        capsule: &BuildInputCapsule,
        step: &LoweredWorkflowStep,
        policy: &ReusePolicy,
        run_id: ExecutionRunId,
        receipt: &CheckReceipt,
        live: &dyn Fn() -> bool,
    ) -> Result<(), OutputStoreRefusal> {
        self.healthy_writable()?;
        checkpoint(live)?;
        codec::validate_policy(policy)?;
        if codec::execution_bytes(capsule, &run_id, receipt)
            .saturating_add(codec::policy_bytes(policy))
            .saturating_add(1024)
            > self.limits.record_bytes
        {
            return Err(OutputStoreRefusal::JournalFull);
        }
        codec::validate_receipt(capsule, &trust, receipt)?;
        let operation = Operation::Record {
            trust,
            step: step.clone(),
            policy: policy.clone(),
            execution: RetainedOutputExecution {
                capsule: capsule.clone(),
                run_id,
                receipt: receipt.clone(),
            },
        };
        let mut next = clone_store(&self.store);
        apply(&mut next, &operation, self.limits, live)?;
        if next.entries == self.store.entries {
            if let Operation::Record {
                trust,
                step,
                execution,
                ..
            } = &operation
            {
                let key = ReuseKey::new(trust.clone(), capsule.id(), step.step_id().clone());
                if self.producers.get(&key) != Some(execution) {
                    return Err(ReuseRefusal::ConflictingExactOutput.into());
                }
            }
            return Ok(());
        }
        self.append(operation, next, live)?;
        Ok(())
    }

    /// Persist a scheduled sample and any resulting class quarantine before
    /// returning its observation. The selected original must belong to this
    /// instance; foreign or fabricated reuse receipts cannot poison its classes.
    /// After a valid adverse observation, any retention failure disables this
    /// handle, even when capacity or cancellation prevents the first write.
    pub fn complete_spot_check(
        &mut self,
        reuse: &ReuseReceipt,
        run_id: ExecutionRunId,
        capsule: &BuildInputCapsule,
        receipt: &CheckReceipt,
        live: &dyn Fn() -> bool,
    ) -> Result<SpotCheckResult, OutputStoreRefusal> {
        self.healthy_writable()?;
        checkpoint(live)?;
        if !reuse.spot_check_scheduled() {
            return Err(ReuseRefusal::SpotCheckNotScheduled.into());
        }
        if stored_reuse(&self.store, reuse.key())? != *reuse {
            return Err(ReuseRefusal::ReceiptBindingMismatch.into());
        }
        codec::validate_receipt(capsule, reuse.key().trust_domain(), receipt)?;
        let mut next = clone_store(&self.store);
        // The semantic oracle must run before custody byte preflight. Once a
        // valid adverse observation is known, insufficient space cannot leave
        // this handle serving the earlier positive entry.
        let result = next.complete_spot_check(reuse, run_id.clone(), capsule, receipt)?;
        let adverse = !matches!(&result, SpotCheckResult::Matched);
        let retained = (|| {
            checkpoint(live)?;
            if codec::execution_bytes(capsule, &run_id, receipt).saturating_add(1024)
                > self.limits.record_bytes
            {
                return Err(OutputStoreRefusal::JournalFull);
            }
            let operation = Operation::SpotCheck {
                key: reuse.key().clone(),
                execution: RetainedOutputExecution {
                    capsule: capsule.clone(),
                    run_id,
                    receipt: receipt.clone(),
                },
            };
            self.append(operation, next, live)
        })();
        if adverse && retained.is_err() {
            self.failed = true;
        }
        retained?;
        Ok(result)
    }

    /// Atomically reverify the entire quarantined class using fresh evidence.
    /// A failed fresh comparison is also synchronized, then returns the original
    /// reuse refusal. Structural refusals and pre-append cancellation do not write.
    /// Failure to retain a recognized adverse result disables the handle; it
    /// cannot subsequently clear quarantine using an older freshness fence.
    pub fn reverify_class(
        &mut self,
        expected: &ReuseNegativeEvidence,
        step: &LoweredWorkflowStep,
        policy: &ReusePolicy,
        reexecutions: &[ReuseReverification<'_>],
        live: &dyn Fn() -> bool,
    ) -> Result<(), OutputStoreRefusal> {
        self.healthy_writable()?;
        checkpoint(live)?;
        let current = self
            .store
            .quarantined_classes
            .get(expected.class())
            .ok_or(ReuseRefusal::ClassNotQuarantined)?;
        if current != expected {
            return Err(ReuseRefusal::QuarantineEvidenceMismatch.into());
        }
        if reexecutions.len() > self.limits.entries {
            return Err(OutputStoreRefusal::JournalFull);
        }
        for reexecution in reexecutions {
            checkpoint(live)?;
            codec::validate_receipt(
                reexecution.capsule,
                expected.class().trust_domain(),
                reexecution.receipt,
            )?;
        }
        let mut next = clone_store(&self.store);
        let result = match next.reverify_class(expected, step, policy, reexecutions) {
            result @ (Ok(())
            | Err(
                ReuseRefusal::ExecutionDidNotSucceed | ReuseRefusal::ReexecutionOutputMismatch,
            )) => result,
            Err(error) => return Err(error.into()),
        };
        let retained = (|| {
            checkpoint(live)?;
            codec::validate_policy(policy)?;
            let mut bytes = codec::policy_bytes(policy).saturating_add(1024);
            for reexecution in reexecutions {
                checkpoint(live)?;
                bytes = bytes.saturating_add(codec::execution_bytes(
                    reexecution.capsule,
                    &reexecution.run_id,
                    reexecution.receipt,
                ));
                if bytes > self.limits.record_bytes {
                    return Err(OutputStoreRefusal::JournalFull);
                }
            }
            let mut executions = Vec::with_capacity(reexecutions.len());
            for reexecution in reexecutions {
                checkpoint(live)?;
                executions.push(RetainedOutputExecution {
                    capsule: reexecution.capsule.clone(),
                    run_id: reexecution.run_id.clone(),
                    receipt: reexecution.receipt.clone(),
                });
            }
            let operation = Operation::Reverify {
                class: expected.class().clone(),
                expected_negative: negative_commitment(expected),
                step: step.clone(),
                policy: policy.clone(),
                executions,
            };
            self.append(operation, next, live)
        })();
        if result.is_err() && retained.is_err() {
            self.failed = true;
        }
        retained?;
        result.map_err(Into::into)
    }

    fn healthy(&self) -> Result<(), OutputStoreRefusal> {
        if self.failed {
            return Err(OutputStoreRefusal::FailedJournal);
        }
        if self.file.metadata().map_err(storage)?.len() != self.pin.bytes {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        Ok(())
    }

    fn healthy_writable(&self) -> Result<(), OutputStoreRefusal> {
        if self.read_only {
            return Err(OutputStoreRefusal::StorageUnavailable);
        }
        self.healthy()
    }

    fn append(
        &mut self,
        operation: Operation,
        next: OutputStore,
        live: &dyn Fn() -> bool,
    ) -> Result<(), OutputStoreRefusal> {
        let payload = codec::encode(&operation, self.limits, live)?;
        let end = self
            .pin
            .bytes
            .checked_add(4 + payload.len() as u64 + 32)
            .ok_or(OutputStoreRefusal::JournalFull)?;
        if self.records >= self.limits.records || end > self.limits.journal_bytes {
            return Err(OutputStoreRefusal::JournalFull);
        }
        self.healthy()?;
        checkpoint(live)?;
        let hash = frame_hash(self.pin.tail, &payload);
        // Once append starts, finish the bounded frame and sync it. Returning
        // cancellation halfway through would discard an owned custody result.
        let written = self
            .file
            .seek(SeekFrom::Start(self.pin.bytes))
            .and_then(|_| write_frame(&mut self.file, &payload, hash, |file| file.sync_all()));
        if let Err(error) = written {
            self.failed = true;
            return Err(storage(error));
        }
        self.pin = OutputStorePin {
            bytes: end,
            tail: hash,
        };
        self.records += 1;
        self.store = next;
        self.retain_producer(operation);
        Ok(())
    }

    fn retain_producer(&mut self, operation: Operation) {
        if let Operation::Record {
            trust,
            step,
            execution,
            ..
        } = operation
        {
            let key = ReuseKey::new(trust, execution.capsule.id(), step.step_id().clone());
            self.producers.entry(key).or_insert(execution);
        }
    }
}

fn clone_store(store: &OutputStore) -> OutputStore {
    OutputStore {
        entries: store.entries.clone(),
        quarantined_classes: store.quarantined_classes.clone(),
    }
}

fn stored_reuse(store: &OutputStore, key: &ReuseKey) -> Result<ReuseReceipt, OutputStoreRefusal> {
    let output = store
        .entries
        .get(key)
        .ok_or(ReuseRefusal::ReceiptBindingMismatch)?;
    Ok(ReuseReceipt {
        key: key.clone(),
        artifacts: output.artifacts.clone(),
        original_execution: output.original_execution.clone(),
        spot_check_scheduled: true,
    })
}

fn apply(
    store: &mut OutputStore,
    operation: &Operation,
    limits: OutputStoreLimits,
    live: &dyn Fn() -> bool,
) -> Result<(), OutputStoreRefusal> {
    checkpoint(live)?;
    match operation {
        Operation::Record {
            trust,
            step,
            policy,
            execution,
        } => {
            let key = ReuseKey::new(
                trust.clone(),
                execution.capsule.id(),
                step.step_id().clone(),
            );
            if !store.entries.contains_key(&key) && store.entries.len() >= limits.entries {
                return Err(OutputStoreRefusal::JournalFull);
            }
            store.record_execution(
                trust.clone(),
                &execution.capsule,
                step,
                policy,
                execution.run_id.clone(),
                &execution.receipt,
            )?;
            Ok(())
        }
        Operation::SpotCheck { key, execution } => {
            let original = stored_reuse(store, key)?;
            store.complete_spot_check(
                &original,
                execution.run_id.clone(),
                &execution.capsule,
                &execution.receipt,
            )?;
            Ok(())
        }
        Operation::Reverify {
            class,
            expected_negative,
            step,
            policy,
            executions,
        } => {
            let expected = store
                .quarantined_classes
                .get(class)
                .ok_or(ReuseRefusal::ClassNotQuarantined)?
                .clone();
            if negative_commitment(&expected) != *expected_negative {
                return Err(ReuseRefusal::QuarantineEvidenceMismatch.into());
            }
            let mut observations = Vec::with_capacity(executions.len());
            for execution in executions {
                checkpoint(live)?;
                observations.push(ReuseReverification::new(
                    &execution.capsule,
                    execution.run_id.clone(),
                    &execution.receipt,
                ));
            }
            match store.reverify_class(&expected, step, policy, &observations) {
                Ok(())
                | Err(
                    ReuseRefusal::ExecutionDidNotSucceed | ReuseRefusal::ReexecutionOutputMismatch,
                ) => Ok(()),
                Err(error) => Err(error.into()),
            }
        }
    }
}

fn checkpoint(live: &dyn Fn() -> bool) -> Result<(), OutputStoreRefusal> {
    if live() {
        Ok(())
    } else {
        Err(OutputStoreRefusal::Cancelled)
    }
}

// The negative evidence frame alone omits the reexecution run name. Equal
// frames can therefore have different current witnesses under the core's
// freshness/tie ordering. Bind every field of the complete original witness.
fn negative_commitment(negative: &ReuseNegativeEvidence) -> Commitment {
    let mut bytes = b"frankengit/output-quarantine-witness/v1\0".to_vec();
    for text in [
        negative.class().trust_domain().name(),
        negative.class().step_id(),
        negative.original_execution().run_id().as_text(),
        negative.reexecution_run_id().as_text(),
    ] {
        crate::write_text(&mut bytes, text.as_str());
    }
    for root in [
        negative.original_execution().capsule_id().commitment(),
        negative.original_execution().cache_namespace().commitment(),
        Commitment::of_bytes(negative.original_execution().evidence().frame()),
        Commitment::of_bytes(negative.evidence().frame()),
    ] {
        crate::write_digest(&mut bytes, root.digest());
    }
    bytes.extend_from_slice(&negative.original_execution().logical_order().to_be_bytes());
    bytes.extend_from_slice(&negative.reexecution_logical_order().to_be_bytes());
    for artifacts in [negative.expected_artifacts(), negative.observed_artifacts()] {
        crate::write_count(&mut bytes, artifacts.len());
        for artifact in artifacts {
            crate::write_digest(&mut bytes, artifact.digest());
        }
    }
    Commitment::of_bytes(&bytes)
}
const fn replay_error(error: OutputStoreRefusal) -> OutputStoreRefusal {
    match error {
        OutputStoreRefusal::Cancelled | OutputStoreRefusal::JournalFull => error,
        _ => OutputStoreRefusal::CorruptJournal,
    }
}
fn frame_hash(previous: Commitment, payload: &[u8]) -> Commitment {
    let mut bytes = FRAME_DOMAIN.to_vec();
    bytes.extend_from_slice(previous.digest().bytes().as_bytes());
    bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(payload);
    Commitment::of_bytes(&bytes)
}
fn write_frame<W: Write>(
    writer: &mut W,
    payload: &[u8],
    hash: Commitment,
    sync: impl FnOnce(&mut W) -> io::Result<()>,
) -> io::Result<()> {
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(payload)?;
    writer.write_all(hash.digest().bytes().as_bytes())?;
    sync(writer)
}
fn storage(_: io::Error) -> OutputStoreRefusal {
    OutputStoreRefusal::StorageUnavailable
}
fn read_error(error: io::Error) -> OutputStoreRefusal {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        OutputStoreRefusal::CorruptJournal
    } else {
        storage(error)
    }
}
fn check_parent(path: &Path) -> Result<(), OutputStoreRefusal> {
    if !path.is_absolute() {
        return Err(OutputStoreRefusal::StorageUnavailable);
    }
    let parent = path
        .parent()
        .ok_or(OutputStoreRefusal::StorageUnavailable)?;
    let metadata = fs::symlink_metadata(parent).map_err(storage)?;
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(OutputStoreRefusal::StorageUnavailable);
    }
    Ok(())
}
fn replay_frames(
    journal: &mut FileOutputStore,
    end: u64,
    minimum: Option<OutputStorePin>,
    pin_seen: &mut bool,
    live: &dyn Fn() -> bool,
) -> Result<(), OutputStoreRefusal> {
    let limits = journal.limits;
    while journal.pin.bytes < end {
        checkpoint(live)?;
        if journal.records >= limits.records {
            return Err(OutputStoreRefusal::JournalFull);
        }
        let mut length = [0; 4];
        journal.file.read_exact(&mut length).map_err(read_error)?;
        let count = u32::from_be_bytes(length) as usize;
        if count == 0 || count > limits.record_bytes {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        let next = journal
            .pin
            .bytes
            .checked_add(4 + count as u64 + 32)
            .ok_or(OutputStoreRefusal::CorruptJournal)?;
        if next > end {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        let mut payload = vec![0; count];
        // Large payload reads remain cooperatively cancellable.
        for chunk in payload.chunks_mut(64 * 1024) {
            checkpoint(live)?;
            journal.file.read_exact(chunk).map_err(read_error)?;
        }
        let mut expected = [0; 32];
        journal.file.read_exact(&mut expected).map_err(read_error)?;
        let hash = frame_hash(journal.pin.tail, &payload);
        if hash.digest().bytes().as_bytes() != expected {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        let operation = codec::decode(&payload, limits, live)?;
        if let Operation::Record {
            trust,
            step,
            execution,
            ..
        } = &operation
        {
            let key = ReuseKey::new(
                trust.clone(),
                execution.capsule.id(),
                step.step_id().clone(),
            );
            if journal
                .producers
                .get(&key)
                .is_some_and(|original| original != execution)
            {
                return Err(OutputStoreRefusal::CorruptJournal);
            }
        }
        apply(&mut journal.store, &operation, limits, live).map_err(replay_error)?;
        journal.retain_producer(operation);
        journal.pin = OutputStorePin {
            bytes: next,
            tail: hash,
        };
        journal.records += 1;
        *pin_seen |= minimum == Some(journal.pin);
    }
    Ok(())
}

fn private_file(
    path: &Path,
    create: bool,
    read_only: bool,
    live: &dyn Fn() -> bool,
) -> Result<File, OutputStoreRefusal> {
    if !create {
        let metadata = fs::symlink_metadata(path).map_err(storage)?;
        if !metadata.is_file() || metadata.mode() & 0o077 != 0 || metadata.nlink() != 1 {
            return Err(OutputStoreRefusal::StorageUnavailable);
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    if !read_only {
        options.write(true).create_new(create).mode(0o600);
    }
    let file = options.open(path).map_err(storage)?;
    // A sibling thread can fork a workflow child while a journal is owned.
    // Its inherited open description can retain the lock until CLOEXEC, even
    // after the owner's drop. The existing custody journals allow this short
    // grace without waiting indefinitely for a genuinely competing owner.
    let started = std::time::Instant::now();
    loop {
        checkpoint(live)?;
        let locked = if read_only {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        match locked {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock)
                if started.elapsed() < std::time::Duration::from_millis(250) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(_) => return Err(OutputStoreRefusal::LockUnavailable),
        }
    }
    let actual = file.metadata().map_err(storage)?;
    let named = fs::symlink_metadata(path).map_err(storage)?;
    if !actual.is_file()
        || !named.is_file()
        || actual.mode() & 0o077 != 0
        || actual.nlink() != 1
        || (actual.dev(), actual.ino()) != (named.dev(), named.ino())
    {
        return Err(OutputStoreRefusal::StorageUnavailable);
    }
    Ok(file)
}
