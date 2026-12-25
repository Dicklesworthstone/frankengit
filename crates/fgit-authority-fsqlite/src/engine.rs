//! The `AsyncConnection`-owning binding that executes the statement set.
//!
//! This is the half of the profile that touches the engine. Everything it does
//! is expressed in terms of the closed statement set in [`crate::schema`]: an
//! operation looks its SQL up by name and binds parameters, so a statement that
//! is not in the set cannot be executed at all. That is a stronger guarantee
//! than "we intended to parameterize everything", because it is checked on
//! every call rather than reviewed once.
//!
//! # Why the operations are async and the contract is not
//!
//! [`fgit_authority::AuthorityStore`] is synchronous: it is the semantic
//! contract, and a linearizability checker needs to call it without a runtime.
//! The engine is asynchronous: `Connection` is `!Send`, so `fsqlite` owns it on
//! a dedicated worker thread and every operation is a round trip through a
//! command channel.
//!
//! The two are bridged by a blocking adapter that lives in this crate's *test*
//! tree, not here. That placement is deliberate and it bounds a claim: a
//! `block_on`-per-operation bridge cannot model cancellation arriving during an
//! operation, so passing the FG-004 conformance suite through it shows that the
//! binding implements the contract's semantics under a synchronous harness —
//! not that the binding is conformant under cancellation. Keeping the bridge
//! out of `src` keeps that distinction structural instead of a footnote. The
//! methods here are the real binding; they take a `&Cx` and they await.
//!
//! # Where the runtime enters, verified rather than assumed
//!
//! `fsqlite`'s async entry points resolve a native asupersync context via
//! `cx.attached_native_cx().or_else(NativeCx::current)` and fail with a
//! "requires runtime" error when neither exists. So these operations do not
//! merely *prefer* the sanctioned runtime, they cannot run without it, which is
//! what §3.3 asks for and is worth stating because it is checkable rather than
//! promised.
//!
//! # The clock this module does not own
//!
//! The retry driver takes its wait as a parameter, exactly as the synchronous
//! [`crate::retry_whole_transaction`] does. This crate has no clock: §3.3 gives
//! time to the runtime, and a backoff that reached for a global clock would
//! both bypass the runtime's time source and make the law untestable. The
//! deterministic harness passes a waiter that returns immediately, because its
//! ticks are virtual.

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityLimits, AuthorityRefusal,
    AuthorityVersionToken, CasOutcome, DuplicateAbsenceWitness, HeadGeneration, HeadInit, HeadKey,
    HeadRead, HeadReadReceipt, ImmutableKey, ImmutableRead, PutOutcome, StoreInstanceId,
};
use fsqlite::{AsyncConnection, FrankenError, Row, SqliteValue};
use fsqlite_types::cx::{Cx, cap};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::adaptive_retry::{AdaptiveRetrySnapshot, SharedAdaptiveRetryController};
use crate::body_cache::BodyCache;
use crate::classify::{classify_franken_error, is_commit_io_error};
use crate::durability::{AuthorityTransactionKind, CommitSyncMode, commit_sync_mode};
use crate::interpret::{
    CasStep, DisambiguationRefusal, HeadInitStep, ObservedHead, PutStep, compare_stored_body,
    disambiguate_compare_exchange, interpret_compare_exchange, interpret_head_create,
    interpret_put_if_absent,
};
use crate::marshal::{
    MarshalError, blob, read_blob, read_optional_unsigned, read_unsigned, unsigned,
};
use crate::retry::{
    BackoffPlan, MAX_TRANSIENT_ATTEMPTS, RetryBudget, RetryOutcome, RetryVerdict, TransientClass,
    decide_after_failure,
};
use crate::schema::{SCHEMA_VERSION, ddl_statements, operation_statement};
use crate::shm_guard::{ShmOpenGuard, is_guarded_file_path, read_only_has_stale_shm};
use crate::token::{TokenMintError, mint_token, next_issuance_after};

#[path = "operation.rs"]
mod operation;
use crate::write_gate::WriteGate;
use operation::{OperationGate, OperationLease};

#[path = "immutable_batch.rs"]
mod immutable_batch;

#[path = "portable_store.rs"]
pub mod portable_store;

/// The number of bytes an opaque version token occupies in storage.
const TOKEN_BYTES: usize = 16;

/// Why one engine operation could not produce a contract answer.
///
/// This is the internal error of the binding. It is mapped to
/// [`AuthorityFailure`] at the public boundary, and the mapping is the whole
/// point: the contract distinguishes *refused* from *ambiguous*, and only the
/// engine knows which engine failures leave the outcome unknown.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EngineError {
    /// The engine failed, classified into the closed transient family.
    Engine(TransientClass),
    /// A value could not cross the SQL boundary intact.
    Marshal(MarshalError),
    /// The issuance ledger could not mint another token.
    Token(TokenMintError),
    /// The contract itself refuses this operation.
    Contract(AuthorityRefusal),
    /// A zero-row result disagreed with the state that explains it.
    Disambiguation(DisambiguationRefusal),
    /// An operation asked for SQL that is not in the closed statement set.
    ///
    /// This is a programming error in this crate, surfaced rather than
    /// papered over: the set is closed, so the alternative is improvising SQL.
    UnknownStatement(&'static str),
    /// The store on disk carries a schema generation this build does not write.
    SchemaVersionMismatch {
        /// What the store carries.
        found: i64,
        /// What this build writes.
        expected: i64,
    },
    /// A stored token was not the expected width.
    TokenWidth {
        /// The width found in storage.
        found: usize,
    },
    /// A row that must exist did not.
    RowMissing {
        /// Which statement expected it.
        statement: &'static str,
    },
    /// Opening strictly read-only could not read the database because WAL-index
    /// or journal recovery would mutate files on disk (`frankengit-doctor-damaged-store-00ziy`).
    ReadOnlyRecoveryRequired,
    /// `COMMIT` encountered an I/O or WAL-sync failure whose on-disk outcome is
    /// unknown (`frankengit-push-ack-before-durable-9kt0k`). WAL frames may
    /// already be present on disk, so this never maps to a refusal; the
    /// connection is tainted until reopened and reconciled from disk.
    CommitSyncIndeterminate,
    /// A prior `COMMIT` on this connection failed its WAL sync, tainting the
    /// connection (`frankengit-push-ack-before-durable-9kt0k`). Reusing the
    /// connection after a failed `fsync` could mask the earlier failure; reopen
    /// the store and reconcile committed state from disk.
    CommitSyncTainted,
}

// The contract's errors travel in `Result`s that clippy holds to 128 bytes.
const _: () = assert!(size_of::<EngineError>() <= 128);

impl core::fmt::Display for EngineError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Engine(class) => write!(f, "engine failure classified {}", class.as_str()),
            Self::Marshal(error) => write!(f, "{error}"),
            Self::Token(error) => write!(f, "{error}"),
            Self::Contract(refusal) => write!(f, "the contract refuses: {refusal:?}"),
            Self::Disambiguation(refusal) => write!(f, "{refusal:?}"),
            Self::UnknownStatement(name) => {
                write!(f, "`{name}` is not in the closed statement set")
            }
            Self::SchemaVersionMismatch { found, expected } => write!(
                f,
                "the store carries schema generation {found}, this build writes {expected}; \
                 migrating in place would rewrite canonical bytes"
            ),
            Self::TokenWidth { found } => {
                write!(f, "a stored token is {found} bytes, not {TOKEN_BYTES}")
            }
            Self::RowMissing { statement } => {
                write!(f, "`{statement}` returned no row where one must exist")
            }
            Self::ReadOnlyRecoveryRequired => write!(
                f,
                "read-only open refused: authority database has an unrecovered WAL/journal state \
                 that cannot be read without modifying sidecar files"
            ),
            Self::CommitSyncIndeterminate => write!(
                f,
                "authority COMMIT sync failed with an I/O error; publication outcome is unknown \
                 and this connection is tainted until reopened and reconciled from disk"
            ),
            Self::CommitSyncTainted => write!(
                f,
                "authority connection is tainted after a previous failed COMMIT sync; \
                 refusing reuse until reopened and reconciled from disk"
            ),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<MarshalError> for EngineError {
    fn from(error: MarshalError) -> Self {
        Self::Marshal(error)
    }
}

impl From<TokenMintError> for EngineError {
    fn from(error: TokenMintError) -> Self {
        Self::Token(error)
    }
}

impl From<&FrankenError> for EngineError {
    fn from(error: &FrankenError) -> Self {
        Self::Engine(classify_franken_error(error))
    }
}

impl EngineError {
    /// The transient class this error should be retried under, if any.
    #[must_use]
    pub const fn transient_class(&self) -> TransientClass {
        match self {
            Self::Engine(class) => *class,
            // A failed COMMIT sync or tainted connection has an unknown on-disk
            // outcome and must never be retried in place.
            Self::CommitSyncIndeterminate | Self::CommitSyncTainted => {
                TransientClass::OutcomeIndeterminate
            }
            // Nothing else is a property of contention: replaying the whole
            // transaction would produce the identical answer.
            _ => TransientClass::Permanent,
        }
    }

    /// Map to the contract's failure vocabulary.
    ///
    /// The distinction that matters: an indeterminate publication outcome is
    /// [`AuthorityFailure::Ambiguous`], which by construction cannot prove no
    /// effect occurred. Everything else here is a refusal, and a refusal is a
    /// promise that the store applied nothing.
    #[must_use]
    pub const fn into_failure(self) -> AuthorityFailure {
        match self {
            Self::Contract(refusal) => AuthorityFailure::Refused(refusal),
            Self::Disambiguation(DisambiguationRefusal::Contract(refusal)) => {
                AuthorityFailure::Refused(refusal)
            }
            Self::Engine(TransientClass::OutcomeIndeterminate)
            | Self::CommitSyncIndeterminate
            | Self::CommitSyncTainted => {
                AuthorityFailure::Ambiguous(fgit_authority::AmbiguityReason::NoResponse)
            }
            // §5.2: client cancellation never proves non-commit, so a cancelled
            // operation must not come back as a refusal. `frankengit-w1ik`.
            Self::Engine(TransientClass::Cancelled) => {
                AuthorityFailure::Ambiguous(fgit_authority::AmbiguityReason::Cancelled)
            }
            Self::Engine(class) if class.is_retryable() => {
                AuthorityFailure::Refused(AuthorityRefusal::Throttled)
            }
            _ => AuthorityFailure::Refused(AuthorityRefusal::Unavailable),
        }
    }
}

/// The embedded `FrankenSQLite` authority store.
///
/// One instance owns one `AsyncConnection`, which owns one worker thread, which
/// owns the `!Send` `Connection`. Nothing here is shared between processes: the
/// admitted concurrency envelope in [`crate::envelope`] bounds what may open
/// the same file.
#[derive(Debug)]
pub struct FsqliteAuthorityStore {
    connection: AsyncConnection,
    operations: OperationGate,
    /// What [`Self::fresh_connection`] opens. `None` for a handle that cannot
    /// write and for a database that no second connection can reach.
    path: Option<String>,
    instance: StoreInstanceId,
    limits: AuthorityLimits,
    /// Write-once bodies already read or accepted; see [`BodyCache`].
    bodies: BodyCache,
    /// Adaptive authority-CAS retry controller (`frankengit-root-doctrine-x2mv.4.37`),
    /// optionally shared across a serving node's pooled `NodeLanes` children.
    contention_retry: Arc<SharedAdaptiveRetryController>,
    /// Set permanently when a `COMMIT` encounters an I/O/sync failure so the
    /// connection cannot be reused before reopening and reconciling from disk
    /// (`frankengit-push-ack-before-durable-9kt0k`). Shared with a connection from
    /// [`Self::fresh_connection`]: both write the same log.
    commit_sync_tainted: Arc<AtomicBool>,
    /// Set before an explicitly opted-out pre-head staging transaction switches
    /// `PRAGMA synchronous = NORMAL` and cleared only after `PRAGMA synchronous = FULL`
    /// has been restored, so even a dropped or cancelled staging future cannot
    /// leave the connection in `NORMAL` for a subsequent transaction.
    synchronous_restore_pending: AtomicBool,
    /// Shared opener lock keeping first-opener `-shm` cleanup mutually exclusive
    /// with every live `AsyncConnection` (`frankengit-stale-wal-index-owayu`).
    /// Declared after `connection` so Rust drop order closes the connection first.
    shm_guard: ShmOpenGuard,
}

impl FsqliteAuthorityStore {
    /// Open a store, applying the schema and establishing identity.
    ///
    /// `instance` is supplied rather than generated: this crate has no
    /// randomness capability, and an identity that differed between runs would
    /// make tokens irreproducible. On an existing store the recorded identity
    /// wins, because tokens already in the ledger were minted under it.
    ///
    /// # Errors
    ///
    /// Returns the classified engine failure, or
    /// [`EngineError::SchemaVersionMismatch`] if the store was written by a
    /// build with a different schema generation.
    pub async fn open<Caps>(
        cx: &Cx<Caps>,
        path: impl Into<String>,
        instance: StoreInstanceId,
        limits: AuthorityLimits,
    ) -> Result<Self, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        Self::open_with_retry_controller(
            cx,
            path,
            instance,
            limits,
            Arc::new(SharedAdaptiveRetryController::new()),
        )
        .await
    }

    /// Open a store attached to a caller-shared [`SharedAdaptiveRetryController`].
    ///
    /// Serving processes share one controller across their pooled `NodeLanes`
    /// connections so contention observations, e-process regime transitions,
    /// and `AGENTS.md` §8 epoch logs span the whole service rather than
    /// resetting on each reopened handle.
    ///
    /// # Errors
    ///
    /// Returns the classified engine failure, or
    /// [`EngineError::SchemaVersionMismatch`] if the store was written by a
    /// build with a different schema generation.
    pub async fn open_with_retry_controller<Caps>(
        cx: &Cx<Caps>,
        path: impl Into<String>,
        instance: StoreInstanceId,
        limits: AuthorityLimits,
        contention_retry: Arc<SharedAdaptiveRetryController>,
    ) -> Result<Self, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let path = path.into();
        Box::pin(async move {
            let shm_guard = ShmOpenGuard::acquire_writable(cx, &path, false).await?;
            let mut attempt: u32 = 0;
            loop {
                if cx.is_cancel_requested() || cx.checkpoint().is_err() {
                    return Err(EngineError::Engine(TransientClass::Cancelled));
                }
                let connection = match AsyncConnection::open(cx, path.clone()).await {
                    Ok(connection) => connection,
                    Err(error) => {
                        let mapped = EngineError::from(&error);
                        if mapped.transient_class().is_retryable() && attempt < 64 {
                            attempt += 1;
                            sleep_open_retry_backoff(cx, attempt).await?;
                            continue;
                        }
                        return Err(mapped);
                    }
                };

                let mut store = Self {
                    connection,
                    operations: OperationGate::new(WriteGate::beside(&path)),
                    path: is_guarded_file_path(&path).then(|| path.clone()),
                    instance,
                    limits,
                    bodies: BodyCache::new(),
                    contention_retry: Arc::clone(&contention_retry),
                    commit_sync_tainted: Arc::new(AtomicBool::new(false)),
                    synchronous_restore_pending: AtomicBool::new(false),
                    shm_guard: ShmOpenGuard::noop(),
                };
                match store.establish(cx, instance).await {
                    Ok(recorded) => {
                        store.instance = recorded;
                        store.shm_guard = shm_guard;
                        return Ok(store);
                    }
                    Err(error) => {
                        let _ = store.connection.close(cx).await;
                        if error.transient_class().is_retryable() && attempt < 64 {
                            attempt += 1;
                            sleep_open_retry_backoff(cx, attempt).await?;
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
        })
        .await
    }

    /// Open an existing store strictly read-only without running DDL, writes,
    /// migration repairs, or close-time checkpoints
    /// (`frankengit-doctor-damaged-store-00ziy`).
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::ReadOnlyRecoveryRequired`] if WAL-index/journal
    /// recovery would need to mutate files on disk,
    /// [`EngineError::SchemaVersionMismatch`] if the store's schema generation
    /// differs, [`EngineError::RowMissing`] if the store identity row is absent,
    /// or the classified engine failure.
    pub async fn open_read_only<Caps>(
        cx: &Cx<Caps>,
        path: impl Into<String>,
        instance: StoreInstanceId,
        limits: AuthorityLimits,
    ) -> Result<Self, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        Self::open_read_only_with_retry_controller(
            cx,
            path,
            instance,
            limits,
            Arc::new(SharedAdaptiveRetryController::new()),
        )
        .await
    }

    /// Open an existing store strictly read-only attached to a caller-shared
    /// [`SharedAdaptiveRetryController`].
    ///
    /// Never runs DDL, never creates the database or sidecars, never triggers
    /// `fsqlite` open-time migration repairs, and never checkpoints on close.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::ReadOnlyRecoveryRequired`] if reading would
    /// require mutating WAL-index/journal sidecars, or the classified engine
    /// failure.
    pub async fn open_read_only_with_retry_controller<Caps>(
        cx: &Cx<Caps>,
        path: impl Into<String>,
        instance: StoreInstanceId,
        limits: AuthorityLimits,
        contention_retry: Arc<SharedAdaptiveRetryController>,
    ) -> Result<Self, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let path = path.into();
        Box::pin(async move {
            if cx.is_cancel_requested() || cx.checkpoint().is_err() {
                return Err(EngineError::Engine(TransientClass::Cancelled));
            }
            if read_only_stale_shm_confirmed(cx, &path).await? {
                return Err(EngineError::ReadOnlyRecoveryRequired);
            }
            let connection =
                AsyncConnection::open_schema_only_sync(path).map_err(|error| match error {
                    FrankenError::BusyRecovery | FrankenError::ReadOnly => {
                        EngineError::ReadOnlyRecoveryRequired
                    }
                    other => EngineError::from(&other),
                })?;

            let mut store = Self {
                connection,
                // A handle that cannot write needs no writers' lock.
                operations: OperationGate::new(WriteGate::none()),
                path: None,
                instance,
                limits,
                bodies: BodyCache::new(),
                contention_retry,
                commit_sync_tainted: Arc::new(AtomicBool::new(false)),
                synchronous_restore_pending: AtomicBool::new(false),
                shm_guard: ShmOpenGuard::noop(),
            };
            match store.verify_existing_identity(cx).await {
                Ok(recorded_instance) => Ok(Self {
                    instance: recorded_instance,
                    ..store
                }),
                Err(error) => {
                    let _ = store.connection.close(cx).await;
                    Err(error)
                }
            }
        })
        .await
    }

    /// Read and verify the existing identity row without issuing any DDL or
    /// write statements.
    async fn verify_existing_identity<Caps>(
        &self,
        cx: &Cx<Caps>,
    ) -> Result<StoreInstanceId, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let rows = self.query(cx, "identity.read", &[]).await?;
        let row = rows.first().ok_or(EngineError::RowMissing {
            statement: "identity.read",
        })?;
        let recorded = read_unsigned(row, 0)?;
        let version = read_unsigned(row, 1)?;
        let found = i64::try_from(version).unwrap_or(i64::MAX);
        if found != SCHEMA_VERSION {
            return Err(EngineError::SchemaVersionMismatch {
                found,
                expected: SCHEMA_VERSION,
            });
        }
        Ok(StoreInstanceId::from_raw(recorded))
    }

    /// Run `PRAGMA quick_check(16)` through the closed statement set and return
    /// any reported integrity failures (empty `Vec` means clean `"ok"`).
    ///
    /// Bounded to at most 16 reported errors by the fixed SQL statement
    /// (`frankengit-doctor-damaged-store-00ziy`).
    ///
    /// # Errors
    ///
    /// Returns the classified engine error if the pragma statement itself could
    /// not be executed (for example, severe corruption or cancellation).
    pub async fn integrity_quick_check<Caps>(
        &self,
        cx: &Cx<Caps>,
    ) -> Result<Vec<String>, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let _lease = self.operation(cx).await?;
        let rows = self.query(cx, "integrity.quick_check", &[]).await?;
        if rows.is_empty() {
            return Ok(vec!["PRAGMA quick_check(16) returned no rows".to_owned()]);
        }
        let mut messages = Vec::with_capacity(rows.len());
        for row in &rows {
            let text = match row.get(0) {
                Some(SqliteValue::Text(value)) => value.to_string(),
                Some(other) => format!("{other:?}"),
                None => "PRAGMA quick_check(16) returned an empty row".to_owned(),
            };
            messages.push(text);
        }
        if messages
            .first()
            .is_some_and(|first| first.eq_ignore_ascii_case("ok"))
            && messages
                .iter()
                .skip(1)
                .all(|line| line.starts_with("note: "))
        {
            return Ok(Vec::new());
        }
        let errors: Vec<String> = messages
            .into_iter()
            .filter(|line| !line.eq_ignore_ascii_case("ok") && !line.starts_with("note: "))
            .take(16)
            .collect();
        if errors.is_empty() {
            Ok(vec!["PRAGMA quick_check(16) did not return ok".to_owned()])
        } else {
            Ok(errors)
        }
    }

    /// Apply `PRAGMA synchronous = FULL`, the DDL, and read or create the identity row.
    async fn establish<Caps>(
        &self,
        cx: &Cx<Caps>,
        proposed: StoreInstanceId,
    ) -> Result<StoreInstanceId, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        // Safe default from statement 1 (`frankengit-push-ack-before-durable-9kt0k`):
        // every writable authority connection commits under `FULL` (per-commit
        // WAL sync) so no statement can quietly acknowledge unsynced state.
        let _ = commit_sync_mode(AuthorityTransactionKind::EstablishSchemaAndIdentity);
        self.execute(cx, "durability.synchronous_full", &[]).await?;

        // The first opener writes the schema and the identity row, so it takes
        // the writers' lock. In an established store the statements below
        // change nothing, and opening it never waits for a writer.
        let established = self
            .query(cx, "identity.read", &[])
            .await
            .is_ok_and(|rows| !rows.is_empty());
        let mut lease = self.operations.acquire(cx).await?;
        if !established {
            lease.exclude_other_writers(cx).await?;
        }

        for statement in ddl_statements() {
            self.connection
                .execute(cx, statement.sql)
                .await
                .map_err(|error| EngineError::from(&error))?;
        }

        let rows = self.query(cx, "identity.read", &[]).await?;
        if let Some(row) = rows.first() {
            let recorded = read_unsigned(row, 0)?;
            let version = read_unsigned(row, 1)?;
            let found = i64::try_from(version).unwrap_or(i64::MAX);
            if found != SCHEMA_VERSION {
                return Err(EngineError::SchemaVersionMismatch {
                    found,
                    expected: SCHEMA_VERSION,
                });
            }
            return Ok(StoreInstanceId::from_raw(recorded));
        }

        let version = u64::try_from(SCHEMA_VERSION).unwrap_or(0);
        self.execute(
            cx,
            "identity.create",
            &[unsigned(proposed.raw())?, unsigned(version)?],
        )
        .await?;
        Ok(proposed)
    }

    /// Another connection to the same database, for an operation that this one
    /// cannot finish (`frankengit-zr5py`).
    ///
    /// After the log has restarted, `fsqlite 0.4.13` can compute the commit
    /// clock of a connection too low. The engine then refuses each of its
    /// writes to a page that a commit above that clock has changed, until some
    /// other connection commits. A new connection starts with the right clock,
    /// and its commit corrects the old one.
    ///
    /// A failed disk sync on either connection stops both.
    ///
    /// `fsqlite 0.6.0` computes the clock correctly (`bd-r0n0h` upstream);
    /// remove this with that upgrade (`frankengit-eg5mu`).
    ///
    /// The result has a boxed type of its own: without it, proving that the
    /// retrying operations are `Send` exceeds the compiler's recursion limit.
    fn fresh_connection<'a>(
        &'a self,
        cx: &'a Cx,
    ) -> Pin<Box<dyn Future<Output = Option<Self>> + Send + 'a>> {
        Box::pin(async move {
            let mut fresh = Self::open_with_retry_controller(
                cx,
                self.path.clone()?,
                self.instance,
                self.limits,
                Arc::clone(&self.contention_retry),
            )
            .await
            .ok()?;
            fresh.commit_sync_tainted = Arc::clone(&self.commit_sync_tainted);
            Some(fresh)
        })
    }

    /// Close the connection, awaiting quiescence.
    ///
    /// The engine's `close_sync` is a `Drop` backstop and cannot prove the
    /// worker drained; this is the only shutdown path this crate uses.
    ///
    /// # Errors
    ///
    /// Returns the classified engine failure if the worker did not close
    /// cleanly.
    pub async fn close<Caps>(&mut self, cx: &Cx<Caps>) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        // Exclusive &mut self prevents live operation futures (which borrow
        // &self) from repopulating this directly owned cache during shutdown.
        // An abandoned SQL command cannot execute its dropped future's later
        // cache insertion. Clear before awaiting close so a dropped/cancelled
        // close cannot leave cached answers after the worker has stopped.
        // Delegate directly: the engine must still replay a terminal close
        // result even when a subsequent caller's context is already cancelled.
        self.bodies.clear();
        if self.commit_sync_tainted.load(Ordering::Acquire) {
            // Never trigger a close-time WAL checkpoint or secondary fsync on a
            // connection tainted by a failed COMMIT sync: join the worker without
            // checkpointing so the next fresh opener reconciles directly from WAL.
            let result = self
                .connection
                .close_without_checkpoint_sync()
                .map_err(|error| EngineError::from(&*error));
            self.shm_guard.release();
            return result;
        }
        let result = self
            .connection
            .close(cx)
            .await
            .map_err(|error| EngineError::from(&*error));
        if result.is_ok() {
            self.shm_guard.release();
        }
        result
    }

    /// Whether a previous `COMMIT` on this connection hit an I/O or sync failure,
    /// tainting the connection against further reuse until reopen/reconciliation.
    #[must_use]
    pub fn is_commit_sync_tainted(&self) -> bool {
        self.commit_sync_tainted.load(Ordering::Acquire)
    }

    /// Read the connection's active `PRAGMA synchronous` level (`0`=OFF,
    /// `1`=NORMAL, `2`=FULL, `3`=EXTRA) through the closed statement set.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::CommitSyncTainted`] if this connection is tainted,
    /// or the classified engine/marshal error if the pragma query fails.
    pub async fn synchronous_mode<Caps>(&self, cx: &Cx<Caps>) -> Result<u64, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let _lease = self.operation_with_sync(cx, true).await?;
        let rows = self.query(cx, "durability.synchronous_read", &[]).await?;
        let row = rows.first().ok_or(EngineError::RowMissing {
            statement: "durability.synchronous_read",
        })?;
        match row.get(0) {
            Some(SqliteValue::Integer(value)) if *value >= 0 => {
                Ok(u64::try_from(*value).unwrap_or(u64::MAX))
            }
            Some(SqliteValue::Text(text)) => match text.to_ascii_uppercase().as_str() {
                "OFF" | "0" => Ok(0),
                "NORMAL" | "1" => Ok(1),
                "FULL" | "2" => Ok(2),
                "EXTRA" | "3" => Ok(3),
                _ => Err(EngineError::Marshal(MarshalError::ColumnTypeUnexpected {
                    column: 0,
                    expected: "synchronous mode",
                })),
            },
            _ => read_unsigned(row, 0).map_err(EngineError::from),
        }
    }

    /// This store's identity.
    #[must_use]
    pub const fn instance_id(&self) -> StoreInstanceId {
        self.instance
    }

    /// The advisory contention-retry controller's current state and epoch log.
    ///
    /// The production [`AsyncAuthorityStore`] boundary selects one bounded
    /// policy per operation and records its observed contention when it ends.
    /// Abandoned or ambiguous operations force the evidence-gap fallback;
    /// the controller never decides whether an authority operation committed.
    #[must_use]
    pub fn contention_retry_snapshot(&self) -> AdaptiveRetrySnapshot {
        self.contention_retry.snapshot()
    }

    /// The declared bounds this instance enforces.
    #[must_use]
    pub const fn limits(&self) -> AuthorityLimits {
        self.limits
    }

    /// Whether an earlier operation may still mutate the owned connection.
    ///
    /// This is a conservative nonblocking observation: an active operation and
    /// a dropped operation awaiting worker recovery both return true. False
    /// means idle and finalized at this instant; a caller starting a new
    /// operation must still establish its own external resource custody first.
    #[must_use]
    pub fn may_have_unfinalized_operation(&self) -> bool {
        self.operations.may_have_unfinalized_operation()
    }

    /// Execute one named statement from the closed set.
    async fn execute<Caps>(
        &self,
        cx: &Cx<Caps>,
        name: &'static str,
        params: &[SqliteValue],
    ) -> Result<u64, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let statement = operation_statement(name).ok_or(EngineError::UnknownStatement(name))?;
        let changed = self
            .connection
            .execute_with_params(cx, statement.sql, params)
            .await
            .map_err(|error| EngineError::from(&error))?;
        Ok(u64::try_from(changed).unwrap_or(u64::MAX))
    }

    /// Run one named query from the closed set.
    async fn query<Caps>(
        &self,
        cx: &Cx<Caps>,
        name: &'static str,
        params: &[SqliteValue],
    ) -> Result<Vec<Row>, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let statement = operation_statement(name).ok_or(EngineError::UnknownStatement(name))?;
        self.connection
            .query_with_params(cx, statement.sql, params)
            .await
            .map_err(|error| EngineError::from(&error))
    }

    /// Recover a previous unfinished operation before serving any new read or
    /// write, restoring `PRAGMA synchronous = FULL` if an earlier deferred
    /// pre-head staging batch switched the connection to `NORMAL`.
    async fn operation<Caps>(&self, cx: &Cx<Caps>) -> Result<OperationLease, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        self.operation_with_sync(cx, false).await
    }

    /// Acquire the exclusive operation lease, optionally preserving an already
    /// active deferred-sync state across consecutive read-only or pre-head
    /// staging calls so one push performs at most two `PRAGMA synchronous`
    /// transitions (`NORMAL` once on the first staged write, `FULL` once before
    /// the covering `SyncedFull` commit) instead of toggling per write.
    ///
    /// Recovery of a dropped predecessor transaction always restores `FULL`.
    async fn operation_with_sync<Caps>(
        &self,
        cx: &Cx<Caps>,
        keep_deferred_sync: bool,
    ) -> Result<OperationLease, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        if self.commit_sync_tainted.load(Ordering::Acquire) {
            return Err(EngineError::CommitSyncTainted);
        }
        let mut lease = self.operations.acquire(cx).await?;
        if self.commit_sync_tainted.load(Ordering::Acquire) {
            return Err(EngineError::CommitSyncTainted);
        }
        let recovered = lease.needs_recovery();
        if recovered {
            // The barrier drains whatever a dropped caller left queued on the
            // worker, and any engine answer proves that drain; only a
            // cancelled barrier may never have reached the worker. A
            // transaction whose concurrent session the engine already aborted
            // answers every statement, the barrier included, with "rollback
            // required": clearing exactly that state is what recovery is for,
            // so the rollback below still runs. Before this, the barrier's
            // error ended recovery and the store reported itself
            // permanently unavailable (x2mv.4.27).
            match self.query(cx, "identity.read", &[]).await {
                Err(cancelled @ EngineError::Engine(TransientClass::Cancelled)) => {
                    return Err(cancelled);
                }
                Err(error) if !self.connection.in_transaction() => return Err(error),
                Ok(_) | Err(_) => {}
            }
            if self.connection.in_transaction() {
                self.connection
                    .rollback_transaction(cx)
                    .await
                    .map_err(|error| EngineError::from(&error))?;
            }
            lease.finalized();
        }
        if (!keep_deferred_sync || recovered)
            && self.synchronous_restore_pending.load(Ordering::Acquire)
        {
            match self.restore_synchronous_full(cx).await {
                Ok(()) => {}
                Err(cancelled @ EngineError::Engine(TransientClass::Cancelled)) => {
                    return Err(cancelled);
                }
                Err(_) => {
                    self.commit_sync_tainted.store(true, Ordering::Release);
                    return Err(EngineError::CommitSyncIndeterminate);
                }
            }
        }
        Ok(lease)
    }

    /// Transiently switch the connection to `PRAGMA synchronous = NORMAL` for
    /// an explicitly opted-out pre-head staging transaction while holding the
    /// exclusive [`OperationLease`]. No-op if already in deferred-sync mode from
    /// an immediately preceding pre-head staging call. Marks
    /// `synchronous_restore_pending` first so any later `SyncedFull` write or
    /// recovery unconditionally restores `FULL` before committing.
    pub(super) async fn enter_deferred_commit_sync<Caps>(
        &self,
        cx: &Cx<Caps>,
    ) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        if self.synchronous_restore_pending.load(Ordering::Acquire) {
            return Ok(());
        }
        self.synchronous_restore_pending
            .store(true, Ordering::Release);
        self.execute(cx, "durability.synchronous_normal", &[])
            .await
            .map(|_| ())
    }

    /// Restore `PRAGMA synchronous = FULL` after an explicitly opted-out
    /// pre-head staging transaction (or during recovery of a dropped one).
    pub(super) async fn restore_synchronous_full<Caps>(
        &self,
        cx: &Cx<Caps>,
    ) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        self.execute(cx, "durability.synchronous_full", &[]).await?;
        self.synchronous_restore_pending
            .store(false, Ordering::Release);
        Ok(())
    }

    /// Best-effort restoration of `PRAGMA synchronous = FULL` when a deferred
    /// staging transaction failed; if restoration fails, `synchronous_restore_pending`
    /// remains set so the next `SyncedFull` `operation(cx)` call restores `FULL`
    /// before issuing any SQL (or taints on restore error).
    pub(super) async fn finalize_deferred_commit_sync_err<Caps>(&self, cx: &Cx<Caps>)
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        if !self.commit_sync_tainted.load(Ordering::Acquire) && !self.connection.in_transaction() {
            let _ = self.restore_synchronous_full(cx).await;
        }
    }

    /// Begin a transaction that writes, once every other writer has finished.
    async fn begin_write<Caps>(
        &self,
        cx: &Cx<Caps>,
        lease: &mut OperationLease,
    ) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        lease.exclude_other_writers(cx).await?;
        self.begin(cx, lease).await
    }

    /// Begin a transaction that only reads. Writers use [`Self::begin_write`].
    async fn begin<Caps>(
        &self,
        cx: &Cx<Caps>,
        lease: &mut OperationLease,
    ) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        lease.begin_attempted();
        self.connection
            .begin_transaction(cx)
            .await
            .map_err(|error| EngineError::from(&error))
    }

    async fn commit<Caps>(
        &self,
        cx: &Cx<Caps>,
        lease: &mut OperationLease,
        kind: AuthorityTransactionKind,
    ) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        if matches!(commit_sync_mode(kind), CommitSyncMode::SyncedFull)
            && self.synchronous_restore_pending.load(Ordering::Acquire)
        {
            // Structural fail-closed guard: no SyncedFull commit may ever
            // execute while the connection is still in deferred-sync mode.
            self.commit_sync_tainted.store(true, Ordering::Release);
            return Err(EngineError::CommitSyncTainted);
        }
        lease.commit_sent();
        if let Err(error) = self.connection.commit_transaction(cx).await {
            if is_commit_io_error(&error) {
                lease.commit_answered();
                self.commit_sync_tainted.store(true, Ordering::Release);
                return Err(EngineError::CommitSyncIndeterminate);
            }
            let error = EngineError::from(&error);
            // A cancelled caller stops waiting while the worker may still be
            // committing. Every other class is the worker's own answer.
            if !matches!(
                error,
                EngineError::Engine(
                    TransientClass::Cancelled | TransientClass::OutcomeIndeterminate
                )
            ) {
                lease.commit_answered();
            }
            return Err(error);
        }
        lease.finalized();
        Ok(())
    }

    /// Roll back, preserving the error that caused it.
    ///
    /// Preserve the original failure, keeping the connection quarantined when
    /// rollback cannot finish under this caller's context. A later live caller
    /// must drain and finalize it before receiving any repository state.
    async fn rollback_after<Caps>(
        &self,
        cx: &Cx<Caps>,
        lease: &mut OperationLease,
        cause: EngineError,
    ) -> EngineError
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        if self.commit_sync_tainted.load(Ordering::Acquire)
            || matches!(
                cause,
                EngineError::CommitSyncIndeterminate | EngineError::CommitSyncTainted
            )
        {
            return cause;
        }
        if self.connection.rollback_transaction(cx).await.is_ok() {
            lease.finalized();
        }
        cause
    }

    /// The next issuance sequence, derived from the committed ledger.
    async fn next_sequence<Caps>(
        &self,
        cx: &Cx<Caps>,
    ) -> Result<crate::token::IssuanceSequence, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let rows = self.query(cx, "issuance.max_sequence", &[]).await?;
        let row = rows.first().ok_or(EngineError::RowMissing {
            statement: "issuance.max_sequence",
        })?;
        let committed_maximum = read_optional_unsigned(row, 0)?;
        Ok(next_issuance_after(committed_maximum)?)
    }

    /// Occupancy of one bounded table, read from committed rows.
    ///
    /// A declared ceiling has to be measured against what the database holds,
    /// not against process memory: a reopened store must enforce the same
    /// ceiling it enforced before the kill, and a counter in memory would
    /// forget. Same reasoning as `issuance.max_sequence`.
    ///
    /// COST, stated rather than hidden: `COUNT(*)` is a scan. The body and
    /// version-token checks take it only when [`Self::certainly_below`] cannot
    /// rule a refusal out, i.e. near the ceiling (frankengit-8b50); a head
    /// creation, which is rare, still takes it.
    async fn occupancy<Caps>(
        &self,
        cx: &Cx<Caps>,
        statement: &'static str,
    ) -> Result<usize, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let rows = self.query(cx, statement, &[]).await?;
        let row = rows.first().ok_or(EngineError::RowMissing { statement })?;
        let counted = read_unsigned(row, 0)?;
        // Saturating rather than wrapping, and toward "full" rather than
        // "empty": a count that cannot be represented is not a reason to admit
        // one more row. Unreachable on any target whose usize is 64 bits.
        Ok(usize::try_from(counted).unwrap_or(usize::MAX))
    }

    /// Whether `adding` new rows on top of a table's stored ones certainly
    /// stay below `limit`, answered without a table scan (frankengit-8b50).
    /// `rowid_bound` reads the table's largest rowid. No statement assigns a
    /// rowid, so fsqlite gives every row a distinct positive one and the
    /// largest bounds the row count from above (gaps only loosen it); fsqlite
    /// answers `MAX(rowid)` with one seek to the last leaf. `false` means only
    /// that the exact count must decide.
    pub(crate) async fn certainly_below<Caps>(
        &self,
        cx: &Cx<Caps>,
        rowid_bound: &'static str,
        adding: usize,
        limit: usize,
    ) -> Result<bool, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let rows = self.query(cx, rowid_bound, &[]).await?;
        let row = rows.first().ok_or(EngineError::RowMissing {
            statement: rowid_bound,
        })?;
        // NULL is an empty table. Saturating toward "full", as in `occupancy`.
        let bound = read_optional_unsigned(row, 0)?.unwrap_or(0);
        let bound = usize::try_from(bound).unwrap_or(usize::MAX);
        Ok(bound.saturating_add(adding) < limit)
    }

    /// [`Self::certainly_below`] for `adding` new bodies and `immutable_slots`.
    pub(crate) async fn bodies_certainly_fit<Caps>(
        &self,
        cx: &Cx<Caps>,
        adding: usize,
    ) -> Result<bool, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        self.certainly_below(cx, "body.rowid_bound", adding, self.limits.immutable_slots)
            .await
    }

    /// Record one minted token in the append-only ledger.
    async fn record_issuance<Caps>(
        &self,
        cx: &Cx<Caps>,
        token: AuthorityVersionToken,
        sequence: crate::token::IssuanceSequence,
        head_key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<(), EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        self.execute(
            cx,
            "issuance.record",
            &[
                blob(&token.to_opaque_bytes()),
                unsigned(sequence.get())?,
                blob(head_key.as_bytes()),
                unsigned(generation.get())?,
                blob(body),
            ],
        )
        .await
        .map(|_| ())
    }

    /// Read the head slot, if it exists.
    async fn head_row<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &HeadKey,
    ) -> Result<Option<(AuthorityVersionToken, HeadGeneration, Vec<u8>)>, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let rows = self.query(cx, "head.read", &[blob(key.as_bytes())]).await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let token = token_from_row(row, 0)?;
        let generation = generation_from_row(row, 1)?;
        let body = read_blob(row, 2)?.to_vec();
        Ok(Some((token, generation, body)))
    }

    /// Reject a body the declared limits do not admit.
    const fn admit_body(&self, body: &[u8]) -> Result<(), EngineError> {
        if body.len() > self.limits.body_bytes {
            return Err(EngineError::Contract(AuthorityRefusal::BodyTooLarge {
                len: body.len(),
                limit: self.limits.body_bytes,
            }));
        }
        Ok(())
    }

    /// Write an immutable body if and only if the slot is empty.
    ///
    /// # Errors
    ///
    /// Returns a classified engine failure, or the contract's refusal if the
    /// body exceeds the declared bound.
    pub async fn put_if_absent<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        self.put_if_absent_with_kind(cx, key, body, AuthorityTransactionKind::PutImmutableBody)
            .await
    }

    /// Stage one immutable body whose durability is covered by an immediately
    /// following `SyncedFull` head publication in the same WAL stream
    /// (`frankengit-push-ack-before-durable-9kt0k`).
    ///
    /// Falls back safely to `SyncedFull` if `deferred_sync_reason` is empty.
    ///
    /// # Errors
    ///
    /// Returns a classified engine failure, or the contract's refusal if the
    /// body exceeds the declared bound.
    pub async fn put_if_absent_staged_for_head_publication<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &ImmutableKey,
        body: &[u8],
        deferred_sync_reason: &'static str,
    ) -> Result<PutOutcome, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let kind = if deferred_sync_reason.trim().is_empty() {
            AuthorityTransactionKind::PutImmutableBody
        } else {
            AuthorityTransactionKind::StageImmutableBodyForHeadPublication
        };
        self.put_if_absent_with_kind(cx, key, body, kind).await
    }

    async fn put_if_absent_with_kind<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &ImmutableKey,
        body: &[u8],
        kind: AuthorityTransactionKind,
    ) -> Result<PutOutcome, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        self.admit_body(body)?;
        let deferred = matches!(
            commit_sync_mode(kind),
            CommitSyncMode::DeferredCoveredByHeadSync { .. }
        );
        let mut lease = self.operation_with_sync(cx, deferred).await?;
        // Only committed, write-once bytes enter this cache. Comparing them
        // settles both retry and conflict without another BEGIN/count/INSERT/
        // read/COMMIT cycle. The operation lease above still checks caller
        // cancellation and repairs an abandoned predecessor transaction.
        if let Some(identical) = self.bodies.matches(key.as_bytes(), body) {
            return Ok(if identical {
                PutOutcome::IdenticalRetry
            } else {
                PutOutcome::Conflict
            });
        }
        if deferred {
            self.enter_deferred_commit_sync(cx).await?;
        }
        if let Err(cause) = self.begin_write(cx, &mut lease).await {
            if deferred {
                self.finalize_deferred_commit_sync_err(cx).await;
            }
            return Err(cause);
        }
        match self.put_body(cx, key, body).await {
            Ok(outcome) => {
                // A failed COMMIT leaves the connection in its transaction
                // (the engine has already aborted the concurrent session), so
                // it is rolled back here like every other failure, keeping
                // the original error. Propagating it bare left the lease
                // unfinalized for the next caller to recover (x2mv.4.27).
                if let Err(cause) = self.commit(cx, &mut lease, kind).await {
                    let cause = self.rollback_after(cx, &mut lease, cause).await;
                    if deferred {
                        self.finalize_deferred_commit_sync_err(cx).await;
                    }
                    return Err(cause);
                }
                // Committed as these exact bytes, or already present as these
                // exact bytes: either way they are the key's bytes for good.
                if matches!(outcome, PutOutcome::Created | PutOutcome::IdenticalRetry) {
                    self.bodies.insert(key.as_bytes(), body);
                }
                Ok(outcome)
            }
            Err(cause) => {
                let cause = self.rollback_after(cx, &mut lease, cause).await;
                if deferred {
                    self.finalize_deferred_commit_sync_err(cx).await;
                }
                Err(cause)
            }
        }
    }

    async fn put_body<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        // `immutable_slots` applies to a body that actually occupies a new
        // slot. A retry of one already present occupies nothing, and the
        // reference admits it at capacity (reference.rs: the check sits in the
        // `None` arm, after the identical-retry and conflict arms), so the
        // existence read is taken only once the ceiling is reached.
        let limit = self.limits.immutable_slots;
        // The exact count is a table scan; it is taken only when the rowid
        // bound cannot rule a refusal out (frankengit-8b50).
        if !self.bodies_certainly_fit(cx, 0).await? {
            let occupancy = self.occupancy(cx, "body.count").await?;
            if occupancy >= limit
                && self
                    .query(cx, "body.read", &[blob(key.as_bytes())])
                    .await?
                    .is_empty()
            {
                return Err(EngineError::Contract(AuthorityRefusal::CapacityExhausted {
                    occupancy,
                    limit,
                }));
            }
        }

        let changed = self
            .execute(
                cx,
                "body.put_if_absent",
                &[blob(key.as_bytes()), blob(body)],
            )
            .await?;

        match interpret_put_if_absent(changed) {
            PutStep::Created => Ok(PutOutcome::Created),
            PutStep::OccupiedNeedsComparison => {
                let rows = self.query(cx, "body.read", &[blob(key.as_bytes())]).await?;
                let row = rows.first().ok_or(EngineError::RowMissing {
                    statement: "body.read",
                })?;
                let stored = read_blob(row, 0)?;
                Ok(compare_stored_body(stored, body))
            }
        }
    }

    /// Hit and retention counters of this store's immutable-body cache.
    #[must_use]
    pub fn body_cache_stats(&self) -> crate::BodyCacheStats {
        self.bodies.stats()
    }

    /// Read one immutable body by exact key.
    ///
    /// # Errors
    ///
    /// Returns the classified engine failure.
    pub async fn read_immutable<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &ImmutableKey,
    ) -> Result<ImmutableRead, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        // The lease is still taken on a hit: it serializes the worker and
        // carries cancellation and recovery, which a hit must not skip.
        let _lease = self.operation_with_sync(cx, true).await?;
        if let Some(body) = self.bodies.get(key.as_bytes()) {
            return Ok(ImmutableRead::Present(body));
        }
        let rows = self.query(cx, "body.read", &[blob(key.as_bytes())]).await?;
        match rows.first() {
            None => Ok(ImmutableRead::Absent),
            Some(row) => {
                let body = read_blob(row, 0)?;
                self.bodies.insert(key.as_bytes(), body);
                Ok(ImmutableRead::Present(body.to_vec()))
            }
        }
    }

    /// Read the current head, its token, and its generation.
    ///
    /// # Errors
    ///
    /// Returns the classified engine failure.
    pub async fn read_head<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &HeadKey,
    ) -> Result<HeadRead, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let _lease = self.operation_with_sync(cx, true).await?;
        match self.head_row(cx, key).await? {
            None => Ok(HeadRead::Absent),
            Some((token, generation, body)) => Ok(HeadRead::Present(HeadReadReceipt::new(
                key.clone(),
                token,
                generation,
                body,
            ))),
        }
    }

    /// Create the repository head slot if and only if it is empty.
    ///
    /// # Errors
    ///
    /// Returns a classified engine failure, or the contract's refusal if the
    /// body exceeds the declared bound or the ledger cannot mint.
    pub async fn initialize_head<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<HeadInit, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        self.admit_body(body)?;
        let mut lease = self.operation(cx).await?;
        self.begin_write(cx, &mut lease).await?;
        match self.create_head(cx, key, generation, body).await {
            Ok(outcome) => {
                // A failed COMMIT leaves the connection in its transaction
                // (the engine has already aborted the concurrent session), so
                // it is rolled back here like every other failure, keeping
                // the original error. Propagating it bare left the lease
                // unfinalized for the next caller to recover (x2mv.4.27).
                if let Err(cause) = self
                    .commit(cx, &mut lease, AuthorityTransactionKind::InitializeHead)
                    .await
                {
                    return Err(self.rollback_after(cx, &mut lease, cause).await);
                }
                Ok(outcome)
            }
            Err(cause) => Err(self.rollback_after(cx, &mut lease, cause).await),
        }
    }

    async fn create_head<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<HeadInit, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        // `head_slots` and `version_tokens` both apply to a head that is
        // actually created. An identical retry or a conflict on an existing
        // slot creates nothing and mints nothing, and the reference admits both
        // at capacity, so the ceilings are consulted only once the slot is
        // known absent. Checked before minting, and in the reference's order:
        // head slots, then version tokens.
        if self.head_row(cx, key).await?.is_none() {
            let head_limit = self.limits.head_slots;
            let heads = self.occupancy(cx, "head.count").await?;
            if heads >= head_limit {
                return Err(EngineError::Contract(AuthorityRefusal::CapacityExhausted {
                    occupancy: heads,
                    limit: head_limit,
                }));
            }

            let token_limit = self.limits.version_tokens;
            if !self
                .certainly_below(cx, "issuance.rowid_bound", 0, token_limit)
                .await?
            {
                let issued = self.occupancy(cx, "issuance.count").await?;
                if issued >= token_limit {
                    return Err(EngineError::Contract(AuthorityRefusal::CapacityExhausted {
                        occupancy: issued,
                        limit: token_limit,
                    }));
                }
            }
        }

        let sequence = self.next_sequence(cx).await?;
        let token = mint_token(self.instance, sequence);

        let changed = self
            .execute(
                cx,
                "head.create_if_absent",
                &[
                    blob(key.as_bytes()),
                    blob(&token.to_opaque_bytes()),
                    unsigned(generation.get())?,
                    blob(body),
                ],
            )
            .await?;

        match interpret_head_create(changed) {
            HeadInitStep::Created => {
                // The token is recorded only because it was actually used. A
                // ledger entry for a token no head carries would make a forged
                // receipt authenticate.
                self.record_issuance(cx, token, sequence, key, generation, body)
                    .await?;
                Ok(HeadInit::Created(HeadReadReceipt::new(
                    key.clone(),
                    token,
                    generation,
                    body.to_vec(),
                )))
            }
            HeadInitStep::OccupiedNeedsComparison => {
                let (existing_token, existing_generation, existing_body) = self
                    .head_row(cx, key)
                    .await?
                    .ok_or(EngineError::Disambiguation(
                        DisambiguationRefusal::RowCountContradictsState,
                    ))?;

                if existing_generation == generation && existing_body == body {
                    Ok(HeadInit::IdenticalRetry(HeadReadReceipt::new(
                        key.clone(),
                        existing_token,
                        existing_generation,
                        existing_body,
                    )))
                } else {
                    Ok(HeadInit::Conflict)
                }
            }
        }
    }

    /// Replace the head if and only if it still carries `expected`.
    ///
    /// A successful call is the linearization point of the repository mutation
    /// whose decision batch the new body commits to. The exact predecessor
    /// token and the strictly increasing generation are both conditions of the
    /// `UPDATE`, so a losing candidate changes zero rows rather than racing a
    /// check performed in this process.
    ///
    /// # Errors
    ///
    /// Returns a classified engine failure, or the contract's refusal when the
    /// token was never issued, names another head, or does not advance the
    /// generation.
    pub async fn compare_exchange_head<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> Result<CasOutcome, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        self.admit_body(new_body)?;
        let mut lease = self.operation(cx).await?;
        self.begin_write(cx, &mut lease).await?;
        match self
            .exchange_head(cx, key, expected, new_generation, new_body)
            .await
        {
            Ok(outcome) => {
                // A failed COMMIT leaves the connection in its transaction
                // (the engine has already aborted the concurrent session), so
                // it is rolled back here like every other failure, keeping
                // the original error. Propagating it bare left the lease
                // unfinalized for the next caller to recover (x2mv.4.27).
                if let Err(cause) = self
                    .commit(
                        cx,
                        &mut lease,
                        AuthorityTransactionKind::CompareExchangeHead,
                    )
                    .await
                {
                    return Err(self.rollback_after(cx, &mut lease, cause).await);
                }
                Ok(outcome)
            }
            Err(cause) => Err(self.rollback_after(cx, &mut lease, cause).await),
        }
    }

    async fn exchange_head<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> Result<CasOutcome, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        // A published exchange mints a token, so `version_tokens` applies to
        // it -- but a losing candidate mints nothing and must not be refused
        // for capacity. The reference reaches its capacity check only after the
        // predecessor token matches and the generation is strictly increasing,
        // so those same two conditions gate it here; anything else falls
        // through to the ordinary CAS disambiguation below.
        // Every decision mints a token, so the ledger only grows: the exact
        // count is taken only when the rowid bound cannot rule a refusal out
        // (frankengit-8b50).
        let token_limit = self.limits.version_tokens;
        if !self
            .certainly_below(cx, "issuance.rowid_bound", 0, token_limit)
            .await?
        {
            let issued = self.occupancy(cx, "issuance.count").await?;
            if issued >= token_limit
                && let Some((current, current_generation, _)) = self.head_row(cx, key).await?
                && current == expected
                && new_generation > current_generation
            {
                return Err(EngineError::Contract(AuthorityRefusal::CapacityExhausted {
                    occupancy: issued,
                    limit: token_limit,
                }));
            }
        }

        let sequence = self.next_sequence(cx).await?;
        let token = mint_token(self.instance, sequence);
        let generation = unsigned(new_generation.get())?;

        let changed = self
            .execute(
                cx,
                "head.compare_exchange",
                &[
                    blob(&token.to_opaque_bytes()),
                    generation.clone(),
                    blob(new_body),
                    blob(key.as_bytes()),
                    blob(&expected.to_opaque_bytes()),
                    generation,
                ],
            )
            .await?;

        match interpret_compare_exchange(changed) {
            CasStep::Published => {
                self.record_issuance(cx, token, sequence, key, new_generation, new_body)
                    .await?;
                Ok(CasOutcome::Committed(HeadReadReceipt::new(
                    key.clone(),
                    token,
                    new_generation,
                    new_body.to_vec(),
                )))
            }
            CasStep::UnchangedNeedsDisambiguation => {
                // Zero rows has four possible causes and they are not
                // interchangeable: a token this store never issued is a
                // refusal, while a token it issued and superseded is an
                // ordinary lost race. Provenance is checked before staleness.
                let issued = self.issued_head_key(cx, expected).await?;
                let observed = self
                    .head_row(cx, key)
                    .await?
                    .map(|(token, generation, _)| ObservedHead { token, generation });

                disambiguate_compare_exchange(
                    expected,
                    new_generation,
                    issued.as_deref(),
                    key.as_bytes(),
                    observed,
                )
                .map_err(EngineError::Disambiguation)
            }
        }
    }

    /// The head key a token was issued for, if this store issued it.
    async fn issued_head_key<Caps>(
        &self,
        cx: &Cx<Caps>,
        token: AuthorityVersionToken,
    ) -> Result<Option<Vec<u8>>, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let rows = self
            .query(cx, "issuance.read", &[blob(&token.to_opaque_bytes())])
            .await?;
        match rows.first() {
            None => Ok(None),
            Some(row) => Ok(Some(read_blob(row, 0)?.to_vec())),
        }
    }

    /// Publish terminal outcome entries and replace the head atomically.
    ///
    /// The atomicity is the engine's, not this crate's discipline: everything
    /// below runs inside a single `BEGIN`/`COMMIT`, so a crash or a lost
    /// response cannot leave the head advanced with outcome records missing.
    /// That window is exactly the §5.2 defect this operation exists to close.
    ///
    /// # Errors
    ///
    /// Returns a classified engine failure, or the contract's refusal when an
    /// outcome key already holds different bytes — in which case nothing is
    /// written and the head does not move.
    pub async fn publish_head_with_outcomes<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> Result<CasOutcome, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        // The witness must be bound to the token this CAS conditions on. One
        // minted against a different head proves nothing about this one, and
        // accepting it would restore exactly the window the witness exists to
        // close: a duplicate check performed against state the CAS does not
        // cover. Refused before anything is written.
        if witness.bound_to() != expected {
            return Err(EngineError::Contract(AuthorityRefusal::TokenKeyMismatch));
        }
        self.admit_body(new_body)?;
        for (_, bytes) in outcomes {
            self.admit_body(bytes)?;
        }

        let mut lease = self.operation(cx).await?;
        self.begin_write(cx, &mut lease).await?;
        match self
            .publish_atomically(cx, key, expected, new_generation, new_body, outcomes)
            .await
        {
            Ok(outcome @ CasOutcome::Committed(_)) => {
                // A failed COMMIT leaves the connection in its transaction
                // (the engine has already aborted the concurrent session), so
                // it is rolled back here like every other failure, keeping
                // the original error. Propagating it bare left the lease
                // unfinalized for the next caller to recover (x2mv.4.27).
                if let Err(cause) = self
                    .commit(
                        cx,
                        &mut lease,
                        AuthorityTransactionKind::PublishHeadWithOutcomes,
                    )
                    .await
                {
                    return Err(self.rollback_after(cx, &mut lease, cause).await);
                }
                // The head and these exact write-once outcomes committed
                // together. Admission immediately reads the entries back to
                // reconcile each decision; the ordinary body cache can serve
                // those reads only after the transaction has succeeded.
                // Larger primitive calls still publish, without unbounded
                // cache work between COMMIT and its acknowledgement.
                if fgit_authority::validate_immutable_batch(outcomes, self.limits).is_ok() {
                    for (outcome_key, bytes) in outcomes {
                        self.bodies.insert(outcome_key.as_bytes(), bytes);
                    }
                }
                Ok(outcome)
            }
            Ok(CasOutcome::PredecessorMismatch) => {
                // `publish_atomically` stages outcome rows before attempting
                // the exact-predecessor exchange. A publisher can lose after
                // its duplicate scan but before that exchange, so committing
                // this ordinary CAS outcome would make the losing rows visible
                // without their head. An awaited rollback is part of proving
                // the contract's "nothing written" result; if cleanup fails,
                // propagate that failure instead of claiming a no-effect loss.
                self.connection
                    .rollback_transaction(cx)
                    .await
                    .map_err(|error| EngineError::from(&error))?;
                lease.finalized();
                Ok(CasOutcome::PredecessorMismatch)
            }
            Err(cause) => Err(self.rollback_after(cx, &mut lease, cause).await),
        }
    }

    /// The body of the atomic publication, inside the caller's transaction.
    ///
    /// Outcome entries are staged **before** the conditional head replacement,
    /// mirroring body-first/head-last — but the ordering is belt-and-braces
    /// here rather than load-bearing, because the whole sequence commits or
    /// aborts as one. The head CAS remains the linearization point; what
    /// changes is that the outcome records are part of what it makes durable.
    async fn publish_atomically<Caps>(
        &self,
        cx: &Cx<Caps>,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
    ) -> Result<CasOutcome, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        if !outcomes.is_empty() {
            let mut put_outcomes = Vec::with_capacity(outcomes.len());
            let mut all_cached = true;
            for (outcome_key, bytes) in outcomes {
                let cached = self
                    .bodies
                    .matches(outcome_key.as_bytes(), bytes)
                    .map(|identical| {
                        if identical {
                            PutOutcome::IdenticalRetry
                        } else {
                            PutOutcome::Conflict
                        }
                    });
                if cached == Some(PutOutcome::Conflict) {
                    return Err(EngineError::Contract(AuthorityRefusal::TokenBodyMismatch));
                }
                all_cached &= cached.is_some();
                put_outcomes.push(cached);
            }
            if !all_cached {
                self.stage_batch(cx, outcomes, &mut put_outcomes).await?;
            }
            for outcome in put_outcomes {
                match outcome {
                    Some(PutOutcome::Created | PutOutcome::IdenticalRetry) => {}
                    // A different terminal decision already recorded for this key.
                    // Fail closed and write nothing: a partially applied
                    // publication is the state this operation exists to prevent.
                    Some(PutOutcome::Conflict) => {
                        return Err(EngineError::Contract(AuthorityRefusal::TokenBodyMismatch));
                    }
                    None => {
                        return Err(EngineError::Contract(AuthorityRefusal::Unavailable));
                    }
                }
            }
        }
        self.exchange_head(cx, key, expected, new_generation, new_body)
            .await
    }

    /// Confirm that this store issued `receipt` exactly as presented.
    ///
    /// Success proves authenticity, never currency: a genuine receipt for a
    /// superseded head still authenticates, and still loses the exchange.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityRefusal::UnknownVersionToken`] for a token this store
    /// never minted, and the corresponding mismatch refusal when the presented
    /// bytes, key, or generation differ from what was issued.
    pub async fn authenticate_head_receipt<Caps>(
        &self,
        cx: &Cx<Caps>,
        receipt: &HeadReadReceipt,
    ) -> Result<AuthenticatedHead, EngineError>
    where
        Caps: cap::SubsetOf<cap::All>,
        cap::None: cap::SubsetOf<Caps>,
    {
        let _lease = self.operation_with_sync(cx, true).await?;
        let rows = self
            .query(
                cx,
                "issuance.read",
                &[blob(&receipt.token().to_opaque_bytes())],
            )
            .await?;
        let Some(row) = rows.first() else {
            return Err(EngineError::Contract(AuthorityRefusal::UnknownVersionToken));
        };

        let issued_key = read_blob(row, 0)?;
        if issued_key != receipt.key().as_bytes() {
            return Err(EngineError::Contract(AuthorityRefusal::TokenKeyMismatch));
        }
        let issued_generation = generation_from_row(row, 1)?;
        if issued_generation != receipt.generation() {
            return Err(EngineError::Contract(
                AuthorityRefusal::TokenGenerationMismatch,
            ));
        }
        let issued_body = read_blob(row, 2)?;
        if issued_body != receipt.body() {
            return Err(EngineError::Contract(AuthorityRefusal::TokenBodyMismatch));
        }

        Ok(AuthenticatedHead::new(receipt.clone(), self.instance))
    }
}

/// Read a version token from a `BLOB` column.
fn token_from_row(row: &Row, column: usize) -> Result<AuthorityVersionToken, EngineError> {
    let bytes = read_blob(row, column)?;
    let exact: [u8; TOKEN_BYTES] = bytes
        .try_into()
        .map_err(|_| EngineError::TokenWidth { found: bytes.len() })?;
    Ok(AuthorityVersionToken::from_opaque_bytes(exact))
}

/// Read a head generation from an `INTEGER` column.
fn generation_from_row(row: &Row, column: usize) -> Result<HeadGeneration, EngineError> {
    let raw = read_unsigned(row, column)?;
    head_generation_from_unsigned(raw, column)
}

/// Validate the unsigned SQL value as a live head generation.
///
/// [`read_unsigned`] already refuses negative SQL integers.  This second
/// conversion is deliberately separate: zero is non-negative at the SQL
/// boundary but reserved by [`HeadGeneration`], so describing it as a
/// fabricated negative would hide the actual damaged-row condition.
const fn head_generation_from_unsigned(
    raw: u64,
    column: usize,
) -> Result<HeadGeneration, EngineError> {
    match HeadGeneration::try_new(raw) {
        Ok(generation) => Ok(generation),
        Err(_) => Err(EngineError::Marshal(MarshalError::HeadGenerationZero {
            column,
        })),
    }
}

/// Run one whole logical transaction under the retry law, awaiting the wait.
///
/// This is the asynchronous driver of the law in [`crate::retry`]. It shares
/// the decision with the synchronous driver via
/// [`decide_after_failure`] rather than restating it, because a retry policy
/// that disagreed with itself across two call paths is exactly how a
/// transaction gets replayed after an indeterminate outcome.
///
/// `attempt` runs the **entire** transaction from the beginning every time.
pub async fn run_with_retry<T, A, W>(
    budget: RetryBudget,
    backoff: BackoffPlan,
    mut attempt: A,
    mut wait: W,
) -> RetryOutcome<T>
where
    A: AsyncFnMut(u32) -> Result<T, EngineError>,
    W: AsyncFnMut(u64),
{
    let mut budget = budget;
    let mut elapsed = 0_u64;

    for attempt_number in 1..=budget.max_attempts() {
        let class = match attempt(attempt_number).await {
            Ok(value) => return RetryOutcome::Completed(value),
            Err(error) => error.transient_class(),
        };
        match decide_after_failure(budget, backoff, attempt_number, elapsed, class) {
            RetryVerdict::FreshSnapshotRequired => {
                return RetryOutcome::FreshSnapshotRequired {
                    attempts: attempt_number,
                };
            }
            RetryVerdict::OutcomeIndeterminate => {
                return RetryOutcome::OutcomeIndeterminate {
                    attempts: attempt_number,
                };
            }
            RetryVerdict::Permanent => {
                return RetryOutcome::Permanent {
                    attempts: attempt_number,
                };
            }
            RetryVerdict::Exhausted(exhausted) => return RetryOutcome::Exhausted(exhausted),
            RetryVerdict::Retry {
                delay_ticks,
                budget: next,
            } => {
                wait(delay_ticks).await;
                elapsed = elapsed.saturating_add(delay_ticks);
                budget = next;
            }
        }
    }

    RetryOutcome::Permanent {
        attempts: budget.max_attempts(),
    }
}

/// Production retry profile for one store operation, in millisecond ticks.
///
/// Every trait operation below is one whole SQL transaction, so this is the
/// §3.4 whole-transaction retry, never a statement replay. The time bound is
/// the caller's own remaining deadline (§3.4: "subject to ... the remaining
/// budget", backoff "stops before the parent deadline"); a fixed 2 s window
/// under a 15 s or longer request deadline let a contended loser give up while
/// its request still had most of its budget, and HTTP then had to report
/// `outcome_unknown` for a deterministic refusal (x2mv.4.27). The controller
/// selects a bounded backoff at entry; the unchanged retry law and attempt
/// bound remain authoritative, and each failure refreshes the remaining time.
/// The retry window when the caller's context carries no deadline.
const OPERATION_RETRY_FALLBACK_MS: u64 = 2_000;

/// Per-call jitter seeds, so concurrent contenders on one store separate
/// instead of re-colliding on identical delays. Deterministic in call order.
static OPERATION_RETRY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// The current task's runtime timer, when it has one. Time belongs to the
/// runtime (§3.3): without a runtime clock the operation is not retried.
pub(crate) fn runtime_timer() -> Option<asupersync::time::TimerDriverHandle> {
    asupersync::Cx::current().and_then(|cx| cx.timer_driver())
}

/// Bounded backoff for concurrent post-crash open retries (e.g., two openers
/// racing `fsqlite`'s WAL-to-SHM recovery scan after first-opener `-shm`
/// cleanup).
pub(crate) async fn sleep_open_retry_backoff<Caps>(
    cx: &Cx<Caps>,
    attempt: u32,
) -> Result<(), EngineError>
where
    Caps: cap::SubsetOf<cap::All>,
    cap::None: cap::SubsetOf<Caps>,
{
    if cx.is_cancel_requested() || cx.checkpoint().is_err() {
        return Err(EngineError::Engine(TransientClass::Cancelled));
    }
    let delay_ms = (2_u64 << attempt.saturating_sub(1).min(4)).min(25);
    if let Some(timer) = runtime_timer() {
        asupersync::time::sleep(timer.now(), Duration::from_millis(delay_ms)).await;
    } else {
        std::thread::yield_now();
    }
    if cx.is_cancel_requested() || cx.checkpoint().is_err() {
        return Err(EngineError::Engine(TransientClass::Cancelled));
    }
    Ok(())
}

/// Confirm strictly read-only stale `-shm` across brief rechecks so a live
/// writer mid-publish is never misclassified as a crashed store.
async fn read_only_stale_shm_confirmed<Caps>(cx: &Cx<Caps>, path: &str) -> Result<bool, EngineError>
where
    Caps: cap::SubsetOf<cap::All>,
    cap::None: cap::SubsetOf<Caps>,
{
    for check in 0..8_u32 {
        if cx.is_cancel_requested() || cx.checkpoint().is_err() {
            return Err(EngineError::Engine(TransientClass::Cancelled));
        }
        match read_only_has_stale_shm(path) {
            Ok(false) => return Ok(false),
            Ok(true) => {
                if check == 7 {
                    return Ok(true);
                }
                if let Some(timer) = runtime_timer() {
                    asupersync::time::sleep(timer.now(), Duration::from_millis(15)).await;
                } else {
                    return Ok(true);
                }
            }
            Err(_) => return Ok(false),
        }
    }
    Ok(false)
}

/// The caller's remaining deadline in milliseconds, read against the clock
/// its budget was minted on, or `None` when its context has no deadline.
fn parent_remaining_ms(cx: &Cx) -> Option<u64> {
    let native = cx.attached_native_cx().or_else(asupersync::Cx::current)?;
    // Budget::remaining_time returns None both without a deadline and after
    // expiry. Preserve that distinction here: an expired request has zero
    // allowance, never a fresh OPERATION_RETRY_FALLBACK_MS window.
    let deadline = native.budget().deadline?;
    Some(deadline.duration_since(native.now()) / 1_000_000)
}

/// Retry state for one production store operation.
///
/// Only transient classes that prove no effect are retried; cancellation,
/// indeterminate outcomes and permanent errors end the loop on the attempt
/// that produced them. The decision is [`decide_after_failure`], the same law
/// [`run_with_retry`] and the synchronous driver apply. Once the law stops,
/// the last real error is mapped exactly as a single attempt would be, so an
/// exhausted contention retry is still `Refused(Throttled)`: no effect, never
/// an ambiguity.
///
/// [`Self::needs_fresh_connection`] tells the driver when repeating the
/// transaction on the same connection has become pointless.
struct OperationRetry<'a> {
    cx: &'a Cx,
    controller: &'a SharedAdaptiveRetryController,
    budget: RetryBudget,
    backoff: BackoffPlan,
    elapsed_ticks: u64,
    attempt: u32,
    attempts_started: u32,
    contended: bool,
    completed: bool,
    outdated_in_a_row: u32,
}

/// Refusals for an outdated snapshot in a row after which an operation moves to
/// a fresh connection. Writers take turns ([`crate::write_gate`]) and every
/// attempt begins a new transaction, so a real conflict does not repeat itself.
const OUTDATED_BEFORE_FRESH_CONNECTION: u32 = 3;

impl<'a> OperationRetry<'a> {
    fn new(
        instance: StoreInstanceId,
        cx: &'a Cx,
        controller: &'a SharedAdaptiveRetryController,
    ) -> Self {
        let budget = if runtime_timer().is_some() {
            RetryBudget::new(
                parent_remaining_ms(cx).unwrap_or(OPERATION_RETRY_FALLBACK_MS),
                MAX_TRANSIENT_ATTEMPTS,
            )
        } else {
            RetryBudget::new(0, 1)
        };
        let seed = instance.raw() ^ OPERATION_RETRY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Self {
            cx,
            controller,
            budget,
            // Freeze this operation's policy, including its jitter seed. A
            // peer's observation may select a new epoch for the next call,
            // but cannot rewrite a partially executed operation's plan.
            backoff: controller.backoff_plan(seed),
            elapsed_ticks: 0,
            attempt: 1,
            attempts_started: 0,
            contended: false,
            completed: false,
            outdated_in_a_row: 0,
        }
    }

    /// Whether the last few attempts all failed on an outdated snapshot. True
    /// again after as many further ones, in case no connection could be opened.
    const fn needs_fresh_connection(&self) -> bool {
        self.outdated_in_a_row != 0
            && self
                .outdated_in_a_row
                .is_multiple_of(OUTDATED_BEFORE_FRESH_CONNECTION)
    }

    const fn start_attempt(&mut self) {
        self.attempts_started += 1;
    }

    fn complete<T>(&mut self, outcome: &Result<T, AuthorityFailure>) {
        self.completed = true;
        let retries = self.attempts_started.saturating_sub(1);
        if matches!(outcome, Err(AuthorityFailure::Ambiguous(_))) {
            let _ = self.controller.record_incomplete(self.contended, retries);
        } else {
            let _ = self.controller.record_operation(self.contended, retries);
        }
    }

    /// The runtime wait before the next whole-transaction attempt, or the
    /// contract failure this attempt's error ends the operation with.
    fn after_failure(
        &mut self,
        error: EngineError,
    ) -> Result<asupersync::time::Sleep, AuthorityFailure> {
        self.contended |= error.transient_class().is_retryable();
        self.outdated_in_a_row = if error.transient_class() == TransientClass::BusySnapshot {
            self.outdated_in_a_row + 1
        } else {
            0
        };
        // SQL work and operation-gate waits consume the parent's time too;
        // subtracting only our planned sleeps could otherwise extend a retry
        // beyond the deadline, under either the fixed or adaptive policy.
        if let Some(remaining) = parent_remaining_ms(self.cx) {
            self.budget = RetryBudget::new(
                self.budget.remaining_ticks().min(remaining),
                self.budget.max_attempts(),
            );
        }
        match decide_after_failure(
            self.budget,
            self.backoff,
            self.attempt,
            self.elapsed_ticks,
            error.transient_class(),
        ) {
            RetryVerdict::Retry {
                delay_ticks,
                budget,
            } => {
                let timer = runtime_timer().ok_or_else(|| error.clone().into_failure())?;
                self.budget = budget;
                self.elapsed_ticks = self.elapsed_ticks.saturating_add(delay_ticks);
                self.attempt += 1;
                Ok(asupersync::time::sleep(
                    timer.now(),
                    Duration::from_millis(delay_ticks),
                ))
            }
            RetryVerdict::FreshSnapshotRequired
            | RetryVerdict::OutcomeIndeterminate
            | RetryVerdict::Permanent
            | RetryVerdict::Exhausted(_) => Err(error.into_failure()),
        }
    }
}

impl Drop for OperationRetry<'_> {
    fn drop(&mut self) {
        if !self.completed && self.attempts_started != 0 {
            // A dropped future may have dispatched SQL. It is neither a
            // successful observation nor proof that no contention occurred.
            // Retain the known attempt count and invalidate adaptive support.
            let _ = self
                .controller
                .record_incomplete(self.contended, self.attempts_started.saturating_sub(1));
        }
    }
}

/// Wait under the caller's cancellation ownership, not merely a timer. In
/// particular, cancellation during a long backoff must wake the operation
/// without starting another SQL transaction or changing ambiguity semantics.
async fn wait_for_retry(cx: &Cx, wait: asupersync::time::Sleep) -> Result<(), AuthorityFailure> {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    use asupersync::channel::oneshot;

    let cancelled = || EngineError::Engine(TransientClass::Cancelled).into_failure();
    if cx.is_cancel_requested() || cx.checkpoint().is_err() {
        return Err(cancelled());
    }
    let native = cx
        .attached_native_cx()
        .or_else(asupersync::Cx::current)
        .ok_or(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))?;
    let mut wait = std::pin::pin!(wait);
    let mut local_cancel = std::pin::pin!(cx.wait_for_local_cancel_request());
    // Holding the sender open makes this receiver a native-cancellation
    // wakeup, exactly as in the connection's OperationGate.
    let (native_sender, mut native_receiver) = oneshot::channel::<()>();
    let mut native_cancel = std::pin::pin!(native_receiver.recv(&native));
    let result = poll_fn(|task| {
        if local_cancel.as_mut().poll(task).is_ready() {
            return Poll::Ready(Err(cancelled()));
        }
        if let Poll::Ready(outcome) = native_cancel.as_mut().poll(task) {
            return Poll::Ready(Err(match outcome {
                Err(oneshot::RecvError::Cancelled) => cancelled(),
                _ => AuthorityFailure::Refused(AuthorityRefusal::Unavailable),
            }));
        }
        wait.as_mut().poll(task).map(|()| {
            if cx.is_cancel_requested() || cx.checkpoint().is_err() {
                Err(cancelled())
            } else if parent_remaining_ms(cx) == Some(0) {
                // All preceding attempts proved no effect; an expired retry
                // allowance does not turn that knowledge into an ambiguity.
                Err(AuthorityFailure::Refused(AuthorityRefusal::Throttled))
            } else {
                Ok(())
            }
        })
    })
    .await;
    drop(native_sender);
    result
}

/// Re-run `$operation` (one whole SQL transaction) under [`OperationRetry`].
/// `$store` names the connection each attempt runs on: this handle's own, or a
/// fresh one once [`OperationRetry::needs_fresh_connection`] says so.
/// A macro rather than a generic driver keeps each trait future a plain state
/// machine over the operation's own future, so proving it `Send` stays local.
macro_rules! with_transient_retry {
    ($own:expr, $cx:expr, $store:ident => $operation:expr) => {{
        let own: &FsqliteAuthorityStore = $own;
        let mut fresh: Option<FsqliteAuthorityStore> = None;
        let mut retry = OperationRetry::new(own.instance, $cx, &own.contention_retry);
        let outcome = loop {
            retry.start_attempt();
            let attempt = {
                let $store = fresh.as_ref().unwrap_or(own);
                $operation.await
            };
            match attempt {
                Ok(value) => break Ok(value),
                Err(error) => match retry.after_failure(error) {
                    Ok(wait) => {
                        if let Err(failure) = wait_for_retry($cx, wait).await {
                            break Err(failure);
                        }
                    }
                    Err(failure) => break Err(failure),
                },
            }
            if fresh.is_none() && retry.needs_fresh_connection() {
                fresh = own.fresh_connection($cx).await;
            }
        };
        retry.complete(&outcome);
        if let Some(mut fresh) = fresh {
            // The outcome is settled; a failed close only leaves its cleanup
            // to the next opener.
            let _ = fresh.close($cx).await;
        }
        outcome
    }};
}

// ---------------------------------------------------------------------------
// The production trait impl (t7ip condition 2).
//
// The inherent methods above ARE the implementation; this impl is the published
// surface over them, so there is exactly one body per operation and no place for
// the two to drift. Every method here is a delegation plus the error mapping to
// the contract vocabulary.
// ---------------------------------------------------------------------------

impl AsyncAuthorityStore for FsqliteAuthorityStore {
    /// `FrankenSQLite`'s own capability context at full capability.
    ///
    /// Not asupersync's `Cx` — the two are distinct types bridged by
    /// `set_native_cx`. Threaded per call, never stored on the store, so
    /// per-request budget and cancellation reach the operation.
    type Context = Cx;

    fn instance_id(&self) -> StoreInstanceId {
        Self::instance_id(self)
    }

    fn limits(&self) -> AuthorityLimits {
        Self::limits(self)
    }

    fn put_if_absent(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
        body: &[u8],
    ) -> impl Future<Output = Result<PutOutcome, AuthorityFailure>> + Send {
        Box::pin(async move {
            with_transient_retry!(self, cx, store => Self::put_if_absent(store, cx, key, body))
        })
    }

    fn put_if_absent_batch(
        &self,
        cx: &Self::Context,
        entries: &[(ImmutableKey, Vec<u8>)],
    ) -> impl Future<Output = Result<Vec<PutOutcome>, fgit_authority::ImmutableBatchFailure>> + Send
    {
        Box::pin(async move {
            fgit_authority::validate_immutable_batch(entries, self.limits)?;
            if entries.is_empty() {
                return Ok(Vec::new());
            }
            // Retry one complete transaction from a fresh snapshot. An interrupted
            // native batch exposes no individually settled prefix: its COMMIT may
            // have executed, so the caller must reconcile every requested key.
            with_transient_retry!(self, cx, store => store.put_batch_once(cx, entries)).map_err(
                |source| fgit_authority::ImmutableBatchFailure::Interrupted {
                    completed: 0,
                    source,
                },
            )
        })
    }

    fn put_if_absent_staged_for_head_publication(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
        body: &[u8],
        deferred_sync_reason: &'static str,
    ) -> impl Future<Output = Result<PutOutcome, AuthorityFailure>> + Send {
        Box::pin(async move {
            with_transient_retry!(
                self,
                cx,
                store => Self::put_if_absent_staged_for_head_publication(
                    store,
                    cx,
                    key,
                    body,
                    deferred_sync_reason
                )
            )
        })
    }

    fn put_if_absent_batch_staged_for_head_publication(
        &self,
        cx: &Self::Context,
        entries: &[(ImmutableKey, Vec<u8>)],
        deferred_sync_reason: &'static str,
    ) -> impl Future<Output = Result<Vec<PutOutcome>, fgit_authority::ImmutableBatchFailure>> + Send
    {
        Box::pin(async move {
            fgit_authority::validate_immutable_batch(entries, self.limits)?;
            if entries.is_empty() {
                return Ok(Vec::new());
            }
            let kind = if deferred_sync_reason.trim().is_empty() {
                AuthorityTransactionKind::PutImmutableBodyBatch
            } else {
                AuthorityTransactionKind::StageImmutableBodyBatchForHeadPublication
            };
            with_transient_retry!(self, cx, store => store.put_batch_once_with_kind(cx, entries, kind))
                .map_err(
                    |source| fgit_authority::ImmutableBatchFailure::Interrupted {
                        completed: 0,
                        source,
                    },
                )
        })
    }

    fn read_immutable(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
    ) -> impl Future<Output = Result<ImmutableRead, AuthorityFailure>> + Send {
        Box::pin(async move {
            with_transient_retry!(self, cx, store => Self::read_immutable(store, cx, key))
        })
    }

    fn read_immutable_batch(
        &self,
        cx: &Self::Context,
        keys: &[ImmutableKey],
    ) -> impl Future<Output = Result<Vec<ImmutableRead>, AuthorityFailure>> + Send {
        Box::pin(async move {
            with_transient_retry!(self, cx, store => store.read_batch_once(cx, keys))
        })
    }

    fn initialize_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> impl Future<Output = Result<HeadInit, AuthorityFailure>> + Send {
        Box::pin(async move {
            with_transient_retry!(
                self,
                cx,
                store => Self::initialize_head(store, cx, key, generation, body)
            )
        })
    }

    fn read_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
    ) -> impl Future<Output = Result<HeadRead, AuthorityFailure>> + Send {
        Box::pin(async move {
            with_transient_retry!(self, cx, store => Self::read_head(store, cx, key))
        })
    }

    fn compare_exchange_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        Box::pin(async move {
            with_transient_retry!(
                self,
                cx,
                store => Self::compare_exchange_head(store, cx, key, expected, new_generation, new_body)
            )
        })
    }

    fn publish_head_with_outcomes(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        Box::pin(async move {
            with_transient_retry!(
                self,
                cx,
                store => Self::publish_head_with_outcomes(
                    store,
                    cx,
                    key,
                    expected,
                    new_generation,
                    new_body,
                    outcomes,
                    witness,
                )
            )
        })
    }

    fn authenticate_head_receipt(
        &self,
        cx: &Self::Context,
        receipt: &HeadReadReceipt,
    ) -> impl Future<Output = Result<AuthenticatedHead, AuthorityFailure>> + Send {
        Box::pin(async move {
            with_transient_retry!(self, cx, store => Self::authenticate_head_receipt(store, cx, receipt))
        })
    }
}

#[cfg(test)]
#[path = "retry_integration_tests.rs"]
mod retry_integration_tests;

#[cfg(test)]
#[path = "outdated_clock_tests.rs"]
mod outdated_clock_tests;

#[cfg(test)]
mod tests {
    use super::{
        AuthorityFailure, AuthorityRefusal, EngineError, HeadGeneration, MAX_TRANSIENT_ATTEMPTS,
        MarshalError, OperationRetry, SharedAdaptiveRetryController, StoreInstanceId,
        TransientClass, head_generation_from_unsigned, parent_remaining_ms,
    };
    use fgit_authority::AmbiguityReason;
    use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
    use fgit_runtime::meter::ClassLimits;
    use fsqlite_types::cx::Cx;
    use std::time::Duration;

    const INSTANCE: StoreInstanceId = StoreInstanceId::from_raw(7);

    /// A request context whose budget has exactly `deadline` left.
    fn request_cx(runtime: &NodeRuntime, deadline: Duration) -> Cx {
        let budget = ClassLimits::finite(deadline, 50_000, 1_000_000).at(runtime.now());
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx_with_budget(budget));
        cx
    }

    /// How many whole-transaction attempts a busy store gets under `cx`.
    fn attempts_before_refusal(cx: &Cx) -> u32 {
        let controller = SharedAdaptiveRetryController::new();
        let mut retry = OperationRetry::new(INSTANCE, cx, &controller);
        let mut attempts = 1;
        while retry
            .after_failure(EngineError::Engine(TransientClass::Busy))
            .is_ok()
        {
            attempts += 1;
        }
        attempts
    }

    #[test]
    fn production_contention_is_retried_to_the_bound_and_then_still_proves_no_effect() {
        let runtime = RuntimeProfile::production(1).build().unwrap();
        let cx = request_cx(&runtime, Duration::from_secs(600));
        runtime.block_on(async {
            let controller = SharedAdaptiveRetryController::new();
            let mut retry = OperationRetry::new(INSTANCE, &cx, &controller);
            for attempt in 1..MAX_TRANSIENT_ATTEMPTS {
                assert!(
                    retry
                        .after_failure(EngineError::Engine(TransientClass::Busy))
                        .is_ok(),
                    "attempt {attempt} of a busy store is retried under the runtime clock"
                );
            }
            assert_eq!(
                retry
                    .after_failure(EngineError::Engine(TransientClass::WriteConflict))
                    .unwrap_err(),
                AuthorityFailure::Refused(AuthorityRefusal::Throttled),
                "exhausted contention is a refusal (no effect), never an ambiguity"
            );
        });
    }

    #[test]
    fn the_retry_window_is_the_callers_remaining_deadline_not_a_fixed_constant() {
        let runtime = RuntimeProfile::production(1).build().unwrap();
        let short = request_cx(&runtime, Duration::from_millis(40));
        let request = request_cx(&runtime, Duration::from_secs(15));
        runtime.block_on(async {
            // A nearly spent parent stops the loop well before the attempt
            // bound: backoff never sleeps past the caller's deadline.
            let spent = attempts_before_refusal(&short);
            assert!(spent < 8, "a 40 ms parent allowed {spent} attempts");
            // Its permitted twin, an ordinary 15 s request, keeps retrying a
            // contended store far past the old fixed 2 s window (about 11
            // attempts, x2mv.4.27) until its own deadline ends the loop, and
            // a long request reaches the attempt bound; both still end in a
            // no-effect refusal.
            let ordinary = attempts_before_refusal(&request);
            assert!(
                (20..MAX_TRANSIENT_ATTEMPTS).contains(&ordinary),
                "a 15 s request allowed {ordinary} attempts"
            );
            let long = request_cx(&runtime, Duration::from_secs(600));
            assert_eq!(attempts_before_refusal(&long), MAX_TRANSIENT_ATTEMPTS);
            let controller = SharedAdaptiveRetryController::new();
            let mut retry = OperationRetry::new(INSTANCE, &short, &controller);
            while retry
                .after_failure(EngineError::Engine(TransientClass::Busy))
                .is_ok()
            {}
            assert_eq!(
                retry
                    .after_failure(EngineError::Engine(TransientClass::Busy))
                    .unwrap_err(),
                AuthorityFailure::Refused(AuthorityRefusal::Throttled)
            );
        });
    }

    #[test]
    fn a_context_without_a_deadline_falls_back_to_the_bounded_window() {
        let runtime = RuntimeProfile::production(1).build().unwrap();
        runtime.block_on(async {
            // No attached request budget: the planned backoff stays inside
            // the finite fallback window, so the loop ends before the bound.
            let unbounded = attempts_before_refusal(&Cx::new());
            assert!(
                (2..MAX_TRANSIENT_ATTEMPTS).contains(&unbounded),
                "fallback window allowed {unbounded} attempts"
            );
        });
    }

    #[test]
    fn an_expired_deadline_is_zero_allowance_not_an_absent_deadline() {
        let runtime = RuntimeProfile::production(1).build().unwrap();
        let expired = request_cx(&runtime, Duration::ZERO);
        runtime.block_on(async {
            assert_eq!(parent_remaining_ms(&expired), Some(0));
            let controller = SharedAdaptiveRetryController::new();
            let mut retry = OperationRetry::new(INSTANCE, &expired, &controller);
            assert_eq!(retry.budget.remaining_ticks(), 0);
            assert_eq!(
                retry
                    .after_failure(EngineError::Engine(TransientClass::Busy))
                    .unwrap_err(),
                AuthorityFailure::Refused(AuthorityRefusal::Throttled),
            );
        });
    }

    #[test]
    fn cancellation_indeterminacy_and_permanent_errors_are_never_retried() {
        let runtime = RuntimeProfile::production(1).build().unwrap();
        let cx = request_cx(&runtime, Duration::from_secs(600));
        runtime.block_on(async {
            for (error, expected) in [
                (
                    EngineError::Engine(TransientClass::Cancelled),
                    AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled),
                ),
                (
                    EngineError::Engine(TransientClass::OutcomeIndeterminate),
                    AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse),
                ),
                (
                    EngineError::Contract(AuthorityRefusal::Unavailable),
                    AuthorityFailure::Refused(AuthorityRefusal::Unavailable),
                ),
            ] {
                let controller = SharedAdaptiveRetryController::new();
                let mut retry = OperationRetry::new(INSTANCE, &cx, &controller);
                assert_eq!(retry.after_failure(error).unwrap_err(), expected);
            }
        });
    }

    #[test]
    fn without_a_runtime_clock_contention_is_not_retried() {
        // Time belongs to the runtime: outside one there is no way to back off.
        let controller = SharedAdaptiveRetryController::new();
        let cx = Cx::new();
        let mut retry = OperationRetry::new(INSTANCE, &cx, &controller);
        assert_eq!(
            retry
                .after_failure(EngineError::Engine(TransientClass::Busy))
                .unwrap_err(),
            AuthorityFailure::Refused(AuthorityRefusal::Throttled)
        );
    }

    #[test]
    fn head_generation_conversion_accepts_live_values_and_truthfully_refuses_zero() {
        assert_eq!(
            head_generation_from_unsigned(HeadGeneration::FIRST.get(), 4),
            Ok(HeadGeneration::FIRST),
            "the first live generation must survive the SQL boundary"
        );
        assert_eq!(
            head_generation_from_unsigned(0, 4),
            Err(EngineError::Marshal(MarshalError::HeadGenerationZero {
                column: 4,
            })),
            "zero is reserved, not a fabricated negative integer"
        );
    }

    #[test]
    fn cached_retry_recovers_an_abandoned_transaction_before_answering() {
        use super::FsqliteAuthorityStore;
        use fgit_authority::{AuthorityLimits, ImmutableKey, ImmutableRead, PutOutcome};

        let runtime = RuntimeProfile::deterministic().build().unwrap();
        let cx = request_cx(&runtime, Duration::from_secs(30));
        let mut store = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                ":memory:",
                INSTANCE,
                AuthorityLimits::default(),
            ))
            .unwrap();
        let committed = ImmutableKey::new(b"cached/committed".to_vec()).unwrap();
        let abandoned = ImmutableKey::new(b"cached/abandoned".to_vec()).unwrap();
        runtime.block_on(async {
            assert_eq!(
                store
                    .put_if_absent(&cx, &committed, b"durable")
                    .await
                    .unwrap(),
                PutOutcome::Created
            );
            let mut lease = store.operation(&cx).await.unwrap();
            store.begin(&cx, &mut lease).await.unwrap();
            assert_eq!(
                store
                    .put_body(&cx, &abandoned, b"uncommitted")
                    .await
                    .unwrap(),
                PutOutcome::Created
            );
            assert!(store.connection.in_transaction());
            drop(lease);

            assert_eq!(
                store
                    .put_if_absent(&cx, &committed, b"durable")
                    .await
                    .unwrap(),
                PutOutcome::IdenticalRetry
            );
            assert_eq!(store.body_cache_stats().put_hits, 1);
            assert!(!store.connection.in_transaction());
            assert_eq!(
                store.read_immutable(&cx, &abandoned).await.unwrap(),
                ImmutableRead::Absent
            );
            assert_eq!(
                store.read_immutable(&cx, &committed).await.unwrap(),
                ImmutableRead::Present(b"durable".to_vec())
            );
        });
        runtime.block_on(store.close(&cx)).unwrap();
    }
}
