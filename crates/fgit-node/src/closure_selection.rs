//! Incremental projection of the authority-selected object union.
//!
//! A cached prefix is useful only after the ordinary head-edge verifier has
//! reached its exact authenticated basis. A matching generation, ref root, or
//! latest commit alone cannot prove that two heads share a history. Cold reads
//! may terminate at an exact, verified capsule which explicitly declares a
//! cumulative admitted-membership closure. Under layout 6, the latest committed
//! RCR itself authenticates the cumulative set, after every intervening refusal
//! and checkpoint edge has passed verification. Earlier layouts retain the
//! bounded history walk; an opaque backup root is never a serving prefix.

use fgit_chronicle::BackupProfile;
use fgit_types::RepositoryCapsuleId;

use super::{
    ADMISSION_CLOSURE_KEY_PREFIX, AdmissionMaterializationRefusal, Arc, AsyncAuthorityStore,
    AuthenticatedHead, AuthoritySelectedClosure, BTreeSet, CachePermit, CanonicalRefState,
    ClosureSelectionSource, Digest, GitOid, ImmutableRead, MaterializedAdmissionState,
    PermittedObjectClosure, PublicationBasis, RefusalCode, RepositoryCommitId,
    RepositoryCommitRecord, RepositoryId, RootLayoutVersion, RwLock, admission_immutable_key,
    capsule_history, decode_body, ensure_materializer_catch_up_live, permitted_object_closure_root,
    repository_commit_id,
};

/// One disposable verified prefix shared by independently opened service
/// children. Their complete admission snapshots remain private to each child.
#[derive(Debug, Default)]
pub struct AdmissionClosureCache {
    prefix: RwLock<Option<Arc<ClosurePrefix>>>,
}

impl AdmissionClosureCache {
    pub(super) fn read(
        &self,
    ) -> Result<Option<Arc<ClosurePrefix>>, AdmissionMaterializationRefusal> {
        self.prefix
            .read()
            .map(|prefix| prefix.as_ref().map(Arc::clone))
            .map_err(|_| AdmissionMaterializationRefusal::CachePoisoned)
    }

    pub(super) fn publish(
        &self,
        state: &MaterializedAdmissionState,
        is_cancelled: &(impl Fn() -> bool + Sync),
    ) -> Result<(), AdmissionMaterializationRefusal> {
        let mut slot = self
            .prefix
            .write()
            .map_err(|_| AdmissionMaterializationRefusal::CachePoisoned)?;
        ensure_materializer_catch_up_live(is_cancelled)?;
        // A late historical reader must not displace a more recent
        // prefix installed by a sibling. Equality needs no new copy.
        if let Some(previous) = slot.as_ref()
            && previous.authenticated.verified_against() == state.authenticated.verified_against()
            && previous.authenticated.receipt().key() == state.authenticated.receipt().key()
            && previous.basis.body().repository_id == state.basis.body().repository_id
            && (previous.basis.generation() > state.basis.generation()
                || previous.basis == state.basis)
        {
            return Ok(());
        }
        let prefix = Arc::new(ClosurePrefix::from_state(state));
        ensure_materializer_catch_up_live(is_cancelled)?;
        *slot = Some(prefix);
        Ok(())
    }
}

/// Previously verified closure material owned by one admitted cache entry.
/// Store, repository, head slot and permit are checked on every lookup.
#[derive(Debug)]
pub struct ClosurePrefix {
    pub(super) authenticated: AuthenticatedHead,
    pub(super) basis: PublicationBasis,
    pub(super) cache_permit: CachePermit,
    pub(super) roots: Arc<BTreeSet<Digest>>,
    pub(super) selected: Arc<AuthoritySelectedClosure>,
    pub(super) latest_committed_rcr: Option<Arc<RepositoryCommitRecord>>,
    pub(super) delivery: Arc<fgit_admission::merge::native::delivery::DeliveryState>,
    pub(super) root_layout: RootLayoutVersion,
}

impl ClosurePrefix {
    pub(super) fn from_state(state: &MaterializedAdmissionState) -> Self {
        Self {
            authenticated: state.authenticated.clone(),
            basis: state.basis.clone(),
            cache_permit: state.cache_permit,
            roots: Arc::clone(&state.closure_roots),
            selected: Arc::clone(&state.selected_closure),
            latest_committed_rcr: state.latest_committed_rcr.as_ref().map(Arc::clone),
            delivery: Arc::clone(&state.delivery),
            root_layout: state.root_layout,
        }
    }
}

/// Selection precedes reporting configuration failures; immutable closure reads
/// remain after configuration validation, preserving refusal precedence.
pub struct ClosureSelection {
    roots: BTreeSet<Digest>,
    pending: BTreeSet<Digest>,
    inherited: BTreeSet<GitOid>,
    source: ClosureSelectionSource,
    capsule_closure_root: Option<Digest>,
    latest_committed_rcr: Option<Arc<RepositoryCommitRecord>>,
}

impl ClosureSelection {
    pub(super) async fn materialize_in<Authority>(
        self,
        authority: &Authority,
        cx: &Authority::Context,
        repository_id: RepositoryId,
        root_layout: RootLayoutVersion,
        is_cancelled: &(impl Fn() -> bool + Sync),
    ) -> Result<
        (
            AuthoritySelectedClosure,
            BTreeSet<Digest>,
            Option<Arc<RepositoryCommitRecord>>,
        ),
        AdmissionMaterializationRefusal,
    >
    where
        Authority: AsyncAuthorityStore + ?Sized,
    {
        ensure_materializer_catch_up_live(is_cancelled)?;
        let mut united = self.inherited;
        for closure_root in self.pending {
            ensure_materializer_catch_up_live(is_cancelled)?;
            let key =
                admission_immutable_key(ADMISSION_CLOSURE_KEY_PREFIX, repository_id, closure_root)
                    .map_err(AdmissionMaterializationRefusal::Key)?;
            let read = authority.read_immutable(cx, &key).await;
            ensure_materializer_catch_up_live(is_cancelled)?;
            let ImmutableRead::Present(frame) =
                read.map_err(AdmissionMaterializationRefusal::Authority)?
            else {
                return Err(AdmissionMaterializationRefusal::ImmutableAbsent(
                    closure_root,
                ));
            };
            let closure =
                decode_body::<PermittedObjectClosure>(&frame, fgit_codec::DecodeLimits::DEFAULT)
                    .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
            let observed_root = if self.capsule_closure_root == Some(closure_root) {
                permitted_object_closure_root(&closure)
                    .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?
            } else {
                fgit_admission::object_closure_root(root_layout, &closure)
                    .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?
            };
            if observed_root != closure_root {
                return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                    RefusalCode::InternalInvariantBreach,
                ));
            }
            for (index, oid) in closure.objects().iter().enumerate() {
                if index % 1_024 == 0 {
                    ensure_materializer_catch_up_live(is_cancelled)?;
                }
                united.insert(*oid);
            }
        }
        ensure_materializer_catch_up_live(is_cancelled)?;
        let closure = PermittedObjectClosure::new(united);
        if root_layout.commits_authority_object_closure_merkle()
            && let Some(record) = &self.latest_committed_rcr
            && fgit_admission::object_closure_root(root_layout, &closure)
                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?
                != record.object_closure_root
        {
            return Err(
                AdmissionMaterializationRefusal::SelectedCommitStateMismatch {
                    field: "object_closure_root",
                },
            );
        }
        let root = permitted_object_closure_root(&closure)
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        ensure_materializer_catch_up_live(is_cancelled)?;
        Ok((
            AuthoritySelectedClosure {
                root,
                closure,
                source: self.source,
            },
            self.roots,
            self.latest_committed_rcr,
        ))
    }
}

pub async fn select_in<Authority>(
    authority: &Authority,
    cx: &Authority::Context,
    current: &PublicationBasis,
    current_refs: &CanonicalRefState,
    mut prefix: Option<Arc<ClosurePrefix>>,
    root_layout: Option<RootLayoutVersion>,
    is_cancelled: &(impl Fn() -> bool + Sync),
) -> Result<ClosureSelection, AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
{
    // A missing or invalid selected configuration never enables the short
    // walk. The caller retains that error until the existing history guards
    // have run, before materializing any selected closure body.
    let cumulative_layout =
        root_layout.is_some_and(RootLayoutVersion::commits_authority_object_closure_merkle);
    let mut successor = current.body().clone();
    let mut successor_id = current.id();
    let mut walked = 0_usize;
    let mut latest_record: Option<RepositoryCommitId> = None;
    let mut latest_committed_rcr: Option<Arc<RepositoryCommitRecord>> = None;
    let mut roots = BTreeSet::new();

    loop {
        ensure_materializer_catch_up_live(is_cancelled)?;
        if let Some(cached) = prefix.take() {
            if successor_id != cached.basis.id() || successor != *cached.basis.body() {
                prefix = Some(cached);
            } else {
                // No object or closure root from the cache is used before this
                // exact match. Every edge from the selected head to here has
                // passed read_history_step_async's complete decision/checkpoint
                // verifier, including refusal-only and configuration transitions.
                let pending = roots.difference(&cached.roots).copied().collect();
                roots.extend(cached.roots.iter().copied());
                let (cached_latest, checkpoint) = match cached.selected.source {
                    ClosureSelectionSource::EmptyGenesis => (None, None),
                    ClosureSelectionSource::RepositoryCommit(latest)
                    | ClosureSelectionSource::CumulativeHistory { latest, .. } => {
                        (Some(latest), None)
                    }
                    ClosureSelectionSource::CapsuleCheckpoint {
                        capsule, latest, ..
                    } => (latest, Some(capsule)),
                };
                let source = selection_source(
                    latest_record.or(cached_latest),
                    roots.len(),
                    current_refs,
                    checkpoint,
                )?;
                let latest_committed_rcr = latest_committed_rcr
                    .or_else(|| cached.latest_committed_rcr.as_ref().map(Arc::clone));
                ensure_materializer_catch_up_live(is_cancelled)?;
                return Ok(ClosureSelection {
                    roots,
                    pending,
                    inherited: cached.selected.closure.objects().clone(),
                    source,
                    capsule_closure_root: None,
                    latest_committed_rcr,
                });
            }
        }

        let (basis, batch) = match capsule_history::predecessor_in(
            authority,
            cx,
            &successor,
            &mut walked,
            is_cancelled,
        )
        .await?
        {
            capsule_history::HistoryStep::Genesis => {
                let source = selection_source(latest_record, roots.len(), current_refs, None)?;
                return Ok(ClosureSelection {
                    pending: roots.clone(),
                    roots,
                    inherited: BTreeSet::new(),
                    source,
                    capsule_closure_root: None,
                    latest_committed_rcr,
                });
            }
            capsule_history::HistoryStep::Checkpoint {
                predecessor,
                capsule,
            } => {
                if capsule.backup_profile == BackupProfile::DecisionHistoryWithAdmissionClosureV1 {
                    // The exact checkpoint-only transition authenticated this
                    // declaration. Legacy profiles, even those with retained
                    // outcomes or full payloads, never declare cumulative
                    // admission membership and cannot terminate this walk.
                    if capsule.latest_committed_rcr_id.is_none()
                        && capsule.object_closure_root
                            != permitted_object_closure_root(&PermittedObjectClosure::default())
                                .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?
                    {
                        return Err(
                            AdmissionMaterializationRefusal::SelectedCommitStateMismatch {
                                field: "checkpoint_object_closure_root",
                            },
                        );
                    }
                    let capsule_id = successor
                        .last_checkpoint_id
                        .ok_or(AdmissionMaterializationRefusal::DecisionHistoryUnbound)?;
                    roots.insert(capsule.object_closure_root);
                    let source = selection_source(
                        latest_record.or(capsule.latest_committed_rcr_id),
                        roots.len(),
                        current_refs,
                        Some(capsule_id),
                    )?;
                    ensure_materializer_catch_up_live(is_cancelled)?;
                    return Ok(ClosureSelection {
                        pending: roots.clone(),
                        roots,
                        inherited: BTreeSet::new(),
                        source,
                        capsule_closure_root: Some(capsule.object_closure_root),
                        latest_committed_rcr,
                    });
                }
                successor_id = predecessor.id();
                successor = predecessor.body().clone();
                continue;
            }
            capsule_history::HistoryStep::Decision { predecessor, batch } => (predecessor, batch),
        };

        if let (Some(record), None) = (batch.committed_rcrs.last(), latest_record) {
            let record_id = repository_commit_id(record)?;
            if successor.latest_committed_rcr_id != Some(record_id) {
                return Err(AdmissionMaterializationRefusal::LatestCommitMismatch {
                    expected: Box::new(record_id),
                    observed: successor.latest_committed_rcr_id.map(Box::new),
                });
            }
            if record.repository_id != successor.repository_id {
                return Err(
                    AdmissionMaterializationRefusal::SelectedCommitStateMismatch {
                        field: "repository_id",
                    },
                );
            }
            if record.resulting_ref_root != successor.ref_root {
                return Err(
                    AdmissionMaterializationRefusal::SelectedCommitStateMismatch {
                        field: "ref_root",
                    },
                );
            }
            if record.policy_epoch != successor.policy_epoch {
                fgit_admission::merge::native::protection::verify_epoch_advance_at(
                    authority,
                    cx,
                    &basis,
                    &successor,
                    &batch,
                    is_cancelled,
                )
                .await
                .map_err(|error| AdmissionMaterializationRefusal::Delivery(Box::new(error)))?;
            }
            latest_record = Some(record_id);
            latest_committed_rcr = Some(Arc::new(record.clone()));
            if cumulative_layout {
                // The verified decision edge binds this exact record to the
                // selected head. Layout 6 makes its closure cumulative, so
                // reading earlier cumulative sets would only repeat work.
                // The record must also have been published under that layout:
                // a later configuration cannot reinterpret an older digest.
                if basis.body().configuration_root != current.body().configuration_root
                    && !read_publication_layout_in(
                        authority,
                        cx,
                        &basis.body().configuration_root,
                        is_cancelled,
                    )
                    .await?
                    .commits_authority_object_closure_merkle()
                {
                    return Err(
                        AdmissionMaterializationRefusal::SelectedCommitStateMismatch {
                            field: "object_closure_layout",
                        },
                    );
                }
                roots.insert(record.object_closure_root);
                ensure_materializer_catch_up_live(is_cancelled)?;
                return Ok(ClosureSelection {
                    pending: roots.clone(),
                    roots,
                    inherited: BTreeSet::new(),
                    source: ClosureSelectionSource::RepositoryCommit(record_id),
                    capsule_closure_root: None,
                    latest_committed_rcr,
                });
            }
        }
        // Set insertion deduplicates repeated empty/event roots without the
        // old quadratic Vec::contains scan. Closure identities and the final
        // canonical object union do not depend on traversal order.
        roots.extend(
            batch
                .committed_rcrs
                .iter()
                .map(|record| record.object_closure_root),
        );
        successor_id = basis.id();
        successor = basis.body().clone();
    }
}

/// Resolve only a different publication-basis configuration. The common case
/// reuses the caller's verified current layout without another immutable read.
pub async fn read_publication_layout_in<Authority>(
    authority: &Authority,
    cx: &Authority::Context,
    configuration_root: &Digest,
    is_cancelled: &(impl Fn() -> bool + Sync),
) -> Result<RootLayoutVersion, AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
{
    ensure_materializer_catch_up_live(is_cancelled)?;
    let layout =
        fgit_authority::root_layout_for_proof_async(authority, cx, configuration_root).await;
    ensure_materializer_catch_up_live(is_cancelled)?;
    layout.map_err(|error| AdmissionMaterializationRefusal::DecisionHistory(Box::new(error)))
}

fn selection_source(
    latest: Option<RepositoryCommitId>,
    roots: usize,
    refs: &CanonicalRefState,
    checkpoint: Option<RepositoryCapsuleId>,
) -> Result<ClosureSelectionSource, AdmissionMaterializationRefusal> {
    if let Some(capsule) = checkpoint {
        if roots == 0 {
            return Err(AdmissionMaterializationRefusal::DecisionHistoryUnbound);
        }
        if latest.is_none() && !refs.refs().is_empty() {
            return Err(AdmissionMaterializationRefusal::NonEmptyGenesisWithoutClosure);
        }
        return Ok(ClosureSelectionSource::CapsuleCheckpoint {
            capsule,
            latest,
            united_roots: roots,
        });
    }
    match (latest, roots) {
        (None, 0) if refs.refs().is_empty() => Ok(ClosureSelectionSource::EmptyGenesis),
        (None, 0) => Err(AdmissionMaterializationRefusal::NonEmptyGenesisWithoutClosure),
        (None, _) | (Some(_), 0) => Err(AdmissionMaterializationRefusal::DecisionHistoryUnbound),
        (Some(latest), 1) => Ok(ClosureSelectionSource::RepositoryCommit(latest)),
        (Some(latest), united_roots) => Ok(ClosureSelectionSource::CumulativeHistory {
            latest,
            united_roots,
        }),
    }
}
