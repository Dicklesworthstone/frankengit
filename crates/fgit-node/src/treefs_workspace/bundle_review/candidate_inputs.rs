//! Verified unpublished candidate inputs for trusted local execution.
//! Single-parent and explicit merge candidates share source selection, bounded
//! unpacking, native closure verification and capability-scoped discovery.

use super::{
    BundleInspectionRefusal, CandidateEnvelope, Cell, GitOid, InspectionSource, MAX_BUNDLE_BYTES,
    MAX_CANDIDATE_BYTES, MAX_EXPANDED_BYTES, MAX_INSPECTION_OBJECTS, MergeObjectLimits,
    MergeObjectSource, NativeMerge, NodeRequestContext, ObjectFrontier, ObjectType, OneNode,
    OriginalSource, PackLimits, ParseLimits, ReadBudget, ReadMode, RefName, RefVisibility,
    RepositoryAuthorityHeadId, VerifiedFabricPackSource, admits_read, invalid, pack, sha256_digest,
    validate_merge_objects_above, validate_squash_objects_above, validate_workspace_objects_above,
};
use crate::ClosureSelectionSource;
use fgit_admission::merge::native::objects::{
    validate_commit_closure_above, validate_rebase_objects_above,
};
use fgit_crypto::{GitHashAlgorithm as Hash, NativeObjectIdentity};
use fgit_forge::preparation::MergeCommitStyle;
use fgit_treefs::{
    BaseView, ObjectSource, ObjectSourceError, PathPolicy, ReadGrant, SparseCandidateManifest,
    SparseLimits, TreeCapability, WorkspaceId,
};

#[derive(Clone, Copy)]
enum CandidateProfile<'a> {
    Single,
    /// One parent as well, but for a branch that must not exist yet. The bundle
    /// names this branch, and another branch holds the base.
    NewBranch(&'a RefName),
    Merge(&'a NativeMerge, MergeCommitStyle),
    Rebase(&'a NativeMerge),
}
impl<'a> CandidateProfile<'a> {
    const fn merge(self) -> Option<&'a NativeMerge> {
        match self {
            Self::Single | Self::NewBranch(_) => None,
            Self::Merge(merge, _) | Self::Rebase(merge) => Some(merge),
        }
    }
}

impl OneNode {
    /// Build single-parent candidate inputs at one authenticated base snapshot.
    /// The existing one-parent/one-prerequisite profile is unchanged. No tools,
    /// object staging, canonical check or repository publication occurs here.
    pub async fn sparse_candidate_manifest_in<A: Hash>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_base: GitOid,
        candidate: GitOid,
        input: &[u8],
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        capability: &mut TreeCapability,
        now: u64,
        sparse: SparseLimits,
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            SparseCandidateManifest<A>,
            [u8; 32],
        ),
        BundleInspectionRefusal,
    > {
        self.sparse_bound_candidate_in(
            request,
            reference,
            expected_base,
            candidate,
            CandidateProfile::Single,
            input,
            visibility,
            expected_head,
            capability,
            now,
            sparse,
        )
        .await
    }

    /// Build the inputs of a candidate for a branch that does not exist yet.
    ///
    /// `source` is the visible branch whose tip is exactly `expected_base`; it is
    /// not changed. The bundle must name `destination`, never `source`. In the
    /// same authenticated snapshot `destination` must be absent and not hidden.
    /// A hidden destination is refused like an unavailable branch, whether it
    /// exists or not. Everything else is as for an update.
    pub async fn sparse_new_branch_candidate_manifest_in<A: Hash>(
        &self,
        request: &NodeRequestContext,
        source: &RefName,
        destination: &RefName,
        expected_base: GitOid,
        candidate: GitOid,
        input: &[u8],
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        capability: &mut TreeCapability,
        now: u64,
        sparse: SparseLimits,
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            SparseCandidateManifest<A>,
            [u8; 32],
        ),
        BundleInspectionRefusal,
    > {
        self.sparse_bound_candidate_in(
            request,
            source,
            expected_base,
            candidate,
            CandidateProfile::NewBranch(destination),
            input,
            visibility,
            expected_head,
            capability,
            now,
            sparse,
        )
        .await
    }

    /// Build inputs from an actual two-parent merge bundle, not its source tip.
    /// Both current branch tips are authenticated together; caller visibility
    /// may only narrow canonical disclosure. Native validation proves ordered
    /// parents and that the explicit common base is an ancestor of both.
    ///
    /// This profile requires precisely the target/source tips as prerequisites.
    /// Only their verified closures can provide original objects, including thin
    /// delta bases. Unrelated admitted objects are unavailable. A conflict-
    /// resolved candidate may differ from automatic merge output: these checks
    /// establish structure and identity, not algorithmic equivalence or approval.
    pub async fn sparse_merge_candidate_manifest_in<A: Hash>(
        &self,
        request: &NodeRequestContext,
        merge: &NativeMerge,
        input: &[u8],
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        capability: &mut TreeCapability,
        now: u64,
        sparse: SparseLimits,
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            SparseCandidateManifest<A>,
            [u8; 32],
        ),
        BundleInspectionRefusal,
    > {
        self.sparse_merge_candidate_manifest_with_style_in::<A>(
            request,
            merge,
            input,
            visibility,
            expected_head,
            capability,
            now,
            sparse,
            MergeCommitStyle::TwoParent,
        )
        .await
    }

    /// Select an explicit native parent shape while retaining BOTH authenticated
    /// source closures and exact prerequisites. Squash has one target parent;
    /// the incoming source still supplies objects and common-base evidence.
    /// This does not stage or publish the candidate, or attest merge correctness.
    pub async fn sparse_merge_candidate_manifest_with_style_in<A: Hash>(
        &self,
        request: &NodeRequestContext,
        merge: &NativeMerge,
        input: &[u8],
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        capability: &mut TreeCapability,
        now: u64,
        sparse: SparseLimits,
        style: MergeCommitStyle,
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            SparseCandidateManifest<A>,
            [u8; 32],
        ),
        BundleInspectionRefusal,
    > {
        merge
            .validate()
            .map_err(|_| invalid("invalid merge input coordinates"))?;
        if merge.source_ref == merge.target_ref
            || [&merge.source_ref, &merge.target_ref].iter().any(|name| {
                !name.as_bytes().starts_with(b"refs/heads/") || name.as_bytes().len() > 4096
            })
        {
            return Err(invalid(
                "merge workflow requires two distinct bounded branches",
            ));
        }
        self.sparse_bound_candidate_in(
            request,
            &merge.target_ref,
            merge.target_tip_before,
            merge.merge_commit,
            CandidateProfile::Merge(merge, style),
            input,
            visibility,
            expected_head,
            capability,
            now,
            sparse,
        )
        .await
    }

    /// Verify the complete original and rewritten linear series before exposing
    /// the candidate's actual tree as trusted execution inputs. The artifact
    /// names the target and has only its tip as a prerequisite; source-only
    /// objects never satisfy uploaded edges or external delta bases. Both branch
    /// pins and disclosure rules are selected at one authenticated head.
    ///
    /// No PR version, approval, check or publication authority is asserted here.
    /// Use the separate candidate-check admission path for a current exact PR.
    pub async fn sparse_rebase_candidate_manifest_in<A: Hash>(
        &self,
        request: &NodeRequestContext,
        merge: &NativeMerge,
        input: &[u8],
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        capability: &mut TreeCapability,
        now: u64,
        sparse: SparseLimits,
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            SparseCandidateManifest<A>,
            [u8; 32],
        ),
        BundleInspectionRefusal,
    > {
        merge
            .validate()
            .map_err(|_| invalid("invalid rebase input coordinates"))?;
        if merge.source_ref == merge.target_ref
            || [&merge.source_ref, &merge.target_ref].iter().any(|name| {
                !name.as_bytes().starts_with(b"refs/heads/") || name.as_bytes().len() > 4096
            })
            || merge.base_tip == merge.source_tip
            || merge.merge_commit == merge.target_tip_before
        {
            return Err(invalid(
                "rebase inputs require distinct branches and nonempty series",
            ));
        }
        self.sparse_bound_candidate_in(
            request,
            &merge.target_ref,
            merge.target_tip_before,
            merge.merge_commit,
            CandidateProfile::Rebase(merge),
            input,
            visibility,
            expected_head,
            capability,
            now,
            sparse,
        )
        .await
    }

    /// `reference` is the branch whose tip is `expected_base`. The bundle names
    /// the same branch, except for a new one.
    async fn sparse_bound_candidate_in<A: Hash>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_base: GitOid,
        candidate: GitOid,
        profile: CandidateProfile<'_>,
        input: &[u8],
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        capability: &mut TreeCapability,
        now: u64,
        sparse: SparseLimits,
    ) -> Result<
        (
            RepositoryAuthorityHeadId,
            SparseCandidateManifest<A>,
            [u8; 32],
        ),
        BundleInspectionRefusal,
    > {
        if A::DIGEST_LEN != self.object_format.digest_len()
            || capability.repository_id() != self.repository_id
            || sparse.max_entries == 0
            || sparse.max_entries > 10_000
            || sparse.max_entry_bytes == 0
            || sparse.max_entry_bytes > 16 * 1024 * 1024
            || sparse.max_payload_bytes == 0
            || sparse.max_payload_bytes > 64 * 1024 * 1024
            || sparse.max_entry_bytes > sparse.max_payload_bytes
        {
            return Err(invalid("invalid candidate input scope, format or limits"));
        }
        capability
            .authorize_root(now)
            .map_err(|_| invalid("candidate input capability refused"))?;
        let envelope = CandidateEnvelope::parse_bounded(
            input,
            if matches!(profile, CandidateProfile::Merge(_, _)) {
                2
            } else {
                1
            },
        )
        .map_err(|e| BundleInspectionRefusal::Envelope(Box::new(e)))?;
        let destination = match profile {
            CandidateProfile::NewBranch(destination) => Some(destination),
            _ => None,
        };
        envelope
            .bind(
                self.object_format,
                destination.unwrap_or(reference),
                expected_base,
                candidate,
            )
            .map_err(|e| BundleInspectionRefusal::Envelope(Box::new(e)))?;
        if matches!(profile, CandidateProfile::Merge(m, _) if
            envelope.prerequisites.len() != 2 || !envelope.prerequisites.contains(&m.source_tip)
        ) {
            return Err(invalid(
                "merge inputs require exact target and source prerequisites",
            ));
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(BundleInspectionRefusal::Cell)?;
        let mut selections = vec![(reference, expected_base)];
        if let Some(m) = profile.merge() {
            selections.push((&m.source_ref, m.source_tip));
        }
        let mut named = selections.iter().map(|(name, _)| *name).chain(destination);
        if named.any(|name| visibility.hides(name.as_bytes())) {
            return Err(BundleInspectionRefusal::RefUnavailable);
        }
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| BundleInspectionRefusal::Authority(Box::new(e)))?;
        if expected_head.is_some_and(|head| head != selected.basis().id()) {
            return Err(BundleInspectionRefusal::SnapshotMoved);
        }
        // Check all disclosure rules before distinguishing either stale tip.
        let mut named = selections.iter().map(|(name, _)| *name).chain(destination);
        if named.any(|name| selected.snapshot().hidden_refs.hides(name.as_bytes())) {
            return Err(BundleInspectionRefusal::RefUnavailable);
        }
        for (name, expected) in &selections {
            let actual = selected
                .snapshot()
                .refs
                .get(*name)
                .ok_or(BundleInspectionRefusal::RefUnavailable)?;
            if actual != expected {
                return Err(BundleInspectionRefusal::ParentMoved);
            }
        }
        if destination.is_some_and(|name| selected.snapshot().refs.contains_key(name)) {
            return Err(BundleInspectionRefusal::DestinationExists);
        }
        let rcr = match selected.selected_closure().source() {
            ClosureSelectionSource::RepositoryCommit(rcr)
            | ClosureSelectionSource::CumulativeHistory { latest: rcr, .. }
            | ClosureSelectionSource::CapsuleCheckpoint {
                latest: Some(rcr), ..
            } => rcr,
            ClosureSelectionSource::EmptyGenesis
            | ClosureSelectionSource::CapsuleCheckpoint { latest: None, .. } => {
                return Err(BundleInspectionRefusal::RefUnavailable);
            }
        };
        let exhaustion = Cell::new(None);
        let budget = ReadBudget {
            bytes: Cell::new(0),
            exhausted: Cell::new(false),
        };
        let maximum = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(sparse.max_entry_bytes.max(MAX_CANDIDATE_BYTES));
        let limits = MergeObjectLimits {
            max_object_bytes: maximum,
            max_reused_blob_bytes: self.reused_merge_blob_limit(),
            ..Default::default()
        };
        let parents: Vec<_> = if matches!(profile, CandidateProfile::Rebase(_)) {
            vec![expected_base]
        } else {
            selections.iter().map(|(_, parent)| *parent).collect()
        };
        let original = OriginalSource::with_parents(
            VerifiedFabricPackSource {
                fabric: &self.fabric,
                object_format: self.object_format,
                maximum_object_bytes: maximum,
                database_context: request.authority(),
                database_exhaustion: &exhaustion,
                session_is_live: None,
            },
            selected.selected_closure().closure().objects(),
            &budget,
            &parents,
            limits,
        )
        .map_err(BundleInspectionRefusal::Source)?;
        let pack_limits = PackLimits {
            max_input_bytes: MAX_BUNDLE_BYTES,
            max_entries: MAX_INSPECTION_OBJECTS,
            max_object_bytes: maximum,
            max_total_expanded_bytes: MAX_EXPANDED_BYTES,
            max_cached_bytes: MAX_EXPANDED_BYTES,
            ..Default::default()
        };
        let unpacked = pack::unpack(envelope.pack, self.object_format, &pack_limits, &original);
        original.live().map_err(BundleInspectionRefusal::Source)?;
        let unpacked = unpacked?;
        let offered = unpacked
            .objects
            .get(&candidate)
            .ok_or_else(|| invalid("candidate commit is absent from the pack"))?;
        if offered.kind != ObjectType::Commit || offered.body.len() > MAX_CANDIDATE_BYTES {
            return Err(invalid("candidate is not a bounded uploaded commit"));
        }
        let source = InspectionSource {
            original: &original,
            objects: &unpacked.objects,
            parse_limits: ParseLimits {
                max_object_bytes: maximum,
                tree_reference_bytes: self.object_format.digest_len(),
                ..Default::default()
            },
        };
        let rebase_commits = if matches!(profile, CandidateProfile::Rebase(_)) {
            super::rebase::inspect_chain(&source, candidate, expected_base)?
                .into_iter()
                .map(|commit| commit.id)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let verified = match profile {
            CandidateProfile::Merge(m, MergeCommitStyle::TwoParent) => {
                validate_merge_objects_above(
                    &source,
                    m,
                    ObjectFrontier::with_headers(
                        selected.selected_closure().closure().objects(),
                        &source,
                    ),
                    limits,
                    &mut || original.live().is_ok(),
                )
            }
            CandidateProfile::Merge(m, MergeCommitStyle::Squash) => validate_squash_objects_above(
                &source,
                m,
                ObjectFrontier::with_headers(
                    selected.selected_closure().closure().objects(),
                    &source,
                ),
                limits,
                &mut || original.live().is_ok(),
            ),
            CandidateProfile::Single | CandidateProfile::NewBranch(_) => {
                validate_workspace_objects_above(
                    &source,
                    candidate,
                    expected_base,
                    ObjectFrontier::with_headers(
                        selected.selected_closure().closure().objects(),
                        &source,
                    ),
                    limits,
                    &mut || original.live().is_ok(),
                )
            }
            CandidateProfile::Rebase(_) => validate_commit_closure_above(
                &source,
                candidate,
                ObjectFrontier::with_headers(original.allowed, &source),
                limits,
                &mut || original.live().is_ok(),
            ),
        };
        original.live().map_err(BundleInspectionRefusal::Source)?;
        let verified = verified.map_err(BundleInspectionRefusal::Validation)?;
        unpacked.check_frontier_coverage(&verified.objects, &original, limits)?;
        if let CandidateProfile::Rebase(merge) = profile {
            // Broader source history becomes available only after the upload
            // has independently proved every edge from the target alone.
            let history = OriginalSource::with_parents(
                VerifiedFabricPackSource {
                    fabric: &self.fabric,
                    object_format: self.object_format,
                    maximum_object_bytes: maximum,
                    database_context: request.authority(),
                    database_exhaustion: &exhaustion,
                    session_is_live: None,
                },
                selected.selected_closure().closure().objects(),
                &budget,
                &[expected_base, merge.source_tip],
                limits,
            )
            .map_err(BundleInspectionRefusal::Source)?;
            let history_source = InspectionSource {
                original: &history,
                objects: &unpacked.objects,
                parse_limits: source.parse_limits.clone(),
            };
            let validation = validate_rebase_objects_above(
                &history_source,
                merge,
                ObjectFrontier::with_headers(history.allowed, &history_source),
                limits,
                &mut || history.live().is_ok(),
            );
            history.live().map_err(BundleInspectionRefusal::Source)?;
            validation.map_err(BundleInspectionRefusal::Validation)?;
        }
        let base_commit = source
            .commit(expected_base)
            .map_err(BundleInspectionRefusal::Source)?;
        let typed = |id: GitOid| {
            A::parse_hex(&id.to_string()).map_err(|_| invalid("candidate input identity format"))
        };
        let base_view = BaseView::new(
            self.repository_id,
            rcr,
            typed(expected_base)?,
            typed(base_commit.tree)?,
            source.parse_limits.clone(),
            PathPolicy::default(),
        );
        let tree_source = CandidateTreeSource {
            source: &source,
            workspace: capability.workspace_id(),
        };
        let manifest = match profile {
            CandidateProfile::Merge(m, MergeCommitStyle::TwoParent) => {
                SparseCandidateManifest::build_merge(
                    &base_view,
                    &tree_source,
                    typed(candidate)?,
                    typed(m.source_tip)?,
                    capability,
                    now,
                    source.parse_limits.clone(),
                    sparse,
                )
            }
            CandidateProfile::Single
            | CandidateProfile::NewBranch(_)
            | CandidateProfile::Merge(_, MergeCommitStyle::Squash) => {
                SparseCandidateManifest::build(
                    &base_view,
                    &tree_source,
                    typed(candidate)?,
                    capability,
                    now,
                    source.parse_limits.clone(),
                    sparse,
                )
            }
            CandidateProfile::Rebase(_) => SparseCandidateManifest::build_rebase(
                &base_view,
                &tree_source,
                &rebase_commits
                    .iter()
                    .copied()
                    .map(typed)
                    .collect::<Result<Vec<_>, _>>()?,
                capability,
                now,
                source.parse_limits.clone(),
                sparse,
            ),
        };
        original.live().map_err(BundleInspectionRefusal::Source)?;
        let manifest = manifest.map_err(|_| invalid("candidate sparse input discovery refused"))?;
        let digest = sha256_digest(input);
        original.live().map_err(BundleInspectionRefusal::Source)?;
        Ok((selected.basis().id(), manifest, digest))
    }
}

struct CandidateTreeSource<'a, 'b, 'c> {
    source: &'a InspectionSource<'b, 'c>,
    workspace: WorkspaceId,
}
impl<A: Hash> ObjectSource<A> for CandidateTreeSource<'_, '_, '_> {
    fn read_object(
        &self,
        oid: &fgit_crypto::GitOid<A>,
        kind: fgit_crypto::GitObjectKind,
        grant: &ReadGrant,
    ) -> Result<Vec<u8>, ObjectSourceError> {
        let refused = |reason: &str| ObjectSourceError::Refused {
            reason: reason.to_owned(),
        };
        if grant.workspace_id() != self.workspace {
            return Err(refused("workspace grant mismatch"));
        }
        let hex: String = oid
            .digest_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let id = GitOid::from_hex(self.source.original.inner.object_format, &hex)
            .map_err(|_| refused("candidate hash domain mismatch"))?;
        let expected = match kind {
            fgit_crypto::GitObjectKind::Blob => ObjectType::Blob,
            fgit_crypto::GitObjectKind::Tree => ObjectType::Tree,
            fgit_crypto::GitObjectKind::Commit => ObjectType::Commit,
            fgit_crypto::GitObjectKind::Tag => ObjectType::Tag,
        };
        self.source
            .read(id, Some(expected))
            .map(|(_, bytes)| bytes)
            .map_err(|_| refused("candidate object unavailable within selected parents and upload"))
    }
}
