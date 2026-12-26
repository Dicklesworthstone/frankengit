//! Native delta intake: fully enumerate the new tree, read only changed blobs,
//! and reuse checked postings for exact prior path/blob pairs. Neither the
//! previous index nor a caller supplies the new tree's membership or grants.
mod scoped;

use std::time::Instant;

use super::super::super::{search_error, workspace_request_live};
use super::super::{index_error, live};
use super::{
    BTreeMap, BaseView, Discovery, Format, GitHashAlgorithm, GitObjectKind, GitOid, LocalSearch,
    ObjectSource, ObjectSourceError, SearchCompletion, SearchError, SearchLimits, SourceQuery,
    SourceSearchReport, TreeCapability, check, discover, discover_selected, native,
};
use crate::projections::LexicalRefreshPhaseTimings;
use crate::source_retrieval::IndexCoverage;
use crate::{NodeRequestContext, NodeWorkspaceRefusal, OneNode};
use fgit_crypto::{Sha1, Sha256};
use fgit_forge::source_browse::SourceBrowseError;
use fgit_forge::source_search::SearchCase;
use fgit_git_object::{AcceptanceProfile, ParseLimits, parse_tree};
use fgit_graph::lexical::scoped::ScopedLexicalReuse;
use fgit_graph::lexical::{
    LexicalError, LexicalIndexStore, LexicalOmission, LexicalOmissionReason, LexicalReadLimits,
    LexicalRefreshStats, LexicalReuse, LexicalSource, LexicalTokenProfile, RefreshDocument,
};
use fgit_graph::{GenerationActivation, GenerationAuthorityError, GraphGenerationId};
use fgit_projection::ivm::{
    DEFAULT_MAX_DELTA_TUPLES, IvmExecutionMode, IvmModeDecisionInput, TreeEntryMode,
    decide_ivm_mode,
};
use fgit_treefs::{ReadGrant, TreePath, is_unrepresentable_read_only_component};
use fgit_types::cell::{ReadMode, admits_read, admits_staging_intake};
use fgit_types::{RefName, RepositoryAuthorityHeadId};

struct Row {
    path: Vec<u8>,
    blob: GitOid,
    bytes: Option<Vec<u8>>,
}
struct Inventory {
    source: SourceSearchReport,
    rows: Vec<Row>,
    omissions: Vec<LexicalOmission>,
}
// Keep each reuse value opaque: scoped postings cannot be converted into a
// whole-tree index. Both intake paths share native membership and accounting.
enum Reuse<'a> {
    Whole(&'a LexicalReuse),
    Scoped(&'a ScopedLexicalReuse),
}
impl Reuse<'_> {
    fn document_bytes(&self, path: &[u8], blob: GitOid) -> Option<usize> {
        match self {
            Self::Whole(reuse) => reuse.document_bytes(path, blob),
            Self::Scoped(reuse) => reuse.document_bytes(path, blob),
        }
    }
}
struct Request<'a> {
    scope: SourceQuery,
    reuse: Reuse<'a>,
}

impl LocalSearch for Request<'_> {
    type Report = Inventory;
    fn scope(&self) -> &SourceQuery {
        &self.scope
    }
    fn maximum_blob_bytes(&self, limits: SearchLimits) -> usize {
        limits.max_total_bytes
    }
    fn empty(&self, source: SourceSearchReport) -> Inventory {
        Inventory {
            source,
            rows: Vec::new(),
            omissions: Vec::new(),
        }
    }
    fn add_non_regular_entries(&self, report: &mut Self::Report, extra: usize) {
        report.source.non_regular_entries = report.source.non_regular_entries.saturating_add(extra);
    }
    fn run<A: GitHashAlgorithm, S: ObjectSource<A>>(
        &self,
        base: &BaseView<A>,
        source: &S,
        capability: &mut TreeCapability,
        now: u64,
        limits: SearchLimits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Inventory, SearchError> {
        limits.validate()?;
        check(cancelled)?;
        capability
            .authorize_root(now)
            .map_err(SearchError::Capability)?;
        // The original whole-tree path is unchanged. Scoped intake uses the
        // SAME prefix-pruning walker as scoped builds, before any blob read.
        // A match ceiling never truncates the complete selected inventory.
        let mut discovery = Discovery {
            files: BTreeMap::new(),
            entries: 0,
            path_bytes: 0,
            excluded: 0,
        };
        match &self.reuse {
            Reuse::Whole(reuse) => {
                // O(|changed subtrees|) Z-Set IVM tree-diff discovery: skips every
                // unchanged directory subtree (`prev_dir_oid == next_dir_oid`) in O(1),
                // governed by the compiled A11 `IVM_MAINTENANCE_MATRIX`. Any fallback
                // trigger (non-ancestor/missing predecessor tree, narrowed budget,
                // unrepresentable path, or expected-loss full_rebuild) cleanly runs
                // the full canonical `discover(...)` traversal.
                if let Some(delta_discovery) = try_discover_ivm_tree_diff(
                    reuse, base, source, capability, now, limits, cancelled,
                )? {
                    discovery = delta_discovery;
                    Ok(())
                } else {
                    discover(
                        base,
                        source,
                        capability,
                        now,
                        limits,
                        cancelled,
                        None,
                        0,
                        &mut discovery,
                    )
                }
            }
            Reuse::Scoped(reuse) => {
                // Refuse an accidentally mismatched internal selector rather
                // than admitting an incomplete successor under the old scope.
                if self.scope.prefixes().len() != reuse.scope().prefixes().len() {
                    return Err(SearchError::Budget("refresh scope mismatch"));
                }
                // Compare normalized prefix sets without imposing an ordering
                // contract on TreePath versus the raw-byte scope identity.
                for prefix in self.scope.prefixes() {
                    check(cancelled)?;
                    if !reuse
                        .scope()
                        .prefixes()
                        .iter()
                        .any(|p| p.as_slice() == prefix.as_bytes())
                    {
                        return Err(SearchError::Budget("refresh scope mismatch"));
                    }
                }
                discover_selected(
                    self.scope.prefixes(),
                    base,
                    source,
                    capability,
                    now,
                    limits,
                    cancelled,
                    None,
                    0,
                    &mut discovery,
                )
            }
        }?;
        let mut result = self.empty(SourceSearchReport {
            repository: base.repository_id(),
            source_rcr: base.base_rcr_id(),
            source_commit: native::<A>(base.base_commit_oid())?,
            source_tree: native::<A>(base.base_tree_oid())?,
            matches: Vec::new(),
            completion: SearchCompletion::Complete,
            files_selected: discovery.files.len(),
            files_read: 0,
            bytes_read: 0,
            bytes_searched: 0,
            non_regular_entries: discovery.excluded,
        });
        let mut corpus_bytes = 0usize;
        for (path, oid) in discovery.files {
            check(cancelled)?;
            // Reuse never bypasses the independently selected path grant.
            let grant = capability
                .authorize_read(&path, now)
                .map_err(SearchError::Capability)?;
            let blob = native::<A>(&oid)?;
            let (bytes, length) = if let Some(length) = self
                .reuse
                .document_bytes(path.as_bytes(), blob)
                .filter(|length| *length <= limits.max_file_bytes)
            {
                (None, length)
            } else {
                match base.read_object(source, &oid, GitObjectKind::Blob, &grant) {
                    Ok(body) => {
                        check(cancelled)?;
                        capability
                            .charge_fetch(body.len() as u64)
                            .map_err(SearchError::Capability)?;
                        result.source.files_read += 1;
                        result.source.bytes_read = result
                            .source
                            .bytes_read
                            .checked_add(body.len())
                            .filter(|n| *n <= limits.max_total_bytes)
                            .ok_or(SearchError::Budget("index source bytes"))?;
                        let length = body.len();
                        (Some(body), length)
                    }
                    Err(ObjectSourceError::TooLarge { observed, .. })
                        if observed > limits.max_file_bytes =>
                    {
                        let remaining_total = limits
                            .max_total_bytes
                            .checked_sub(corpus_bytes.max(result.source.bytes_read))
                            .ok_or(SearchError::Budget("index source bytes"))?;
                        if observed > remaining_total {
                            return Err(SearchError::Budget("index source bytes"));
                        }
                        let verified_len = base
                            .verify_oversized_blob_length(source, &oid, &grant, remaining_total)
                            .map_err(|error| SearchError::Source(Box::new(error)))?;
                        check(cancelled)?;
                        capability
                            .charge_fetch(verified_len as u64)
                            .map_err(SearchError::Capability)?;
                        result.source.files_read += 1;
                        result.source.bytes_read = result
                            .source
                            .bytes_read
                            .checked_add(verified_len)
                            .filter(|n| *n <= limits.max_total_bytes)
                            .ok_or(SearchError::Budget("index source bytes"))?;
                        if verified_len <= limits.max_file_bytes {
                            return Err(SearchError::Source(Box::new(
                                ObjectSourceError::TooLarge {
                                    observed: verified_len,
                                    limit: limits.max_file_bytes,
                                },
                            )));
                        }
                        (None, verified_len)
                    }
                    Err(error) => return Err(SearchError::Source(Box::new(error))),
                }
            };
            // Source-size ceilings include reused rows, even though fetch
            // counters and capability fetch charges include only actual I/O.
            corpus_bytes = corpus_bytes
                .checked_add(length)
                .filter(|n| *n <= limits.max_total_bytes)
                .ok_or(SearchError::Budget("index source bytes"))?;
            if length > limits.max_file_bytes {
                // A narrower profile must authenticate the current blob,
                // never turn a predecessor posting into omission evidence.
                result.omissions.push(LexicalOmission {
                    path: path.as_bytes().to_vec(),
                    blob,
                    source_bytes: length,
                    reason: LexicalOmissionReason::FileBytes,
                    limit: limits.max_file_bytes,
                });
                continue;
            }
            result.rows.push(Row {
                path: path.as_bytes().to_vec(),
                blob,
                bytes,
            });
        }
        check(cancelled)?;
        result.rows.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        result
            .omissions
            .sort_unstable_by(|a, b| a.path.cmp(&b.path));
        check(cancelled)?;
        Ok(result)
    }
}

struct IvmTreefsDiffAcc<A: GitHashAlgorithm> {
    removed_files: Vec<TreePath>,
    upserted_files: Vec<(TreePath, A::Oid)>,
    non_regular_delta: i64,
    changed_files: u64,
    subtrees_skipped: u64,
}

fn parse_raw_oid_for_algo<A: GitHashAlgorithm>(raw: &[u8]) -> Option<A::Oid> {
    if raw.len() != A::DIGEST_LEN {
        return None;
    }
    let mut hex = String::with_capacity(raw.len() * 2);
    for &b in raw {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    A::parse_hex(&hex).ok()
}

fn parse_erased_oid_for_algo<A: GitHashAlgorithm>(oid: GitOid) -> Option<A::Oid> {
    parse_raw_oid_for_algo::<A>(oid.as_bytes())
}

struct IvmTreefsWalker<'a, A: GitHashAlgorithm, S: ObjectSource<A>> {
    base: &'a BaseView<A>,
    source: &'a S,
    root_grant: &'a ReadGrant,
    parse_limits: ParseLimits,
    limits: SearchLimits,
    cancelled: &'a dyn Fn() -> bool,
    acc: IvmTreefsDiffAcc<A>,
}

impl<A: GitHashAlgorithm, S: ObjectSource<A>> IvmTreefsWalker<'_, A, S> {
    fn read_tree_map(
        &self,
        tree_oid: &A::Oid,
    ) -> Result<Option<BTreeMap<Vec<u8>, (TreeEntryMode, A::Oid)>>, SearchError> {
        check(self.cancelled)?;
        let Ok(body) =
            self.base
                .read_object(self.source, tree_oid, GitObjectKind::Tree, self.root_grant)
        else {
            return Ok(None);
        };
        let Ok(entries) = parse_tree(
            &body,
            AcceptanceProfile::GitCompatibleImport,
            &self.parse_limits,
        ) else {
            return Ok(None);
        };
        let mut map = BTreeMap::new();
        for entry in entries {
            let Some(oid) = parse_raw_oid_for_algo::<A>(&entry.object_id) else {
                return Ok(None);
            };
            let mode = TreeEntryMode::from_octal_bytes(&entry.mode);
            map.insert(entry.name, (mode, oid));
        }
        Ok(Some(map))
    }

    fn join_path(&self, dir: Option<&TreePath>, name: &[u8]) -> Option<TreePath> {
        match dir {
            Some(parent) => parent.join(name, self.base.path_policy()).ok(),
            None => TreePath::parse(name, self.base.path_policy()).ok(),
        }
    }

    fn collect_subtree(
        &mut self,
        tree_oid: &A::Oid,
        dir: Option<&TreePath>,
        depth: usize,
        is_add: bool,
    ) -> Result<bool, SearchError> {
        check(self.cancelled)?;
        if depth > self.limits.max_depth
            || self.acc.changed_files as usize > DEFAULT_MAX_DELTA_TUPLES
        {
            return Ok(false);
        }
        let Some(entries) = self.read_tree_map(tree_oid)? else {
            return Ok(false);
        };
        for (name, (mode, oid)) in entries {
            check(self.cancelled)?;
            let Some(path) = self.join_path(dir, &name) else {
                return Ok(false);
            };
            match mode {
                TreeEntryMode::Directory => {
                    if !self.collect_subtree(&oid, Some(&path), depth + 1, is_add)? {
                        return Ok(false);
                    }
                }
                TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                    if is_add {
                        self.acc.upserted_files.push((path, oid));
                    } else {
                        self.acc.removed_files.push(path);
                    }
                    self.acc.changed_files = self.acc.changed_files.saturating_add(1);
                }
                TreeEntryMode::Symlink | TreeEntryMode::Gitlink => {
                    self.acc.non_regular_delta = self
                        .acc
                        .non_regular_delta
                        .saturating_add(if is_add { 1 } else { -1 });
                }
                TreeEntryMode::Other(_) => return Ok(false),
            }
        }
        Ok(true)
    }

    fn diff_trees(
        &mut self,
        prev_oid: &A::Oid,
        next_oid: &A::Oid,
        dir: Option<&TreePath>,
        depth: usize,
    ) -> Result<bool, SearchError> {
        check(self.cancelled)?;
        if prev_oid == next_oid {
            // O(1) subtree skip: identical Git tree OID requires zero reads!
            self.acc.subtrees_skipped = self.acc.subtrees_skipped.saturating_add(1);
            return Ok(true);
        }
        if depth > self.limits.max_depth
            || self.acc.changed_files as usize > DEFAULT_MAX_DELTA_TUPLES
        {
            return Ok(false);
        }
        let Some(prev_map) = self.read_tree_map(prev_oid)? else {
            return Ok(false);
        };
        let Some(next_map) = self.read_tree_map(next_oid)? else {
            return Ok(false);
        };

        for (name, &(prev_mode, prev_child)) in &prev_map {
            check(self.cancelled)?;
            let Some(path) = self.join_path(dir, name) else {
                return Ok(false);
            };
            match next_map.get(name) {
                None => match prev_mode {
                    TreeEntryMode::Directory => {
                        if !self.collect_subtree(&prev_child, Some(&path), depth + 1, false)? {
                            return Ok(false);
                        }
                    }
                    TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                        self.acc.removed_files.push(path);
                        self.acc.changed_files = self.acc.changed_files.saturating_add(1);
                    }
                    TreeEntryMode::Symlink | TreeEntryMode::Gitlink => {
                        self.acc.non_regular_delta = self.acc.non_regular_delta.saturating_sub(1);
                    }
                    TreeEntryMode::Other(_) => return Ok(false),
                },
                Some(&(next_mode, next_child)) => {
                    if prev_mode == next_mode && prev_child == next_child {
                        if prev_mode == TreeEntryMode::Directory {
                            self.acc.subtrees_skipped = self.acc.subtrees_skipped.saturating_add(1);
                        }
                        continue;
                    }
                    match (prev_mode, next_mode) {
                        (TreeEntryMode::Directory, TreeEntryMode::Directory) => {
                            if !self.diff_trees(&prev_child, &next_child, Some(&path), depth + 1)? {
                                return Ok(false);
                            }
                        }
                        _ => {
                            match prev_mode {
                                TreeEntryMode::Directory => {
                                    if !self.collect_subtree(
                                        &prev_child,
                                        Some(&path),
                                        depth + 1,
                                        false,
                                    )? {
                                        return Ok(false);
                                    }
                                }
                                TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                                    self.acc.removed_files.push(path.clone());
                                }
                                TreeEntryMode::Symlink | TreeEntryMode::Gitlink => {
                                    self.acc.non_regular_delta =
                                        self.acc.non_regular_delta.saturating_sub(1);
                                }
                                TreeEntryMode::Other(_) => return Ok(false),
                            }
                            match next_mode {
                                TreeEntryMode::Directory => {
                                    if !self.collect_subtree(
                                        &next_child,
                                        Some(&path),
                                        depth + 1,
                                        true,
                                    )? {
                                        return Ok(false);
                                    }
                                }
                                TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                                    self.acc.upserted_files.push((path, next_child));
                                }
                                TreeEntryMode::Symlink | TreeEntryMode::Gitlink => {
                                    self.acc.non_regular_delta =
                                        self.acc.non_regular_delta.saturating_add(1);
                                }
                                TreeEntryMode::Other(_) => return Ok(false),
                            }
                            if prev_mode.is_regular_file() || next_mode.is_regular_file() {
                                self.acc.changed_files = self.acc.changed_files.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }

        for (name, &(next_mode, next_child)) in &next_map {
            if prev_map.contains_key(name) {
                continue;
            }
            check(self.cancelled)?;
            let Some(path) = self.join_path(dir, name) else {
                return Ok(false);
            };
            match next_mode {
                TreeEntryMode::Directory => {
                    if !self.collect_subtree(&next_child, Some(&path), depth + 1, true)? {
                        return Ok(false);
                    }
                }
                TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                    self.acc.upserted_files.push((path, next_child));
                    self.acc.changed_files = self.acc.changed_files.saturating_add(1);
                }
                TreeEntryMode::Symlink | TreeEntryMode::Gitlink => {
                    self.acc.non_regular_delta = self.acc.non_regular_delta.saturating_add(1);
                }
                TreeEntryMode::Other(_) => return Ok(false),
            }
        }

        Ok(true)
    }
}

/// Attempts `O(|changed subtrees|)` incremental discovery over `reuse` using
/// Git tree-OID diffing governed by the compiled A11 `IVM_MAINTENANCE_MATRIX`.
/// Returns `Ok(None)` on any fallback condition so the caller runs full
/// canonical `discover(...)` fail-closed.
fn try_discover_ivm_tree_diff<A: GitHashAlgorithm, S: ObjectSource<A>>(
    reuse: &LexicalReuse,
    base: &BaseView<A>,
    source: &S,
    capability: &mut TreeCapability,
    now: u64,
    limits: SearchLimits,
    cancelled: &dyn Fn() -> bool,
) -> Result<Option<Discovery<A>>, SearchError> {
    check(cancelled)?;
    let Some(prev_tree) = parse_erased_oid_for_algo::<A>(reuse.source().tree) else {
        return Ok(None);
    };
    let next_tree = *base.base_tree_oid();
    let Ok(root_grant) = capability.authorize_root(now) else {
        return Ok(None);
    };
    let mut parse_limits = ParseLimits::default();
    parse_limits.tree_reference_bytes = match A::DIGEST_LEN {
        20 => 20,
        32 => 32,
        _ => return Ok(None),
    };

    let mut walker = IvmTreefsWalker {
        base,
        source,
        root_grant: &root_grant,
        parse_limits,
        limits,
        cancelled,
        acc: IvmTreefsDiffAcc {
            removed_files: Vec::new(),
            upserted_files: Vec::new(),
            non_regular_delta: 0,
            changed_files: 0,
            subtrees_skipped: 0,
        },
    };
    if !walker.diff_trees(&prev_tree, &next_tree, None, 0)? {
        return Ok(None);
    }

    let total_prev = reuse.reused_documents().count() + reuse.reused_omissions().len();
    let next_commit_native = native::<A>(base.base_commit_oid())?;
    let decision = decide_ivm_mode(&IvmModeDecisionInput {
        changed_items: walker.acc.changed_files,
        total_items: total_prev as u64,
        delta_tuples: (walker.acc.removed_files.len() + walker.acc.upserted_files.len()) as u64,
        max_delta_tuples: DEFAULT_MAX_DELTA_TUPLES as u64,
        is_strict_ancestor: true,
        watermark_intact: total_prev > 0,
        retraction_underflow_detected: false,
        calibration_samples: 64,
        min_calibration_samples: 16,
        object_format: next_commit_native.algorithm().as_str().to_owned(),
        git_sha: next_commit_native.to_string(),
        claim_id: "CLAIM-IVM-LEXICAL-001".to_owned(),
        evidence_id: format!("ev-lex-{}", &next_commit_native.to_string()[..12]),
        trace_id: format!("trace-lex-{}", &next_commit_native.to_string()[..12]),
    });
    let Ok(decision) = decision else {
        return Ok(None);
    };
    if decision.mode != IvmExecutionMode::IncrementalDelta {
        return Ok(None);
    }

    // The previous total already holds the names in its root folder that TreeFS
    // cannot represent. Such names of the current root are counted outside this
    // walk and added to its result, so the old ones must leave the total first.
    let mut prior_excluded = reuse.prior_non_regular_entries();
    if prior_excluded > 0 {
        let Some(root) = walker.read_tree_map(&prev_tree)? else {
            return Ok(None);
        };
        let counted_outside = root
            .keys()
            .filter(|name| {
                TreePath::parse(name, base.path_policy())
                    .is_err_and(|refusal| is_unrepresentable_read_only_component(name, &refusal))
            })
            .count();
        let Some(rest) = prior_excluded.checked_sub(counted_outside) else {
            return Ok(None);
        };
        prior_excluded = rest;
    }

    // Seed verified predecessor inventory, then apply ONLY the Z-set delta.
    let mut files: BTreeMap<TreePath, A::Oid> = BTreeMap::new();
    for (raw_path, blob_oid, _) in reuse.reused_documents() {
        check(cancelled)?;
        let Ok(path) = TreePath::parse(raw_path, base.path_policy()) else {
            return Ok(None);
        };
        let Some(typed_oid) = parse_erased_oid_for_algo::<A>(blob_oid) else {
            return Ok(None);
        };
        files.insert(path, typed_oid);
    }
    for omission in reuse.reused_omissions() {
        check(cancelled)?;
        let Ok(path) = TreePath::parse(&omission.path, base.path_policy()) else {
            return Ok(None);
        };
        let Some(typed_oid) = parse_erased_oid_for_algo::<A>(omission.blob) else {
            return Ok(None);
        };
        files.insert(path, typed_oid);
    }
    for removed in walker.acc.removed_files {
        files.remove(&removed);
    }
    for (path, oid) in walker.acc.upserted_files {
        files.insert(path, oid);
    }

    let Ok(excluded) =
        usize::try_from((prior_excluded as i64).saturating_add(walker.acc.non_regular_delta))
    else {
        return Ok(None);
    };

    // Enforce exact limits & disclosure checks; fall back to full `discover` if
    // any caller-supplied limit is tight enough that exact tree-entry counting
    // could trigger a budget refusal.
    if files.len() > limits.max_files || files.len().saturating_add(excluded) >= limits.max_entries
    {
        return Ok(None);
    }
    let mut path_bytes = 0usize;
    for path in files.keys() {
        if !capability.admits_disclosure(path) {
            return Ok(None);
        }
        let Some(next_bytes) = path_bytes.checked_add(path.as_bytes().len()) else {
            return Ok(None);
        };
        if next_bytes > 8 * 1024 * 1024 {
            return Ok(None);
        }
        path_bytes = next_bytes;
    }

    Ok(Some(Discovery {
        entries: files.len().saturating_add(excluded),
        files,
        path_bytes,
        excluded,
    }))
}

impl OneNode {
    /// Same as [`Self::refresh_source_index_local_in`], also returning the
    /// exact per-phase wall-clock breakdown (`load_prior_index_us`,
    /// `select_changed_files_us`, `encode_segments_us`, `publish_sync_us`).
    pub async fn refresh_source_index_with_timings_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: GraphGenerationId,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
    ) -> Result<
        (
            LexicalSource,
            GenerationActivation,
            LexicalRefreshStats,
            LexicalRefreshPhaseTimings,
        ),
        NodeWorkspaceRefusal,
    > {
        let (source, activation, stats, _, _, timings) = self
            .refresh_source_index_with_metadata_and_timings_local_in(
                request,
                reference,
                expected_head,
                expected_commit,
                predecessor,
                limits,
                read_limits,
                &mut |_| Ok(()),
            )
            .await?;
        Ok((source, activation, stats, timings))
    }

    /// Refresh a complete persistent index while avoiding source reads and
    /// tokenization for unchanged raw-path/native-blob pairs. Trusted local
    /// operator API, never an HTTP read capability or an automatic query effect.
    ///
    /// `predecessor` must name the current index exactly. Source is authorized
    /// before index disclosure, then pinned through the complete tree selection.
    /// Every previous segment verifies before reuse, every new path comes from
    /// TreeFS, and deleted rows are absent from the complete successor manifest.
    /// A concurrent writer cannot refresh either source/index precondition.
    ///
    /// The receipt names the source selected for the build, which may become
    /// stale while it runs. Publication ambiguity retains the original candidate;
    /// no post-confirmation cancellation probe converts success into an error.
    pub async fn refresh_source_index_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: GraphGenerationId,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
    ) -> Result<(LexicalSource, GenerationActivation, LexicalRefreshStats), NodeWorkspaceRefusal>
    {
        self.refresh_source_index_guarded_local_in(
            request,
            reference,
            expected_head,
            expected_commit,
            predecessor,
            limits,
            read_limits,
            &mut |_| Ok(()),
        )
        .await
    }

    /// Refresh with the same pre-staging write-ahead barrier as
    /// `build_source_index_guarded_local_in`. Every old segment and the complete
    /// new inventory are checked before the original candidate is handed out.
    /// A failed barrier stages nothing; after it succeeds, only recovery can
    /// determine publication. Existing explicit-predecessor APIs remain intact.
    pub async fn refresh_source_index_guarded_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: GraphGenerationId,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<(LexicalSource, GenerationActivation, LexicalRefreshStats), NodeWorkspaceRefusal>
    {
        self.refresh_source_index_with_coverage_local_in(
            request,
            reference,
            expected_head,
            expected_commit,
            predecessor,
            limits,
            read_limits,
            before_publish,
        )
        .await
        .map(|(source, activation, stats, _)| (source, activation, stats))
    }

    /// Same guarded publication as [`Self::refresh_source_index_guarded_local_in`],
    /// with omission totals from the exact generation that was activated.
    pub async fn refresh_source_index_with_coverage_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: GraphGenerationId,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<
        (
            LexicalSource,
            GenerationActivation,
            LexicalRefreshStats,
            IndexCoverage,
        ),
        NodeWorkspaceRefusal,
    > {
        self.refresh_source_index_with_metadata_local_in(
            request,
            reference,
            expected_head,
            expected_commit,
            predecessor,
            limits,
            read_limits,
            before_publish,
        )
        .await
        .map(|(source, activation, stats, coverage, _)| (source, activation, stats, coverage))
    }

    /// Return the exact successor's profile and omitted-file totals together.
    /// A later rebuild may change the profile immediately after activation.
    pub async fn refresh_source_index_with_metadata_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: GraphGenerationId,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<
        (
            LexicalSource,
            GenerationActivation,
            LexicalRefreshStats,
            IndexCoverage,
            LexicalTokenProfile,
        ),
        NodeWorkspaceRefusal,
    > {
        self.refresh_source_index_with_metadata_and_timings_local_in(
            request,
            reference,
            expected_head,
            expected_commit,
            predecessor,
            limits,
            read_limits,
            before_publish,
        )
        .await
        .map(|(source, activation, stats, coverage, profile, _)| {
            (source, activation, stats, coverage, profile)
        })
    }

    async fn refresh_source_index_with_metadata_and_timings_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: GraphGenerationId,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<
        (
            LexicalSource,
            GenerationActivation,
            LexicalRefreshStats,
            IndexCoverage,
            LexicalTokenProfile,
            LexicalRefreshPhaseTimings,
        ),
        NodeWorkspaceRefusal,
    > {
        limits.validate().map_err(search_error)?;
        live(request)?;
        admits_staging_intake(self.cell_state()).map_err(NodeWorkspaceRefusal::Cell)?;
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeWorkspaceRefusal::Cell)?;
        if expected_commit.is_some_and(|id| id.is_zero() || id.algorithm() != self.object_format) {
            return Err(NodeWorkspaceRefusal::ObjectFormatMismatch);
        }
        // Authorize before reading old paths, postings or corpus counters. The
        // subsequent native selector MUST use these exact pins, not reread and
        // silently accept a different head after loading the old index.
        let (source_head, source_commit) = {
            let selected = self
                .materialize_admission_in(request)
                .await
                .map_err(|error| NodeWorkspaceRefusal::Authority(Box::new(error)))?;
            live(request)?;
            if selected.snapshot().hidden_refs.hides(reference.as_bytes()) {
                return Err(NodeWorkspaceRefusal::RefUnavailable);
            }
            let commit = *selected
                .snapshot()
                .refs
                .get(reference)
                .ok_or(NodeWorkspaceRefusal::RefUnavailable)?;
            let head = selected.basis().id();
            if expected_head.is_some_and(|expected| expected != head) {
                return Err(NodeWorkspaceRefusal::SourceBrowse(Box::new(
                    SourceBrowseError::SnapshotMoved,
                )));
            }
            if expected_commit.is_some_and(|expected| expected != commit) {
                return Err(NodeWorkspaceRefusal::SourceBrowse(Box::new(
                    SourceBrowseError::CommitMoved,
                )));
            }
            (head, commit)
        };
        let _pred_pin = self
            .pin_index_generation(predecessor)
            .map_err(|_| index_error(LexicalError::Invalid("index generation pin")))?;
        let derived_store = self.derived_index_store();
        let store =
            LexicalIndexStore::new(&derived_store, self.lexical_namespace(), reference.clone())
                .map_err(index_error)?
                .with_read_cache(
                    std::sync::Arc::clone(&self.service_config.lexical_read_cache),
                    self.lexical_read_cache_scope.as_os_str().as_encoded_bytes(),
                );
        let mut request_live = || workspace_request_live(request);
        let load_prior_t0 = Instant::now();
        let previous = store
            .select_async(
                request.authority(),
                None,
                None,
                read_limits,
                &mut request_live,
            )
            .await
            .map_err(index_error)?;
        if previous.activation().generation_id != predecessor {
            return Err(index_error(GenerationAuthorityError::PredecessorMismatch {
                expected: Box::new(previous.activation().generation_id),
                supplied: Some(Box::new(predecessor)),
            }));
        }
        let reuse = store
            .load_refresh_base_async(
                request.authority(),
                &previous,
                read_limits,
                &mut request_live,
            )
            .await
            .map_err(index_error)?;
        let load_prior_index_us =
            u64::try_from(load_prior_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        drop(previous);
        let query = Request {
            scope: SourceQuery::new(b"index", SearchCase::Exact, &[]).map_err(search_error)?,
            reuse: Reuse::Whole(&reuse),
        };
        let select_t0 = Instant::now();
        let (head, forge_position_root, mut inventory) = match self.object_format {
            Format::Sha1 => {
                self.select_source_local_format::<Sha1, _>(
                    request,
                    reference,
                    Some(source_head),
                    Some(source_commit),
                    &query,
                    limits,
                )
                .await?
            }
            Format::Sha256 => {
                self.select_source_local_format::<Sha256, _>(
                    request,
                    reference,
                    Some(source_head),
                    Some(source_commit),
                    &query,
                    limits,
                )
                .await?
            }
        };
        let select_changed_files_us =
            u64::try_from(select_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        live(request)?;
        let source = LexicalSource {
            namespace: self.lexical_namespace(),
            reference: reference.clone(),
            source_head: head,
            source_rcr: inventory.source.source_rcr,
            forge_position_root,
            commit: inventory.source.source_commit,
            tree: inventory.source.source_tree,
        };
        let rows: Vec<_> = inventory
            .rows
            .iter()
            .map(|row| RefreshDocument {
                path: &row.path,
                blob: row.blob,
                content: row.bytes.as_deref(),
            })
            .collect();
        let omitted_files = inventory.omissions.len();
        let omitted_bytes: usize = inventory.omissions.iter().map(|row| row.source_bytes).sum();
        let omissions = std::mem::take(&mut inventory.omissions);
        let encode_t0 = Instant::now();
        let (prepared, stats) = reuse
            .prepare_with_omissions(
                source.clone(),
                &rows,
                inventory.source.non_regular_entries,
                omissions,
                &mut request_live,
            )
            .map_err(index_error)?;
        let encode_segments_us = u64::try_from(encode_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        if stats.rebuilt_documents + omitted_files != inventory.source.files_read
            || stats.rebuilt_source_bytes + omitted_bytes != inventory.source.bytes_read
            || stats.rebuilt_documents + stats.reused_documents + omitted_files
                != inventory.source.files_selected
        {
            return Err(index_error(LexicalError::Invalid(
                "native refresh accounting",
            )));
        }
        drop(rows);
        drop(inventory);
        drop(query);
        drop(reuse); // No old posting buffers or fresh source buffers across staging.
        let coverage =
            IndexCoverage::from_sizes(prepared.omissions().iter().map(|row| row.source_bytes));
        let candidate = store
            .candidate_id(&prepared, Some(predecessor))
            .map_err(index_error)?;
        live(request)?;
        before_publish(candidate)?; // Checked original identity, before all successor puts.
        let publish_t0 = Instant::now();
        let _build_fence = self
            .acquire_index_build_fence()
            .map_err(|_| index_error(LexicalError::Invalid("index build fence")))?;
        let activation = store
            .publish_async(
                request.authority(),
                &prepared,
                Some(predecessor),
                &mut request_live,
            )
            .await
            .map_err(|error| NodeWorkspaceRefusal::SourceIndexPublication {
                candidate,
                error: Box::new(error),
            })?;
        let publish_sync_us = u64::try_from(publish_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        let timings = LexicalRefreshPhaseTimings {
            load_prior_index_us,
            select_changed_files_us,
            encode_segments_us,
            publish_sync_us,
        };
        Ok((
            source,
            activation,
            stats,
            coverage,
            prepared.token_profile(),
            timings,
        ))
    }
}
