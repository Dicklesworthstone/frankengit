//! Phase 7 typed graph views (`GRAPH-003`, `GRAPH-004`, `GRAPH-005`) wired onto
//! `OneNode::read_graph_view_in` (`frankengit-root-doctrine-x2mv.4.64`):
//!
//! - `GRAPH-003` (`canonical_exact`): repository decision & outcome provenance
//!   lineage (`ReachabilityV1`, `TopologicalOrderV1`, `DominatorsV1`).
//! - `GRAPH-004` (`deterministic_derived`): canonical-blob symbol & change-impact
//!   graph (`ReachabilityV1`, `StronglyConnectedComponentsV1`,
//!   `TopologicalOrderV1`, `BetweennessCentralityV1`) computing exact blast-radius
//!   impact sets for a named change with cryptographic decision witnesses.
//! - `GRAPH-005` (`deterministic_derived`): forge review & ownership projector
//!   (`HitsV1`, `PageRankV1`, `BetweennessCentralityV1`) computing explainable
//!   reviewer recommendations with zero floats, deterministic low-support
//!   fallback, and strict non-authority (`advisory_only: true`,
//!   `authority_grant_forbidden: true`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fgit_admission::merge::native::pull_request::reviews;
use fgit_admission::merge::native::{accounts, principal_lifecycle, protection, pull_request};
use fgit_authority::{AsyncAuthorityStore, HeadRead, authority_head_identity};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_chronicle::PublicationBasis;
use fgit_forge::event::account::AccountIdentityKey;
use fgit_forge::event::principal_lifecycle::PrincipalLifecycleStatus;
use fgit_forge::source_symbols::{SymbolKind, extract_rust_declarations};
use fgit_git_object::{AcceptanceProfile, ObjectType, ParseLimits, parse_commit};
use fgit_graph::{GraphLimits, GraphNodeId, GraphRefusal, HitsConfig, PageRankConfig};
use fgit_types::{Digest, GitOid, PrincipalId, RefName, RepositoryCommitId};

use super::{
    BuiltGraphView, DEFAULT_OPERATION_LIMIT, GraphImpactEntry, GraphReviewerCandidate,
    GraphViewAnalysis, GraphViewKind, GraphViewRefusal, GraphWitnessSummary,
    LabelledGraphAccumulator, MAX_RISK_WINDOW_COMMITS, check_live, format_rational_entries,
    map_materialization_err, parse_limits_for, parse_oid_hex, to_object_type,
};
use crate::{NodeRequestContext, OneNode};

const MAX_LINEAGE_BATCHES: usize = 512;
const MAX_IMPACT_FILES: usize = 256;
const MAX_IMPACT_BLOB_BYTES: usize = 256 * 1024;
const MAX_SYMBOLS_PER_FILE: usize = 64;
const MAX_CHANGED_PATHS_INPUT: usize = 32;
const MAX_CHANGED_PATH_BYTES: usize = 512;
const SYMBOL_WORK_PER_FILE: u64 = 2 * 1024 * 1024;

pub(super) fn validate_changed_paths(paths: &[String]) -> Result<(), GraphViewRefusal> {
    if paths.len() > MAX_CHANGED_PATHS_INPUT {
        return Err(GraphViewRefusal::InvalidRequest(
            "too many changed_path selectors (max 32)",
        ));
    }
    for path in paths {
        if path.is_empty()
            || path.len() > MAX_CHANGED_PATH_BYTES
            || path.starts_with('/')
            || path.contains('\0')
            || path
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(GraphViewRefusal::InvalidRequest(
                "changed_path must be a clean relative repository path",
            ));
        }
    }
    Ok(())
}

pub(super) struct Phase7BuildStamp {
    pub(super) limits: GraphLimits,
    pub(super) stamp_rcr_id: RepositoryCommitId,
    pub(super) forge_root: Digest,
    pub(super) resource_receipt_root: Digest,
}

impl OneNode {
    /// `GRAPH-003` (`canonical_exact`): authenticated decision & outcome provenance
    /// lineage graph directly from the canonical repository decision log.
    pub(super) async fn build_graph_003_decision_lineage(
        &self,
        request: &NodeRequestContext,
        limits: GraphLimits,
        stamp_rcr_id: RepositoryCommitId,
        forge_root: Digest,
        resource_receipt_root: Digest,
    ) -> Result<BuiltGraphView, GraphViewRefusal> {
        let history = self
            .snapshot_history_in(request)
            .await
            .map_err(|err| map_materialization_err(&err))?;
        check_live(request)?;

        let mut acc = LabelledGraphAccumulator::new(true, limits);
        let mut total_decisions = 0_usize;
        let mut committed_rcrs = 0_usize;
        let mut latest_decision_sequence: Option<u64> = None;
        let mut genesis_batch_node: Option<GraphNodeId> = None;
        let mut prev_batch_node: Option<GraphNodeId> = None;

        // Bound to the most recent MAX_LINEAGE_BATCHES batches if history is very long,
        // preserving exact chronological order.
        let start_idx = history.len().saturating_sub(MAX_LINEAGE_BATCHES);
        let slice = &history[start_idx..];

        for batch in slice {
            check_live(request)?;
            let first_seq = batch.batch.first_decision_sequence.get();
            let last_seq = batch
                .batch
                .decisions
                .last()
                .map_or(first_seq, |d| d.decision_sequence.get());
            latest_decision_sequence = Some(last_seq);

            let batch_label = format!("batch:{first_seq}..={last_seq}");
            let batch_node = acc.ensure_node("decision_batch", &batch_label)?;
            if genesis_batch_node.is_none() {
                genesis_batch_node = Some(batch_node);
            }
            if let Some(prev) = prev_batch_node {
                acc.add_edge(prev, batch_node, 1, "predecessor_batch")?;
            }
            prev_batch_node = Some(batch_node);

            let head_label = format!("head:{}", batch.resulting_head_id);
            let head_node = acc.ensure_node("authority_head", &head_label)?;
            acc.add_edge(batch_node, head_node, 1, "publishes_head")?;

            for dec in &batch.batch.decisions {
                check_live(request)?;
                total_decisions += 1;
                let tx_node = acc.ensure_node("tx", &format!("tx:{}", dec.tx_id))?;
                acc.add_edge(batch_node, tx_node, 1, "decides_tx")?;
                if let fgit_types::vocabulary::DecisionOutcome::Committed {
                    repository_commit_id,
                } = dec.outcome
                {
                    committed_rcrs += 1;
                    let rcr_node =
                        acc.ensure_node("rcr", &format!("rcr:{repository_commit_id}"))?;
                    acc.add_edge(tx_node, rcr_node, 1, "commits_rcr")?;
                    acc.add_edge(rcr_node, head_node, 1, "anchored_by_head")?;
                }
            }
        }

        let seed = format!(
            "batches={}:decisions={total_decisions}:rcrs={committed_rcrs}:latest={:?}",
            slice.len(),
            latest_decision_sequence
        );
        let (snapshot, nodes, edges) = acc.freeze(
            GraphViewKind::DecisionLineage,
            stamp_rcr_id,
            forge_root,
            seed.as_bytes(),
        )?;
        let graph_query = snapshot.query(
            GraphViewKind::DecisionLineage.view_policy(),
            resource_receipt_root,
            DEFAULT_OPERATION_LIMIT,
        );

        let mut witnesses = Vec::new();
        let (reachable_nodes, dominator_entries) = if let Some(root) = genesis_batch_node {
            let reach = snapshot
                .reachability(&graph_query, root)
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&reach.witness));
            let dom = snapshot
                .dominators(&graph_query, &[root])
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&dom.witness));
            (reach.value.nodes.len(), dom.value.len())
        } else {
            (0, 0)
        };

        let (acyclic, topological_order) = match snapshot.topological_order(&graph_query) {
            Ok(topo) => {
                witnesses.push(GraphWitnessSummary::from_witness(&topo.witness));
                (true, topo.value.nodes)
            }
            Err(GraphRefusal::CycleDetected) => (false, Vec::new()),
            Err(other) => return Err(GraphViewRefusal::Graph(other)),
        };

        Ok((
            snapshot,
            nodes,
            edges,
            GraphViewAnalysis::DecisionLineage {
                batches: slice.len(),
                decisions: total_decisions,
                committed_rcrs,
                latest_decision_sequence,
                reachable_nodes,
                acyclic,
                topological_order,
                dominator_entries,
            },
            witnesses,
        ))
    }

    /// `GRAPH-004` (`deterministic_derived`): canonical-blob symbol & change-impact
    /// graph computing deterministic blast-radius impact sets with cryptographic
    /// `fgit-graph` witnesses. Never reads objects reachable only from hidden refs.
    pub(super) fn build_graph_004_symbol_impact(
        &self,
        request: &NodeRequestContext,
        selected: &crate::MaterializedAdmission,
        ref_visible: &(impl Fn(&RefName) -> bool + Sync),
        requested_changed_paths: &[String],
        stamp: Phase7BuildStamp,
    ) -> Result<BuiltGraphView, GraphViewRefusal> {
        let Phase7BuildStamp {
            limits,
            stamp_rcr_id,
            forge_root,
            resource_receipt_root,
        } = stamp;
        let closure_objects = selected.selected_closure().closure().objects();
        let parse_limits = parse_limits_for(self.object_format, self.max_object_bytes);

        // 1. Collect visible ref tips and visible file map strictly from visible refs.
        let mut visible_commits: Vec<GitOid> = Vec::new();
        let mut visible_files: BTreeMap<String, GitOid> = BTreeMap::new();
        for (ref_name, &oid) in &selected.snapshot().refs {
            check_live(request)?;
            if !ref_visible(ref_name) || oid.is_zero() || !closure_objects.contains(&oid) {
                continue;
            }
            if let Some(commit_oid) = self.peel_to_commit(oid, closure_objects, &parse_limits) {
                if !visible_commits.contains(&commit_oid) {
                    visible_commits.push(commit_oid);
                }
                let files = self.read_commit_tree_paths(
                    request,
                    commit_oid,
                    closure_objects,
                    &parse_limits,
                )?;
                for (path, blob_oid) in files {
                    visible_files.entry(path).or_insert(blob_oid);
                }
            }
        }

        // 2. Determine seed changed paths: explicit caller selectors (filtered strictly
        //    against visible files so hidden paths NEVER leak!) OR latest visible commit diff.
        let seed_changed_paths: Vec<String> = if requested_changed_paths.is_empty() {
            self.derive_latest_visible_changed_paths(
                request,
                &visible_commits,
                closure_objects,
                &parse_limits,
            )?
        } else {
            let mut filtered: Vec<String> = requested_changed_paths
                .iter()
                .filter(|p| visible_files.contains_key(p.as_str()))
                .cloned()
                .collect();
            filtered.sort();
            filtered.dedup();
            filtered
        };

        // 3. Extract Rust symbols and raw file contents for bounded visible `.rs` files.
        let mut file_symbols: BTreeMap<String, Vec<(SymbolKind, String)>> = BTreeMap::new();
        let mut file_sources: BTreeMap<String, String> = BTreeMap::new();
        let mut symbol_definers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut files_scanned = 0_usize;
        let mut symbols_extracted = 0_usize;

        for (path, &blob_oid) in &visible_files {
            check_live(request)?;
            if files_scanned >= MAX_IMPACT_FILES {
                break;
            }
            if !path.as_bytes().ends_with(b".rs") && !seed_changed_paths.contains(path) {
                continue;
            }
            let Ok(verified) = self.read_git_object(blob_oid) else {
                continue;
            };
            let Ok(ObjectType::Blob) = to_object_type(verified.envelope().object_kind()) else {
                continue;
            };
            if verified.payload().len() > MAX_IMPACT_BLOB_BYTES {
                continue;
            }
            files_scanned += 1;
            if let Ok(text) = std::str::from_utf8(verified.payload()) {
                file_sources.insert(path.clone(), text.to_owned());
            }
            if path.as_bytes().ends_with(b".rs")
                && let Ok(mut decls) =
                    extract_rust_declarations(verified.payload(), SYMBOL_WORK_PER_FILE, &|| {
                        check_live(request).is_err()
                    })
            {
                decls.truncate(MAX_SYMBOLS_PER_FILE);
                symbols_extracted += decls.len();
                for (_, sym_name) in &decls {
                    if sym_name.len() >= 3 {
                        symbol_definers
                            .entry(sym_name.clone())
                            .or_default()
                            .insert(path.clone());
                    }
                }
                file_symbols.insert(path.clone(), decls);
            }
        }

        // 4. Build directed impact propagation graph:
        //    provider_file -> consumer_file (`impacts`)
        //    file -> symbol (`defines`)
        let mut acc = LabelledGraphAccumulator::new(true, limits);
        let mut file_nodes: BTreeMap<String, GraphNodeId> = BTreeMap::new();
        let mut node_to_file: BTreeMap<GraphNodeId, String> = BTreeMap::new();

        for path in file_sources.keys() {
            let nid = acc.ensure_node("file", path)?;
            file_nodes.insert(path.clone(), nid);
            node_to_file.insert(nid, path.clone());
        }
        // Ensure seed changed paths also have nodes even if non-UTF8.
        for path in &seed_changed_paths {
            if !file_nodes.contains_key(path) {
                let nid = acc.ensure_node("file", path)?;
                file_nodes.insert(path.clone(), nid);
                node_to_file.insert(nid, path.clone());
            }
        }

        // Build module-stem lookup for resolving `mod foo;` / `use crate::foo::...`.
        let mut stem_to_paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for path in file_nodes.keys() {
            if let Some(stem) = rust_module_stem(path) {
                stem_to_paths.entry(stem).or_default().push(path.clone());
            }
        }

        // Add `defines` edges (file -> symbol) and `impacts` edges (provider -> consumer).
        for (consumer_path, source_text) in &file_sources {
            check_live(request)?;
            let Some(&consumer_node) = file_nodes.get(consumer_path) else {
                continue;
            };
            if let Some(decls) = file_symbols.get(consumer_path) {
                for (kind, name) in decls {
                    let sym_label = format!("{consumer_path}::{}:{name}", kind.as_str());
                    let sym_node = acc.ensure_node("symbol", &sym_label)?;
                    acc.add_edge(consumer_node, sym_node, 1, "defines")?;
                }
            }

            let mut providers: BTreeSet<String> = BTreeSet::new();
            // (a) `mod <ident>;` declarations in the same directory or `<dir>/<ident>/mod.rs`.
            let parent_dir = consumer_path.rsplit_once('/').map_or("", |(dir, _)| dir);
            for mod_name in extract_mod_and_use_idents(source_text) {
                let sibling_file = if parent_dir.is_empty() {
                    format!("{mod_name}.rs")
                } else {
                    format!("{parent_dir}/{mod_name}.rs")
                };
                let sibling_dir = if parent_dir.is_empty() {
                    format!("{mod_name}/mod.rs")
                } else {
                    format!("{parent_dir}/{mod_name}/mod.rs")
                };
                if file_nodes.contains_key(&sibling_file) && sibling_file != *consumer_path {
                    providers.insert(sibling_file);
                }
                if file_nodes.contains_key(&sibling_dir) && sibling_dir != *consumer_path {
                    providers.insert(sibling_dir);
                }
                if let Some(matches) = stem_to_paths.get(&mod_name) {
                    for p in matches {
                        if p != consumer_path {
                            providers.insert(p.clone());
                        }
                    }
                }
                if let Some(definers) = symbol_definers.get(&mod_name) {
                    // Only link cross-file symbol references when the symbol is uniquely
                    // or narrowly defined (<= 4 files) to avoid noise from generic names.
                    if definers.len() <= 4 {
                        for p in definers {
                            if p != consumer_path {
                                providers.insert(p.clone());
                            }
                        }
                    }
                }
            }

            for provider_path in providers {
                if let Some(&provider_node) = file_nodes.get(&provider_path) {
                    acc.add_edge(provider_node, consumer_node, 1, "impacts")?;
                }
            }
        }

        let seed_sig = format!(
            "files={files_scanned}:symbols={symbols_extracted}:seeds={}",
            seed_changed_paths.join(",")
        );
        let (snapshot, nodes, edges) = acc.freeze(
            GraphViewKind::SymbolImpact,
            stamp_rcr_id,
            forge_root,
            seed_sig.as_bytes(),
        )?;
        let graph_query = snapshot.query(
            GraphViewKind::SymbolImpact.view_policy(),
            resource_receipt_root,
            DEFAULT_OPERATION_LIMIT,
        );

        let mut witnesses = Vec::new();
        let seed_nodes: Vec<GraphNodeId> = seed_changed_paths
            .iter()
            .filter_map(|p| file_nodes.get(p).copied())
            .collect();

        // Compute transitive blast-radius impact set via witnessed ReachabilityV1
        // paired with exact shortest-hop BFS over directed `impacts` edges.
        let mut impact_set: Vec<GraphImpactEntry> = Vec::new();
        let mut affected_symbols: BTreeSet<String> = BTreeSet::new();
        if !seed_nodes.is_empty() {
            let mut witnessed_reachable: BTreeSet<GraphNodeId> = BTreeSet::new();
            for &seed in &seed_nodes {
                let reach = snapshot
                    .reachability(&graph_query, seed)
                    .map_err(GraphViewRefusal::Graph)?;
                witnesses.push(GraphWitnessSummary::from_witness(&reach.witness));
                witnessed_reachable.extend(reach.value.nodes);
            }

            let mut impact_adj: BTreeMap<GraphNodeId, Vec<GraphNodeId>> = BTreeMap::new();
            for edge in &edges {
                if edge.relation == "impacts" {
                    impact_adj.entry(edge.from).or_default().push(edge.to);
                }
            }
            let mut distances: BTreeMap<GraphNodeId, u64> = BTreeMap::new();
            let mut bfs: VecDeque<GraphNodeId> = VecDeque::new();
            for &seed in &seed_nodes {
                if distances.insert(seed, 0).is_none() {
                    bfs.push_back(seed);
                }
            }
            while let Some(cur) = bfs.pop_front() {
                let cur_dist = distances[&cur];
                if let Some(neighbors) = impact_adj.get(&cur) {
                    for &next in neighbors {
                        if witnessed_reachable.contains(&next) && !distances.contains_key(&next) {
                            distances.insert(next, cur_dist.saturating_add(1));
                            bfs.push_back(next);
                        }
                    }
                }
            }

            for (nid, dist) in distances {
                if let Some(path) = node_to_file.get(&nid) {
                    let syms: Vec<String> = file_symbols
                        .get(path)
                        .map(|list| list.iter().map(|(_, n)| n.clone()).collect())
                        .unwrap_or_default();
                    for s in &syms {
                        affected_symbols.insert(format!("{path}::{s}"));
                    }
                    impact_set.push(GraphImpactEntry {
                        node: nid,
                        path: path.clone(),
                        distance: dist,
                        defining_symbols: syms,
                    });
                }
            }
            impact_set.sort_by(|a, b| {
                a.distance
                    .cmp(&b.distance)
                    .then_with(|| a.path.cmp(&b.path))
            });
        }

        let scc = snapshot
            .strongly_connected_components(&graph_query)
            .map_err(GraphViewRefusal::Graph)?;
        witnesses.push(GraphWitnessSummary::from_witness(&scc.witness));
        let strongly_connected_components = scc.value.components.len();

        let (acyclic, topological_order) = match snapshot.topological_order(&graph_query) {
            Ok(topo) => {
                witnesses.push(GraphWitnessSummary::from_witness(&topo.witness));
                (true, topo.value.nodes)
            }
            Err(GraphRefusal::CycleDetected) => (false, Vec::new()),
            Err(other) => return Err(GraphViewRefusal::Graph(other)),
        };

        let labels: BTreeMap<GraphNodeId, String> =
            nodes.iter().map(|n| (n.id, n.label.clone())).collect();
        let bottleneck_modules = if nodes.len() >= 2 && nodes.len() <= 512 {
            let bc = snapshot
                .betweenness_centrality(&graph_query)
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&bc.witness));
            format_rational_entries(&bc.value.scores, &labels)
                .into_iter()
                .filter(|entry| node_to_file.contains_key(&entry.node))
                .take(16)
                .collect()
        } else {
            Vec::new()
        };

        Ok((
            snapshot,
            nodes,
            edges,
            GraphViewAnalysis::SymbolImpact {
                files_scanned,
                symbols_extracted,
                seed_changed_paths,
                impact_set,
                affected_symbols: affected_symbols.into_iter().collect(),
                acyclic,
                strongly_connected_components,
                topological_order,
                bottleneck_modules,
            },
            witnesses,
        ))
    }

    /// `GRAPH-005` (`deterministic_derived`): canonical forge review & ownership
    /// projector producing explainable, advisory-only reviewer recommendations
    /// with zero floats, deterministic fallback, and strict non-authority.
    pub(super) async fn build_graph_005_review_ownership(
        &self,
        request: &NodeRequestContext,
        selected: &crate::MaterializedAdmission,
        basis: &PublicationBasis,
        ref_visible: &(impl Fn(&RefName) -> bool + Sync),
        requested_changed_paths: &[String],
        stamp: Phase7BuildStamp,
    ) -> Result<BuiltGraphView, GraphViewRefusal> {
        let Phase7BuildStamp {
            limits,
            stamp_rcr_id,
            forge_root,
            resource_receipt_root,
        } = stamp;
        let cancelled = || check_live(request).is_err();
        let closure_objects = selected.selected_closure().closure().objects();
        let parse_limits = parse_limits_for(self.object_format, self.max_object_bytes);

        // 1. Collect visible ref tips & visible files strictly through `ref_visible`.
        let mut visible_commits: Vec<GitOid> = Vec::new();
        let mut visible_files: BTreeSet<String> = BTreeSet::new();
        for (ref_name, &oid) in &selected.snapshot().refs {
            check_live(request)?;
            if !ref_visible(ref_name) || oid.is_zero() || !closure_objects.contains(&oid) {
                continue;
            }
            if let Some(commit_oid) = self.peel_to_commit(oid, closure_objects, &parse_limits) {
                if !visible_commits.contains(&commit_oid) {
                    visible_commits.push(commit_oid);
                }
                let files = self.read_commit_tree_paths(
                    request,
                    commit_oid,
                    closure_objects,
                    &parse_limits,
                )?;
                for path in files.into_keys() {
                    visible_files.insert(path);
                }
            }
        }

        let seed_changed_paths: Vec<String> = if requested_changed_paths.is_empty() {
            self.derive_latest_visible_changed_paths(
                request,
                &visible_commits,
                closure_objects,
                &parse_limits,
            )?
        } else {
            let mut filtered: Vec<String> = requested_changed_paths
                .iter()
                .filter(|p| visible_files.contains(p.as_str()))
                .cloned()
                .collect();
            filtered.sort();
            filtered.dedup();
            filtered
        };

        // 2. Load canonical protection rules, visible PRs, and reviews from this repository's
        //    authenticated basis, then resolve canonical accounts & principal deprovisioning
        //    against the authoritative identity store (external identity authority when configured,
        //    otherwise this repository's authority store).
        let prot_state =
            protection::read_at(&self.authority, request.authority(), basis, &cancelled)
                .await
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;

        let pr_visible =
            |source: &RefName, target: &RefName| ref_visible(source) && ref_visible(target);
        let pr_page = pull_request::read_page_at(
            &self.authority,
            request.authority(),
            basis,
            0,
            64,
            &pr_visible,
            &cancelled,
        )
        .await
        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;

        let mut pr_reviews: Vec<(u64, Option<PrincipalId>, Vec<PrincipalId>)> = Vec::new();
        let mut candidate_principals: BTreeSet<PrincipalId> = BTreeSet::new();
        if let Some(prot) = prot_state.protection() {
            for branch in &prot.branches {
                if !ref_visible(&branch.name) {
                    continue;
                }
                for path_rule in &branch.path_reviews {
                    candidate_principals.extend(path_rule.reviewers.iter().copied());
                }
                candidate_principals.extend(branch.reviewers.iter().copied());
            }
        }
        for pr in &pr_page.pull_requests {
            check_live(request)?;
            if let Some(opener) = pr.opened_by {
                candidate_principals.insert(opener);
            }
            let mut reviewers = Vec::new();
            if let Some(review_page) = reviews::read_page_at(
                &self.authority,
                request.authority(),
                basis,
                pr.number,
                &selected.snapshot().refs,
                None,
                64,
                &pr_visible,
                &cancelled,
            )
            .await
            .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?
            {
                for rev in review_page.reviews {
                    candidate_principals.insert(rev.event.reviewer);
                    reviewers.push(rev.event.reviewer);
                }
            }
            pr_reviews.push((pr.number.get(), pr.opened_by, reviewers));
        }

        let (email_to_principal, deprovisioned_principals) = self
            .load_review_identity_directory_in(request, basis, &candidate_principals)
            .await?;

        // Track candidate scores (integer weight, zero floats!) and explicit reasons.
        struct CandidateSignal {
            principal: Option<PrincipalId>,
            weight: u64,
            reasons: BTreeSet<String>,
        }
        let mut candidates: BTreeMap<String, CandidateSignal> = BTreeMap::new();
        let mut acc = LabelledGraphAccumulator::new(true, limits);

        // Ensure changed path nodes exist in the ownership graph.
        let mut path_nodes: BTreeMap<String, GraphNodeId> = BTreeMap::new();
        for path in &seed_changed_paths {
            let nid = acc.ensure_node("path", path)?;
            path_nodes.insert(path.clone(), nid);
        }

        // 3. Canonical review protection rules (branch reviewers, path review rules).
        let mut protection_rules_matched = 0_usize;
        if let Some(prot) = prot_state.protection() {
            for branch in &prot.branches {
                check_live(request)?;
                if !ref_visible(&branch.name) {
                    continue;
                }
                let branch_label = String::from_utf8_lossy(branch.name.as_bytes()).into_owned();
                let rule_node =
                    acc.ensure_node("protection_rule", &format!("branch:{branch_label}"))?;

                // Path-specific review rules matching changed paths carry highest signal (weight 10).
                for path_rule in &branch.path_reviews {
                    let rule_path = String::from_utf8_lossy(&path_rule.path).into_owned();
                    let matching_paths: Vec<&String> = seed_changed_paths
                        .iter()
                        .filter(|p| path_rule.matches(p.as_bytes()))
                        .collect();
                    if matching_paths.is_empty() && !seed_changed_paths.is_empty() {
                        continue;
                    }
                    protection_rules_matched += 1;
                    let prule_node =
                        acc.ensure_node("path_rule", &format!("path_rule:{rule_path}"))?;
                    for &reviewer in &path_rule.reviewers {
                        if deprovisioned_principals.contains(&reviewer) {
                            continue;
                        }
                        let key = format!("principal:{reviewer}");
                        let cand_node = acc.ensure_node("principal", &key)?;
                        acc.add_edge(cand_node, prule_node, 10, "path_review_owner")?;
                        for p in &matching_paths {
                            if let Some(&pn) = path_nodes.get(p.as_str()) {
                                acc.add_edge(cand_node, pn, 10, "owns_path_rule")?;
                            }
                        }
                        let entry = candidates.entry(key).or_insert(CandidateSignal {
                            principal: Some(reviewer),
                            weight: 0,
                            reasons: BTreeSet::new(),
                        });
                        entry.weight = entry.weight.saturating_add(10);
                        entry
                            .reasons
                            .insert(format!("path_review_rule:{rule_path}"));
                    }
                }

                // Branch-level eligible reviewers (weight 5).
                for &reviewer in &branch.reviewers {
                    if deprovisioned_principals.contains(&reviewer) {
                        continue;
                    }
                    protection_rules_matched += 1;
                    let key = format!("principal:{reviewer}");
                    let cand_node = acc.ensure_node("principal", &key)?;
                    acc.add_edge(cand_node, rule_node, 5, "branch_eligible_reviewer")?;
                    let entry = candidates.entry(key).or_insert(CandidateSignal {
                        principal: Some(reviewer),
                        weight: 0,
                        reasons: BTreeSet::new(),
                    });
                    entry.weight = entry.weight.saturating_add(5);
                    entry
                        .reasons
                        .insert(format!("branch_reviewer:{branch_label}"));
                }
            }
        }

        // 4. Canonical visible PRs & PR reviews (weight 4 per review, weight 2 per PR opener).
        let mut reviews_inspected = 0_usize;
        for (pr_num, opener, reviewers) in pr_reviews {
            check_live(request)?;
            let pr_node = acc.ensure_node("pull_request", &format!("pr:{pr_num}"))?;
            if let Some(actor) = opener
                && !deprovisioned_principals.contains(&actor)
            {
                let key = format!("principal:{actor}");
                let cand_node = acc.ensure_node("principal", &key)?;
                acc.add_edge(cand_node, pr_node, 2, "authored_pr")?;
                let entry = candidates.entry(key).or_insert(CandidateSignal {
                    principal: Some(actor),
                    weight: 0,
                    reasons: BTreeSet::new(),
                });
                entry.weight = entry.weight.saturating_add(2);
                entry.reasons.insert(format!("authored_pr:{pr_num}"));
            }
            for reviewer in reviewers {
                check_live(request)?;
                reviews_inspected += 1;
                if deprovisioned_principals.contains(&reviewer) {
                    continue;
                }
                let key = format!("principal:{reviewer}");
                let cand_node = acc.ensure_node("principal", &key)?;
                acc.add_edge(cand_node, pr_node, 4, "reviewed_pr")?;
                let entry = candidates.entry(key).or_insert(CandidateSignal {
                    principal: Some(reviewer),
                    weight: 0,
                    reasons: BTreeSet::new(),
                });
                entry.weight = entry.weight.saturating_add(4);
                entry.reasons.insert(format!("reviewed_pr:{pr_num}"));
            }
        }

        // 5. Historical visible commit authorship touching `seed_changed_paths` (weight 3 per commit touch).
        let seed_set: BTreeSet<&str> = seed_changed_paths.iter().map(String::as_str).collect();
        let mut commit_queue: VecDeque<GitOid> = visible_commits.into_iter().collect();
        let mut seen_commits: BTreeSet<GitOid> = commit_queue.iter().copied().collect();
        let mut commits_scanned = 0_usize;

        while let Some(commit_oid) = commit_queue.pop_front() {
            check_live(request)?;
            if commits_scanned >= MAX_RISK_WINDOW_COMMITS {
                break;
            }
            let Ok(verified) = self.read_git_object(commit_oid) else {
                continue;
            };
            let Ok(ObjectType::Commit) = to_object_type(verified.envelope().object_kind()) else {
                continue;
            };
            let Ok(commit) = parse_commit(
                verified.payload(),
                AcceptanceProfile::GitCompatibleImport,
                &parse_limits,
            ) else {
                continue;
            };
            commits_scanned += 1;
            let mut parents = Vec::new();
            for p_hex in commit.parent_references() {
                if let Some(p_oid) = parse_oid_hex(self.object_format, p_hex)
                    && closure_objects.contains(&p_oid)
                {
                    parents.push(p_oid);
                    if seen_commits.len() < MAX_RISK_WINDOW_COMMITS * 4
                        && seen_commits.insert(p_oid)
                    {
                        commit_queue.push_back(p_oid);
                    }
                }
            }
            let cur_files = commit
                .tree_reference()
                .and_then(|hex| parse_oid_hex(self.object_format, hex))
                .map(|tree| self.collect_tree_paths(request, tree, closure_objects, &parse_limits))
                .transpose()?
                .unwrap_or_default();
            let parent_files = if let Some(&first_parent) = parents.first() {
                self.read_commit_tree_paths(request, first_parent, closure_objects, &parse_limits)?
            } else {
                BTreeMap::new()
            };
            let mut touched: Vec<String> = Vec::new();
            for (path, oid) in &cur_files {
                if parent_files.get(path) != Some(oid)
                    && (seed_set.is_empty() || seed_set.contains(path.as_str()))
                {
                    touched.push(path.clone());
                }
            }
            if touched.is_empty() {
                continue;
            }
            let Some(author_email) = extract_commit_author_email(&commit) else {
                continue;
            };
            let resolved_principal = email_to_principal
                .get(&author_email.to_ascii_lowercase())
                .copied();
            if let Some(p) = resolved_principal
                && deprovisioned_principals.contains(&p)
            {
                continue;
            }
            let (kind, key) = match resolved_principal {
                Some(p) => ("principal", format!("principal:{p}")),
                None => ("author", format!("author:{author_email}")),
            };
            let cand_node = acc.ensure_node(kind, &key)?;
            for path in &touched {
                let pnode = if let Some(&existing) = path_nodes.get(path) {
                    existing
                } else {
                    let created = acc.ensure_node("path", path)?;
                    path_nodes.insert(path.clone(), created);
                    created
                };
                acc.add_edge(cand_node, pnode, 3, "authored_path")?;
            }
            let entry = candidates.entry(key).or_insert(CandidateSignal {
                principal: resolved_principal,
                weight: 0,
                reasons: BTreeSet::new(),
            });
            entry.weight = entry.weight.saturating_add((touched.len() as u64) * 3);
            for path in touched.into_iter().take(4) {
                entry.reasons.insert(format!("authored_path:{path}"));
            }
        }

        let seed_sig = format!(
            "rules={protection_rules_matched}:reviews={reviews_inspected}:commits={commits_scanned}:candidates={}",
            candidates.len()
        );
        let (snapshot, nodes, edges) = acc.freeze(
            GraphViewKind::ReviewOwnership,
            stamp_rcr_id,
            forge_root,
            seed_sig.as_bytes(),
        )?;
        let graph_query = snapshot.query(
            GraphViewKind::ReviewOwnership.view_policy(),
            resource_receipt_root,
            DEFAULT_OPERATION_LIMIT,
        );

        let mut witnesses = Vec::new();
        let labels: BTreeMap<GraphNodeId, String> =
            nodes.iter().map(|n| (n.id, n.label.clone())).collect();
        let label_to_node: BTreeMap<String, GraphNodeId> =
            nodes.iter().map(|n| (n.label.clone(), n.id)).collect();

        let mut hub_bonus: BTreeMap<GraphNodeId, u64> = BTreeMap::new();
        if !nodes.is_empty() {
            let hits = snapshot
                .hits(&graph_query, HitsConfig::new(8))
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&hits.witness));
            for &(nid, hub_score) in &hits.value.hubs.ranks {
                hub_bonus.insert(nid, hub_score >> 20);
            }

            let pr = snapshot
                .page_rank(&graph_query, PageRankConfig::new(12, 850_000))
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&pr.witness));
        }
        let betweenness = if nodes.len() <= 512 {
            let bc = snapshot
                .betweenness_centrality(&graph_query)
                .map_err(GraphViewRefusal::Graph)?;
            witnesses.push(GraphWitnessSummary::from_witness(&bc.witness));
            format_rational_entries(&bc.value.scores, &labels)
                .into_iter()
                .take(16)
                .collect()
        } else {
            Vec::new()
        };

        let mut reviewer_candidates: Vec<GraphReviewerCandidate> = candidates
            .into_iter()
            .filter_map(|(candidate_id, sig)| {
                let &node = label_to_node.get(&candidate_id)?;
                let bonus = hub_bonus.get(&node).copied().unwrap_or(0);
                // Exact integer composite score (zero floats): canonical signal weight * 1024 + HITS hub contribution.
                let score = sig.weight.saturating_mul(1024).saturating_add(bonus);
                Some(GraphReviewerCandidate {
                    node,
                    candidate_id,
                    principal: sig.principal.map(|p| p.to_string()),
                    score,
                    reasons: sig.reasons.into_iter().collect(),
                })
            })
            .collect();
        reviewer_candidates.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.candidate_id.cmp(&b.candidate_id))
        });
        reviewer_candidates.truncate(16);

        let deterministic_fallback = reviewer_candidates.is_empty();
        let regime = if deterministic_fallback {
            "deterministic_fallback_no_review_support"
        } else {
            "deterministic_review_ownership_v1"
        };

        Ok((
            snapshot,
            nodes,
            edges,
            GraphViewAnalysis::ReviewOwnership {
                seed_changed_paths,
                protection_rules_matched,
                reviews_inspected,
                commits_scanned,
                regime,
                deterministic_fallback,
                reviewer_candidates,
                betweenness,
            },
            witnesses,
        ))
    }

    async fn load_review_identity_directory_in(
        &self,
        request: &NodeRequestContext,
        basis: &PublicationBasis,
        candidate_principals: &BTreeSet<PrincipalId>,
    ) -> Result<(BTreeMap<String, PrincipalId>, BTreeSet<PrincipalId>), GraphViewRefusal> {
        if let Some(id_cfg) = self.service_config.identity_authority() {
            if id_cfg.tenant_id != self.tenant_id {
                return Err(GraphViewRefusal::AuthorityUnavailable(
                    "identity authority tenant mismatch".to_owned(),
                ));
            }
            let id_node_cfg = id_cfg.to_node_config();
            let id_db_path = crate::authority_database_path(&id_cfg.storage_root)
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
            let id_head_key = crate::head_key(id_cfg.repository_id)
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
            let mut id_store = FsqliteAuthorityStore::open(
                request.authority(),
                id_db_path,
                id_node_cfg.store_instance,
                id_node_cfg.authority_limits,
            )
            .await
            .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
            let outcome = async {
                let HeadRead::Present(receipt) =
                    AsyncAuthorityStore::read_head(&id_store, request.authority(), &id_head_key)
                        .await
                        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?
                else {
                    return Err(GraphViewRefusal::AuthorityUnavailable(
                        "identity authority head absent".to_owned(),
                    ));
                };
                let current = AsyncAuthorityStore::authenticate_head_receipt(
                    &id_store,
                    request.authority(),
                    &receipt,
                )
                .await
                .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
                let body = current
                    .body()
                    .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
                let head_id = authority_head_identity(&body)
                    .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
                let id_basis = PublicationBasis::new(head_id, body);
                read_review_identity_directory_on_store(
                    &id_store,
                    request,
                    &id_basis,
                    candidate_principals,
                )
                .await
            }
            .await;
            let _ = id_store.close(request.authority()).await;
            outcome
        } else {
            read_review_identity_directory_on_store(
                &self.authority,
                request,
                basis,
                candidate_principals,
            )
            .await
        }
    }

    fn derive_latest_visible_changed_paths(
        &self,
        request: &NodeRequestContext,
        visible_commits: &[GitOid],
        closure_objects: &BTreeSet<GitOid>,
        parse_limits: &ParseLimits,
    ) -> Result<Vec<String>, GraphViewRefusal> {
        let Some(&tip) = visible_commits.first() else {
            return Ok(Vec::new());
        };
        let Ok(verified) = self.read_git_object(tip) else {
            return Ok(Vec::new());
        };
        let Ok(ObjectType::Commit) = to_object_type(verified.envelope().object_kind()) else {
            return Ok(Vec::new());
        };
        let Ok(commit) = parse_commit(
            verified.payload(),
            AcceptanceProfile::GitCompatibleImport,
            parse_limits,
        ) else {
            return Ok(Vec::new());
        };
        let cur_files = commit
            .tree_reference()
            .and_then(|hex| parse_oid_hex(self.object_format, hex))
            .map(|tree| self.collect_tree_paths(request, tree, closure_objects, parse_limits))
            .transpose()?
            .unwrap_or_default();
        let parent_files = if let Some(first_parent_hex) = commit.parent_references().next()
            && let Some(first_parent) = parse_oid_hex(self.object_format, first_parent_hex)
            && closure_objects.contains(&first_parent)
        {
            self.read_commit_tree_paths(request, first_parent, closure_objects, parse_limits)?
        } else {
            BTreeMap::new()
        };
        let mut changed = Vec::new();
        for (path, oid) in &cur_files {
            if parent_files.get(path) != Some(oid) {
                changed.push(path.clone());
            }
        }
        for path in parent_files.keys() {
            if !cur_files.contains_key(path) {
                changed.push(path.clone());
            }
        }
        changed.sort();
        changed.dedup();
        changed.truncate(MAX_CHANGED_PATHS_INPUT);
        Ok(changed)
    }
}

async fn read_review_identity_directory_on_store(
    store: &FsqliteAuthorityStore,
    request: &NodeRequestContext,
    basis: &PublicationBasis,
    candidate_principals: &BTreeSet<PrincipalId>,
) -> Result<(BTreeMap<String, PrincipalId>, BTreeSet<PrincipalId>), GraphViewRefusal> {
    let cancelled = || check_live(request).is_err();
    let all_accounts = accounts::read_all_at(store, request.authority(), basis, &cancelled)
        .await
        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?;
    let mut email_to_principal: BTreeMap<String, PrincipalId> = BTreeMap::new();
    let mut check_principals: BTreeSet<PrincipalId> = candidate_principals.clone();
    for acct in &all_accounts {
        check_principals.insert(acct.principal);
        if acct.lifecycle.is_deleted() {
            continue;
        }
        match &acct.identity {
            AccountIdentityKey::VerifiedEmail { email } => {
                email_to_principal.insert(email.to_ascii_lowercase(), acct.principal);
            }
            AccountIdentityKey::OperatorHandle { handle } => {
                email_to_principal.insert(handle.to_ascii_lowercase(), acct.principal);
            }
            AccountIdentityKey::ExternalNumericId { login, .. } => {
                email_to_principal.insert(login.to_ascii_lowercase(), acct.principal);
            }
        }
    }
    let mut deprovisioned: BTreeSet<PrincipalId> = BTreeSet::new();
    for principal in check_principals {
        check_live(request)?;
        let is_dep = principal_lifecycle::read_snapshot_at(
            store,
            request.authority(),
            basis,
            principal,
            &cancelled,
        )
        .await
        .map_err(|err| GraphViewRefusal::AuthorityUnavailable(err.to_string()))?
        .is_some_and(|snap| snap.status == PrincipalLifecycleStatus::Deprovisioned);
        if is_dep {
            deprovisioned.insert(principal);
        }
    }
    Ok((email_to_principal, deprovisioned))
}

fn rust_module_stem(path: &str) -> Option<String> {
    let stripped = path.strip_suffix(".rs")?;
    let base = stripped.rsplit('/').next()?;
    if base == "mod" || base == "lib" || base == "main" {
        let parent = stripped.rsplit_once('/')?.0;
        let dir_name = parent.rsplit('/').next()?;
        if dir_name.is_empty() || dir_name == "src" {
            return None;
        }
        return Some(dir_name.replace('-', "_"));
    }
    Some(base.to_owned())
}

/// Extract deterministic Rust identifier tokens appearing in `mod`, `use`, and
/// type/call references (excluding comments and string literals at line level).
fn extract_mod_and_use_idents(source: &str) -> BTreeSet<String> {
    let mut idents = BTreeSet::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.is_empty() {
            continue;
        }
        let code = trimmed.split("//").next().unwrap_or(trimmed);
        let mut current = String::new();
        for ch in code.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                current.push(ch);
            } else {
                if current.len() >= 3 && !is_rust_keyword(&current) {
                    idents.insert(current.clone());
                }
                current.clear();
            }
        }
        if current.len() >= 3 && !is_rust_keyword(&current) {
            idents.insert(current);
        }
    }
    idents
}

fn is_rust_keyword(word: &str) -> bool {
    matches!(
        word,
        "pub"
            | "use"
            | "mod"
            | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "for"
            | "let"
            | "mut"
            | "const"
            | "static"
            | "type"
            | "where"
            | "return"
            | "match"
            | "else"
            | "while"
            | "loop"
            | "break"
            | "continue"
            | "async"
            | "await"
            | "move"
            | "self"
            | "Self"
            | "super"
            | "crate"
            | "true"
            | "false"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
            | "Result"
            | "Option"
            | "Vec"
            | "String"
            | "str"
            | "usize"
            | "u64"
            | "u32"
            | "u16"
            | "i64"
            | "i32"
            | "bool"
            | "std"
            | "core"
            | "alloc"
            | "BTreeMap"
            | "BTreeSet"
    )
}

fn extract_commit_author_email(commit: &fgit_git_object::Commit) -> Option<String> {
    let raw = commit
        .headers()
        .iter()
        .find(|h| h.name == b"author")?
        .value
        .as_slice();
    let text = std::str::from_utf8(raw).ok()?;
    let lt = text.find('<')?;
    let gt = text[lt + 1..].find('>')?;
    let email = text[lt + 1..lt + 1 + gt].trim();
    if email.is_empty() {
        None
    } else {
        Some(email.to_owned())
    }
}
