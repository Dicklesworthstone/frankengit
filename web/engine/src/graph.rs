//! Commit-graph intelligence over this repository's real history: generation
//! numbers and merge bases by `fgit-diff`'s ancestry index, and witnessed,
//! deterministic graph algorithms by `fgit-graph`.

use std::collections::BTreeMap;

use fgit_crypto::{IdentityDomain, internal_algorithm_id, internal_digest_value, internal_object_id};
use fgit_diff::{
    AncestryQueryScratch, CommitAncestryIndex, CommitGraph, MergeBaseLimits, MergeBaseResult,
    ParentSet,
};
use fgit_graph::{
    BuilderProfileId, GraphBuilder, GraphDecisionWitness, GraphEdge, GraphGenerationBody,
    GraphLimits, GraphNodeId, GraphSourceStamp, GraphViewId, GraphViewPolicy,
    GraphAuthorityClass,
};
use fgit_types::{CodecVersion, Digest, RepositoryCommitId, SchemaFamily, SchemaId};

use crate::json::{Json, Out};
use crate::variant;

pub fn op(name: &str, req: &Json, out: &mut Out) -> Result<(), String> {
    match name {
        "history" => history(req, out),
        _ => Err(format!("unknown op `graph.{name}`")),
    }
}

/// Commits by position in the request; parents are positions too.
struct History(BTreeMap<u64, Vec<u64>>);

impl CommitGraph for History {
    type CommitId = u64;
    type Error = String;
    fn parents_of(&self, commit: &u64) -> Result<ParentSet<u64>, String> {
        self.0
            .get(commit)
            .map(|p| ParentSet::Complete(p.clone()))
            .ok_or_else(|| format!("commit {commit} is not in the history"))
    }
}

fn digest(label: &[u8]) -> Digest {
    let bytes = internal_digest_value(
        IdentityDomain::MerkleLeaf,
        SchemaId::new(SchemaFamily::from_static("frankengit-site-graph"), 1, 0),
        label,
    );
    Digest::new(internal_algorithm_id(IdentityDomain::MerkleLeaf), bytes)
}

fn witness(w: &GraphDecisionWitness, out: &mut Out) {
    out.s("algorithm", &variant(&w.algorithm))
        .s("complexity", &variant(&w.dominant_term))
        .n("vertices", w.vertices as i64)
        .n("edges", w.edges as i64)
        .n("operations", w.observed_operations as i64)
        .s("tie_break", w.tie_break_policy)
        .s("decision_path_root", &w.decision_path_root.to_string())
        .s("result_root", &w.result_root.to_string());
}

fn history(req: &Json, out: &mut Out) -> Result<(), String> {
    // Each commit: [parent positions...]; position 0 is the newest.
    let mut parents = BTreeMap::new();
    let mut edges = Vec::new();
    let mut nodes = Vec::new();
    let mut identity = Vec::new();
    for (i, c) in req.arr("parents").iter().enumerate() {
        let i = i as u64;
        let list = match c {
            Json::Arr(items) => items
                .iter()
                .map(|p| p.as_i128().map(|v| v as u64).ok_or("parent is not a number"))
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err("each commit is a list of parent positions".into()),
        };
        for p in &list {
            edges.push(GraphEdge::new(GraphNodeId::new(i), GraphNodeId::new(*p), 1));
            identity.extend_from_slice(&i.to_le_bytes());
            identity.extend_from_slice(&p.to_le_bytes());
        }
        nodes.push(GraphNodeId::new(i));
        parents.insert(i, list);
    }
    let count = nodes.len() as u64;
    let graph = History(parents);
    out.n("commits", count as i64).n("edges", edges.len() as i64);

    // Generation numbers: roots are 1, every other commit is one more than its deepest parent.
    let index = CommitAncestryIndex::build(&graph, 0..count, MergeBaseLimits::default())
        .map_err(|e| format!("{e:?}"))?;
    out.n("max_generation", index.max_generation() as i64);
    out.arr_at("generations");
    for i in 0..count {
        out.item_n(index.generation(&i).unwrap_or(0) as i64);
    }
    out.end_arr();
    if let (Some(l), Some(r)) = (req.int("left"), req.int("right")) {
        let mut scratch = AncestryQueryScratch::default();
        let bases = index.merge_bases_all(
            &(l as u64),
            &(r as u64),
            &mut scratch,
            MergeBaseLimits::default(),
            || Ok::<(), String>(()),
        );
        out.obj_at("merge_base");
        match bases {
            Ok(MergeBaseResult::Bases(b)) => {
                out.arr_at("bases");
                for x in b {
                    out.item_n(x as i64);
                }
                out.end_arr();
            }
            Ok(MergeBaseResult::NoCommonAncestor) => {
                out.s("none", "NoCommonAncestor");
            }
            Err(e) => {
                out.s("refusal", &variant(&e));
            }
        }
        let work = scratch.work();
        out.n("visited", work.visited_commits as i64)
            .n("edges", work.examined_edges as i64)
            .end_obj();
    }

    // The same history as an immutable graph generation, queried with witnessed algorithms.
    let rcr = internal_object_id(
        IdentityDomain::RepositoryCommitRecord,
        SchemaId::new(SchemaFamily::from_static("repository-commit-record"), 1, 0),
        CodecVersion::new(1, 0),
        b"frankengit-site-history",
    );
    let body = GraphGenerationBody::new(
        GraphViewId::try_new(b"commit-ancestry").map_err(|e| format!("{e:?}"))?,
        SchemaId::new(SchemaFamily::from_static("frankengit-site-graph"), 1, 0),
        GraphAuthorityClass::DeterministicDerived,
        GraphSourceStamp {
            source_rcr_id: RepositoryCommitId::from_internal_object_id(rcr)
                .map_err(|e| format!("{e:?}"))?,
            source_forge_position_root: digest(b"forge-position"),
            builder_profile: BuilderProfileId::try_new(b"frankengit-site")
                .map_err(|e| format!("{e:?}"))?,
            parser_model_root: digest(b"parser-model"),
        },
        digest(&identity),
        digest(&identity),
        digest(b"index"),
        digest(b"evidence"),
        None,
    );
    let limits = GraphLimits {
        nodes: (count as u32).max(1).saturating_add(16),
        edges: (edges.len() as u32).max(1).saturating_add(16),
    };
    let snapshot = GraphBuilder::new(body, limits)
        .build(true, &nodes, &edges)
        .map_err(|e| format!("{e:?}"))?;
    let query = snapshot.query(GraphViewPolicy::exact_all(), digest(b"receipt"), 50_000_000);
    let topo = snapshot.topological_order(&query).map_err(|e| format!("{e:?}"))?;
    out.obj_at("topological");
    witness(&topo.witness, out);
    out.arr_at("first");
    for n in topo.value.nodes.iter().take(12) {
        out.item_n(n.get() as i64);
    }
    out.end_arr().end_obj();
    let longest = snapshot.critical_path(&query).map_err(|e| format!("{e:?}"))?;
    out.obj_at("longest");
    witness(&longest.witness, out);
    out.n("length", longest.value.duration as i64);
    out.arr_at("path");
    for n in &longest.value.path {
        out.item_n(n.get() as i64);
    }
    out.end_arr().end_obj();
    let reach = snapshot
        .reachability(&query, GraphNodeId::new(req.int("left").unwrap_or(0) as u64))
        .map_err(|e| format!("{e:?}"))?;
    out.obj_at("reachable");
    witness(&reach.witness, out);
    out.n("count", reach.value.nodes.len() as i64).end_obj();
    Ok(())
}
