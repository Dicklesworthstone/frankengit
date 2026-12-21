#![forbid(unsafe_code)]
//! End-to-end node-level tests for live progressive refinement wiring,
//! authorization non-interference, fallback controls, fail-closed adversarial
//! refusals, and Asupersync cancellation drain (`frankengit-6f16`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_graph::GraphNodeId;
use fgit_graph::refinement::{
    AllowAllAuthorizer, CancellationPoint, CandidateAuthorizer, CelfFallbackReason,
    CelfSelectionMode, RefinementTerminal, SemanticFallbackReason, TenantAuthorizationScope,
    TenantScopedRefinementCache,
};
use fgit_node::source_retrieval::authorization::SourceReadContext;
use fgit_node::source_retrieval::context::ContextLimits;
use fgit_node::source_retrieval::context::refinement::{
    LiveRefinementOptions, RefineMode, render_live_refinement_json,
};
use fgit_node::source_retrieval::{Checkpoints, InitialLimits, InitialQuery, RetrievalError};
use fgit_node::{NodeConfig, NodeWorkspaceRefusal, OneNode, source_retrieval_json};
use fgit_types::{GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-search-refinement-{tag}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("create scratch dir");
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_loose_object(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk fits u16");
        encoded.push(u8::from(ordinal + 1 == count));
        encoded.extend(length.to_le_bytes());
        encoded.extend((!length).to_le_bytes());
        encoded.extend(chunk);
    }
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let text = id.to_string();
    std::fs::create_dir_all(root.join("objects").join(&text[..2])).expect("mkdir objects");
    std::fs::write(
        root.join("objects").join(&text[..2]).join(&text[2..]),
        encoded,
    )
    .expect("write loose object");
    id
}

fn build_tree(
    root: &Path,
    format: GitHashAlgorithm,
    mut entries: Vec<(&[u8], &[u8], GitOid)>,
) -> GitOid {
    entries.sort_by(|a, b| a.1.cmp(b.1));
    let mut body = Vec::new();
    for (mode, name, oid) in entries {
        body.extend_from_slice(mode);
        body.push(b' ');
        body.extend_from_slice(name);
        body.push(0);
        body.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(root, format, GitObjectKind::Tree, "tree", &body)
}

fn seed_indexed_node(
    scratch: &Scratch,
    format: GitHashAlgorithm,
    include_private: bool,
) -> (OneNode, RefName) {
    let config = NodeConfig::new(
        scratch.0.join("node"),
        TenantId::from_bytes([0x61; 16]),
        RepositoryId::from_bytes([0x62; 16]),
    )
    .with_object_format(format)
    .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config).expect("init node");
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("authenticate head");
    node.bring_into_service(selected.receipt().generation())
        .expect("serve node");

    let git = scratch.0.join("git-src");
    std::fs::create_dir_all(git.join("refs/heads")).expect("mkdir refs");
    std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    std::fs::write(
        git.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .expect("write config");

    let consensus_blob = write_loose_object(
        &git,
        format,
        GitObjectKind::Blob,
        "blob",
        b"// authority commit\npub fn consensus_head_commit() -> u64 { authority_head_check() }\n",
    );
    let witness_blob = write_loose_object(
        &git,
        format,
        GitObjectKind::Blob,
        "blob",
        b"// authority witness\npub fn authority_head_check() -> u64 { 1 }\n",
    );
    let unrelated_blob = write_loose_object(
        &git,
        format,
        GitObjectKind::Blob,
        "blob",
        b"pub fn banner_note() { let _ = \"authority\"; }\n",
    );

    let pub_tree = build_tree(
        &git,
        format,
        vec![
            (b"100644", b"consensus_head.rs", consensus_blob),
            (b"100644", b"witness_authority.rs", witness_blob),
            (b"100644", b"banner.rs", unrelated_blob),
        ],
    );

    let mut root_entries: Vec<(&[u8], &[u8], GitOid)> = vec![(b"40000", b"public", pub_tree)];
    if include_private {
        let secret_blob = write_loose_object(
            &git,
            format,
            GitObjectKind::Blob,
            "blob",
            b"// authority private\npub fn private_secret_authority_head_master() -> u64 { 999 }\n",
        );
        let priv_tree = build_tree(
            &git,
            format,
            vec![(b"100644", b"secret_authority.rs", secret_blob)],
        );
        root_entries.push((b"40000", b"private", priv_tree));
    }
    let root_tree = build_tree(&git, format, root_entries);
    let commit_body = format!(
        "tree {root_tree}\nauthor Search <search@example.test> 1700000000 +0000\ncommitter Search <search@example.test> 1700000000 +0000\n\nseed search refinement corpus\n"
    );
    let commit = write_loose_object(
        &git,
        format,
        GitObjectKind::Commit,
        "commit",
        commit_body.as_bytes(),
    );
    std::fs::write(git.join("refs/heads/main"), format!("{commit}\n")).expect("write main");

    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            &git,
            PrincipalId::from_bytes([0x11; 16]),
            b"seed-refinement-import",
        ))
        .expect("import git repo");
    assert!(!imported.commands.is_empty());

    let reference = RefName::try_new(b"refs/heads/main").expect("ref name");
    let _ = node
        .runtime()
        .block_on(node.build_source_index_local_in(
            &node.outbox_delivery_context(),
            &reference,
            None,
            Some(commit),
            None,
            Default::default(),
        ))
        .expect("build lexical index");
    let _ = node
        .runtime()
        .block_on(node.build_source_symbol_index_local_in(
            &node.outbox_delivery_context(),
            &reference,
            None,
            Some(commit),
            None,
            Default::default(),
        ))
        .expect("build symbol index");
    (node, reference)
}

struct DenyPrivatePrefix;
impl CandidateAuthorizer for DenyPrivatePrefix {
    fn authorizes_candidate(
        &self,
        _scope: &TenantAuthorizationScope,
        candidate_id: &[u8],
        _blob_id: GitOid,
    ) -> bool {
        !candidate_id.starts_with(b"private/")
    }

    fn authorizes_graph_node(&self, _scope: &TenantAuthorizationScope, _node: GraphNodeId) -> bool {
        true
    }
}

#[test]
fn live_refinement_wires_initial_context_fallback_and_refusals_across_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new(&format!("live-{}", format.as_str()));
        let (node, reference) = seed_indexed_node(&scratch, format, false);
        let read = SourceReadContext::trusted_local_cli(&node);
        let term_hex = "617574686f72697479"; // "authority"

        // 1. Legacy call without refine_mode preserves semantic_refinement:false untouched.
        let legacy = source_retrieval_json(
            &node,
            &read,
            vec![
                ("ref".into(), reference.to_string()),
                ("term_hex".into(), term_hex.into()),
            ],
            false,
            1024 * 1024,
        )
        .expect("legacy initial retrieval");
        assert!(legacy.contains("\"semantic_refinement\":false"));
        assert!(!legacy.contains("\"refinement\":"));

        // 2. Hybrid mode activates real OneNode::refine_source_initial_local_in -> semantic_refinement:true!
        let hybrid_initial = source_retrieval_json(
            &node,
            &read,
            vec![
                ("ref".into(), reference.to_string()),
                ("term_hex".into(), term_hex.into()),
                ("refine_mode".into(), "hybrid".into()),
                ("refine_budget_ms".into(), "50".into()),
            ],
            false,
            1024 * 1024,
        )
        .expect("hybrid initial retrieval");
        assert!(
            hybrid_initial.contains("\"semantic_refinement\":true"),
            "{hybrid_initial}"
        );
        assert!(hybrid_initial.contains("\"terminal_phase\":\"Refined\""));
        assert!(hybrid_initial.contains("\"advisory_only\":true"));
        assert!(hybrid_initial.contains("\"celf_packet\":{"));
        assert!(hybrid_initial.contains("\"submodularity_violations\":0"));

        // 3. Context-initial with refine_mode=hybrid emits semantic_refinement:true + CELF packet + rank changes.
        let hybrid_context = source_retrieval_json(
            &node,
            &read,
            vec![
                ("ref".into(), reference.to_string()),
                ("term_hex".into(), term_hex.into()),
                (
                    "context_selection".into(),
                    "context-weighted-rrf-q16-v1".into(),
                ),
                ("refine_mode".into(), "hybrid".into()),
                ("refine_budget_ms".into(), "50".into()),
                ("celf_token_budget".into(), "4096".into()),
            ],
            true,
            1024 * 1024,
        )
        .expect("hybrid context retrieval");
        assert!(hybrid_context.contains("\"semantic_refinement\":true"));
        assert!(hybrid_context.contains("\"rank_changes\":[{"));
        assert!(hybrid_context.contains("\"token_budget\":4096"));

        // The packet must control the native reads, including when nothing fits.
        for current in [false, true] {
            let packet = |tokens: &str| {
                let mut fields = vec![
                    ("ref".into(), reference.to_string()),
                    ("term_hex".into(), term_hex.into()),
                    ("context_selection".into(), "context-celf-v1".into()),
                    ("context_max_files".into(), "1".into()),
                    ("celf_token_budget".into(), tokens.into()),
                ];
                if current {
                    fields.push(("index_source".into(), "current-native-v1".into()));
                }
                source_retrieval_json(&node, &read, fields, true, 1024 * 1024)
                    .expect("packet-selected exact context")
            };
            let selected = packet("4096");
            assert!(
                selected
                    .contains("\"candidate_files\":3,\"returned_files\":1,\"omitted_files\":2,")
            );
            assert!(selected.contains("\"selection\":\"context-celf-v1\""));
            assert!(selected.contains("\"source_blobs_read\":1,"));
            assert!(!selected.contains("\"ranking\":"));
            let (_, paths) = selected.split_once("\"selected_paths_hex\":[\"").unwrap();
            let (path, _) = paths.split_once("\"]").unwrap();
            assert!(selected.contains(&format!("\"files\":[{{\"path_hex\":\"{path}\"")));
            let empty = packet("1");
            assert!(empty.contains("\"complete\":false,\"candidate_files\":"));
            assert!(empty.contains("\"selected_paths_hex\":[]"));
            assert!(empty.contains("\"files\":[]"));
            assert!(
                empty.contains(
                    "\"source_blobs_read\":0,\"source_bytes_read\":0,\"excerpt_bytes\":0,"
                )
            );
        }

        // 4. Budget = 0 falls back deterministically to lexical-only with explicit fallback_reason.
        let zero_budget = source_retrieval_json(
            &node,
            &read,
            vec![
                ("ref".into(), reference.to_string()),
                ("term_hex".into(), term_hex.into()),
                ("refine_mode".into(), "hybrid".into()),
                ("refine_budget_ms".into(), "0".into()),
            ],
            true,
            1024 * 1024,
        )
        .expect("zero budget fallback");
        assert!(zero_budget.contains("\"semantic_refinement\":false"));
        assert!(zero_budget.contains("\"fallback_reason\":\"disabled_by_policy\""));
        assert!(zero_budget.contains("\"mode\":\"deterministic_topk_fallback\""));

        // 5. Adversarial invalid/negative parameters fail closed.
        for (field, val, expected_code) in [
            ("refine_mode", "neural-cloud", "invalid_refine_mode"),
            ("refine_budget_ms", "-5", "invalid_refine_budget_ms"),
            ("refine_budget_ms", "999999", "invalid_refine_budget_ms"),
            ("celf_token_budget", "0", "invalid_celf_token_budget"),
        ] {
            let err = source_retrieval_json(
                &node,
                &read,
                vec![
                    ("ref".into(), reference.to_string()),
                    ("term_hex".into(), term_hex.into()),
                    (field.into(), val.into()),
                ],
                true,
                1024 * 1024,
            )
            .unwrap_err();
            assert_eq!(err, expected_code, "field={field} val={val}");
        }

        node.shutdown().expect("clean shutdown");
    }
}

#[test]
fn authorization_non_interference_and_cancellation_drain_on_real_node() {
    let scratch_clean = Scratch::new("auth-clean");
    let scratch_priv = Scratch::new("auth-priv");
    let (node_clean, ref_clean) = seed_indexed_node(&scratch_clean, GitHashAlgorithm::Sha1, false);
    let (node_priv, ref_priv) = seed_indexed_node(&scratch_priv, GitHashAlgorithm::Sha1, true);

    let run_for_principal_b = |node: &OneNode, reference: &RefName| {
        let req = node.request_context();
        let read = SourceReadContext::trusted_local_cli(node);
        let query = InitialQuery::new(&[b"authority".to_vec()], &[]).expect("query");
        let report = node
            .runtime()
            .block_on(node.search_source_initial_local_in(
                &req,
                &read,
                reference,
                None,
                None,
                &Checkpoints::default(),
                &query,
                InitialLimits::default(),
            ))
            .expect("initial report");
        let opts = LiveRefinementOptions {
            mode: RefineMode::Hybrid,
            refine_budget_ms: 50,
            celf_token_budget: Some(4096),
            min_celf_candidates: 2,
        };
        let res = node
            .execute_live_source_refinement_in(
                &read,
                &report,
                &[b"authority".to_vec()],
                ContextLimits::default(),
                opts,
                &DenyPrivatePrefix,
                None,
                &mut |_| false,
            )
            .expect("live refinement");
        (report, res)
    };

    let (report_clean, res_clean) = run_for_principal_b(&node_clean, &ref_clean);
    let (report_priv, res_priv) = run_for_principal_b(&node_priv, &ref_priv);

    // Underscores are word characters. Require a real standalone term in
    // the excluded file and check that its hit sorts before the public hits.
    let public = &report_clean.content().results.hits;
    let all = &report_priv.content().results.hits;
    assert_eq!(public.len(), 3);
    assert_eq!(all.len(), 4);
    assert_eq!(all[0].path, b"private/secret_authority.rs");
    assert_eq!(res_priv.celf_receipt.candidate_count, public.len());
    // The filtered ranking, scores and packet must be identical.
    assert!(res_clean.semantic_refinement);
    assert!(res_priv.semantic_refinement);
    let (frame_clean, frame_priv) = match (
        res_clean.execution.stream.terminal(),
        res_priv.execution.stream.terminal(),
    ) {
        (Some(RefinementTerminal::Refined(a)), Some(RefinementTerminal::Refined(b))) => (a, b),
        other => panic!("expected Refined frames, got {other:?}"),
    };
    assert_eq!(frame_clean.candidates, frame_priv.candidates);
    assert_eq!(frame_priv.candidates.len(), public.len());
    assert_eq!(res_clean.celf_receipt, res_priv.celf_receipt);
    assert!(
        frame_priv
            .candidates
            .iter()
            .all(|c| !c.candidate_id.starts_with(b"private/"))
    );
    assert_eq!(
        res_clean.celf_receipt.selected_ids,
        res_priv.celf_receipt.selected_ids
    );
    assert_eq!(
        res_clean.celf_receipt.achieved_ppm,
        res_priv.celf_receipt.achieved_ppm
    );
    assert_eq!(
        res_clean.celf_receipt.certificate_digest,
        res_priv.celf_receipt.certificate_digest
    );

    // Mid-query cancellation drains cleanly and refuses without leaking handles!
    let read_priv = SourceReadContext::trusted_local_cli(&node_priv);
    let cancelled = node_priv.execute_live_source_refinement_in(
        &read_priv,
        &report_priv,
        &[b"authority".to_vec()],
        ContextLimits::default(),
        LiveRefinementOptions::default(),
        &AllowAllAuthorizer,
        None,
        &mut |point| point == CancellationPoint::DuringAuthorize,
    );
    assert!(
        matches!(cancelled, Err(RetrievalError::Source(_))),
        "expected clean cancellation error, got {cancelled:?}"
    );

    // Once Initial exists, cancellation must still stop context selection.
    let mut cache = TenantScopedRefinementCache::new(8, 64 * 1024);
    let refine = |cache: &mut TenantScopedRefinementCache,
                  mut stop: &mut dyn FnMut(CancellationPoint) -> bool| {
        node_priv.execute_live_source_refinement_in(
            &read_priv,
            &report_priv,
            &[b"authority".to_vec()],
            ContextLimits::default(),
            LiveRefinementOptions {
                mode: RefineMode::Hybrid,
                refine_budget_ms: 50,
                celf_token_budget: Some(4096),
                min_celf_candidates: 2,
            },
            &DenyPrivatePrefix,
            Some(cache),
            &mut stop,
        )
    };
    for point in [
        CancellationPoint::DuringMerge,
        CancellationPoint::BeforeFinalize,
    ] {
        assert!(matches!(
            refine(&mut cache, &mut |p| p == point),
            Err(RetrievalError::Source(
                NodeWorkspaceRefusal::Cancelled { .. }
            ))
        ));
        assert_eq!(cache.stats().entries, 0);
    }
    let fresh = refine(&mut cache, &mut |_| false).expect("retry after cold cancellation");
    let before = cache.stats();
    assert_eq!(before.entries, 1);
    assert!(matches!(
        refine(&mut cache, &mut |p| p == CancellationPoint::BeforeFinalize),
        Err(RetrievalError::Source(
            NodeWorkspaceRefusal::Cancelled { .. }
        ))
    ));
    assert_eq!(cache.stats(), before);
    // Let the graph result through, then interrupt the packet work itself.
    // A one-shot stop must propagate even when the next poll would succeed.
    let mut finalizations = 0;
    let stopped = refine(&mut cache, &mut |point| {
        if point != CancellationPoint::BeforeFinalize {
            return false;
        }
        finalizations += 1;
        finalizations == 3
    });
    assert!(matches!(
        stopped,
        Err(RetrievalError::Source(
            NodeWorkspaceRefusal::Cancelled { .. }
        ))
    ));
    assert_eq!(finalizations, 3);
    assert_eq!(cache.stats().hits, before.hits + 1);
    let retry = refine(&mut cache, &mut |_| false).expect("retry after warm cancellation");
    assert!(matches!(
        retry.execution.stream.terminal(),
        Some(RefinementTerminal::Refined(frame))
            if frame.receipt.served_from_cache && frame.candidates == frame_priv.candidates
    ));
    assert_eq!(retry.celf_receipt, fresh.celf_receipt);

    // Budget=0 direct call selects deterministic fallback with SemanticFallbackReason::DisabledByPolicy.
    let fb = node_clean
        .execute_live_source_refinement_in(
            &SourceReadContext::trusted_local_cli(&node_clean),
            &node_clean
                .runtime()
                .block_on(node_clean.search_source_initial_local_in(
                    &node_clean.request_context(),
                    &SourceReadContext::trusted_local_cli(&node_clean),
                    &ref_clean,
                    None,
                    None,
                    &Checkpoints::default(),
                    &InitialQuery::new(&[b"authority".to_vec()], &[]).unwrap(),
                    InitialLimits::default(),
                ))
                .unwrap(),
            &[b"authority".to_vec()],
            ContextLimits::default(),
            LiveRefinementOptions {
                mode: RefineMode::Hybrid,
                refine_budget_ms: 0,
                celf_token_budget: None,
                min_celf_candidates: 2,
            },
            &AllowAllAuthorizer,
            None,
            &mut |_| false,
        )
        .expect("budget=0 fallback");
    assert!(!fb.semantic_refinement);
    assert!(matches!(
        fb.celf_receipt.mode,
        CelfSelectionMode::DeterministicTopKFallback {
            reason: CelfFallbackReason::ZeroTimeBudget
        }
    ));
    let fb_json = render_live_refinement_json(&fb);
    assert!(fb_json.contains("\"fallback_reason\":\"disabled_by_policy\""));
    if let Some(RefinementTerminal::RefinementFailed(f)) = fb.execution.stream.terminal() {
        assert!(matches!(
            f.reason,
            fgit_graph::refinement::RefinementFailureReason::SemanticUnavailable {
                reason: SemanticFallbackReason::DisabledByPolicy
            }
        ));
    }

    // Cross-node (unauthorized) SourceReadContext fails closed before disclosure!
    let wrong_read = SourceReadContext::trusted_local_cli(&node_priv);
    let cross_err = source_retrieval_json(
        &node_clean,
        &wrong_read,
        vec![
            ("ref".into(), ref_clean.to_string()),
            ("term_hex".into(), "617574686f72697479".into()),
            ("refine_mode".into(), "hybrid".into()),
        ],
        true,
        1024 * 1024,
    )
    .unwrap_err();
    assert_eq!(cross_err, "source_read_context_mismatch");

    node_clean.shutdown().expect("clean shutdown");
    node_priv.shutdown().expect("clean shutdown");
}
