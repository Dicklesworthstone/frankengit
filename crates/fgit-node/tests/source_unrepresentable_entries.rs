#![forbid(unsafe_code)]
//! End-to-end persisted-node verification for `frankengit-ltkt`:
//! read-only search (literal, batch, regex, symbol search), symbol index
//! build/refresh, and lexical index build/refresh (whole-tree and scoped)
//! skip single-component ASCII control-byte tree entry names (`< 0x20`) and
//! count them in `non_regular_entries` ONLY under fully granted scopes.
//!
//! Includes planted existence-oracle tests proving that a root-level or
//! traversal-ancestor control-byte entry is NEVER counted under partial grants,
//! root-only control-byte edge cases, and entry-budget accounting.

#[path = "source_http/support.rs"]
pub mod support;

use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitHashAlgorithm as CryptoAlg, GitObjectKind, Sha1, Sha256, git_object_id};
use fgit_forge::source_search::batch::SourceQueryBatch;
use fgit_forge::source_search::regex::{MAX_REGEX_STEPS, RegexQuery};
use fgit_forge::source_search::{
    SearchCase, SearchCompletion, SearchError, SearchLimits, SourceQuery,
};
use fgit_forge::source_symbols::{MAX_SYMBOL_WORK, SymbolMatchMode, SymbolQuery};
use fgit_graph::GenerationActivation;
use fgit_graph::lexical::scoped::LexicalScope;
use fgit_graph::lexical::{LexicalChannel, LexicalQuery};
use fgit_node::source_retrieval::current_index::RevalidatedIndexRequest;
use fgit_node::{LoopbackReceiveSession, NodeWorkspaceRefusal, OneNode};
use fgit_treefs::{TreeCapability, TreePath, WorkspaceId};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, GitOid, RefName};
use fgit_wire::visibility::RefVisibility;
use std::fs;
use std::path::Path;
use support::*;

fn reference() -> RefName {
    RefName::try_new(b"refs/heads/main").unwrap()
}

fn tree_path(bytes: &[u8]) -> TreePath {
    TreePath::parse_default(bytes).unwrap()
}

fn loose(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
    let length = u16::try_from(raw.len()).unwrap();
    let mut encoded = vec![0x78, 0x01, 0x01];
    encoded.extend(length.to_le_bytes());
    encoded.extend((!length).to_le_bytes());
    encoded.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let text = id.to_string();
    fs::create_dir_all(root.join("objects").join(&text[..2])).unwrap();
    fs::write(
        root.join("objects").join(&text[..2]).join(&text[2..]),
        encoded,
    )
    .unwrap();
    id
}

fn tree_bytes(entries: &mut [(&str, &[u8], GitOid)]) -> Vec<u8> {
    entries.sort_by(|a, b| {
        let ka = if a.0 == "40000" {
            [a.1, b"/"].concat()
        } else {
            a.1.to_vec()
        };
        let kb = if b.0 == "40000" {
            [b.1, b"/"].concat()
        } else {
            b.1.to_vec()
        };
        ka.cmp(&kb)
    });
    let mut out = Vec::new();
    for (mode, name, id) in entries.iter() {
        out.extend_from_slice(mode.as_bytes());
        out.push(b' ');
        out.extend_from_slice(name);
        out.push(0);
        out.extend_from_slice(id.as_bytes());
    }
    out
}

fn import_repo(
    root: &Scratch,
    format: GitHashAlgorithm,
    include_control: bool,
    only_root_control: bool,
) -> (OneNode, GitOid) {
    let (mut node, _) = OneNode::init(root.config(format)).unwrap();
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.bring_into_service(selected.receipt().generation())
        .unwrap();

    let git = root.0.join("git-source");
    fs::create_dir_all(git.join("refs/heads")).unwrap();
    fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        git.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .unwrap();

    let blob = |bytes: &[u8]| loose(&git, format, GitObjectKind::Blob, "blob", bytes);
    let tree = |entries: &mut [(&str, &[u8], GitOid)]| {
        loose(
            &git,
            format,
            GitObjectKind::Tree,
            "tree",
            &tree_bytes(entries),
        )
    };

    let root_tree = if only_root_control {
        let bad = blob(b"pub fn hidden_needle() {}\n");
        let mut entries = vec![("100644", b"e\x1b.rs".as_slice(), bad)];
        tree(&mut entries)
    } else {
        let docs_blob = blob(b"docs needle line\n");
        let src_blob = blob(b"pub fn needle() {}\n// src needle\n");
        let nested_blob = blob(b"pub fn nested_needle() {}\n");
        let bad_blob = blob(b"pub fn needle() {}\n// hidden control needle\n");

        let mut docs_entries = vec![("100644", b"readme.txt".as_slice(), docs_blob)];
        let docs_tree = tree(&mut docs_entries);

        let mut src_entries = vec![("100644", b"lib.rs".as_slice(), src_blob)];
        if include_control {
            src_entries.push(("100644", b"bad\x07.rs".as_slice(), bad_blob));
        }
        let src_tree = tree(&mut src_entries);

        let mut sub_entries = vec![("100644", b"ok.rs".as_slice(), nested_blob)];
        let sub_tree = tree(&mut sub_entries);

        let mut nested_entries = vec![("40000", b"sub".as_slice(), sub_tree)];
        if include_control {
            nested_entries.push(("100644", b"hide\x0b.rs".as_slice(), bad_blob));
        }
        let nested_tree = tree(&mut nested_entries);

        let mut root_entries = vec![
            ("40000", b"docs".as_slice(), docs_tree),
            ("40000", b"nested".as_slice(), nested_tree),
            ("40000", b"src".as_slice(), src_tree),
        ];
        if include_control {
            root_entries.push(("100644", b"e\x1b.rs".as_slice(), bad_blob));
        }
        tree(&mut root_entries)
    };

    let commit_body = format!(
        "tree {root_tree}\nauthor Test <test@example.invalid> 1 +0000\ncommitter Test <test@example.invalid> 1 +0000\n\nunrepresentable test\n"
    );
    let commit = loose(
        &git,
        format,
        GitObjectKind::Commit,
        "commit",
        commit_body.as_bytes(),
    );
    fs::write(git.join("refs/heads/main"), format!("{commit}\n")).unwrap();

    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            &git,
            OWNER,
            b"ltkt-fixture",
        ))
        .unwrap();
    assert!(
        imported
            .commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    (node, commit)
}

fn cap(node: &OneNode, prefixes: &[&[u8]]) -> TreeCapability {
    TreeCapability::new(
        WorkspaceId::from_bytes([0x66; 16]),
        node.repository_id(),
        prefixes.iter().map(|p| tree_path(p)).collect(),
        Vec::new(),
    )
}

fn assert_capability_oracle<A: CryptoAlg>(
    planted: &OneNode,
    clean: &OneNode,
    prefixes: &[&[u8]],
    expected_non_regular: usize,
) {
    let vis = RefVisibility::new();
    let limits = SearchLimits::default();
    let literal = SourceQuery::new(b"needle", SearchCase::Exact, &[]).unwrap();
    let batch = SourceQueryBatch::new(
        &[b"needle".to_vec(), b"docs".to_vec()],
        SearchCase::Exact,
        &[],
    )
    .unwrap();
    let regex = RegexQuery::new(b"needle", SearchCase::Exact, &[], MAX_REGEX_STEPS).unwrap();
    let symbols = SymbolQuery::new(
        b"needle",
        SymbolMatchMode::Prefix,
        &[],
        &[],
        MAX_SYMBOL_WORK,
    )
    .unwrap();

    let p_lit = planted
        .runtime()
        .block_on(planted.search_source_in::<A>(
            &planted.request_context(),
            &reference(),
            &vis,
            &mut cap(planted, prefixes),
            0,
            &literal,
            limits,
        ))
        .unwrap();
    let c_lit = clean
        .runtime()
        .block_on(clean.search_source_in::<A>(
            &clean.request_context(),
            &reference(),
            &vis,
            &mut cap(clean, prefixes),
            0,
            &literal,
            limits,
        ))
        .unwrap();
    assert_eq!(p_lit.matches, c_lit.matches);
    assert_eq!(p_lit.files_selected, c_lit.files_selected);
    assert_eq!(p_lit.files_read, c_lit.files_read);
    assert_eq!(p_lit.bytes_read, c_lit.bytes_read);
    assert_eq!(p_lit.bytes_searched, c_lit.bytes_searched);
    assert_eq!(p_lit.non_regular_entries, expected_non_regular);
    assert_eq!(c_lit.non_regular_entries, 0);

    let p_batch = planted
        .runtime()
        .block_on(planted.search_source_batch_in::<A>(
            &planted.request_context(),
            &reference(),
            &vis,
            &mut cap(planted, prefixes),
            0,
            &batch,
            limits,
        ))
        .unwrap();
    let c_batch = clean
        .runtime()
        .block_on(clean.search_source_batch_in::<A>(
            &clean.request_context(),
            &reference(),
            &vis,
            &mut cap(clean, prefixes),
            0,
            &batch,
            limits,
        ))
        .unwrap();
    assert_eq!(p_batch.results, c_batch.results);
    assert_eq!(p_batch.files_selected, c_batch.files_selected);
    assert_eq!(p_batch.non_regular_entries, expected_non_regular);
    assert_eq!(c_batch.non_regular_entries, 0);

    let p_regex = planted
        .runtime()
        .block_on(planted.search_source_regex_in::<A>(
            &planted.request_context(),
            &reference(),
            &vis,
            &mut cap(planted, prefixes),
            0,
            &regex,
            limits,
        ))
        .unwrap();
    let c_regex = clean
        .runtime()
        .block_on(clean.search_source_regex_in::<A>(
            &clean.request_context(),
            &reference(),
            &vis,
            &mut cap(clean, prefixes),
            0,
            &regex,
            limits,
        ))
        .unwrap();
    assert_eq!(p_regex.source.matches, c_regex.source.matches);
    assert_eq!(p_regex.source.non_regular_entries, expected_non_regular);
    assert_eq!(c_regex.source.non_regular_entries, 0);

    let p_sym = planted
        .runtime()
        .block_on(planted.search_source_symbols_in::<A>(
            &planted.request_context(),
            &reference(),
            &vis,
            &mut cap(planted, prefixes),
            0,
            &symbols,
            limits,
        ))
        .unwrap();
    let c_sym = clean
        .runtime()
        .block_on(clean.search_source_symbols_in::<A>(
            &clean.request_context(),
            &reference(),
            &vis,
            &mut cap(clean, prefixes),
            0,
            &symbols,
            limits,
        ))
        .unwrap();
    assert_eq!(p_sym.matches, c_sym.matches);
    assert_eq!(p_sym.non_regular_entries, expected_non_regular);
    assert_eq!(c_sym.non_regular_entries, 0);
}

#[test]
fn all_read_only_search_and_index_paths_skip_and_count_control_byte_entries() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let planted_root = Scratch::new();
        let (planted, _) = import_repo(&planted_root, format, true, false);
        let clean_root = Scratch::new();
        let (clean, _) = import_repo(&clean_root, format, false, false);
        let limits = SearchLimits::default();

        // 1. Whole-repo literal search counts all 3 unrepresentable entries
        //    (`e\x1b.rs`, `src/bad\x07.rs`, `nested/hide\x0b.rs`).
        let whole_query = SourceQuery::new(b"needle", SearchCase::Exact, &[]).unwrap();
        let p_lit = planted
            .runtime()
            .block_on(planted.search_source_local_in(
                &planted.request_context(),
                &reference(),
                &whole_query,
                limits,
            ))
            .unwrap();
        let c_lit = clean
            .runtime()
            .block_on(clean.search_source_local_in(
                &clean.request_context(),
                &reference(),
                &whole_query,
                limits,
            ))
            .unwrap();
        assert_eq!(p_lit.matches, c_lit.matches);
        assert_eq!(p_lit.files_selected, c_lit.files_selected);
        assert_eq!(p_lit.non_regular_entries, 3);
        assert_eq!(c_lit.non_regular_entries, 0);

        // Path-narrowed local queries count ONLY unrepresentable entries inside
        // their selected prefix.
        let src_only = planted
            .runtime()
            .block_on(planted.search_source_local_in(
                &planted.request_context(),
                &reference(),
                &SourceQuery::new(b"needle", SearchCase::Exact, &[b"src".to_vec()]).unwrap(),
                limits,
            ))
            .unwrap();
        assert_eq!(src_only.non_regular_entries, 1);

        let sub_only = planted
            .runtime()
            .block_on(planted.search_source_local_in(
                &planted.request_context(),
                &reference(),
                &SourceQuery::new(b"needle", SearchCase::Exact, &[b"nested/sub".to_vec()]).unwrap(),
                limits,
            ))
            .unwrap();
        assert_eq!(sub_only.non_regular_entries, 0);

        // 2. Batch search
        let batch_query = SourceQueryBatch::new(
            &[b"needle".to_vec(), b"docs".to_vec()],
            SearchCase::Exact,
            &[],
        )
        .unwrap();
        let (_, p_batch) = planted
            .runtime()
            .block_on(planted.search_source_batch_snapshot_local_in(
                &planted.request_context(),
                &reference(),
                None,
                None,
                &batch_query,
                limits,
            ))
            .unwrap();
        let (_, c_batch) = clean
            .runtime()
            .block_on(clean.search_source_batch_snapshot_local_in(
                &clean.request_context(),
                &reference(),
                None,
                None,
                &batch_query,
                limits,
            ))
            .unwrap();
        assert_eq!(p_batch.results, c_batch.results);
        assert_eq!(p_batch.non_regular_entries, 3);

        // 3. Regex search
        let regex_query =
            RegexQuery::new(b"needle", SearchCase::Exact, &[], MAX_REGEX_STEPS).unwrap();
        let (_, p_regex) = planted
            .runtime()
            .block_on(planted.search_source_regex_snapshot_local_in(
                &planted.request_context(),
                &reference(),
                None,
                None,
                &regex_query,
                limits,
            ))
            .unwrap();
        let (_, c_regex) = clean
            .runtime()
            .block_on(clean.search_source_regex_snapshot_local_in(
                &clean.request_context(),
                &reference(),
                None,
                None,
                &regex_query,
                limits,
            ))
            .unwrap();
        assert_eq!(p_regex.source.matches, c_regex.source.matches);
        assert_eq!(p_regex.source.non_regular_entries, 3);

        // 4. Symbol search + symbol index build + symbol index refresh
        let sym_query =
            SymbolQuery::new(b"needle", SymbolMatchMode::Exact, &[], &[], MAX_SYMBOL_WORK).unwrap();
        let (_, p_sym) = planted
            .runtime()
            .block_on(planted.search_source_symbols_snapshot_local_in(
                &planted.request_context(),
                &reference(),
                None,
                None,
                &sym_query,
                limits,
            ))
            .unwrap();
        let (_, c_sym) = clean
            .runtime()
            .block_on(clean.search_source_symbols_snapshot_local_in(
                &clean.request_context(),
                &reference(),
                None,
                None,
                &sym_query,
                limits,
            ))
            .unwrap();
        assert_eq!(p_sym.matches, c_sym.matches);
        assert_eq!(p_sym.non_regular_entries, 3);

        let (_, sym_gen) = planted
            .runtime()
            .block_on(planted.build_source_symbol_index_local_in(
                &planted.outbox_delivery_context(),
                &reference(),
                None,
                None,
                None,
                limits,
            ))
            .unwrap();
        let (_, sym_indexed) = planted
            .runtime()
            .block_on(planted.search_source_symbols_index_revalidated_local_in(
                &planted.request_context(),
                &reference(),
                None,
                None,
                Some(&sym_gen),
                &sym_query,
                limits,
                32 * 1024 * 1024,
            ))
            .unwrap();
        assert_eq!(sym_indexed.matches, p_sym.matches);
        assert_eq!(sym_indexed.non_regular_entries, 3);

        let (_, sym_refreshed, _) = planted
            .runtime()
            .block_on(planted.refresh_source_symbol_index_local_in(
                &planted.outbox_delivery_context(),
                &reference(),
                None,
                None,
                sym_gen.generation_id,
                limits,
            ))
            .unwrap();
        let (_, sym_after_refresh) = planted
            .runtime()
            .block_on(planted.search_source_symbols_index_revalidated_local_in(
                &planted.request_context(),
                &reference(),
                None,
                None,
                Some(&sym_refreshed),
                &sym_query,
                limits,
                32 * 1024 * 1024,
            ))
            .unwrap();
        assert_eq!(sym_after_refresh.non_regular_entries, 3);

        // 5. Whole-tree lexical index build + search + refresh
        let lex_query =
            LexicalQuery::new(LexicalChannel::Content, &[b"needle".to_vec()], &[]).unwrap();
        let (_, lex_gen) = planted
            .runtime()
            .block_on(planted.build_source_index_local_in(
                &planted.outbox_delivery_context(),
                &reference(),
                None,
                None,
                None,
                limits,
            ))
            .unwrap();
        let lex_report = planted
            .runtime()
            .block_on(planted.search_source_index_local_in(
                &planted.request_context(),
                &reference(),
                None,
                None,
                Some(&lex_gen),
                None,
                &lex_query,
                None,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        assert_eq!(lex_report.indexed_documents, 3);
        assert_eq!(lex_report.non_regular_entries, 3);

        let reference_name = reference();
        let mut revalidated_req = RevalidatedIndexRequest::new(&reference_name, &lex_query);
        revalidated_req.generation = Some(&lex_gen);
        let lex_revalidated = planted
            .runtime()
            .block_on(planted.search_source_index_revalidated_local_in(
                &planted.request_context(),
                revalidated_req,
            ))
            .unwrap();
        assert_eq!(lex_revalidated.index().indexed_documents, 3);
        assert_eq!(lex_revalidated.index().non_regular_entries, 3);

        let (_, lex_refreshed, _) = planted
            .runtime()
            .block_on(planted.refresh_source_index_local_in(
                &planted.outbox_delivery_context(),
                &reference(),
                None,
                None,
                lex_gen.generation_id,
                limits,
                Default::default(),
            ))
            .unwrap();
        let lex_after_refresh = planted
            .runtime()
            .block_on(planted.search_source_index_local_in(
                &planted.request_context(),
                &reference(),
                None,
                None,
                Some(&lex_refreshed),
                None,
                &lex_query,
                None,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        assert_eq!(lex_after_refresh.non_regular_entries, 3);

        // 6. Scoped lexical index build + refresh: `src` counts `src/bad\x07.rs`
        //    (1), while `nested/sub` counts `0` (excludes `nested/hide\x0b.rs`
        //    and root `e\x1b.rs`).
        let src_scope = LexicalScope::new(&[b"src".to_vec()]).unwrap();
        let (_, src_scope_gen) = planted
            .runtime()
            .block_on(planted.build_scoped_source_index_local_in(
                &planted.outbox_delivery_context(),
                &reference(),
                &src_scope,
                None,
                None,
                None,
                limits,
            ))
            .unwrap();
        let src_scope_report = planted
            .runtime()
            .block_on(planted.search_scoped_source_index_local_in(
                &planted.request_context(),
                &reference(),
                &src_scope,
                None,
                None,
                Some(&src_scope_gen),
                None,
                &lex_query,
                None,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        assert_eq!(src_scope_report.index.non_regular_entries, 1);

        let (_, src_scope_refreshed, _) = planted
            .runtime()
            .block_on(planted.refresh_scoped_source_index_local_in(
                &planted.outbox_delivery_context(),
                &reference(),
                &src_scope,
                None,
                None,
                src_scope_gen.generation_id,
                limits,
                Default::default(),
            ))
            .unwrap();
        let src_scope_after = planted
            .runtime()
            .block_on(planted.search_scoped_source_index_local_in(
                &planted.request_context(),
                &reference(),
                &src_scope,
                None,
                None,
                Some(&src_scope_refreshed),
                None,
                &lex_query,
                None,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        assert_eq!(src_scope_after.index.non_regular_entries, 1);

        let sub_scope = LexicalScope::new(&[b"nested/sub".to_vec()]).unwrap();
        let (_, sub_scope_gen) = planted
            .runtime()
            .block_on(planted.build_scoped_source_index_local_in(
                &planted.outbox_delivery_context(),
                &reference(),
                &sub_scope,
                None,
                None,
                None,
                limits,
            ))
            .unwrap();
        let sub_scope_report = planted
            .runtime()
            .block_on(planted.search_scoped_source_index_local_in(
                &planted.request_context(),
                &reference(),
                &sub_scope,
                None,
                None,
                Some(&sub_scope_gen),
                None,
                &lex_query,
                None,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        assert_eq!(sub_scope_report.index.non_regular_entries, 0);

        planted.shutdown().unwrap();
        clean.shutdown().unwrap();
    }
}

#[test]
fn planted_oracle_partial_capability_never_counts_root_or_traversal_control_entries() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let planted_root = Scratch::new();
        let (planted, _) = import_repo(&planted_root, format, true, false);
        let clean_root = Scratch::new();
        let (clean, _) = import_repo(&clean_root, format, false, false);

        match format {
            GitHashAlgorithm::Sha1 => {
                // Partial root grant (`docs`): root `e\x1b.rs` is NOT counted.
                assert_capability_oracle::<Sha1>(&planted, &clean, &[b"docs"], 0);
                // Traversal ancestor (`nested/sub`): `nested/hide\x0b.rs` is NOT counted.
                assert_capability_oracle::<Sha1>(&planted, &clean, &[b"nested/sub"], 0);
                // Fully granted parent (`src`): `src/bad\x07.rs` IS counted (1),
                // while root `e\x1b.rs` is STILL not counted.
                assert_capability_oracle::<Sha1>(&planted, &clean, &[b"src"], 1);
            }
            GitHashAlgorithm::Sha256 => {
                assert_capability_oracle::<Sha256>(&planted, &clean, &[b"docs"], 0);
                assert_capability_oracle::<Sha256>(&planted, &clean, &[b"nested/sub"], 0);
                assert_capability_oracle::<Sha256>(&planted, &clean, &[b"src"], 1);
            }
        }

        planted.shutdown().unwrap();
        clean.shutdown().unwrap();
    }
}

#[test]
fn root_only_control_byte_repo_and_entry_budget_accounting_are_exact() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // 1. A repository whose root contains ONLY an unrepresentable entry
        //    succeeds with empty matches and `non_regular_entries == 1` across
        //    literal, batch, regex, symbol search, symbol index, and lexical index.
        let only_root = Scratch::new();
        let (only_node, _) = import_repo(&only_root, format, true, true);
        let limits = SearchLimits::default();

        let lit = only_node
            .runtime()
            .block_on(only_node.search_source_local_in(
                &only_node.request_context(),
                &reference(),
                &SourceQuery::new(b"needle", SearchCase::Exact, &[]).unwrap(),
                limits,
            ))
            .unwrap();
        assert_eq!(lit.completion, SearchCompletion::Complete);
        assert!(lit.matches.is_empty());
        assert_eq!(lit.files_selected, 0);
        assert_eq!(lit.non_regular_entries, 1);

        let (_, batch) = only_node
            .runtime()
            .block_on(only_node.search_source_batch_snapshot_local_in(
                &only_node.request_context(),
                &reference(),
                None,
                None,
                &SourceQueryBatch::new(&[b"needle".to_vec()], SearchCase::Exact, &[]).unwrap(),
                limits,
            ))
            .unwrap();
        assert_eq!(batch.non_regular_entries, 1);

        let (_, regex) = only_node
            .runtime()
            .block_on(only_node.search_source_regex_snapshot_local_in(
                &only_node.request_context(),
                &reference(),
                None,
                None,
                &RegexQuery::new(b"needle", SearchCase::Exact, &[], MAX_REGEX_STEPS).unwrap(),
                limits,
            ))
            .unwrap();
        assert_eq!(regex.source.non_regular_entries, 1);

        let sym_query =
            SymbolQuery::new(b"needle", SymbolMatchMode::Exact, &[], &[], MAX_SYMBOL_WORK).unwrap();
        let (_, sym) = only_node
            .runtime()
            .block_on(only_node.search_source_symbols_snapshot_local_in(
                &only_node.request_context(),
                &reference(),
                None,
                None,
                &sym_query,
                limits,
            ))
            .unwrap();
        assert_eq!(sym.non_regular_entries, 1);

        let (_, sym_gen) = only_node
            .runtime()
            .block_on(only_node.build_source_symbol_index_local_in(
                &only_node.outbox_delivery_context(),
                &reference(),
                None,
                None,
                None,
                limits,
            ))
            .unwrap();
        let (_, sym_idx) = only_node
            .runtime()
            .block_on(only_node.search_source_symbols_index_revalidated_local_in(
                &only_node.request_context(),
                &reference(),
                None,
                None,
                Some(&sym_gen),
                &sym_query,
                limits,
                32 * 1024 * 1024,
            ))
            .unwrap();
        assert_eq!(sym_idx.non_regular_entries, 1);

        let (_, lex_gen) = only_node
            .runtime()
            .block_on(only_node.build_source_index_local_in(
                &only_node.outbox_delivery_context(),
                &reference(),
                None,
                None,
                None,
                limits,
            ))
            .unwrap();
        let lex_idx = only_node
            .runtime()
            .block_on(only_node.search_source_index_local_in(
                &only_node.request_context(),
                &reference(),
                None,
                None,
                Some(&lex_gen),
                None,
                &LexicalQuery::new(LexicalChannel::Content, &[b"needle".to_vec()], &[]).unwrap(),
                None,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        assert_eq!(lex_idx.indexed_documents, 0);
        assert_eq!(lex_idx.non_regular_entries, 1);
        only_node.shutdown().unwrap();

        // 2. Skipped control-byte entries still count against `max_entries`.
        //    In the planted repo there are 10 total tree entries:
        //    root(4: docs, e\x1b.rs, nested, src) + docs(1) + nested(2) + sub(1) + src(2) = 10.
        let full_root = Scratch::new();
        let (full_node, _) = import_repo(&full_root, format, true, false);
        let q = SourceQuery::new(b"needle", SearchCase::Exact, &[]).unwrap();
        let exact = full_node
            .runtime()
            .block_on(full_node.search_source_local_in(
                &full_node.request_context(),
                &reference(),
                &q,
                SearchLimits {
                    max_entries: 10,
                    ..SearchLimits::default()
                },
            ))
            .unwrap();
        assert_eq!(exact.non_regular_entries, 3);

        let over = full_node
            .runtime()
            .block_on(full_node.search_source_local_in(
                &full_node.request_context(),
                &reference(),
                &q,
                SearchLimits {
                    max_entries: 9,
                    ..SearchLimits::default()
                },
            ));
        assert!(
            matches!(
                over,
                Err(NodeWorkspaceRefusal::SourceSearch(ref err))
                    if matches!(**err, SearchError::Budget("tree entries"))
            ),
            "expected tree entries budget refusal at max_entries=9, got {over:?}"
        );
        full_node.shutdown().unwrap();
    }
}

/// One tree of [`history`]: which names that TreeFS cannot represent it holds,
/// and the text of a file that has nothing to do with them.
struct Step {
    root_names: &'static [&'static [u8]],
    nested_name: bool,
    text: &'static [u8],
}

const STEPS: [Step; 7] = [
    Step {
        root_names: &[],
        nested_name: false,
        text: b"needle zero\n",
    },
    // A name in the root folder is added, ...
    Step {
        root_names: &[b"e\x1b.rs"],
        nested_name: false,
        text: b"needle zero\n",
    },
    // ... the commit after it changes nothing at all, ...
    Step {
        root_names: &[b"e\x1b.rs"],
        nested_name: false,
        text: b"needle zero\n",
    },
    // ... one changes only another file, ...
    Step {
        root_names: &[b"e\x1b.rs"],
        nested_name: false,
        text: b"needle three\n",
    },
    // ... more names come, one of them below the root, ...
    Step {
        root_names: &[b"e\x1b.rs", b"f\x07.rs"],
        nested_name: true,
        text: b"needle three\n",
    },
    // ... the root names go away, ...
    Step {
        root_names: &[],
        nested_name: true,
        text: b"needle three\n",
    },
    // ... and at last the nested one as well.
    Step {
        root_names: &[],
        nested_name: false,
        text: b"needle three\n",
    },
];

/// A node with one branch for every step, each commit on top of the previous
/// one, and `main` at the first. Every tree also holds one symbolic link.
fn history(root: &Scratch, format: GitHashAlgorithm) -> (OneNode, Vec<GitOid>) {
    let (mut node, _) = OneNode::init(root.config(format)).unwrap();
    let selected = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.bring_into_service(selected.receipt().generation())
        .unwrap();
    let git = root.0.join("git-source");
    fs::create_dir_all(git.join("refs/heads")).unwrap();
    fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let (version, extension) = match format {
        GitHashAlgorithm::Sha1 => (0, ""),
        GitHashAlgorithm::Sha256 => (1, "[extensions]\nobjectformat = sha256\n"),
    };
    fs::write(
        git.join("config"),
        format!("[core]\nrepositoryformatversion = {version}\nbare = true\n{extension}"),
    )
    .unwrap();
    let blob = |bytes: &[u8]| loose(&git, format, GitObjectKind::Blob, "blob", bytes);
    let tree = |entries: &mut [(&str, &[u8], GitOid)]| {
        let body = tree_bytes(entries);
        loose(&git, format, GitObjectKind::Tree, "tree", &body)
    };
    let mut commits: Vec<GitOid> = Vec::new();
    for (number, step) in STEPS.iter().enumerate() {
        let hidden = blob(b"hidden needle\n");
        let mut src = vec![
            (
                "100644",
                b"lib.rs".as_slice(),
                blob(b"pub fn needle() {}\n"),
            ),
            ("120000", b"link".as_slice(), blob(b"lib.rs")),
        ];
        if step.nested_name {
            src.push(("100644", b"bad\x07.rs".as_slice(), hidden));
        }
        let src = tree(&mut src);
        let mut top = vec![
            ("100644", b"notes.txt".as_slice(), blob(step.text)),
            ("40000", b"src".as_slice(), src),
        ];
        top.extend(step.root_names.iter().map(|name| ("100644", *name, hidden)));
        let top = tree(&mut top);
        let parent = commits
            .last()
            .map_or_else(String::new, |id| format!("parent {id}\n"));
        let time = number + 1;
        let body = format!(
            "tree {top}\n{parent}author Test <test@example.invalid> {time} +0000\ncommitter Test <test@example.invalid> {time} +0000\n\nstep {number}\n"
        );
        let commit = loose(
            &git,
            format,
            GitObjectKind::Commit,
            "commit",
            body.as_bytes(),
        );
        fs::write(
            git.join(format!("refs/heads/step-{number}")),
            format!("{commit}\n"),
        )
        .unwrap();
        commits.push(commit);
    }
    fs::write(git.join("refs/heads/main"), format!("{}\n", commits[0])).unwrap();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            &git,
            OWNER,
            b"m15rc-history",
        ))
        .unwrap();
    assert!(
        imported
            .commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    (node, commits)
}

fn move_main(node: &OneNode, old: GitOid, new: GitOid, key: &str) {
    let session = LoopbackReceiveSession::authenticated(
        OWNER,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    );
    let moved = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &node.request_context(),
            &session,
            &[RefCommand {
                name: reference(),
                expected_old: ExpectedOld::Exactly(old),
                proposed_new: ProposedNew::Update(new),
                force: false,
            }],
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        moved.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

#[test]
fn every_refresh_counts_skipped_names_like_a_full_build_of_the_same_tree() {
    let words = LexicalQuery::new(LexicalChannel::Content, &[b"needle".to_vec()], &[]).unwrap();
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (refreshed_root, built_root) = (Scratch::new(), Scratch::new());
        let (refreshed, commits) = history(&refreshed_root, format);
        let (built, same_commits) = history(&built_root, format);
        assert_eq!(commits, same_commits);
        let build = |node: &OneNode, before| {
            node.runtime()
                .block_on(node.build_source_index_local_in(
                    &node.outbox_delivery_context(),
                    &reference(),
                    None,
                    None,
                    before,
                    SearchLimits::default(),
                ))
                .unwrap()
                .1
        };
        let counts = |node: &OneNode, index: &GenerationActivation| {
            let report = node
                .runtime()
                .block_on(node.search_source_index_local_in(
                    &node.request_context(),
                    &reference(),
                    None,
                    None,
                    Some(index),
                    None,
                    &words,
                    None,
                    Default::default(),
                    Default::default(),
                ))
                .unwrap();
            (report.indexed_documents, report.non_regular_entries)
        };
        let mut index = build(&refreshed, None);
        let mut oracle = build(&built, None);
        for (number, step) in STEPS.iter().enumerate() {
            if number > 0 {
                let key = format!("m15rc-step-{number}");
                for node in [&refreshed, &built] {
                    move_main(node, commits[number - 1], commits[number], &key);
                }
                oracle = build(&built, Some(oracle.generation_id));
            }
            // One symbolic link, and every name that cannot be represented.
            let skipped = 1 + step.root_names.len() + usize::from(step.nested_name);
            assert_eq!(
                counts(&built, &oracle),
                (2, skipped),
                "build, step {number}"
            );
            // The second and the third refresh find an unchanged tree.
            for round in 1..=3 {
                index = refreshed
                    .runtime()
                    .block_on(refreshed.refresh_source_index_local_in(
                        &refreshed.outbox_delivery_context(),
                        &reference(),
                        None,
                        None,
                        index.generation_id,
                        SearchLimits::default(),
                        Default::default(),
                    ))
                    .unwrap()
                    .1;
                assert_eq!(
                    counts(&refreshed, &index),
                    (2, skipped),
                    "step {number}, refresh {round}"
                );
            }
        }
        refreshed.shutdown().unwrap();
        built.shutdown().unwrap();
    }
}
