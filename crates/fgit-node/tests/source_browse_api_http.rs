#![forbid(unsafe_code)]
//! Live loopback HTTP tests for the scalable Forge Source API (`frankengit-sbmj`):
//! - `POST /api/v1/source/commit-diff` (first-parent diff, per-file & total line limits, paths_only)
//! - `POST /api/v1/source/whole-tree` (bounded, cursor-paginated recursive tree + blob sizes)
//! - `POST /api/v1/source/last-changes` (window + entry paginated last-change-per-path)
//! - `POST /api/v1/source/commit-range` (O(page) first-parent pagination + stop_commit)
//!
//! Runs over a real persisted `OneNode` and real production TCP listener in both
//! SHA-1 and SHA-256 native formats.

#[path = "source_http/support.rs"]
mod support;
use support::*;

use fgit_types::GitHashAlgorithm;
use std::collections::BTreeMap;

fn optional_text<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":");
    let rest = json.split_once(&needle)?.1;
    let rest = rest.strip_prefix('"')?;
    Some(rest.split('"').next().unwrap())
}

fn collect_all_field_values(json: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\":\"");
    let mut out = Vec::new();
    let mut rest = json;
    while let Some((_, after)) = rest.split_once(&needle) {
        let value = after.split('"').next().unwrap();
        out.push(value.to_owned());
        rest = &after[value.len()..];
    }
    out
}

fn extract_entries_array(json: &str) -> &str {
    let after = json.split_once("\"entries\":[").unwrap().1;
    let end = after
        .rfind("],")
        .unwrap_or_else(|| after.rfind(']').unwrap());
    &after[..end]
}

fn collect_last_change_pairs(json: &str) -> Vec<(String, String)> {
    let paths = collect_all_field_values(extract_entries_array(json), "path_hex");
    let commits = collect_all_field_values(extract_entries_array(json), "commit_id");
    assert_eq!(paths.len(), commits.len());
    paths.into_iter().zip(commits).collect()
}

#[test]
fn commit_diff_whole_tree_last_changes_and_commit_range_work_end_to_end() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, main) = fixture(&root, format);
        let before_gen = generation(&node);
        let credentials_path = root.0.join("credentials");
        credentials(&node, &credentials_path);

        // 26 HTTP sessions across all 4 endpoints + negative twins.
        let server = Server::start(node, &credentials_path, 26, true, false);
        let base_form = common(format);

        // 1. commit-range: paginate limit=1 from tip to root using authenticated cursor.
        let r1 = post(
            &server.client,
            "commit-range",
            'a',
            &format!("{base_form}&limit=1"),
            false,
        );
        status(&r1, 200);
        assert_eq!(text(&r1.body, "type"), "source_commit_range");
        assert_eq!(text(&r1.body, "source_ref_tip"), main.to_string());
        assert!(r1.body.contains("\"root_reached\":false"));
        assert!(r1.body.contains("\"stop_reached\":false"));
        assert_eq!(
            collect_all_field_values(&r1.body, "object_id"),
            vec![main.to_string()]
        );
        let head = token(&r1);
        let next_commit = text(&r1.body, "next_commit").to_owned();
        let next_cursor = text(&r1.body, "next_cursor").to_owned();

        // Page 2 with authenticated cursor reaches root commit.
        let r2 = post(
            &server.client,
            "commit-range",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_ref_tip={main}&limit=1&cursor={next_cursor}"
            ),
            false,
        );
        status(&r2, 200);
        assert!(r2.body.contains("\"root_reached\":true"));
        assert!(r2.body.contains("\"next_commit\":null"));
        assert!(r2.body.contains("\"next_cursor\":null"));
        assert_eq!(
            collect_all_field_values(&r2.body, "object_id"),
            vec![next_commit.clone()]
        );

        // Exclusive stop_commit stops before emitting root commit.
        let r_stop = post(
            &server.client,
            "commit-range",
            'a',
            &format!("{base_form}&expected_head={head}&stop_commit={next_commit}&limit=10"),
            false,
        );
        status(&r_stop, 200);
        assert!(r_stop.body.contains("\"stop_reached\":true"));
        assert!(r_stop.body.contains("\"root_reached\":false"));
        assert_eq!(
            collect_all_field_values(&r_stop.body, "object_id"),
            vec![main.to_string()]
        );

        // Tampered cursor refuses 400; unpinned cursor refuses 400;
        // unauthorized token 'b' refuses 403; unknown commit refuses 404.
        let mut bad_cursor = next_cursor.clone();
        let last_ch = if bad_cursor.ends_with('0') { '1' } else { '0' };
        bad_cursor.pop();
        bad_cursor.push(last_ch);
        status(
            &post(
                &server.client,
                "commit-range",
                'a',
                &format!(
                    "{base_form}&expected_head={head}&expected_ref_tip={main}&cursor={bad_cursor}"
                ),
                false,
            ),
            400,
        );
        status(
            &post(
                &server.client,
                "commit-range",
                'a',
                &format!("{base_form}&cursor={next_cursor}"),
                false,
            ),
            400,
        );
        status(
            &post(&server.client, "commit-range", 'b', &base_form, false),
            403,
        );
        let unknown_oid = "f".repeat(format.digest_len() * 2);
        status(
            &post(
                &server.client,
                "commit-range",
                'a',
                &format!("{base_form}&start_commit={unknown_oid}"),
                false,
            ),
            404,
        );

        // 2. commit-diff: first-parent diff of main commit + line-limit refusals + paths_only.
        let cd_full = post(&server.client, "commit-diff", 'a', &base_form, false);
        status(&cd_full, 200);
        assert_eq!(text(&cd_full.body, "type"), "source_commit_diff");
        assert_eq!(text(&cd_full.body, "commit"), main.to_string());
        assert_eq!(text(&cd_full.body, "first_parent"), next_commit);
        assert!(cd_full.body.contains("\"paths_only\":false"));
        let total_lines = number(&cd_full.body, "total_diff_lines");
        assert!(
            total_lines >= 5,
            "expected at least 5 diff lines, got {total_lines}"
        );

        // Root commit diff (at_commit = base) succeeds with first_parent = null.
        let cd_root = post(
            &server.client,
            "commit-diff",
            'a',
            &format!("{base_form}&expected_head={head}&at_commit={next_commit}"),
            false,
        );
        status(&cd_root, 200);
        assert!(cd_root.body.contains("\"first_parent\":null"));
        assert!(cd_root.body.contains("\"before_tree\":null"));
        assert!(cd_root.body.contains("\"entries\":[]"));

        // Per-file line limit = 1 refuses with 413 diff_file_lines_limit_exceeded.
        let cd_file_over = post(
            &server.client,
            "commit-diff",
            'a',
            &format!("{base_form}&max_file_lines=1"),
            false,
        );
        status(&cd_file_over, 413);
        assert!(cd_file_over.body.contains("diff_file_lines_limit_exceeded"));

        // Total line limit below observed total refuses with 413 diff_total_lines_limit_exceeded,
        // while exact total passes (paired permitted twin).
        let cd_total_over = post(
            &server.client,
            "commit-diff",
            'a',
            &format!("{base_form}&max_total_lines={}", total_lines - 1),
            false,
        );
        status(&cd_total_over, 413);
        assert!(
            cd_total_over
                .body
                .contains("diff_total_lines_limit_exceeded")
        );

        let cd_total_exact = post(
            &server.client,
            "commit-diff",
            'a',
            &format!("{base_form}&max_total_lines={total_lines}"),
            false,
        );
        status(&cd_total_exact, 200);

        // paths_only=true succeeds even when max_file_lines=1 and emits object_only.
        let cd_paths = post(
            &server.client,
            "commit-diff",
            'a',
            &format!("{base_form}&paths_only=true&max_file_lines=1"),
            false,
        );
        status(&cd_paths, 200);
        assert!(cd_paths.body.contains("\"paths_only\":true"));
        assert_eq!(number(&cd_paths.body, "total_diff_lines"), 0);
        assert!(!cd_paths.body.contains("\"kind\":\"text\""));
        assert!(cd_paths.body.contains("\"kind\":\"object_only\""));

        // 3. whole-tree: unpaginated vs paginated (limit=3) exact reassembly + refusal twins.
        let wt_full = post(&server.client, "whole-tree", 'a', &base_form, false);
        status(&wt_full, 200);
        assert_eq!(text(&wt_full.body, "type"), "source_whole_tree");
        let full_paths = collect_all_field_values(extract_entries_array(&wt_full.body), "path_hex");
        let full_oids = collect_all_field_values(extract_entries_array(&wt_full.body), "object_id");
        assert_eq!(full_paths.len(), 8);
        assert!(optional_text(&wt_full.body, "next_after_path_hex").is_none());

        // Paginate with limit=3 (8 entries -> 3 pages: 3 + 3 + 2).
        let mut after: Option<String> = None;
        let mut reassembled_paths = Vec::new();
        let mut reassembled_oids = Vec::new();
        for _ in 0..3 {
            let q = match &after {
                Some(cursor) => {
                    format!("{base_form}&expected_head={head}&limit=3&after_path_hex={cursor}")
                }
                None => format!("{base_form}&expected_head={head}&limit=3"),
            };
            let resp = post(&server.client, "whole-tree", 'a', &q, false);
            status(&resp, 200);
            reassembled_paths.extend(collect_all_field_values(
                extract_entries_array(&resp.body),
                "path_hex",
            ));
            reassembled_oids.extend(collect_all_field_values(
                extract_entries_array(&resp.body),
                "object_id",
            ));
            after = optional_text(&resp.body, "next_after_path_hex").map(str::to_owned);
        }
        assert!(after.is_none());
        assert_eq!(reassembled_paths, full_paths);
        assert_eq!(reassembled_oids, full_oids);

        // Unpinned whole-tree continuation refuses 400; tight entry budget refuses 413.
        status(
            &post(
                &server.client,
                "whole-tree",
                'a',
                &format!("{base_form}&after_path_hex={}", hex(b"alpha.txt")),
                false,
            ),
            400,
        );
        let wt_budget = post(
            &server.client,
            "whole-tree",
            'a',
            &format!("{base_form}&max_tree_entries=1"),
            false,
        );
        status(&wt_budget, 413);
        assert!(wt_budget.body.contains("tree_entries_limit_exceeded"));

        // 4. last-changes: full walk vs 1-commit windowed continuation match identically.
        let lc_full = post(&server.client, "last-changes", 'a', &base_form, false);
        status(&lc_full, 200);
        assert_eq!(text(&lc_full.body, "type"), "source_last_changes");
        assert!(lc_full.body.contains("\"root_reached\":true"));
        let full_lc_map: BTreeMap<String, String> = collect_last_change_pairs(&lc_full.body)
            .into_iter()
            .collect();
        assert_eq!(full_lc_map.get(&hex(b"dir")), Some(&main.to_string()));
        assert_eq!(
            full_lc_map.get(&hex(b"dir/nested.txt")),
            Some(&main.to_string())
        );

        let lc_w1 = post(
            &server.client,
            "last-changes",
            'a',
            &format!("{base_form}&expected_head={head}&max_commits=1"),
            false,
        );
        status(&lc_w1, 200);
        assert!(lc_w1.body.contains("\"root_reached\":false"));
        let lc_cursor = text(&lc_w1.body, "next_cursor").to_owned();

        let lc_w2 = post(
            &server.client,
            "last-changes",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_ref_tip={main}&max_commits=1&cursor={lc_cursor}"
            ),
            false,
        );
        status(&lc_w2, 200);
        assert!(lc_w2.body.contains("\"root_reached\":true"));
        assert!(lc_w2.body.contains("\"next_commit\":null"));

        let mut merged_lc = BTreeMap::new();
        for body in [&lc_w1.body, &lc_w2.body] {
            for (path, commit_id) in collect_last_change_pairs(body) {
                merged_lc.entry(path).or_insert(commit_id);
            }
        }
        assert_eq!(merged_lc, full_lc_map);

        // 4b. Single commit exceeding max_tree_entries refuses 413 tree_entries_limit_exceeded.
        let lc_single_over = post(
            &server.client,
            "last-changes",
            'a',
            &format!("{base_form}&max_commits=2048&max_tree_entries=1"),
            false,
        );
        status(&lc_single_over, 413);
        assert!(lc_single_over.body.contains("tree_entries_limit_exceeded"));

        // Unauthorized token on commit-diff, whole-tree, and last-changes refuses 403.
        status(
            &post(&server.client, "commit-diff", 'b', &base_form, false),
            403,
        );
        status(
            &post(&server.client, "whole-tree", 'b', &base_form, false),
            403,
        );
        status(
            &post(&server.client, "last-changes", 'b', &base_form, false),
            403,
        );

        assert_eq!(server.finish().accepted_sessions(), 26);
        let reopened = reopen(&config);
        assert_eq!(generation(&reopened), before_gen);
        reopened.shutdown().unwrap();
    }
}

#[test]
fn last_changes_budget_boundary_paginates_over_http_across_windows() {
    use fgit_crypto::{GitObjectKind, git_object_id};
    use fgit_node::OneNode;
    use fgit_types::{GitOid, PrincipalId};
    use std::fs;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (mut node, _) = OneNode::init(config.clone()).unwrap();
        let selected = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .unwrap();
        node.bring_into_service(selected.receipt().generation())
            .unwrap();

        let git = root.0.join("wide-source");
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

        let loose_obj = |kind: GitObjectKind, tag: &str, body: &[u8]| -> GitOid {
            let id = git_object_id(format, kind, body);
            let raw = [format!("{tag} {}\0", body.len()).as_bytes(), body].concat();
            let mut encoded = vec![0x78, 0x01];
            let chunks = raw.chunks(usize::from(u16::MAX));
            let count = chunks.len();
            for (ordinal, chunk) in chunks.enumerate() {
                let length = u16::try_from(chunk.len()).unwrap();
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
            let hex_id = id.to_string();
            let obj_dir = git.join("objects").join(&hex_id[..2]);
            fs::create_dir_all(&obj_dir).unwrap();
            fs::write(obj_dir.join(&hex_id[2..]), encoded).unwrap();
            id
        };

        // 10 commits over a 30-file root tree; each commit edits one file.
        let mut blobs: Vec<GitOid> = (0..30)
            .map(|i| {
                loose_obj(
                    GitObjectKind::Blob,
                    "blob",
                    format!("init {i}\n").as_bytes(),
                )
            })
            .collect();
        let mut parent: Option<GitOid> = None;
        for step in 0..10 {
            if step > 0 {
                blobs[step] = loose_obj(
                    GitObjectKind::Blob,
                    "blob",
                    format!("edit {step}\n").as_bytes(),
                );
            }
            let mut tree_body = Vec::new();
            for (i, oid) in blobs.iter().enumerate() {
                tree_body.extend_from_slice(format!("100644 file_{i:02}.txt\0").as_bytes());
                tree_body.extend_from_slice(oid.as_bytes());
            }
            let tree_id = loose_obj(GitObjectKind::Tree, "tree", &tree_body);
            let mut commit_body = format!("tree {tree_id}\n");
            if let Some(p) = parent {
                commit_body.push_str(&format!("parent {p}\n"));
            }
            commit_body.push_str(&format!(
                "author Scale <scale@example.invalid> {} +0000\ncommitter Scale <scale@example.invalid> {} +0000\n\nstep {step}\n",
                1_700_000_000 + step,
                1_700_000_000 + step
            ));
            parent = Some(loose_obj(
                GitObjectKind::Commit,
                "commit",
                commit_body.as_bytes(),
            ));
        }
        let tip = parent.expect("tip");
        fs::write(git.join("refs/heads/main"), format!("{tip}\n")).unwrap();
        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &node.request_context(),
                &git,
                PrincipalId::from_bytes([1; 16]),
                b"wide-import",
            ))
            .unwrap();
        assert_eq!(imported.commands.len(), 1);

        let credentials_path = root.0.join("credentials");
        credentials(&node, &credentials_path);
        // Budget 120 tree entries:
        //   window 1: commits 9, 8, 7 (60 + 30 + 30 = 120)
        //   window 2: commits 6, 5, 4 (60 + 30 + 30 = 120)
        //   window 3: commits 3, 2, 1, 0 (60 + 30 + 30 + 0 root cache hit = 120)
        // Plus 1 full baseline + 1 single-commit 413 = 5 sessions.
        let server = Server::start(node, &credentials_path, 5, true, false);
        let base_form = common(format);

        let full = post(&server.client, "last-changes", 'a', &base_form, false);
        status(&full, 200);
        assert!(full.body.contains("\"root_reached\":true"));
        let head = token(&full);
        let full_map: BTreeMap<String, String> =
            collect_last_change_pairs(&full.body).into_iter().collect();
        assert_eq!(full_map.len(), 30);

        // Single commit over budget (60 > 40) still refuses 413.
        let over = post(
            &server.client,
            "last-changes",
            'a',
            &format!("{base_form}&max_commits=2048&max_tree_entries=40"),
            false,
        );
        status(&over, 413);
        assert!(over.body.contains("tree_entries_limit_exceeded"));

        // Multi-commit request (max_commits=2048, max_tree_entries=120) stops cleanly at
        // commit boundaries and reassembles the exact same 30-path map across windows.
        let mut merged = BTreeMap::new();
        let mut cursor: Option<String> = None;
        let mut windows = 0_usize;
        loop {
            windows += 1;
            let mut form = format!(
                "{base_form}&expected_head={head}&expected_ref_tip={tip}&max_commits=2048&max_tree_entries=120"
            );
            if let Some(c) = &cursor {
                form.push_str(&format!("&cursor={c}"));
            }
            let resp = post(&server.client, "last-changes", 'a', &form, false);
            status(&resp, 200);
            for (path, cid) in collect_last_change_pairs(&resp.body) {
                merged.entry(path).or_insert(cid);
            }
            if resp.body.contains("\"root_reached\":true") {
                break;
            }
            cursor = Some(text(&resp.body, "next_cursor").to_owned());
        }
        assert_eq!(windows, 3);
        assert_eq!(merged, full_map);
        assert_eq!(server.finish().accepted_sessions(), 5);
    }
}

#[test]
fn hidden_ref_and_unreachable_commits_are_never_disclosed_by_source_browse_apis() {
    use fgit_authority::{AuthorityLimits, HeadKey, StoreInstanceId};
    use fgit_authority_fsqlite::FsqliteAuthorityStore;
    use fgit_codec::HiddenRefPolicyBody;
    use fgit_runtime::{BudgetClass, RuntimeProfile};
    use fgit_types::{DigestAlgorithmId, DigestBytes, RepositoryId, TenantId, TxId};
    use fsqlite_types::cx::Cx as FsqliteCx;
    use std::time::Duration;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format);
        let (node, main) = fixture(&root, format);
        let credentials_path = root.0.join("credentials");
        credentials(&node, &credentials_path);
        node.shutdown().unwrap();

        // Publish a canonical stored HiddenRefPolicyBody hiding refs/heads/main.
        {
            let runtime = RuntimeProfile::production(1)
                .build()
                .expect("policy runtime");
            let cx = FsqliteCx::new();
            cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
            let auth_db = root
                .0
                .join("node")
                .join("authority.fsqlite")
                .into_os_string()
                .into_string()
                .expect("utf8 path");
            let mut store = runtime
                .block_on(FsqliteAuthorityStore::open(
                    &cx,
                    auth_db,
                    StoreInstanceId::from_raw(1),
                    AuthorityLimits::default(),
                ))
                .expect("open authority db");
            let repo_id = RepositoryId::from_bytes([0x32; 16]);
            let mut key_bytes = b"frankengit/node/head/".to_vec();
            key_bytes.extend_from_slice(repo_id.as_bytes());
            let head_key = HeadKey::new(key_bytes).expect("head key");
            let policy = HiddenRefPolicyBody {
                rules: vec![b"refs/heads/main".to_vec()],
            };
            let tx_id = TxId::from_digest(
                DigestAlgorithmId::try_new(2).expect("alg"),
                fgit_types::CANONICAL_CODEC_VERSION,
                DigestBytes::try_new(&[0x77; 32]).expect("digest"),
            );
            runtime
                .block_on(
                    fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                        &store,
                        &cx,
                        &head_key,
                        TenantId::from_bytes([0x31; 16]),
                        Some(&policy),
                        tx_id,
                    ),
                )
                .expect("publish hidden ref policy");
            runtime
                .block_on(store.close(&cx))
                .expect("close authority store");
            assert!(runtime.join_root(Duration::from_secs(5)));
        }

        let reopened = reopen(&config);
        // 8 HTTP sessions: all 4 endpoints against hidden refs/heads/main vs missing refs/heads/absent.
        let server = Server::start(reopened, &credentials_path, 8, true, false);
        let hidden_form = format!(
            "object_format={}&ref_hex={}",
            format.as_str(),
            hex(b"refs/heads/main")
        );
        let missing_form = format!(
            "object_format={}&ref_hex={}",
            format.as_str(),
            hex(b"refs/heads/absent")
        );
        for (action, extra) in [
            ("commit-diff", format!("&at_commit={main}")),
            ("whole-tree", format!("&at_commit={main}")),
            ("last-changes", format!("&start_commit={main}")),
            ("commit-range", format!("&start_commit={main}")),
        ] {
            let hidden_resp = post(
                &server.client,
                action,
                'a',
                &format!("{hidden_form}{extra}"),
                false,
            );
            let missing_resp = post(
                &server.client,
                action,
                'a',
                &format!("{missing_form}{extra}"),
                false,
            );
            status(&hidden_resp, 404);
            status(&missing_resp, 404);
            assert_eq!(
                hidden_resp.body, missing_resp.body,
                "hidden ref response must be byte-indistinguishable from missing ref on {action}"
            );
        }
        assert_eq!(server.finish().accepted_sessions(), 8);
    }
}
