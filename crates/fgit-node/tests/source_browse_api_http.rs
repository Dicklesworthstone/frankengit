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
pub mod support;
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
        let _ = credentials(&node, &credentials_path);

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
                let _ = std::fmt::Write::write_fmt(&mut commit_body, format_args!("parent {p}\n"));
            }
            let _ = std::fmt::Write::write_fmt(
                &mut commit_body,
                format_args!(
                    "author Scale <scale@example.invalid> {} +0000\ncommitter Scale <scale@example.invalid> {} +0000\n\nstep {step}\n",
                    1_700_000_000 + step,
                    1_700_000_000 + step
                ),
            );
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
        let _ = credentials(&node, &credentials_path);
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
                let _ = std::fmt::Write::write_fmt(&mut form, format_args!("&cursor={c}"));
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
        let _ = credentials(&node, &credentials_path);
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
        // 12 HTTP sessions: all 6 endpoints against hidden refs/heads/main vs missing refs/heads/absent.
        let server = Server::start(reopened, &credentials_path, 12, true, false);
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
            ("commit-diffs", format!("&commit={main}")),
            ("whole-tree", format!("&at_commit={main}")),
            ("blobs", format!("&path_hex={}", hex(b"README.md"))),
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
        assert_eq!(server.finish().accepted_sessions(), 12);
    }
}

fn decode_base64(input: &str) -> Vec<u8> {
    let val = |b: u8| -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 byte {b}"),
        }
    };
    let bytes = input.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "base64 length must be multiple of 4");
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0]);
        let b = val(chunk[1]);
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]);
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]);
                out.push((c << 6) | d);
            }
        }
    }
    out
}

#[test]
fn batch_blobs_and_commit_diffs_paginate_and_enforce_bounds_in_sha1_and_sha256() {
    use fgit_crypto::{GitObjectKind, git_object_id};

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let (node, main) = fixture(&root, format);
        let credentials_path = root.0.join("credentials");
        let _ = credentials(&node, &credentials_path);

        // 13 HTTP sessions across blobs + commit-diffs positive, pagination, and negative checks.
        let server = Server::start(node, &credentials_path, 13, true, false);
        let base_form = common(format);

        // 1. Discover head + parent commit via commit-range.
        let range = post(&server.client, "commit-range", 'a', &base_form, false);
        status(&range, 200);
        let head = token(&range);
        let commits = collect_all_field_values(&range.body, "object_id");
        assert_eq!(commits.len(), 2);
        let tip = &commits[0];
        let parent = &commits[1];
        assert_eq!(tip, &main.to_string());

        // 2. Batch blobs: fetch valid blobs (nested, empty, executable) + missing + directory +
        //    gitlink + symlink-traversal in ONE call, verifying exact decoded bytes!
        let nested_hex = hex(b"dir/nested.txt");
        let empty_hex = hex(b"empty");
        let run_hex = hex(b"run");
        let dir_hex = hex(b"dir");
        let gitlink_hex = hex(b"module");
        let symlink_escape_hex = hex(b"link/nested.txt");
        let missing_hex = hex(b"does/not/exist.txt");
        let blobs_form = format!(
            "{base_form}&expected_head={head}&expected_commit={tip}\
             &path_hex={missing_hex}&path_hex={dir_hex}&path_hex={gitlink_hex}\
             &path_hex={symlink_escape_hex}&path_hex={nested_hex}&path_hex={empty_hex}&path_hex={run_hex}"
        );
        let batch_blobs = post(&server.client, "blobs", 'a', &blobs_form, false);
        status(&batch_blobs, 200);
        assert_eq!(text(&batch_blobs.body, "type"), "source_blobs");
        assert!(batch_blobs.body.contains("\"next_index\":null"));
        assert!(batch_blobs.body.contains("\"status\":\"not_found\""));
        assert_eq!(
            batch_blobs
                .body
                .matches("\"status\":\"not_a_blob\"")
                .count(),
            3,
            "dir, gitlink, and symlink traversal must all report not_a_blob"
        );
        let b64_payloads = collect_all_field_values(&batch_blobs.body, "content_base64");
        assert_eq!(b64_payloads.len(), 3);
        assert_eq!(decode_base64(&b64_payloads[0]), b"needle in nested\n");
        assert_eq!(decode_base64(&b64_payloads[1]), b"");
        assert_eq!(decode_base64(&b64_payloads[2]), b"#!/bin/sh\nneedle\n");

        // 3. Batch blobs byte-budget pagination: max_total_bytes=1 stops cleanly after blob 0!
        let two_blobs = format!(
            "{base_form}&expected_head={head}&expected_commit={tip}&max_total_bytes=1&path_hex={nested_hex}&path_hex={run_hex}"
        );
        let page1 = post(&server.client, "blobs", 'a', &two_blobs, false);
        status(&page1, 200);
        assert!(page1.body.contains("\"next_index\":1"));
        assert_eq!(
            collect_all_field_values(&page1.body, "content_base64").len(),
            1
        );

        // Resume at index 1 delivers the second blob with next_index: null.
        let page2 = post(
            &server.client,
            "blobs",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_commit={tip}&max_total_bytes=1&path_hex={run_hex}"
            ),
            false,
        );
        status(&page2, 200);
        assert!(page2.body.contains("\"next_index\":null"));
        let page2_b64 = collect_all_field_values(&page2.body, "content_base64");
        assert_eq!(page2_b64.len(), 1);
        assert_eq!(decode_base64(&page2_b64[0]), b"#!/bin/sh\nneedle\n");

        // 4. Batch blobs per-blob max_blob_bytes marks oversized item status="too_large".
        let too_big = post(
            &server.client,
            "blobs",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_commit={tip}&max_blob_bytes=1&path_hex={nested_hex}"
            ),
            false,
        );
        status(&too_big, 200);
        assert!(too_big.body.contains("\"status\":\"too_large\""));

        // 5. Batch blobs refuses path traversal (`..`) with 400.
        let bad_path = post(
            &server.client,
            "blobs",
            'a',
            &format!("{base_form}&path_hex={}", hex(b"../escape")),
            false,
        );
        status(&bad_path, 400);

        // 6. Batch commit-diffs: diff BOTH commits in ONE request!
        let batch_diffs = post(
            &server.client,
            "commit-diffs",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_ref_tip={tip}&commit={tip}&commit={parent}"
            ),
            false,
        );
        status(&batch_diffs, 200);
        assert_eq!(text(&batch_diffs.body, "type"), "source_commit_diffs");
        assert!(batch_diffs.body.contains("\"next_index\":null"));
        assert!(batch_diffs.body.contains("\"listed_only\":false"));
        let diff_commits = collect_all_field_values(&batch_diffs.body, "commit");
        assert_eq!(diff_commits, vec![tip.clone(), parent.clone()]);

        // 7. Batch commit-diffs with tight max_file_lines=1 falls back in-batch to listed_only=true
        //    with concrete changed paths (too_many_paths=false, non-empty entries).
        let fallback_diffs = post(
            &server.client,
            "commit-diffs",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_ref_tip={tip}&max_file_lines=1&fallback_paths_only=true&commit={tip}&commit={parent}"
            ),
            false,
        );
        status(&fallback_diffs, 200);
        assert!(fallback_diffs.body.contains("\"listed_only\":true"));
        assert!(fallback_diffs.body.contains("\"paths_only\":true"));
        assert!(
            fallback_diffs.body.contains("\"too_many_paths\":false"),
            "listed-only fallback must NOT degrade to too_many_paths: {}",
            fallback_diffs.body
        );
        assert!(!fallback_diffs.body.contains("\"too_many_paths\":true"));
        let fallback_paths = collect_all_field_values(&fallback_diffs.body, "path_hex");
        assert!(
            fallback_paths.contains(&hex(b"alpha.txt")) && fallback_paths.contains(&nested_hex),
            "listed-only fallback must retain changed paths, got {fallback_paths:?}"
        );

        // 8. Batch commit-diffs with fallback_paths_only=false refuses 413 on line overflow.
        let strict_diffs = post(
            &server.client,
            "commit-diffs",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_ref_tip={tip}&max_file_lines=1&fallback_paths_only=false&commit={tip}&commit={parent}"
            ),
            false,
        );
        status(&strict_diffs, 413);

        // 9. Batch commit-diffs output-byte pagination stops cleanly at commit boundary (next_index=1)!
        let diff_page1 = post(
            &server.client,
            "commit-diffs",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_ref_tip={tip}&max_batch_output_bytes=1&commit={tip}&commit={parent}"
            ),
            false,
        );
        status(&diff_page1, 200);
        assert!(diff_page1.body.contains("\"next_index\":1"));
        assert_eq!(
            collect_all_field_values(&diff_page1.body, "commit"),
            vec![tip.clone()]
        );

        // Resume at commit 1 completes cleanly with next_index: null.
        let diff_page2 = post(
            &server.client,
            "commit-diffs",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_ref_tip={tip}&max_batch_output_bytes=1&commit={parent}"
            ),
            false,
        );
        status(&diff_page2, 200);
        assert!(diff_page2.body.contains("\"next_index\":null"));
        assert_eq!(
            collect_all_field_values(&diff_page2.body, "commit"),
            vec![parent.clone()]
        );

        // 10. Batch commit-diffs refuses unreachable/unknown commit with 404.
        let bogus_oid = git_object_id(format, GitObjectKind::Commit, b"unreachable-commit");
        let unreachable = post(
            &server.client,
            "commit-diffs",
            'a',
            &format!("{base_form}&commit={bogus_oid}"),
            false,
        );
        status(&unreachable, 404);

        // 11. Batch commit-diffs with max_blob_bytes=1 degrades cleanly to listed_only=true
        //     with too_many_paths=false and concrete changed paths (header-first non-decompression
        //     is mutation-pinned in treefs_workspace::source_browse_api::tests).
        let blob_limit_diffs = post(
            &server.client,
            "commit-diffs",
            'a',
            &format!(
                "{base_form}&expected_head={head}&expected_ref_tip={tip}&max_blob_bytes=1&fallback_paths_only=true&commit={tip}"
            ),
            false,
        );
        status(&blob_limit_diffs, 200);
        assert!(blob_limit_diffs.body.contains("\"listed_only\":true"));
        assert!(blob_limit_diffs.body.contains("\"paths_only\":true"));
        assert!(blob_limit_diffs.body.contains("\"too_many_paths\":false"));
        assert!(!blob_limit_diffs.body.contains("\"too_many_paths\":true"));
        let blob_limit_paths = collect_all_field_values(&blob_limit_diffs.body, "path_hex");
        assert!(
            blob_limit_paths.contains(&hex(b"alpha.txt")) && blob_limit_paths.contains(&nested_hex),
            "blob-limit fallback must list changed paths, got {blob_limit_paths:?}"
        );

        assert_eq!(server.finish().accepted_sessions(), 13);
    }
}

#[test]
fn source_scopes_and_lfs_write_vs_source_read_quotas_are_enforced_over_http() {
    use fgit_crypto::sha256_digest;
    use fgit_types::PrincipalId;

    let root = Scratch::new();
    let format = GitHashAlgorithm::Sha1;
    let lfs_root = root.0.join("lfs");
    std::fs::create_dir(&lfs_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lfs_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let lfs_root = std::fs::canonicalize(&lfs_root).unwrap_or(lfs_root);
    let config = root.config(format).with_http_lfs_root(lfs_root);
    let (node, main) = fixture_with_config(&root, format, config);
    let credentials_path = root.0.join("credentials-v4");
    let header = format!(
        "frankengit-http-credentials-v4 {} {} {}\n",
        fgit_types::TenantId::from_bytes([0x31; 16]),
        fgit_types::RepositoryId::from_bytes([0x32; 16]),
        node.repository_incarnation_id()
    );
    let v4_row = |token: char, principal: PrincipalId, scopes: &str| {
        format!(
            "{} {principal} {scopes} all token never\n",
            hex(&sha256_digest(token.to_string().repeat(64).as_bytes()))
        )
    };
    let reader_only = PrincipalId::from_bytes([0x51; 16]);
    let history_only = PrincipalId::from_bytes([0x52; 16]);
    let dual_writer = PrincipalId::from_bytes([0x53; 16]);
    replace(
        &credentials_path,
        &(header
            + &v4_row('1', reader_only, "source-read")
            + &v4_row('2', history_only, "source-history-read")
            + &v4_row('3', dual_writer, "read,lfs-write")),
    );

    // 4 scope checks + 121 LFS upload-batch requests + 10 source/blobs reads = 135 HTTP sessions.
    let server = Server::start(node, &credentials_path, 135, true, false);
    let base_form = common(format);
    let blobs_form = format!("{base_form}&path_hex={}", hex(b"alpha.txt"));
    let diffs_form = format!("{base_form}&commit={main}");

    // 1. Scope split over real HTTP:
    //    - source-read ('1') grants /source/blobs (200) but refuses /source/commit-diffs (403);
    //    - source-history-read ('2') grants /source/commit-diffs (200) but refuses /source/blobs (403).
    status(&post(&server.client, "blobs", '1', &blobs_form, false), 200);
    status(
        &post(&server.client, "commit-diffs", '1', &diffs_form, false),
        403,
    );
    status(
        &post(&server.client, "commit-diffs", '2', &diffs_form, false),
        200,
    );
    status(&post(&server.client, "blobs", '2', &blobs_form, false), 403);

    // 2. Quota split over real production Profile:
    //    - 120 sequential LFS upload-batch requests succeed (200);
    //    - request #121 refuses 429 lfs_rate_limited;
    //    - the SAME principal ('3') continues succeeding on /source/blobs past #120!
    let lfs_oid = hex(&sha256_digest(b"quota-check-payload"));
    let lfs_body =
        format!("{{\"operation\":\"upload\",\"objects\":[{{\"oid\":\"{lfs_oid}\",\"size\":19}}]}}");
    let lfs_headers = format!(
        "Content-Type: application/vnd.git-lfs+json\r\nAccept: application/vnd.git-lfs+json\r\nContent-Length: {}\r\n",
        lfs_body.len()
    );
    for i in 1..=120 {
        let reply = exchange(
            &server.client,
            &request(
                &server.client,
                "/info/lfs/objects/batch",
                '3',
                &lfs_headers,
                lfs_body.as_bytes(),
            ),
            true,
        );
        assert_eq!(
            reply.status, 200,
            "LFS upload-batch #{i} must succeed: {}",
            reply.raw
        );
    }
    let denied = exchange(
        &server.client,
        &request(
            &server.client,
            "/info/lfs/objects/batch",
            '3',
            &lfs_headers,
            lfs_body.as_bytes(),
        ),
        true,
    );
    status(&denied, 429);
    assert!(
        denied.body.contains("lfs_rate_limited"),
        "121st LFS upload-batch must return lfs_rate_limited, got: {}",
        denied.body
    );

    for i in 1..=10 {
        let read_reply = post(&server.client, "blobs", '3', &blobs_form, false);
        assert_eq!(
            read_reply.status, 200,
            "source/blobs read #{i} after LFS write quota exhaustion must succeed: {}",
            read_reply.raw
        );
    }

    assert_eq!(server.finish().accepted_sessions(), 135);
}
