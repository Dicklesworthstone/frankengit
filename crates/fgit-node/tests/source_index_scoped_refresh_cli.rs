#![forbid(unsafe_code)]
#![cfg(unix)]
//! Real fg-index-scope process over a real native fixture. No fake binary or
//! supplied index report. The Unix-only candidate directory profile is explicit.
#[path = "source_http/support.rs"]
pub mod support;
use fgit_graph::lexical::scoped::LexicalScope;
use fgit_graph::lexical::{LexicalChannel, LexicalQuery};
use fgit_types::{GitHashAlgorithm, RefName};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use support::*;

fn cli(
    root: &Scratch,
    label: &str,
    action: &str,
    format: GitHashAlgorithm,
    extra: &[String],
) -> (ExitStatus, String, String) {
    let stdout = root.0.join(format!("{label}.stdout"));
    let stderr = root.0.join(format!("{label}.stderr"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_fg-index-scope"))
        .arg(action)
        .arg(root.0.join("node"))
        .args(["31".repeat(16), "32".repeat(16)])
        .args([
            format.as_str(),
            "refs/heads/main",
            "--trusted-local",
            "--prefix",
            "dir",
        ])
        .args(extra)
        .stdin(Stdio::null())
        .stdout(fs::File::create_new(&stdout).unwrap())
        .stderr(fs::File::create_new(&stderr).unwrap())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(180) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("bounded native scoped-index command timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(fs::metadata(&stdout).unwrap().len() <= 8 * 1024 * 1024);
    assert!(fs::metadata(&stderr).unwrap().len() <= 64 * 1024);
    (
        status,
        fs::read_to_string(stdout).unwrap(),
        fs::read_to_string(stderr).unwrap(),
    )
}
// These selected fields are strictly ASCII tokens/counters, never escaped text.
fn field(json: &str, key: &str) -> String {
    let marker = format!("\"{key}\":\"");
    assert_eq!(json.matches(&marker).count(), 1, "{json}");
    json.split_once(&marker)
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0
        .to_owned()
}
fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}
fn candidate(root: &Scratch, name: &str) -> String {
    root.0
        .join("private")
        .join(name)
        .to_str()
        .unwrap()
        .to_owned()
}
fn private(root: &Scratch) {
    let path = root.0.join("private");
    fs::create_dir(&path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn scoped_unicode_spans_paging_and_partial_refresh_remain_bound_to_their_generation() {
    const PROFILE: &str = "unicode-word-postings-v1";
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        private(&root);
        let config = root.config(format);
        let text = "İSTANBUL needle";
        let (node, tip) = fixture_with_text(&root, format, config.clone(), text.as_bytes());
        let before = generation(&node);
        node.shutdown().unwrap();
        let invoke = |label: &str, op: &str, flags: &[&str]| {
            let mut options = args(&["--prefix", "alpha.txt"]);
            options.extend(args(flags));
            cli(&root, label, op, format, &options)
        };
        let success = |label: &str, op: &str, flags: &[&str]| {
            let (status, out, err) = invoke(label, op, flags);
            assert!(status.success(), "{label}: {err}");
            out
        };
        let built = success(
            "build",
            "build",
            &[
                "--candidate-file",
                &candidate(&root, "first"),
                "--token-profile",
                PROFILE,
            ],
        );
        assert!(built.contains("\"schema_version\":3"));
        assert_eq!(field(&built, "token_profile"), PROFILE);
        let first = field(&built, "index_token");
        let head = field(&built, "snapshot_token");
        let number = field(&built, "index_number");
        let commit = tip.to_string();
        let page = success(
            "page",
            "search",
            &[
                "--term",
                "needle",
                "--limit",
                "1",
                "--token-profile",
                PROFILE,
            ],
        );
        assert_eq!(field(&page, "index_token"), first);
        assert!(page.contains("\"schema_version\":3"));
        assert!(page.contains(&format!("\"path_hex\":\"{}\"", hex(b"alpha.txt"))));
        let cursor = field(&page, "next_after");
        let pins = [
            "--term",
            "needle",
            "--limit",
            "1",
            "--after",
            &cursor,
            "--index-token",
            &first,
            "--index-number",
            &number,
            "--expected-head",
            &head,
            "--expected-commit",
            &commit,
        ];
        let (status, out, err) = invoke("wrong-profile", "search", &pins);
        assert!(!status.success() && out.is_empty(), "{err}");
        let continuation = [pins.as_slice(), &["--token-profile", PROFILE]].concat();
        let last = success("last", "search", &continuation);
        assert_eq!(field(&last, "index_token"), first);
        assert!(last.contains(&format!("\"path_hex\":\"{}\"", hex(b"dir/nested.txt"))));
        assert!(last.contains("\"next_after\":null"));

        // Keep the 16-byte source and exclude the 17-byte nested document.
        let file = candidate(&root, "updated");
        let updated = success(
            "update",
            "refresh",
            &[
                "--predecessor-token",
                &first,
                "--candidate-file",
                &file,
                "--max-file-bytes",
                &text.len().to_string(),
                "--expected-head",
                &head,
                "--expected-commit",
                &commit,
            ],
        );
        let active = field(&updated, "index_token");
        assert_ne!(first, active);
        assert_eq!(field(&updated, "reused_documents"), "1");
        assert_eq!(field(&updated, "rebuilt_documents"), "0");
        let found = success(
            "content",
            "search",
            &["--term", "İSTANBUL", "--token-profile", PROFILE],
        );
        for result in [&updated, &found] {
            assert_eq!(field(result, "token_profile"), PROFILE);
            assert_eq!(field(result, "index_token"), active);
            assert!(result.contains("\"schema_version\":4"));
            assert_eq!(field(result, "omitted_files"), "1");
            assert_eq!(field(result, "omitted_source_bytes"), "17");
        }
        assert_eq!(
            field(&found, "index_profile"),
            "unicode-word-postings-omissions-v1"
        );
        assert_eq!(field(&found, "byte_offset"), "0");
        assert_eq!(field(&found, "byte_length"), "9");
        assert!(found.contains("\"page_complete\":true"));
        assert!(found.contains("\"complete_within_scope\":false"));
        assert!(found.contains(&format!(
            "\"omissions\":[{{\"path_hex\":\"{}\"",
            hex(b"dir/nested.txt")
        )));
        assert_eq!(
            success(
                "repeat",
                "search",
                &[
                    "--term-hex",
                    &hex("İSTANBUL".as_bytes()),
                    "--token-profile",
                    PROFILE,
                ]
            ),
            found
        );
        let saved = fs::read_to_string(file).unwrap();
        assert_eq!(field(&saved, "candidate"), active);
        assert!(saved.contains("\"schema_version\":1"));
        let recovered = success("recover", "recover", &["--candidate", &active]);
        assert_eq!(field(&recovered, "state"), "active");
        assert_eq!(field(&recovered, "selected_index_token"), active);
        let node = reopen(&config);
        assert_eq!(generation(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn scoped_writers_verify_streamed_omissions_without_raising_index_budgets() {
    let root = Scratch::new();
    private(&root);
    let format = GitHashAlgorithm::Sha1;
    let config = root.config(format).with_max_object_bytes(64 << 20);
    let text = vec![b'x'; (32 << 20) + 17];
    let (node, tip) = fixture_with_text(&root, format, config.clone(), &text);
    let before = generation(&node);
    node.shutdown().unwrap();

    // The fixture always selects dir/nested.txt. Select the large blob too.
    let mut predecessor = None::<String>;
    for action in ["build", "refresh"] {
        let record = candidate(&root, action);
        let mut options = args(&["--prefix", "alpha.txt", "--candidate-file", &record]);
        if let Some(token) = &predecessor {
            options.extend(args(&["--predecessor-token", token]));
        }
        for (case, extra, reason) in [
            ("default", vec![], "TooLarge"),
            (
                "total",
                vec!["--pack-max-blob-mib", "64", "--max-source-bytes", "8388608"],
                "index source bytes",
            ),
        ] {
            let mut refused = options.clone();
            refused.extend(args(&extra));
            let (status, out, err) =
                cli(&root, &format!("{action}-{case}"), action, format, &refused);
            assert!(
                !status.success() && out.is_empty() && err.contains(reason),
                "{err}"
            );
            assert!(!std::path::Path::new(&record).try_exists().unwrap());
        }
        options.extend(args(&["--pack-max-blob-mib", "64"]));
        let (status, out, err) = cli(&root, action, action, format, &options);
        assert!(status.success(), "{err}");
        assert_eq!(field(&out, "source_commit"), tip.to_string());
        assert!(out.contains("\"schema_version\":2"));
        assert!(out.contains("\"coverage_complete\":false"));
        assert_eq!(field(&out, "omitted_files"), "1");
        assert_eq!(field(&out, "omitted_source_bytes"), text.len().to_string());
        assert!(
            !fs::read_to_string(&record)
                .unwrap()
                .contains("omitted_files")
        );
        predecessor = Some(field(&out, "index_token"));
        let (status, page, err) = cli(
            &root,
            &format!("{action}-search"),
            "search",
            format,
            &args(&["--prefix", "alpha.txt", "--term", "needle"]),
        );
        assert!(status.success(), "{err}");
        assert_eq!(field(&page, "source_commit"), tip.to_string());
        assert_eq!(field(&page, "index_token"), *predecessor.as_ref().unwrap());
        assert_eq!(field(&page, "indexed_documents"), "1");
        assert!(page.contains(&format!("\"path_hex\":\"{}\"", hex(b"dir/nested.txt"))));
        assert!(page.contains(&format!(
            "\"omissions\":[{{\"path_hex\":\"{}\"",
            hex(b"alpha.txt")
        )));
        assert_eq!(field(&page, "omitted_files"), "1");
        assert_eq!(
            field(&page, "omitted_source_bytes"),
            field(&out, "omitted_source_bytes")
        );
        assert_eq!(field(&page, "source_bytes"), text.len().to_string());
        assert_eq!(field(&page, "reason"), "file_bytes");
        assert_eq!(field(&page, "limit"), "8388608");
        assert!(page.contains("\"coverage_complete\":false"));
    }
    let node = reopen(&config);
    assert_eq!(generation(&node), before);
    node.shutdown().unwrap();
}

#[test]
fn whole_lexical_activation_reports_the_omissions_of_its_own_generation() {
    let root = Scratch::new();
    let format = GitHashAlgorithm::Sha256;
    // This omission only appears during packing, after source enumeration.
    let words = (0..=32_768)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let (node, _) = fixture_with_text(&root, format, root.config(format), words.as_bytes());
    let before = generation(&node);
    node.shutdown().unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_fg-index"))
            .arg(root.0.join("node"))
            .args(["31".repeat(16), "32".repeat(16)])
            .args([format.as_str(), "refs/heads/main"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let mut predecessor = "genesis".to_owned();
    for action in ["build", "refresh"] {
        let out = run(&[action, &predecessor]);
        predecessor = field(&out, "index_token");
        let page = run(&["query", "content", "needle"]);
        assert_eq!(field(&page, "index_token"), predecessor);
        assert_eq!(field(&page, "reason"), "segment_terms");
        for report in [&out, &page] {
            assert_eq!(number(report, "schema_version"), 2);
            assert!(report.contains("\"coverage_complete\":false"));
            assert_eq!(number(report, "omitted_files"), 1);
            assert_eq!(number(report, "omitted_source_bytes"), words.len() as u64);
        }
    }
    // A rebuild changes the profile of this same head. The subsequent
    // refresh has no profile argument and must still report Unicode.
    let profile = "unicode-word-postings-v1";
    for action in ["build", "refresh"] {
        let mut flags = vec![action, predecessor.as_str()];
        if action == "build" {
            flags.extend(["--token-profile", profile]);
        }
        let out = run(&flags);
        let current = field(&out, "index_token");
        assert_ne!(predecessor, current);
        predecessor = current;
        let page = run(&["query", "content", "needle", "--token-profile", profile]);
        assert_eq!(field(&page, "index_token"), predecessor);
        assert_eq!(field(&page, "reason"), "segment_terms");
        for report in [&out, &page] {
            assert_eq!(number(report, "schema_version"), 4);
            assert_eq!(field(report, "token_profile"), profile);
            assert_eq!(number(report, "omitted_files"), 1);
            assert_eq!(number(report, "omitted_source_bytes"), words.len() as u64);
        }
    }
    let node = reopen(&root.config(format));
    assert_eq!(generation(&node), before);
    node.shutdown().unwrap();
}

#[test]
fn native_command_build_refresh_search_and_candidate_recovery_survive_reopen_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        private(&root);
        let config = root.config(format);
        let (node, source_commit) = fixture(&root, format);
        let authority_before = generation(&node);
        node.shutdown().unwrap();
        let build_record = candidate(&root, "build.json");
        let (status, built, error) = cli(
            &root,
            "build",
            "build",
            format,
            &args(&["--candidate-file", &build_record]),
        );
        assert!(status.success(), "{error}");
        assert_eq!(field(&built, "type"), "scoped_index_build");
        let predecessor = field(&built, "index_token");
        let refresh_record = candidate(&root, "refresh.json");
        let (status, refreshed, error) = cli(
            &root,
            "refresh",
            "refresh",
            format,
            &args(&[
                "--candidate-file",
                &refresh_record,
                "--predecessor-token",
                &predecessor,
                "--expected-head",
                &field(&built, "snapshot_token"),
                "--expected-commit",
                &source_commit.to_string(),
                "--max-files",
                "1",
                "--max-file-bytes",
                "17",
                "--max-source-bytes",
                "17",
            ]),
        );
        assert!(status.success(), "{error}");
        assert_eq!(field(&refreshed, "type"), "scoped_index_refresh");
        for out in [&built, &refreshed] {
            assert!(out.contains("\"schema_version\":1"));
            assert!(!out.contains("omitted_files"));
        }
        assert_eq!(
            field(&refreshed, "source_commit"),
            source_commit.to_string()
        );
        assert_eq!(
            field(&refreshed, "scope_sha256"),
            field(&built, "scope_sha256")
        );
        assert_eq!(field(&refreshed, "reused_documents"), "1");
        assert_eq!(field(&refreshed, "rebuilt_documents"), "0");
        assert_eq!(field(&refreshed, "reused_source_bytes"), "17");
        assert_eq!(field(&refreshed, "rebuilt_source_bytes"), "0");
        assert_eq!(field(&refreshed, "prior_documents_not_reused"), "0");
        assert!(refreshed.contains("\"index_published\":true"));
        assert!(refreshed.contains("\"repository_state_changed\":false"));
        assert!(refreshed.contains("\"freshness_at_delivery_claimed\":false"));
        let recorded = fs::read_to_string(&refresh_record).unwrap();
        assert_eq!(
            field(&recorded, "candidate"),
            field(&refreshed, "index_token")
        );
        assert_eq!(field(&recorded, "predecessor_token"), predecessor);
        assert!(recorded.contains("\"publication_evidence\":false"));
        assert_eq!(
            fs::metadata(&refresh_record).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let (status, recovered, error) = cli(
            &root,
            "recover",
            "recover",
            format,
            &args(&["--candidate", &field(&recorded, "candidate")]),
        );
        assert!(status.success(), "{error}");
        assert_eq!(field(&recovered, "state"), "active");
        assert_eq!(
            field(&recovered, "selected_index_token"),
            field(&refreshed, "index_token")
        );
        let (status, result, error) = cli(
            &root,
            "search",
            "search",
            format,
            &args(&["--term", "needle"]),
        );
        assert!(status.success(), "{error}");
        assert_eq!(
            field(&result, "index_token"),
            field(&refreshed, "index_token")
        );
        assert_eq!(field(&result, "indexed_documents"), "1");
        let stale_record = candidate(&root, "stale.json");
        assert!(
            !cli(
                &root,
                "stale",
                "refresh",
                format,
                &args(&[
                    "--candidate-file",
                    &stale_record,
                    "--predecessor-token",
                    &predecessor
                ])
            )
            .0
            .success()
        );
        assert!(!std::path::Path::new(&stale_record).exists());
        let node = reopen(&config);
        assert_eq!(generation(&node), authority_before);
        node.shutdown().unwrap();
    }
}

#[test]
fn native_refresh_command_never_overwrites_candidates_or_publishes_on_resource_refusal() {
    let root = Scratch::new();
    private(&root);
    let format = GitHashAlgorithm::Sha256;
    let config = root.config(format);
    let (node, _) = fixture(&root, format);
    let reference = RefName::try_new(b"refs/heads/main").unwrap();
    let scope = LexicalScope::new(&[b"dir".to_vec()]).unwrap();
    let (_, first) = node
        .runtime()
        .block_on(node.build_scoped_source_index_local_in(
            &node.outbox_delivery_context(),
            &reference,
            &scope,
            None,
            None,
            None,
            Default::default(),
        ))
        .unwrap();
    let id = first.generation_id.as_internal_object_id();
    let token = format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    );
    let before = generation(&node);
    node.shutdown().unwrap();
    let existing = candidate(&root, "occupied.json");
    fs::write(&existing, b"retain this exact diagnostic").unwrap();
    assert!(
        !cli(
            &root,
            "occupied",
            "refresh",
            format,
            &args(&["--predecessor-token", &token, "--candidate-file", &existing])
        )
        .0
        .success()
    );
    assert_eq!(
        fs::read(&existing).unwrap(),
        b"retain this exact diagnostic"
    );
    // Since b624117e a selected file above --max-file-bytes is recorded as an
    // explicit omission and the refresh publishes (docs/SCOPED_INDEX_COMMAND.md),
    // so the source-side resource refusal is the aggregate source budget, which
    // also counts reused rows.
    for (label, flag) in [
        ("source-limit", "--max-source-bytes"),
        ("read-limit", "--max-payload-bytes"),
    ] {
        let record = candidate(&root, &format!("{label}.json"));
        let (status, _, _) = cli(
            &root,
            label,
            "refresh",
            format,
            &args(&[
                "--predecessor-token",
                &token,
                "--candidate-file",
                &record,
                flag,
                "1",
            ]),
        );
        assert!(!status.success());
        assert!(!std::path::Path::new(&record).exists());
    }
    let node = reopen(&config);
    let report = node
        .runtime()
        .block_on(node.search_scoped_source_index_local_in(
            &node.request_context(),
            &reference,
            &scope,
            None,
            None,
            None,
            None,
            &LexicalQuery::new(LexicalChannel::Content, &[b"needle".to_vec()], &[]).unwrap(),
            None,
            Default::default(),
            Default::default(),
        ))
        .unwrap();
    assert_eq!(report.index.generation, first);
    assert_eq!(generation(&node), before);
    node.shutdown().unwrap();
}
