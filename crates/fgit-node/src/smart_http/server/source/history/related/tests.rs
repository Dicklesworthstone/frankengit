use super::super::{GitObjectKind, HttpLimits, git_object_id};
use super::*;
use fgit_forge::history::related::RelatedFile;
use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes};
use fgit_wire::smart_http::head;

fn form(format: GitHashAlgorithm) -> String {
    format!(
        "object_format={}&ref=refs/heads/main&path_hex=74657874",
        format.as_str()
    )
}

fn head_id() -> RepositoryAuthorityHeadId {
    RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(1).unwrap(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[0x31; 32]).unwrap(),
    )
}

fn sample(format: GitHashAlgorithm) -> (RelatedCommand, RelatedReport) {
    let tip = git_object_id(format, GitObjectKind::Commit, b"renderer fixture tip");
    let witness = git_object_id(format, GitObjectKind::Commit, b"renderer fixture witness");
    let tree = git_object_id(format, GitObjectKind::Tree, b"renderer fixture tree");
    let blob = git_object_id(format, GitObjectKind::Blob, b"renderer fixture blob");
    let command = RelatedCommand::parse(form(format).as_bytes(), format).unwrap();
    let report = RelatedReport {
        tip,
        tree,
        seed_paths: vec![b"text".to_vec()],
        files: vec![RelatedFile {
            path: b"dir/\xff".to_vec(),
            blob,
            mode: 0o100755,
            shared_commits: 1,
            witness_commits: vec![witness],
        }],
        total_related_files: 1,
        analyzed_commits: 2,
        visited_commits: 2,
        visited_trees: 2,
        visited_tree_entries: 4,
        work_units: 20,
        history_complete: true,
    };
    (command, report)
}

#[test]
fn related_forms_preserve_raw_paths_and_apply_closed_bounded_selection() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let base = form(format);
        let parsed = RelatedCommand::parse(
            format!("{base}&path_hex=6469722fff&max_commits=2&limit=1").as_bytes(),
            format,
        )
        .unwrap();
        assert_eq!(
            parsed.options.seed_paths,
            [b"text".to_vec(), b"dir/\xff".to_vec()]
        );
        assert_eq!(parsed.options.max_commits, 2);
        assert_eq!(parsed.options.max_results, 1);
        let raw = base.replace("ref=refs/heads/main", "ref_hex=726566732f68656164732fff");
        assert_eq!(
            RelatedCommand::parse(raw.as_bytes(), format)
                .unwrap()
                .selection
                .reference
                .as_bytes(),
            b"refs/heads/\xff"
        );
        for suffix in [
            "&limit=0",
            "&limit=33",
            "&max_commits=0",
            "&max_commits=101",
            "&limit=1&limit=1",
            "&path_hex=00",
            "&path_hex=2e2e2f61",
            "&path_hex=FF",
            "&path_hex=f",
            "&path_hex=2f61",
            "&path_hex=612f",
            "&path_hex=612f2f62",
            "&after=0",
            "&first_parent=true",
            "&principal=admin",
            "&max_tree_entries=0",
            "&max_cached_bytes=33554433",
            "&max_work_units=1000001",
            "&max_metadata_bytes=4194305",
        ] {
            assert!(
                RelatedCommand::parse((base.clone() + suffix).as_bytes(), format).is_err(),
                "{suffix}"
            );
        }
        assert!(
            RelatedCommand::parse(base.replace("&path_hex=74657874", "").as_bytes(), format)
                .is_err()
        );
        assert!(
            RelatedCommand::parse(
                format!(
                    "{base}&expected_commit={}",
                    "0".repeat(format.digest_len() * 2)
                )
                .as_bytes(),
                format
            )
            .is_err()
        );
        let sixteen = base.clone() + &"&path_hex=61".repeat(15);
        assert_eq!(
            RelatedCommand::parse(sixteen.as_bytes(), format)
                .unwrap()
                .options
                .seed_paths
                .len(),
            16
        );
        assert!(RelatedCommand::parse((sixteen + "&path_hex=61").as_bytes(), format).is_err());
    }
}

#[test]
fn related_route_is_a_history_read_and_cannot_accept_mutation_envelopes() {
    for (method, target, accepted) in [
        ("POST", "/repo.git/api/v1/source/related", true),
        ("GET", "/repo.git/api/v1/source/related", false),
        ("POST", "/repo.git/api/v1/source/related?limit=1", false),
    ] {
        let bytes = format!(
            "{method} {target} HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1\r\n\r\n"
        );
        let envelope = head::parse(bytes.as_bytes(), HttpLimits::default())
            .unwrap()
            .unwrap();
        let request = super::super::super::Request::parse(&envelope);
        assert_eq!(request.is_ok(), accepted);
        if let Ok(request) = request {
            assert!(!request.is_mutation());
            assert!(request.requires_history_read());
            assert_eq!(
                request.agent_operation(),
                Some(fgit_identity::agent::SOURCE_HISTORY_READ)
            );
        }
    }
}

#[test]
fn inconsistent_counts_modes_witnesses_and_selections_refuse() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (command, report) = sample(format);
        assert!(validate_report(&report, &command.options, format, &mut || true).is_ok());
        let mut invalid = Vec::new();
        let mut changed = report.clone();
        changed.history_complete = false;
        invalid.push(changed);
        let mut changed = report.clone();
        changed.visited_commits += 1;
        invalid.push(changed);
        let mut changed = report.clone();
        changed.files[0].mode = 0o120000;
        invalid.push(changed);
        let mut changed = report.clone();
        changed.files[0].path = b"text".to_vec();
        invalid.push(changed);
        let mut changed = report.clone();
        changed.files[0].path = b"../outside".to_vec();
        invalid.push(changed);
        let mut changed = report.clone();
        changed.files[0].shared_commits += 1;
        invalid.push(changed);
        let mut changed = report.clone();
        let witness = changed.files[0].witness_commits[0];
        changed.files[0].witness_commits.push(witness);
        changed.files[0].shared_commits = 2;
        invalid.push(changed);
        let mut changed = report.clone();
        changed.total_related_files += 1;
        invalid.push(changed);
        let mut changed = report.clone();
        changed.seed_paths = vec![b"other".to_vec()];
        invalid.push(changed);
        for changed in invalid {
            assert!(validate_report(&changed, &command.options, format, &mut || true).is_err());
        }
        assert!(validate_report(&report, &command.options, format, &mut || false).is_err());
    }
}

#[test]
fn related_json_preserves_evidence_pins_and_output_cancellation_bounds() {
    use fgit_types::{RepositoryId, TenantId};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let path = std::env::temp_dir().join(format!(
            "fg-related-http-render-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let (node, _) = OneNode::init(
            crate::NodeConfig::new(
                path.clone(),
                TenantId::from_bytes([0x33; 16]),
                RepositoryId::from_bytes([0x34; 16]),
            )
            .with_object_format(format)
            .with_worker_threads(2),
        )
        .unwrap();
        let (mut command, mut report) = sample(format);
        let body = render(
            &node,
            &command,
            head_id(),
            &report,
            MAX_REPLY_BYTES,
            &mut || true,
        )
        .unwrap();
        for field in [
            "\"type\":\"source_related\"",
            "\"profile\":\"source-first-parent-cochange-v1\"",
            "\"advisory\":true",
            "\"read_only\":true",
            "\"transaction_created\":false",
            "\"published\":false",
            "\"path_hex\":\"6469722fff\"",
            "\"mode\":\"100755\"",
            "\"shared_commits\":1",
            "\"history_complete\":true",
            "\"results_truncated\":false",
        ] {
            assert!(body.contains(field), "{field}");
        }
        assert!(body.contains(&format!(
            "\"witness_commits\":[\"{}\"]",
            report.files[0].witness_commits[0]
        )));
        assert_eq!(
            render(&node, &command, head_id(), &report, body.len(), &mut || {
                true
            })
            .unwrap(),
            body
        );
        assert!(
            render(
                &node,
                &command,
                head_id(),
                &report,
                body.len() - 1,
                &mut || true
            )
            .is_err()
        );
        assert!(
            render(
                &node,
                &command,
                head_id(),
                &report,
                MAX_REPLY_BYTES,
                &mut || false
            )
            .is_err()
        );
        command.selection.expected_commit = Some(report.files[0].witness_commits[0]);
        assert!(
            render(
                &node,
                &command,
                head_id(),
                &report,
                MAX_REPLY_BYTES,
                &mut || true
            )
            .is_err()
        );
        command.selection.expected_commit = Some(report.tip);
        command.options.max_results = 1;
        report.total_related_files = 2;
        let truncated = render(
            &node,
            &command,
            head_id(),
            &report,
            MAX_REPLY_BYTES,
            &mut || true,
        )
        .unwrap();
        assert!(truncated.contains("\"results_truncated\":true"));
        assert!(truncated.contains("\"history_complete\":true"));
        node.shutdown().unwrap();
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn shared_subtrees_can_yield_more_paths_than_distinct_loaded_tree_entries() {
    let format = GitHashAlgorithm::Sha1;
    let (mut command, mut report) = sample(format);
    command.options.max_results = 1;
    // Shared immutable subtrees can occur at many distinct current paths.
    // The unique-metadata counter is not a bound on the number of paths.
    report.total_related_files = 7;
    report.visited_tree_entries = 6;
    assert!(validate_report(&report, &command.options, format, &mut || true).is_ok());
}
