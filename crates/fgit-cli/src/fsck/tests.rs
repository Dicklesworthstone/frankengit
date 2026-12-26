use super::*;

fn oid(byte: u8, format: GitHashAlgorithm) -> GitOid {
    let width = match format {
        GitHashAlgorithm::Sha1 => 20,
        GitHashAlgorithm::Sha256 => 32,
    };
    GitOid::from_hex(format, &format!("{byte:02x}").repeat(width)).unwrap()
}

fn args(extra: &[&str]) -> Vec<String> {
    [
        "/unused",
        "11111111111111111111111111111111",
        "22222222222222222222222222222222",
        "--trusted-local",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .map(str::to_owned)
    .collect()
}

fn head(byte: u8) -> RepositoryAuthorityHeadId {
    parse_head(&format!("alg:1:{}", format!("{byte:02x}").repeat(32))).unwrap()
}

fn report() -> Report {
    Report {
        head: head(1),
        generation: 7,
        closure_root: "closure\nroot".into(),
        references: 1,
        objects: 2,
        payload_bytes: 9,
        graph: Some(GraphReport {
            objects: 2,
            references: 1,
            local_edges: 1,
            external_gitlinks: 0,
            payload_bytes: 9,
        }),
    }
}

#[test]
fn decimal_limits_reject_signs_whitespace_zero_and_overflow() {
    for text in [
        "",
        "0",
        "-1",
        "+1",
        " 1",
        "1 ",
        "1.0",
        "18446744073709551616",
    ] {
        assert!(positive(text, u64::MAX, "limit").is_err(), "{text}");
    }
    assert_eq!(positive("9", 9, "limit").unwrap(), 9);
    assert!(positive("10", 9, "limit").is_err());
}

#[test]
fn help_distinguishes_graph_integrity_from_objects_only_and_strict_fsck() {
    assert!(USAGE.contains("including\nadmitted history"));
    assert!(USAGE.contains("--objects-only"));
    assert!(USAGE.contains("not strict Git fsck"));
    assert!(USAGE.contains("not interrupt a blocking filesystem call"));
    assert!(USAGE.contains("Gitlinks are external data"));
    assert!(USAGE.contains("--max-blob-bytes"));
    assert!(USAGE.contains("omitted, blobs keep --max-object-bytes"));
    assert!(USAGE.contains("descriptor before payload reads."));
    assert!(USAGE.contains("Every success receipt satisfies blob, metadata and total"));
    assert!(USAGE.contains("without retaining complete blob bodies"));
}

#[test]
fn parser_accepts_defaults_and_every_explicit_option_together() {
    let defaults = parse(&args(&[])).unwrap();
    assert_eq!(defaults.format, GitHashAlgorithm::Sha1);
    assert_eq!(defaults.limits.objects, 100_000);
    assert_eq!(defaults.limits.bytes, 512 * MIB);
    assert_eq!(defaults.limits.object_bytes, 32 * MIB);
    assert_eq!(defaults.limits.blob_bytes, None);
    assert_eq!(defaults.limits.seconds, 300);
    assert!(!defaults.objects_only);
    assert_eq!(defaults.max_edges, 134_217_728);
    assert!(defaults.expected_head.is_none());
    let token = head_token(head(2));
    let all = args(&[
        "--object-format",
        "sha256",
        "--expected-generation",
        "3",
        "--expected-head",
        &token,
        "--max-objects",
        "2",
        "--max-bytes",
        "16",
        "--max-object-bytes",
        "8",
        "--max-blob-bytes",
        "10",
        "--timeout-secs",
        "1",
        "--max-edges",
        "4",
    ]);
    assert_eq!(all.len(), 22);
    let options = parse(&all).unwrap();
    assert_eq!(options.format, GitHashAlgorithm::Sha256);
    assert_eq!(options.expected_generation, Some(3));
    assert_eq!(options.expected_head, Some(head(2)));
    assert_eq!(options.max_edges, 4);
    assert_eq!(
        (
            options.limits.objects,
            options.limits.bytes,
            options.limits.object_bytes,
            options.limits.blob_bytes,
            options.limits.seconds
        ),
        (2, 16, 8, Some(10), 1)
    );
}

#[test]
fn parser_requires_authorization_and_rejects_duplicate_or_unknown_options() {
    let mut untrusted = args(&["--max-objects", "1"]);
    untrusted.remove(3);
    assert!(parse(&untrusted).unwrap_err().contains("--trusted-local"));
    assert!(
        parse(&args(&["--trusted-local"]))
            .unwrap_err()
            .contains("duplicate")
    );
    for (flag, value) in [
        ("--max-objects", "1"),
        ("--max-bytes", "1"),
        ("--max-object-bytes", "1"),
        ("--max-blob-bytes", "1"),
        ("--timeout-secs", "1"),
        ("--max-edges", "1"),
        ("--expected-generation", "1"),
        ("--object-format", "sha1"),
    ] {
        assert!(
            parse(&args(&[flag, value, flag, value]))
                .unwrap_err()
                .contains("duplicate"),
            "{flag}"
        );
        assert!(parse(&args(&[flag])).is_err(), "{flag}");
    }
    let token = head_token(head(1));
    assert!(
        parse(&args(&[
            "--expected-head",
            &token,
            "--expected-head",
            &token
        ]))
        .is_err()
    );
    assert!(parse(&args(&["--repair", "yes"])).is_err());
    assert!(parse(&args(&["--object-format", "md5"])).is_err());
}

#[test]
fn parser_enforces_all_numeric_and_argument_bounds() {
    for (flag, maximum) in [
        ("--max-objects", MAX_OBJECTS as u64),
        ("--max-bytes", MAX_BYTES),
        ("--max-object-bytes", 256 * MIB),
        ("--max-blob-bytes", MAX_BYTES),
        ("--timeout-secs", 86_400),
        ("--max-edges", MAX_EDGES as u64),
    ] {
        assert!(parse(&args(&[flag, &maximum.to_string()])).is_ok());
        assert!(parse(&args(&[flag, &(maximum + 1).to_string()])).is_err());
        assert!(parse(&args(&[flag, "0"])).is_err());
    }
    assert!(parse(&[]).is_err());
    let mut bad = args(&[]);
    bad[0] = String::new();
    assert!(parse(&bad).is_err());
    bad[0] = "x".repeat(8193);
    assert!(parse(&bad).is_err());
    bad = args(&[]);
    bad[1] = "not-a-tenant".into();
    assert!(parse(&bad).is_err());
    assert!(parse(&vec!["x".into(); 23]).is_err());
}

#[test]
fn snapshot_tokens_round_trip_without_accepting_ambiguous_encodings() {
    for byte in [1, 2, 255] {
        assert_eq!(parse_head(&head_token(head(byte))).unwrap(), head(byte));
    }
    for token in [
        "",
        "deadbeef",
        "alg:0:aa",
        "alg:01:aa",
        "alg:+1:aa",
        "alg:65536:aa",
        "alg:1:",
        "alg:1:a",
        "alg:1:AA",
        "alg:1:gg",
        "alg:1:aa:bb",
        "alg:1: aa",
    ] {
        assert!(parse_head(token).is_err(), "{token}");
    }
    assert!(parse_head(&format!("alg:1:{}", "ab".repeat(65))).is_err());
}

#[test]
fn complete_receipt_carries_scope_snapshot_and_escaped_strings() {
    let options = parse(&args(&[])).unwrap();
    let mut output = Vec::new();
    assert_eq!(finish(&mut output, &options, Ok(report()), None), Ok(0));
    let text = String::from_utf8(output).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.ends_with('\n'));
    for field in [
        "\"type\":\"repository_fsck\"",
        "\"authority_generation\":7",
        "\"objects_verified\":2",
        "\"payload_bytes_verified\":9",
        "\"complete\":true",
        "\"object_graph_verified\":true",
        "\"physical_orphans_scanned\":false",
        "\"node_closed\":true",
        "\"graph_profile\":\"native-closure-v1\"",
        "\"local_edges_verified\":1",
        "\"graph_acyclic\":true",
    ] {
        assert!(text.contains(field), "{field}: {text}");
    }
    assert!(text.contains(&format!(
        "\"selected_closure_root\":{}",
        quote("closure\nroot")
    )));
    assert!(text.contains(&format!(
        "\"snapshot_token\":{}",
        quote(&head_token(head(1)))
    )));
}

#[test]
fn failed_audit_or_shutdown_never_emits_a_success_receipt() {
    let options = parse(&args(&[])).unwrap();
    let mut output = Vec::new();
    let error = finish(
        &mut output,
        &options,
        Ok(report()),
        Some("close failed".into()),
    )
    .unwrap_err();
    assert!(error.contains("close failed"));
    assert!(output.is_empty());
    let error = finish(
        &mut output,
        &options,
        Err(Refusal::SnapshotChanged),
        Some("close failed".into()),
    )
    .unwrap_err();
    assert!(error.contains("authority_snapshot_changed"));
    assert!(error.contains("close failed"));
    assert!(output.is_empty());
    assert!(finish(&mut output, &options, Err(Refusal::Deadline), None).is_err());
    assert!(output.is_empty());
}

struct BrokenOutput {
    on_flush: bool,
    written: usize,
}
impl Write for BrokenOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if !self.on_flush {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        self.written += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
}

#[test]
fn write_and_flush_failures_cannot_report_success() {
    let options = parse(&args(&[])).unwrap();
    for on_flush in [false, true] {
        let mut output = BrokenOutput {
            on_flush,
            written: 0,
        };
        let error = finish(&mut output, &options, Ok(report()), None).unwrap_err();
        assert!(error.contains("fsck receipt output incomplete"));
        assert_eq!(output.written > 0, on_flush);
    }
}

#[test]
fn objects_only_is_explicit_and_cannot_accept_graph_only_options() {
    let options = parse(&args(&["--objects-only"])).unwrap();
    assert!(options.objects_only);
    assert!(parse(&args(&["--objects-only", "--objects-only"])).is_err());
    assert!(parse(&args(&["--objects-only", "--max-edges", "7"])).is_err());
    assert!(parse(&args(&["--max-edges", "7", "--objects-only"])).is_err());
    let mut bytes_report = report();
    bytes_report.graph = None;
    let mut output = Vec::new();
    assert_eq!(finish(&mut output, &options, Ok(bytes_report), None), Ok(0));
    let text = String::from_utf8(output).unwrap();
    for field in [
        "\"object_graph_verified\":false",
        "\"graph_profile\":null",
        "\"local_edges_verified\":null",
        "\"external_gitlinks\":null",
        "\"graph_acyclic\":null",
    ] {
        assert!(text.contains(field), "{field}: {text}");
    }
}

#[test]
fn absent_or_inconsistent_graph_evidence_cannot_claim_complete_default_fsck() {
    let options = parse(&args(&[])).unwrap();
    let mut cases = Vec::new();
    let mut absent = report();
    absent.graph = None;
    cases.push(absent);
    for field in 0..3 {
        let mut mismatch = report();
        let graph = mismatch.graph.as_mut().unwrap();
        match field {
            0 => graph.objects += 1,
            1 => graph.references += 1,
            _ => graph.payload_bytes += 1,
        }
        cases.push(mismatch);
    }
    for report in cases {
        let mut output = Vec::new();
        assert!(
            finish(&mut output, &options, Ok(report), None)
                .unwrap_err()
                .contains("accounting mismatch")
        );
        assert!(output.is_empty());
    }
    let objects_only = parse(&args(&["--objects-only"])).unwrap();
    let mut output = Vec::new();
    assert!(finish(&mut output, &objects_only, Ok(report()), None).is_err());
    assert!(output.is_empty());
}

#[test]
fn node_graph_refusals_preserve_budget_snapshot_and_graph_causes_without_fallback() {
    let limits = parse(&args(&[])).unwrap().limits;
    let graph_error = |error| super::graph_error(error, &limits);
    for (name, flag) in [
        ("objects", "max-objects"),
        ("object bytes", "max-object-bytes"),
        ("blob bytes", "max-blob-bytes"),
        ("payload bytes", "max-bytes"),
    ] {
        assert_eq!(
            graph_error(GraphAuditRefusal::Graph(GraphRefusal::Limit(name))),
            Refusal::Limit(flag)
        );
    }
    // Too many links also say what a link is (frankengit-p95tk).
    let links = graph_error(GraphAuditRefusal::Graph(GraphRefusal::Limit("edges")));
    let Refusal::Size { limit, detail } = &links else {
        panic!("{links}");
    };
    assert_eq!(*limit, "max-edges");
    assert!(detail.contains("too many links"), "{detail}");
    assert!(detail.contains("--max-edges"), "{detail}");
    assert_eq!(
        graph_error(GraphAuditRefusal::ExpectedHead),
        Refusal::ExpectedHead
    );
    assert_eq!(
        graph_error(GraphAuditRefusal::SnapshotChanged),
        Refusal::SnapshotChanged
    );
    assert_eq!(
        graph_error(GraphAuditRefusal::ExpectedGeneration {
            expected: 1,
            observed: 2
        }),
        Refusal::Generation {
            expected: 1,
            observed: 2
        }
    );
    let graph = GraphRefusal::MissingTarget {
        source: None,
        target: oid(9, GitHashAlgorithm::Sha1),
    };
    assert_eq!(
        graph_error(GraphAuditRefusal::Graph(graph.clone())),
        Refusal::Graph(graph.clone())
    );
    let mut output = Vec::new();
    let error = finish(
        &mut output,
        &parse(&args(&[])).unwrap(),
        Err(Refusal::Graph(graph)),
        None,
    )
    .unwrap_err();
    assert!(error.contains("graph_target_outside_selection"));
    assert!(output.is_empty());
}

/// Every row: the options of a refused run, what was too large, and the end of
/// the message. A proposed command is parsed and must allow what is needed.
#[test]
fn a_size_refusal_names_what_is_too_large_and_every_option_that_must_grow() {
    use fgit_node::source_retrieval::integrity::ObjectOverLimit;
    const TOTAL: u64 = 120 * MIB + 1_000;
    let sizes = SelectionSizes {
        largest_blob: 50 * MIB,
        largest_metadata: 900,
        payload_bytes: TOTAL,
    };
    let id = oid(9, GitHashAlgorithm::Sha1);
    let object = |payload_bytes, maximum, blob, selection| GraphAuditRefusal::ObjectOverLimit {
        object: ObjectOverLimit {
            oid: id,
            payload_bytes,
            maximum,
        },
        blob,
        selection,
    };
    let blob_text = |maximum: u64, end: &str| {
        format!("max-blob-bytes: object {id} has 52428800 bytes; the limit is {maximum}; {end}")
    };
    let rows = [
        (
            vec![],
            object(50 * MIB, 32 * MIB, true, Some(sizes)),
            blob_text(32 * MIB, "run again with --max-blob-bytes 52428800"),
        ),
        (
            vec!["--max-blob-bytes", "41943040"],
            object(50 * MIB, 40 * MIB, true, Some(sizes)),
            blob_text(40 * MIB, "run again with --max-blob-bytes 52428800"),
        ),
        (
            vec!["--max-bytes", "104857600"],
            object(50 * MIB, 32 * MIB, true, Some(sizes)),
            blob_text(
                32 * MIB,
                &format!("run again with --max-blob-bytes 52428800 --max-bytes {TOTAL}"),
            ),
        ),
        // The first file above the limit is not the largest one.
        (
            vec![],
            object(33 * MIB, 32 * MIB, true, Some(sizes)),
            format!(
                "max-blob-bytes: object {id} has 34603008 bytes; the limit is 33554432; run again with --max-blob-bytes 52428800"
            ),
        ),
        // The sizes of the other objects are not known.
        (
            vec![],
            object(50 * MIB, 32 * MIB, true, None),
            blob_text(32 * MIB, "run again with --max-blob-bytes 52428800"),
        ),
        (
            vec!["--max-blob-bytes", "52428800"],
            object(
                40 * MIB,
                32 * MIB,
                false,
                Some(SelectionSizes {
                    largest_metadata: 40 * MIB,
                    ..sizes
                }),
            ),
            format!(
                "max-object-bytes: object {id} has 41943040 bytes; the limit is 33554432; run again with --max-object-bytes 41943040"
            ),
        ),
        // No accepted value is enough, so no command is proposed.
        (
            vec![],
            object(257 * MIB, 32 * MIB, false, None),
            format!(
                "max-object-bytes: object {id} has 269484032 bytes; the limit is 33554432; --max-object-bytes would have to be 269484032, but at most 268435456 is accepted"
            ),
        ),
        (
            vec!["--max-blob-bytes", "52428800", "--max-bytes", "104857600"],
            GraphAuditRefusal::PayloadOverLimit {
                maximum: 100 * MIB,
                selection: Some(sizes),
            },
            format!(
                "max-bytes: the selected objects have {TOTAL} bytes in total; the limit is 104857600; run again with --max-bytes {TOTAL}"
            ),
        ),
        (
            vec!["--max-blob-bytes", "52428800"],
            GraphAuditRefusal::PayloadOverLimit {
                maximum: 512 * MIB,
                selection: Some(SelectionSizes {
                    payload_bytes: MAX_BYTES + 1,
                    ..sizes
                }),
            },
            format!(
                "max-bytes: the selected objects have {} bytes in total; the limit is 536870912; --max-bytes would have to be {0}, but at most {MAX_BYTES} is accepted",
                MAX_BYTES + 1
            ),
        ),
        (
            vec![],
            GraphAuditRefusal::PayloadOverLimit {
                maximum: 512 * MIB,
                selection: None,
            },
            "max-bytes".to_owned(),
        ),
    ];
    for (given, refusal, expected) in rows {
        let limits = parse(&args(&given)).unwrap().limits;
        let text = graph_error(refusal, &limits).to_string();
        assert_eq!(text, format!("audit_limit_exceeded: {expected}"));
        assert!(!text.contains("receive"), "an option of fg serve: {text}");
        if let Some((_, proposed)) = text.split_once("run again with ") {
            let words = proposed.split(' ').collect::<Vec<_>>();
            let allowed = parse(&args(&words)).unwrap().limits;
            if proposed.contains("--max-blob-bytes") {
                assert_eq!(allowed.blob_bytes, Some(50 * MIB));
            }
            if proposed.contains("--max-bytes") {
                assert_eq!(allowed.bytes, TOTAL);
            }
        }
    }
}

#[test]
fn default_and_explicit_blob_limits_reach_both_query_modes_without_widening_metadata() {
    for objects_only in [false, true] {
        let mode = if objects_only {
            vec!["--objects-only"]
        } else {
            Vec::new()
        };
        let defaults = parse(&args(&mode)).unwrap();
        assert_eq!(audit_query(&defaults).unwrap().max_blob_bytes, None);
        // The query decides which payloads are read. The node opens every
        // stored file that some option could allow, so that it can name it.
        let widest = Some(MAX_BYTES as usize);
        assert_eq!(
            node_config(&defaults).unwrap().selected_pack_blob_limit(),
            widest
        );
        for (metadata, blob) in [(2048_u64, 4096_u64), (4096, 2048)] {
            let metadata_text = metadata.to_string();
            let blob_text = blob.to_string();
            let mut extra = mode.clone();
            extra.extend_from_slice(&[
                "--max-object-bytes",
                &metadata_text,
                "--max-blob-bytes",
                &blob_text,
                "--max-bytes",
                "8192",
            ]);
            let options = parse(&args(&extra)).unwrap();
            let query = audit_query(&options).unwrap();
            assert_eq!(query.limits.max_object_bytes, metadata as usize);
            assert_eq!(query.max_blob_bytes, Some(blob));
            assert_eq!(query.limits.max_payload_bytes, 8192);
            assert_eq!(query.limits.max_objects, 100_000);
            assert_eq!(query.limits.max_edges, MAX_EDGES);
            assert_eq!(
                node_config(&options).unwrap().selected_pack_blob_limit(),
                widest
            );
        }
    }
}

#[test]
fn both_audit_modes_preserve_source_fences_and_timeout_in_the_shared_query() {
    let token = head_token(head(3));
    for objects_only in [false, true] {
        let mut extra = vec![
            "--expected-head",
            &token,
            "--expected-generation",
            "7",
            "--timeout-secs",
            "12",
            "--max-blob-bytes",
            "4096",
        ];
        if objects_only {
            extra.push("--objects-only");
        }
        let options = parse(&args(&extra)).unwrap();
        let query = audit_query(&options).unwrap();
        assert_eq!(query.expected_head, Some(head(3)));
        assert_eq!(query.expected_generation.unwrap().get(), 7);
        assert_eq!(query.timeout, Duration::from_secs(12));
        assert_eq!(query.max_blob_bytes, Some(4096));
    }
}

/// The history of this project has more than 16 GiB of uncompressed objects. The
/// refusal used to name an option that no accepted value could satisfy.
#[test]
fn a_selection_above_16_gib_gets_a_command_that_the_parser_accepts() {
    let sizes = SelectionSizes {
        largest_blob: 17 * MIB,
        largest_metadata: MIB,
        payload_bytes: 18_360_000_000,
    };
    let refusal = GraphAuditRefusal::PayloadOverLimit {
        maximum: 512 * MIB,
        selection: Some(sizes),
    };
    let text = graph_error(refusal, &Limits::default()).to_string();
    let (_, proposed) = text.split_once("run again with ").unwrap();
    assert_eq!(proposed, "--max-bytes 18360000000");
    let words = proposed.split(' ').collect::<Vec<_>>();
    assert_eq!(parse(&args(&words)).unwrap().limits.bytes, 18_360_000_000);
    // The ceiling is an option, never the default, and the help names it.
    assert_eq!(Limits::default().bytes, 512 * MIB);
    assert_eq!(USAGE.matches(&format!("<1..{MAX_BYTES}>")).count(), 2);
}

#[test]
fn blob_limits_reject_malformed_decimals_without_changing_existing_limits() {
    for value in ["-1", "+1", "1.0", " 1", "1 ", "18446744073709551616"] {
        assert!(
            parse(&args(&["--max-blob-bytes", value])).is_err(),
            "{value}"
        );
    }
    let options = parse(&args(&["--max-blob-bytes", "1099511627776"])).unwrap();
    assert_eq!(options.limits.blob_bytes, Some(MAX_BYTES));
    assert_eq!(options.limits.object_bytes, 32 * MIB);
    assert_eq!(options.limits.bytes, 512 * MIB);
}

#[test]
fn shared_node_object_failure_preserves_the_offending_identity() {
    let id = oid(9, GitHashAlgorithm::Sha256);
    let cause = fgit_node::NodeRefusal::ResourceContainment;
    let detail = cause.to_string();
    let limits = parse(&args(&[])).unwrap().limits;
    assert_eq!(
        graph_error(
            GraphAuditRefusal::Object {
                oid: id,
                cause: Box::new(cause)
            },
            &limits
        ),
        Refusal::Object { oid: id, detail }
    );
}

#[test]
fn fsck_receipt_binds_deterministic_claim_rank_and_canonical_evidence_record_id() {
    let graph_options = parse(&args(&[])).unwrap();
    let mut graph_out = Vec::new();
    assert_eq!(
        finish(&mut graph_out, &graph_options, Ok(report()), None).unwrap(),
        0
    );
    let graph_text = String::from_utf8(graph_out).unwrap();
    assert!(graph_text.contains("\"claim_rank\":\"bounded_model\""));
    assert!(graph_text.contains("\"evidence_record_id\":\"frankengit/evidence-record/"));

    let mut repeat_out = Vec::new();
    assert_eq!(
        finish(&mut repeat_out, &graph_options, Ok(report()), None).unwrap(),
        0
    );
    assert_eq!(String::from_utf8(repeat_out).unwrap(), graph_text);

    let objects_only_options = parse(&args(&["--objects-only"])).unwrap();
    let mut objects_only_report = report();
    objects_only_report.graph = None;
    let mut objects_only_out = Vec::new();
    assert_eq!(
        finish(
            &mut objects_only_out,
            &objects_only_options,
            Ok(objects_only_report),
            None
        )
        .unwrap(),
        0
    );
    let objects_only_text = String::from_utf8(objects_only_out).unwrap();
    assert!(objects_only_text.contains("\"claim_rank\":\"bounded_model\""));
    assert!(objects_only_text.contains("\"evidence_record_id\":\"frankengit/evidence-record/"));
    assert_ne!(objects_only_text, graph_text);
}
