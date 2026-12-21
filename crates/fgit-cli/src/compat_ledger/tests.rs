use super::*;

const REV: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SUITE: &str = "scripts/e2e/suites/node/stock_http_receive.sh";

fn log() -> String {
    ["run_begin", "assert", "terminal"]
        .into_iter()
        .enumerate()
        .map(|(i, kind)| {
            let mut fields = json::Object::from([
                ("schema".into(), json::text("frankengit.e2e.v1")),
                ("schema_version".into(), json::number(1)),
                ("run_id".into(), json::text("example")),
                ("script".into(), json::text(SUITE)),
                ("attempt".into(), json::number(1)),
                ("seq".into(), json::number(i as u64 + 1)),
                ("kind".into(), json::text(kind)),
                (
                    "fields".into(),
                    json::object([
                        ("oracle_pin", json::text("git-2.54.0")),
                        ("kind", json::text("e2e-binary")),
                        ("fg_sha256", json::text(digest(b"candidate"))),
                    ]),
                ),
                (
                    "env".into(),
                    json::object([
                        ("revision", json::text(REV)),
                        ("toolchain", json::text("nightly-test")),
                        ("profile", json::text("debug")),
                        ("release_profile", json::text("single-node")),
                    ]),
                ),
            ]);
            if kind == "assert" {
                fields.insert("acceptance_id".into(), json::text("A"));
                fields.insert(
                    "result".into(),
                    json::object([("status", json::text("pass"))]),
                );
            }
            if kind == "terminal" {
                fields.insert(
                    "result".into(),
                    json::object([
                        ("status", json::text("pass")),
                        ("exit_code", json::number(0)),
                    ]),
                );
                fields.insert(
                    "terminal".into(),
                    json::parse(
                        br#"{"status":"pass","first_attempt_status":"pass",
              "exit_code":0,"assertions_discovered":1,"assertion_ids":["A"],"passed_ids":["A"],
              "zero_assertions":false,"passed":1,"failed":0,"skipped":0,"unsupported":0,
              "failed_ids":[],"unsupported_ids":[],"skipped_ids":[],"error_ids":[],
              "errors":0,"timeouts":0,"cleanup_state":"ok","cleanup_failures":[],"duplicate_ids":[],
              "containment":"ok","orphans":[],"obligations_outstanding":0,"record_count":3}"#,
                    )
                    .unwrap(),
                );
            }
            Value::Object(fields).encode(8192).unwrap() + "\n"
        })
        .collect()
}

#[test]
fn focused_transport_cannot_relabel_an_earlier_event_or_a_single_check() {
    let parse = |raw: &str| receipts::parse_run(raw.as_bytes(), "one.ndjson", &|| Ok(()));
    let diagnostic = log().replace(r#""fields":{"#, r#""fields":{"focus":"ref-errors","#);
    // Scope belongs to this particular producer, not to unrelated suites.
    assert!(parse(&diagnostic).is_ok());
    let stock = diagnostic.replace(
        SUITE,
        "scripts/e2e/suites/transport/stock_transport_capabilities.sh",
    );
    let retagged = stock.replace("ref-errors", "all");
    assert!(matches!(parse(&stock), Err(e) if e.contains("focus=all")));
    assert!(matches!(parse(&retagged), Err(e) if e.contains("stock transport missing")));
}

#[test]
fn retained_run_claims_require_first_attempt_exact_pins_and_complete_counts() {
    let md = "## Git transport, object, and repository semantics\n| Surface | V1 target | Required semantics / oracle |\n| Receive | required-v1 | fixture |\n";
    let tsv = format!(
        "# franken-registry-v1\n{}\nGCM-003\tgit_semantics\tReceive\trequired-v1\treceive\tsingle-node\t{SUITE}\te2e_ndjson\tnone\tfrankengit-test\tactive\n",
        fgit_evidence::compat_ledger::COMPAT_LEDGER_HEADER.join("\t")
    );
    let target = TargetMatrix::parse_tsv_and_verify_matrix(&tsv, md).unwrap();
    let ctx = GenerationContext {
        expected_revision: REV.into(),
        expected_toolchain: "nightly-test".into(),
        selected_profile: ReleaseProfile::SingleNode,
        matrix_sha256: digest(md.as_bytes()),
        default_oracle_pin: "unobserved".into(),
        default_client_version: "unobserved".into(),
    };
    let evaluate = |raw: &str| {
        let run = receipts::parse_run(raw.as_bytes(), "run.ndjson", &|| Ok(()))?;
        let verdicts = receipts::bind(&target, vec![run], None)?;
        CompatibilityLedger::generate(&target, &ctx, &verdicts, None).map_err(|e| e.to_string())
    };
    let raw = log();
    let ledger = evaluate(&raw).unwrap();
    let claims = ledger.emit_release_claims().unwrap();
    assert_eq!(claims.claim_records.len(), 1);
    let output = render(&ledger).unwrap();
    let value = json::parse(output.json.as_bytes()).unwrap();
    let Value::Array(records) = &value.object().unwrap()["claims"] else {
        panic!("missing claims")
    };
    assert_eq!(
        records[0].object().unwrap()["frame_hex"].text(),
        Some(hex(claims.claim_records[0].frame()).as_str())
    );
    for changed in [
        raw.replace(REV, &"b".repeat(40)),
        raw.replace("single-node", "v1-full"),
        raw.replace("release_profile", "other_field"),
        raw.replace("nightly-test", "stale"),
        raw.replace(
            "\"first_attempt_status\":\"pass\"",
            "\"first_attempt_status\":\"fail\"",
        ),
        raw.replace(
            "\"obligations_outstanding\":0",
            "\"obligations_outstanding\":1",
        ),
        raw.replace("\"passed\":1", "\"passed\":0"),
        raw.replace("\"status\":\"pass\"", "\"status\":\"fail\""),
        raw.replace("\"orphans\":[]", "\"orphans\":[1]"),
    ] {
        assert_ne!(changed, raw);
        if let Ok(l) = evaluate(&changed) {
            assert!(l.emit_release_claims().is_err());
        }
    }
    for invalid in [
        raw.trim_end().to_owned(),
        raw.clone() + "{}\n",
        raw.replace("\"seq\":2", "\"seq\":1"),
        raw.replace("\"seq\":3", "\"seq\":3,\"seq\":3"),
        raw.replace("\"schema_version\":1", "\"schema_version\":2"),
        raw.replace("\"failed_ids\":[]", "\"failed_ids\":[\"A\"]"),
        raw.replacen("\"exit_code\":0", "\"exit_code\":1", 1),
        raw.replace("\"error_ids\":[]", "\"error_ids\":[\"A\"]"),
    ] {
        assert_ne!(invalid, raw);
        assert!(evaluate(&invalid).is_err());
    }
    let missing = CompatibilityLedger::generate(&target, &ctx, &[], None).unwrap();
    assert!(render(&missing).unwrap().blocked);
    let run = receipts::parse_run(raw.as_bytes(), "run.ndjson", &|| Ok(())).unwrap();
    assert!(receipts::bind(&target, vec![run.clone(), run], None).is_err());
}

#[test]
fn passing_suites_must_agree_on_one_binary_and_failed_controls_do_not_earn_credit() {
    use fgit_evidence::compat_ledger::{COMPAT_LEDGER_HEADER, CompatStatus};
    let tags = "scripts/e2e/suites/node/tag_lifecycle.sh";
    let sha256 = "scripts/e2e/suites/node/sha256_repo_roundtrip.sh";
    let md = "## Git transport, object, and repository semantics\n\
              | Surface | V1 target | Required semantics / oracle |\n\
              | Tags | required-v1 | tags |\n\
              | SHA-256 | required-v1 | sha256 |\n\
              | Certificates | planned | planned |\n\
              | Other | explicitly-out-of-scope | out |\n";
    let tsv = format!(
        "# franken-registry-v1\n{}\n\
        GCM-001\tgit_semantics\tTags\trequired-v1\ttags\tsingle-node\t{tags}\te2e_ndjson\tnone\tfg097\tactive\n\
        GCM-002\tgit_semantics\tSHA-256\trequired-v1\tobject\tsingle-node\t{sha256}\te2e_ndjson\tnone\tfg090\tactive\n\
        GCM-003\tgit_semantics\tCertificates\tplanned\tplanned_other\tnone\tnone\tnone\tnone\tfg098\tactive\n\
        GCM-004\tgit_semantics\tOther\texplicitly-out-of-scope\tout_of_scope\tnone\tnone\tnone\tnone\tfg090\tactive\n",
        COMPAT_LEDGER_HEADER.join("\t")
    );
    let target = TargetMatrix::parse_tsv_and_verify_matrix(&tsv, md).unwrap();
    let ctx = GenerationContext {
        expected_revision: REV.into(),
        expected_toolchain: "nightly-test".into(),
        selected_profile: ReleaseProfile::SingleNode,
        matrix_sha256: digest(md.as_bytes()),
        default_oracle_pin: "unobserved".into(),
        default_client_version: "unobserved".into(),
    };
    let baseline = log().replace(SUITE, tags);
    let other = log()
        .replace(SUITE, sha256)
        .replace("example", "second")
        .replace("fg_sha256", "fg_digest");
    let evaluate = |raw: &str| {
        let a = receipts::parse_run(raw.as_bytes(), "tag.ndjson", &|| Ok(()))?;
        let b = receipts::parse_run(other.as_bytes(), "sha256.ndjson", &|| Ok(()))?;
        let verdicts = receipts::bind(&target, vec![a, b], None)?;
        CompatibilityLedger::generate(&target, &ctx, &verdicts, None).map_err(|e| e.to_string())
    };
    let clean = evaluate(&baseline).unwrap();
    let bundle = clean.emit_release_claims().unwrap();
    assert_eq!(bundle.claim_records.len(), 2);
    assert_eq!(bundle.non_claimed_visible_rows.len(), 2);
    let encoded = render(&clean).unwrap();
    let json = json::parse(encoded.json.as_bytes()).unwrap();
    let Value::Array(records) = &json.object().unwrap()["claims"] else {
        panic!("expected canonical claims")
    };
    assert_eq!(records.len(), 2);
    for (row, record) in records.iter().zip(&bundle.claim_records) {
        let decoded = fgit_evidence::EvidenceRecord::decode(
            record.id(),
            record.frame(),
            fgit_codec::DecodeLimits::DEFAULT,
        )
        .unwrap();
        assert_eq!(
            row.object().unwrap()["frame_hex"].text(),
            Some(hex(decoded.frame()).as_str())
        );
    }
    let pin = digest(b"candidate");
    let mixed = baseline.replace(&pin, &digest(b"another binary"));
    assert!(matches!(evaluate(&mixed), Err(e) if e.contains("mixed producer binaries")));
    for invalid in [
        baseline.replacen(&pin, &digest(b"different event"), 1),
        baseline.replace(&pin, "short"),
        baseline.replace("fg_sha256", "no_digest"),
        baseline.replace(
            "\"fg_sha256\"",
            &format!("\"fg_digest\":\"{}\",\"fg_sha256\"", digest(b"conflict")),
        ),
        baseline.replace(
            "\"fg_sha256\"",
            &format!("\"binary_sha256\":\"{}\",\"fg_sha256\"", digest(b"other")),
        ),
    ] {
        assert!(evaluate(&invalid).is_err());
    }
    let failed = mixed.replace(
        "\"first_attempt_status\":\"pass\"",
        "\"first_attempt_status\":\"fail\"",
    );
    let regressed = evaluate(&failed).unwrap();
    assert_eq!(
        regressed.get("GCM-001").unwrap().status,
        CompatStatus::Missing
    );
    assert_eq!(
        regressed.get("GCM-002").unwrap().status,
        CompatStatus::Present
    );
    assert!(render(&regressed).unwrap().blocked);
}

#[test]
fn runner_receipt_binds_first_attempt_child_and_exact_terminal_sets() {
    use fgit_evidence::compat_ledger::VerdictKind;
    use std::fmt::Write as _;
    let target = TargetMatrix::parse_tsv_and_verify_matrix(REGISTRY, MATRIX).unwrap();
    let root = std::env::temp_dir().join(format!("fg-runner-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let receipt = root.join("receipt.ndjson");
    let dir = root.join("scripts/stock_http_receive/attempt-1");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("e2e.ndjson");
    let log = log();
    fs::write(&file, &log).unwrap();
    let quote = |path: &Path| json::text(path.to_str().unwrap()).encode(4096).unwrap();
    let id = "stock_http_receive";
    let header = format!(
        r#""schema":"frankengit.e2e.suite.v1","schema_version":1,"run_id":"run-1","env":{{"revision":"{REV}","toolchain":"nightly-test","profile":"debug"}}"#
    );
    let mut terminal = format!(
        r#"{{{header},"kind":"suite_terminal","seq":3,"status":"pass","receipt_path":{},"artifact_dir":{},"cross_script_duplicate_ids":[],"acceptance_ids":["A"],"acceptance_id_count":1"#,
        quote(&receipt),
        quote(&root),
    );
    for key in ["discovered", "selected", "started", "passed"] {
        write!(terminal, r#","{key}":["{id}"],"{key}_count":1"#).unwrap();
    }
    for key in receipts::NON_PASS_SETS.iter().copied().chain([
        "filtered",
        "manifest_required",
        "manifest_optional",
        "manifest_uncovered_areas",
    ]) {
        write!(terminal, r#","{key}":[],"{key}_count":0"#).unwrap();
    }
    let raw = format!(
        r#"{{{header},"kind":"suite_begin","seq":1,"out_dir":{},"suite_profile":"","discovered":["{id}"],"discovered_count":1}}
{{{header},"kind":"suite_script","seq":2,"script":"{SUITE}","script_id":"{id}","evidence_kind":"e2e-binary","first_attempt_disposition":"ok","attempts_run":1,"exit_code":0,"disposition":"ok","records":3,"artifact_dir":{},"log_path":{},"log_digest":"sha256:{}","assertion_ids":["A"],"passed_ids":["A"],"failed_ids":[],"skipped_ids":[],"unsupported_ids":[],"error_ids":[],"duplicate_ids":[]}}
{terminal}}}
"#,
        quote(&root),
        quote(&dir),
        quote(&file),
        digest(log.as_bytes())
    );
    let load = |raw: &str| {
        fs::write(&receipt, raw).unwrap();
        receipts::load(
            &[&receipt],
            &target,
            Instant::now() + std::time::Duration::from_secs(15),
            &|| Ok(()),
        )
    };
    let verdicts = load(&raw).unwrap();
    let row = verdicts.iter().find(|v| v.row_id == "GCM-003").unwrap();
    assert_eq!(row.verdict_kind, VerdictKind::Pass);
    assert_eq!(row.artifact_path, receipt.to_str().unwrap());
    assert_eq!(row.artifact_sha256, digest(raw.as_bytes()));
    // The optional Tier A summary shares the limit with the runner and
    // all children. An existing invalid entry is never an absent summary.
    let tier = root.join("tier_a_receipt.json");
    fs::create_dir(&tier).unwrap();
    assert!(matches!(load(&raw), Err(e) if e.contains("bounded regular file")));
    fs::remove_dir(&tier).unwrap();
    let bounded = |limit| {
        receipts::load_bounded(
            &[&receipt],
            &target,
            Instant::now() + std::time::Duration::from_secs(15),
            &|| Ok(()),
            limit,
        )
    };
    let total = raw.len() + log.len();
    assert!(bounded(total).is_ok());
    // A second selection must not reset the runner's remaining byte budget
    // or replace an earlier verdict for the same producer.
    let other = root.join("queue.ndjson");
    let queue = log.replace(SUITE, "scripts/e2e/suites/workflow/merge_queue_races.sh");
    fs::write(&other, &queue).unwrap();
    let combined = |paths: &[&Path], limit| {
        receipts::load_bounded(
            paths,
            &target,
            Instant::now() + std::time::Duration::from_secs(15),
            &|| Ok(()),
            limit,
        )
    };
    let bound = total + queue.len();
    let joined = combined(&[&receipt, &other], bound).unwrap();
    assert_eq!(joined, combined(&[&other, &receipt], bound).unwrap());
    assert!(
        joined
            .iter()
            .any(|v| v.row_id == "GCM-052" && v.artifact_sha256 == digest(queue.as_bytes()))
    );
    assert!(
        joined
            .iter()
            .any(|v| v.row_id == "GCM-003" && v.artifact_sha256 == digest(raw.as_bytes()))
    );
    assert!(
        matches!(combined(&[&receipt, &other], bound - 1), Err(e) if e.contains("bounded regular file"))
    );
    assert!(
        matches!(combined(&[&receipt, &file], total + log.len()), Err(e) if e.contains("duplicate producer"))
    );
    let mixed = queue.replace(&digest(b"candidate"), &digest(b"other candidate"));
    fs::write(&other, mixed).unwrap();
    assert!(
        matches!(combined(&[&other, &receipt], bound), Err(e) if e.contains("mixed producer binaries"))
    );
    assert!(
        matches!(combined(&[receipt.as_path(); receipts::MAX_RUNS + 1], usize::MAX), Err(e) if e.contains("receipt file limit"))
    );
    assert!(matches!(bounded(total - 1), Err(e) if e.contains("bounded regular file")));
    fs::write(&tier, b"{}").unwrap();
    assert!(matches!(bounded(total + 1), Err(e) if e.contains("bounded regular file")));
    // With exactly two bytes left, the summary reaches the schema parser.
    assert!(matches!(bounded(total + 2), Err(e) if e.contains("invalid schema")));
    fs::remove_file(&tier).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("absent"), &tier).unwrap();
        assert!(matches!(load(&raw), Err(e) if e.contains("bounded regular file")));
        fs::remove_file(&tier).unwrap();
    }
    assert!(bounded(total).is_ok());
    let scoped = raw
        .replace(r#""suite_profile":"""#, r#""suite_profile":"single-node""#)
        .replace(
            r#""manifest_required":[],"manifest_required_count":0"#,
            r#""manifest_required":["stock_http_receive"],"manifest_required_count":1"#,
        )
        .replace(
            r#""manifest_uncovered_areas":[],"manifest_uncovered_areas_count":0"#,
            r#""manifest_uncovered_areas":["browser"],"manifest_uncovered_areas_count":1"#,
        );
    assert!(load(&scoped).is_ok());
    assert!(load(&scoped.replace("single-node", "v1-full")).is_err());
    assert!(
        load(&scoped.replace(
            "\"manifest_required_count\":1",
            "\"manifest_required_count\":0"
        ))
        .is_err()
    );
    for invalid in [
        raw.replace(
            r#""first_attempt_disposition":"ok""#,
            r#""first_attempt_disposition":"failed""#,
        ),
        raw.replace(r#""passed_count":1"#, r#""passed_count":2"#),
        raw.replace(r#""passed_ids":["A"]"#, r#""passed_ids":["B"]"#),
        raw.replace(r#""acceptance_ids":["A"]"#, r#""acceptance_ids":["B"]"#),
        raw.replace(r#""status":"pass""#, r#""status":"fail""#),
        raw.replace(r#""flaky":[]"#, r#""flaky":["stock_http_receive"]"#),
        raw.replace(
            r#""script_id":"stock_http_receive""#,
            r#""script_id":"other""#,
        ),
        raw.replace("attempt-1", "attempt-2"),
        raw.replace("stock_http_receive", "../stock_http_receive"),
        raw.replacen("run-1", "run-2", 1),
        raw.replace("nightly-test", "other"),
        raw.replace("e2e-binary", "static-check"),
        raw.trim_end().to_owned(),
        raw.clone() + "{}\n",
    ] {
        assert_ne!(raw, invalid);
        assert!(load(&invalid).is_err());
    }
    fs::write(&file, log.replace("example", "changed")).unwrap();
    assert!(matches!(load(&raw), Err(e) if e.contains("child log digest")));
    fs::write(&file, &log).unwrap();
    let full_id = "suites-node-stock_http_receive";
    let full_dir = root.join("scripts").join(full_id).join("attempt-1");
    fs::create_dir_all(&full_dir).unwrap();
    let full_path = full_dir.join("e2e.ndjson");
    fs::copy(&file, &full_path).unwrap();
    let absolute = scoped
        .replace(
            "\"out_dir\":",
            "\"suite_dir\":\"/checkout/scripts/e2e/suites\",\"out_dir\":",
        )
        .replace(&quote(&file), &quote(&full_path))
        .replace(&quote(&dir), &quote(&full_dir))
        .replace(&format!("\"{id}\""), &format!("\"{full_id}\""))
        .replace(SUITE, &format!("/checkout/{SUITE}"));
    assert!(load(&absolute).is_ok());
    assert!(
        load(&absolute.replace(
            "/checkout/scripts/e2e/suites/node",
            "/other/scripts/e2e/suites/node"
        ))
        .is_err()
    );
    #[cfg(unix)]
    {
        let link = root.join("scripts/aliased");
        std::os::unix::fs::symlink(&dir, link).unwrap();
        let aliased = raw
            .replace("stock_http_receive/attempt-1", "aliased/attempt-1")
            .replace("\"stock_http_receive\"", "\"aliased\"");
        assert!(matches!(load(&aliased), Err(e) if e.contains("child directory")));
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn interrupted_publication_leaves_no_partial_bundle() {
    let root = std::env::temp_dir().join(format!("fg-compat-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let dest = root.join("result");
    let output = Output {
        tsv: "a".into(),
        json: "b".into(),
        markdown: "c".into(),
        blocked: true,
    };
    // Cancel before staging, before each file, then after the staged
    // directory has been synced but before the publishing rename.
    for cancel_at in 1..=output.files().len() + 2 {
        let count = std::cell::Cell::new(0);
        let error = publish(&dest, &output, &|| {
            count.set(count.get() + 1);
            if count.get() == cancel_at {
                Err("cancelled".into())
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(error, "cancelled");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }
    publish(&dest, &output, &|| Ok(())).unwrap();
    assert!(publish(&dest, &output, &|| Ok(())).is_err());
    for (file, bytes) in output.files() {
        assert_eq!(fs::read_to_string(dest.join(file)).unwrap(), bytes);
    }
    fs::remove_dir_all(root).unwrap();
}
