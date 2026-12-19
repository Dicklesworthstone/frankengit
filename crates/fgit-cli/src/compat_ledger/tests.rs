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
    let count = std::cell::Cell::new(0);
    assert!(
        publish(&dest, &output, &|| {
            count.set(count.get() + 1);
            if count.get() == 2 {
                Err("cancelled".into())
            } else {
                Ok(())
            }
        })
        .is_err()
    );
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    publish(&dest, &output, &|| Ok(())).unwrap();
    assert!(publish(&dest, &output, &|| Ok(())).is_err());
    for (file, bytes) in output.files() {
        assert_eq!(fs::read_to_string(dest.join(file)).unwrap(), bytes);
    }
    fs::remove_dir_all(root).unwrap();
}
