#![forbid(unsafe_code)]
//! Real command boundaries for the registered matrix. Empty and synthetic
//! producer inputs exercise the decision logic only. Neither qualifies a release.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use fgit_codec::{DecodeLimits, decode_body};
use fgit_crypto::{lowercase_hex, sha256_digest};
use fgit_evidence::EvidenceRecord;
use fgit_evidence::compat_ledger::{ReleaseProfile, TargetMatrix};
use fgit_schema::json::{self, Value, number, object, text};

const STOCK: &str = "scripts/e2e/suites/transport/stock_transport_capabilities.sh";

#[test]
fn missing_receipts_are_blocked_and_verify_never_repairs_changed_output() {
    let root = std::env::temp_dir().join(format!("fg-compat-cli-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let input = root.join("inputs");
    fs::create_dir(&input).unwrap();
    let registry =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../registries/compatibility_ledger.tsv");
    for (width, profile) in [(40, "single-node"), (64, "v1-full")] {
        let out = root.join(profile);
        let run = |operation: &str| {
            Command::new(env!("CARGO_BIN_EXE_fg"))
                .args([
                    "compat-ledger",
                    operation,
                    "--profile",
                    profile,
                    "--revision",
                    &"a".repeat(width),
                    "--registry",
                ])
                .arg(&registry)
                .arg("--receipts")
                .arg(&input)
                .arg("--out")
                .arg(&out)
                .output()
                .unwrap()
        };
        let generate = run("generate");
        assert_eq!(generate.status.code(), Some(1), "{generate:?}");
        let summary = json::parse(&generate.stdout).unwrap();
        assert_eq!(
            summary.object().unwrap()["result"].text(),
            Some("release_gate_blocked")
        );
        let claims = fs::read(out.join("claims.json")).unwrap();
        let doc = json::parse_with(
            &claims,
            json::Limits {
                nodes: 32768,
                input: 1024 * 1024,
                ..json::REQUEST_LIMITS
            },
        )
        .unwrap();
        assert_eq!(doc.object().unwrap()["blocked"], Value::Bool(true));
        assert_eq!(doc.object().unwrap()["claims"], Value::Array(vec![]));
        let verify = run("verify");
        assert_eq!(verify.status.code(), Some(1));
        assert_eq!(verify.stdout, generate.stdout);
        let ledger = out.join("ledger.tsv");
        fs::write(&ledger, "optimistic hand edit").unwrap();
        let changed = run("verify");
        assert_eq!(changed.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&changed.stderr).contains("projection_mismatch"));
        assert_eq!(fs::read_to_string(&ledger).unwrap(), "optimistic hand edit");
        assert_eq!(run("generate").status.code(), Some(2));
        let invalid = input.join(format!("{profile}.ndjson"));
        fs::write(&invalid, b"{malformed}\n").unwrap();
        let malformed = run("verify");
        assert_eq!(malformed.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&malformed.stderr).contains("line 1"));
        assert_eq!(fs::read(out.join("claims.json")).unwrap(), claims);
        fs::remove_file(invalid).unwrap();
    }
    fs::remove_dir_all(root).unwrap();
}

// Each registered producer gets a distinct retained run. Tier A needs
// the actual tuple inventory and the corresponding individual assertion IDs.
fn write_controls(input: &Path, suites: BTreeSet<&str>, revision: &str, profile: &str) {
    const TIERS: &str = include_str!("../../../registries/compatibility_tiers.tsv");
    let toolchain = include_str!("../../../rust-toolchain.toml")
        .lines()
        .find_map(|s| s.strip_prefix("channel = \"")?.strip_suffix('"'))
        .unwrap();
    let binary = lowercase_hex(&sha256_digest(b"compat-ledger test fixture"));
    let mut tuples = Vec::new();
    let mut assertions = BTreeMap::<_, Vec<Value>>::new();
    for line in TIERS.lines().filter(|line| line.starts_with("TA-")) {
        let f: Vec<_> = line.split('\t').collect();
        assertions.entry(f[9]).or_default().push(text(f[0]));
        tuples.push(object([
            ("id", text(f[0])),
            ("gcm_surfaces", text(f[2])),
            ("service", text(f[3])),
            ("transport", text(f[4])),
            ("protocol", text(f[5])),
            ("object_format", text(f[6])),
            ("operation", text(f[7])),
            ("oracle_pin", text(f[8])),
            ("owning_suite", text(f[9])),
            ("status", text("pass")),
            ("run_id", text(format!("control-{}", f[9]))),
        ]));
    }
    let summary = object([
        ("schema", text("frankengit.tier-a-receipt.v1")),
        (
            "registry_sha256",
            text(lowercase_hex(&sha256_digest(TIERS.as_bytes()))),
        ),
        ("fg_sha256", text(&binary)),
        (
            "oracle_install_receipt_sha256",
            text(lowercase_hex(&sha256_digest(b"control"))),
        ),
        ("revision", text(revision)),
        ("verdict", text("pass")),
        ("dirty", Value::Bool(false)),
        ("counts", object([("pass", number(tuples.len() as u64))])),
        ("rows", Value::Array(tuples)),
    ]);
    fs::write(
        input.join("tier_a_receipt.json"),
        summary.encode(1024 * 1024).unwrap(),
    )
    .unwrap();
    let mut transport = vec![
        text("TCAP-host-campaign"),
        text("TCAP-pinned-campaign"),
        text("TCAP-pinned-identity"),
    ];
    for client in ["host", "pinned"] {
        for fmt in ["sha1", "sha256"] {
            for protocol in ["http", "git", "ssh"] {
                transport.push(text(format!("TCAP-{client}-{fmt}-{protocol}-clone")));
            }
        }
    }
    assertions.insert(STOCK, transport);
    for (i, suite) in suites.into_iter().enumerate() {
        let ids = assertions
            .remove(suite)
            .unwrap_or_else(|| vec![text(format!("control-{i}"))]);
        let count = ids.len() as u64;
        let mut log = String::new();
        let mut emit = |seq, kind, id, terminal| {
            let mut fields = json::Object::from([
                ("kind".into(), text("e2e-binary")),
                ("fg_sha256".into(), text(&binary)),
            ]);
            if suite == STOCK && kind == "terminal" {
                fields.insert("focus".into(), text("all"));
            }
            let event = object([
                ("schema", text("frankengit.e2e.v1")),
                ("schema_version", number(1)),
                ("run_id", text(format!("control-{suite}"))),
                ("script", text(suite)),
                ("seq", number(seq)),
                ("attempt", number(1)),
                ("kind", text(kind)),
                (
                    "env",
                    object([
                        ("revision", text(revision)),
                        ("toolchain", text(toolchain)),
                        ("release_profile", text(profile)),
                    ]),
                ),
                ("fields", Value::Object(fields)),
                (
                    "result",
                    object([("status", text("pass")), ("exit_code", number(0))]),
                ),
                ("acceptance_id", id),
                ("terminal", terminal),
            ]);
            log.push_str(&event.encode(65536).unwrap());
            log.push('\n');
        };
        emit(1, "run_begin", Value::Null, Value::Null);
        for (index, id) in ids.iter().enumerate() {
            emit(index as u64 + 2, "assert", id.clone(), Value::Null);
        }
        let empty = || Value::Array(Vec::new());
        let terminal = object([
            ("status", text("pass")),
            ("first_attempt_status", text("pass")),
            ("exit_code", number(0)),
            ("assertions_discovered", number(count)),
            ("assertion_ids", Value::Array(ids.clone())),
            ("passed_ids", Value::Array(ids)),
            ("passed", number(count)),
            ("zero_assertions", Value::Bool(false)),
            ("failed", number(0)),
            ("skipped", number(0)),
            ("unsupported", number(0)),
            ("errors", number(0)),
            ("timeouts", number(0)),
            ("failed_ids", empty()),
            ("skipped_ids", empty()),
            ("unsupported_ids", empty()),
            ("error_ids", empty()),
            ("cleanup_state", text("ok")),
            ("cleanup_failures", empty()),
            ("duplicate_ids", empty()),
            ("containment", text("ok")),
            ("orphans", empty()),
            ("obligations_outstanding", number(0)),
            ("record_count", number(count + 2)),
        ]);
        emit(count + 2, "terminal", Value::Null, terminal);
        let file = if suite == STOCK {
            input.join("stock.ndjson")
        } else {
            input.join(format!("{i}.ndjson"))
        };
        fs::write(file, log).unwrap();
    }
    assert!(assertions.is_empty());
}

#[test]
fn complete_registered_profiles_round_trip_every_canonical_claim_and_require_tier_a() {
    let registry =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../registries/compatibility_ledger.tsv");
    let target = TargetMatrix::parse_tsv_and_verify_matrix(
        &fs::read_to_string(&registry).unwrap(),
        include_str!("../../../docs/GIT_COMPATIBILITY_MATRIX.md"),
    )
    .unwrap();
    for (width, profile) in [
        (40, ReleaseProfile::SingleNode),
        (64, ReleaseProfile::V1Full),
    ] {
        let root =
            std::env::temp_dir().join(format!("fg-compat-complete-{}-{width}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let input = root.join("controls");
        fs::create_dir(&input).unwrap();
        let revision = "a".repeat(width);
        let claimed: Vec<_> = target.rows().filter(|r| r.is_claimed_by(profile)).collect();
        let suites = claimed
            .iter()
            .flat_map(|r| r.producer_suites.iter().map(String::as_str))
            .collect();
        write_controls(&input, suites, &revision, profile.tag());
        let run = |operation: &str, directory: &str, code| {
            let result = Command::new(env!("CARGO_BIN_EXE_fg"))
                .args([
                    "compat-ledger",
                    operation,
                    "--profile",
                    profile.tag(),
                    "--revision",
                    &revision,
                    "--registry",
                ])
                .arg(&registry)
                .arg("--receipts")
                .arg(&input)
                .arg("--out")
                .arg(root.join(directory))
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(code), "{result:?}");
            if code == 2 {
                assert!(String::from_utf8_lossy(&result.stderr).contains("projection_mismatch"));
            }
            result.stdout
        };
        assert_eq!(run("generate", "out", 0), run("verify", "out", 0));
        let claims = |dir: &str| {
            let bytes = fs::read(root.join(dir).join("claims.json")).unwrap();
            json::parse_with(
                &bytes,
                json::Limits {
                    nodes: 32768,
                    input: 1024 * 1024,
                    ..json::REQUEST_LIMITS
                },
            )
            .unwrap()
        };
        let doc = claims("out");
        assert_eq!(doc.object().unwrap()["blocked"], Value::Bool(false));
        let Value::Array(records) = &doc.object().unwrap()["claims"] else {
            panic!("expected claim frames")
        };
        assert_eq!(records.len(), claimed.len());
        assert!(!records.is_empty());
        for (record, row) in records.iter().zip(claimed) {
            let fields = record.object().unwrap();
            let encoded = fields["frame_hex"].text().unwrap();
            let bytes: Vec<_> = (0..encoded.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16).unwrap())
                .collect();
            let body = decode_body(&bytes, DecodeLimits::DEFAULT).unwrap();
            let rebuilt = EvidenceRecord::new(body).unwrap();
            assert_eq!(lowercase_hex(rebuilt.frame()), encoded);
            let record_id = rebuilt.id();
            let id = record_id.as_internal_object_id();
            assert_eq!(
                fields["id"],
                text(format!(
                    "alg:{}:{}",
                    id.algorithm().code_point(),
                    lowercase_hex(id.digest().as_bytes())
                ))
            );
            assert_eq!(fields["claim_id"], text(format!("COMPAT-{}", row.id)));
            assert_eq!(
                rebuilt.body().claim_scope().as_str(),
                format!("{}:{}", profile.tag(), row.id)
            );
            assert_eq!(
                rebuilt.body().claim_id().as_str(),
                format!("COMPAT-{}", row.id)
            );
            assert_eq!(
                rebuilt.body().context().implementation().as_str(),
                format!("git:{revision}")
            );
        }
        // Standalone Tier A writes the summary outside the retained runner.
        // Replay it explicitly without changing the other producers' paths.
        let tier = root.join("tier_a_receipt.json");
        fs::rename(input.join("tier_a_receipt.json"), &tier).unwrap();
        let replay = |operation: &str, inputs: &[&Path], directory: &str| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_fg"));
            cmd.args([
                "compat-ledger",
                operation,
                "--profile",
                profile.tag(),
                "--revision",
                &revision,
                "--registry",
            ])
            .arg(&registry);
            for path in inputs {
                cmd.arg("--receipts").arg(path);
            }
            cmd.arg("--out").arg(root.join(directory)).output().unwrap()
        };
        let split = replay("generate", &[&input, &tier], "split");
        assert_eq!(split.status.code(), Some(0), "{split:?}");
        let reordered = replay("verify", &[&tier, &input], "split");
        assert_eq!(reordered.status.code(), Some(0), "{reordered:?}");
        assert_eq!(split.stdout, reordered.stdout);
        let pairs = [
            (&tier, "duplicate Tier A receipt"),
            (&input, "duplicate producer receipt"),
        ];
        for (extra, reason) in pairs {
            let rejected = replay("generate", &[&input, &tier, extra], "rejected");
            assert_eq!(rejected.status.code(), Some(2), "{rejected:?}");
            assert!(String::from_utf8_lossy(&rejected.stderr).contains(reason));
            assert!(!root.join("rejected").exists());
        }
        // Keep the passing counts and the assertion inventory internally
        // consistent. A diagnostic run cannot stand in for the full matrix.
        let stock = input.join("stock.ndjson");
        let full = fs::read_to_string(&stock).unwrap();
        for narrowed in [
            full.replace(r#""focus":"all""#, r#""focus":"absent-deletes""#),
            full.replace(r#""focus":"all""#, r#""focus":"ref-errors""#),
            full.replace(r#""focus":"all""#, r#""focus":"unreachable-wants""#),
            full.replace(r#""focus""#, r#""other""#),
            full.replacen(r#""fields":{"#, r#""fields":{"focus":"ref-errors","#, 1),
            full.replace("TCAP-pinned-sha256-ssh-clone", "other-assertion"),
            full.replace("TCAP-host-sha1-http-clone", "other-assertion"),
            full.replace("TCAP-pinned-identity", "other-assertion"),
        ] {
            assert_ne!(narrowed, full);
            fs::write(&stock, narrowed).unwrap();
            for (action, dir) in [("generate", "rejected"), ("verify", "split")] {
                let bad = replay(action, &[&input, &tier], dir);
                assert_eq!(bad.status.code(), Some(2), "{bad:?}");
                assert!(String::from_utf8_lossy(&bad.stderr).contains("stock transport"));
            }
            assert!(!root.join("rejected").exists());
        }
        fs::write(&stock, full).unwrap();
        assert_eq!(
            replay("verify", &[&input, &tier], "split").status.code(),
            Some(0)
        );
        // Replacing the expected revision within the summary is not a way
        // to relabel the retained first attempts.
        let original = fs::read_to_string(&tier).unwrap();
        fs::write(&tier, original.replace(&revision, &"b".repeat(width))).unwrap();
        let stale = replay("generate", &[&input, &tier], "stale");
        assert_eq!(stale.status.code(), Some(1), "{stale:?}");
        assert_eq!(
            claims("stale").object().unwrap()["claims"],
            Value::Array(vec![])
        );
        fs::remove_file(&tier).unwrap();
        assert_eq!(
            run("generate", "withdrawn", 1),
            run("verify", "withdrawn", 1)
        );
        assert_eq!(
            claims("withdrawn").object().unwrap()["claims"],
            Value::Array(vec![])
        );
        assert!(run("verify", "out", 2).is_empty());
        fs::remove_dir_all(root).unwrap();
    }
}
