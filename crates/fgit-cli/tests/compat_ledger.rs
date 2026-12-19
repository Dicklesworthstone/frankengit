#![forbid(unsafe_code)]
//! Real command boundaries for the registered matrix. This fixture deliberately
//! has no producer receipts. It cannot establish a release claim.
use std::fs;
use std::path::Path;
use std::process::Command;

use fgit_schema::json::{self, Value};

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
