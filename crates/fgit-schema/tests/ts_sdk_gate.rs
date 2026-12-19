#![forbid(unsafe_code)]
//! Determinism and fail-closed drift gate tests for the schema-generated
//! TypeScript client SDK (`web/sdk/generated/`, `frankengit-tapj`).

use std::fs;
use std::path::PathBuf;

use fgit_schema::error::SchemaRefusal;
use fgit_schema::gate;
use fgit_schema::ts_sdk;

fn workspace_root() -> PathBuf {
    fgit_schema::workspace_bodies::default_workspace_root()
}

#[test]
fn ts_sdk_emitters_are_deterministic() {
    for _ in 0..4 {
        assert_eq!(ts_sdk::ts_sdk_artifacts(), ts_sdk::ts_sdk_artifacts());
    }
}

#[test]
fn committed_ts_sdk_is_byte_identical_to_generator() {
    let checked = gate::check_ts_sdk(&workspace_root())
        .expect("committed web/sdk/generated artifacts must match descriptors");
    assert_eq!(checked, ts_sdk::ts_sdk_artifacts().len());
    assert_eq!(checked, 4);
}

#[test]
fn ts_sdk_drift_gate_fails_closed_with_exact_offset_and_missing_refusal() {
    let scratch = std::env::temp_dir().join(format!(
        "fgit-ts-sdk-gate-{}-{}",
        std::process::id(),
        line!()
    ));
    let _ = fs::remove_dir_all(&scratch);
    gate::write_ts_sdk_dir(&scratch).expect("write temp ts sdk");

    let artifacts = ts_sdk::ts_sdk_artifacts();
    let victim = artifacts
        .iter()
        .find(|a| a.name == "http_client.ts")
        .expect("http_client.ts present");
    let victim_path = scratch.join(victim.name);
    let original = fs::read_to_string(&victim_path).expect("read written http_client.ts");
    let cut = original.len() / 2;
    let mut corrupted = original.clone();
    corrupted.replace_range(cut..=cut, "!");
    fs::write(&victim_path, &corrupted).expect("write drifted byte");

    let stale = gate::check_ts_sdk_dir(&scratch).expect_err("drifted TS SDK must fail closed");
    match &stale {
        SchemaRefusal::ArtifactStale { artifact, offset } => {
            assert!(artifact.ends_with("http_client.ts"));
            assert_eq!(*offset, cut);
        }
        other => panic!("expected ArtifactStale, got {other:?}"),
    }

    fs::write(&victim_path, &original).expect("restore clean bytes");
    gate::check_ts_sdk_dir(&scratch).expect("restored copy must pass");

    let verified_read_path = scratch.join("verified_read.ts");
    fs::remove_file(&verified_read_path).expect("remove verified_read.ts");
    let missing =
        gate::check_ts_sdk_dir(&scratch).expect_err("missing TS SDK file must fail closed");
    match &missing {
        SchemaRefusal::ArtifactMissing { artifact } => {
            assert!(artifact.ends_with("verified_read.ts"));
        }
        other => panic!("expected ArtifactMissing, got {other:?}"),
    }
    assert!(
        !verified_read_path.exists(),
        "check_ts_sdk_dir must stay strictly read-only"
    );

    let _ = fs::remove_dir_all(&scratch);
}
