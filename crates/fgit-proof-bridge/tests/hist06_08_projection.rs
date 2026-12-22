#![forbid(unsafe_code)]
//! Unit & integration tests for `HIST-06..HIST-08` projection, dual-hash
//! SHA-1/SHA-256 Lean vector rendering, planted-mutant rejection, and
//! fail-closed stale-bridge capability refusal (`frankengit-3wzm`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use fgit_authority::{MemoryAuthorityStore, StoreInstanceId};
use fgit_proof_bridge::{
    AuthorityDiffRefusal, BRIDGE_CAPABILITIES_STAMP, BRIDGE_CAPABILITY_SCHEMA, PlantedDivergence,
    plant_divergence, record_hist06_08_histories, record_memory_authority_diff_suite,
    render_authority_diff, verify_against_ordered_residue,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[test]
fn hist06_08_dual_hash_traces_project_verify_and_reject_all_three_planted_mutants() {
    let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(308));
    let traces = record_hist06_08_histories(&store).expect("record HIST-06..08");
    assert_eq!(
        traces.len(),
        6,
        "expected SHA-1 & SHA-256 pairs for HIST-06, HIST-07, HIST-08"
    );

    let names: Vec<&str> = traces.iter().map(|t| t.name.as_str()).collect();
    for expected in [
        "authority_flat_combiner_serial_equiv_sha1",
        "authority_flat_combiner_serial_equiv_sha256",
        "authority_wal_durable_sigkill_reopen_sha1",
        "authority_wal_durable_sigkill_reopen_sha256",
        "authority_gc_repair_retention_revalidation_sha1",
        "authority_gc_repair_retention_revalidation_sha256",
    ] {
        assert!(
            names.contains(&expected),
            "missing dual-hash HIST-06..08 trace `{expected}`"
        );
    }

    for trace in &traces {
        verify_against_ordered_residue(trace)
            .expect("each HIST-06..08 trace refines OrderedResidue");
    }

    let rendered = render_authority_diff(&traces);
    assert!(rendered.contains("Op.combinerPublish"));
    assert!(rendered.contains("Op.markDurable"));
    assert!(rendered.contains("Op.sigkillReopen"));
    assert!(rendered.contains("Op.pinRetentionRoot"));
    assert!(rendered.contains("Op.gcReclaim"));
    assert!(rendered.contains("Op.repairRepublish"));

    // All three new HIST-06..08 planted mutants MUST be rejected fail-closed!
    for mutant in [
        PlantedDivergence::CombinerSwapsTieBreak,
        PlantedDivergence::SigkillRollsBackDurableRoot,
        PlantedDivergence::GcReclaimsLivePinnedObject,
    ] {
        let mutated = plant_divergence(&traces, mutant);
        let errors: Vec<_> = mutated
            .iter()
            .filter_map(|t| verify_against_ordered_residue(t).err())
            .collect();
        assert_eq!(
            errors.len(),
            1,
            "planted mutant {mutant:?} must trigger exactly one LeanOracleMismatch"
        );
        assert!(matches!(
            errors[0],
            AuthorityDiffRefusal::LeanOracleMismatch { .. }
        ));
    }

    // Full 14-trace memory authority differential suite rejects all 7 planted divergences.
    let full = record_memory_authority_diff_suite().expect("full 14-trace suite");
    assert_eq!(full.len(), 14);
    for mutant in PlantedDivergence::ALL {
        let mutated = plant_divergence(&full, mutant);
        let failures = mutated
            .iter()
            .filter(|t| verify_against_ordered_residue(t).is_err())
            .count();
        assert_eq!(failures, 1, "full suite must reject mutant {mutant:?}");
    }
}

#[test]
fn stale_bridge_binary_fails_closed_with_clear_version_mismatch_in_check_sh() {
    assert_eq!(BRIDGE_CAPABILITY_SCHEMA, 3);
    assert!(BRIDGE_CAPABILITIES_STAMP.contains("fgit-proof-bridge-schema=3"));
    assert!(BRIDGE_CAPABILITIES_STAMP.contains("hist06,hist07,hist08"));

    let root = repo_root();
    let check_sh = root.join("proofs/fg041/check.sh");
    assert!(check_sh.is_file(), "proofs/fg041/check.sh must exist");

    // Only invoke bash check.sh if pinned elan toolchain is installed on this host.
    let elan_ok = Command::new("elan")
        .args(["toolchain", "list"])
        .output()
        .is_ok_and(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains("leanprover/lean4:v4.32.0")
        });
    if !elan_ok {
        return;
    }

    let tmp_dir =
        std::env::temp_dir().join(format!("fgit-stale-bridge-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("mkdir tmp");
    let fake_stale = tmp_dir.join("stale-bridge-bin");
    fs::write(
        &fake_stale,
        "#!/usr/bin/env bash\n# Simulates an older prebuilt fgit-proof-bridge-gen without schema=3\necho 'usage: old bridge' >&2\nexit 2\n",
    )
    .expect("write fake stale bridge");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_stale, fs::Permissions::from_mode(0o755))
            .expect("chmod +x stale bridge");
    }

    let output = Command::new("bash")
        .arg(&check_sh)
        .arg("--dpor")
        .env("FGIT_PROOF_BRIDGE_BIN", &fake_stale)
        .output()
        .expect("run check.sh --dpor with stale bridge");
    let _ = fs::remove_dir_all(&tmp_dir);

    assert_eq!(
        output.status.code(),
        Some(2),
        "stale bridge binary MUST fail closed with exit 2"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("bridge binary version/capability mismatch"),
        "stderr must explain version/capability mismatch instead of cryptic Lean errors; got:\n{stderr}"
    );
    assert!(
        !stderr.contains("Unknown identifier"),
        "stale bridge refusal must happen BEFORE Lean compiles DporRace.lean; got:\n{stderr}"
    );
}
