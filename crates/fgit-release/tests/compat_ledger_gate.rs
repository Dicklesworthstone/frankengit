#![forbid(unsafe_code)]
//! FG-090 pre-publication compatibility-ledger gate acceptance in `fgit-release`
//! (`frankengit-p1rs`).
//!
//! Exercises the LIVE checked-in 57-row `docs/GIT_COMPATIBILITY_MATRIX.md` and
//! `registries/compatibility_ledger.tsv` directly (zero synthetic mini-matrix
//! substitution) across both SHA-1 and SHA-256 commits.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fgit_crypto::{KeyEpoch, KeyScope, PackageRelease, RootSecret, SecretKey, sha256_digest};
use fgit_evidence::compat_ledger::{
    CompatibilityLedger, GenerationContext, ProducerVerdict, ReleaseProfile, TargetMatrix,
    VerdictKind,
};
use fgit_release::{
    Asset, AttemptInputs, EntryState, HostFingerprint, ReleaseManifest, ReleaseRefusal,
    SourceEntry, ToolchainIdentity, TreeSnapshot, attempt_identity,
    publish_with_compatibility_ledger,
};
use fgit_types::native::{GitOid, GitOidSha1, GitOidSha256};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn pinned_toolchain(root: &Path) -> String {
    let text =
        fs::read_to_string(root.join("rust-toolchain.toml")).expect("read rust-toolchain.toml");
    text.lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("channel = \"")?
                .strip_suffix('"')
                .map(str::to_owned)
        })
        .expect("dated channel in rust-toolchain.toml")
}

fn load_live_matrix() -> (TargetMatrix, String, String) {
    let root = workspace_root();
    let md = fs::read_to_string(root.join("docs/GIT_COMPATIBILITY_MATRIX.md"))
        .expect("read docs/GIT_COMPATIBILITY_MATRIX.md");
    let tsv = fs::read_to_string(root.join("registries/compatibility_ledger.tsv"))
        .expect("read registries/compatibility_ledger.tsv");
    let matrix = TargetMatrix::parse_tsv_and_verify_matrix(&tsv, &md)
        .expect("live compatibility_ledger.tsv matches GIT_COMPATIBILITY_MATRIX.md");
    let toolchain = pinned_toolchain(&root);
    (matrix, md, toolchain)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn build_manifest(commit: GitOid, toolchain: &str) -> ReleaseManifest {
    let tree = TreeSnapshot::new()
        .with(SourceEntry::new(
            "src/lib.rs",
            [1_u8; 32],
            EntryState::Clean,
        ))
        .with(SourceEntry::new(
            "Cargo.toml",
            [2_u8; 32],
            EntryState::Clean,
        ));
    let mut env = BTreeMap::new();
    env.insert("CARGO_TERM_COLOR".to_owned(), "never".to_owned());
    let attempt = attempt_identity(&AttemptInputs {
        source_commit: commit,
        tree,
        toolchain: ToolchainIdentity {
            rustc: format!("rustc ({toolchain})"),
            cargo: format!("cargo ({toolchain})"),
            pinned_channel: toolchain.to_owned(),
        },
        host: HostFingerprint {
            target: "x86_64-unknown-linux-gnu".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
        },
        command: vec![
            "cargo".to_owned(),
            "build".to_owned(),
            "--release".to_owned(),
        ],
        env,
    })
    .expect("clean attempt identity");
    let signed: BTreeSet<String> = ["fg-linux-amd64", "fg-linux-amd64.sha256"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    ReleaseManifest::new(
        attempt,
        vec![
            Asset::new("fg-linux-amd64", [10_u8; 32]),
            Asset::new("fg-linux-amd64.sha256", [11_u8; 32]),
        ],
        signed,
    )
    .expect("manifest")
}

fn release_key() -> SecretKey<PackageRelease> {
    SecretKey::derive(
        &RootSecret::from_bytes([0xb7; 32]),
        KeyEpoch::FIRST,
        KeyScope::OPERATOR,
    )
}

fn passing_verdicts_for_profile(
    matrix: &TargetMatrix,
    profile: ReleaseProfile,
    revision: &str,
    toolchain: &str,
) -> Vec<ProducerVerdict> {
    let mut verdicts = Vec::new();
    for row in matrix.rows() {
        if !row.is_claimed_by(profile) {
            continue;
        }
        assert!(
            !row.producer_suites.is_empty(),
            "claimed single-node row {} must bind at least one producer suite",
            row.id
        );
        for suite in &row.producer_suites {
            let digest = hex(&sha256_digest(
                format!("{}:{}:{revision}", row.id, suite).as_bytes(),
            ));
            verdicts.push(ProducerVerdict {
                row_id: row.id.clone(),
                producer_id: suite.clone(),
                verdict_kind: VerdictKind::Pass,
                revision: revision.to_owned(),
                toolchain: toolchain.to_owned(),
                profile: profile.tag().to_owned(),
                oracle_pin: "git-2.54.0".to_owned(),
                client_version: "git version 2.54.0".to_owned(),
                artifact_path: format!("evidence/{}/{}.ndjson", row.id, suite.replace('/', "_")),
                artifact_sha256: digest,
                assertions_total: 4,
                assertions_passed: 4,
                assertions_failed: 0,
                assertions_skipped: 0,
                assertions_unsupported: 0,
                observed_divergences: BTreeSet::new(),
                bead_closed_hint: false,
            });
        }
    }
    verdicts
}

#[test]
fn real_57_row_single_node_ledger_gates_manifest_signing_and_blocks_missing_or_failed_rows() {
    let (matrix, md, toolchain) = load_live_matrix();
    assert_eq!(matrix.len(), 57);
    let matrix_sha = hex(&sha256_digest(md.as_bytes()));
    let expected_claimed_count = matrix
        .rows()
        .filter(|row| row.is_claimed_by(ReleaseProfile::SingleNode))
        .count();
    assert_eq!(expected_claimed_count, 31);

    let key = release_key();
    let verifying_key = key.verifying_key();

    for commit in [
        GitOid::Sha1(GitOidSha1::from_bytes([0x42; 20])),
        GitOid::Sha256(GitOidSha256::from_bytes([0x7a; 32])),
    ] {
        let revision = commit.to_string();
        let ctx = GenerationContext {
            expected_revision: revision.clone(),
            expected_toolchain: toolchain.clone(),
            selected_profile: ReleaseProfile::SingleNode,
            matrix_sha256: matrix_sha.clone(),
            default_client_version: "git version 2.54.0".to_owned(),
            default_oracle_pin: "git-2.54.0".to_owned(),
        };
        let all_verdicts = passing_verdicts_for_profile(
            &matrix,
            ReleaseProfile::SingleNode,
            &revision,
            &toolchain,
        );

        // 1. Permitted twin: complete passing verdicts across all 31 real single-node rows
        //    (including GCM-035 Archive generation & GCM-053 Forge Releases) clear the gate!
        let complete_ledger = CompatibilityLedger::generate(&matrix, &ctx, &all_verdicts, None)
            .expect("generate complete 57-row ledger");
        let manifest = build_manifest(commit, &toolchain);
        let (signed, attestation) = manifest
            .clone()
            .sign_with_compatibility_ledger(&key, &complete_ledger)
            .expect("complete compatibility ledger permits signing");
        assert_eq!(attestation.profile(), ReleaseProfile::SingleNode);
        assert_eq!(attestation.revision(), revision);
        assert_eq!(attestation.toolchain(), toolchain);
        assert_eq!(attestation.claim_record_count(), expected_claimed_count);
        assert!(signed.verify(&verifying_key).is_ok());

        // Pre-publication reaches PublicationUnsupported ONLY AFTER compatibility ledger clears!
        assert!(matches!(
            publish_with_compatibility_ledger(&manifest, &complete_ledger),
            Err(ReleaseRefusal::PublicationUnsupported { .. })
        ));

        // 2. Missing producer on GCM-035 or GCM-053 blocks BOTH signing AND publish!
        for missing_row in ["GCM-035", "GCM-053"] {
            let missing_verdicts: Vec<ProducerVerdict> = all_verdicts
                .iter()
                .filter(|v| v.row_id != missing_row)
                .cloned()
                .collect();
            let blocked_ledger =
                CompatibilityLedger::generate(&matrix, &ctx, &missing_verdicts, None)
                    .expect("generate blocked ledger");
            let err = manifest
                .clone()
                .sign_with_compatibility_ledger(&key, &blocked_ledger)
                .expect_err("missing producer must refuse manifest signing");
            assert!(
                matches!(
                    &err,
                    ReleaseRefusal::CompatibilityLedgerUnsatisfied {
                        profile: ReleaseProfile::SingleNode,
                        detail,
                    } if detail.contains(missing_row)
                ),
                "expected CompatibilityLedgerUnsatisfied naming {missing_row}, got {err:?}"
            );
            assert!(matches!(
                publish_with_compatibility_ledger(&manifest, &blocked_ledger),
                Err(ReleaseRefusal::CompatibilityLedgerUnsatisfied { .. })
            ));
        }

        // 3. Failed producer on GCM-001 blocks signing!
        let mut failed_verdicts = all_verdicts.clone();
        let target_v = failed_verdicts
            .iter_mut()
            .find(|v| v.row_id == "GCM-001")
            .expect("GCM-001 verdict");
        target_v.verdict_kind = VerdictKind::Fail;
        target_v.assertions_failed = 1;
        let failed_ledger = CompatibilityLedger::generate(&matrix, &ctx, &failed_verdicts, None)
            .expect("generate failed ledger");
        assert!(matches!(
            manifest
                .clone()
                .sign_with_compatibility_ledger(&key, &failed_ledger),
            Err(ReleaseRefusal::CompatibilityLedgerUnsatisfied { .. })
        ));

        // 4. Ledger evaluated for a DIFFERENT commit revision is refused fail-closed!
        let other_commit = match commit {
            GitOid::Sha1(_) => GitOid::Sha1(GitOidSha1::from_bytes([0x99; 20])),
            GitOid::Sha256(_) => GitOid::Sha256(GitOidSha256::from_bytes([0x99; 32])),
        };
        let mismatched_manifest = build_manifest(other_commit, &toolchain);
        assert!(matches!(
            mismatched_manifest.validate_with_compatibility_ledger(&complete_ledger),
            Err(ReleaseRefusal::CompatibilityLedgerRevisionMismatch { .. })
        ));
    }
}
