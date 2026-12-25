#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

//! Real-binary end-to-end verification suite for
//! `frankengit-evidence-bound-to-commit-8d3np` (AC 1–10).
//!
//! Exercises the real prebuilt `fg` binary (`env!("CARGO_BIN_EXE_fg")`) in BOTH
//! SHA-1 and SHA-256:
//! - AC 1: Old-commit evidence is refused for newer merges (`fg merge apply`)
//!   and direct pushes (`fg branch update`), paired with permitted twins.
//! - AC 2: Candidate rule refuses parent commit, same commit in another
//!   repository incarnation, expired record (authority clock), rank above
//!   signer's limit, and legacy v1.0 record without typed subject — each paired
//!   with a permitted twin; `fg evidence list` labels legacy/expired/superseded
//!   records with exact `ineligible_reason`.
//! - AC 3: Pushing a new commit to the source branch invalidates prior evidence
//!   until new evidence for the updated candidate arrives.
//! - AC 4: Squash with `candidate-same-tree` is accepted; identical squash
//!   without it (`candidate`) is refused.
//! - AC 5: Flipping any subject byte inside a signed portable pack voids the
//!   bundle signature and refuses import.
//! - AC 6: Policy revisions are visible in `fg evidence policy history` with
//!   their authenticated authors.
//! - AC 8: Lost-reply retry after evidence expiry returns the original
//!   committed decision (identical `tx_id` and `repository_commit_id`) without
//!   re-evaluating.
//! - AC 9: Upstream dependency evidence satisfies a `dependency:...` rule and
//!   is refused by a `candidate` rule.
//! - AC 10: Importing a weaker superseding record makes the rule unsatisfied.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use fgit_claim::ClaimRank;
use fgit_crypto::{
    Digest, DigestAlgorithm, DigestBytes, GitObjectKind, KeyEpoch, RootSecret, git_object_id,
    sha256_digest,
};
use fgit_evidence::{
    EvidenceArtifact, EvidenceContext, EvidenceRecord, EvidenceRecordBody, EvidenceText,
    ReplayCompleteness,
};
use fgit_exchange::{EvidenceExchangeBundle, OriginDescriptor, OriginSigner, TrustDomain};
use fgit_node::{PortableEvidencePack, derive_origin_signing_key};
use fgit_schema::json::{self, Value};
use fgit_types::{GitHashAlgorithm, GitOid};

const TENANT: &str = "51515151515151515151515151515151";
const REPO: &str = "52525252525252525252525252525252";
const UPSTREAM_REPO: &str = "53535353535353535353535353535353";
const ADMIN: &str = "11111111111111111111111111111111";
const ADMIN_2: &str = "22222222222222222222222222222222";
const SUBMITTER: &str = "33333333333333333333333333333333";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let mut base = std::env::temp_dir();
        if base
            .ancestors()
            .any(|ancestor| ancestor.join(".git").exists())
        {
            base = PathBuf::from("/tmp");
        }
        let path = base.join(format!("fgit-8d3np-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fg")
}

fn run_fg(args: &[&str]) -> Output {
    Command::new(fg_bin())
        .args(args)
        .output()
        .expect("spawn fg binary")
}

fn run_fg_ok(args: &[&str]) -> Output {
    let out = run_fg(args);
    assert!(
        out.status.success(),
        "fg {:?} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn parse_last_json(stdout: &[u8], label: &str) -> Value {
    let text = std::str::from_utf8(stdout).expect("stdout utf-8");
    let line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with('{'))
        .unwrap_or_else(|| panic!("{label}: expected JSON line in stdout:\n{text}"));
    json::parse(line.as_bytes())
        .unwrap_or_else(|err| panic!("{label}: invalid JSON {err:?}:\n{line}"))
}

fn json_field<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(entries) = value else {
        panic!("expected JSON object for key {key}");
    };
    let (_, field) = entries
        .iter()
        .find(|(k, _)| k.as_str() == key)
        .unwrap_or_else(|| panic!("missing JSON key {key} in {value:?}"));
    field
}

fn json_str<'a>(value: &'a Value, key: &str) -> &'a str {
    match json_field(value, key) {
        Value::String(text) => text.as_str(),
        other => panic!("expected string for {key}, got {other:?}"),
    }
}

fn json_bool(value: &Value, key: &str) -> bool {
    match json_field(value, key) {
        Value::Bool(flag) => *flag,
        other => panic!("expected bool for {key}, got {other:?}"),
    }
}

fn json_array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    match json_field(value, key) {
        Value::Array(items) => items.as_slice(),
        other => panic!("expected array for {key}, got {other:?}"),
    }
}

fn format_flag(format: GitHashAlgorithm) -> &'static str {
    match format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    }
}

fn write_loose_object(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    label: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{label} {}\0", body.len()).as_bytes(), body].concat();
    let length = u16::try_from(raw.len()).expect("test object fits stored deflate block");
    let mut frame = vec![0x78, 0x01, 0x01];
    frame.extend(length.to_le_bytes());
    frame.extend((!length).to_le_bytes());
    frame.extend(&raw);
    let (a, b) = raw.iter().fold((1u32, 0u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    frame.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    let dir = root.join("objects").join(&hex[..2]);
    fs::create_dir_all(&dir).expect("create loose object dir");
    fs::write(dir.join(&hex[2..]), frame).expect("write loose object");
    id
}

fn write_commit_with_tree(
    root: &Path,
    format: GitHashAlgorithm,
    blob_bytes: &[u8],
    commit_msg: &str,
    ref_name: &str,
    parent: Option<GitOid>,
) -> (GitOid, GitOid) {
    let blob = write_loose_object(root, format, GitObjectKind::Blob, "blob", blob_bytes);
    let mut tree_body = Vec::new();
    tree_body.extend_from_slice(b"100644 README.md\0");
    tree_body.extend_from_slice(blob.as_bytes());
    let tree = write_loose_object(root, format, GitObjectKind::Tree, "tree", &tree_body);
    let parent_line = parent.map_or_else(String::new, |p| format!("parent {p}\n"));
    let commit_body = format!(
        "tree {tree}\n{parent_line}author Dev <dev@example.invalid> 1700000000 +0000\ncommitter Dev <dev@example.invalid> 1700000000 +0000\n\n{commit_msg}\n"
    )
    .into_bytes();
    let commit = write_loose_object(root, format, GitObjectKind::Commit, "commit", &commit_body);
    let ref_path = root.join(ref_name);
    if let Some(parent_dir) = ref_path.parent() {
        fs::create_dir_all(parent_dir).expect("create ref dir");
    }
    fs::write(&ref_path, format!("{commit}\n")).expect("write ref");
    (commit, tree)
}

fn write_bare_config(root: &Path, format: GitHashAlgorithm) {
    fs::create_dir_all(root.join("refs/heads")).expect("create refs/heads");
    fs::write(root.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    let config = match format {
        GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
        }
    };
    fs::write(root.join("config"), config).expect("write bare config");
}

struct SeededRepo {
    storage: PathBuf,
    secret_path: PathBuf,
    artifact_dir: PathBuf,
    old_pack: PathBuf,
    incarnation: String,
    base_commit: GitOid,
    feature_commit: GitOid,
    feature_tree: GitOid,
    feature_v2_commit: GitOid,
    key_spec: String,
}

fn setup_repo(
    dir: &TempDir,
    format: GitHashAlgorithm,
    rule_kind: &str,
    signer_max_rank: &str,
    min_rank: &str,
    max_age_secs: Option<&str>,
) -> SeededRepo {
    let fmt = format_flag(format);
    let storage = dir.path().join(format!("node-{fmt}"));
    let loose = dir.path().join(format!("loose-{fmt}"));
    let secret_path = dir.path().join(format!("origin-{fmt}.secret"));
    let artifact_dir = dir.path().join(format!("artifacts-{fmt}"));
    let old_pack = dir.path().join(format!("old-{fmt}.pack"));
    fs::create_dir_all(&storage).expect("create storage dir");
    fs::create_dir_all(&loose).expect("create loose dir");

    write_bare_config(&loose, format);
    let (base_commit, _) = write_commit_with_tree(
        &loose,
        format,
        b"v1 tested\n",
        "old tested commit A",
        "refs/heads/main",
        None,
    );
    let (feature_commit, feature_tree) = write_commit_with_tree(
        &loose,
        format,
        b"v2 candidate change\n",
        "newer commit B",
        "refs/heads/feature",
        Some(base_commit),
    );
    let (feature_v2_commit, _) = write_commit_with_tree(
        &loose,
        format,
        b"v3 pushed after evidence\n",
        "newer commit C",
        "refs/heads/feature-next",
        Some(feature_commit),
    );

    let storage_s = storage.to_str().expect("utf-8 storage");
    let loose_s = loose.to_str().expect("utf-8 loose");
    let secret_s = secret_path.to_str().expect("utf-8 secret");
    let art_s = artifact_dir.to_str().expect("utf-8 artifacts");
    let old_pack_s = old_pack.to_str().expect("utf-8 pack");

    run_fg_ok(&["init", storage_s, TENANT, REPO, fmt]);
    run_fg_ok(&["import", storage_s, TENANT, REPO, ADMIN, "seed-1", loose_s]);

    let keygen = parse_last_json(
        &run_fg_ok(&[
            "evidence", "keygen", "--out", secret_s, "--scope", "ext-ci", "--epoch", "1",
        ])
        .stdout,
        "evidence keygen",
    );
    let key_spec = json_str(&keygen, "key_spec").to_owned();

    // Export evidence bound only to OLD commit A on refs/heads/main.
    let exported_old = parse_last_json(
        &run_fg_ok(&[
            "evidence",
            "export",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--trust-domain",
            "ci.example",
            "--signer",
            "ext-runner",
            "--secret-file",
            secret_s,
            "--key-scope",
            "ext-ci",
            "--key-epoch",
            "1",
            "--claim-id",
            "ci/tests",
            "--claim-scope",
            "branch/main",
            "--claim-rank",
            min_rank,
            "--evidence-rank",
            min_rank,
            "--replay-completeness",
            "replayable",
            "--source-ref",
            "refs/heads/main",
            "--out",
            old_pack_s,
            "--artifact-dir",
            art_s,
        ])
        .stdout,
        "export old commit A",
    );
    let incarnation = json_str(&exported_old, "subject_incarnation").to_owned();

    let origin_spec = format!("ci.example|ext-runner|{key_spec}");
    let cap_spec = format!("ci.example|ext-runner|{signer_max_rank}");
    let req_spec = match max_age_secs {
        Some(secs) => format!(
            "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|{min_rank}|replayable|{rule_kind}|{secs}"
        ),
        None => format!(
            "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|{min_rank}|replayable|{rule_kind}"
        ),
    };
    let mut pol_args = vec![
        "evidence",
        "policy",
        "set",
        storage_s,
        TENANT,
        REPO,
        "--trusted-local",
        "--object-format",
        fmt,
        "--principal",
        ADMIN,
        "--idempotency-key",
        "pol-1",
        "--expected-version",
        "0",
        "--origin",
        &origin_spec,
        "--signer-max-rank",
        &cap_spec,
        "--allow-replay",
        "replayable",
        "--require-foreign-evidence",
        &req_spec,
    ];
    if let Some(secs) = max_age_secs {
        pol_args.extend(["--max-age-secs", secs]);
    }
    run_fg_ok(&pol_args);

    SeededRepo {
        storage,
        secret_path,
        artifact_dir,
        old_pack,
        incarnation,
        base_commit,
        feature_commit,
        feature_tree,
        feature_v2_commit,
        key_spec,
    }
}

fn sign_pack(
    secret_path: &Path,
    artifact_dir: &Path,
    out_path: &Path,
    incarnation: &str,
    format: GitHashAlgorithm,
    commit_hex: &str,
    tree_hex: Option<&str>,
    rank: &str,
    replay: &str,
    supersedes_digest: Option<&str>,
) -> Value {
    let secret_s = secret_path.to_str().expect("utf-8");
    let art_s = artifact_dir.to_str().expect("utf-8");
    let out_s = out_path.to_str().expect("utf-8");
    let fmt = format_flag(format);
    let mut args = vec![
        "evidence",
        "sign",
        "--trust-domain",
        "ci.example",
        "--signer",
        "ext-runner",
        "--secret-file",
        secret_s,
        "--key-scope",
        "ext-ci",
        "--key-epoch",
        "1",
        "--claim-id",
        "ci/tests",
        "--claim-scope",
        "branch/main",
        "--claim-rank",
        rank,
        "--evidence-rank",
        rank,
        "--replay-completeness",
        replay,
        "--subject-incarnation",
        incarnation,
        "--subject-format",
        fmt,
        "--subject-commit",
        commit_hex,
        "--out",
        out_s,
        "--artifact-dir",
        art_s,
    ];
    if let Some(tree) = tree_hex {
        args.extend(["--subject-tree", tree]);
    }
    if let Some(sup) = supersedes_digest {
        args.extend(["--supersedes-digest", sup]);
    }
    parse_last_json(&run_fg_ok(&args).stdout, "fg evidence sign")
}

fn open_pr_and_prepare_merge(
    storage: &Path,
    format: GitHashAlgorithm,
    pr_num: &str,
    source_hex: &str,
    target_hex: &str,
    bundle_path: &Path,
    method: &str,
    open_key: &str,
) -> (String, String) {
    let storage_s = storage.to_str().expect("utf-8");
    let bundle_s = bundle_path.to_str().expect("utf-8");
    let fmt = format_flag(format);
    run_fg_ok(&[
        "pr",
        "open",
        storage_s,
        TENANT,
        REPO,
        pr_num,
        "--trusted-local",
        "--principal",
        ADMIN,
        "--idempotency-key",
        open_key,
        "--source-ref",
        "refs/heads/feature",
        "--expected-source",
        source_hex,
        "--target-ref",
        "refs/heads/main",
        "--expected-target",
        target_hex,
        "--expected-version",
        "0",
        "--title",
        "Candidate change",
        "--body",
        "Must require commit-bound foreign evidence",
    ]);
    let prep = parse_last_json(
        &run_fg_ok(&[
            "merge",
            "prepare",
            storage_s,
            TENANT,
            REPO,
            "refs/heads/main",
            bundle_s,
            "--trusted-local",
            "--object-format",
            fmt,
            "--profile",
            "path-v1",
            "--source-ref",
            "refs/heads/feature",
            "--author",
            "Dev <dev@example.invalid>",
            "--committer",
            "Dev <dev@example.invalid>",
            "--timestamp",
            "1700000000",
            "--message",
            "Merge candidate",
            "--method",
            method,
        ])
        .stdout,
        "merge prepare",
    );
    (
        json_str(&prep, "candidate_commit").to_owned(),
        json_str(&prep, "merge_base").to_owned(),
    )
}

fn write_legacy_v1_pack(secret_path: &Path, artifact_dir: &Path, out_path: &Path) {
    let hex_text = fs::read_to_string(secret_path).expect("read secret");
    let trimmed = hex_text.trim();
    assert_eq!(trimmed.len(), 64);
    let mut secret_bytes = [0_u8; 32];
    for (idx, pair) in trimmed.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(pair).unwrap();
        secret_bytes[idx] = u8::from_str_radix(s, 16).unwrap();
    }
    let root = RootSecret::from_bytes(secret_bytes);
    let (signing_key, key_entry) = derive_origin_signing_key(&root, KeyEpoch::FIRST, "ext-ci");
    let origin = OriginDescriptor::new(
        TrustDomain::parse("ci.example").unwrap(),
        OriginSigner::parse("ext-runner").unwrap(),
        vec![key_entry],
    )
    .unwrap();

    let payload = b"legacy-v1-untyped-subject-artifact\n";
    let digest = sha256_digest(payload);
    let filename = "legacy-v1-art.bin";
    fs::create_dir_all(artifact_dir).unwrap();
    fs::write(artifact_dir.join(filename), payload).unwrap();

    let artifact = EvidenceArtifact::new(
        EvidenceText::parse("artifact_location", &format!("artifact:{filename}")).unwrap(),
        Digest::new(
            DigestAlgorithm::Sha256.id(),
            DigestBytes::try_new(&digest).unwrap(),
        ),
    );
    let context = EvidenceContext::new(
        vec![EvidenceText::parse("source_input", "legacy:text-only").unwrap()],
        EvidenceText::parse("implementation", "legacy-exporter@0").unwrap(),
        EvidenceText::parse("toolchain", "legacy-rust").unwrap(),
        EvidenceText::parse("selection_strata", "legacy").unwrap(),
        EvidenceText::parse("exact_window", "legacy:1").unwrap(),
        EvidenceText::parse("policy_regime", "legacy-v1").unwrap(),
        vec![EvidenceText::parse("assumption", "legacy-assumption").unwrap()],
        EvidenceText::parse("verifier_class", "legacy-ci").unwrap(),
        vec![artifact],
        EvidenceText::parse("deterministic_fallback", "fail-closed").unwrap(),
        ReplayCompleteness::Replayable,
        None,
    )
    .unwrap();
    let v1_body = EvidenceRecordBody::new(
        EvidenceText::parse("claim_id", "ci/tests").unwrap(),
        EvidenceText::parse("claim_scope", "branch/main").unwrap(),
        ClaimRank::Statistical,
        ClaimRank::Statistical,
        context,
    )
    .unwrap();
    assert_eq!(v1_body.subject(), None);
    let record = EvidenceRecord::new(v1_body).unwrap();
    let bundle = EvidenceExchangeBundle::export(origin, vec![record], &signing_key).unwrap();
    let pack = PortableEvidencePack::from_bundle(&bundle);
    fs::write(out_path, pack.encode().unwrap()).unwrap();
}

#[test]
fn ac1_old_commit_evidence_refused_for_newer_commit_merge_with_permitted_twin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let dir = TempDir::new("ac1-merge");
        let seeded = setup_repo(
            &dir,
            format,
            "candidate",
            "statistical",
            "statistical",
            None,
        );
        let fmt = format_flag(format);
        let storage_s = seeded.storage.to_str().unwrap();
        let old_pack_s = seeded.old_pack.to_str().unwrap();
        let art_s = seeded.artifact_dir.to_str().unwrap();
        let base_hex = seeded.base_commit.to_string();
        let feature_hex = seeded.feature_commit.to_string();
        let bundle_path = dir.path().join(format!("merge-{fmt}.bundle"));
        let bundle_s = bundle_path.to_str().unwrap();

        let (candidate_hex, merge_base_hex) = open_pr_and_prepare_merge(
            &seeded.storage,
            format,
            "1",
            &feature_hex,
            &base_hex,
            &bundle_path,
            "merge-commit",
            "pr1-open",
        );

        // Import evidence for OLD commit A.
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-old-a",
            "--bundle",
            old_pack_s,
            "--artifact-dir",
            art_s,
        ]);

        // AC 1 (after fix): evidence for old commit A MUST be refused for newer merge candidate B!
        let refused = run_fg(&[
            "merge",
            "apply",
            storage_s,
            TENANT,
            REPO,
            "refs/heads/main",
            bundle_s,
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "merge-with-old-evidence",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feature_hex,
            "--expected-target",
            &base_hex,
            "--merge-base",
            &merge_base_hex,
            "--expected-commit",
            &candidate_hex,
            "--pull-request",
            "1",
            "--expected-version",
            "1",
        ]);
        assert_eq!(refused.status.code(), Some(2));
        assert_eq!(
            json_str(
                &parse_last_json(&refused.stdout, "merge refused"),
                "outcome"
            ),
            "refused"
        );

        // Permitted twin: sign evidence bound to the EXACT merge candidate commit -> COMMITS!
        let cand_pack = dir.path().join(format!("cand-{fmt}.pack"));
        sign_pack(
            &seeded.secret_path,
            &seeded.artifact_dir,
            &cand_pack,
            &seeded.incarnation,
            format,
            &candidate_hex,
            None,
            "statistical",
            "replayable",
            None,
        );
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-cand-b",
            "--bundle",
            cand_pack.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);
        let admitted = run_fg_ok(&[
            "merge",
            "apply",
            storage_s,
            TENANT,
            REPO,
            "refs/heads/main",
            bundle_s,
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "merge-with-cand-evidence",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feature_hex,
            "--expected-target",
            &base_hex,
            "--merge-base",
            &merge_base_hex,
            "--expected-commit",
            &candidate_hex,
            "--pull-request",
            "1",
            "--expected-version",
            "1",
        ]);
        assert_eq!(
            json_str(
                &parse_last_json(&admitted.stdout, "merge permitted twin"),
                "outcome"
            ),
            "committed"
        );
    }
}

#[test]
fn ac1_old_commit_evidence_refused_for_newer_commit_direct_push_with_permitted_twin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let dir = TempDir::new("ac1-push");
        let seeded = setup_repo(
            &dir,
            format,
            "candidate",
            "statistical",
            "statistical",
            None,
        );
        let fmt = format_flag(format);
        let storage_s = seeded.storage.to_str().unwrap();
        let old_pack_s = seeded.old_pack.to_str().unwrap();
        let art_s = seeded.artifact_dir.to_str().unwrap();
        let base_hex = seeded.base_commit.to_string();
        let feature_hex = seeded.feature_commit.to_string();

        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-old-a-direct",
            "--bundle",
            old_pack_s,
            "--artifact-dir",
            art_s,
        ]);

        // AC 1 (after fix): direct push to untested commit B is REFUSED!
        let refused = run_fg(&[
            "branch",
            "update",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "direct-with-old-evidence",
            "--ref",
            "refs/heads/main",
            "--expected-tip",
            &base_hex,
            "--target",
            &feature_hex,
        ]);
        assert_eq!(refused.status.code(), Some(3));
        assert_eq!(
            json_str(
                &parse_last_json(&refused.stdout, "direct refused"),
                "outcome"
            ),
            "refused"
        );

        // Permitted twin: sign evidence for EXACT target commit B -> direct update COMMITS!
        let feat_pack = dir.path().join(format!("feat-{fmt}.pack"));
        sign_pack(
            &seeded.secret_path,
            &seeded.artifact_dir,
            &feat_pack,
            &seeded.incarnation,
            format,
            &feature_hex,
            Some(&seeded.feature_tree.to_string()),
            "statistical",
            "replayable",
            None,
        );
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-feat-b",
            "--bundle",
            feat_pack.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);
        let admitted = run_fg_ok(&[
            "branch",
            "update",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "direct-with-feat-evidence",
            "--ref",
            "refs/heads/main",
            "--expected-tip",
            &base_hex,
            "--target",
            &feature_hex,
        ]);
        assert_eq!(
            json_str(
                &parse_last_json(&admitted.stdout, "direct permitted twin"),
                "outcome"
            ),
            "committed"
        );
    }
}

#[test]
fn ac2_candidate_rule_refuses_parent_wrong_repo_expired_over_cap_and_legacy_v1() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let dir = TempDir::new("ac2-matrix");
        let seeded = setup_repo(
            &dir,
            format,
            "candidate",
            "statistical",
            "statistical",
            Some("1"),
        );
        let fmt = format_flag(format);
        let storage_s = seeded.storage.to_str().unwrap();
        let art_s = seeded.artifact_dir.to_str().unwrap();
        let base_hex = seeded.base_commit.to_string();
        let feature_hex = seeded.feature_commit.to_string();
        let bundle_path = dir.path().join(format!("merge-{fmt}.bundle"));
        let bundle_s = bundle_path.to_str().unwrap();

        let (candidate_hex, merge_base_hex) = open_pr_and_prepare_merge(
            &seeded.storage,
            format,
            "1",
            &feature_hex,
            &base_hex,
            &bundle_path,
            "merge-commit",
            "pr1-open",
        );

        let try_merge = |key: &str| {
            run_fg(&[
                "merge",
                "apply",
                storage_s,
                TENANT,
                REPO,
                "refs/heads/main",
                bundle_s,
                "--trusted-local",
                "--principal",
                SUBMITTER,
                "--idempotency-key",
                key,
                "--source-ref",
                "refs/heads/feature",
                "--expected-source",
                &feature_hex,
                "--expected-target",
                &base_hex,
                "--merge-base",
                &merge_base_hex,
                "--expected-commit",
                &candidate_hex,
                "--pull-request",
                "1",
                "--expected-version",
                "1",
            ])
        };

        // 1. Parent commit evidence -> REFUSED!
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-parent",
            "--bundle",
            seeded.old_pack.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);
        assert_eq!(try_merge("merge-parent").status.code(), Some(2));

        // 2. Same commit in ANOTHER repository incarnation -> REFUSED!
        let wrong_inc = "ffffffffffffffffffffffffffffffff";
        assert_ne!(wrong_inc, seeded.incarnation);
        let wrong_repo_pack = dir.path().join(format!("wrong-repo-{fmt}.pack"));
        sign_pack(
            &seeded.secret_path,
            &seeded.artifact_dir,
            &wrong_repo_pack,
            wrong_inc,
            format,
            &candidate_hex,
            None,
            "statistical",
            "replayable",
            None,
        );
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-wrong-repo",
            "--bundle",
            wrong_repo_pack.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);
        assert_eq!(try_merge("merge-wrong-repo").status.code(), Some(2));

        // 3. Rank ABOVE signer's limit (`proof` > cap `statistical`) -> REFUSED!
        let over_cap_pack = dir.path().join(format!("over-cap-{fmt}.pack"));
        sign_pack(
            &seeded.secret_path,
            &seeded.artifact_dir,
            &over_cap_pack,
            &seeded.incarnation,
            format,
            &candidate_hex,
            None,
            "proof",
            "replayable",
            None,
        );
        let over_cap_import = run_fg(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-over-cap",
            "--bundle",
            over_cap_pack.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);
        assert_eq!(over_cap_import.status.code(), Some(3));
        assert_eq!(
            json_str(
                &parse_last_json(&over_cap_import.stdout, "over-cap refusal"),
                "refusal_cause"
            ),
            "claim_rank_exceeds_signer_limit"
        );
        assert_eq!(try_merge("merge-over-cap").status.code(), Some(2));

        // 4. Legacy v1.0 record (no typed subject) -> listed with `missing_typed_subject` and REFUSED!
        let legacy_pack = dir.path().join(format!("legacy-v1-{fmt}.pack"));
        write_legacy_v1_pack(&seeded.secret_path, &seeded.artifact_dir, &legacy_pack);
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-legacy-v1",
            "--bundle",
            legacy_pack.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);
        let listed = parse_last_json(
            &run_fg_ok(&[
                "evidence",
                "list",
                storage_s,
                TENANT,
                REPO,
                "--trusted-local",
                "--object-format",
                fmt,
            ])
            .stdout,
            "evidence list legacy",
        );
        assert!(
            json_array(&listed, "records").iter().any(|rec| {
                !json_bool(rec, "eligible")
                    && json_field(rec, "ineligible_reason")
                        == &Value::String("missing_typed_subject".to_owned())
            }),
            "fg evidence list must label legacy v1 record as missing_typed_subject: {listed:?}"
        );
        assert_eq!(try_merge("merge-legacy-v1").status.code(), Some(2));

        // 5. Expired record (`max_age_secs = 1`, sleep 2s) -> REFUSED!
        let exp_pack = dir.path().join(format!("exp-{fmt}.pack"));
        sign_pack(
            &seeded.secret_path,
            &seeded.artifact_dir,
            &exp_pack,
            &seeded.incarnation,
            format,
            &candidate_hex,
            None,
            "statistical",
            "replayable",
            None,
        );
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-will-expire",
            "--bundle",
            exp_pack.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);
        thread::sleep(Duration::from_secs(2));
        assert_eq!(try_merge("merge-expired").status.code(), Some(2));

        // 6. Permitted twin: raise max_age_secs to 300 (policy v2) and import fresh valid evidence -> MERGES!
        let origin_spec = format!("ci.example|ext-runner|{}", seeded.key_spec);
        run_fg_ok(&[
            "evidence",
            "policy",
            "set",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "pol-2-fresh-window",
            "--expected-version",
            "1",
            "--origin",
            &origin_spec,
            "--signer-max-rank",
            "ci.example|ext-runner|statistical",
            "--max-age-secs",
            "300",
            "--allow-replay",
            "replayable",
            "--require-foreign-evidence",
            "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|statistical|replayable|candidate|300",
        ]);
        let ok = try_merge("merge-permitted-twin");
        assert!(ok.status.success(), "permitted twin must commit: {:?}", ok);
        assert_eq!(
            json_str(&parse_last_json(&ok.stdout, "permitted twin"), "outcome"),
            "committed"
        );
    }
}

#[test]
fn ac3_push_to_source_branch_invalidates_prior_evidence_until_new_evidence_arrives() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let dir = TempDir::new("ac3-source-push");
        let seeded = setup_repo(
            &dir,
            format,
            "candidate",
            "statistical",
            "statistical",
            None,
        );
        let fmt = format_flag(format);
        let storage_s = seeded.storage.to_str().unwrap();
        let art_s = seeded.artifact_dir.to_str().unwrap();
        let base_hex = seeded.base_commit.to_string();
        let feat1_hex = seeded.feature_commit.to_string();
        let feat2_hex = seeded.feature_v2_commit.to_string();

        let bundle1 = dir.path().join(format!("m1-{fmt}.bundle"));
        let (cand1_hex, _) = open_pr_and_prepare_merge(
            &seeded.storage,
            format,
            "1",
            &feat1_hex,
            &base_hex,
            &bundle1,
            "merge-commit",
            "pr1-open",
        );
        // Import valid evidence for candidate 1.
        let pack1 = dir.path().join(format!("p1-{fmt}.pack"));
        sign_pack(
            &seeded.secret_path,
            &seeded.artifact_dir,
            &pack1,
            &seeded.incarnation,
            format,
            &cand1_hex,
            None,
            "statistical",
            "replayable",
            None,
        );
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-cand1",
            "--bundle",
            pack1.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);

        // Push a new commit C onto refs/heads/feature AFTER evidence was imported!
        run_fg_ok(&[
            "branch",
            "update",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "push-source-v2",
            "--ref",
            "refs/heads/feature",
            "--expected-tip",
            &feat1_hex,
            "--target",
            &feat2_hex,
        ]);

        // Prepare new merge candidate for updated feature branch -> REFUSED because only cand1 has evidence!
        let bundle2 = dir.path().join(format!("m2-{fmt}.bundle"));
        let (cand2_hex, merge_base2_hex) = open_pr_and_prepare_merge(
            &seeded.storage,
            format,
            "2",
            &feat2_hex,
            &base_hex,
            &bundle2,
            "merge-commit",
            "pr2-open",
        );
        assert_ne!(cand1_hex, cand2_hex);
        let refused = run_fg(&[
            "merge",
            "apply",
            storage_s,
            TENANT,
            REPO,
            "refs/heads/main",
            bundle2.to_str().unwrap(),
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "merge-cand2-before-evidence",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feat2_hex,
            "--expected-target",
            &base_hex,
            "--merge-base",
            &merge_base2_hex,
            "--expected-commit",
            &cand2_hex,
            "--pull-request",
            "2",
            "--expected-version",
            "1",
        ]);
        assert_eq!(refused.status.code(), Some(2));

        // Permitted twin: import fresh evidence for cand2 -> MERGES!
        let pack2 = dir.path().join(format!("p2-{fmt}.pack"));
        sign_pack(
            &seeded.secret_path,
            &seeded.artifact_dir,
            &pack2,
            &seeded.incarnation,
            format,
            &cand2_hex,
            None,
            "statistical",
            "replayable",
            None,
        );
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-cand2",
            "--bundle",
            pack2.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);
        let admitted = run_fg_ok(&[
            "merge",
            "apply",
            storage_s,
            TENANT,
            REPO,
            "refs/heads/main",
            bundle2.to_str().unwrap(),
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "merge-cand2-after-evidence",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feat2_hex,
            "--expected-target",
            &base_hex,
            "--merge-base",
            &merge_base2_hex,
            "--expected-commit",
            &cand2_hex,
            "--pull-request",
            "2",
            "--expected-version",
            "1",
        ]);
        assert_eq!(
            json_str(&parse_last_json(&admitted.stdout, "ac3 twin"), "outcome"),
            "committed"
        );
    }
}

#[test]
fn ac4_squash_accepts_same_tree_and_refuses_without_same_tree() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // Strict `candidate` (allow_same_tree = false) refuses squash when evidence is on feature commit.
        let dir_strict = TempDir::new("ac4-strict");
        let strict = setup_repo(
            &dir_strict,
            format,
            "candidate",
            "statistical",
            "statistical",
            None,
        );
        let fmt = format_flag(format);
        let base_hex = strict.base_commit.to_string();
        let feat_hex = strict.feature_commit.to_string();
        let feat_tree_hex = strict.feature_tree.to_string();
        let bundle_strict = dir_strict.path().join("squash.bundle");
        let (squash_commit, merge_base) = open_pr_and_prepare_merge(
            &strict.storage,
            format,
            "1",
            &feat_hex,
            &base_hex,
            &bundle_strict,
            "squash",
            "pr1-open",
        );
        assert_ne!(squash_commit, feat_hex);
        let feat_pack = dir_strict.path().join("feat.pack");
        sign_pack(
            &strict.secret_path,
            &strict.artifact_dir,
            &feat_pack,
            &strict.incarnation,
            format,
            &feat_hex,
            Some(&feat_tree_hex),
            "statistical",
            "replayable",
            None,
        );
        run_fg_ok(&[
            "evidence",
            "import",
            strict.storage.to_str().unwrap(),
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-feat-strict",
            "--bundle",
            feat_pack.to_str().unwrap(),
            "--artifact-dir",
            strict.artifact_dir.to_str().unwrap(),
        ]);
        let refused = run_fg(&[
            "merge",
            "apply",
            strict.storage.to_str().unwrap(),
            TENANT,
            REPO,
            "refs/heads/main",
            bundle_strict.to_str().unwrap(),
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "squash-strict",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feat_hex,
            "--expected-target",
            &base_hex,
            "--merge-base",
            &merge_base,
            "--expected-commit",
            &squash_commit,
            "--pull-request",
            "1",
            "--expected-version",
            "1",
            "--method",
            "squash",
        ]);
        assert_eq!(refused.status.code(), Some(2));

        // Explicit `candidate-same-tree` ACCEPTS the exact same squash!
        let dir_same = TempDir::new("ac4-same-tree");
        let same = setup_repo(
            &dir_same,
            format,
            "candidate-same-tree",
            "statistical",
            "statistical",
            None,
        );
        let bundle_same = dir_same.path().join("squash.bundle");
        let (squash_commit2, merge_base2) = open_pr_and_prepare_merge(
            &same.storage,
            format,
            "1",
            &same.feature_commit.to_string(),
            &same.base_commit.to_string(),
            &bundle_same,
            "squash",
            "pr1-open",
        );
        let feat_pack2 = dir_same.path().join("feat.pack");
        sign_pack(
            &same.secret_path,
            &same.artifact_dir,
            &feat_pack2,
            &same.incarnation,
            format,
            &same.feature_commit.to_string(),
            Some(&same.feature_tree.to_string()),
            "statistical",
            "replayable",
            None,
        );
        run_fg_ok(&[
            "evidence",
            "import",
            same.storage.to_str().unwrap(),
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-feat-same",
            "--bundle",
            feat_pack2.to_str().unwrap(),
            "--artifact-dir",
            same.artifact_dir.to_str().unwrap(),
        ]);
        let admitted = run_fg_ok(&[
            "merge",
            "apply",
            same.storage.to_str().unwrap(),
            TENANT,
            REPO,
            "refs/heads/main",
            bundle_same.to_str().unwrap(),
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "squash-same-tree",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &same.feature_commit.to_string(),
            "--expected-target",
            &same.base_commit.to_string(),
            "--merge-base",
            &merge_base2,
            "--expected-commit",
            &squash_commit2,
            "--pull-request",
            "1",
            "--expected-version",
            "1",
            "--method",
            "squash",
        ]);
        assert_eq!(
            json_str(
                &parse_last_json(&admitted.stdout, "squash same-tree"),
                "outcome"
            ),
            "committed"
        );
    }
}

#[test]
fn ac5_flipping_any_subject_byte_voids_bundle_signature() {
    let dir = TempDir::new("ac5-tamper");
    let seeded = setup_repo(
        &dir,
        GitHashAlgorithm::Sha1,
        "candidate",
        "statistical",
        "statistical",
        None,
    );
    let pack_path = dir.path().join("signed.pack");
    sign_pack(
        &seeded.secret_path,
        &seeded.artifact_dir,
        &pack_path,
        &seeded.incarnation,
        GitHashAlgorithm::Sha1,
        &seeded.feature_commit.to_string(),
        Some(&seeded.feature_tree.to_string()),
        "statistical",
        "replayable",
        None,
    );
    let raw = fs::read(&pack_path).unwrap();
    let commit_bytes = seeded.feature_commit.as_bytes();
    let pos = raw
        .windows(commit_bytes.len())
        .position(|w| w == commit_bytes)
        .expect("signed pack frame contains typed commit bytes");
    for offset in 0..commit_bytes.len() {
        let mut tampered = raw.clone();
        tampered[pos + offset] ^= 0x01;
        let bad_path = dir.path().join(format!("tampered-{offset}.pack"));
        fs::write(&bad_path, &tampered).unwrap();
        let res = run_fg(&[
            "evidence",
            "import",
            seeded.storage.to_str().unwrap(),
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            "sha1",
            "--principal",
            ADMIN,
            "--idempotency-key",
            &format!("imp-tamper-{offset}"),
            "--bundle",
            bad_path.to_str().unwrap(),
            "--artifact-dir",
            seeded.artifact_dir.to_str().unwrap(),
        ]);
        assert_eq!(
            res.status.code(),
            Some(3),
            "flipping subject byte {offset} must fail import"
        );
    }
}

#[test]
fn ac6_policy_changes_visible_in_history_with_authors() {
    let dir = TempDir::new("ac6-history");
    let seeded = setup_repo(
        &dir,
        GitHashAlgorithm::Sha1,
        "candidate",
        "statistical",
        "statistical",
        Some("60"),
    );
    let storage_s = seeded.storage.to_str().unwrap();
    let origin_spec = format!("ci.example|ext-runner|{}", seeded.key_spec);

    // Publish policy revision 2 authored by ADMIN_2.
    run_fg_ok(&[
        "evidence",
        "policy",
        "set",
        storage_s,
        TENANT,
        REPO,
        "--trusted-local",
        "--object-format",
        "sha1",
        "--principal",
        ADMIN_2,
        "--idempotency-key",
        "pol-2-by-admin2",
        "--expected-version",
        "1",
        "--origin",
        &origin_spec,
        "--signer-max-rank",
        "ci.example|ext-runner|proof",
        "--max-age-secs",
        "120",
        "--allow-replay",
        "replayable",
        "--require-foreign-evidence",
        "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|proof|replayable|candidate-same-tree|120",
    ]);

    let hist = parse_last_json(
        &run_fg_ok(&[
            "evidence",
            "policy",
            "history",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            "sha1",
        ])
        .stdout,
        "policy history",
    );
    let revisions = json_array(&hist, "revisions");
    assert_eq!(revisions.len(), 2);
    assert_eq!(json_str(&revisions[0], "updated_by"), ADMIN);
    assert_eq!(json_str(&revisions[1], "updated_by"), ADMIN_2);
}

#[test]
fn ac8_lost_reply_retry_returns_first_decision_after_expiry() {
    let dir = TempDir::new("ac8-retry");
    let seeded = setup_repo(
        &dir,
        GitHashAlgorithm::Sha1,
        "candidate",
        "statistical",
        "statistical",
        Some("2"),
    );
    let storage_s = seeded.storage.to_str().unwrap();
    let art_s = seeded.artifact_dir.to_str().unwrap();
    let base_hex = seeded.base_commit.to_string();
    let feat_hex = seeded.feature_commit.to_string();
    let bundle_path = dir.path().join("merge.bundle");
    let bundle_s = bundle_path.to_str().unwrap();

    let (candidate_hex, merge_base_hex) = open_pr_and_prepare_merge(
        &seeded.storage,
        GitHashAlgorithm::Sha1,
        "1",
        &feat_hex,
        &base_hex,
        &bundle_path,
        "merge-commit",
        "pr1-open",
    );
    let cand_pack = dir.path().join("cand.pack");
    sign_pack(
        &seeded.secret_path,
        &seeded.artifact_dir,
        &cand_pack,
        &seeded.incarnation,
        GitHashAlgorithm::Sha1,
        &candidate_hex,
        None,
        "statistical",
        "replayable",
        None,
    );
    run_fg_ok(&[
        "evidence",
        "import",
        storage_s,
        TENANT,
        REPO,
        "--trusted-local",
        "--object-format",
        "sha1",
        "--principal",
        ADMIN,
        "--idempotency-key",
        "imp-ac8",
        "--bundle",
        cand_pack.to_str().unwrap(),
        "--artifact-dir",
        art_s,
    ]);

    let first = parse_last_json(
        &run_fg_ok(&[
            "merge",
            "apply",
            storage_s,
            TENANT,
            REPO,
            "refs/heads/main",
            bundle_s,
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "ac8-lost-reply-key",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feat_hex,
            "--expected-target",
            &base_hex,
            "--merge-base",
            &merge_base_hex,
            "--expected-commit",
            &candidate_hex,
            "--pull-request",
            "1",
            "--expected-version",
            "1",
        ])
        .stdout,
        "first merge",
    );
    assert_eq!(json_str(&first, "outcome"), "committed");
    let first_tx = json_str(&first, "tx_id").to_owned();
    let first_rcr = json_str(&first, "repository_commit_id").to_owned();

    // Wait past the 2-second authority-clock expiry.
    thread::sleep(Duration::from_secs(3));
    let listed = parse_last_json(
        &run_fg_ok(&[
            "evidence",
            "list",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            "sha1",
        ])
        .stdout,
        "list after expiry",
    );
    assert!(
        json_array(&listed, "records").iter().any(|rec| {
            !json_bool(rec, "eligible")
                && json_field(rec, "ineligible_reason") == &Value::String("expired".to_owned())
        }),
        "evidence must be expired before retry: {listed:?}"
    );

    // Retry the EXACT SAME merge with the SAME idempotency key -> returns FIRST committed decision!
    let retry = parse_last_json(
        &run_fg_ok(&[
            "merge",
            "apply",
            storage_s,
            TENANT,
            REPO,
            "refs/heads/main",
            bundle_s,
            "--trusted-local",
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "ac8-lost-reply-key",
            "--source-ref",
            "refs/heads/feature",
            "--expected-source",
            &feat_hex,
            "--expected-target",
            &base_hex,
            "--merge-base",
            &merge_base_hex,
            "--expected-commit",
            &candidate_hex,
            "--pull-request",
            "1",
            "--expected-version",
            "1",
        ])
        .stdout,
        "retry after expiry",
    );
    assert_eq!(json_str(&retry, "outcome"), "committed");
    assert_eq!(json_str(&retry, "tx_id"), first_tx);
    assert_eq!(json_str(&retry, "repository_commit_id"), first_rcr);
}

#[test]
fn ac9_dependency_rule_accepts_upstream_record_and_candidate_rule_refuses_it() {
    let dir = TempDir::new("ac9-dep-vs-cand");
    let up_storage = dir.path().join("upstream");
    let up_loose = dir.path().join("up-loose");
    let secret_path = dir.path().join("origin.secret");
    let art_dir = dir.path().join("artifacts");
    let up_pack = dir.path().join("up.pack");
    fs::create_dir_all(&up_storage).unwrap();
    fs::create_dir_all(&up_loose).unwrap();

    write_bare_config(&up_loose, GitHashAlgorithm::Sha1);
    let (up_commit, _) = write_commit_with_tree(
        &up_loose,
        GitHashAlgorithm::Sha1,
        b"dep v1.0\n",
        "upstream dep v1.0",
        "refs/heads/main",
        None,
    );
    run_fg_ok(&[
        "init",
        up_storage.to_str().unwrap(),
        TENANT,
        UPSTREAM_REPO,
        "sha1",
    ]);
    run_fg_ok(&[
        "import",
        up_storage.to_str().unwrap(),
        TENANT,
        UPSTREAM_REPO,
        ADMIN,
        "up-seed",
        up_loose.to_str().unwrap(),
    ]);
    let keygen = parse_last_json(
        &run_fg_ok(&[
            "evidence",
            "keygen",
            "--out",
            secret_path.to_str().unwrap(),
            "--scope",
            "ext-ci",
            "--epoch",
            "1",
        ])
        .stdout,
        "keygen",
    );
    let key_spec = json_str(&keygen, "key_spec").to_owned();
    let exported_up = parse_last_json(
        &run_fg_ok(&[
            "evidence",
            "export",
            up_storage.to_str().unwrap(),
            TENANT,
            UPSTREAM_REPO,
            "--trusted-local",
            "--object-format",
            "sha1",
            "--trust-domain",
            "ci.example",
            "--signer",
            "ext-runner",
            "--secret-file",
            secret_path.to_str().unwrap(),
            "--key-scope",
            "ext-ci",
            "--key-epoch",
            "1",
            "--claim-id",
            "ci/tests",
            "--claim-scope",
            "branch/main",
            "--claim-rank",
            "statistical",
            "--evidence-rank",
            "statistical",
            "--replay-completeness",
            "replayable",
            "--source-ref",
            "refs/heads/main",
            "--out",
            up_pack.to_str().unwrap(),
            "--artifact-dir",
            art_dir.to_str().unwrap(),
        ])
        .stdout,
        "export upstream",
    );
    let up_inc = json_str(&exported_up, "subject_incarnation").to_owned();
    let dep_kind = format!("dependency:{up_inc}:sha1:{up_commit}");

    // Downstream node with candidate rule refuses upstream record; switching to dependency rule accepts it!
    let down = dir.path().join("downstream");
    let down_loose = dir.path().join("down-loose");
    fs::create_dir_all(&down).unwrap();
    fs::create_dir_all(&down_loose).unwrap();
    write_bare_config(&down_loose, GitHashAlgorithm::Sha1);
    let (base, _) = write_commit_with_tree(
        &down_loose,
        GitHashAlgorithm::Sha1,
        b"down v1\n",
        "down v1",
        "refs/heads/main",
        None,
    );
    let (feat, _) = write_commit_with_tree(
        &down_loose,
        GitHashAlgorithm::Sha1,
        b"down v2\n",
        "down v2",
        "refs/heads/feature",
        Some(base),
    );
    run_fg_ok(&["init", down.to_str().unwrap(), TENANT, REPO, "sha1"]);
    run_fg_ok(&[
        "import",
        down.to_str().unwrap(),
        TENANT,
        REPO,
        ADMIN,
        "down-seed",
        down_loose.to_str().unwrap(),
    ]);

    let origin_spec = format!("ci.example|ext-runner|{key_spec}");
    // Policy v1: candidate rule.
    run_fg_ok(&[
        "evidence",
        "policy",
        "set",
        down.to_str().unwrap(),
        TENANT,
        REPO,
        "--trusted-local",
        "--principal",
        ADMIN,
        "--idempotency-key",
        "pol-cand",
        "--expected-version",
        "0",
        "--origin",
        &origin_spec,
        "--signer-max-rank",
        "ci.example|ext-runner|statistical",
        "--allow-replay",
        "replayable",
        "--require-foreign-evidence",
        "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|statistical|replayable|candidate",
    ]);
    // Import upstream dependency record.
    run_fg_ok(&[
        "evidence",
        "import",
        down.to_str().unwrap(),
        TENANT,
        REPO,
        "--trusted-local",
        "--principal",
        ADMIN,
        "--idempotency-key",
        "imp-up",
        "--bundle",
        up_pack.to_str().unwrap(),
        "--artifact-dir",
        art_dir.to_str().unwrap(),
    ]);
    // Candidate rule REFUSES the upstream record!
    let refused = run_fg(&[
        "branch",
        "update",
        down.to_str().unwrap(),
        TENANT,
        REPO,
        "--trusted-local",
        "--principal",
        SUBMITTER,
        "--idempotency-key",
        "push-under-cand",
        "--ref",
        "refs/heads/main",
        "--expected-tip",
        &base.to_string(),
        "--target",
        &feat.to_string(),
    ]);
    assert_eq!(refused.status.code(), Some(3));

    // Policy v2: explicit dependency rule for the exact upstream incarnation + commit -> ACCEPTS!
    let dep_req = format!(
        "refs/heads/main|ci.example|ext-runner|ci/tests|branch/main|statistical|replayable|{dep_kind}"
    );
    run_fg_ok(&[
        "evidence",
        "policy",
        "set",
        down.to_str().unwrap(),
        TENANT,
        REPO,
        "--trusted-local",
        "--principal",
        ADMIN,
        "--idempotency-key",
        "pol-dep",
        "--expected-version",
        "1",
        "--origin",
        &origin_spec,
        "--signer-max-rank",
        "ci.example|ext-runner|statistical",
        "--allow-replay",
        "replayable",
        "--require-foreign-evidence",
        &dep_req,
    ]);
    let admitted = run_fg_ok(&[
        "branch",
        "update",
        down.to_str().unwrap(),
        TENANT,
        REPO,
        "--trusted-local",
        "--principal",
        SUBMITTER,
        "--idempotency-key",
        "push-under-dep",
        "--ref",
        "refs/heads/main",
        "--expected-tip",
        &base.to_string(),
        "--target",
        &feat.to_string(),
    ]);
    assert_eq!(
        json_str(&parse_last_json(&admitted.stdout, "dep push"), "outcome"),
        "committed"
    );
}

#[test]
fn ac10_weaker_superseding_record_makes_rule_unsatisfied() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let dir = TempDir::new("ac10-supersede");
        let seeded = setup_repo(
            &dir,
            format,
            "candidate",
            "statistical",
            "statistical",
            None,
        );
        let fmt = format_flag(format);
        let storage_s = seeded.storage.to_str().unwrap();
        let art_s = seeded.artifact_dir.to_str().unwrap();
        let base_hex = seeded.base_commit.to_string();
        let feat_hex = seeded.feature_commit.to_string();

        // 1. Sign and import valid `statistical` evidence for feature commit.
        let good_pack = dir.path().join(format!("good-{fmt}.pack"));
        let good_signed = sign_pack(
            &seeded.secret_path,
            &seeded.artifact_dir,
            &good_pack,
            &seeded.incarnation,
            format,
            &feat_hex,
            Some(&seeded.feature_tree.to_string()),
            "statistical",
            "replayable",
            None,
        );
        let good_digest = json_str(&good_signed, "evidence_digest_hex").to_owned();
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-good",
            "--bundle",
            good_pack.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);

        // 2. Import a WEAKER superseding record (`benchmark` + `audit-only`) naming good_digest!
        let weak_pack = dir.path().join(format!("weak-sup-{fmt}.pack"));
        sign_pack(
            &seeded.secret_path,
            &seeded.artifact_dir,
            &weak_pack,
            &seeded.incarnation,
            format,
            &feat_hex,
            Some(&seeded.feature_tree.to_string()),
            "benchmark",
            "audit-only",
            Some(&good_digest),
        );
        run_fg_ok(&[
            "evidence",
            "import",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            ADMIN,
            "--idempotency-key",
            "imp-weaker-superseder",
            "--bundle",
            weak_pack.to_str().unwrap(),
            "--artifact-dir",
            art_s,
        ]);

        // 3. `fg evidence list` marks original record `superseded`, and push MUST REFUSE!
        let listed = parse_last_json(
            &run_fg_ok(&[
                "evidence",
                "list",
                storage_s,
                TENANT,
                REPO,
                "--trusted-local",
                "--object-format",
                fmt,
            ])
            .stdout,
            "list after supersession",
        );
        assert!(
            json_array(&listed, "records").iter().any(|rec| {
                !json_bool(rec, "eligible")
                    && json_field(rec, "ineligible_reason")
                        == &Value::String("superseded".to_owned())
            }),
            "original record must be marked superseded: {listed:?}"
        );
        let refused = run_fg(&[
            "branch",
            "update",
            storage_s,
            TENANT,
            REPO,
            "--trusted-local",
            "--object-format",
            fmt,
            "--principal",
            SUBMITTER,
            "--idempotency-key",
            "push-after-weaker-superseder",
            "--ref",
            "refs/heads/main",
            "--expected-tip",
            &base_hex,
            "--target",
            &feat_hex,
        ]);
        assert_eq!(refused.status.code(), Some(3));
        assert_eq!(
            json_str(
                &parse_last_json(&refused.stdout, "push refused after supersession"),
                "outcome"
            ),
            "refused"
        );
    }
}
