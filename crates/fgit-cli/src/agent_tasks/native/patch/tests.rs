//! Pure production codec/grant boundaries and real file custody. Memory authority
//! below only supplies a test claim; this is not native-node execution evidence.
#[cfg(unix)]
#[path = "tests/recovery.rs"]
mod recovery;
use super::{artifact, custody, spec};
use crate::agent_tasks::hex;
use fgit_agent::native_tasks::{NativeTaskClaimRequest, NativeTaskDefinition, NativeTaskStore};
use fgit_agent::{AuthorityReadReceipt, ClassSet, IntentRun, LogicalTime, OperationClass, RunId};
use fgit_authority::{
    AuthorityStore, HeadInit, HeadKey, MemoryAuthorityStore, StoreInstanceId,
    initialize_repository, outcome_index_root,
};
use fgit_codec::RepositoryAuthorityHeadBody;
use fgit_crypto::sha256_digest;
use fgit_resource::{Grade, ResourceVector};
use fgit_schema::json::{Value, number, object, text};
use fgit_types::{
    GitHashAlgorithm as Format, GitOid, HeadGeneration, PolicyEpoch, PrincipalId, RegistryEpoch,
    RepositoryId,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-task-patch-unit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn claim(scratch: &Scratch) -> NativeTaskClaimRequest {
    claim_with_run(scratch).0
}
fn claim_with_run(scratch: &Scratch) -> (NativeTaskClaimRequest, IntentRun) {
    let root = outcome_index_root(&[]).unwrap();
    let body = RepositoryAuthorityHeadBody {
        repository_id: RepositoryId::from_bytes([0x27; 16]),
        generation: HeadGeneration::FIRST,
        predecessor_head_id: None,
        decision_tail_id: None,
        latest_decision_sequence: None,
        latest_committed_rcr_id: None,
        latest_repository_sequence: None,
        ref_root: root,
        forge_position_root: root,
        outcome_index_root: root,
        retention_root: root,
        outbox_root: root,
        configuration_root: root,
        policy_epoch: PolicyEpoch::FIRST,
        format_registry_epoch: RegistryEpoch::FIRST,
        last_checkpoint_id: None,
    };
    let authority_store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(919));
    let key = HeadKey::new(b"native-patch-unit".to_vec()).unwrap();
    let HeadInit::Created(read) = initialize_repository(&authority_store, &key, &body).unwrap()
    else {
        panic!("fresh")
    };
    let authenticated = authority_store.authenticate_head_receipt(&read).unwrap();
    let authority = AuthorityReadReceipt::from_authenticated_head(
        &authenticated,
        LogicalTime::new(10),
        [0x71; 32],
    )
    .unwrap();
    let run = IntentRun::new_authenticated(
        RunId::new(31),
        authority.clone(),
        ClassSet::from_classes(&[
            OperationClass::ReadCanonicalObject,
            OperationClass::TreeFsWorkspace,
            OperationClass::CreateCandidateObject,
        ]),
        ResourceVector::single(Grade::Bytes, spec::MIN_BUDGET_BYTES)
            .with(Grade::CpuMicros, spec::MIN_CPU_MICROS),
        LogicalTime::new(100),
    )
    .unwrap();
    let definition = NativeTaskDefinition::parse(br#"{"name":"patch-unit","objective":"modify an exact planned file","acceptance":"retain the change","paths":["file","other"],"checks":["unexecuted task text"]}"#).unwrap();
    let now = || Ok(LogicalTime::new(11));
    let mut store = NativeTaskStore::create(
        &scratch.0,
        &authority,
        PrincipalId::from_bytes([3; 16]),
        definition,
        &now,
    )
    .unwrap();
    let generation = *store.view().unwrap().snapshot.generation();
    let prepared = store
        .prepare_claim(&run, &authenticated, generation, root, LogicalTime::new(90))
        .unwrap();
    (prepared, run)
}
fn source(format: Format) -> String {
    match format {
        Format::Sha1 => "11".repeat(20),
        Format::Sha256 => "11".repeat(32),
    }
}
fn document(format: Format, paths: &[&str]) -> Value {
    object([
        ("reference", text("refs/heads/main")),
        ("expected_commit", text(source(format))),
        (
            "paths",
            Value::Array(paths.iter().map(|path| text(*path)).collect()),
        ),
        (
            "read_prefixes",
            Value::Array(
                paths
                    .iter()
                    .map(|path| path.split('/').next().unwrap())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .map(text)
                    .collect(),
            ),
        ),
        ("author", text("Task Host <host@example.invalid>")),
        ("committer", text("Task Host <host@example.invalid>")),
        ("timestamp", number(1730000000)),
        ("message", text("authorized native patch\n")),
    ])
}
fn parse(value: &Value, format: Format) -> Result<spec::Spec, String> {
    spec::Spec::parse(
        value.encode(spec::MAX_SPEC_BYTES).unwrap().as_bytes(),
        format,
    )
}
fn set(value: &Value, key: &str, replacement: Value) -> Value {
    let mut result = value.clone();
    let Value::Object(fields) = &mut result else {
        panic!("object")
    };
    fields.insert(key.to_owned(), replacement);
    result
}
const PATCH: &[u8] = b"diff --git a/file b/file\n--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+new\n";

#[test]
fn host_grants_are_strict_bounded_and_hash_domain_specific() {
    for format in [Format::Sha1, Format::Sha256] {
        let doc = document(format, &["file", "other"]);
        let spec = parse(&doc, format).unwrap();
        assert_eq!(
            spec.expected,
            GitOid::from_hex(format, &source(format)).unwrap()
        );
        assert_eq!(spec.paths.len(), 2);
        for (key, value) in [
            ("reference", text("refs/tags/not-a-branch")),
            ("expected_commit", text("0".repeat(source(format).len()))),
            ("timestamp", number(0)),
            ("timestamp", text("1730000000")),
            ("author", text("unstructured identity")),
            ("extra", Value::Bool(true)),
            ("paths", Value::Array(vec![text("file"), text("file")])),
        ] {
            assert!(parse(&set(&doc, key, value), format).is_err(), "{key}");
        }
        for path in ["../file", "/file", "a//file", "file/.", "a\\file", "file\n"] {
            assert!(parse(&document(format, &[path]), format).is_err());
        }
        let wrong = match format {
            Format::Sha1 => Format::Sha256,
            Format::Sha256 => Format::Sha1,
        };
        assert!(parse(&doc, wrong).is_err());
    }
}
#[test]
fn task_paths_cannot_grant_access_and_exact_grants_cannot_expand_to_descendants() {
    let scratch = Scratch::new();
    let original = claim(&scratch);
    let spec = parse(&document(Format::Sha1, &["file", "other"]), Format::Sha1).unwrap();
    spec.check_paths(&original, PATCH, &|| false).unwrap();
    assert!(spec.check_paths(&original, PATCH, &|| true).is_err());
    let without = parse(&document(Format::Sha1, &["other"]), Format::Sha1).unwrap();
    assert!(without.check_paths(&original, PATCH, &|| false).is_err());
    for path in ["file/nested", "not-in-original-task"] {
        let patch = String::from_utf8(PATCH.to_vec())
            .unwrap()
            .replace("a/file", &format!("a/{path}"))
            .replace("b/file", &format!("b/{path}"));
        assert!(
            spec.check_paths(&original, patch.as_bytes(), &|| false)
                .is_err()
        );
        let independent = parse(&document(Format::Sha1, &[path]), Format::Sha1).unwrap();
        assert!(
            independent
                .check_paths(&original, patch.as_bytes(), &|| false)
                .is_err()
        );
    }
    let rename =
        b"diff --git a/file b/other\nsimilarity index 100%\nrename from file\nrename to other\n";
    spec.check_paths(&original, rename, &|| false).unwrap();
    assert!(without.check_paths(&original, rename, &|| false).is_err());
}
#[test]
fn input_identity_covers_actual_patch_and_canonical_host_grants() {
    let scratch = Scratch::new();
    let original = claim(&scratch);
    let a = parse(&document(Format::Sha1, &["file", "other"]), Format::Sha1).unwrap();
    let reversed = parse(&document(Format::Sha1, &["other", "file"]), Format::Sha1).unwrap();
    assert_eq!(
        a.commitment(&original, PATCH),
        reversed.commitment(&original, PATCH)
    );
    assert_eq!(
        a.commitment(&original, PATCH),
        a.commitment_with_patch_identity(&original, PATCH.len() as u64, sha256_digest(PATCH))
    );
    assert_ne!(
        a.commitment(&original, PATCH),
        a.commitment(&original, b"other patch")
    );
    for (key, value) in [
        ("message", text("changed")),
        ("reference", text("refs/heads/other")),
        ("timestamp", number(1730000001)),
    ] {
        let changed = parse(
            &set(&document(Format::Sha1, &["file", "other"]), key, value),
            Format::Sha1,
        )
        .unwrap();
        assert_ne!(
            a.commitment(&original, PATCH),
            changed.commitment(&original, PATCH)
        );
    }
}

fn receipt(
    original: &NativeTaskClaimRequest,
    spec: &spec::Spec,
    format: Format,
    bundle: &[u8],
) -> Vec<u8> {
    // Codec fixture only. Native candidate construction has separate real-node tests.
    object([
        ("profile", text("native-task-candidate-v1")),
        ("request_id", text(hex(&original.request_id()))),
        ("run_commitment", text(hex(&original.expected_run()))),
        (
            "input_commitment",
            text(hex(&spec.commitment(original, PATCH))),
        ),
        ("reference", text("refs/heads/main")),
        ("source_commit", text(source(format))),
        ("source_rcr", text("codec-fixture-not-native-evidence")),
        (
            "candidate_commit",
            text("22".repeat(source(format).len() / 2)),
        ),
        ("root_tree", text("33".repeat(source(format).len() / 2))),
        ("patch_sha256", text(hex(&sha256_digest(PATCH)))),
        ("patch_bytes", number(PATCH.len() as u64)),
        ("bundle_sha256", text(hex(&sha256_digest(bundle)))),
        ("commit_body_sha256", text("44".repeat(32))),
        ("bundle_bytes", number(bundle.len() as u64)),
        ("object_count", number(3)),
        ("paths", Value::Array(vec![text(hex(b"file"))])),
        ("checks_executed", Value::Bool(false)),
        ("repository_published", Value::Bool(false)),
    ])
    .encode(artifact::MAX_RECEIPT_BYTES)
    .unwrap()
    .into_bytes()
}
#[test]
fn artifact_decoder_binds_complete_bytes_and_pins_in_both_formats() {
    let scratch = Scratch::new();
    let original = claim(&scratch);
    for format in [Format::Sha1, Format::Sha256] {
        let spec = parse(&document(format, &["file"]), format).unwrap();
        let bundle = b"bounded codec payload; not native Git validation evidence";
        let receipt = receipt(&original, &spec, format, bundle);
        let encoded = artifact::encode(bundle, &receipt).unwrap();
        let input = spec.commitment(&original, PATCH);
        let decoded = artifact::decode(&encoded, &original, &spec, input, format).unwrap();
        assert_eq!(decoded.bundle, bundle);
        assert_eq!(decoded.receipt, receipt);
        for length in [0, 7, 19, 20, encoded.len() - 1] {
            assert!(artifact::decode(&encoded[..length], &original, &spec, input, format).is_err());
        }
        let mut changed = encoded.clone();
        changed[20] ^= 1;
        assert!(artifact::decode(&changed, &original, &spec, input, format).is_err());
        changed = encoded.clone();
        changed.push(0);
        assert!(artifact::decode(&changed, &original, &spec, input, format).is_err());
        assert!(artifact::decode(&encoded, &original, &spec, [0x55; 32], format).is_err());
        let other_spec = parse(
            &set(&document(format, &["file"]), "message", text("different")),
            format,
        )
        .unwrap();
        assert!(artifact::decode(&encoded, &original, &other_spec, input, format).is_err());
    }
}

#[cfg(unix)]
#[test]
fn attempt_custody_survives_reopen_and_refuses_reissue_aliases_and_exposed_modes() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let scratch = Scratch::new();
    let run = RunId::new(9);
    let directory = custody::Directory::open(&scratch.0, run, true).unwrap();
    directory.write_new("input.json", b"original").unwrap();
    directory
        .write_new("candidate.fgpatch", b"retained candidate")
        .unwrap();
    assert!(directory.write_new("input.json", b"replacement").is_err());
    assert!(custody::Directory::open(&scratch.0, run, true).is_err());
    let path = directory.path().to_path_buf();
    drop(directory);
    let recovered = custody::Directory::open(&scratch.0, run, false).unwrap();
    assert_eq!(recovered.read("input.json", 64).unwrap(), b"original");
    let linked = path.join("failure.json");
    std::fs::hard_link(path.join("input.json"), &linked).unwrap();
    assert!(recovered.read("input.json", 64).is_err());
    std::fs::remove_file(linked).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(recovered.read("input.json", 64).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(recovered.read("input.json", 64).unwrap(), b"original");
    drop(recovered);
    let second = RunId::new(10);
    symlink(
        &path,
        scratch.0.join(format!("patch-{:032x}", second.value())),
    )
    .unwrap();
    assert!(custody::Directory::open(&scratch.0, second, false).is_err());
    assert!(custody::Directory::open(&scratch.0, second, true).is_err());
}

#[cfg(unix)]
#[test]
fn renamed_task_parent_cannot_publish_or_disclose_from_the_replacement() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new();
    let task = scratch.0.join("task");
    std::fs::create_dir(&task).unwrap();
    std::fs::set_permissions(&task, std::fs::Permissions::from_mode(0o700)).unwrap();
    let directory = custody::Directory::open(&task, RunId::new(11), true).unwrap();
    std::fs::rename(&task, scratch.0.join("old-task")).unwrap();
    std::fs::create_dir(&task).unwrap();
    std::fs::set_permissions(&task, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(directory.write_new("input.json", b"not published").is_err());
    assert!(directory.read("input.json", 64).is_err());
    assert!(!directory.path().join("input.json").exists());
}
