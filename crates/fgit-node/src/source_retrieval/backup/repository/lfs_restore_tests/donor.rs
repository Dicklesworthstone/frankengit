//! Damaged native Git pointer storage recovered into a complete current source
//! and LFS pair. All archives, custody reads and restore boundaries are real.
use super::*;
use crate::MaterializedAdmission;
use fgit_forge::{
    ExpectedVersion, IssueNumber,
    event::issue::{IssueAction, IssueCommand},
};
use std::cell::Cell;
use std::os::unix::fs::{PermissionsExt, symlink};

const NEWER_PAYLOAD: &[u8] = b"LFS payload admitted after the donor\0\xfd\n";

fn source_args(source: &Source, output: &Path) -> Vec<String> {
    [
        "export",
        source.root.to_str().unwrap(),
        output.to_str().unwrap(),
        TENANT,
        REPOSITORY,
        "--trusted-local",
        "--object-format",
        source.format.as_str(),
    ]
    .map(str::to_owned)
    .to_vec()
}

fn paired_args(
    source: &Source,
    output: &Path,
    companion: &Path,
    donor: &Path,
    verification: &Path,
) -> Vec<String> {
    let mut args = source_args(source, output);
    args.extend(
        [
            "--donor-backup",
            donor.to_str().unwrap(),
            "--donor-sha256",
            &hex(&pin(donor)),
            "--donor-scratch",
            verification.to_str().unwrap(),
            "--donor-verification-instance",
            "7771",
            "--lfs-root",
            source.custody.to_str().unwrap(),
            "--lfs-output",
            companion.to_str().unwrap(),
        ]
        .map(str::to_owned),
    );
    args
}

fn run(args: &[String]) -> Result<String, String> {
    let mut receipt = Vec::new();
    repository::run(args, &mut receipt)?;
    String::from_utf8(receipt).map_err(|error| error.to_string())
}

fn pin(path: &Path) -> [u8; 32] {
    fgit_crypto::sha256_digest(&fs::read(path).unwrap())
}

fn open(root: &Path, format: GitHashAlgorithm) -> OneNode {
    let mut node =
        OneNode::open_existing(node_config(root, format).with_worker_threads(2)).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    node
}

fn materialized(node: &OneNode) -> MaterializedAdmission {
    node.runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .unwrap()
}

fn issue() -> IssueCommand {
    IssueCommand {
        number: IssueNumber::try_new(1).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: IssueAction::Open {
            title: "Newer than pointer donor".into(),
            body: "The current issue and outcome must survive paired recovery".into(),
            labels: vec![],
        },
    }
}

fn session() -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        PrincipalId::from_bytes([7; 16]),
        IdempotencyKey::new(b"paired-donor-new-issue".to_vec()).unwrap(),
    )
}

fn admit_newer_pointer(source: &Source, node: &OneNode) {
    let blob = loose(
        &source.git,
        source.format,
        GitObjectKind::Blob,
        lfs_object(NEWER_PAYLOAD).pointer().as_bytes(),
    );
    let mut tree = b"100644 newer.bin\0".to_vec();
    tree.extend_from_slice(blob.as_bytes());
    let tree = loose(&source.git, source.format, GitObjectKind::Tree, &tree);
    let parent_hex = fs::read_to_string(source.git.join("refs/heads/main")).unwrap();
    let parent_oid = GitOid::from_hex(source.format, parent_hex.trim()).unwrap();
    let commit = loose(&source.git, source.format, GitObjectKind::Commit,
        format!("tree {tree}\nparent {}\nauthor LFS <lfs@example.invalid> 3 +0000\ncommitter LFS <lfs@example.invalid> 3 +0000\n\nnewer than donor\n", parent_hex.trim()).as_bytes());
    fs::write(source.git.join("refs/heads/main"), format!("{commit}\n")).unwrap();
    let main_ref = fgit_types::RefName::try_new(b"refs/heads/main").unwrap();
    let imported = node
        .runtime()
        .block_on(node.fetch_loose_git_directory_with_policy_durable_in(
            &node.request_context(),
            &source.git,
            PrincipalId::from_bytes([3; 16]),
            b"paired-donor-new-lfs",
            &[crate::BundleRefMapping {
                source: main_ref.clone(),
                destination: main_ref,
                expected_old: Some(parent_oid),
            }],
            crate::LocalGitFetchUpdatePolicy::FastForwardOnly,
            None,
        ))
        .unwrap();
    assert!(matches!(
        imported.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let store = LfsStore::open(
        &source.custody,
        TenantId::from_hex(TENANT).unwrap(),
        RepositoryId::from_hex(REPOSITORY).unwrap(),
        source.incarnation,
    )
    .unwrap();
    let op = ArtifactOperation::new(1024 * 1024, Duration::from_secs(30), &|| true).unwrap();
    store
        .put(
            lfs_object(NEWER_PAYLOAD),
            &mut Cursor::new(NEWER_PAYLOAD),
            &op,
        )
        .unwrap();
}

// Find only this fixture's already-admitted envelope to inject physical damage.
// Production selection and recovery continue to use the canonical inventory.
fn damage_historical_pointer(source: &Source) -> PathBuf {
    let oid = fgit_crypto::git_object_id(
        source.format,
        GitObjectKind::Blob,
        lfs_object(OLD_PAYLOAD).pointer().as_bytes(),
    );
    let mut pending = vec![source.root.clone()];
    let mut found = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file()
                && entry.file_name().to_str() == Some(oid.to_string().as_str())
                && fs::read(entry.path()).unwrap().starts_with(b"FGOB")
            {
                found.push(entry.path());
            }
        }
    }
    assert_eq!(found.len(), 1, "one real historical pointer envelope");
    let path = found.pop().unwrap();
    fs::write(&path, b"damaged historical Git LFS pointer envelope").unwrap();
    path
}

#[test]
fn paired_donor_recovers_corrupt_pointer_newer_forge_and_historical_lfs_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut source = Source::new(&scratch, format, true);
        // A restored node keeps LFS under its node root. Exercise that supported
        // read-only nesting as well as the normal sibling custody layout.
        if format == GitHashAlgorithm::Sha256 {
            let nested = source.root.join("lfs");
            fs::rename(&source.custody, &nested).unwrap();
            source.custody = nested;
        }
        let donor = scratch.0.join("old-source.fg");
        run(&source_args(&source, &donor)).unwrap();
        let donor_bytes = fs::read(&donor).unwrap();
        let node = open(&source.root, format);
        let old = materialized(&node);
        admit_newer_pointer(&source, &node);
        let issued = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &node.request_context(),
                &session(),
                &issue(),
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            issued.1.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let checkpoint = node
            .runtime()
            .block_on(node.checkpoint_outcomes_in(&node.request_context(), Default::default()))
            .unwrap();
        assert!(checkpoint.published);
        let expected = materialized(&node);
        assert!(
            expected.authenticated().receipt().generation()
                > old.authenticated().receipt().generation()
        );
        assert_ne!(
            expected.snapshot().forge_positions,
            old.snapshot().forge_positions
        );
        node.shutdown().unwrap();

        let intact = scratch.0.join("intact-current.fg");
        let intact_lfs = scratch.0.join("intact-current.fglf");
        source.export(&intact, &intact_lfs).unwrap();
        let damaged = damage_historical_pointer(&source);
        let output = scratch.0.join("current-recovery.fg");
        let companion = scratch.0.join("current-recovery.fglf");
        assert!(source.export(&output, &companion).is_err());
        assert!(!output.exists());
        assert!(!companion.exists());
        let verification = scratch.0.join("donor-verify");
        let receipt = run(&paired_args(
            &source,
            &output,
            &companion,
            &donor,
            &verification,
        ))
        .unwrap();
        assert!(receipt.contains("\"donor_backup\":"), "{receipt}");
        assert!(
            receipt.contains("\"source_objects_repaired\":false"),
            "{receipt}"
        );
        assert!(
            receipt.contains("\"lfs_payloads_included\":true"),
            "{receipt}"
        );
        assert!(
            receipt.contains("\"objects\":3,\"payload_bytes\":"),
            "{receipt}"
        );
        assert!(
            receipt.contains("\"local_objects_supplied\":3"),
            "{receipt}"
        );
        assert_eq!(fs::read(&output).unwrap(), fs::read(&intact).unwrap());
        assert_eq!(
            fs::read(&companion).unwrap(),
            fs::read(&intact_lfs).unwrap(),
            "LFS binds the complete current source authority, including the donor-supplied historical pointer"
        );
        assert_eq!(fs::read(&donor).unwrap(), donor_bytes);
        assert_eq!(
            fs::read(&damaged).unwrap(),
            b"damaged historical Git LFS pointer envelope"
        );
        assert!(!verification.exists());
        let node = open(&source.root, format);
        assert_eq!(
            materialized(&node).authenticated().receipt(),
            expected.authenticated().receipt()
        );
        node.shutdown().unwrap();

        let pair = Pair {
            pin: pin(&output),
            companion_pin: pin(&companion),
            input: output,
            companion,
            incarnation: source.incarnation,
        };
        // Remove both original custody roots and the donor. Only the resulting
        // current pair may contribute to verification and fresh-node restore.
        if source.custody.starts_with(&source.root) {
            fs::remove_dir_all(&source.custody).unwrap();
            fs::remove_dir_all(&source.root).unwrap();
            fs::remove_dir_all(&source.git).unwrap();
        } else {
            source.retire();
        }
        fs::remove_file(&donor).unwrap();
        let verify_root = scratch.0.join("current-verify");
        let verified = run(&pair.verify_args(&verify_root)).unwrap();
        assert!(verified.contains("\"lfs_payloads_verified\":true"));
        assert!(!verify_root.exists());
        let mut restore = pair.restore(scratch.0.join("restored"));
        let restored = execute(&restore).unwrap();
        assert!(restored.contains("\"lfs_payloads_restored\":true"));
        pair.assert_custody(&restore.output);
        let store = LfsStore::open(
            &restore.output.join("lfs"),
            TenantId::from_hex(TENANT).unwrap(),
            RepositoryId::from_hex(REPOSITORY).unwrap(),
            pair.incarnation,
        )
        .unwrap();
        let op = ArtifactOperation::new(1024 * 1024, Duration::from_secs(30), &|| true).unwrap();
        assert_eq!(
            store.read(lfs_object(NEWER_PAYLOAD), &op).unwrap(),
            NEWER_PAYLOAD,
            "a current-only pointer and payload cannot be dropped in favor of the donor inventory"
        );
        let node = open(&restore.output, format);
        let actual = materialized(&node);
        assert_eq!(
            actual.authenticated().receipt().body(),
            expected.authenticated().receipt().body()
        );
        assert_eq!(actual.snapshot(), expected.snapshot());
        let recovered = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &node.request_context(),
                &session(),
                &issue(),
                Default::default(),
            ))
            .unwrap();
        assert_eq!(
            recovered, issued,
            "original issue outcome survives current checkpoint"
        );
        node.shutdown().unwrap();
        let published = snapshot(&restore.output);
        restore.resume = true;
        assert!(
            execute(&restore)
                .unwrap()
                .contains("\"already_published\":true")
        );
        assert_eq!(snapshot(&restore.output), published);
        pair.assert_custody(&restore.output);
    }
}

#[test]
fn paired_donor_cannot_replace_a_missing_historical_lfs_payload_with_its_pointer() {
    let scratch = Scratch::new();
    let source = Source::new(&scratch, GitHashAlgorithm::Sha256, false);
    let donor = scratch.0.join("old.fg");
    run(&source_args(&source, &donor)).unwrap();
    let donor_bytes = fs::read(&donor).unwrap();
    let damaged = damage_historical_pointer(&source);
    let output = scratch.0.join("recovery.fg");
    let companion = scratch.0.join("recovery.fglf");
    let verification = scratch.0.join("verify");
    let args = paired_args(&source, &output, &companion, &donor, &verification);
    assert!(run(&args).is_err());
    assert!(!output.exists());
    assert!(!companion.exists());
    assert!(!verification.exists());
    assert_eq!(fs::read(&donor).unwrap(), donor_bytes);
    assert_eq!(
        fs::read(&damaged).unwrap(),
        b"damaged historical Git LFS pointer envelope"
    );

    let store = LfsStore::open(
        &source.custody,
        TenantId::from_hex(TENANT).unwrap(),
        RepositoryId::from_hex(REPOSITORY).unwrap(),
        source.incarnation,
    )
    .unwrap();
    let op = ArtifactOperation::new(1024 * 1024, Duration::from_secs(30), &|| true).unwrap();
    store
        .put(lfs_object(OLD_PAYLOAD), &mut Cursor::new(OLD_PAYLOAD), &op)
        .unwrap();
    let receipt = run(&args).unwrap();
    assert!(receipt.contains("\"lfs_payloads_included\":true"));
    assert!(output.exists());
    assert!(companion.exists());
    assert_eq!(fs::read(&donor).unwrap(), donor_bytes);
}

#[test]
fn paired_donor_rechecks_custody_and_cancellation_before_companion_publication() {
    for interruption in ["custody-mode", "companion-parent", "cancel"] {
        let scratch = Scratch::new();
        let source = Source::new(&scratch, GitHashAlgorithm::Sha1, true);
        let donor = scratch.0.join("old.fg");
        run(&source_args(&source, &donor)).unwrap();
        let donor_bytes = fs::read(&donor).unwrap();
        let damaged = damage_historical_pointer(&source);
        let output = scratch.0.join("recovery.fg");
        let companion_parent = scratch.0.join("original-companion-parent");
        let replacement_parent = scratch.0.join("replacement-companion-parent");
        let alias = scratch.0.join("companion-parent");
        fs::create_dir(&companion_parent).unwrap();
        fs::create_dir(&replacement_parent).unwrap();
        symlink(&companion_parent, &alias).unwrap();
        let companion = alias.join("recovery.fglf");
        let verification = scratch.0.join("verify");
        let args = paired_args(&source, &output, &companion, &donor, &verification);
        let parsed = repository::parse(&args).unwrap();
        let deadline = parsed.profile.start();
        let (mut prepared, guard) = parsed
            .donor
            .as_ref()
            .unwrap()
            .prepare(
                &parsed.root,
                &parsed.destination,
                Some((&source.custody, &companion)),
                (parsed.tenant, parsed.repository, parsed.format),
                parsed.profile,
                deadline,
            )
            .unwrap();
        let visits = Cell::new(0);
        let permissions = fs::metadata(&source.custody).unwrap().permissions();
        let check = || {
            visits.set(visits.get() + 1);
            // The third publication check follows complete source/LFS readback
            // and node shutdown, but precedes the first final-name link.
            if visits.get() == 3 {
                match interruption {
                    "cancel" => return Err("paired publication cancelled".into()),
                    "companion-parent" => {
                        fs::remove_file(&alias).unwrap();
                        symlink(&replacement_parent, &alias).unwrap();
                    }
                    "custody-mode" => {
                        fs::set_permissions(
                            &source.custody,
                            fs::Permissions::from_mode(permissions.mode() ^ 0o010),
                        )
                        .unwrap();
                    }
                    _ => unreachable!(),
                }
            }
            guard.check(|| deadline.check())
        };
        let result = repository::publish_streamed(
            &output,
            |file| repository::build_export(&parsed, file, deadline, Some(&mut prepared), &check),
            || guard.check(|| deadline.check()),
        );
        let error = result.unwrap_err();
        assert_eq!(
            visits.get(),
            3,
            "real export completed before interruption: {error}"
        );
        let expected_error = match interruption {
            "cancel" => "cancelled",
            "companion-parent" => "parent alias changed",
            _ => "identity changed",
        };
        assert!(error.contains(expected_error), "{error}");
        fs::set_permissions(&source.custody, permissions).unwrap();
        if interruption == "companion-parent" {
            fs::remove_file(&alias).unwrap();
            symlink(&companion_parent, &alias).unwrap();
        }
        assert!(!output.exists());
        assert!(!companion.exists());
        assert!(!replacement_parent.join("recovery.fglf").exists());
        assert_eq!(fs::read(&donor).unwrap(), donor_bytes);
        assert_eq!(
            fs::read(&damaged).unwrap(),
            b"damaged historical Git LFS pointer envelope"
        );
        let receipt = run(&args).unwrap();
        assert!(receipt.contains("\"lfs_payloads_included\":true"));
    }
}

#[test]
fn paired_donor_refuses_existing_hardlinked_companion_without_overwriting_inputs() {
    let scratch = Scratch::new();
    let source = Source::new(&scratch, GitHashAlgorithm::Sha1, true);
    let donor = scratch.0.join("old.fg");
    run(&source_args(&source, &donor)).unwrap();
    let donor_bytes = fs::read(&donor).unwrap();
    let output = scratch.0.join("recovery.fg");
    let companion = scratch.0.join("recovery.fglf");
    let verification = scratch.0.join("verify");
    fs::hard_link(&donor, &companion).unwrap();
    let error = run(&paired_args(
        &source,
        &output,
        &companion,
        &donor,
        &verification,
    ))
    .unwrap_err();
    assert!(error.contains("destination already exists"), "{error}");
    assert!(!output.exists());
    assert!(!verification.exists());
    assert_eq!(fs::read(&companion).unwrap(), donor_bytes);
    assert_eq!(fs::read(&donor).unwrap(), donor_bytes);
}
