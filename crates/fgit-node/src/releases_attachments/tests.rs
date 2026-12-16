//! Real-node and loopback HTTP integration tests for native release and
//! attachment records (`frankengit-epic-zy8q.32`).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::event::attachment::{AttachmentState, AttachmentTarget};
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::event::release::{ReleaseAssetMeta, ReleaseState};
use fgit_forge::{AggregateVersion, AttachmentNumber, ExpectedVersion, IssueNumber, ReleaseNumber};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, HeadGeneration, PrincipalId, RefName, RepositoryId, TenantId,
};

use super::sidecar::{hex_16, hex_32};
use super::*;
use crate::storage_maintenance::NodeGcOptions;
use crate::{GitDaemonServerLimits, LoopbackReceiveSession, NodeConfig, OneNode};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fg-rel-att-test-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x42; 16])
}

fn session(key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        actor(),
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn write_loose_object(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    body: &[u8],
) -> fgit_types::GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [
        format!("{} {}\0", kind.label(), body.len()).as_bytes(),
        body,
    ]
    .concat();
    let n = u16::try_from(raw.len()).unwrap();
    let mut bytes = vec![0x78, 0x01, 0x01];
    bytes.extend(n.to_le_bytes());
    bytes.extend((!n).to_le_bytes());
    bytes.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), v| {
        let a = (a + u32::from(*v)) % 65521;
        (a, (b + a) % 65521)
    });
    bytes.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    let dir = root.join("objects").join(&hex[..2]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(&hex[2..]), bytes).unwrap();
    id
}

fn seed_node_with_tags_and_issue(root: &Path, name: &str, max_custody_bytes: u64) -> OneNode {
    let source = root.join(format!("{name}-git-seed"));
    fs::create_dir_all(source.join("refs/heads")).unwrap();
    fs::create_dir_all(source.join("refs/tags")).unwrap();
    fs::write(source.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        source.join("config"),
        "[core]\nrepositoryformatversion = 0\nbare = true\n",
    )
    .unwrap();
    let blob = write_loose_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Blob,
        b"hello\n",
    );
    let tree = write_loose_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Tree,
        &[b"100644 README.md\0".as_slice(), blob.as_bytes()].concat(),
    );
    let commit = write_loose_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Commit,
        format!(
            "tree {tree}\nauthor Test <test@example.invalid> 1700000000 +0000\ncommitter Test <test@example.invalid> 1700000000 +0000\n\ninitial\n"
        )
        .as_bytes(),
    );
    fs::write(source.join("refs/heads/main"), format!("{commit}\n")).unwrap();
    fs::write(source.join("refs/tags/v1.0.0"), format!("{commit}\n")).unwrap();
    fs::write(source.join("refs/tags/v2.0.0"), format!("{commit}\n")).unwrap();

    let cfg = NodeConfig::new(
        root.join(name),
        TenantId::from_bytes([0x11; 16]),
        RepositoryId::from_bytes([0x22; 16]),
    )
    .with_object_format(GitHashAlgorithm::Sha1)
    .with_worker_threads(2)
    .with_forge_custody_max_bytes(max_custody_bytes);

    let (mut node, _) = OneNode::init(cfg).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let req = node.request_context();
    let import = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(&req, &source, actor(), b"seed-tags"))
        .unwrap();
    assert!(
        import
            .commands
            .iter()
            .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
    );

    // Admit issue #1 so attachments can target issue:1 and issue-comment:1:1.
    let open_issue = IssueCommand {
        number: IssueNumber::try_new(1).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: IssueAction::Open {
            title: "Tracking issue".to_owned(),
            body: "Attachments attach here".to_owned(),
            labels: Vec::new(),
        },
    };
    let (_, issue_outcome) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &session("seed-issue-1"),
            &open_issue,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        issue_outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));

    node
}

#[test]
fn release_and_attachment_full_lifecycle_totals_and_gc_reclamation() {
    let scratch = Scratch::new("lifecycle-gc");
    let node = seed_node_with_tags_and_issue(scratch.path(), "node", DEFAULT_MAX_CUSTODY_BYTES);
    let req = node.request_context();

    // Refused: release bound to nonexistent tag (paired with accepted release on refs/tags/v1.0.0).
    let missing_tag = node.runtime().block_on(node.create_release_in(
        &req,
        &session("rel-missing-tag"),
        CreateReleaseInput {
            number: ReleaseNumber::try_new(99).unwrap(),
            tag_name: RefName::try_new(b"refs/tags/nonexistent").unwrap(),
            name: "Should fail".to_owned(),
            body: String::new(),
            draft: false,
            prerelease: false,
        },
        AdmissionLimits::default(),
    ));
    assert!(matches!(
        missing_tag,
        Err(ReleaseAttachmentRefusal::AdmissionRefused(_))
    ));

    // Accepted twin: release #1 on existing refs/tags/v1.0.0 and release #2 on refs/tags/v2.0.0.
    let (_, rel1) = node
        .runtime()
        .block_on(node.create_release_in(
            &req,
            &session("rel-1-create"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v1.0.0").unwrap(),
                name: "Release v1.0.0".to_owned(),
                body: "First release".to_owned(),
                draft: false,
                prerelease: false,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(rel1.state, ReleaseState::Live);
    assert_eq!(rel1.version, AggregateVersion::FIRST);

    let (_, rel2) = node
        .runtime()
        .block_on(node.create_release_in(
            &req,
            &session("rel-2-create"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(2).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v2.0.0").unwrap(),
                name: "Release v2.0.0".to_owned(),
                body: "Second release".to_owned(),
                draft: false,
                prerelease: true,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(rel2.state, ReleaseState::Live);

    // Attach verified assets to release #1 (120 bytes) and release #2 (200 bytes).
    let asset1_bytes = vec![0xAA_u8; 120];
    let asset1_sha = sha256_digest(&asset1_bytes);
    let (_, rel1) = node
        .runtime()
        .block_on(node.attach_release_asset_bytes_in(
            &req,
            &session("rel-1-asset-1"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel1.version),
                asset: ReleaseAssetMeta {
                    name: "app-v1.tar.gz".to_owned(),
                    media_type: "application/gzip".to_owned(),
                    byte_length: asset1_bytes.len() as u64,
                    sha256: asset1_sha,
                },
            },
            &asset1_bytes,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(rel1.assets.len(), 1);

    let asset2_bytes = vec![0xBB_u8; 200];
    let asset2_sha = sha256_digest(&asset2_bytes);
    let (_, rel2) = node
        .runtime()
        .block_on(node.attach_release_asset_bytes_in(
            &req,
            &session("rel-2-asset-1"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(2).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel2.version),
                asset: ReleaseAssetMeta {
                    name: "app-v2.tar.gz".to_owned(),
                    media_type: "application/gzip".to_owned(),
                    byte_length: asset2_bytes.len() as u64,
                    sha256: asset2_sha,
                },
            },
            &asset2_bytes,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(rel2.assets.len(), 1);

    // Refused: attachment referencing nonexistent issue #99 (paired with accepted issue #1).
    let att_bytes_1 = b"screenshot-png-bytes-1234567890".to_vec();
    let att_sha_1 = sha256_digest(&att_bytes_1);
    let bad_target = node.runtime().block_on(node.create_attachment_bytes_in(
        &req,
        &session("att-bad-target"),
        CreateAttachmentInput {
            number: AttachmentNumber::try_new(99).unwrap(),
            target: AttachmentTarget::Issue(IssueNumber::try_new(99).unwrap()),
            filename: "nope.png".to_owned(),
            media_type: "image/png".to_owned(),
            byte_length: att_bytes_1.len() as u64,
            sha256: att_sha_1,
        },
        &att_bytes_1,
        AdmissionLimits::default(),
    ));
    assert!(matches!(
        bad_target,
        Err(ReleaseAttachmentRefusal::AdmissionRefused(_))
    ));

    // Accepted twins: attachment #1 on issue:1 and attachment #2 on issue-comment:1:1.
    let (_, att1) = node
        .runtime()
        .block_on(node.create_attachment_bytes_in(
            &req,
            &session("att-1-create"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
                filename: "diag.png".to_owned(),
                media_type: "image/png".to_owned(),
                byte_length: att_bytes_1.len() as u64,
                sha256: att_sha_1,
            },
            &att_bytes_1,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(att1.state, AttachmentState::Live);

    let att_bytes_2 = vec![0xCC_u8; 75];
    let att_sha_2 = sha256_digest(&att_bytes_2);
    let (_, att2) = node
        .runtime()
        .block_on(node.create_attachment_bytes_in(
            &req,
            &session("att-2-create"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(2).unwrap(),
                target: AttachmentTarget::IssueComment {
                    issue: IssueNumber::try_new(1).unwrap(),
                    comment_index: 1,
                },
                filename: "trace.log".to_owned(),
                media_type: "text/plain".to_owned(),
                byte_length: att_bytes_2.len() as u64,
                sha256: att_sha_2,
            },
            &att_bytes_2,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(att2.state, AttachmentState::Live);

    // Exact per-repository byte total == sum of stored asset and attachment lengths.
    let totals = node
        .runtime()
        .block_on(node.custody_byte_totals_in(&req))
        .unwrap();
    assert_eq!(totals.live_releases, 2);
    assert_eq!(totals.live_release_assets, 2);
    assert_eq!(totals.release_asset_bytes, 120 + 200);
    assert_eq!(totals.live_attachments, 2);
    assert_eq!(totals.attachment_bytes, (att_bytes_1.len() + 75) as u64);
    assert_eq!(
        totals.total_bytes,
        120 + 200 + (att_bytes_1.len() + 75) as u64
    );

    // Verified reads return exact bytes.
    let (_, read_a1) = node
        .runtime()
        .block_on(node.read_release_asset_bytes_in(
            &req,
            ReleaseNumber::try_new(1).unwrap(),
            "app-v1.tar.gz",
        ))
        .unwrap();
    assert_eq!(read_a1, asset1_bytes);
    let (_, read_att1) = node
        .runtime()
        .block_on(node.read_attachment_bytes_in(&req, AttachmentNumber::try_new(1).unwrap()))
        .unwrap();
    assert_eq!(read_att1, att_bytes_1);

    // Delete release #1 and attachment #1.
    let (_, del_rel1) = node
        .runtime()
        .block_on(node.delete_release_in(
            &req,
            &session("rel-1-delete"),
            ReleaseNumber::try_new(1).unwrap(),
            ExpectedVersion::Exactly(rel1.version),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(del_rel1.state, ReleaseState::Deleted);

    let (_, del_att1) = node
        .runtime()
        .block_on(node.delete_attachment_in(
            &req,
            &session("att-1-delete"),
            AttachmentNumber::try_new(1).unwrap(),
            ExpectedVersion::Exactly(att1.version),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(del_att1.state, AttachmentState::Deleted);

    // Byte totals immediately exclude deleted records.
    let totals_after_delete = node
        .runtime()
        .block_on(node.custody_byte_totals_in(&req))
        .unwrap();
    assert_eq!(totals_after_delete.live_releases, 1);
    assert_eq!(totals_after_delete.release_asset_bytes, 200);
    assert_eq!(totals_after_delete.live_attachments, 1);
    assert_eq!(totals_after_delete.attachment_bytes, 75);
    assert_eq!(totals_after_delete.total_bytes, 275);

    // Dry-run GC reports reclaimable custody entries without freeing them yet.
    let dry_report = node
        .runtime()
        .block_on(node.run_gc_in(
            &req,
            NodeGcOptions {
                apply: false,
                ..NodeGcOptions::default()
            },
        ))
        .unwrap();
    assert_eq!(dry_report.reclaimable_custody_entries, 2);
    assert_eq!(dry_report.deleted_custody_entries, 0);
    assert!(dry_report.reclaimable_custody_bytes >= 120 + att_bytes_1.len() as u64);
    assert_eq!(dry_report.freed_custody_bytes, 0);

    // Applied GC reclaims deleted custody entries while preserving surviving live entries.
    let apply_report = node
        .runtime()
        .block_on(node.run_gc_in(
            &req,
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
        ))
        .unwrap();
    assert_eq!(apply_report.deleted_custody_entries, 2);
    assert!(apply_report.freed_custody_bytes >= 120 + att_bytes_1.len() as u64);

    // Deleted bytes are gone from custody store and unreachable via read APIs.
    assert!(matches!(
        node.runtime().block_on(node.read_release_asset_bytes_in(
            &req,
            ReleaseNumber::try_new(1).unwrap(),
            "app-v1.tar.gz",
        )),
        Err(ReleaseAttachmentRefusal::RecordNotFound)
    ));
    assert!(matches!(
        node.runtime()
            .block_on(node.read_attachment_bytes_in(&req, AttachmentNumber::try_new(1).unwrap())),
        Err(ReleaseAttachmentRefusal::RecordNotFound)
    ));
    #[cfg(unix)]
    {
        let rel_store = ForgeCustodyStore::open_if_present(
            node.storage_root(),
            node.tenant_id,
            node.repository_id,
            node.repository_incarnation_id,
            CustodyDomain::ReleaseAsset,
            HARD_MAX_CUSTODY_BYTES,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            rel_store.read_verified_bytes(asset1_sha, 120, Duration::from_secs(30), &|| true),
            Err(ReleaseAttachmentRefusal::AssetNotFound)
        ));
        let att_store = ForgeCustodyStore::open_if_present(
            node.storage_root(),
            node.tenant_id,
            node.repository_id,
            node.repository_incarnation_id,
            CustodyDomain::Attachment,
            HARD_MAX_CUSTODY_BYTES,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            att_store.read_verified_bytes(
                att_sha_1,
                att_bytes_1.len() as u64,
                Duration::from_secs(30),
                &|| true
            ),
            Err(ReleaseAttachmentRefusal::AssetNotFound)
        ));
    }

    // Live release #2 asset and live attachment #2 survived GC completely intact!
    let (_, live_a2) = node
        .runtime()
        .block_on(node.read_release_asset_bytes_in(
            &req,
            ReleaseNumber::try_new(2).unwrap(),
            "app-v2.tar.gz",
        ))
        .unwrap();
    assert_eq!(live_a2, asset2_bytes);
    let (_, live_att2) = node
        .runtime()
        .block_on(node.read_attachment_bytes_in(&req, AttachmentNumber::try_new(2).unwrap()))
        .unwrap();
    assert_eq!(live_att2, att_bytes_2);

    // Second GC pass sees 0 reclaimable custody entries.
    let second_gc = node
        .runtime()
        .block_on(node.run_gc_in(
            &req,
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
        ))
        .unwrap();
    assert_eq!(second_gc.reclaimable_custody_entries, 0);
    assert_eq!(second_gc.deleted_custody_entries, 0);

    node.shutdown().unwrap();
}

#[test]
fn upload_length_digest_and_ceiling_refusals_publish_no_record_paired_with_accepted_twins() {
    let scratch = Scratch::new("upload-refusals");
    let ceiling = 512_u64;
    let node = seed_node_with_tags_and_issue(scratch.path(), "node", ceiling);
    let req = node.request_context();

    let (_, rel) = node
        .runtime()
        .block_on(node.create_release_in(
            &req,
            &session("rel-1"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v1.0.0").unwrap(),
                name: "v1".to_owned(),
                body: String::new(),
                draft: false,
                prerelease: false,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();

    let good_bytes = vec![0x55_u8; 256];
    let good_sha = sha256_digest(&good_bytes);
    let wrong_sha = [0x99_u8; 32];

    // 1. Release asset: length mismatch refused -> zero assets published.
    let err = node.runtime().block_on(node.attach_release_asset_bytes_in(
        &req,
        &session("rel-len-mismatch"),
        AttachReleaseAssetInput {
            number: ReleaseNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(rel.version),
            asset: ReleaseAssetMeta {
                name: "bad-len.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: 255,
                sha256: good_sha,
            },
        },
        &good_bytes,
        AdmissionLimits::default(),
    ));
    assert!(matches!(
        err,
        Err(ReleaseAttachmentRefusal::LengthMismatch {
            declared: 255,
            observed: 256
        })
    ));

    // 2. Release asset: digest mismatch refused -> zero assets published.
    let err = node.runtime().block_on(node.attach_release_asset_bytes_in(
        &req,
        &session("rel-sha-mismatch"),
        AttachReleaseAssetInput {
            number: ReleaseNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(rel.version),
            asset: ReleaseAssetMeta {
                name: "bad-sha.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: 256,
                sha256: wrong_sha,
            },
        },
        &good_bytes,
        AdmissionLimits::default(),
    ));
    assert!(matches!(
        err,
        Err(ReleaseAttachmentRefusal::DigestMismatch { .. })
    ));

    // 3. Release asset: exceeds active ceiling (1024 > 512) -> typed PayloadCeilingExceeded naming 512.
    let big_bytes = vec![0x77_u8; 1024];
    let big_sha = sha256_digest(&big_bytes);
    let err = node.runtime().block_on(node.attach_release_asset_bytes_in(
        &req,
        &session("rel-too-big"),
        AttachReleaseAssetInput {
            number: ReleaseNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(rel.version),
            asset: ReleaseAssetMeta {
                name: "too-big.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: 1024,
                sha256: big_sha,
            },
        },
        &big_bytes,
        AdmissionLimits::default(),
    ));
    assert!(matches!(
        err,
        Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
            observed: 1024,
            ceiling: 512
        })
    ));
    let still_empty = node
        .runtime()
        .block_on(node.read_release_in(&req, ReleaseNumber::try_new(1).unwrap()))
        .unwrap()
        .unwrap();
    assert!(still_empty.assets.is_empty());

    // 4. Accepted twin for release asset.
    let (_, rel_ok) = node
        .runtime()
        .block_on(node.attach_release_asset_bytes_in(
            &req,
            &session("rel-ok"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel.version),
                asset: ReleaseAssetMeta {
                    name: "good.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    byte_length: 256,
                    sha256: good_sha,
                },
            },
            &good_bytes,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(rel_ok.assets.len(), 1);

    // 5. Attachment refusals (length, digest, ceiling) -> zero attachment record published.
    for (key, decl_len, decl_sha, payload, expect_kind) in [
        ("att-len", 10_u64, good_sha, good_bytes.as_slice(), "length"),
        (
            "att-sha",
            256_u64,
            wrong_sha,
            good_bytes.as_slice(),
            "digest",
        ),
        (
            "att-big",
            1024_u64,
            big_sha,
            big_bytes.as_slice(),
            "ceiling",
        ),
    ] {
        let res = node.runtime().block_on(node.create_attachment_bytes_in(
            &req,
            &session(key),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
                filename: "attempt.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: decl_len,
                sha256: decl_sha,
            },
            payload,
            AdmissionLimits::default(),
        ));
        match expect_kind {
            "length" => assert!(matches!(
                res,
                Err(ReleaseAttachmentRefusal::LengthMismatch { .. })
            )),
            "digest" => assert!(matches!(
                res,
                Err(ReleaseAttachmentRefusal::DigestMismatch { .. })
            )),
            "ceiling" => assert!(matches!(
                res,
                Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                    observed: 1024,
                    ceiling: 512
                })
            )),
            _ => unreachable!(),
        }
    }
    assert!(
        node.runtime()
            .block_on(node.read_attachment_in(&req, AttachmentNumber::try_new(1).unwrap()))
            .unwrap()
            .is_none()
    );

    // 6. Accepted twin for attachment.
    let (_, att_ok) = node
        .runtime()
        .block_on(node.create_attachment_bytes_in(
            &req,
            &session("att-ok"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
                filename: "good.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: 256,
                sha256: good_sha,
            },
            &good_bytes,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(att_ok.byte_length, 256);

    node.shutdown().unwrap();
}

#[test]
fn sidecar_export_and_reimport_into_fresh_node_reproduces_equal_records_and_bytes() {
    let scratch = Scratch::new("sidecar-roundtrip");
    let src = seed_node_with_tags_and_issue(scratch.path(), "src", DEFAULT_MAX_CUSTODY_BYTES);
    let src_req = src.request_context();

    // Populate two live releases (sharing one asset digest to test deduplicated export)
    // plus one deleted release, plus one live attachment and one deleted attachment.
    let (_, r1) = src
        .runtime()
        .block_on(src.create_release_in(
            &src_req,
            &session("src-r1"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v1.0.0").unwrap(),
                name: "Alpha \"v1\" Release".to_owned(),
                body: "Line 1\nLine 2\tTab\n\"Quoted\"".to_owned(),
                draft: false,
                prerelease: false,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let bin1 = b"release-binary-payload-alpha".to_vec();
    let sha1 = sha256_digest(&bin1);
    let (_, _) = src
        .runtime()
        .block_on(src.attach_release_asset_bytes_in(
            &src_req,
            &session("src-r1-a1"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(r1.version),
                asset: ReleaseAssetMeta {
                    name: "alpha.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    byte_length: bin1.len() as u64,
                    sha256: sha1,
                },
            },
            &bin1,
            AdmissionLimits::default(),
        ))
        .unwrap();

    let (_, r2) = src
        .runtime()
        .block_on(src.create_release_in(
            &src_req,
            &session("src-r2"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(2).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v2.0.0").unwrap(),
                name: "Beta v2".to_owned(),
                body: "Prerelease".to_owned(),
                draft: true,
                prerelease: true,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let (_, _) = src
        .runtime()
        .block_on(src.attach_release_asset_bytes_in(
            &src_req,
            &session("src-r2-a1"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(2).unwrap(),
                expected_version: ExpectedVersion::Exactly(r2.version),
                asset: ReleaseAssetMeta {
                    name: "shared.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    byte_length: bin1.len() as u64,
                    sha256: sha1,
                },
            },
            &bin1,
            AdmissionLimits::default(),
        ))
        .unwrap();

    // Deleted release #3 should NOT appear in the sidecar export.
    let (_, r3) = src
        .runtime()
        .block_on(src.create_release_in(
            &src_req,
            &session("src-r3"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(3).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v1.0.0").unwrap(),
                name: "Deleted release".to_owned(),
                body: String::new(),
                draft: false,
                prerelease: false,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    src.runtime()
        .block_on(src.delete_release_in(
            &src_req,
            &session("src-r3-del"),
            ReleaseNumber::try_new(3).unwrap(),
            ExpectedVersion::Exactly(r3.version),
            AdmissionLimits::default(),
        ))
        .unwrap();

    let att1_bytes = b"attached-crash-dump-xyz".to_vec();
    let att1_sha = sha256_digest(&att1_bytes);
    src.runtime()
        .block_on(src.create_attachment_bytes_in(
            &src_req,
            &session("src-att1"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
                filename: "crash.txt".to_owned(),
                media_type: "text/plain".to_owned(),
                byte_length: att1_bytes.len() as u64,
                sha256: att1_sha,
            },
            &att1_bytes,
            AdmissionLimits::default(),
        ))
        .unwrap();

    let export_dir = scratch.path().join("sidecar-export");
    let export_receipt = src
        .runtime()
        .block_on(src.export_records_sidecar_in(&src_req, &export_dir))
        .unwrap();
    assert_eq!(export_receipt.live_releases, 2);
    assert_eq!(export_receipt.live_release_assets, 2);
    assert_eq!(export_receipt.unique_release_asset_files, 1);
    assert_eq!(export_receipt.live_attachments, 1);
    assert_eq!(export_receipt.unique_attachment_files, 1);

    // Import into a completely fresh repository with the same Git tags and issue #1.
    let dst = seed_node_with_tags_and_issue(scratch.path(), "dst", DEFAULT_MAX_CUSTODY_BYTES);
    let dst_req = dst.request_context();
    let import_receipt = dst
        .runtime()
        .block_on(dst.import_records_sidecar_in(
            &dst_req,
            actor(),
            "sidecar-import-1",
            &export_dir,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(import_receipt.releases_imported, 2);
    assert_eq!(import_receipt.release_assets_imported, 2);
    assert_eq!(import_receipt.attachments_imported, 1);

    let src_rels = src
        .runtime()
        .block_on(src.list_releases_in(&src_req, false))
        .unwrap();
    let dst_rels = dst
        .runtime()
        .block_on(dst.list_releases_in(&dst_req, false))
        .unwrap();
    assert_eq!(src_rels.len(), dst_rels.len());
    for (s, d) in src_rels.iter().zip(dst_rels.iter()) {
        assert_eq!(s.number, d.number);
        assert_eq!(s.tag_name, d.tag_name);
        assert_eq!(s.name, d.name);
        assert_eq!(s.body, d.body);
        assert_eq!(s.draft, d.draft);
        assert_eq!(s.prerelease, d.prerelease);
        assert_eq!(s.assets, d.assets);
    }
    let src_atts = src
        .runtime()
        .block_on(src.list_attachments_in(&src_req, false))
        .unwrap();
    let dst_atts = dst
        .runtime()
        .block_on(dst.list_attachments_in(&dst_req, false))
        .unwrap();
    assert_eq!(src_atts, dst_atts);
    assert_eq!(
        src.runtime()
            .block_on(src.custody_byte_totals_in(&src_req))
            .unwrap(),
        dst.runtime()
            .block_on(dst.custody_byte_totals_in(&dst_req))
            .unwrap(),
    );

    // Verify downloaded bytes from dst are byte-identical.
    let (_, dst_bin1) = dst
        .runtime()
        .block_on(dst.read_release_asset_bytes_in(
            &dst_req,
            ReleaseNumber::try_new(1).unwrap(),
            "alpha.bin",
        ))
        .unwrap();
    assert_eq!(dst_bin1, bin1);
    let (_, dst_att1) = dst
        .runtime()
        .block_on(dst.read_attachment_bytes_in(&dst_req, AttachmentNumber::try_new(1).unwrap()))
        .unwrap();
    assert_eq!(dst_att1, att1_bytes);

    // Tampered asset file refuses import and publishes zero records into a third fresh node.
    let tampered_path = export_dir.join("assets/releases").join(hex_32(&sha1));
    let mut bad_content = bin1.clone();
    bad_content[0] ^= 0xFF;
    fs::write(&tampered_path, &bad_content).unwrap();

    let dst2 = seed_node_with_tags_and_issue(scratch.path(), "dst2", DEFAULT_MAX_CUSTODY_BYTES);
    let dst2_req = dst2.request_context();
    let tamper_err = dst2.runtime().block_on(dst2.import_records_sidecar_in(
        &dst2_req,
        actor(),
        "sidecar-tampered",
        &export_dir,
        AdmissionLimits::default(),
    ));
    assert!(matches!(
        tamper_err,
        Err(ReleaseAttachmentRefusal::DigestMismatch { .. })
    ));
    assert!(
        dst2.runtime()
            .block_on(dst2.list_releases_in(&dst2_req, true))
            .unwrap()
            .is_empty()
    );

    src.shutdown().unwrap();
    dst.shutdown().unwrap();
    dst2.shutdown().unwrap();
}

fn send_http(
    addr: std::net::SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect loopback HTTP");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header separator");
    let head = std::str::from_utf8(&resp[..split]).unwrap();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, resp[split + 4..].to_vec())
}

#[cfg(unix)]
#[test]
fn http_endpoints_enforce_independent_grants_and_full_lifecycle() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = Scratch::new("http-grants");
    let node = seed_node_with_tags_and_issue(scratch.path(), "http-node", 512);
    let tenant_hex = hex_16(node.tenant_id.as_bytes());
    let repo_hex = hex_16(node.repository_id.as_bytes());
    let inc_hex = hex_16(node.repository_incarnation_id.as_bytes());
    let principal_hex = hex_16(actor().as_bytes());

    let tok_other = "a".repeat(64);
    let tok_rel_r = "b".repeat(64);
    let tok_rel_w = "c".repeat(64);
    let tok_att_r = "d".repeat(64);
    let tok_att_w = "e".repeat(64);
    let tok_both_r = "f".repeat(64);

    let creds_path = scratch.path().join("creds.txt");
    let creds = format!(
        concat!(
            "frankengit-http-credentials-v1 {tenant} {repo} {inc}\n",
            "{h_other} {p} read,receive,issues-read,issues-write,artifact-read\n",
            "{h_rel_r} {p} releases-read\n",
            "{h_rel_w} {p} releases-write\n",
            "{h_att_r} {p} attachments-read\n",
            "{h_att_w} {p} attachments-write\n",
            "{h_both_r} {p} releases-read,attachments-read\n",
        ),
        tenant = tenant_hex,
        repo = repo_hex,
        inc = inc_hex,
        p = principal_hex,
        h_other = hex_32(&sha256_digest(tok_other.as_bytes())),
        h_rel_r = hex_32(&sha256_digest(tok_rel_r.as_bytes())),
        h_rel_w = hex_32(&sha256_digest(tok_rel_w.as_bytes())),
        h_att_r = hex_32(&sha256_digest(tok_att_r.as_bytes())),
        h_att_w = hex_32(&sha256_digest(tok_att_w.as_bytes())),
        h_both_r = hex_32(&sha256_digest(tok_both_r.as_bytes())),
    );
    fs::write(&creds_path, creds).unwrap();
    fs::set_permissions(&creds_path, fs::Permissions::from_mode(0o600)).unwrap();

    let repo_route = std::str::from_utf8(node.git_daemon_repository_path().as_bytes())
        .unwrap()
        .to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let creds_for_server = creds_path.clone();

    let server_handle = std::thread::spawn(move || {
        let receipt = node.serve_smart_http_with_credentials_file_bounded(
            &listener,
            GitDaemonServerLimits {
                max_sessions: 40,
                max_in_flight: 4,
            },
            &creds_for_server,
            false,
            Duration::from_secs(10),
        );
        let _ = node.shutdown();
        receipt
    });

    let auth = |tok: &str| format!("Bearer {tok}");
    let url = |suffix: &str| format!("{repo_route}{suffix}");

    // 1. Unauthenticated read -> 401.
    let (st, _) = send_http(addr, "GET", &url("/api/v1/releases"), &[], &[]);
    assert_eq!(st, 401);

    // 2. Other scopes (read, receive, issues-read, artifact-read) NEVER imply release/attachment grants -> 403!
    let h_other = auth(&tok_other);
    for (method, suffix) in [
        ("GET", "/api/v1/releases"),
        ("GET", "/api/v1/releases/export"),
        ("GET", "/api/v1/attachments"),
        ("GET", "/api/v1/attachments/export"),
    ] {
        let path = url(suffix);
        let (st, _) = send_http(addr, method, &path, &[("Authorization", &h_other)], &[]);
        assert_eq!(
            st, 403,
            "non-release/attachment grant must be refused on {path}"
        );
    }

    // 3. Cross-grant independence: releases-read refused on attachments and on release writes.
    let h_rel_r = auth(&tok_rel_r);
    let h_rel_w = auth(&tok_rel_w);
    let h_att_r = auth(&tok_att_r);
    let h_att_w = auth(&tok_att_w);

    assert_eq!(
        send_http(
            addr,
            "GET",
            &url("/api/v1/attachments"),
            &[("Authorization", &h_rel_r)],
            &[]
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &url("/api/v1/releases"),
            &[("Authorization", &h_att_r)],
            &[]
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &url("/api/v1/releases"),
            &[("Authorization", &h_rel_w)],
            &[]
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &url("/api/v1/attachments"),
            &[("Authorization", &h_att_w)],
            &[]
        )
        .0,
        403
    );

    // 4. Create release #1 via POST with releases-write.
    let form =
        b"number=1&tag_name=refs%2Ftags%2Fv1.0.0&name=v1.0.0&body=Notes&draft=0&prerelease=0";
    let (st, _) = send_http(
        addr,
        "POST",
        &url("/api/v1/releases"),
        &[
            ("Authorization", &h_rel_r),
            ("Idempotency-Key", "http-rel-1-forbid"),
        ],
        form,
    );
    assert_eq!(st, 403);
    let (st, _) = send_http(
        addr,
        "POST",
        &url("/api/v1/releases"),
        &[
            ("Authorization", &h_rel_w),
            ("Idempotency-Key", "http-rel-1"),
        ],
        form,
    );
    assert_eq!(st, 201);

    // 5. Upload release asset: bad digest (400), over ceiling (413), and accepted twin (201).
    let asset_bytes = b"http-release-binary-payload-12345";
    let asset_sha = hex_32(&sha256_digest(asset_bytes));
    let bad_sha = "0".repeat(64);
    let (st, _) = send_http(
        addr,
        "POST",
        &url(&format!(
            "/api/v1/releases/1/assets?expected_version=1&name=fg.bin&media_type=application/octet-stream&sha256={bad_sha}&byte_length={}",
            asset_bytes.len()
        )),
        &[
            ("Authorization", &h_rel_w),
            ("Idempotency-Key", "http-asset-bad-sha"),
        ],
        asset_bytes,
    );
    assert_eq!(st, 400);

    let big_bytes = vec![0x11_u8; 600];
    let big_sha = hex_32(&sha256_digest(&big_bytes));
    let (st, body_413) = send_http(
        addr,
        "POST",
        &url(&format!(
            "/api/v1/releases/1/assets?expected_version=1&name=huge.bin&media_type=application/octet-stream&sha256={big_sha}&byte_length=600"
        )),
        &[
            ("Authorization", &h_rel_w),
            ("Idempotency-Key", "http-asset-too-big"),
        ],
        &big_bytes,
    );
    assert_eq!(st, 413);
    assert!(
        std::str::from_utf8(&body_413)
            .unwrap()
            .contains("\"ceiling\":512")
    );

    let (st, _) = send_http(
        addr,
        "POST",
        &url(&format!(
            "/api/v1/releases/1/assets?expected_version=1&name=fg.bin&media_type=application/octet-stream&sha256={asset_sha}&byte_length={}",
            asset_bytes.len()
        )),
        &[
            ("Authorization", &h_rel_w),
            ("Idempotency-Key", "http-asset-ok"),
        ],
        asset_bytes,
    );
    assert_eq!(st, 201);

    // 6. Asset download: unauthorized (403 with attachments-read) vs authorized (200 with releases-read).
    assert_eq!(
        send_http(
            addr,
            "GET",
            &url("/api/v1/releases/1/assets/fg.bin"),
            &[("Authorization", &h_att_r)],
            &[]
        )
        .0,
        403
    );
    let (st, downloaded) = send_http(
        addr,
        "GET",
        &url("/api/v1/releases/1/assets/fg.bin"),
        &[("Authorization", &h_rel_r)],
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(downloaded.as_slice(), asset_bytes);

    // 7. Upload attachment #1 via attachments-write, download via attachments-read, refused via releases-read.
    let att_bytes = b"http-attachment-body-abcdef";
    let att_sha = hex_32(&sha256_digest(att_bytes));
    let (st, _) = send_http(
        addr,
        "POST",
        &url(&format!(
            "/api/v1/attachments?number=1&target=issue:1&filename=shot.png&media_type=image/png&sha256={att_sha}&byte_length={}",
            att_bytes.len()
        )),
        &[
            ("Authorization", &h_att_w),
            ("Idempotency-Key", "http-att-1"),
        ],
        att_bytes,
    );
    assert_eq!(st, 201);

    assert_eq!(
        send_http(
            addr,
            "GET",
            &url("/api/v1/attachments/1/content"),
            &[("Authorization", &h_rel_r)],
            &[]
        )
        .0,
        403
    );
    let (st, att_dl) = send_http(
        addr,
        "GET",
        &url("/api/v1/attachments/1/content"),
        &[("Authorization", &h_att_r)],
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(att_dl.as_slice(), att_bytes);

    // 8. Check exact scope-isolated & combined totals plus export endpoints over HTTP.
    let h_both_r = auth(&tok_both_r);
    let (st, rel_only_totals) = send_http(
        addr,
        "GET",
        &url("/api/v1/releases/totals"),
        &[("Authorization", &h_rel_r)],
        &[],
    );
    assert_eq!(st, 200);
    let rel_only_str = std::str::from_utf8(&rel_only_totals).unwrap();
    assert!(
        rel_only_str.contains(&format!("\"release_asset_bytes\":{}", asset_bytes.len()))
            && rel_only_str.contains("\"attachment_bytes\":0")
            && rel_only_str.contains(&format!("\"total_bytes\":{}", asset_bytes.len())),
        "releases-read-only totals must not leak attachment bytes: {rel_only_str}"
    );

    let (st, att_only_totals) = send_http(
        addr,
        "GET",
        &url("/api/v1/attachments/totals"),
        &[("Authorization", &h_att_r)],
        &[],
    );
    assert_eq!(st, 200);
    let att_only_str = std::str::from_utf8(&att_only_totals).unwrap();
    assert!(
        att_only_str.contains("\"release_asset_bytes\":0")
            && att_only_str.contains(&format!("\"attachment_bytes\":{}", att_bytes.len()))
            && att_only_str.contains(&format!("\"total_bytes\":{}", att_bytes.len())),
        "attachments-read-only totals must not leak release bytes: {att_only_str}"
    );

    let (st, totals_body) = send_http(
        addr,
        "GET",
        &url("/api/v1/releases/totals"),
        &[("Authorization", &h_both_r)],
        &[],
    );
    assert_eq!(st, 200);
    let expected_total = asset_bytes.len() + att_bytes.len();
    assert!(
        std::str::from_utf8(&totals_body)
            .unwrap()
            .contains(&format!("\"total_bytes\":{expected_total}"))
    );

    let (st, export_body) = send_http(
        addr,
        "GET",
        &url("/api/v1/releases/export"),
        &[("Authorization", &h_rel_r)],
        &[],
    );
    assert_eq!(st, 200);
    assert!(
        std::str::from_utf8(&export_body)
            .unwrap()
            .contains(RECORDS_SIDECAR_SCHEMA)
    );

    // 9. Delete release #1 and attachment #1 via HTTP, verify downloads now return 404.
    let (st, _) = send_http(
        addr,
        "DELETE",
        &url("/api/v1/releases/1?expected_version=2"),
        &[
            ("Authorization", &h_rel_w),
            ("Idempotency-Key", "http-rel-1-del"),
        ],
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(
        send_http(
            addr,
            "GET",
            &url("/api/v1/releases/1/assets/fg.bin"),
            &[("Authorization", &h_rel_r)],
            &[]
        )
        .0,
        404
    );

    let (st, _) = send_http(
        addr,
        "DELETE",
        &url("/api/v1/attachments/1?expected_version=1"),
        &[
            ("Authorization", &h_att_w),
            ("Idempotency-Key", "http-att-1-del"),
        ],
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(
        send_http(
            addr,
            "GET",
            &url("/api/v1/attachments/1/content"),
            &[("Authorization", &h_att_r)],
            &[]
        )
        .0,
        404
    );

    let _ = server_handle.join().unwrap();
}

#[test]
fn sidecar_json_parser_handles_large_unicode_body_linearly_and_refuses_floats() {
    use super::sidecar::{parse_sidecar_json, render_sidecar_json};
    use fgit_forge::AggregateVersion;
    use fgit_forge::event::release::{ReleaseSnapshot, ReleaseState};

    let big_body = "Release notes 🚀 日本語 \"quoted\" \\\\ line\n".repeat(1200);
    assert!(big_body.len() > 40_000 && big_body.len() <= 64 * 1024);
    let snap = ReleaseSnapshot {
        number: ReleaseNumber::FIRST,
        version: AggregateVersion::FIRST,
        state: ReleaseState::Live,
        tag_name: RefName::try_new(b"refs/tags/v9.9.9").unwrap(),
        name: "Unicode Release 🚀".to_owned(),
        body: big_body.clone(),
        draft: false,
        prerelease: true,
        assets: Vec::new(),
        created_by: actor(),
        last_actor: actor(),
    };
    let totals = compute_custody_totals(&[snap.clone()], &[]);
    let json = render_sidecar_json(
        &hex_16(&[0x11; 16]),
        &hex_16(&[0x22; 16]),
        &[snap],
        &[],
        &totals,
    );
    let parsed = parse_sidecar_json(json.as_bytes()).unwrap();
    assert_eq!(parsed.releases.len(), 1);
    assert_eq!(parsed.releases[0].body, big_body);
    assert_eq!(parsed.releases[0].name, "Unicode Release 🚀");

    // Refuses floats in strict integer-only parser.
    let bad_float =
        format!("{{\"schema\":\"{RECORDS_SIDECAR_SCHEMA}\",\"releases\":[{{\"number\":1.5}}]}}");
    assert!(parse_sidecar_json(bad_float.as_bytes()).is_err());
}

#[cfg(unix)]
#[test]
fn hidden_ref_pull_request_attachments_are_suppressed_across_node_and_http_surfaces() {
    use std::os::unix::fs::PermissionsExt;

    use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
    use fgit_types::{DigestAlgorithmId, DigestBytes};

    let scratch = Scratch::new("hidden-pr-attachments");
    let source = scratch.path().join("seed-hidden-git");
    fs::create_dir_all(source.join("refs/heads/secret")).unwrap();
    fs::create_dir_all(source.join("refs/heads/public")).unwrap();
    fs::create_dir_all(source.join("refs/tags")).unwrap();
    fs::write(source.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        source.join("config"),
        "[core]\nrepositoryformatversion = 0\nbare = true\n",
    )
    .unwrap();
    let blob = write_loose_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Blob,
        b"seed\n",
    );
    let tree = write_loose_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Tree,
        &[b"100644 README.md\0".as_slice(), blob.as_bytes()].concat(),
    );
    let commit = write_loose_object(
        &source,
        GitHashAlgorithm::Sha1,
        GitObjectKind::Commit,
        format!(
            "tree {tree}\nauthor Test <test@example.invalid> 1700000000 +0000\ncommitter Test <test@example.invalid> 1700000000 +0000\n\ninitial\n"
        )
        .as_bytes(),
    );
    fs::write(source.join("refs/heads/main"), format!("{commit}\n")).unwrap();
    fs::write(source.join("refs/heads/secret/plan"), format!("{commit}\n")).unwrap();
    fs::write(
        source.join("refs/heads/public/feature"),
        format!("{commit}\n"),
    )
    .unwrap();
    fs::write(source.join("refs/tags/v1.0.0"), format!("{commit}\n")).unwrap();

    let cfg = NodeConfig::new(
        scratch.path().join("node"),
        TenantId::from_bytes([0x11; 16]),
        RepositoryId::from_bytes([0x22; 16]),
    )
    .with_object_format(GitHashAlgorithm::Sha1)
    .with_worker_threads(2)
    .with_forge_custody_max_bytes(4096);

    let (mut node, _) = OneNode::init(cfg).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let req = node.request_context();
    let import = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &req,
            &source,
            actor(),
            b"seed-hidden-pr",
        ))
        .unwrap();
    assert!(
        import
            .commands
            .iter()
            .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
    );

    // Admit issue #1 (visible twin target).
    let (_, issue_outcome) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &session("hidden-test-issue-1"),
            &IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Public tracking issue".to_owned(),
                    body: "Visible attachment target".to_owned(),
                    labels: Vec::new(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        issue_outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Admit PR #1 from hidden source ref `refs/heads/secret/plan` -> `refs/heads/main`.
    let pr1 = PullRequestNumber::try_new(1).unwrap();
    let (_, pr1_outcome) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &session("hidden-test-pr-1"),
            &PullRequestCommand {
                number: pr1,
                expected_version: ExpectedVersion::NewStream,
                action: PullRequestAction::Open,
                data: PullRequestData {
                    source_ref: RefName::try_new(b"refs/heads/secret/plan").unwrap(),
                    target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
                    source_tip: commit,
                    target_tip: commit,
                    title: "Embargoed security plan".to_owned(),
                    body: "Must stay hidden".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        pr1_outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Admit PR #2 from visible source ref `refs/heads/public/feature` -> `refs/heads/main`.
    let pr2 = PullRequestNumber::try_new(2).unwrap();
    let (_, pr2_outcome) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &session("hidden-test-pr-2"),
            &PullRequestCommand {
                number: pr2,
                expected_version: ExpectedVersion::NewStream,
                action: PullRequestAction::Open,
                data: PullRequestData {
                    source_ref: RefName::try_new(b"refs/heads/public/feature").unwrap(),
                    target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
                    source_tip: commit,
                    target_tip: commit,
                    title: "Public feature".to_owned(),
                    body: "Visible twin".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        pr2_outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Publish canonical hidden-ref policy hiding `refs/heads/secret`.
    let policy = fgit_codec::HiddenRefPolicyBody {
        rules: vec![b"refs/heads/secret".to_vec()],
    };
    let policy_tx = TxId::from_digest(
        DigestAlgorithmId::try_new(2).unwrap(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[0x55; 32]).unwrap(),
    );
    node.runtime()
        .block_on(
            fgit_admission::merge::native::protection::publish_hidden_ref_policy_async(
                &node.authority,
                req.authority(),
                &node.head_key,
                node.tenant_id,
                Some(&policy),
                policy_tx,
            ),
        )
        .unwrap();

    // Create attachments under the active hidden-ref policy:
    // #1: hidden PR #1 direct attachment (30 bytes)
    // #2: hidden PR #1 comment attachment (26 bytes)
    // #3: visible issue #1 attachment (17 bytes)
    // #4: visible PR #2 attachment (17 bytes)
    // #5: hidden PR #1 attachment later deleted (21 bytes)
    let hidden_pr_bytes = b"TOP-SECRET-EMBARGO-PAYLOAD-001";
    let hidden_comment_bytes = b"TOP-SECRET-COMMENT-PAYLOAD";
    let public_issue_bytes = b"PUBLIC-ISSUE-DATA";
    let public_pr_bytes = b"PUBLIC-PR-DATA-OK";
    let hidden_deleted_bytes = b"TOP-SECRET-DELETED-05";

    let create_att =
        |num: u64, key: &str, target: AttachmentTarget, filename: &str, payload: &[u8]| {
            node.runtime()
                .block_on(node.create_attachment_bytes_in(
                    &req,
                    &session(key),
                    CreateAttachmentInput {
                        number: AttachmentNumber::try_new(num).unwrap(),
                        target,
                        filename: filename.to_owned(),
                        media_type: "text/plain".to_owned(),
                        byte_length: payload.len() as u64,
                        sha256: sha256_digest(payload),
                    },
                    payload,
                    AdmissionLimits::default(),
                ))
                .expect("authorized writer creates attachment")
                .1
        };

    let att1 = create_att(
        1,
        "hidden-att-1",
        AttachmentTarget::PullRequest(pr1),
        "embargo-spec.pdf",
        hidden_pr_bytes,
    );
    assert_eq!(att1.filename, "embargo-spec.pdf");
    let att2 = create_att(
        2,
        "hidden-att-2",
        AttachmentTarget::PullRequestComment {
            pull_request: pr1,
            comment_index: 1,
        },
        "embargo-reply.txt",
        hidden_comment_bytes,
    );
    assert_eq!(att2.filename, "embargo-reply.txt");
    let _att3 = create_att(
        3,
        "public-att-3",
        AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
        "public-issue.txt",
        public_issue_bytes,
    );
    let _att4 = create_att(
        4,
        "public-att-4",
        AttachmentTarget::PullRequest(pr2),
        "public-pr.txt",
        public_pr_bytes,
    );
    let att5 = create_att(
        5,
        "hidden-att-5",
        AttachmentTarget::PullRequest(pr1),
        "embargo-deleted.txt",
        hidden_deleted_bytes,
    );
    let (_, att5_del) = node
        .runtime()
        .block_on(node.delete_attachment_in(
            &req,
            &session("hidden-att-5-del"),
            att5.number,
            ExpectedVersion::Exactly(att5.version),
            AdmissionLimits::default(),
        ))
        .expect("authorized writer deletes hidden-PR attachment");
    assert_eq!(att5_del.state, AttachmentState::Deleted);

    // 1. Direct OneNode reads suppress hidden-PR attachments (#1, #2, #5) and allow visible twins (#3, #4).
    for hidden_num in [1_u64, 2, 5] {
        let num = AttachmentNumber::try_new(hidden_num).unwrap();
        assert!(
            node.runtime()
                .block_on(node.read_attachment_in(&req, num))
                .unwrap()
                .is_none(),
            "hidden-PR attachment #{hidden_num} must not be disclosed by read_attachment_in"
        );
        assert!(
            matches!(
                node.runtime()
                    .block_on(node.read_attachment_bytes_in(&req, num)),
                Err(ReleaseAttachmentRefusal::RecordNotFound)
            ),
            "hidden-PR attachment #{hidden_num} payload must not be disclosed"
        );
    }
    let blocked_export = scratch.path().join("must-not-exist.bin");
    assert!(matches!(
        node.runtime().block_on(node.export_attachment_to_file_in(
            &req,
            AttachmentNumber::try_new(1).unwrap(),
            &blocked_export,
        )),
        Err(ReleaseAttachmentRefusal::RecordNotFound)
    ));
    assert!(!blocked_export.exists());

    for include_deleted in [false, true] {
        let listed = node
            .runtime()
            .block_on(node.list_attachments_in(&req, include_deleted))
            .unwrap();
        let listed_nums: Vec<u64> = listed.iter().map(|a| a.number.get()).collect();
        assert_eq!(
            listed_nums,
            vec![3, 4],
            "list_attachments_in(include_deleted={include_deleted}) must disclose only visible attachments"
        );
    }

    let (_, got3) = node
        .runtime()
        .block_on(node.read_attachment_bytes_in(&req, AttachmentNumber::try_new(3).unwrap()))
        .unwrap();
    assert_eq!(got3, public_issue_bytes);
    let (_, got4) = node
        .runtime()
        .block_on(node.read_attachment_bytes_in(&req, AttachmentNumber::try_new(4).unwrap()))
        .unwrap();
    assert_eq!(got4, public_pr_bytes);

    // 2. Unfiltered internal accounting (`custody_byte_totals_in` and `live_custody_artifact_ids_in`)
    //    MUST still count and retain all 4 live attachments (including hidden-PR #1 and #2).
    let expected_all_live_bytes = (hidden_pr_bytes.len()
        + hidden_comment_bytes.len()
        + public_issue_bytes.len()
        + public_pr_bytes.len()) as u64;
    let totals = node
        .runtime()
        .block_on(node.custody_byte_totals_in(&req))
        .unwrap();
    assert_eq!(totals.live_attachments, 4);
    assert_eq!(totals.attachment_bytes, expected_all_live_bytes);
    let (_, live_att_ids) = node
        .runtime()
        .block_on(node.live_custody_artifact_ids_in(&req))
        .unwrap();
    assert!(live_att_ids.contains(&custody_artifact_id(
        sha256_digest(hidden_pr_bytes),
        hidden_pr_bytes.len() as u64,
    )));
    assert!(live_att_ids.contains(&custody_artifact_id(
        sha256_digest(hidden_comment_bytes),
        hidden_comment_bytes.len() as u64,
    )));
    assert_eq!(live_att_ids.len(), 4);

    // 3. HTTP routes MUST suppress hidden-PR attachments (#1, #2, #5) across read, content,
    //    list, include_deleted, export, and both totals endpoints, while serving visible twins (#3, #4).
    let tok_both_r = "9".repeat(64);
    let creds_path = scratch.path().join("hidden-creds.txt");
    let creds = format!(
        "frankengit-http-credentials-v1 {tenant} {repo} {inc}\n{h_both} {p} releases-read,attachments-read\n",
        tenant = hex_16(node.tenant_id.as_bytes()),
        repo = hex_16(node.repository_id.as_bytes()),
        inc = hex_16(node.repository_incarnation_id.as_bytes()),
        p = hex_16(actor().as_bytes()),
        h_both = hex_32(&sha256_digest(tok_both_r.as_bytes())),
    );
    fs::write(&creds_path, creds).unwrap();
    fs::set_permissions(&creds_path, fs::Permissions::from_mode(0o600)).unwrap();

    let repo_route = std::str::from_utf8(node.git_daemon_repository_path().as_bytes())
        .unwrap()
        .to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let creds_for_server = creds_path.clone();

    let server_handle = std::thread::spawn(move || {
        let receipt = node.serve_smart_http_with_credentials_file_bounded(
            &listener,
            GitDaemonServerLimits {
                max_sessions: 15,
                max_in_flight: 4,
            },
            &creds_for_server,
            false,
            Duration::from_secs(15),
        );
        let _ = node.shutdown();
        receipt
    });

    let auth = format!("Bearer {tok_both_r}");
    let url = |suffix: &str| format!("{repo_route}{suffix}");

    for hidden_path in [
        "/api/v1/attachments/1",
        "/api/v1/attachments/1/content",
        "/api/v1/attachments/2",
        "/api/v1/attachments/2/content",
        "/api/v1/attachments/5",
        "/api/v1/attachments/5/content",
    ] {
        let (st, body) = send_http(
            addr,
            "GET",
            &url(hidden_path),
            &[("Authorization", &auth)],
            &[],
        );
        assert_eq!(st, 404, "hidden-PR route {hidden_path} must return 404");
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("TOP-SECRET") && !text.contains("embargo-"),
            "hidden-PR route {hidden_path} must not leak filename or payload: {text}"
        );
    }

    let expected_visible_bytes = (public_issue_bytes.len() + public_pr_bytes.len()) as u64;
    for list_path in [
        "/api/v1/attachments",
        "/api/v1/attachments?include_deleted=true",
        "/api/v1/attachments/export",
    ] {
        let (st, body) = send_http(
            addr,
            "GET",
            &url(list_path),
            &[("Authorization", &auth)],
            &[],
        );
        assert_eq!(st, 200, "list/export route {list_path} must succeed");
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("public-issue.txt") && text.contains("public-pr.txt"),
            "{list_path} must contain visible attachments: {text}"
        );
        assert!(
            !text.contains("embargo-spec.pdf")
                && !text.contains("embargo-reply.txt")
                && !text.contains("embargo-deleted.txt")
                && !text.contains("TOP-SECRET"),
            "{list_path} leaked hidden-PR attachment metadata: {text}"
        );
        assert!(
            text.contains("\"live_attachments\":2")
                && text.contains(&format!("\"attachment_bytes\":{expected_visible_bytes}")),
            "{list_path} totals leaked hidden-PR bytes: {text}"
        );
    }

    for totals_path in ["/api/v1/attachments/totals", "/api/v1/releases/totals"] {
        let (st, body) = send_http(
            addr,
            "GET",
            &url(totals_path),
            &[("Authorization", &auth)],
            &[],
        );
        assert_eq!(st, 200);
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("\"live_attachments\":2")
                && text.contains(&format!("\"attachment_bytes\":{expected_visible_bytes}"))
                && text.contains(&format!("\"total_bytes\":{expected_visible_bytes}")),
            "{totals_path} leaked hidden-PR attachment count or byte total: {text}"
        );
    }

    // Permitted HTTP twins return 200 for both metadata and exact bytes.
    let (st, meta3) = send_http(
        addr,
        "GET",
        &url("/api/v1/attachments/3"),
        &[("Authorization", &auth)],
        &[],
    );
    assert_eq!(st, 200);
    assert!(
        std::str::from_utf8(&meta3)
            .unwrap()
            .contains("public-issue.txt")
    );
    let (st, body3) = send_http(
        addr,
        "GET",
        &url("/api/v1/attachments/3/content"),
        &[("Authorization", &auth)],
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(body3, public_issue_bytes);

    let (st, meta4) = send_http(
        addr,
        "GET",
        &url("/api/v1/attachments/4"),
        &[("Authorization", &auth)],
        &[],
    );
    assert_eq!(st, 200);
    assert!(
        std::str::from_utf8(&meta4)
            .unwrap()
            .contains("public-pr.txt")
    );
    let (st, body4) = send_http(
        addr,
        "GET",
        &url("/api/v1/attachments/4/content"),
        &[("Authorization", &auth)],
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(body4, public_pr_bytes);

    let _ = server_handle.join().unwrap();
}
