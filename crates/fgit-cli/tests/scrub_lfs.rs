#![forbid(unsafe_code)]
#![cfg(unix)]
//! Real fg processes, native Git objects and scoped artifact custody. No Git
//! executable or substitute node supplies any part of the verification result.

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::{NodeConfig, OneNode};
use fgit_object_fabric::artifact::storage::ArtifactOperation;
use fgit_object_fabric::artifact::storage::lfs::{LfsObject, LfsOid, LfsStore, MAX_OBJECT_BYTES};
use fgit_schema::json::{self, Value};
use fgit_types::{GitHashAlgorithm, GitOid, RepositoryId, TenantId};
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[path = "scrub_lfs/backup_attest.rs"]
mod backup_attest;

const TENANT: &str = "11111111111111111111111111111111";
const REPOSITORY: &str = "22222222222222222222222222222222";
const PRINCIPAL: &str = "33333333333333333333333333333333";
const PAYLOADS: [&[u8]; 2] = [
    b"first separately stored payload\n",
    b"second separately stored payload\n",
];

struct Fixture {
    root: PathBuf,
    format: GitHashAlgorithm,
}
impl Fixture {
    fn new(format: GitHashAlgorithm) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-lfs-scrub-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Self {
            root: root.canonicalize().unwrap(),
            format,
        };
        fs::DirBuilder::new()
            .mode(0o700)
            .create(fixture.root.join("lfs"))
            .unwrap();
        checked(
            fixture.fg(&["init", "node", TENANT, REPOSITORY, format.as_str()]),
            0,
        );
        let source = fixture.root.join("source.git");
        fs::create_dir_all(source.join("refs/heads")).unwrap();
        if format == GitHashAlgorithm::Sha256 {
            fs::write(
                source.join("config"),
                "[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat = sha256\n",
            )
            .unwrap();
        }
        let mut tree = Vec::new();
        for (index, payload) in PAYLOADS.iter().enumerate() {
            let object = LfsObject {
                oid: LfsOid::of_payload(payload),
                size: payload.len() as u64,
            };
            let blob = loose(
                &source,
                format,
                GitObjectKind::Blob,
                object.pointer().as_bytes(),
            );
            tree.extend_from_slice(format!("100644 file{index}.bin\0").as_bytes());
            tree.extend_from_slice(&oid_bytes(blob));
        }
        let tree_oid = loose(&source, format, GitObjectKind::Tree, &tree);
        let commit = format!(
            "tree {tree_oid}\nauthor Audit <audit@example.invalid> 1 +0000\ncommitter Audit <audit@example.invalid> 1 +0000\n\nlfs fixture\n"
        );
        let tip = loose(&source, format, GitObjectKind::Commit, commit.as_bytes());
        fs::write(source.join("refs/heads/main"), format!("{tip}\n")).unwrap();
        fs::write(source.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        checked(
            fixture.fg(&[
                "import",
                "node",
                TENANT,
                REPOSITORY,
                PRINCIPAL,
                "lfs-scrub-fixture",
                "source.git",
            ]),
            0,
        );
        fixture
    }

    fn fg(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_fg"))
            .args(args)
            .current_dir(&self.root)
            .output()
            .unwrap()
    }

    fn audit(&self, extra: &[&str]) -> Output {
        let lfs = self.root.join("lfs");
        let mut args = vec![
            "scrub",
            "lfs",
            "node",
            TENANT,
            REPOSITORY,
            "--trusted-local",
            "--lfs-root",
            lfs.to_str().unwrap(),
            "--object-format",
            self.format.as_str(),
        ];
        args.extend_from_slice(extra);
        self.fg(&args)
    }

    fn retain_payloads(&self) {
        let tenant = TenantId::from_hex(TENANT).unwrap();
        let repository = RepositoryId::from_hex(REPOSITORY).unwrap();
        let node = OneNode::open_existing(
            NodeConfig::new(self.root.join("node"), tenant, repository)
                .with_object_format(self.format),
        )
        .unwrap();
        let store = LfsStore::open(
            &self.root.join("lfs"),
            tenant,
            repository,
            node.repository_incarnation_id(),
        )
        .unwrap();
        let live = || true;
        let operation =
            ArtifactOperation::new(MAX_OBJECT_BYTES, Duration::from_secs(300), &live).unwrap();
        for payload in PAYLOADS {
            let object = LfsObject {
                oid: LfsOid::of_payload(payload),
                size: payload.len() as u64,
            };
            store
                .put(object, &mut Cursor::new(payload), &operation)
                .unwrap();
        }
        node.shutdown().unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn oid_bytes(oid: GitOid) -> Vec<u8> {
    oid.to_string()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn loose(root: &Path, format: GitHashAlgorithm, kind: GitObjectKind, body: &[u8]) -> GitOid {
    let oid = git_object_id(format, kind, body);
    let name = oid.to_string();
    let path = root.join("objects").join(&name[..2]).join(&name[2..]);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut framed = format!("{} {}\0", kind.label(), body.len()).into_bytes();
    framed.extend_from_slice(body);
    let length = u16::try_from(framed.len()).unwrap();
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend_from_slice(&length.to_le_bytes());
    zlib.extend_from_slice(&(!length).to_le_bytes());
    zlib.extend_from_slice(&framed);
    let (mut a, mut b) = (1_u32, 0_u32);
    for byte in framed {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());
    fs::write(path, zlib).unwrap();
    oid
}

fn checked(output: Output, code: i32) -> Vec<u8> {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn report(output: Output, code: i32) -> json::Object {
    let bytes = checked(output, code);
    let value = json::parse(&bytes).expect("complete bounded JSON receipt");
    let object = value.object().unwrap().clone();
    assert_eq!(object["type"].text(), Some("repository_lfs_scrub"));
    assert_eq!(object["node_closed"], Value::Bool(true));
    assert_eq!(object["head_revalidated"], Value::Bool(true));
    assert_eq!(object["repository_changed"], Value::Bool(false));
    object
}

#[test]
fn real_cli_inventories_multiple_missing_payloads_then_verifies_restored_custody_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format);
        let missing = report(fixture.audit(&[]), 3);
        assert_eq!(missing["finding_count"].unsigned(), Some(2));
        assert_eq!(missing["pointer_inventory_complete"], Value::Bool(true));
        assert_eq!(missing["complete"], Value::Bool(true));
        assert_eq!(missing["healthy"], Value::Bool(false));
        let Value::Array(findings) = &missing["findings"] else {
            panic!("findings array")
        };
        assert!(
            findings
                .iter()
                .all(|finding| finding.object().unwrap()["code"].text()
                    == Some("lfs_payload_missing"))
        );
        let limited = report(fixture.audit(&["--max-findings", "1"]), 3);
        assert_eq!(limited["finding_count"].unsigned(), Some(1));
        assert_eq!(limited["complete"], Value::Bool(false));
        assert_eq!(limited["healthy"], Value::Bool(false));
        fixture.retain_payloads();
        let healthy = report(fixture.audit(&[]), 0);
        assert_eq!(healthy["finding_count"].unsigned(), Some(0));
        assert_eq!(healthy["healthy"], Value::Bool(true));
        assert_eq!(healthy["lfs_objects_verified"].unsigned(), Some(2));
        assert_eq!(healthy["native_objects_verified"].unsigned(), Some(4));
        assert_eq!(healthy["snapshot_token"], missing["snapshot_token"]);
        assert_eq!(report(fixture.audit(&[]), 0), healthy);
        let native = checked(
            fixture.fg(&[
                "scrub",
                "node",
                TENANT,
                REPOSITORY,
                "--trusted-local",
                "--object-format",
                format.as_str(),
            ]),
            0,
        );
        assert!(
            String::from_utf8(native)
                .unwrap()
                .contains("repository_scrub_page")
        );
    }
}

#[test]
fn real_cli_refuses_stale_fences_and_resource_exhaustion_without_a_success_receipt() {
    let fixture = Fixture::new(GitHashAlgorithm::Sha1);
    fixture.retain_payloads();
    let before = report(fixture.audit(&[]), 0);
    for flags in [
        vec!["--expected-generation", "999"],
        vec!["--max-native-bytes", "1"],
        vec!["--max-lfs-bytes", "1"],
        vec!["--max-lfs-objects", "1"],
        vec!["--max-lfs-object-bytes", "1"],
    ] {
        let output = fixture.audit(&flags);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{flags:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        let error = json::parse(&output.stderr).unwrap();
        assert_eq!(error.object().unwrap()["complete"], Value::Bool(false));
    }
    assert_eq!(report(fixture.audit(&[]), 0), before);

    // A native object above its limit is neither a finding nor a refusal. It
    // is listed, and the proposed options read it.
    let partial = report(fixture.audit(&["--max-object-bytes", "1"]), 5);
    assert_eq!(partial["finding_count"].unsigned(), Some(0));
    assert_eq!(partial["objects_not_checked"].unsigned(), Some(4));
    assert_eq!(partial["pointer_inventory_complete"], Value::Bool(false));
    assert_eq!(partial["healthy"], Value::Bool(false));
    let advice = partial["not_checked_detail"].text().unwrap();
    let (_, options) = advice.split_once("; run again with ").unwrap();
    let options = options.split(' ').collect::<Vec<_>>();
    assert_eq!(options[0], "--max-object-bytes");
    assert_eq!(report(fixture.audit(&options), 0), before);
}
