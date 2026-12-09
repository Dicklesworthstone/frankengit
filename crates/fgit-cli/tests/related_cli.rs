//! The public command reads persisted source after reopening the node.
use fgit_authority::IdempotencyKey;
use fgit_forge::preparation::MergeMetadata;
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_schema::json::{self, Value};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, HeadGeneration, PrincipalId, RefName, RepositoryId, TenantId,
};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fg-related-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn related_command_returns_current_peers_and_exact_commit_evidence_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new();
        let tenant = TenantId::from_bytes([0x31; 16]);
        let repository = RepositoryId::from_bytes([0x32; 16]);
        let root = fixture.0.join("node");
        let (mut node, _) = OneNode::init(
            NodeConfig::new(root.clone(), tenant, repository)
                .with_object_format(format)
                .with_worker_threads(2),
        )
        .unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let reference = RefName::try_new(b"refs/heads/main").unwrap();
        let request = node.command_request_context(None);
        let metadata = MergeMetadata {
            author: "A <a@example.invalid>".into(),
            committer: "C <c@example.invalid>".into(),
            timestamp: 1,
            message: b"related initial source\n".to_vec(),
        };
        let patch = b"diff --git a/seed b/seed\nnew file mode 100644\n--- /dev/null\n+++ b/seed\n@@ -0,0 +1 @@\n+source\ndiff --git a/companion b/companion\nnew file mode 100755\n--- /dev/null\n+++ b/companion\n@@ -0,0 +1 @@\n+peer\n";
        let (_, plan, bundle) = node
            .runtime()
            .block_on(node.prepare_trusted_initial_patch_in(
                &request,
                &reference,
                patch,
                &metadata,
                Default::default(),
                None,
            ))
            .unwrap();
        let session = LoopbackReceiveSession::authenticated(
            PrincipalId::from_bytes([0x33; 16]),
            IdempotencyKey::new(b"related-cli-seed".to_vec()).unwrap(),
        );
        let accepted = node
            .runtime()
            .block_on(node.apply_initial_patch_bundle_durable_in(
                &request,
                &session,
                &reference,
                plan.commit,
                bundle.bytes(),
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            accepted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        node.shutdown().unwrap();

        let output = Command::new(env!("CARGO_BIN_EXE_fg"))
            .arg("related")
            .arg(&root)
            .arg(tenant.to_string())
            .arg(repository.to_string())
            .args([
                "--trusted-local",
                "--ref",
                "refs/heads/main",
                "--path",
                "seed",
                "--object-format",
                format.as_str(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let decoded = json::parse(&output.stdout).unwrap();
        let result = decoded.object().unwrap();
        assert_eq!(
            result["source_commit"].text(),
            Some(plan.commit.to_string().as_str())
        );
        assert_eq!(result["history_complete"], Value::Bool(true));
        assert_eq!(result["results_truncated"], Value::Bool(false));
        assert_eq!(result["advisory"], Value::Bool(true));
        assert_eq!(result["node_closed"], Value::Bool(true));
        let Value::Array(files) = &result["files"] else {
            panic!("files");
        };
        assert_eq!(files.len(), 1);
        let peer = files[0].object().unwrap();
        assert_eq!(peer["path_hex"].text(), Some("636f6d70616e696f6e"));
        assert_eq!(peer["mode"].text(), Some("100755"));
        assert_eq!(peer["shared_commits"].unsigned(), Some(1));
        assert_eq!(
            peer["witness_commits"],
            Value::Array(vec![json::text(plan.commit.to_string())])
        );

        let missing_trust = Command::new(env!("CARGO_BIN_EXE_fg"))
            .arg("related")
            .arg(&root)
            .arg(tenant.to_string())
            .arg(repository.to_string())
            .args(["--ref", "refs/heads/main", "--path", "seed"])
            .output()
            .unwrap();
        assert_eq!(missing_trust.status.code(), Some(2));
        assert!(missing_trust.stdout.is_empty());
    }
}
