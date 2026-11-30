#![forbid(unsafe_code)]
//! Fresh-process tests of the real fg import --map entrypoint.
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryId, TenantId};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const TENANT: &str = "11111111111111111111111111111111";
const REPOSITORY: &str = "22222222222222222222222222222222";
const PRINCIPAL: &str = "33333333333333333333333333333333";

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-cli-local-fetch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_hex(TENANT).unwrap(),
            RepositoryId::from_hex(REPOSITORY).unwrap(),
        )
        .with_object_format(format)
        .with_worker_threads(2)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn loose(root: &Path, format: GitHashAlgorithm, kind: GitObjectKind, body: &[u8]) -> GitOid {
    let id = git_object_id(format, kind, body);
    let text = id.to_string();
    let path = root.join("objects").join(&text[..2]).join(&text[2..]);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut raw = format!("{} {}\0", kind.label(), body.len()).into_bytes();
    raw.extend(body);
    let length = u16::try_from(raw.len()).unwrap();
    let mut encoded = vec![0x78, 0x01, 0x01];
    encoded.extend(length.to_le_bytes());
    encoded.extend((!length).to_le_bytes());
    encoded.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65521;
        (a, (b + a) % 65521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    fs::write(path, encoded).unwrap();
    id
}
fn commit(
    source: &Path,
    format: GitHashAlgorithm,
    tree: GitOid,
    parent: Option<GitOid>,
    message: &str,
) -> GitOid {
    let parent = parent.map_or_else(String::new, |id| format!("parent {id}\n"));
    loose(source, format, GitObjectKind::Commit, format!(
        "tree {tree}\n{parent}author Test <test@example.invalid> 1 +0000\ncommitter Test <test@example.invalid> 1 +0000\n\n{message}\n"
    ).as_bytes())
}
fn write_ref(source: &Path, tip: GitOid) {
    fs::create_dir_all(source.join("refs/heads")).unwrap();
    fs::write(source.join("refs/heads/main"), format!("{tip}\n")).unwrap();
}
fn invoke(
    scratch: &Scratch,
    source: &Path,
    key: &str,
    mappings: &[(&str, &str, String)],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fg"));
    command
        .arg("--timeout-secs")
        .arg("60")
        .arg("import")
        .arg(scratch.0.join("node"))
        .args([TENANT, REPOSITORY, PRINCIPAL, key])
        .arg(source)
        .arg("--json");
    for (from, to, old) in mappings {
        command.arg("--map").arg(from).arg(to).arg(old);
    }
    command.output().expect("run actual fg import")
}
fn succeeded(output: &Output) -> String {
    assert!(
        output.status.success(),
        "exit {:?}\nstdout {}\nstderr {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    assert!(text.contains("\"type\":\"local_git_fetch_outcome\""));
    assert!(text.contains("\"state\":\"committed\""));
    assert!(text.contains("\"atomic\":true"));
    assert!(!text.contains("local-fetch-private-key"));
    text
}

#[test]
fn fresh_process_mapped_local_fetch_advances_exact_refs_and_retains_original_outcomes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        OneNode::init(scratch.config(format))
            .unwrap()
            .0
            .shutdown()
            .unwrap();
        let source = scratch.0.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        let tree = loose(&source, format, GitObjectKind::Tree, b"");
        let a = commit(&source, format, tree, None, "first");
        write_ref(&source, a);
        let destination = "refs/remotes/origin/main";
        let first = succeeded(&invoke(
            &scratch,
            &source,
            "local-fetch-private-key-first",
            &[("refs/heads/main", destination, "absent".into())],
        ));
        assert!(first.contains("\"command_count\":1"));
        let b = commit(&source, format, tree, Some(a), "second");
        write_ref(&source, b);
        let second_maps = [
            ("refs/heads/main", destination, a.to_string()),
            ("refs/heads/main", "refs/heads/review", "absent".into()),
        ];
        let second = succeeded(&invoke(
            &scratch,
            &source,
            "local-fetch-private-key-second",
            &second_maps,
        ));
        assert!(second.contains("\"command_count\":2"));
        let mut reverse = second_maps.clone();
        reverse.reverse();
        assert_eq!(
            succeeded(&invoke(
                &scratch,
                &source,
                "local-fetch-private-key-second",
                &reverse
            )),
            second
        );
        let c = commit(&source, format, tree, Some(b), "third");
        write_ref(&source, c);
        let stale = invoke(
            &scratch,
            &source,
            "local-fetch-private-key-stale",
            &[
                ("refs/heads/main", destination, a.to_string()),
                (
                    "refs/heads/main",
                    "refs/heads/not-published",
                    "absent".into(),
                ),
            ],
        );
        assert_eq!(
            stale.status.code(),
            Some(3),
            "{}",
            String::from_utf8_lossy(&stale.stderr)
        );
        let refused = String::from_utf8(stale.stdout).unwrap();
        assert!(refused.contains("\"refusal_code\":\"ExpectedOldRefMismatch\""));
        succeeded(&invoke(
            &scratch,
            &source,
            "local-fetch-private-key-third",
            &[("refs/heads/main", destination, b.to_string())],
        ));
        write_ref(&source, b);
        assert_eq!(
            succeeded(&invoke(
                &scratch,
                &source,
                "local-fetch-private-key-second",
                &second_maps
            )),
            second
        );
        fs::remove_dir_all(&source).unwrap();
        let node = OneNode::open_existing(scratch.config(format)).unwrap();
        let state = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .unwrap();
        assert_eq!(
            state.snapshot().refs[&RefName::try_new(destination.as_bytes()).unwrap()],
            c
        );
        assert_eq!(
            state.snapshot().refs[&RefName::try_new(b"refs/heads/review").unwrap()],
            b
        );
        assert!(
            !state
                .snapshot()
                .refs
                .contains_key(&RefName::try_new(b"refs/heads/not-published").unwrap())
        );
        assert_eq!(
            state.snapshot().head_target,
            Some(RefName::try_new(b"refs/heads/main").unwrap())
        );
        node.shutdown().unwrap();
    }
}
