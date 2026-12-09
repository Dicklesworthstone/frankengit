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
    invoke_with_force(scratch, source, key, mappings, false)
}
fn invoke_with_force(
    scratch: &Scratch,
    source: &Path,
    key: &str,
    mappings: &[(&str, &str, String)],
    force: bool,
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
    if force {
        command.arg("--force");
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

#[test]
fn fresh_process_forced_fetch_rewrites_branches_and_tags_with_exact_leases() {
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
        fs::create_dir_all(source.join("refs/tags")).unwrap();
        let tree = loose(&source, format, GitObjectKind::Tree, b"");
        let initial = commit(&source, format, tree, None, "initial history");
        write_ref(&source, initial);
        fs::write(source.join("refs/tags/release"), format!("{initial}\n")).unwrap();
        let branch = "refs/remotes/origin/main";
        let tag = "refs/tags/release";
        succeeded(&invoke(
            &scratch,
            &source,
            "initial",
            &[
                ("refs/heads/main", branch, "absent".into()),
                ("refs/tags/release", tag, "absent".into()),
            ],
        ));
        let advanced = commit(&source, format, tree, Some(initial), "advanced destination");
        write_ref(&source, advanced);
        succeeded(&invoke(
            &scratch,
            &source,
            "advance",
            &[("refs/heads/main", branch, initial.to_string())],
        ));
        let rewritten = commit(&source, format, tree, None, "independent rewritten history");
        write_ref(&source, rewritten);
        fs::write(source.join("refs/tags/release"), format!("{rewritten}\n")).unwrap();
        let maps = [
            ("refs/heads/main", branch, advanced.to_string()),
            ("refs/tags/release", tag, initial.to_string()),
        ];
        let default = invoke(&scratch, &source, "rewrite", &maps);
        assert_eq!(default.status.code(), Some(2));
        let mut stale_maps = maps.clone();
        stale_maps[0].2 = initial.to_string();
        let stale = invoke_with_force(&scratch, &source, "stale", &stale_maps, true);
        assert_eq!(
            stale.status.code(),
            Some(3),
            "{}",
            String::from_utf8_lossy(&stale.stderr)
        );
        assert!(
            String::from_utf8_lossy(&stale.stdout)
                .contains("\"refusal_code\":\"ExpectedOldRefMismatch\"")
        );
        let result = succeeded(&invoke_with_force(
            &scratch, &source, "rewrite", &maps, true,
        ));
        assert!(result.contains("\"command_count\":2"));
        let mut reverse = maps.clone();
        reverse.reverse();
        assert_eq!(
            succeeded(&invoke_with_force(
                &scratch, &source, "rewrite", &reverse, true
            )),
            result
        );
        let node = OneNode::open_existing(scratch.config(format)).unwrap();
        let state = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .unwrap();
        assert_eq!(
            state.snapshot().refs[&RefName::try_new(branch.as_bytes()).unwrap()],
            rewritten
        );
        assert_eq!(
            state.snapshot().refs[&RefName::try_new(tag.as_bytes()).unwrap()],
            rewritten
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn fresh_process_retry_key_binds_the_force_flag_even_when_ref_commands_match() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for first_forced in [false, true] {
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
            let tip = commit(&source, format, tree, None, "selected tip");
            write_ref(&source, tip);
            let maps = [(
                "refs/heads/main",
                "refs/remotes/origin/main",
                "absent".into(),
            )];
            let original = succeeded(&invoke_with_force(
                &scratch,
                &source,
                "exact-mode",
                &maps,
                first_forced,
            ));
            let changed = invoke_with_force(&scratch, &source, "exact-mode", &maps, !first_forced);
            assert_eq!(
                changed.status.code(),
                Some(2),
                "{}",
                String::from_utf8_lossy(&changed.stderr)
            );
            assert_eq!(
                succeeded(&invoke_with_force(
                    &scratch,
                    &source,
                    "exact-mode",
                    &maps,
                    first_forced
                )),
                original
            );
        }
    }
}

#[test]
fn mapped_checkout_head_follows_the_selected_linked_worktree_in_both_formats() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        OneNode::init(scratch.config(format))
            .unwrap()
            .0
            .shutdown()
            .unwrap();
        let common = scratch.0.join("upstream.git");
        let private = common.join("worktrees/ci");
        let checkout = scratch.0.join("ci");
        fs::create_dir_all(&private).unwrap();
        fs::create_dir(&checkout).unwrap();
        fs::write(
            checkout.join(".git"),
            b"gitdir: ../upstream.git/worktrees/ci\n",
        )
        .unwrap();
        fs::write(private.join("commondir"), b"../..\n").unwrap();
        fs::write(common.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        let tree = loose(&common, format, GitObjectKind::Tree, b"");
        let first = commit(&common, format, tree, None, "base");
        let second = commit(&common, format, tree, Some(first), "branch");
        let third = commit(&common, format, tree, Some(second), "detached");
        write_ref(&common, first);
        fs::write(
            common.join("packed-refs"),
            format!("{second} refs/heads/build\n"),
        )
        .unwrap();
        fs::write(private.join("HEAD"), b"ref: refs/heads/build\n").unwrap();
        let tracking = "refs/remotes/ci/checkout";
        succeeded(&invoke(
            &scratch,
            &checkout,
            "attached",
            &[("HEAD", tracking, "absent".into())],
        ));
        fs::write(private.join("HEAD"), format!("{third}\n")).unwrap();
        succeeded(&invoke(
            &scratch,
            &checkout,
            "detached",
            &[
                ("HEAD", tracking, second.to_string()),
                ("refs/heads/main", "refs/tags/base", "absent".into()),
            ],
        ));
        fs::write(private.join("HEAD"), b"ref: refs/heads/unborn\n").unwrap();
        assert!(
            !invoke(
                &scratch,
                &checkout,
                "unborn",
                &[
                    ("HEAD", tracking, third.to_string()),
                    ("refs/heads/main", "refs/tags/companion", "absent".into())
                ]
            )
            .status
            .success()
        );
        // Even a tag destination cannot turn a non-commit into a valid HEAD.
        fs::write(private.join("HEAD"), format!("{tree}\n")).unwrap();
        assert!(
            !invoke(
                &scratch,
                &checkout,
                "bad-head",
                &[("HEAD", "refs/tags/tree", "absent".into())]
            )
            .status
            .success()
        );
        let node = OneNode::open_existing(scratch.config(format)).unwrap();
        let admission = node
            .runtime()
            .block_on(node.materialize_admission_in(&node.request_context()))
            .unwrap();
        let state = admission.snapshot();
        assert_eq!(
            state.refs[&RefName::try_new(tracking.as_bytes()).unwrap()],
            third
        );
        assert_eq!(
            state.refs[&RefName::try_new(b"refs/tags/base").unwrap()],
            first
        );
        assert!(
            !state
                .refs
                .contains_key(&RefName::try_new(b"refs/tags/companion").unwrap())
        );
        assert!(
            !state
                .refs
                .contains_key(&RefName::try_new(b"refs/tags/tree").unwrap())
        );
        assert_eq!(
            state.head_target,
            Some(RefName::try_new(b"refs/heads/main").unwrap())
        );
        node.shutdown().unwrap();
    }
}
