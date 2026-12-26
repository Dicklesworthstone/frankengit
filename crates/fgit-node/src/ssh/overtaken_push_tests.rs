//! An SSH push whose deploy key changes between its exec request and another
//! check at a newer head (frankengit-2i710).

use super::*;
use crate::smart_http::overtaken_push::{
    Reply, Scratch, another_server, blob, new_tag, serving, state, with_effect,
};
use crate::tests::rival_publication::{meet, waiting};
use fgit_types::{DecisionOutcome, GitHashAlgorithm};
use std::io::Cursor;
use std::path::Path;

const OURS: &str = "refs/tags/ours";

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

/// Replaces the complete table. Each row: key seed, principal, scopes, refs.
fn write_table(path: &Path, rows: &[(u8, u8, &str, &str)]) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut table = "frankengit-ssh-deploy-keys-v2\n".to_owned();
    for (seed, principal, scopes, refs) in rows {
        let key: String = key(*seed)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let principal = PrincipalId::from_bytes([*principal; 16]);
        table.push_str(&format!("{key} {principal} {scopes} {refs}\n"));
    }
    let next = path.with_extension("next");
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&next)
        .unwrap()
        .write_all(table.as_bytes())
        .unwrap();
    std::fs::rename(next, path).unwrap();
}

#[test]
fn an_overtaken_ssh_push_continues_only_with_an_equal_grant() {
    const WRITE: &str = "read,write";
    const WITHDRAWN: Option<&str> =
        Some("this credential no longer has the permission it had when the push arrived");
    const OTHER: (u8, u8, &str, &str) = (2, 22, WRITE, "all");
    // Key 1 pushes. What the table says afterwards, and what the client reads.
    let cases: [(&str, Option<&[(u8, u8, &str, &str)]>, Option<&str>); 7] = [
        (
            "the other key was removed",
            Some(&[(1, 11, WRITE, "all")]),
            None,
        ),
        ("this key was removed", Some(&[OTHER]), WITHDRAWN),
        (
            "read only",
            Some(&[(1, 11, "read", "all"), OTHER]),
            WITHDRAWN,
        ),
        (
            "another principal",
            Some(&[(1, 33, WRITE, "all"), OTHER]),
            WITHDRAWN,
        ),
        ("no refs", Some(&[(1, 11, WRITE, "none"), OTHER]), WITHDRAWN),
        (
            "same rows, new file",
            Some(&[(1, 11, WRITE, "all"), OTHER]),
            None,
        ),
        (
            "no table",
            None,
            Some("this repository kept changing while the push was being checked; push again"),
        ),
    ];
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for (name, rows, refused) in cases {
            let scratch = Scratch::new();
            let config = scratch.config(format);
            let (node, _) = OneNode::init(config.clone()).unwrap();
            let node = serving(node);
            let path = scratch.0.join("deploy-keys");
            write_table(&path, &[(1, 11, WRITE, "all"), OTHER]);
            let command = SshGitCommand::new(
                SshGitService::ReceivePack,
                format!("/{}.git", node.repository_id()),
            );
            let source = FileDeployKeyAuthorizer::try_new(
                path.clone(),
                node.repository_id(),
                RepositoryId::from_bytes([0x62; 16]),
            )
            .unwrap();
            let grant = source
                .authorize_repository_command(&key(1), &command)
                .unwrap();

            let rows = rows.map(<[_]>::to_vec);
            meet(vec![with_effect(
                another_server(&config, "one", new_tag(format, "refs/tags/one", b'1')),
                move || match rows {
                    Some(rows) => write_table(&path, &rows),
                    None => std::fs::rename(&path, path.with_extension("away")).unwrap(),
                },
            )]);
            let mut output = Reply::default();
            let result = node.serve_ssh_receive_pack(
                &mut Cursor::new(new_tag(format, OURS, b'o')),
                &mut output,
                Some(&grant),
                &mut || reauthorize_command(&source, Some(&key(1)), &command, Some(&grant)),
                b"",
                &crate::WriterGate::new(1),
                &PushQuota::default(),
                &GitDaemonSessionDeadline::new(
                    GitDaemonSessionTimeout::try_new(Duration::from_secs(60)).unwrap(),
                    GitDaemonSessionWorkScaling::FLAT,
                ),
            );
            let text = String::from_utf8_lossy(&output.0).into_owned();
            assert_eq!(waiting(), 0, "{name}: {text}");
            let (decisions, tags) = state(&node);
            if let Some(reason) = refused {
                assert!(result.is_err(), "{name}: {text}");
                assert!(text.contains(reason), "{name}: {text}");
                assert!(
                    text.contains("no ref decision was attempted"),
                    "{name}: {text}"
                );
                assert_eq!(decisions, 1, "{name}: only the other push is stored");
                assert!(!tags.contains_key(OURS), "{name}");
            } else {
                let decided = result.unwrap().unwrap();
                assert!(
                    matches!(
                        decided.commands[0].terminal.outcome,
                        DecisionOutcome::Committed { .. }
                    ),
                    "{name}: {text}"
                );
                assert_eq!(decisions, 2, "{name}");
                assert_eq!(tags[OURS], blob(format, b'o'), "{name}");
            }
            node.shutdown().unwrap();
        }
    }
}
