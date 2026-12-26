//! Events that a killed or failed workflow watch left without a result: list
//! them, and settle one as not successful. Neither command runs a script.
use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

const USAGE: &str = "usage: fg workflow events list <storage-root> <tenant-id> <repository-id>
  --trusted-local --run-parent <absolute-private-directory>
  [--object-format sha1|sha256]
fg workflow events settle <storage-root> <tenant-id> <repository-id>
  --trusted-local --run-parent <absolute-private-directory>
  --event <64-lowercase-hex> --not-successful [--object-format sha1|sha256]

A workflow watch or service that is killed in the middle of a job cannot know
what the job did. It never starts such an event again. It waits, and later
events of that branch, tag, pull request or queue wait with it. An HTTP server
goes on serving Git meanwhile; its workflow part resumes by itself after the
event is settled.

list shows every event below the run parent that has no settled result:
  blocked      its execution was cut short; settle it
  recorded     its result is stored; the next start of the watch takes it over
  not_started  no script was started; the next start of the watch does it
  in_use       a watch works in this folder right now
It changes nothing, and may be used while the watch runs.

settle records ONE blocked event as not successful. There is no way to record
success. BEFORE settling, make sure that no process of the job is still
running: look for processes whose working directory or arguments name the
event's custody_directory. The command does not look for them and stops none.
A process that is missed can change only its own folder, which is kept and never
used again, and whatever else your host user may change.
Workflows of the event that had finished keep their own results, and the next
start of the watch reports them. A workflow without a result reports no check,
so a check that a branch requires stays missing: push a new commit to run the
workflows again. No script is started or repeated, and no file is removed.
A folder without any started script is moved to unstarted-<event> below the run
parent, and the watch then runs that event for the first time.
Repeating an interrupted settle finishes it; a settled event refuses.

Linux only. Stdout is one JSON line. Exit 0: done, and for list no event is
blocked; 1: list found a blocked event; 2: refusal or failure.";

#[derive(Debug, Eq, PartialEq)]
enum Action {
    List,
    Settle { event: String },
}
#[derive(Debug)]
struct Options {
    action: Action,
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    parent: PathBuf,
}

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    let help = |args: &[String]| args == ["--help"];
    if help(&args[1..])
        || args
            .get(1)
            .is_some_and(|action| matches!(action.as_str(), "list" | "settle"))
            && help(&args[2..])
    {
        return write_line(&mut std::io::stdout().lock(), USAGE).map(|()| 0);
    }
    let options = parse(args)?;
    #[cfg(target_os = "linux")]
    {
        execute(&options, &mut std::io::stdout().lock())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = options;
        Err("workflow watch events require Linux; no fallback is selected".into())
    }
}

fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 5 || args.len() > 16 {
        return Err(USAGE.into());
    }
    if args.iter().any(|s| s.len() > 4096 || s.contains('\0')) {
        return Err("workflow event arguments exceed the bounded profile".into());
    }
    let settle = match args[1].as_str() {
        "list" => false,
        "settle" => true,
        _ => return Err(USAGE.into()),
    };
    if args[2].is_empty() {
        return Err("invalid storage path".into());
    }
    let tenant = TenantId::from_hex(&args[3]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[4]).map_err(|_| "invalid repository ID")?;
    let mut flags = BTreeMap::new();
    let mut cursor = 5;
    while cursor < args.len() {
        let name = args[cursor].as_str();
        cursor += 1;
        let value = match name {
            "--trusted-local" => "",
            "--not-successful" if settle => "",
            "--run-parent" | "--object-format" => value(args, &mut cursor, name)?,
            "--event" if settle => value(args, &mut cursor, name)?,
            _ => return Err(format!("unknown workflow events option {name:?}")),
        };
        if flags.insert(name, value).is_some() {
            return Err(format!("duplicate {name}"));
        }
    }
    if !flags.contains_key("--trusted-local") {
        return Err("--trusted-local is mandatory: this command opens the local store".into());
    }
    let format = match flags.get("--object-format").copied().unwrap_or("sha1") {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err("object format must be sha1 or sha256".into()),
    };
    let parent = PathBuf::from(*flags.get("--run-parent").ok_or("missing --run-parent")?);
    if !parent.is_absolute() {
        return Err("run parent must be an absolute private directory".into());
    }
    let action = if settle {
        let event = *flags.get("--event").ok_or("missing --event")?;
        if event.len() != 64
            || !event
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("--event must have 64 lowercase hex digits, as list prints them".into());
        }
        if !flags.contains_key("--not-successful") {
            return Err(
                "--not-successful is mandatory: a settled event never counts as a passed one"
                    .into(),
            );
        }
        Action::Settle {
            event: event.to_owned(),
        }
    } else {
        Action::List
    };
    Ok(Options {
        action,
        storage: PathBuf::from(&args[2]),
        tenant,
        repository,
        format,
        parent,
    })
}
fn value<'a>(args: &'a [String], cursor: &mut usize, name: &str) -> Result<&'a str, String> {
    let value = args
        .get(*cursor)
        .ok_or_else(|| format!("missing value for {name}"))?;
    *cursor += 1;
    Ok(value)
}

#[cfg(target_os = "linux")]
fn execute(options: &Options, output: &mut impl Write) -> Result<u8, String> {
    use fgit_node::workflow_watch::WorkflowWatchEventState;
    use fgit_node::{NodeConfig, OneNode, TerminationSignals};
    let signals = TerminationSignals::install().map_err(|e| e.to_string())?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|e| e.to_string())?;
    let operation = (|| {
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .map_err(|e| e.to_string())?;
        node.bring_into_service(head.receipt().generation())
            .map_err(|e| e.to_string())?;
        super::with_signal_request(&node, signals, |request| {
            let live = || request.checkpoint_is_live();
            match &options.action {
                Action::List => node
                    .workflow_watch_events(&options.parent, &live)
                    .map(|events| {
                        let blocked = events
                            .unfinished()
                            .iter()
                            .any(|event| event.state() == WorkflowWatchEventState::Blocked);
                        (events.to_json(), u8::from(blocked))
                    }),
                Action::Settle { event } => node
                    .settle_workflow_watch_event(&options.parent, event, &live)
                    .map(|settlement| (settlement.to_json(), 0)),
            }
            .map_err(|error| error.to_string())
        })
    })();
    let node_error = node.shutdown().err().map(|e| e.to_string());
    let (answer, monitor) = match operation {
        Ok((answer, monitor)) => (answer, monitor),
        Err(error) => (Err(error), None),
    };
    let cleanup = super::workflow_cleanup(monitor, node_error);
    match (answer, cleanup) {
        (Ok((json, code)), None) => write_line(output, &json).map(|()| code),
        // The answer is complete, and a settled event stays settled.
        (Ok((json, _)), Some(cleanup)) => {
            write_line(output, &json)?;
            Err(format!(
                "the answer on stdout is complete, but closing the repository failed: {cleanup}"
            ))
        }
        (Err(error), None) => Err(error),
        (Err(error), Some(cleanup)) => Err(format!(
            "{error}; closing the repository also failed: {cleanup}"
        )),
    }
}

fn write_line(output: &mut impl Write, text: &str) -> Result<(), String> {
    writeln!(output, "{text}")
        .and_then(|()| output.flush())
        .map_err(|e| format!("workflow events output incomplete: {e}; repeat the command"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(action: &str, more: &[&str]) -> Vec<String> {
        [
            "events",
            action,
            "/not-opened",
            &"11".repeat(16),
            &"22".repeat(16),
        ]
        .iter()
        .chain(more)
        .map(|text| (*text).to_owned())
        .collect()
    }

    #[test]
    fn list_and_settle_are_read_exactly_in_both_formats() {
        let event = "0a".repeat(32);
        for (name, format) in [
            ("sha1", GitHashAlgorithm::Sha1),
            ("sha256", GitHashAlgorithm::Sha256),
        ] {
            let common = [
                "--trusted-local",
                "--run-parent",
                "/runs",
                "--object-format",
            ];
            let list = parse(&args("list", &[&common[..], &[name]].concat())).unwrap();
            assert_eq!((list.action, list.format), (Action::List, format));
            assert_eq!(list.parent, PathBuf::from("/runs"));
            let settle = [&common[..], &[name, "--event", &event, "--not-successful"]].concat();
            let settle = parse(&args("settle", &settle)).unwrap();
            assert_eq!(settle.format, format);
            assert_eq!(
                settle.action,
                Action::Settle {
                    event: event.clone()
                }
            );
        }
        let short = parse(&args("list", &["--trusted-local", "--run-parent", "/runs"])).unwrap();
        assert_eq!(short.format, GitHashAlgorithm::Sha1);
    }

    #[test]
    fn a_settlement_needs_the_exact_event_and_the_word_not_successful() {
        let event = "0a".repeat(32);
        let upper = event.to_uppercase();
        let base = ["--trusted-local", "--run-parent", "/runs"];
        for (more, expected) in [
            (vec!["--event", &event], "--not-successful is mandatory"),
            (vec!["--not-successful"], "missing --event"),
            (vec!["--event", &upper, "--not-successful"], "64 lowercase"),
            (
                vec!["--event", &event[..62], "--not-successful"],
                "64 lowercase",
            ),
            (vec!["--event", &event, "--successful"], "unknown"),
            (vec!["--event", &event, "--event", &event], "duplicate"),
            (vec!["--not-successful", "--event"], "missing value"),
        ] {
            let error = parse(&args("settle", &[&base[..], &more].concat())).unwrap_err();
            assert!(error.contains(expected), "{more:?}: {error}");
        }
    }

    #[test]
    fn list_refuses_settling_options_and_incomplete_scopes() {
        for (more, expected) in [
            (
                vec!["--run-parent", "/runs"],
                "--trusted-local is mandatory",
            ),
            (vec!["--trusted-local"], "missing --run-parent"),
            (vec!["--trusted-local", "--run-parent", "runs"], "absolute"),
            (
                vec![
                    "--trusted-local",
                    "--run-parent",
                    "/runs",
                    "--not-successful",
                ],
                "unknown",
            ),
            (
                vec![
                    "--trusted-local",
                    "--run-parent",
                    "/runs",
                    "--object-format",
                    "md5",
                ],
                "object format",
            ),
        ] {
            let error = parse(&args("list", &more)).unwrap_err();
            assert!(error.contains(expected), "{more:?}: {error}");
        }
        let more = ["--trusted-local", "--run-parent", "/runs"];
        assert!(
            parse(&args("retry", &more))
                .unwrap_err()
                .starts_with("usage:")
        );
        assert!(parse(&["events".into()]).unwrap_err().starts_with("usage:"));
        let mut tenant = args("list", &more);
        tenant[3] = "tenant".into();
        assert!(parse(&tenant).unwrap_err().contains("tenant"));
    }
}
