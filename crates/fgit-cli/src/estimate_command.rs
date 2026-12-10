//! Read-only pre-import storage footprint predictor (`fg estimate`, `frankengit-epic-zy8q.47`).

use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use fgit_node::{
    ESTIMATE_SCHEMA, EstimateRefusal, GitDaemonSessionTimeout, estimate_local_git_repository,
};

const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(sha) => sha,
    None => concat!("dev-", env!("CARGO_PKG_VERSION")),
};

const USAGE: &str = "usage: fg estimate <source-git-directory> [--json] [--timeout-secs <positive-seconds>]\n\
Predict the stored FrankenGit footprint of a local Git source directory before import.\n\
Read-only: never writes to the source directory, any storage root, or any temporary directory.\n\
Accepts bare repositories, checkouts with .git directories, gitfiles, linked worktrees, and\n\
bounded local alternates matching `fg import`.\n\
Sizes are read from loose object headers, pack entry headers, and delta result-size headers\n\
without reconstructing blob bodies.\n\
With --json, emits a single frankengit.estimate.v1 JSON document on stdout.\n\
Exit codes: 0 on estimate (including repositories that exceed import bounds, reported under\n\
import_admission.refusals), 3 on typed source refusal, 2 on usage error.";

#[derive(Debug, Eq, PartialEq)]
struct Options {
    source: PathBuf,
    json: bool,
    timeout: Option<Duration>,
}

fn parse(args: &[String]) -> Result<Options, String> {
    if args.is_empty() || args.len() > 8 {
        return Err(USAGE.to_owned());
    }
    let mut source: Option<PathBuf> = None;
    let mut json = false;
    let mut timeout: Option<Duration> = None;

    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        match arg {
            "--json" => {
                if json {
                    return Err("duplicate --json".to_owned());
                }
                json = true;
            }
            "--timeout-secs" => {
                if timeout.is_some() {
                    return Err("duplicate --timeout-secs".to_owned());
                }
                let value = args
                    .get(index)
                    .ok_or_else(|| "missing value for --timeout-secs".to_owned())?;
                index += 1;
                timeout = Some(parse_positive_seconds(value)?);
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown estimate option {other:?}\n{USAGE}"));
            }
            positional => {
                if positional.is_empty() {
                    return Err(USAGE.to_owned());
                }
                if source.is_some() {
                    return Err(format!("unexpected extra argument {positional:?}\n{USAGE}"));
                }
                source = Some(PathBuf::from(positional));
            }
        }
    }

    let source = source.ok_or_else(|| USAGE.to_owned())?;
    Ok(Options {
        source,
        json,
        timeout,
    })
}

fn parse_positive_seconds(value: &str) -> Result<Duration, String> {
    let invalid = || format!("invalid --timeout-secs {value:?}: expected positive decimal seconds");
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if (whole.is_empty() && fraction.is_empty())
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() > 9
        || value.ends_with('.')
    {
        return Err(invalid());
    }
    let seconds = if whole.is_empty() {
        0
    } else {
        whole.parse::<u64>().map_err(|_| invalid())?
    };
    let nanos = if fraction.is_empty() {
        0
    } else {
        format!("{fraction:0<9}")
            .parse::<u32>()
            .map_err(|_| invalid())?
    };
    let validated = GitDaemonSessionTimeout::try_new(Duration::new(seconds, nanos))
        .map_err(|err| err.to_string())?;
    Ok(validated.duration())
}

fn effective_timeout(local: Option<Duration>, global: Option<Duration>) -> Duration {
    match (local, global) {
        (Some(l), Some(g)) => l.min(g),
        (Some(l), None) => l,
        (None, Some(g)) => g,
        (None, None) => fgit_cli::command_timeout_duration(),
    }
}

/// Execute `fg estimate`. Returns exit code (`0` success, `2` usage/IO error, `3` typed refusal).
pub fn run(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] || args == ["-h"] {
        writeln!(io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let options = parse(args)?;
    let budget = effective_timeout(
        options.timeout,
        fgit_cli::command_timeout_override_duration(),
    );
    let deadline = Instant::now() + budget;

    #[cfg(unix)]
    let signals = fgit_node::TerminationSignals::install()
        .map_err(|error| format!("cannot own estimate interruption: {error}; source not read"))?;

    let mut is_live = || {
        if Instant::now() >= deadline {
            return false;
        }
        #[cfg(unix)]
        if signals.requested() {
            return false;
        }
        true
    };

    match estimate_local_git_repository(&options.source, &mut is_live) {
        Ok(estimate) => {
            let mut stdout = io::stdout().lock();
            if options.json {
                writeln!(stdout, "{}", estimate.to_json(BUILD_SHA)).map_err(|e| e.to_string())?;
            } else {
                write!(stdout, "{}", estimate.to_human_summary()).map_err(|e| e.to_string())?;
            }
            Ok(0)
        }
        Err(refusal) => {
            write_refusal(&mut io::stderr().lock(), &refusal, options.json)
                .map_err(|e| e.to_string())?;
            Ok(3)
        }
    }
}

fn write_refusal(stderr: &mut impl Write, refusal: &EstimateRefusal, json: bool) -> io::Result<()> {
    if json {
        writeln!(
            stderr,
            "{{\"schema\":{},\"schema_version\":1,\"fg_sha\":{},\"outcome\":\"refused\",\"refusal_cause\":{},\"error\":{}}}",
            crate::publication_support::quote(ESTIMATE_SCHEMA),
            crate::publication_support::quote(BUILD_SHA),
            crate::publication_support::quote(refusal.cause_code()),
            crate::publication_support::quote(&refusal.to_string()),
        )
    } else {
        writeln!(
            stderr,
            "fg estimate refused ({}): {refusal}",
            refusal.cause_code()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_positional_before_and_after_flags() {
        let a = parse(&[
            "/tmp/repo.git".to_owned(),
            "--json".to_owned(),
            "--timeout-secs".to_owned(),
            "45".to_owned(),
        ])
        .unwrap();
        assert_eq!(a.source, PathBuf::from("/tmp/repo.git"));
        assert!(a.json);
        assert_eq!(a.timeout, Some(Duration::from_secs(45)));

        let b = parse(&["--json".to_owned(), "/tmp/repo.git".to_owned()]).unwrap();
        assert_eq!(b.source, PathBuf::from("/tmp/repo.git"));
        assert!(b.json);
        assert_eq!(b.timeout, None);

        let c = parse(&[
            "/tmp/repo.git".to_owned(),
            "--timeout-secs".to_owned(),
            "0.25".to_owned(),
        ])
        .unwrap();
        assert_eq!(c.timeout, Some(Duration::from_millis(250)));
    }

    #[test]
    fn parse_rejects_usage_errors() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["--json".to_owned()]).is_err());
        assert!(parse(&["repo".to_owned(), "--bogus".to_owned()]).is_err());
        assert!(
            parse(&[
                "repo".to_owned(),
                "--timeout-secs".to_owned(),
                "0".to_owned()
            ])
            .is_err()
        );
        assert!(parse(&["repo".to_owned(), "--json".to_owned(), "--json".to_owned()]).is_err());
        assert!(parse(&["a".to_owned(), "b".to_owned()]).is_err());
    }

    #[test]
    fn effective_timeout_chooses_smaller_of_local_and_global() {
        assert_eq!(
            effective_timeout(Some(Duration::from_secs(60)), Some(Duration::from_secs(20))),
            Duration::from_secs(20)
        );
        assert_eq!(
            effective_timeout(Some(Duration::from_secs(10)), Some(Duration::from_secs(40))),
            Duration::from_secs(10)
        );
        assert_eq!(
            effective_timeout(None, Some(Duration::from_secs(30))),
            Duration::from_secs(30)
        );
    }
}
