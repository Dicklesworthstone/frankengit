// Library-owned adapter shared by the primary and compatibility commands.
// Unit tests compile here so private checkpoint helpers remain private.
// repository_backup_command covers the compatibility executable itself.
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_authority::{AuthorityLimits, StoreInstanceId};
use fgit_authority_fsqlite::{ExportBundle, FsqliteAuthorityStore};
#[cfg(test)]
use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::BudgetClass;
use fsqlite_types::cx::Cx;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);
/// Run one explicitly authorized local source-recovery operation.
///
/// This is a top-level synchronous host adapter. It owns and drains its node
/// runtimes; do not call it from an existing request task. Arguments retain the
/// export/verify/restore grammar and independently trusted checksum requirement.
/// No helper executable or external Git engine is consulted.
pub fn run(args: &[String], output: &mut impl Write) -> Result<(), String> {
    repository::run(args, output)
}

/// Run a repository source backup with an optional caller-selected timeout cap.
///
/// The cap narrows the export/verify/restore leaf timeout; it cannot enlarge
/// another limit. `None` preserves the command's existing default. The deadline
/// is cooperative, and owned runtimes/cleanup still drain after it expires.
pub fn run_with_timeout(
    args: &[String],
    output: &mut impl Write,
    timeout: Option<Duration>,
) -> Result<(), String> {
    repository::run_with_timeout(args, output, timeout)
}

/// Render the same escaped failure envelope for both CLI entrypoints.
#[must_use]
pub fn error_json(error: &str) -> String {
    format!(
        "{{\"type\":\"repository_backup_error\",\"schema_version\":1,\"complete\":false,\"error\":{}}}",
        quote(error)
    )
}

#[cfg(test)]
fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256Hasher::new();
    hash.update(bytes);
    hash.finish()
}
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub(crate) fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control()
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') =>
            {
                write!(out, "\\u{:04x}", u32::from(c)).expect("writing to a String cannot fail");
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
fn emit(output: &mut impl Write, text: &str) -> Result<(), String> {
    writeln!(output, "{text}")
        .and_then(|()| output.flush())
        .map_err(|e| e.to_string())
}
fn regular(path: &Path) -> Result<u64, String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("cannot inspect input: {e}"))?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(
            "input must be an existing nonempty regular file, not a symlink or device".into(),
        );
    }
    Ok(metadata.len())
}
fn require_absent(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "cannot inspect destination {}: {error}",
            path.display()
        )),
        Ok(_) => Err(format!(
            "destination already exists at {}; choose a new output path",
            path.display()
        )),
    }
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}
#[cfg(unix)]
fn sync_directory(path: &Path) -> std::io::Result<()> {
    File::open(path)?.sync_all()
}
#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> std::io::Result<()> {
    Ok(())
}
/// Top-level host adapter. The backend owns all SQL, transactions and tokens;
/// cleanup uses its own finite context even after request budget exhaustion.
fn with_store<T>(
    path: &Path,
    instance: StoreInstanceId,
    existing: bool,
    deadline: repository::Deadline,
    operation: impl FnOnce(&NodeRuntime, &FsqliteAuthorityStore, &Cx) -> Result<T, String>,
) -> Result<T, String> {
    deadline.check()?;
    let path = path.to_str().ok_or("database path is not UTF-8")?;
    let runtime = RuntimeProfile::production(2)
        .build()
        .map_err(|e| e.to_string())?;
    let result = run_store_operation(&runtime, path, instance, existing, deadline, operation);
    if !runtime.join_root(Duration::from_secs(5)) {
        return Err(format!(
            "{}; runtime did not drain",
            result.err().unwrap_or_else(|| "operation finished".into())
        ));
    }
    result
}

fn run_store_operation<T>(
    runtime: &NodeRuntime,
    path: &str,
    instance: StoreInstanceId,
    existing: bool,
    deadline: repository::Deadline,
    operation: impl FnOnce(&NodeRuntime, &FsqliteAuthorityStore, &Cx) -> Result<T, String>,
) -> Result<T, String> {
    // Opening the portable store precedes OneNode and uses a separate
    // runtime. Charge startup to the same deadline, retaining Database
    // poll, cost and priority limits and the runtime's node-root ceiling.
    let now = runtime.now();
    let mut limits = runtime
        .profile()
        .budgets()
        .limits_for(BudgetClass::Database);
    limits.timeout = Some(deadline.remaining()?);
    let cx = Cx::new();
    cx.set_native_cx(runtime.request_cx_with_budget(limits.at(now)));
    let opened = if existing {
        runtime
            .block_on(FsqliteAuthorityStore::open_portable_source(
                &cx,
                path,
                AuthorityLimits::default(),
            ))
            .map_err(|error| error.to_string())
    } else {
        runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                path,
                instance,
                AuthorityLimits::default(),
            ))
            .map_err(|error| error.to_string())
    };
    match opened {
        Ok(mut store) => {
            let result = deadline
                .check()
                .and_then(|()| operation(runtime, &store, &cx));
            let cleanup = Cx::new();
            cleanup.set_native_cx(runtime.request_cx(BudgetClass::Database));
            let closed = runtime
                .block_on(store.close(&cleanup))
                .map_err(|e| e.to_string());
            match (result, closed) {
                (Ok(result), Ok(())) => Ok(result),
                (Err(error), Ok(())) => Err(error),
                (Ok(_), Err(error)) => Err(format!(
                    "operation finished but store shutdown failed: {error}"
                )),
                (Err(error), Err(cleanup)) => {
                    Err(format!("{error}; store shutdown also failed: {cleanup}"))
                }
            }
        }
        Err(error) => Err(format!("cannot open authority store: {error}")),
    }
}
fn generation(bundle: &ExportBundle) -> String {
    bundle
        .head
        .as_ref()
        .map_or_else(|| "null".into(), |head| head.generation.to_string())
}
/// Build and verify through one private read/write handle. The callback must
/// finish its source verification and node close before any final path exists.
/// The result is retained until file sync and no-replace publication succeed.
pub(crate) fn publish_streamed<T>(
    destination: &Path,
    build: impl FnOnce(&mut File) -> Result<T, String>,
    mut live: impl FnMut() -> Result<(), String>,
) -> Result<T, String> {
    live()?;
    require_absent(destination)?;
    let mut staged = None;
    for _ in 0..16 {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = parent(destination).join(format!(
            ".fg-source-backup-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => {
                staged = Some((path, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("cannot stage repository backup: {error}")),
        }
    }
    let (temporary, mut file) = staged.ok_or("no unused repository backup staging path")?;
    let built = live().and_then(|()| build(&mut file)).and_then(|result| {
        file.sync_all()
            .map_err(|error| format!("repository backup staging sync failed: {error}"))?;
        live()?;
        Ok(result)
    });
    drop(file);
    let result = match built {
        Ok(result) => result,
        Err(error) => return Err(remove_stage(&temporary, error)),
    };
    if let Err(error) = live() {
        return Err(remove_stage(&temporary, error));
    }
    if let Err(error) = fs::hard_link(&temporary, destination) {
        return Err(remove_stage(
            &temporary,
            format!("repository backup publication failed: {error}"),
        ));
    }
    fs::remove_file(&temporary)
        .map_err(|e| format!("repository backup is visible; staging cleanup failed: {e}"))?;
    sync_directory(parent(destination))
        .map_err(|e| format!("repository backup is visible; parent sync failed: {e}"))?;
    Ok(result)
}
fn remove_stage(path: &Path, original: String) -> String {
    fs::remove_file(path).err().map_or_else(
        || original.clone(),
        |cleanup| {
            format!(
                "{original}; staging cleanup also failed at {}: {cleanup}",
                path.display()
            )
        },
    )
}

#[cfg(test)]
mod adapter_tests {
    use super::*;

    #[test]
    fn shared_dispatch_exposes_all_operations_without_opening_a_repository() {
        let mut output = Vec::new();
        run(&["--help".into()], &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        for operation in ["export", "verify", "restore", "attest"] {
            assert!(text.contains(&format!("usage: fg backup {operation}")));
            let mut output = Vec::new();
            run(&[operation.into(), "--help".into()], &mut output).unwrap();
            assert!(String::from_utf8(output).unwrap().contains(operation));
        }
        for operation in ["catalog", "reconstruct"] {
            assert!(text.contains(&format!("fg backup {operation}")));
            let mut output = Vec::new();
            run(&[operation.into(), "--help".into()], &mut output).unwrap();
            let help = String::from_utf8(output).unwrap();
            assert!(help.contains(&format!("fg backup {operation}")));
            assert!(help.contains("--expected-sha256"));
            assert!(help.contains("--max-read-bytes"));
        }
        for operation in ["verify-selected", "recover"] {
            assert!(text.contains(&format!("fg backup {operation}")));
            let mut output = Vec::new();
            run(&[operation.into(), "--help".into()], &mut output).unwrap();
            let help = String::from_utf8(output).unwrap();
            for required in [
                "--candidate",
                "--expected-sha256",
                "--minimum-head-generation",
                "--replica-failover",
                "--reconstruct-catalog",
                "--reconstruction-root",
                "--max-read-bytes",
            ] {
                assert!(help.contains(required), "{operation}: {required}");
            }
        }
        assert!(text.contains("fg backup replicate"));
        let mut output = Vec::new();
        run(&["replicate".into(), "--help".into()], &mut output).unwrap();
        let help = String::from_utf8(output).unwrap();
        for required in [
            "--candidate",
            "--verification-root",
            "--verification-instance",
            "--max-read-bytes",
            "--witness",
        ] {
            assert!(help.contains(required), "replicate: {required}");
        }
        assert!(text.contains("fg backup witness init|inspect"));
        let mut output = Vec::new();
        run(&["witness".into(), "--help".into()], &mut output).unwrap();
        let help = String::from_utf8(output).unwrap();
        assert!(help.contains("--minimum-head-generation"));
        assert!(help.contains("--trusted-local"));
        assert!(run(&[], &mut Vec::new()).is_err());
        assert!(run(&["unknown".into()], &mut Vec::new()).is_err());
    }

    #[test]
    fn output_failures_and_error_text_remain_explicit_at_the_shared_boundary() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        assert!(run(&["--help".into()], &mut Broken).is_err());
        let error = error_json("failed\n\"name\"\u{202e}");
        assert!(error.contains("\"complete\":false"));
        assert!(error.contains("\\u000a"));
        assert!(error.contains("\\u202e"));
        assert!(!error.contains('\n'));
    }
}
