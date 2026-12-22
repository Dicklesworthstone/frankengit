#![forbid(unsafe_code)]
//! Trusted-local portable authority recovery. No external Git or SQL shell.
//! This command backs up authority metadata, NOT the separate Git object fabric.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_authority::{AuthorityLimits, StoreInstanceId};
use fgit_authority_fsqlite::{
    ExportBundle, FsqliteAuthorityStore, PortableStoreLimits, export_bundle, import_bundle,
};
use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_node::source_retrieval::command_budget::OperatorDeadline;
use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::BudgetClass;
use fsqlite_types::cx::Cx;

#[path = "authority_backup/multihead.rs"]
mod multihead;

const MAX_BYTES: usize = 64 * 1024 * 1024;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);
const USAGE: &str = "usage: fg-authority-backup export <existing-authority.fsqlite> <new-backup-file> --trusted-local [--all-heads]
       fg-authority-backup restore <backup-file> <new-directory> --trusted-local
         --expected-sha256 <64-lowercase-hex> --destination-instance <positive-integer> [--all-heads [--resume]]

Default format: single-head authority-export v1. Use --all-heads on BOTH commands
to select authority-export v2 and include every occupied head slot (up to 4096).
Each slot retains its own generation history in the complete global token ledger.
The flag is explicit: no v1/v2 fallback or silent format upgrade occurs.

All-heads restore stages into a private quarantine and publishes authority.fsqlite
last, after complete-image verification and reopen. To continue an owned attempt,
use restore --all-heads --resume with its ORIGINAL checksum and destination
instance. Exact completed retries verify only; changed/newer state refuses.
Legacy directories without the original all-heads intent cannot be adopted.
Keep the destination offline: restore locks do not exclude ordinary node tools.

Embedded authority metadata only: immutable bodies, published heads and full
issuance ledger. Git objects, private keys, configuration outside the
store, runner workspaces and routing are NOT backed up or restored. This is not
a complete repository backup or a signed capsule recovery profile.

Export is one bounded SQL snapshot; its current head may advance afterward.
Restore requires an independently trusted checksum, a new directory and a new
store-instance identity distinct from the source. Original canonical bytes and
generations survive; source CAS tokens do not. Output: authority.fsqlite in the
new directory. Do not route or serve it until the remaining repository backup
components and canonical evidence have been restored and verified.

This operator profile requires stable regular files and trusted parent paths;
it is not an adversarial-host-filesystem boundary. Input/output is limited to
64 MiB, at most 100000 immutable bodies and 100000 ledger rows. Authority, codec and runtime budgets
may refuse earlier. Export never overwrites a file. Restore never overwrites a
directory. An interrupted restore directory is retained for investigation; its
existence is not evidence of success or non-commit. Only a success receipt after
store close and runtime drain confirms this scoped operation. Exit 0: complete;
2: invalid input, incomplete operation, cleanup failure or receipt I/O failure.";

#[derive(Debug)]
enum Mode {
    Export,
    Restore {
        expected: [u8; 32],
        instance: StoreInstanceId,
    },
}
#[derive(Debug)]
struct Options {
    input: PathBuf,
    output: PathBuf,
    mode: Mode,
    all_heads: bool,
    resume: bool,
}

#[must_use]
pub fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    run_cli(&args)
}
#[must_use]
pub fn run_cli(args: &[String]) -> ExitCode {
    run_cli_with_timeout(args, None)
}
#[must_use]
pub fn run_cli_with_timeout(args: &[String], timeout: Option<Duration>) -> ExitCode {
    match run_with_timeout(args, &mut std::io::stdout().lock(), timeout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "{{\"type\":\"authority_backup_error\",\"schema_version\":1,\"complete\":false,\"error\":{}}}",
                quote(&error)
            );
            ExitCode::from(2)
        }
    }
}
fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 4
        || args.len() > 10
        || args.iter().any(|arg| arg.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 32768
        || args[1].is_empty()
        || args[2].is_empty()
    {
        return Err(USAGE.into());
    }
    let mut trusted = false;
    let mut all_heads = false;
    let mut resume = false;
    let mut expected = None;
    let mut instance = None;
    let mut cursor = 3;
    while let Some(flag) = args.get(cursor) {
        cursor += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        if flag == "--all-heads" {
            if all_heads {
                return Err("duplicate --all-heads".into());
            }
            all_heads = true;
            continue;
        }
        if flag == "--resume" {
            if resume {
                return Err("duplicate --resume".into());
            }
            resume = true;
            continue;
        }
        let value = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag.as_str() {
            "--expected-sha256" if expected.is_none() => expected = Some(digest(value)?),
            "--destination-instance" if instance.is_none() => {
                if value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("destination instance must be canonical positive decimal".into());
                }
                let number = value
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0 && i64::try_from(*n).is_ok())
                    .ok_or("destination instance must fit a positive SQL integer")?;
                instance = Some(StoreInstanceId::from_raw(number));
            }
            _ => return Err(format!("unknown or duplicate backup option: {flag}")),
        }
    }
    if !trusted {
        return Err("--trusted-local and whole-store operator authorization are required".into());
    }
    if resume && (args[0] != "restore" || !all_heads) {
        return Err("--resume is supported only by restore --all-heads".into());
    }
    let mode = match args[0].as_str() {
        "export" if expected.is_none() && instance.is_none() => Mode::Export,
        "restore" => Mode::Restore {
            expected: expected
                .ok_or("restore requires an independently trusted --expected-sha256")?,
            instance: instance.ok_or("restore requires a fresh --destination-instance")?,
        },
        _ => return Err(USAGE.into()),
    };
    let output = PathBuf::from(&args[2]);
    if output.file_name().is_none() {
        return Err("destination must have a final path component".into());
    }
    Ok(Options {
        input: args[1].clone().into(),
        output,
        mode,
        all_heads,
        resume,
    })
}
fn digest(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected SHA-256 must be exactly 64 lowercase hexadecimal characters".into());
    }
    let nibble = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    let mut result = [0; 32];
    for (out, pair) in result
        .iter_mut()
        .zip(value.as_bytes().as_chunks::<2>().0.iter())
    {
        *out = 16 * nibble(pair[0]) + nibble(pair[1]);
    }
    Ok(result)
}
fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256Hasher::new();
    hash.update(bytes);
    hash.finish()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn quote(text: &str) -> String {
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
fn regular(path: &Path) -> Result<fs::Metadata, String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| format!("cannot inspect input: {e}"))?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(
            "input must be an existing nonempty regular file, not a symlink or device".into(),
        );
    }
    Ok(metadata)
}
fn read_backup(path: &Path) -> Result<Vec<u8>, String> {
    let before = regular(path)?;
    if before.len() > MAX_BYTES as u64 {
        return Err("backup exceeds the 64 MiB input limit".into());
    }
    let file = fgit_node::bounded_file::open_readonly(path).map_err(|e| e.to_string())?;
    let opened = file.metadata().map_err(|e| e.to_string())?;
    if !opened.is_file()
        || opened.len() > MAX_BYTES as u64
        || !fgit_node::bounded_file::same_identity(&before, &opened)
    {
        return Err("backup changed into a non-regular or oversized input".into());
    }
    let mut bytes = Vec::new();
    let reserve_len = usize::try_from(opened.len())
        .unwrap_or(MAX_BYTES)
        .min(MAX_BYTES)
        .saturating_add(1);
    bytes
        .try_reserve(reserve_len)
        .map_err(|_| "backup allocation refused".to_owned())?;
    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return Err("empty or oversized backup".into());
    }
    Ok(bytes)
}
fn context(runtime: &NodeRuntime) -> Cx {
    let cx = Cx::new();
    cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
    cx
}

/// Own the entire lifecycle, including the independent bounded cleanup context.
/// CLI block_on is a top-level host adapter, not a replacement request runtime.
#[cfg(test)]
fn with_store<T>(
    path: &Path,
    instance: StoreInstanceId,
    existing: bool,
    operation: impl FnOnce(&NodeRuntime, &FsqliteAuthorityStore, &Cx) -> Result<T, String>,
) -> Result<T, String> {
    with_store_with_deadline(
        path,
        instance,
        existing,
        OperatorDeadline::default(),
        operation,
    )
}
fn with_store_with_deadline<T>(
    path: &Path,
    instance: StoreInstanceId,
    existing: bool,
    deadline: OperatorDeadline,
    operation: impl FnOnce(&NodeRuntime, &FsqliteAuthorityStore, &Cx) -> Result<T, String>,
) -> Result<T, String> {
    deadline.checkpoint()?;
    let path = path.to_str().ok_or("database path is not UTF-8")?;
    let runtime = RuntimeProfile::production(2)
        .build()
        .map_err(|e| e.to_string())?;
    let result = match deadline.context(&runtime, BudgetClass::Database) {
        Ok(cx) => {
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
            let result = match opened {
                Ok(mut store) => {
                    let result = deadline
                        .checkpoint()
                        .and_then(|()| operation(&runtime, &store, &cx));
                    let cleanup = context(&runtime);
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
            };
            drop(cx);
            result
        }
        Err(error) => Err(error),
    };
    if !runtime.join_root(CLOSE_TIMEOUT) {
        return Err(format!(
            "{}; runtime did not drain",
            result.err().unwrap_or_else(|| "operation finished".into())
        ));
    }
    result
}
fn generation(bundle: &ExportBundle) -> String {
    bundle
        .head
        .as_ref()
        .map_or_else(|| "null".into(), |head| head.generation.to_string())
}
#[cfg(test)]
fn run(args: &[String], output: &mut impl Write) -> Result<(), String> {
    run_with_timeout(args, output, None)
}
fn run_with_timeout(
    args: &[String],
    output: &mut impl Write,
    timeout: Option<Duration>,
) -> Result<(), String> {
    if args == ["--help"] {
        return emit(output, USAGE);
    }
    let deadline = OperatorDeadline::new(timeout)?;
    let options = parse(args)?;
    deadline.checkpoint()?;
    let receipt = match options.mode {
        Mode::Export if options.all_heads => {
            multihead::export_with_deadline(&options.input, &options.output, deadline)?
        }
        Mode::Restore { expected, instance } if options.all_heads => {
            if options.resume {
                multihead::resume_with_deadline(
                    &options.input,
                    &options.output,
                    expected,
                    instance,
                    deadline,
                )?
            } else {
                multihead::restore_with_deadline(
                    &options.input,
                    &options.output,
                    expected,
                    instance,
                    deadline,
                )?
            }
        }
        Mode::Export => export_with_deadline(&options.input, &options.output, deadline)?,
        Mode::Restore { expected, instance } => restore_with_deadline(
            &options.input,
            &options.output,
            expected,
            instance,
            deadline,
        )?,
    };
    emit(output, &receipt).map_err(|error| format!("operation completed; receipt failed: {error}"))
}
fn emit(output: &mut impl Write, text: &str) -> Result<(), String> {
    writeln!(output, "{text}")
        .and_then(|()| output.flush())
        .map_err(|e| e.to_string())
}
#[cfg(test)]
fn export(input: &Path, destination: &Path) -> Result<String, String> {
    export_with_deadline(input, destination, OperatorDeadline::default())
}
fn export_with_deadline(
    input: &Path,
    destination: &Path,
    deadline: OperatorDeadline,
) -> Result<String, String> {
    deadline.checkpoint()?;
    regular(input)?;
    if let Some(parent) = input.parent()
        && !parent.as_os_str().is_empty()
    {
        fgit_object_fabric::local::validate_storage_features_read_only(parent)
            .map_err(|e| e.to_string())?;
    }
    require_absent(destination)?;
    let (bytes, bodies, issuance, generation, instance) = with_store_with_deadline(
        input,
        StoreInstanceId::from_raw(0),
        true,
        deadline,
        |runtime, store, cx| {
            let bundle = runtime
                .block_on(store.export_portable(cx, PortableStoreLimits::default()))
                .map_err(|e| e.to_string())?;
            deadline.checkpoint()?;
            let bytes = export_bundle(&bundle).map_err(|e| e.to_string())?;
            if bytes.len() > MAX_BYTES {
                return Err("serialized backup exceeds 64 MiB".into());
            }
            // Prove that the exact default import codec can read the emitted file.
            // Do not publish an export that exceeds the decoder's own envelope.
            let decoded = import_bundle(&bytes)
                .map_err(|e| format!("export is outside the restore codec envelope: {e}"))?;
            if decoded != bundle {
                return Err("portable encoding changed its source snapshot".into());
            }
            Ok((
                bytes,
                bundle.bodies.len(),
                bundle.issuance.len(),
                generation(&bundle),
                bundle.instance,
            ))
        },
    )?;
    deadline.checkpoint()?;
    let hash = hex(&sha256(&bytes));
    publish_new(destination, &bytes)?;
    Ok(format!(
        concat!(
            "{{\"type\":\"authority_backup_export\",\"schema_version\":1,\"sha256\":{},",
            "\"bytes\":{},\"bodies\":{},\"issuance_rows\":{},\"head_generation\":{},\"source_instance\":{},",
            "\"complete\":true,\"store_closed\":true,\"runtime_drained\":true,",
            "\"git_objects_included\":false,\"signature_verified\":false,\"authority_changed\":false}}"
        ),
        quote(&hash),
        bytes.len(),
        bodies,
        issuance,
        generation,
        instance
    ))
}
#[cfg(test)]
fn restore(
    input: &Path,
    destination: &Path,
    expected: [u8; 32],
    instance: StoreInstanceId,
) -> Result<String, String> {
    restore_with_deadline(
        input,
        destination,
        expected,
        instance,
        OperatorDeadline::default(),
    )
}
fn restore_with_deadline(
    input: &Path,
    destination: &Path,
    expected: [u8; 32],
    instance: StoreInstanceId,
    deadline: OperatorDeadline,
) -> Result<String, String> {
    deadline.checkpoint()?;
    let bytes = read_backup(input)?;
    if sha256(&bytes) != expected {
        return Err("backup checksum mismatch; no destination created".into());
    }
    let bundle = import_bundle(&bytes)
        .map_err(|e| format!("invalid backup; no destination created: {e}"))?;
    if bundle.instance == instance.raw() {
        return Err("destination instance must differ from source; no destination created".into());
    }
    deadline.checkpoint()?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(destination)
        .map_err(|e| format!("cannot create new restore directory: {e}"))?;
    let path = destination.join("authority.fsqlite");
    with_store_with_deadline(&path, instance, false, deadline, |runtime, store, cx| {
        let result = runtime.block_on(store.import_portable(cx, &bundle, PortableStoreLimits::default()))
            .map_err(|e| format!("restore did not confirm a complete result: {e}"))?;
        if result.as_ref().map(|r| (r.generation().get(), r.body()))
            != bundle.head.as_ref().map(|h| (h.generation, h.body.as_slice()))
        { return Err("restore returned an inconsistent publication receipt".into()); }
        Ok(())
    }).map_err(|e| format!("{e}; restore directory retained at {}; do not infer success or non-commit from its presence", destination.display()))?;
    sync_directory(destination)
        .map_err(|e| format!("restore committed and store closed; directory sync failed: {e}"))?;
    sync_directory(parent(destination))
        .map_err(|e| format!("restore committed and store closed; parent sync failed: {e}"))?;
    Ok(format!(
        concat!(
            "{{\"type\":\"authority_backup_restore\",\"schema_version\":1,\"sha256\":{},",
            "\"bodies\":{},\"issuance_rows\":{},\"head_generation\":{},\"source_instance\":{},",
            "\"destination_instance\":{},\"database\":{},\"complete\":true,\"store_closed\":true,",
            "\"runtime_drained\":true,\"source_tokens_preserved\":false,\"git_objects_restored\":false,",
            "\"routing_published\":false,\"signature_verified\":false}}"
        ),
        quote(&hex(&expected)),
        bundle.bodies.len(),
        bundle.issuance.len(),
        generation(&bundle),
        bundle.instance,
        instance.raw(),
        quote(&path.to_string_lossy())
    ))
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}
fn require_absent(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
        Ok(_) => Err("destination already exists".into()),
    }
}
#[cfg(unix)]
fn sync_directory(path: &Path) -> std::io::Result<()> {
    File::open(path)?.sync_all()
}
#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Longest wait for a restore's custody lock before a concurrent restore is
/// reported (frankengit-rhbj).
pub(crate) const RESTORE_LOCK_WAIT: Duration = Duration::from_secs(2);

/// Takes a restore's custody lock, waiting at most `bound` for a transient
/// holder before refusing (frankengit-rhbj).
///
/// The lock excludes cooperating restorers, and a real concurrent restore holds
/// it for its whole run, so it is still refused once `bound` passes. A brief
/// holder is not a restore: a subprocess forked by another thread while an
/// earlier attempt held the descriptor shares that open file description until
/// it execs, so the lock can outlive the earlier attempt's drop.
pub(crate) fn lock_restore_custody(lock: &File, bound: Duration) -> Result<(), String> {
    let started = std::time::Instant::now();
    let mut backoff = Duration::from_millis(1);
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(fs::TryLockError::WouldBlock) => {
                let elapsed = started.elapsed();
                if elapsed >= bound {
                    return Err(format!(
                        "restore already running or lock unavailable: {}",
                        fs::TryLockError::WouldBlock
                    ));
                }
                std::thread::sleep(backoff.min(bound.saturating_sub(elapsed)));
                backoff = backoff.saturating_mul(2).min(Duration::from_millis(50));
            }
            Err(error) => {
                return Err(format!(
                    "restore already running or lock unavailable: {error}"
                ));
            }
        }
    }
}

/// Same-directory complete-file/no-replace publication. No delete-before-write.
fn publish_new(destination: &Path, bytes: &[u8]) -> Result<(), String> {
    require_absent(destination)?;
    let mut staged = None;
    for _ in 0..16 {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = parent(destination).join(format!(
            ".fg-authority-backup-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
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
            Err(error) => return Err(format!("cannot stage backup: {error}")),
        }
    }
    let (temporary, mut file) = staged.ok_or("no unused backup staging path")?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        return Err(remove_failed_stage(
            &temporary,
            format!("backup staging failed: {error}"),
        ));
    }
    if let Err(error) = fs::hard_link(&temporary, destination) {
        return Err(remove_failed_stage(
            &temporary,
            format!("backup publication failed: {error}"),
        ));
    }
    fs::remove_file(&temporary).map_err(|e| {
        format!(
            "backup is visible at {}; staging cleanup failed at {}: {e}",
            destination.display(),
            temporary.display()
        )
    })?;
    sync_directory(parent(destination))
        .map_err(|e| format!("backup is visible; parent sync failed: {e}"))?;
    Ok(())
}
fn remove_failed_stage(path: &Path, original: String) -> String {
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
#[path = "authority_backup/tests.rs"]
mod tests;
