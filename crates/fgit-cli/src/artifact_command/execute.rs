use super::{
    options::{Options, Selection},
    output,
};
use fgit_object_fabric::artifact::storage::{
    ArtifactOperation, ArtifactPut, ArtifactScope, ArtifactStorageError, LocalArtifactStore,
};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

pub(super) fn run(
    options: &Options,
    timeout: Duration,
    live: &dyn Fn() -> bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    if matches!(options.selection, Selection::QuarantineOutputStore) {
        return run_quarantine_output_store(options, live, out, err);
    }
    match perform(options, timeout, live) {
        Ok(receipt) => output::completed(out, err, &receipt),
        Err(error) => {
            let uncertain = matches!(error, ArtifactStorageError::PublicationUncertain { .. });
            let id = match &options.selection {
                Selection::Put { identity, .. } => identity.artifact_id(),
                Selection::Inspect { id } | Selection::Export { id, .. } => id,
                Selection::QuarantineOutputStore => unreachable!("handled above"),
            };
            output::error(
                err,
                if uncertain {
                    "publication_uncertain"
                } else {
                    "refused"
                },
                &format!("{error}; original artifact ID {}", output::hash(id)),
                if uncertain { 3 } else { 2 },
            )
        }
    }
}
fn perform(
    options: &Options,
    timeout: Duration,
    live: &dyn Fn() -> bool,
) -> Result<String, ArtifactStorageError> {
    // The one absolute deadline starts BEFORE selecting/opening any storage.
    let operation = ArtifactOperation::new(options.maximum, timeout, live)?;
    if !live() {
        return Err(ArtifactStorageError::Cancelled);
    }
    let scope = ArtifactScope::new(
        options.tenant,
        options.repository,
        options.incarnation,
        &options.trust,
    )?;
    let store = LocalArtifactStore::open(&options.root, scope)?;
    let (identity, action, disposition, check_receipt) = match &options.selection {
        Selection::Put { source, identity } => {
            let mut source = source_file(source)?;
            let disposition = match store.put(identity, &mut source, &operation)? {
                ArtifactPut::Created => "created",
                ArtifactPut::AlreadyPresent => "already_present",
            };
            (identity.clone(), "put", disposition, None)
        }
        Selection::Inspect { id } => {
            let identity = store.inspect(id, &operation)?;
            let receipt_json = load_check_receipt_json(options, &identity, live)?;
            (identity, "inspect", "verified", receipt_json)
        }
        Selection::Export { id, output } => (
            store.export(id, output, &operation)?,
            "export",
            "created",
            None,
        ),
        Selection::QuarantineOutputStore => unreachable!("handled in run()"),
    };
    // Do not reinterpret a late stop/output failure as rollback of a durable link.
    Ok(output::receipt(
        options,
        &store.scope().commitment(),
        &identity,
        action,
        disposition,
        check_receipt.as_deref(),
    ))
}

#[cfg(target_os = "linux")]
fn run_quarantine_output_store(
    options: &Options,
    live: &dyn Fn() -> bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    if !live() {
        return output::error(err, "refused", "request stopped before quarantine", 2);
    }
    let scope = fgit_node::output_store_scope(
        options.tenant,
        options.repository,
        options.incarnation,
        &options.trust,
    );
    let store_dir = fgit_node::output_store_directory(&options.root, scope);
    match fgit_node::TrustedWorkflowArtifactConfig::quarantine_damaged_output_store(
        &options.root,
        options.tenant,
        options.repository,
        options.incarnation,
        &options.trust,
    ) {
        Ok(quarantined) => {
            let receipt = output::quarantine_output_store_receipt(
                options,
                &store_dir,
                quarantined.as_deref(),
            );
            output::completed(out, err, &receipt)
        }
        Err(error) => output::error(err, "refused", &error, 2),
    }
}

#[cfg(not(target_os = "linux"))]
fn run_quarantine_output_store(
    _options: &Options,
    _live: &dyn Fn() -> bool,
    _out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    output::error(
        err,
        "unsupported_platform",
        "output store quarantine requires Linux; no fallback selected",
        2,
    )
}

#[cfg(target_os = "linux")]
pub(super) const fn map_output_store_refusal(
    refusal: fgit_runner::output_store::OutputStoreRefusal,
) -> ArtifactStorageError {
    match refusal {
        fgit_runner::output_store::OutputStoreRefusal::Cancelled => ArtifactStorageError::Cancelled,
        fgit_runner::output_store::OutputStoreRefusal::LockUnavailable => {
            ArtifactStorageError::Io {
                operation: "lock workflow output store (busy)",
                kind: io::ErrorKind::WouldBlock,
            }
        }
        fgit_runner::output_store::OutputStoreRefusal::StorageUnavailable => {
            ArtifactStorageError::Io {
                operation: "open workflow output store",
                kind: io::ErrorKind::Other,
            }
        }
        _ => ArtifactStorageError::InvalidEncoding,
    }
}

#[cfg(target_os = "linux")]
fn load_check_receipt_json(
    options: &Options,
    identity: &fgit_object_fabric::ArtifactIdentity,
    live: &dyn Fn() -> bool,
) -> Result<Option<String>, ArtifactStorageError> {
    let Some(receipt_digest) = identity.check_receipt_id() else {
        return Ok(None);
    };
    let found =
        fgit_node::TrustedWorkflowArtifactConfig::find_retained_execution_by_receipt_digest(
            &options.root,
            options.tenant,
            options.repository,
            options.incarnation,
            &options.trust,
            *receipt_digest,
            live,
        )
        .map_err(map_output_store_refusal)?;
    Ok(found.map(|execution| output::format_check_receipt(execution.receipt())))
}

#[cfg(not(target_os = "linux"))]
fn load_check_receipt_json(
    _options: &Options,
    _identity: &fgit_object_fabric::ArtifactIdentity,
    _live: &dyn Fn() -> bool,
) -> Result<Option<String>, ArtifactStorageError> {
    Ok(None)
}
fn io_error(error: io::Error) -> ArtifactStorageError {
    ArtifactStorageError::Io {
        operation: "open explicit artifact input",
        kind: error.kind(),
    }
}
fn source_file(path: &Path) -> Result<File, ArtifactStorageError> {
    // Matches the store's trusted stable-directory profile. These checks are not
    // a sandbox against concurrent same-UID replacement of directory components.
    let mut prefix = std::path::PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        let metadata = fs::symlink_metadata(&prefix).map_err(io_error)?;
        if metadata.file_type().is_symlink() || (prefix != path && !metadata.is_dir()) {
            return Err(ArtifactStorageError::UnsafePath);
        }
    }
    let before = fs::symlink_metadata(path).map_err(io_error)?;
    if !before.is_file() {
        return Err(ArtifactStorageError::UnsafePath);
    }
    let file = fgit_cli::bounded_file::open_readonly(path).map_err(io_error)?;
    let after = file.metadata().map_err(io_error)?;
    if !after.is_file()
        || (before.dev(), before.ino(), before.len()) != (after.dev(), after.ino(), after.len())
    {
        return Err(ArtifactStorageError::UnsafePath);
    }
    Ok(file)
}
