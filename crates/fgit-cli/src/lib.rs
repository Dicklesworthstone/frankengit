#![forbid(unsafe_code)]

//! Minimal command-line surface for the one-process node slice.

extern crate self as fgit_cli;

pub mod agent_capability_chain;
pub mod agent_context;
pub mod agent_credential_token;
pub mod agent_recover;
pub mod agent_settle;
pub mod agent_tasks;
pub mod agent_verifier;
pub mod agent_verify_ecc;
pub mod bounded_file;
pub mod cold_index_cli;
pub mod doctor_json;
pub mod doctor_projections;
pub mod entitlement;
pub mod http_catalog;
pub mod installation_doctor;
pub mod installation_files;
pub mod job_time;
pub mod lrc_por_cli;
pub mod mcp;
pub mod pinned_toolchain;
pub mod program_name;
pub mod release_attempt;
pub mod release_rc_commands;
pub mod service_stop;
pub mod setup_commands;
pub mod witness_cli;

mod at;

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_forge::snapshot::{PositionTarget, SnapshotRefusal};
use fgit_node::{
    DoctorReport, GitDaemonServerLimits, GitDaemonServerReceipt, GitDaemonSessionTimeout,
    GitDaemonSessionWorkScaling, JointBudgetLedgerRecovery, JointBudgetRefusal, NodeConfig,
    NodeGitDaemonServeRefusal, NodeGitDaemonServerRefusal, NodeInitialization, NodeRequestContext,
    NodeSourceImportRefusal, OneNode, RepositoryResolutionInput,
};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::numeric::{CodecVersion, DecisionSequence, RepositorySequence};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefusalCode,
    RepositoryAuthorityHeadId, RepositoryCapsuleId, RepositoryCommitId, RepositoryId,
    RepositoryIncarnationId, TenantId,
};

const EXPORT_TEMPORARY_ATTEMPTS: usize = 16;

/// The operator's one command time policy for this process
/// (frankengit-root-doctrine-x2mv.4.50). `None` means each command runs on its
/// node's session timeout; set at most once, from `fg --timeout-secs <s> ...`.
static COMMAND_TIMEOUT: OnceLock<Option<GitDaemonSessionTimeout>> = OnceLock::new();

/// Removes a leading global `--timeout-secs <seconds>` from `arguments` and
/// selects it as this process's command time policy. Seconds are a positive
/// decimal with at most nine fractional digits (`300`, `0.5`, `0.001`).
/// Without the option every command runs on its node's session timeout
/// (300 s by default) instead of the Database class's flat 15 s.
///
/// # Errors
///
/// The value is missing, zero, malformed, repeated, or the policy was
/// already selected in this process.
pub fn take_global_command_timeout(mut arguments: Vec<String>) -> Result<Vec<String>, String> {
    let mut selected = None;
    while arguments.first().map(String::as_str) == Some("--timeout-secs") {
        if selected.is_some() {
            return Err("duplicate global --timeout-secs".into());
        }
        let value = arguments
            .get(1)
            .ok_or("global --timeout-secs requires a value")?;
        selected = Some(parse_command_timeout(value)?);
        arguments.drain(..2);
    }
    COMMAND_TIMEOUT
        .set(selected)
        .map_err(|_| "the command time policy is already selected".to_owned())?;
    Ok(arguments)
}

pub const INIT_USAGE: &str = "\
usage: fg init <storage-root> <tenant-id-hex> <repository-id-hex> [sha1|sha256]
  [--creation-idempotency-key <key>]
  [--root-layout legacy|ref-merkle-v2|authority-object-merkle-v2|authority-forge-position-merkle-v2]
  [--initial-branch <name>]
  [--with-agent-revocations]
  [--owner-account <account-number> --owner-actor <principal-id-hex> --owner-idempotency-key <key>
   [--owner-route <route>]
   [--identity-storage-root <dir> --identity-tenant <id> --identity-repository <id> [--identity-object-format sha1|sha256]]]

Creates a new canonical repository authority store.
Select `--root-layout ref-merkle-v2` (or `authority-object-merkle-v2`) if clients will use `fg verify-read`.";

pub const EXPORT_USAGE: &str = "\
usage: fg export <storage-root> <tenant-id-hex> <repository-id-hex> <new-pack-path>
  [--expected-incarnation <id>]
  [--pack-max-expanded-mib <non-zero>]
  [--pack-max-blob-mib <non-zero>]
  [--pack-compression default|adaptive]
  [--delta-base-mode linear|arborescence]

Exports an authority-selected Git pack to a previously absent destination file.";

pub const AT_USAGE: &str = "\
usage: fg at <storage-root> <tenant-id-hex> <repository-id-hex> <position>
  [refs|prs|issues|orgs|teams|evidence|checks <pr-number>|reviews <pr-number>|comments <pr-number>|diff <other-position>]
  [--pin] [--actor <principal-id-hex>] [--expected-incarnation <id>]

Positions: `latest`, `decision:<n>`, `commit:<oid>`, `sequence:<n>`, `head:<id>`, or `capsule:<id>`.";

/// Convert a PascalCase [`RefusalCode`] into plain lowercase words for human CLI messages.
#[must_use]
pub fn humanize_refusal_code(code: RefusalCode) -> String {
    let raw = code.as_str();
    let mut out = String::with_capacity(raw.len() + 8);
    for (idx, ch) in raw.chars().enumerate() {
        if idx > 0 && ch.is_ascii_uppercase() {
            out.push(' ');
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

fn safe_cli_token(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars().take(48) {
        if ch.is_ascii_graphic() && !matches!(ch, '\'' | '{' | '}') {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    if value.chars().count() > 48 {
        out.push_str("...");
    }
    out
}

fn parse_command_timeout(value: &str) -> Result<GitDaemonSessionTimeout, String> {
    let invalid = || {
        format!(
            "invalid --timeout-secs '{}': expected positive decimal seconds (for example 30 or 0.5)",
            safe_cli_token(value)
        )
    };
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty() && fraction.is_empty()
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
    GitDaemonSessionTimeout::try_new(Duration::new(seconds, nanos)).map_err(|_| invalid())
}

/// The authority context every CLI and MCP command runs under: one operator
/// time policy (frankengit-root-doctrine-x2mv.4.50), never the Database
/// class's flat default. See [`OneNode::command_request_context`].
#[must_use]
pub fn command_request_context(node: &OneNode) -> NodeRequestContext {
    node.command_request_context(COMMAND_TIMEOUT.get().copied().flatten())
}

/// The same finite command policy for clients that do not open a local node.
#[must_use]
pub fn command_timeout_duration() -> Duration {
    command_timeout_override_duration().unwrap_or(GitDaemonSessionTimeout::DEFAULT.duration())
}

/// Exact decimal seconds in the grammar `--timeout-secs` accepts (`300`,
/// `0.5`, `0.001`), so a refusal never reports `--timeout-secs 0.5` as `0 s`.
#[must_use]
pub fn decimal_seconds(duration: Duration) -> String {
    let (seconds, nanos) = (duration.as_secs(), duration.subsec_nanos());
    if nanos == 0 {
        return seconds.to_string();
    }
    let fraction = format!("{nanos:09}");
    format!("{seconds}.{}", fraction.trim_end_matches('0'))
}

/// The global override only when the operator explicitly selected one.
#[must_use]
pub fn command_timeout_override_duration() -> Option<Duration> {
    COMMAND_TIMEOUT
        .get()
        .copied()
        .flatten()
        .map(GitDaemonSessionTimeout::duration)
}

static NEXT_EXPORT_TEMPORARY: AtomicU64 = AtomicU64::new(1);

/// Typed refusal from the minimal `fg` command parser.
#[derive(Debug)]
pub enum CliRefusal {
    /// The command line did not identify a supported command.
    Usage,
    /// The command line named an object format this build does not support.
    ///
    /// Selecting a format is explicit precisely so an unrecognised token cannot
    /// quietly fall back to SHA-1: a repository's object format is permanent,
    /// and a silent default would mint the wrong one irreversibly.
    UnsupportedObjectFormat(String),
    /// An initialization selected a root layout this command does not support.
    UnsupportedRootLayout(String),
    /// `--initial-branch` did not name a valid branch (`refs/heads/<name>`).
    InvalidInitialBranch(String),
    /// The supplied tenant identity was not canonical lowercase hex.
    Tenant(fgit_types::TypeRefusal),
    /// The supplied repository identity was not canonical lowercase hex.
    Repository(fgit_types::TypeRefusal),
    /// The supplied repository-incarnation identity was not canonical lowercase hex.
    RepositoryIncarnation(fgit_types::TypeRefusal),
    /// The supplied caller principal identity was not canonical lowercase hex.
    Principal(fgit_types::TypeRefusal),
    /// The supplied doctor sample was not a canonical native object identity:
    /// 40 lowercase hex digits (SHA-1) or 64 (SHA-256).
    Object(fgit_types::TypeRefusal),
    /// The doctor sample names an object in the other hash domain than the
    /// repository's own. SHA-1 and SHA-256 are typed domains and a sample is
    /// never reinterpreted across them (frankengit-root-doctrine-x2mv.4.48).
    SampleObjectFormat {
        /// The repository's permanent object format.
        repository: GitHashAlgorithm,
        /// The object format the sample's width names.
        sample: GitHashAlgorithm,
    },
    /// Node initialization refused before a usable service existed.
    Node(fgit_node::NodeRefusal),
    /// A verified loose source could not become an authenticated source-import
    /// decision.
    Import(Box<NodeSourceImportRefusal>),
    /// Source-import admission reached an authenticated terminal refusal.
    ///
    /// This is deliberately distinct from source verification or authority
    /// infrastructure failure: callers may safely retry a terminal decision
    /// with the same explicit idempotency key, but must not treat it as an
    /// imported repository.
    ImportRefused(RefusalCode),
    /// The requested listener address could not become a bounded local socket.
    Listener(io::Error),
    /// A one-session git-daemon serve attempt refused.
    Serve(NodeGitDaemonServeRefusal),
    /// A bounded multi-session git-daemon service run refused before it could
    /// drain its accepted children.
    ServeServer(NodeGitDaemonServerRefusal),
    /// A bounded multi-session daemon refusal and the required node shutdown
    /// both failed, so neither lifecycle outcome is discarded.
    ServeServerCleanup {
        /// The service-run refusal before cleanup.
        serving: Box<NodeGitDaemonServerRefusal>,
        /// The failed explicit lifecycle close.
        cleanup: Box<fgit_node::NodeRefusal>,
    },
    /// A requested daemon-service bound was not a non-zero decimal integer.
    InvalidServeLimit {
        /// The command-line field that was invalid.
        field: &'static str,
        /// The caller-supplied token.
        value: String,
    },
    /// The selected pack compressor was not a supported explicit profile.
    InvalidPackCompression(String),
    /// The authority-selected pack could not be materialized for export.
    ExportMaterialization(Box<fgit_node::NodePackMaterializationRefusal>),
    /// The export destination had no final filename component.
    ExportDestination,
    /// A new export must never replace a pre-existing file.
    ExportDestinationExists(Box<PathBuf>),
    /// Staging or publishing an export file refused.
    ExportFile {
        /// The root-last export operation that failed.
        operation: &'static str,
        /// The file involved in that operation.
        path: Box<PathBuf>,
        /// The operating-system refusal.
        source: Box<io::Error>,
    },
    /// A staged export failed and its temporary artifact could not be reaped.
    ExportFileCleanup {
        /// The original failed export operation.
        operation: &'static str,
        /// The temporary artifact that still needs operator attention.
        temporary: Box<PathBuf>,
        /// The original export refusal.
        source: Box<io::Error>,
        /// The failed cleanup refusal.
        cleanup: Box<io::Error>,
    },
    /// The output became visible, but its staged hard link could not be reaped.
    ///
    /// The error intentionally does not claim the export failed: the named
    /// destination is already visible and the retained staging path must be
    /// reported rather than silently leaked.
    ExportVisibleCleanup {
        /// The visible, completed destination.
        destination: Box<PathBuf>,
        /// The orphaned staging link to the same immutable bytes.
        temporary: Box<PathBuf>,
        /// The failed staging cleanup.
        cleanup: Box<io::Error>,
    },
    /// Import refused and mandatory node shutdown also failed, so neither
    /// failure is discarded.
    ImportCleanup {
        /// The import refusal before lifecycle cleanup.
        import: Box<NodeSourceImportRefusal>,
        /// The failed explicit lifecycle close.
        cleanup: Box<fgit_node::NodeRefusal>,
    },
    /// Source import reached a terminal refusal and mandatory node shutdown
    /// also failed, so neither outcome is discarded.
    ImportRefusedCleanup {
        /// The authenticated terminal decision.
        code: RefusalCode,
        /// The failed explicit lifecycle close.
        cleanup: Box<fgit_node::NodeRefusal>,
    },
    /// Doctor inspection refused and the following mandatory node shutdown
    /// also failed, so neither failure is discarded.
    DoctorCleanup {
        /// The failed authenticated inspection.
        inspection: Box<fgit_node::NodeRefusal>,
        /// The failed explicit lifecycle close.
        cleanup: Box<fgit_node::NodeRefusal>,
    },
    /// Serving refused and mandatory node shutdown also failed, so neither
    /// failure is discarded.
    ServeCleanup {
        /// The session refusal before cleanup.
        serving: Box<NodeGitDaemonServeRefusal>,
        /// The failed explicit lifecycle close.
        cleanup: Box<fgit_node::NodeRefusal>,
    },
    /// Export refused and mandatory node shutdown also failed, so neither
    /// failure is discarded.
    ExportCleanup {
        /// The export failure before lifecycle cleanup.
        export: Box<Self>,
        /// The failed explicit lifecycle close.
        cleanup: Box<fgit_node::NodeRefusal>,
    },
    /// The supplied snapshot position was invalid.
    InvalidPosition(String),
    /// A snapshot query or disclosure evaluation failed.
    Snapshot(SnapshotRefusal),
    /// Snapshot query failed and node shutdown also failed.
    AtCleanup {
        /// The snapshot inspection failure.
        inspection: Box<Self>,
        /// The failed node cleanup.
        cleanup: Box<fgit_node::NodeRefusal>,
    },
    /// Recording canonical repository ownership during `init` or `import` failed.
    OwnerAssignment(String),
    /// Explicit `--repair-joint-budget` recovery on the cross-process ledger failed.
    JointBudgetRecovery(JointBudgetRefusal),
    /// Joint-budget recovery failed and mandatory node shutdown also failed.
    JointBudgetRecoveryCleanup {
        /// The failed ledger recovery refusal.
        recovery: JointBudgetRefusal,
        /// The failed explicit node shutdown.
        cleanup: Box<fgit_node::NodeRefusal>,
    },
    /// Unknown `--delta-base-mode` value (`linear` or `arborescence` expected).
    InvalidDeltaBaseMode(String),
    /// Read-only causal latency diagnosis (`fg doctor --diagnose-latency`) failed closed.
    CausalDiagnosis(String),
    /// `fg init` was pointed at an existing non-directory path (such as a file).
    InitStorageNotDirectory(Box<PathBuf>),
    /// `fg init` targeted a store already initialized with a different object format or genesis state.
    InitConflict {
        /// Existing store root path.
        storage: Box<PathBuf>,
        /// Existing repository object format if read-only inspection succeeded.
        existing_format: Option<GitHashAlgorithm>,
        /// Format requested by the conflicting `fg init` call.
        requested_format: GitHashAlgorithm,
    },
}

impl Display for CliRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => formatter.write_str(
                "usage: fg init <storage-root> <tenant-id-hex> <repository-id-hex> [sha1|sha256] [--root-layout legacy|ref-merkle-v2|authority-object-merkle-v2|authority-forge-position-merkle-v2] [--initial-branch <name>] | fg init <storage-root> <tenant-id-hex> <repository-id-hex> --creation-idempotency-key <key> [sha1|sha256] [--root-layout legacy|ref-merkle-v2|authority-object-merkle-v2|authority-forge-position-merkle-v2]; fg lfs --help; fg verify-read --help; fg verify-ref --help; fg verify-object --help; fg verify-forge-position --help; fg queue --help; fg inbox --help; fg agent context --help; fg witness --help; fg import <storage-root> <tenant-id-hex> <repository-id-hex> <principal-id-hex> <idempotency-key> <source-git-directory> [--expected-incarnation <id>]; fg doctor <storage-root> <tenant-id-hex> <repository-id-hex> [sample-object-oid-hex] [--expected-incarnation <id>] [--joint-budget] [--repair-joint-budget]; fg export <storage-root> <tenant-id-hex> <repository-id-hex> <new-pack-path> [--expected-incarnation <id>] [--pack-max-expanded-mib <non-zero>] [--pack-max-blob-mib <non-zero>] [--pack-compression default|adaptive]; fg serve <storage-root> <tenant-id-hex> <repository-id-hex> <listen-address> [--expected-incarnation <id>] [--max-sessions <non-zero> --max-in-flight <non-zero>] [--receive-principal <principal-id-hex>] [--session-timeout-secs <non-zero>] [--session-secs-per-mib <n>] [--session-max-extension-secs <n>] [--receive-max-input-mib <non-zero>] [--receive-max-expanded-mib <non-zero>] [--receive-max-blob-mib <1..1024>] [--pack-max-expanded-mib <non-zero>] [--upload-max-graph-edges <1..268435456>] [--pack-max-blob-mib <non-zero>] [--pack-compression default|adaptive] [--pack-cache-mib <0..65536>] [--received-pack-cache-mib <0..65536>] [--enable-ref-in-want] [--enable-object-info]; fg at <storage-root> <tenant-id-hex> <repository-id-hex> <position> [refs|prs|issues|orgs|teams|evidence|checks <pr-number>|reviews <pr-number>|comments <pr-number>|diff <other-position>] [--pin] [--actor <principal-id-hex>] [--expected-incarnation <id>]",
            ),
            Self::UnsupportedObjectFormat(token) => write!(
                formatter,
                "unsupported object format `{token}`: expected `sha1` or `sha256`"
            ),
            Self::UnsupportedRootLayout(token) => write!(
                formatter,
                "unsupported root layout `{token}`: expected `legacy`, `ref-merkle-v2`, `authority-object-merkle-v2`, or `authority-forge-position-merkle-v2`"
            ),
            Self::InvalidInitialBranch(name) => write!(
                formatter,
                "invalid --initial-branch `{name}`: expected a branch name such as `main`, \
                 which must form a valid refs/heads/<name>"
            ),
            Self::SampleObjectFormat { repository, sample } => write!(
                formatter,
                "doctor sample is a {} object identity but the repository's object format is {}",
                sample.as_str(),
                repository.as_str()
            ),
            Self::Tenant(_) => formatter.write_str(
                "invalid tenant-id: expected 32 lowercase hexadecimal characters; generate one with `fg setup` or pass an existing tenant ID",
            ),
            Self::Repository(_) => formatter.write_str(
                "invalid repository-id: expected 32 lowercase hexadecimal characters; generate one with `fg setup` or pass an existing repository ID",
            ),
            Self::RepositoryIncarnation(_) => formatter.write_str(
                "invalid --expected-incarnation: expected 32 lowercase hexadecimal characters; read the current incarnation with `fg doctor`",
            ),
            Self::Principal(_) => formatter.write_str(
                "invalid principal-id: expected 32 lowercase hexadecimal characters; pass a canonical principal ID",
            ),
            Self::Object(error) => {
                write!(
                    formatter,
                    "invalid object ID ({error}): expected 40 lowercase hex characters (SHA-1) or 64 lowercase hex characters (SHA-256)"
                )
            }
            Self::Node(error) => Display::fmt(error, formatter),
            Self::Import(error) => Display::fmt(error, formatter),
            Self::ImportRefused(code) => {
                write!(
                    formatter,
                    "source import reached terminal refusal: {}",
                    humanize_refusal_code(*code)
                )
            }
            Self::Listener(error) => write!(formatter, "cannot bind fg serve listener: {error}"),
            Self::Serve(error) => Display::fmt(error, formatter),
            Self::ServeServer(error) => Display::fmt(error, formatter),
            Self::ServeServerCleanup { serving, cleanup } => write!(
                formatter,
                "bounded serve failed ({serving}) and node shutdown also failed ({cleanup})"
            ),
            Self::InvalidServeLimit { field, value } => {
                write!(formatter, "invalid fg {field} `{value}`: expected a non-zero decimal integer")
            }
            Self::InvalidPackCompression(value) => write!(
                formatter,
                "invalid --pack-compression `{value}`: expected default or adaptive"
            ),
            Self::InvalidDeltaBaseMode(value) => write!(
                formatter,
                "invalid --delta-base-mode `{value}`: expected linear or arborescence"
            ),
            Self::ExportMaterialization(error) => {
                write!(
                    formatter,
                    "cannot materialize authority-selected export: {}",
                    error.display_for(fgit_node::PackEnvelopeCommand::Export)
                )?;
                if error.ended_at_deadline() {
                    // fg export runs on the command clock (x2mv.4.50), not a
                    // per-byte budget, so a large repository needs a longer
                    // one selected up front (frankengit-oyq1).
                    write!(
                        formatter,
                        "; the command clock ({} s) ran out: rerun with a longer one, \
                         fg --timeout-secs <seconds> export ...",
                        decimal_seconds(command_timeout_duration())
                    )?;
                }
                Ok(())
            }
            Self::ExportDestination => {
                formatter.write_str("export destination must name a new file")
            }
            Self::ExportDestinationExists(path) => {
                write!(formatter, "export destination `{}` already exists", path.display())
            }
            Self::ExportFile {
                operation,
                path,
                source,
            } => write!(formatter, "export {operation} on `{}` failed: {source}", path.display()),
            Self::ExportFileCleanup {
                operation,
                temporary,
                source,
                cleanup,
            } => write!(
                formatter,
                "export {operation} on `{}` failed ({source}) and temporary file cleanup also failed ({cleanup})",
                temporary.display()
            ),
            Self::ExportVisibleCleanup {
                destination,
                temporary,
                cleanup,
            } => write!(
                formatter,
                "export output became visible at `{}`, but staged hard link `{}` could not be reaped: {cleanup}",
                destination.display(),
                temporary.display(),
            ),
            Self::ImportCleanup { import, cleanup } => write!(
                formatter,
                "source import failed ({import}) and node shutdown also failed ({cleanup})"
            ),
            Self::ImportRefusedCleanup { code, cleanup } => write!(
                formatter,
                "import reached terminal refusal ({}) and node shutdown also failed ({cleanup})",
                humanize_refusal_code(*code)
            ),
            Self::DoctorCleanup {
                inspection,
                cleanup,
            } => write!(
                formatter,
                "doctor inspection failed ({inspection}) and node shutdown also failed ({cleanup})"
            ),
            Self::ServeCleanup { serving, cleanup } => write!(
                formatter,
                "serve session failed ({serving}) and node shutdown also failed ({cleanup})"
            ),
            Self::ExportCleanup { export, cleanup } => write!(
                formatter,
                "export failed ({export}) and node shutdown also failed ({cleanup})"
            ),
            Self::InvalidPosition(pos) => write!(
                formatter,
                "invalid snapshot position `{pos}`: expected `latest`, `decision:N`, `commit:<oid>`, `sequence:N`, `head:<id>`, or `capsule:<id>`"
            ),
            Self::Snapshot(error) => write!(formatter, "snapshot projection failed: {error}"),
            Self::AtCleanup {
                inspection,
                cleanup,
            } => write!(
                formatter,
                "snapshot query failed ({inspection}) and node shutdown also failed ({cleanup})"
            ),
            Self::OwnerAssignment(reason) => {
                write!(formatter, "canonical repository owner assignment failed: {reason}")
            }
            Self::JointBudgetRecovery(error) => {
                write!(formatter, "joint-budget ledger recovery refused: {error}")
            }
            Self::JointBudgetRecoveryCleanup { recovery, cleanup } => write!(
                formatter,
                "joint-budget ledger recovery failed ({recovery}) and node shutdown also failed ({cleanup})"
            ),
            Self::CausalDiagnosis(reason) => {
                write!(formatter, "causal latency diagnosis refused: {reason}")
            }
            Self::InitStorageNotDirectory(path) => write!(
                formatter,
                "storage path {} is not a directory; specify an unused directory path for 'fg init'",
                path.display()
            ),
            Self::InitConflict {
                storage,
                existing_format,
                requested_format,
            } => match existing_format {
                Some(existing) if existing != requested_format => write!(
                    formatter,
                    "store at {} is already initialized with object format '{}', which conflicts with requested format '{}'; use '{}' or choose a new storage directory",
                    storage.display(),
                    existing.as_str(),
                    requested_format.as_str(),
                    existing.as_str(),
                ),
                Some(existing) => write!(
                    formatter,
                    "store at {} is already initialized (object format '{}') with different repository state; use the existing store or choose a new storage directory",
                    storage.display(),
                    existing.as_str(),
                ),
                None => write!(
                    formatter,
                    "store at {} is already initialized with conflicting repository state (requested format '{}'); choose a new storage directory",
                    storage.display(),
                    requested_format.as_str(),
                ),
            },
        }
    }
}

impl Error for CliRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Tenant(error)
            | Self::Repository(error)
            | Self::RepositoryIncarnation(error)
            | Self::Principal(error)
            | Self::Object(error) => Some(error),
            Self::Node(error) => Some(error),
            Self::Import(error) => Some(error.as_ref()),
            Self::Listener(error) => Some(error),
            Self::Serve(error) => Some(error),
            Self::ServeServer(error) => Some(error),
            Self::ServeServerCleanup { serving, .. } => Some(serving.as_ref()),
            Self::ExportMaterialization(error) => Some(error.as_ref()),
            Self::ExportFile { source, .. } | Self::ExportFileCleanup { source, .. } => {
                Some(source.as_ref())
            }
            Self::ExportVisibleCleanup { cleanup, .. } => Some(cleanup.as_ref()),
            Self::ImportCleanup { import, .. } => Some(import.as_ref()),
            Self::ImportRefusedCleanup { cleanup, .. } => Some(cleanup.as_ref()),
            Self::DoctorCleanup { inspection, .. } => Some(inspection),
            Self::ServeCleanup { serving, .. } => Some(serving),
            Self::ExportCleanup { export, .. } => Some(export.as_ref()),
            Self::Snapshot(error) => Some(error),
            Self::AtCleanup { inspection, .. } => Some(inspection.as_ref()),
            Self::JointBudgetRecovery(error) => Some(error),
            Self::JointBudgetRecoveryCleanup { recovery, .. } => Some(recovery),
            Self::Usage
            | Self::OwnerAssignment(_)
            | Self::UnsupportedObjectFormat(_)
            | Self::UnsupportedRootLayout(_)
            | Self::InvalidInitialBranch(_)
            | Self::SampleObjectFormat { .. }
            | Self::ExportDestination
            | Self::ExportDestinationExists(_)
            | Self::ImportRefused(_)
            | Self::InvalidServeLimit { .. }
            | Self::InvalidPackCompression(_)
            | Self::InvalidDeltaBaseMode(_)
            | Self::CausalDiagnosis(_)
            | Self::InitStorageNotDirectory(_)
            | Self::InitConflict { .. }
            | Self::InvalidPosition(_) => None,
        }
    }
}

/// Compact native issue listing for one historical head. Bodies and timelines
/// stay out of the retained report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtIssue {
    /// Stable repository issue number.
    pub number: fgit_forge::IssueNumber,
    /// Aggregate version at this position.
    pub version: fgit_forge::AggregateVersion,
    /// Title at this version.
    pub title: String,
    /// Open or closed.
    pub state: fgit_forge::event::issue::IssueState,
    /// Number of comments through this version.
    pub comments: u64,
    /// Whether new comments were locked at this version.
    pub locked: bool,
}

/// Detailed result of one position-addressed forge snapshot query (`fg at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtReport {
    /// Summary view of the snapshot aggregate.
    Summary {
        /// Human-readable summary string.
        snapshot_summary: String,
        /// Formatted target position.
        target: String,
        /// Canonical authority head ID as of snapshot.
        head_id: String,
        /// Decision sequence if known.
        decision_sequence: Option<u64>,
        /// Count of visible references.
        refs_count: usize,
        /// Count of visible pull requests.
        prs_count: usize,
    },
    /// Detailed listing of references as of snapshot position.
    Refs {
        /// Formatted target position.
        position: String,
        /// List of (`ref_name`, `target_oid`).
        refs: Vec<(String, String)>,
    },
    /// Detailed listing of pull requests as of snapshot position.
    PullRequests {
        /// Formatted target position.
        position: String,
        /// List of (`pr_number`, title, `state_desc`, `target_branch`).
        pull_requests: Vec<(u64, String, String, String)>,
    },
    /// Native issues in ascending issue-number order.
    Issues {
        /// Formatted target position.
        position: String,
        /// Exact authority head shared by all pages.
        head: fgit_types::RepositoryAuthorityHeadId,
        /// Complete bounded issue listing.
        issues: Vec<AtIssue>,
    },
    /// Native workflow observations for one PR at the selected position.
    /// A check is a publisher observation, never merge authorization.
    Checks {
        /// Formatted target position.
        position: String,
        /// Requested pull-request number.
        pull_request: u64,
        /// Exact selected PR/source coordinates and all bounded observations.
        /// None means no currently disclosable native PR at that position.
        page: Option<fgit_node::PullRequestChecksPage>,
    },
    /// Historical reviewer decisions for display, never a merge grant.
    Reviews {
        /// Requested position.
        position: String,
        /// Exact selected head, even for an absent or undisclosable PR.
        head: fgit_types::RepositoryAuthorityHeadId,
        /// Requested pull-request number.
        pull_request: u64,
        /// Latest visible decision per reviewer, ordered by reviewer ID.
        page: Option<fgit_admission::merge::native::pull_request::reviews::ReviewPage>,
    },
    /// Canonical conversation and line-anchored comments for one PR at the
    /// selected position. Comments are untrusted text, never approvals.
    Comments {
        /// Formatted target position.
        position: String,
        /// Requested pull-request number.
        pull_request: u64,
        /// Exact selected conversation page at the pinned head.
        /// None means no currently disclosable native PR at that position.
        page: Option<fgit_node::PullRequestCommentsPage>,
    },
    /// Difference between two snapshot positions.
    Diff {
        /// Formatted older position.
        older: String,
        /// Formatted newer position.
        newer: String,
        /// Count of changed references.
        ref_changes_count: usize,
        /// Count of changed pull requests.
        pr_changes_count: usize,
    },
    /// Canonical organisations materialized at the selected snapshot position.
    Organisations {
        /// Formatted target position.
        position: String,
        /// Materialized canonical organisation records at the pinned head.
        organisations: Vec<fgit_forge::event::organisation::OrganisationSnapshot>,
    },
    /// Canonical teams materialized at the selected snapshot position.
    Teams {
        /// Formatted target position.
        position: String,
        /// Materialized canonical team records at the pinned head.
        teams: Vec<fgit_forge::event::team::TeamSnapshot>,
    },
    /// Canonical RCR principal and authentication evidence for the decision
    /// batch that produced the selected snapshot position.
    Evidence {
        /// Formatted target position.
        position: String,
        /// Verified per-decision principal and authentication records.
        entries: Vec<fgit_node::HeadDecisionEvidenceEntry>,
    },
}

/// The observable result of one supported `fg` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliOutcome {
    /// `fg init` created or found the durable authority head.
    Initialized(NodeInitialization),
    /// `fg import` published every source ref as an authenticated terminal
    /// source-import decision.
    Imported {
        /// Number of source ref commands represented in the admission result.
        command_count: usize,
    },
    /// `fg doctor` authenticated the current authority receipt.
    ///
    /// This first doctor slice does not claim an RCR replay proof or a storage
    /// scan. It opens an already initialized node, authenticates its current
    /// head receipt, and then shuts the node down cleanly.
    Doctor(DoctorReport),
    /// `fg doctor --joint-budget` authenticated the current authority receipt
    /// and explicitly requested O2 joint foreground/repair/checkpoint/outbox
    /// budget diagnostics in CLI output.
    DoctorWithJointBudget(DoctorReport),
    /// `fg doctor --repair-joint-budget` inspected and (only if undecodable)
    /// quarantined/rebuilt the cross-process joint-budget ledger before
    /// authenticating the current authority receipt.
    DoctorWithJointBudgetRecovery {
        /// Authenticated repository health report observed after recovery.
        report: DoctorReport,
        /// Exact recovery outcome (healthy, initialized, or quarantined+rebuilt).
        recovery: JointBudgetLedgerRecovery,
    },
    /// `fg doctor --check-coherence` evaluated finite cellular sheaf cohomology
    /// (`H^1`) across all eight subsystem covers strictly read-only.
    DoctorCoherence(Box<fgit_evidence::sheaf_coherence::CoherenceReport>),
    /// `fg doctor --diagnose-latency` evaluated counterfactual tail-latency
    /// recovery over `G_fg` via integer-only `OffPolicyEvaluator` strictly read-only.
    DoctorLatencyDiagnosis(Box<DoctorLatencyDiagnosisReport>),
    /// `fg serve` completed one bounded, fully drained git-daemon service run.
    Served {
        /// Socket address actually bound for this bounded service run.
        listen_address: SocketAddr,
        /// The exact accepted/completed/refused counts after all admitted
        /// session children drained.
        service: GitDaemonServerReceipt,
        /// Which receive path served pushes in this run, as reported to the
        /// operator (the guarded raw-Git admission since 58a6cc64).
        receive_path: &'static str,
        /// The operator explicitly opened unauthenticated network push
        /// (`--allow-unauthenticated-network-push` on a non-loopback listener).
        unauthenticated_network_push: bool,
    },
    /// An explicitly continuous Git service stopped accepting and fully drained
    /// every accepted transport after an operator stop request.
    ContinuouslyServed {
        /// Socket address actually bound for this service run.
        listen_address: SocketAddr,
        /// Exact transport counts after every accepted child drained.
        service: GitDaemonServerReceipt,
        /// Raw Git or authenticated SSH receive path used by this service.
        receive_path: &'static str,
        /// Whether the operator explicitly enabled unauthenticated network push.
        unauthenticated_network_push: bool,
    },
    /// `fg export` made a completed authority-selected Git pack visible at a
    /// previously absent local path.
    Exported {
        /// Destination that was linked only after pack materialization and a
        /// successful temporary-file sync.
        destination: PathBuf,
        /// Exact byte count of the completed pack.
        bytes: usize,
    },
    /// `fg at` projected forge aggregate state as of a specified position.
    At(AtReport),
}

/// Executes a bounded command invocation without ambient configuration.
pub fn run(arguments: &[String]) -> Result<CliOutcome, CliRefusal> {
    let (arguments, init_layout) = extract_init_root_layout(arguments)?;
    let (arguments, initial_branch) = extract_init_initial_branch(&arguments)?;
    let (arguments, agent_revocations) = extract_init_agent_revocations(&arguments)?;
    let initial_branch = initial_branch.as_ref();
    let (arguments, owner_assignment) = extract_owner_assignment(&arguments)?;
    let (arguments, receive_principal) = extract_receive_principal(&arguments)?;
    let (arguments, serve_envelope) = extract_serve_envelope(&arguments)?;
    match &arguments[..] {
        [command, storage_root, tenant, repository] if command == "init" => run_init(InitOptions {
            storage_root,
            tenant,
            repository,
            format: GitHashAlgorithm::Sha1,
            creation_idempotency_key: None,
            layout: init_layout,
            initial_branch,
            owner_assignment: owner_assignment.as_ref(),
            agent_revocations,
        }),
        [command, storage_root, tenant, repository, format] if command == "init" => {
            run_init(InitOptions {
                storage_root,
                tenant,
                repository,
                format: object_format(format)?,
                creation_idempotency_key: None,
                layout: init_layout,
                initial_branch,
                owner_assignment: owner_assignment.as_ref(),
                agent_revocations,
            })
        }
        [command, storage_root, tenant, repository, flag, key]
            if command == "init" && flag == "--creation-idempotency-key" =>
        {
            run_init(InitOptions {
                storage_root,
                tenant,
                repository,
                format: GitHashAlgorithm::Sha1,
                creation_idempotency_key: Some(key.as_bytes()),
                layout: init_layout,
                initial_branch,
                owner_assignment: owner_assignment.as_ref(),
                agent_revocations,
            })
        }
        [command, storage_root, tenant, repository, flag, key, format]
            if command == "init" && flag == "--creation-idempotency-key" =>
        {
            run_init(InitOptions {
                storage_root,
                tenant,
                repository,
                format: object_format(format)?,
                creation_idempotency_key: Some(key.as_bytes()),
                layout: init_layout,
                initial_branch,
                owner_assignment: owner_assignment.as_ref(),
                agent_revocations,
            })
        }
        [
            command,
            storage_root,
            tenant,
            repository,
            principal,
            idempotency_key,
            source,
        ] if command == "import" => {
            let principal = PrincipalId::from_hex(principal).map_err(CliRefusal::Principal)?;
            run_import(ImportOptions {
                storage_root,
                tenant,
                repository,
                principal,
                idempotency_key: idempotency_key.as_bytes(),
                source: Path::new(source),
                resolution_input: None,
                owner_assignment: owner_assignment.as_ref(),
            })
        }
        [
            command,
            storage_root,
            tenant,
            repository,
            principal,
            idempotency_key,
            source,
            flag,
            incarnation,
        ] if command == "import" && flag == "--expected-incarnation" => {
            let principal = PrincipalId::from_hex(principal).map_err(CliRefusal::Principal)?;
            run_import(ImportOptions {
                storage_root,
                tenant,
                repository,
                principal,
                idempotency_key: idempotency_key.as_bytes(),
                source: Path::new(source),
                resolution_input: Some(parse_resolution_input(
                    incarnation,
                    RepositoryResolutionInput::CapabilityToken,
                )?),
                owner_assignment: owner_assignment.as_ref(),
            })
        }
        [command, storage_root, tenant, repository, rest @ ..] if command == "doctor" => {
            let mut sample: Option<GitOid> = None;
            let mut resolution_input: Option<RepositoryResolutionInput> = None;
            let mut show_joint_budget = false;
            let mut repair_joint_budget = false;
            let mut allow_open_repair = false;
            let mut check_coherence = false;
            let mut diagnose_latency = false;
            let mut causal_mode: Option<fgit_statistics::CausalMode> = None;
            let mut evidence_ledger: Option<PathBuf> = None;
            let mut causal_outcome: Option<fgit_statistics::CausalOutcome> = None;
            let mut i = 0;
            while i < rest.len() {
                let token = rest[i].as_str();
                match token {
                    "--joint-budget" => {
                        if show_joint_budget {
                            return Err(CliRefusal::Usage);
                        }
                        show_joint_budget = true;
                        i += 1;
                    }
                    "--repair-joint-budget" => {
                        if repair_joint_budget {
                            return Err(CliRefusal::Usage);
                        }
                        repair_joint_budget = true;
                        i += 1;
                    }
                    "--allow-open-repair" => {
                        if allow_open_repair {
                            return Err(CliRefusal::Usage);
                        }
                        allow_open_repair = true;
                        i += 1;
                    }
                    "--check-coherence" => {
                        if check_coherence {
                            return Err(CliRefusal::Usage);
                        }
                        check_coherence = true;
                        i += 1;
                    }
                    "--diagnose-latency" => {
                        if diagnose_latency {
                            return Err(CliRefusal::Usage);
                        }
                        diagnose_latency = true;
                        i += 1;
                    }
                    "--causal-mode" => {
                        if causal_mode.is_some() || i + 1 >= rest.len() {
                            return Err(CliRefusal::Usage);
                        }
                        let parsed = fgit_statistics::CausalMode::parse(&rest[i + 1])
                            .ok_or(CliRefusal::Usage)?;
                        causal_mode = Some(parsed);
                        i += 2;
                    }
                    "--evidence-ledger" => {
                        if evidence_ledger.is_some() || i + 1 >= rest.len() {
                            return Err(CliRefusal::Usage);
                        }
                        evidence_ledger = Some(PathBuf::from(&rest[i + 1]));
                        i += 2;
                    }
                    "--outcome" => {
                        if causal_outcome.is_some() || i + 1 >= rest.len() {
                            return Err(CliRefusal::Usage);
                        }
                        let parsed = match rest[i + 1].as_str() {
                            "push-p99" | "push_p99" => fgit_statistics::CausalOutcome::PushP99,
                            "clone-duration" | "clone_duration" => {
                                fgit_statistics::CausalOutcome::CloneDuration
                            }
                            _ => return Err(CliRefusal::Usage),
                        };
                        causal_outcome = Some(parsed);
                        i += 2;
                    }
                    "--expected-incarnation" => {
                        if resolution_input.is_some() || i + 1 >= rest.len() {
                            return Err(CliRefusal::Usage);
                        }
                        resolution_input = Some(parse_resolution_input(
                            &rest[i + 1],
                            RepositoryResolutionInput::CacheEntry,
                        )?);
                        i += 2;
                    }
                    other if other.starts_with("--") => return Err(CliRefusal::Usage),
                    other => {
                        if sample.is_some() {
                            return Err(CliRefusal::Usage);
                        }
                        sample = Some(parse_doctor_sample(other)?);
                        i += 1;
                    }
                }
            }
            if diagnose_latency {
                if check_coherence
                    || show_joint_budget
                    || repair_joint_budget
                    || allow_open_repair
                    || sample.is_some()
                {
                    return Err(CliRefusal::Usage);
                }
                return run_doctor_diagnose_latency(
                    storage_root,
                    tenant,
                    repository,
                    resolution_input,
                    causal_mode.unwrap_or(fgit_statistics::CausalMode::Scm),
                    causal_outcome.unwrap_or(fgit_statistics::CausalOutcome::PushP99),
                    evidence_ledger.as_deref(),
                );
            }
            if causal_mode.is_some() || evidence_ledger.is_some() || causal_outcome.is_some() {
                return Err(CliRefusal::Usage);
            }
            if check_coherence {
                if show_joint_budget || repair_joint_budget || allow_open_repair || sample.is_some()
                {
                    return Err(CliRefusal::Usage);
                }
                return run_doctor_coherence(storage_root, tenant, repository, resolution_input);
            }
            run_doctor(
                storage_root,
                tenant,
                repository,
                sample,
                resolution_input,
                show_joint_budget,
                repair_joint_budget,
                allow_open_repair,
            )
        }
        [command, storage_root, tenant, repository, destination] if command == "export" => {
            run_export(
                storage_root,
                tenant,
                repository,
                PathBuf::from(destination),
                None,
                serve_envelope,
            )
        }
        [
            command,
            storage_root,
            tenant,
            repository,
            destination,
            flag,
            incarnation,
        ] if command == "export" && flag == "--expected-incarnation" => run_export(
            storage_root,
            tenant,
            repository,
            PathBuf::from(destination),
            Some(parse_resolution_input(
                incarnation,
                RepositoryResolutionInput::ObjectLocation,
            )?),
            serve_envelope,
        ),
        [command, storage_root, tenant, repository, listen_address] if command == "serve" => {
            run_serve(
                storage_root,
                tenant,
                repository,
                listen_address,
                None,
                GitDaemonServerLimits::DEFAULT,
                receive_principal,
                serve_envelope,
            )
        }
        [
            command,
            storage_root,
            tenant,
            repository,
            listen_address,
            flag,
            incarnation,
        ] if command == "serve" && flag == "--expected-incarnation" => run_serve(
            storage_root,
            tenant,
            repository,
            listen_address,
            Some(parse_resolution_input(
                incarnation,
                RepositoryResolutionInput::TransportTarget,
            )?),
            GitDaemonServerLimits::DEFAULT,
            receive_principal,
            serve_envelope,
        ),
        [
            command,
            storage_root,
            tenant,
            repository,
            listen_address,
            sessions_flag,
            sessions,
            in_flight_flag,
            in_flight,
        ] if command == "serve"
            && sessions_flag == "--max-sessions"
            && in_flight_flag == "--max-in-flight" =>
        {
            run_serve(
                storage_root,
                tenant,
                repository,
                listen_address,
                None,
                parse_server_limits(sessions, in_flight)?,
                receive_principal,
                serve_envelope,
            )
        }
        [
            command,
            storage_root,
            tenant,
            repository,
            listen_address,
            incarnation_flag,
            incarnation,
            sessions_flag,
            sessions,
            in_flight_flag,
            in_flight,
        ] if command == "serve"
            && incarnation_flag == "--expected-incarnation"
            && sessions_flag == "--max-sessions"
            && in_flight_flag == "--max-in-flight" =>
        {
            run_serve(
                storage_root,
                tenant,
                repository,
                listen_address,
                Some(parse_resolution_input(
                    incarnation,
                    RepositoryResolutionInput::TransportTarget,
                )?),
                parse_server_limits(sessions, in_flight)?,
                receive_principal,
                serve_envelope,
            )
        }
        [command, ..] if command == "at" => parse_and_run_at(&arguments),
        _ => Err(CliRefusal::Usage),
    }
}

/// Select initialization layout explicitly. Existing repositories continue to
/// resolve their authenticated configuration; this is never a migration flag.
fn extract_init_root_layout(
    arguments: &[String],
) -> Result<(Vec<String>, fgit_types::RootLayoutVersion), CliRefusal> {
    use fgit_types::RootLayoutVersion;
    if arguments.first().map(String::as_str) != Some("init") {
        return Ok((arguments.to_vec(), RootLayoutVersion::LegacyWholeBody));
    }
    let mut retained = Vec::with_capacity(arguments.len());
    let mut layout = None;
    let mut cursor = 0;
    while cursor < arguments.len() {
        if cursor >= 4 && arguments[cursor] == "--creation-idempotency-key" {
            retained.push(arguments[cursor].clone());
            retained.push(arguments.get(cursor + 1).ok_or(CliRefusal::Usage)?.clone());
            cursor += 2;
        } else if arguments[cursor] == "--root-layout" {
            if cursor < 4 || layout.is_some() {
                return Err(CliRefusal::Usage);
            }
            let token = arguments.get(cursor + 1).ok_or(CliRefusal::Usage)?;
            layout = Some(match token.as_str() {
                "legacy" => RootLayoutVersion::LegacyWholeBody,
                "ref-merkle-v2" => RootLayoutVersion::RefStateMerkleV2,
                "authority-object-merkle-v2" => {
                    RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2
                }
                "authority-forge-position-merkle-v2" => {
                    RootLayoutVersion::AuthorityBoundForgePositionMerkleV2
                }
                _ => return Err(CliRefusal::UnsupportedRootLayout(token.clone())),
            });
            cursor += 2;
        } else {
            retained.push(arguments[cursor].clone());
            cursor += 1;
        }
    }
    Ok((retained, layout.unwrap_or_default()))
}

/// `fg init ... --initial-branch <name>`, as `git init -b`: the branch the new
/// repository's unborn HEAD names. Without it genesis names `main`.
fn extract_init_initial_branch(
    arguments: &[String],
) -> Result<(Vec<String>, Option<fgit_types::RefName>), CliRefusal> {
    if arguments.first().map(String::as_str) != Some("init") {
        return Ok((arguments.to_vec(), None));
    }
    let mut retained = Vec::with_capacity(arguments.len());
    let mut branch = None;
    let mut cursor = 0;
    while cursor < arguments.len() {
        if cursor >= 4 && arguments[cursor] == "--initial-branch" {
            let name = arguments.get(cursor + 1).ok_or(CliRefusal::Usage)?;
            if branch.is_some() {
                return Err(CliRefusal::Usage);
            }
            // A short branch name only. Stricter than `git init -b`, which
            // accepts any name forming a valid ref (it nests `refs/heads/x`
            // as refs/heads/refs/heads/x): `HEAD` and a leading `-` are
            // refused as `git branch` refuses them, and `refs/...` is refused
            // rather than nested.
            if name == "HEAD" || name.starts_with("refs/") || name.starts_with('-') {
                return Err(CliRefusal::InvalidInitialBranch(name.clone()));
            }
            branch = Some(
                fgit_types::RefName::try_new(format!("refs/heads/{name}").as_bytes())
                    .map_err(|_| CliRefusal::InvalidInitialBranch(name.clone()))?,
            );
            cursor += 2;
        } else {
            retained.push(arguments[cursor].clone());
            cursor += 1;
        }
    }
    Ok((retained, branch))
}

fn extract_init_agent_revocations(arguments: &[String]) -> Result<(Vec<String>, bool), CliRefusal> {
    if arguments.first().map(String::as_str) != Some("init") {
        return Ok((arguments.to_vec(), false));
    }
    let mut retained = Vec::with_capacity(arguments.len());
    let mut enabled = false;
    for (cursor, arg) in arguments.iter().enumerate() {
        if cursor >= 4 && arg == "--with-agent-revocations" {
            if enabled {
                return Err(CliRefusal::Usage);
            }
            enabled = true;
        } else {
            retained.push(arg.clone());
        }
    }
    Ok((retained, enabled))
}

struct OwnerAssignmentOptions {
    account: fgit_forge::AccountNumber,
    actor: Option<PrincipalId>,
    idempotency_key: Option<String>,
    route: String,
    identity: Option<(PathBuf, TenantId, RepositoryId, GitHashAlgorithm)>,
}

fn extract_owner_assignment(
    arguments: &[String],
) -> Result<(Vec<String>, Option<OwnerAssignmentOptions>), CliRefusal> {
    if !matches!(
        arguments.first().map(String::as_str),
        Some("init" | "import")
    ) {
        return Ok((arguments.to_vec(), None));
    }
    let mut retained = Vec::with_capacity(arguments.len());
    let mut account: Option<fgit_forge::AccountNumber> = None;
    let mut actor: Option<PrincipalId> = None;
    let mut idempotency_key: Option<String> = None;
    let mut route: Option<String> = None;
    let mut id_root: Option<PathBuf> = None;
    let mut id_tenant: Option<TenantId> = None;
    let mut id_repo: Option<RepositoryId> = None;
    let mut id_format: Option<GitHashAlgorithm> = None;
    let mut cursor = 0;
    while cursor < arguments.len() {
        let arg = arguments[cursor].as_str();
        if cursor >= 4
            && matches!(
                arg,
                "--owner-account"
                    | "--owner-actor"
                    | "--owner-idempotency-key"
                    | "--owner-route"
                    | "--identity-storage-root"
                    | "--identity-tenant"
                    | "--identity-repository"
                    | "--identity-object-format"
            )
        {
            let value = arguments.get(cursor + 1).ok_or(CliRefusal::Usage)?;
            match arg {
                "--owner-account" => {
                    if account.is_some() {
                        return Err(CliRefusal::Usage);
                    }
                    let n = value
                        .parse::<u64>()
                        .ok()
                        .and_then(fgit_forge::AccountNumber::try_new)
                        .ok_or_else(|| {
                            CliRefusal::OwnerAssignment(format!(
                                "invalid --owner-account '{}': expected a positive decimal account number",
                                safe_cli_token(value)
                            ))
                        })?;
                    account = Some(n);
                }
                "--owner-actor" => {
                    if actor.is_some() {
                        return Err(CliRefusal::Usage);
                    }
                    actor = Some(PrincipalId::from_hex(value).map_err(CliRefusal::Principal)?);
                }
                "--owner-idempotency-key" => {
                    if idempotency_key.is_some() {
                        return Err(CliRefusal::Usage);
                    }
                    idempotency_key = Some(value.clone());
                }
                "--owner-route" => {
                    if route.is_some() {
                        return Err(CliRefusal::Usage);
                    }
                    route = Some(value.clone());
                }
                "--identity-storage-root" => {
                    if id_root.is_some() {
                        return Err(CliRefusal::Usage);
                    }
                    id_root = Some(PathBuf::from(value));
                }
                "--identity-tenant" => {
                    if id_tenant.is_some() {
                        return Err(CliRefusal::Usage);
                    }
                    id_tenant = Some(TenantId::from_hex(value).map_err(CliRefusal::Tenant)?);
                }
                "--identity-repository" => {
                    if id_repo.is_some() {
                        return Err(CliRefusal::Usage);
                    }
                    id_repo = Some(RepositoryId::from_hex(value).map_err(CliRefusal::Repository)?);
                }
                "--identity-object-format" => {
                    if id_format.is_some() {
                        return Err(CliRefusal::Usage);
                    }
                    id_format = Some(object_format(value)?);
                }
                _ => unreachable!(),
            }
            cursor += 2;
        } else {
            retained.push(arguments[cursor].clone());
            cursor += 1;
        }
    }
    let identity = match (id_root, id_tenant, id_repo) {
        (Some(r), Some(t), Some(repo)) => {
            Some((r, t, repo, id_format.unwrap_or(GitHashAlgorithm::Sha1)))
        }
        (None, None, None) if id_format.is_none() => None,
        _ => {
            return Err(CliRefusal::OwnerAssignment(
                "--identity-storage-root, --identity-tenant and --identity-repository must be supplied together"
                    .into(),
            ));
        }
    };
    let Some(account) = account else {
        if actor.is_some() || idempotency_key.is_some() || route.is_some() || identity.is_some() {
            return Err(CliRefusal::OwnerAssignment(
                "--owner-actor, --owner-idempotency-key, --owner-route and --identity-* require --owner-account"
                    .into(),
            ));
        }
        return Ok((retained, None));
    };
    Ok((
        retained,
        Some(OwnerAssignmentOptions {
            account,
            actor,
            idempotency_key,
            route: route.unwrap_or_default(),
            identity,
        }),
    ))
}

fn record_repository_owner(
    default_storage_root: &str,
    default_tenant: TenantId,
    target_repository: RepositoryId,
    default_format: GitHashAlgorithm,
    default_actor: Option<PrincipalId>,
    default_idempotency_key: Option<&[u8]>,
    owner: &OwnerAssignmentOptions,
) -> Result<(), CliRefusal> {
    let actor = owner.actor.or(default_actor).ok_or_else(|| {
        CliRefusal::OwnerAssignment("--owner-actor is required with --owner-account on init".into())
    })?;
    let idem_bytes: Vec<u8> = match (&owner.idempotency_key, default_idempotency_key) {
        (Some(explicit), _) => explicit.as_bytes().to_vec(),
        (None, Some(default_key)) => {
            let mut key = default_key.to_vec();
            key.extend_from_slice(b"-owner");
            key
        }
        (None, None) => {
            return Err(CliRefusal::OwnerAssignment(
                "--owner-idempotency-key is required with --owner-account on init".into(),
            ));
        }
    };
    let idem = fgit_authority::IdempotencyKey::new(idem_bytes)
        .map_err(|_| CliRefusal::OwnerAssignment("invalid --owner-idempotency-key".into()))?;
    let session = fgit_node::LoopbackReceiveSession::authenticated(actor, idem);
    let config = match &owner.identity {
        Some((root, tenant, repo, fmt)) => {
            NodeConfig::new(root.clone(), *tenant, *repo).with_object_format(*fmt)
        }
        None => NodeConfig::new(
            PathBuf::from(default_storage_root),
            default_tenant,
            target_repository,
        )
        .with_object_format(default_format),
    };
    let mut node =
        OneNode::open_existing(config).map_err(|e| CliRefusal::OwnerAssignment(e.to_string()))?;
    node.bring_into_service_at_current_head()
        .map_err(|e| CliRefusal::OwnerAssignment(e.to_string()))?;
    let request = command_request_context(&node);
    let res = node.runtime().block_on(node.assign_repository_owner_in(
        &request,
        &session,
        target_repository,
        owner.account,
        owner.route.clone(),
        fgit_admission::AdmissionLimits::default(),
    ));
    drop(request);
    let cleanup = node.shutdown();
    match (res, cleanup) {
        (Ok((_, terminal)), Ok(())) => match terminal.outcome {
            DecisionOutcome::Committed { .. } => Ok(()),
            DecisionOutcome::Refused { code, .. } => Err(CliRefusal::OwnerAssignment(format!(
                "owner assignment refused: {}",
                humanize_refusal_code(code)
            ))),
        },
        (Err(refusal), _) => Err(CliRefusal::OwnerAssignment(refusal.to_string())),
        (Ok(_), Err(err)) => Err(CliRefusal::OwnerAssignment(err.to_string())),
    }
}

struct InitOptions<'a> {
    storage_root: &'a str,
    tenant: &'a str,
    repository: &'a str,
    format: GitHashAlgorithm,
    creation_idempotency_key: Option<&'a [u8]>,
    layout: fgit_types::RootLayoutVersion,
    initial_branch: Option<&'a fgit_types::RefName>,
    owner_assignment: Option<&'a OwnerAssignmentOptions>,
    agent_revocations: bool,
}

/// Creates one repository in the explicitly selected object format and layout.
fn run_init(options: InitOptions<'_>) -> Result<CliOutcome, CliRefusal> {
    let InitOptions {
        storage_root,
        tenant,
        repository,
        format,
        creation_idempotency_key,
        layout,
        initial_branch,
        owner_assignment,
        agent_revocations,
    } = options;
    let tenant_id = TenantId::from_hex(tenant).map_err(CliRefusal::Tenant)?;
    let repository_id = RepositoryId::from_hex(repository).map_err(CliRefusal::Repository)?;
    if let Ok(meta) = fs::symlink_metadata(storage_root)
        && !meta.is_dir()
    {
        return Err(CliRefusal::InitStorageNotDirectory(Box::new(
            PathBuf::from(storage_root),
        )));
    }
    let configuration =
        node_config(storage_root, tenant, repository, Some(format), None)?.with_root_layout(layout);
    let configuration = match initial_branch {
        Some(branch) => configuration.with_initial_branch(branch.clone()),
        None => configuration,
    };
    let configuration = match creation_idempotency_key {
        Some(key) => configuration.with_creation_idempotency_key(key.to_vec()),
        None => configuration,
    };
    let init_result = if agent_revocations {
        OneNode::init_with_agent_revocations(configuration)
    } else {
        OneNode::init(configuration)
    };
    let (node, initialization) = match init_result {
        Ok(pair) => pair,
        Err(fgit_node::NodeRefusal::HeadInitializationConflict) => {
            let existing_format = OneNode::open_existing_read_only(NodeConfig::new(
                PathBuf::from(storage_root),
                tenant_id,
                repository_id,
            ))
            .ok()
            .map(|existing| {
                let fmt = existing.object_format();
                let _ = existing.shutdown();
                fmt
            });
            return Err(CliRefusal::InitConflict {
                storage: Box::new(PathBuf::from(storage_root)),
                existing_format,
                requested_format: format,
            });
        }
        Err(other) => return Err(CliRefusal::Node(other)),
    };
    node.shutdown().map_err(CliRefusal::Node)?;
    if let Some(owner) = owner_assignment {
        record_repository_owner(
            storage_root,
            tenant_id,
            repository_id,
            format,
            None,
            None,
            owner,
        )?;
    }
    Ok(CliOutcome::Initialized(initialization))
}

/// Serves one explicitly bounded multi-session git-daemon run.
///
/// The repository's object format is selected from its authenticated canonical
/// configuration, not supplied by this open-path command. The operator-facing
/// receive envelope (session time scaling and pack size ceilings) is applied
/// from the parsed flags; omitted flags keep the documented defaults.
fn run_serve(
    storage_root: &str,
    tenant: &str,
    repository: &str,
    listen_address: &str,
    resolution_input: Option<RepositoryResolutionInput>,
    server_limits: GitDaemonServerLimits,
    receive_principal: Option<PrincipalId>,
    envelope: ServeEnvelope,
) -> Result<CliOutcome, CliRefusal> {
    let mut configuration = node_config(storage_root, tenant, repository, None, resolution_input)?;
    if let Some(principal) = receive_principal {
        configuration = configuration.with_git_daemon_receive_principal(principal);
    }
    // A malformed envelope is a typed refusal, not a partially opened
    // listener: validate before any side effect.
    configuration = envelope.apply(configuration)?;
    {
        {
            let listener = TcpListener::bind(listen_address).map_err(CliRefusal::Listener)?;
            let listen_address = listener.local_addr().map_err(CliRefusal::Listener)?;
            let mut node = OneNode::open_existing(configuration).map_err(CliRefusal::Node)?;
            let _ = node.bring_into_service_at_current_head();
            let serving =
                node.serve_git_daemon_bounded(&listener, server_limits, Default::default());
            let cleanup = node.shutdown();
            match (serving, cleanup) {
                (Ok(service), Ok(())) => Ok(CliOutcome::Served {
                    listen_address,
                    service,
                    receive_path: "git-daemon",
                    unauthenticated_network_push: false,
                }),
                (Err(serving), Ok(())) => Err(CliRefusal::ServeServer(serving)),
                (Ok(_), Err(cleanup)) => Err(CliRefusal::Node(cleanup)),
                (Err(serving), Err(cleanup)) => Err(CliRefusal::ServeServerCleanup {
                    serving: Box::new(serving),
                    cleanup: Box::new(cleanup),
                }),
            }
        }
    }
}

fn parse_server_limits(
    sessions: &str,
    in_flight: &str,
) -> Result<GitDaemonServerLimits, CliRefusal> {
    let sessions = sessions
        .parse::<usize>()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(|| CliRefusal::InvalidServeLimit {
            field: "--max-sessions",
            value: sessions.to_owned(),
        })?;
    let in_flight = in_flight
        .parse::<usize>()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(|| CliRefusal::InvalidServeLimit {
            field: "--max-in-flight",
            value: in_flight.to_owned(),
        })?;
    GitDaemonServerLimits::try_new(sessions, in_flight).map_err(|refusal| match refusal {
        fgit_node::GitDaemonServerLimitRefusal::ZeroSessionLimit => CliRefusal::InvalidServeLimit {
            field: "--max-sessions",
            value: sessions.to_string(),
        },
        fgit_node::GitDaemonServerLimitRefusal::ZeroInFlightLimit => {
            CliRefusal::InvalidServeLimit {
                field: "--max-in-flight",
                value: in_flight.to_string(),
            }
        }
    })
}

/// The operator-selected git-daemon receive envelope parsed from `fg serve`
/// flags (frankengit-asb8).
///
/// Every field is optional; an omitted component keeps the node's documented
/// default. The envelope is deployment policy, never persisted canonical
/// state: it decides which pushes this serve run admits, not what the
/// repository contains.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ServeEnvelope {
    /// Base absolute session budget in seconds (`--session-timeout-secs`).
    session_timeout_secs: Option<u64>,
    /// Work scaling rate in seconds per admitted MiB (`--session-secs-per-mib`).
    session_secs_per_mib: Option<u64>,
    /// Hard ceiling on the earned extension (`--session-max-extension-secs`).
    session_max_extension_secs: Option<u64>,
    /// Pushed-pack input byte ceiling in MiB (`--receive-max-input-mib`).
    receive_max_input_mib: Option<u64>,
    /// Unique expanded content ceiling in MiB (`--receive-max-expanded-mib`).
    receive_max_expanded_mib: Option<u64>,
    /// Selected-pack write ceiling in MiB (`--pack-max-expanded-mib`),
    /// accepted by `serve` and `export` (frankengit-e6jj).
    pack_max_expanded_mib: Option<u64>,
    /// Explicit selected-blob serving/export cap, independent of receive and
    /// aggregate pack limits. Values above 32 MiB select streaming profiles.
    pack_max_blob_bytes: Option<usize>,
    /// Explicit encoder choice; absence preserves the node's configuration.
    adaptive_pack_compression: Option<bool>,
    /// Explicit delta-base topology selector (`linear` or `arborescence`).
    delta_base_mode: Option<fgit_pack::DeltaBaseMode>,
    /// Shared, process-local pack computation cache; zero disables retention.
    pack_cache_bytes: Option<usize>,
    /// Shared received-pack representations, independent of computation cache.
    received_pack_cache_bytes: Option<usize>,
    /// Optional protocol-v2 extensions; each requires its own operator opt-in.
    enable_ref_in_want: bool,
    enable_object_info: bool,
}

impl ServeEnvelope {
    /// Applies the parsed envelope to one node configuration.
    fn apply(self, mut configuration: NodeConfig) -> Result<NodeConfig, CliRefusal> {
        if let Some(secs) = self.session_timeout_secs {
            let timeout =
                GitDaemonSessionTimeout::try_new(Duration::from_secs(secs)).map_err(|_| {
                    CliRefusal::InvalidServeLimit {
                        field: "--session-timeout-secs",
                        value: secs.to_string(),
                    }
                })?;
            configuration = configuration.with_git_daemon_session_timeout(timeout);
        }
        if self.session_secs_per_mib.is_some() || self.session_max_extension_secs.is_some() {
            let secs_per_mib = self.session_secs_per_mib.unwrap_or(1);
            // A zero rate is the deliberate flat envelope; it must then carry
            // no extension ceiling (the node's typed refusal covers the
            // contradictory combination).
            let extension_secs = self
                .session_max_extension_secs
                .unwrap_or(if secs_per_mib == 0 {
                    0
                } else {
                    GitDaemonSessionWorkScaling::DEFAULT
                        .max_extension()
                        .as_secs()
                });
            let scaling = GitDaemonSessionWorkScaling::try_new(
                Duration::from_secs(secs_per_mib) / 1_048_576,
                Duration::from_secs(extension_secs),
            )
            .map_err(|_| CliRefusal::InvalidServeLimit {
                field: "--session-secs-per-mib",
                value: format!(
                    "{} with --session-max-extension-secs {extension_secs}",
                    self.session_secs_per_mib.unwrap_or(1)
                ),
            })?;
            configuration = configuration.with_git_daemon_session_work_scaling(scaling);
        }
        if self.receive_max_input_mib.is_some() || self.receive_max_expanded_mib.is_some() {
            let input_bytes = self
                .receive_max_input_mib
                .map(|mib| serve_mib_to_bytes(mib, "--receive-max-input-mib"))
                .transpose()?;
            let expanded_bytes = self
                .receive_max_expanded_mib
                .map(|mib| serve_mib_to_bytes(mib, "--receive-max-expanded-mib"))
                .transpose()?;
            configuration =
                configuration.with_git_daemon_receive_byte_envelope(input_bytes, expanded_bytes);
        }
        if let Some(bytes) = self.pack_cache_bytes {
            configuration = configuration.with_pack_cache_bytes(bytes);
        }
        if let Some(bytes) = self.received_pack_cache_bytes {
            configuration = configuration.with_received_pack_cache_bytes(bytes);
        }
        configuration = configuration
            .with_upload_pack_ref_in_want(self.enable_ref_in_want)
            .with_upload_pack_object_info(self.enable_object_info);
        self.apply_pack_envelope(configuration)
    }

    /// Applies selected-pack limits and compression. `export` shares these
    /// options with `serve`; the receive/session envelopes are serve-only.
    fn apply_pack_envelope(self, mut configuration: NodeConfig) -> Result<NodeConfig, CliRefusal> {
        if let Some(mib) = self.pack_max_expanded_mib {
            let bytes = serve_mib_to_bytes(mib, "--pack-max-expanded-mib")?;
            configuration = configuration.with_selected_pack_byte_envelope(bytes);
        }
        if let Some(bytes) = self.pack_max_blob_bytes {
            configuration = configuration.with_selected_pack_blob_limit(bytes);
        }
        if let Some(enabled) = self.adaptive_pack_compression {
            configuration = configuration.with_adaptive_pack_compression(enabled);
        }
        if let Some(mode) = self.delta_base_mode {
            configuration = configuration.with_delta_base_mode(mode);
        }
        Ok(configuration)
    }
}

/// Converts a MiB flag value to bytes with overflow and width checks.
fn serve_mib_to_bytes(mib: u64, field: &'static str) -> Result<usize, CliRefusal> {
    mib.checked_mul(1_048_576)
        .and_then(|bytes| usize::try_from(bytes).ok())
        .filter(|bytes| *bytes != 0)
        .ok_or_else(|| CliRefusal::InvalidServeLimit {
            field,
            value: mib.to_string(),
        })
}

/// Parses the explicit pack compressor shared by export and every transport.
///
/// Only `default` and `adaptive` are accepted. Compression selection changes
/// no object, receive, byte, or work limit.
pub fn parse_pack_compression(value: &str) -> Result<bool, CliRefusal> {
    match value {
        "default" => Ok(false),
        "adaptive" => Ok(true),
        _ => Err(CliRefusal::InvalidPackCompression(value.to_owned())),
    }
}

/// Parses `--delta-base-mode` shared by `fg export`, `fg serve`, `fg serve-http`,
/// and `fg serve-ssh` (`frankengit-szl7`).
///
/// Only `linear` (rollback/default) and `arborescence` (depth-bounded `<= 50`
/// Chu-Liu/Edmonds optimal delta-base selection) are accepted; all other values
/// fail closed.
pub fn parse_delta_base_mode(value: &str) -> Result<fgit_pack::DeltaBaseMode, CliRefusal> {
    fgit_pack::DeltaBaseMode::parse(value)
        .map_err(|_| CliRefusal::InvalidDeltaBaseMode(value.to_owned()))
}

/// Parses the selected-blob serving/export flag shared by every transport.
///
/// Values are nonzero decimal MiB, checked against the platform byte width and
/// the streaming codec's finite eight-work-units-per-byte envelope. This cap
/// does not widen receive, eager-import, or buffered metadata limits.
pub fn parse_pack_blob_mib(value: &str) -> Result<usize, CliRefusal> {
    let refusal = || CliRefusal::InvalidServeLimit {
        field: "--pack-max-blob-mib",
        value: value.to_owned(),
    };
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refusal());
    }
    value
        .parse::<u64>()
        .ok()
        .and_then(|mib| mib.checked_mul(1_048_576))
        .filter(|bytes| *bytes != 0 && bytes.checked_mul(8).is_some())
        .and_then(|bytes| usize::try_from(bytes).ok())
        .ok_or_else(refusal)
}

/// Parses the pack computation cache flag shared by all serving transports.
///
/// A decimal value from 0 through 65536 MiB is accepted when its byte count
/// fits the target platform. Zero disables retention. This limit configures
/// disposable memory only; it does not widen any request or publication bound.
pub fn parse_pack_cache_mib(value: &str) -> Result<usize, CliRefusal> {
    parse_memory_cache_mib(value, "--pack-cache-mib")
}

/// Parses the independent received-pack cache flag for every serving transport.
///
/// Canonical decimal MiB from 0 through 65536 must fit the target platform.
/// Zero disables received-pack capture and reuse. This changes no receive,
/// upload, or publication envelope and leaves computation memoization alone.
pub fn parse_received_pack_cache_mib(value: &str) -> Result<usize, CliRefusal> {
    if value.len() > 1 && value.starts_with('0') {
        return Err(CliRefusal::InvalidServeLimit {
            field: "--received-pack-cache-mib",
            value: value.to_owned(),
        });
    }
    parse_memory_cache_mib(value, "--received-pack-cache-mib")
}

fn parse_memory_cache_mib(value: &str, field: &'static str) -> Result<usize, CliRefusal> {
    let refusal = || CliRefusal::InvalidServeLimit {
        field,
        value: value.to_owned(),
    };
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refusal());
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|mib| *mib <= 65_536)
        .and_then(|mib| mib.checked_mul(1_048_576))
        .and_then(|bytes| usize::try_from(bytes).ok())
        .ok_or_else(refusal)
}

/// Extracts the envelope flags, which are optional and position-free but
/// scoped: the receive/session flags are meaningful only for `serve`, and
/// selected-pack size and compression flags for `serve` and `export`; anywhere else they
/// stay in place and fall through to the usage refusal, so no other command
/// silently accepts them.
fn extract_serve_envelope(
    arguments: &[String],
) -> Result<(Vec<String>, ServeEnvelope), CliRefusal> {
    let is_serve = arguments.first().is_some_and(|command| command == "serve");
    let is_export = arguments.first().is_some_and(|command| command == "export");
    let mut retained = Vec::with_capacity(arguments.len());
    let mut envelope = ServeEnvelope::default();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if is_serve {
            let feature = match argument.as_str() {
                "--enable-ref-in-want" => Some(&mut envelope.enable_ref_in_want),
                "--enable-object-info" => Some(&mut envelope.enable_object_info),
                _ => None,
            };
            if let Some(enabled) = feature {
                if *enabled {
                    return Err(CliRefusal::Usage);
                }
                *enabled = true;
                index += 1;
                continue;
            }
        }
        if (is_serve || is_export) && argument == "--pack-compression" {
            if envelope.adaptive_pack_compression.is_some() {
                return Err(CliRefusal::Usage);
            }
            let value = arguments.get(index + 1).ok_or(CliRefusal::Usage)?;
            envelope.adaptive_pack_compression = Some(parse_pack_compression(value)?);
            index += 2;
            continue;
        }
        if (is_serve || is_export) && argument == "--delta-base-mode" {
            if envelope.delta_base_mode.is_some() {
                return Err(CliRefusal::Usage);
            }
            let value = arguments.get(index + 1).ok_or(CliRefusal::Usage)?;
            envelope.delta_base_mode = Some(parse_delta_base_mode(value)?);
            index += 2;
            continue;
        }
        if (is_serve || is_export) && argument == "--pack-max-blob-mib" {
            if envelope.pack_max_blob_bytes.is_some() {
                return Err(CliRefusal::Usage);
            }
            let value = arguments.get(index + 1).ok_or(CliRefusal::Usage)?;
            envelope.pack_max_blob_bytes = Some(parse_pack_blob_mib(value)?);
            index += 2;
            continue;
        }
        if is_serve && argument == "--pack-cache-mib" {
            if envelope.pack_cache_bytes.is_some() {
                return Err(CliRefusal::Usage);
            }
            let value = arguments.get(index + 1).ok_or(CliRefusal::Usage)?;
            envelope.pack_cache_bytes = Some(parse_pack_cache_mib(value)?);
            index += 2;
            continue;
        }
        if is_serve && argument == "--received-pack-cache-mib" {
            if envelope.received_pack_cache_bytes.is_some() {
                return Err(CliRefusal::Usage);
            }
            let value = arguments.get(index + 1).ok_or(CliRefusal::Usage)?;
            envelope.received_pack_cache_bytes = Some(parse_received_pack_cache_mib(value)?);
            index += 2;
            continue;
        }
        let field = if is_serve && argument == "--session-timeout-secs" {
            Some(&mut envelope.session_timeout_secs)
        } else if is_serve && argument == "--session-secs-per-mib" {
            Some(&mut envelope.session_secs_per_mib)
        } else if is_serve && argument == "--session-max-extension-secs" {
            Some(&mut envelope.session_max_extension_secs)
        } else if is_serve && argument == "--receive-max-input-mib" {
            Some(&mut envelope.receive_max_input_mib)
        } else if is_serve && argument == "--receive-max-expanded-mib" {
            Some(&mut envelope.receive_max_expanded_mib)
        } else if (is_serve || is_export) && argument == "--pack-max-expanded-mib" {
            Some(&mut envelope.pack_max_expanded_mib)
        } else {
            None
        };
        let Some(slot) = field else {
            retained.push(argument.clone());
            index += 1;
            continue;
        };
        if slot.is_some() {
            return Err(CliRefusal::Usage);
        }
        let Some(value) = arguments.get(index + 1) else {
            return Err(CliRefusal::Usage);
        };
        *slot = Some(
            value
                .parse::<u64>()
                .ok()
                .filter(|parsed| {
                    *parsed != 0
                        || argument == "--session-secs-per-mib"
                        || argument == "--session-max-extension-secs"
                })
                .ok_or_else(|| CliRefusal::InvalidServeLimit {
                    // Borrow a stable name for the refusal: the matched flag
                    // string is already a 'static literal.
                    field: match argument.as_str() {
                        "--session-timeout-secs" => "--session-timeout-secs",
                        "--session-secs-per-mib" => "--session-secs-per-mib",
                        "--session-max-extension-secs" => "--session-max-extension-secs",
                        "--receive-max-input-mib" => "--receive-max-input-mib",
                        "--receive-max-expanded-mib" => "--receive-max-expanded-mib",
                        _ => "--pack-max-expanded-mib",
                    },
                    value: value.clone(),
                })?,
        );
        index += 2;
    }
    Ok((retained, envelope))
}

struct ImportOptions<'a> {
    storage_root: &'a str,
    tenant: &'a str,
    repository: &'a str,
    principal: PrincipalId,
    idempotency_key: &'a [u8],
    source: &'a Path,
    resolution_input: Option<RepositoryResolutionInput>,
    owner_assignment: Option<&'a OwnerAssignmentOptions>,
}

fn run_import(options: ImportOptions<'_>) -> Result<CliOutcome, CliRefusal> {
    let ImportOptions {
        storage_root,
        tenant,
        repository,
        principal,
        idempotency_key,
        source,
        resolution_input,
        owner_assignment,
    } = options;
    let tenant_id = TenantId::from_hex(tenant).map_err(CliRefusal::Tenant)?;
    let repository_id = RepositoryId::from_hex(repository).map_err(CliRefusal::Repository)?;
    let cfg = node_config(storage_root, tenant, repository, None, resolution_input)?;
    let mut node = OneNode::open_existing(cfg).map_err(CliRefusal::Node)?;
    // BRING THIS CELL INTO SERVICE, EXPLICITLY. `frankengit-fg036b`,
    // `GoldLotus`'s option (A) ruling: the cell lifecycle is operator-driven, so
    // `open_existing` leaves the cell in `CellState::Bootstrapping` and the
    // source import below refuses to publish from there. Nothing transitions a
    // node silently at construction — a node that came up is not a node someone
    // put into service, and deleting that distinction inside `init` would
    // delete it for every consumer at once.
    //
    // `CellTransitionCause::ServiceBringUp` rather than `Operator`, because
    // that is what happened: no control-plane instruction arrived, this process
    // was started to import and decided about itself. Recording `Operator`
    // would put an instruction in the audit that nobody gave.
    //
    // Refusals travel as `CliRefusal::Import`, which already carries a
    // source-import refusal, so a cell that cannot be brought into service
    // reports through the same channel as a source that cannot be imported.
    if let Err(refusal) = node.bring_into_service_at_current_head() {
        let cleanup = node.shutdown();
        return Err(match (refusal, cleanup) {
            (fgit_node::BringIntoServiceRefusal::Cell(cell), Ok(())) => {
                CliRefusal::Import(Box::new(NodeSourceImportRefusal::CellState(cell)))
            }
            (fgit_node::BringIntoServiceRefusal::Cell(cell), Err(cleanup)) => {
                CliRefusal::ImportCleanup {
                    import: Box::new(NodeSourceImportRefusal::CellState(cell)),
                    cleanup: Box::new(cleanup),
                }
            }
            (fgit_node::BringIntoServiceRefusal::Node(node_err), _) => CliRefusal::Node(node_err),
        });
    }
    let node_format = node.object_format();
    let node = node;
    let request = node.import_request_context(None);
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &request,
            source,
            principal,
            idempotency_key,
        ));
    let cleanup = node.shutdown();
    match (imported, cleanup) {
        (Ok(admission), Ok(())) => {
            if let Some(code) = admission.commands.iter().find_map(|command| {
                let DecisionOutcome::Refused { code, .. } = command.terminal.outcome else {
                    return None;
                };
                Some(code)
            }) {
                Err(CliRefusal::ImportRefused(code))
            } else {
                if let Some(owner) = owner_assignment {
                    record_repository_owner(
                        storage_root,
                        tenant_id,
                        repository_id,
                        node_format,
                        Some(principal),
                        Some(idempotency_key),
                        owner,
                    )?;
                }
                Ok(CliOutcome::Imported {
                    command_count: admission.commands.len(),
                })
            }
        }
        (Err(import), Ok(())) => Err(CliRefusal::Import(Box::new(import))),
        (Ok(admission), Err(cleanup)) => {
            if let Some(code) = admission.commands.iter().find_map(|command| {
                let DecisionOutcome::Refused { code, .. } = command.terminal.outcome else {
                    return None;
                };
                Some(code)
            }) {
                Err(CliRefusal::ImportRefusedCleanup {
                    code,
                    cleanup: Box::new(cleanup),
                })
            } else {
                Err(CliRefusal::Node(cleanup))
            }
        }
        (Err(import), Err(cleanup)) => Err(CliRefusal::ImportCleanup {
            import: Box::new(import),
            cleanup: Box::new(cleanup),
        }),
    }
}

fn run_export(
    storage_root: &str,
    tenant: &str,
    repository: &str,
    destination: PathBuf,
    resolution_input: Option<RepositoryResolutionInput>,
    envelope: ServeEnvelope,
) -> Result<CliOutcome, CliRefusal> {
    let node = OneNode::open_existing(envelope.apply_pack_envelope(node_config(
        storage_root,
        tenant,
        repository,
        None,
        resolution_input,
    )?)?)
    .map_err(CliRefusal::Node)?;
    // The command time policy bounds the export's materialization, not the
    // Database class's flat 15 s (frankengit-root-doctrine-x2mv.4.53).
    let request = command_request_context(&node);
    let exported = node
        .runtime()
        .block_on(node.authority_selected_pack_payload_in(&request))
        .map_err(|error| CliRefusal::ExportMaterialization(Box::new(error)))
        .and_then(|payload| {
            let bytes = payload
                .into_bytes()
                .map_err(|error| CliRefusal::ExportMaterialization(Box::new(error)))?;
            write_new_export(&destination, &bytes)?;
            Ok(CliOutcome::Exported {
                destination,
                bytes: bytes.len(),
            })
        });
    let cleanup = node.shutdown();
    match (exported, cleanup) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Err(export), Ok(())) => Err(export),
        (Ok(_), Err(cleanup)) => Err(CliRefusal::Node(cleanup)),
        (Err(export), Err(cleanup)) => Err(CliRefusal::ExportCleanup {
            export: Box::new(export),
            cleanup: Box::new(cleanup),
        }),
    }
}

/// Writes completed export bytes through a same-directory staging file and publishes
/// it only by linking to a previously absent destination.
///
/// `hard_link` is deliberately used rather than `rename`: it fails if another
/// writer made the destination visible first, so this command cannot silently
/// replace an operator's prior export.  Both paths share a directory, making
/// the publication one filesystem operation over the synced completed bytes.
pub fn write_new_export(destination: &Path, bytes: &[u8]) -> Result<(), CliRefusal> {
    write_new_export_while(destination, bytes, &|| true)
}

/// Publish already verified bytes with cancellation checkpoints while staging
/// and immediately before the create-only link. A stopped operation removes
/// only its private temporary file and never publishes a partial destination.
pub fn write_new_export_while(
    destination: &Path,
    bytes: &[u8],
    live: &dyn Fn() -> bool,
) -> Result<(), CliRefusal> {
    let cancelled = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "export deadline expired before publication",
        )
    };
    if !live() {
        return Err(CliRefusal::ExportFile {
            operation: "check export deadline",
            path: Box::new(destination.to_path_buf()),
            source: Box::new(cancelled()),
        });
    }
    let (temporary, mut staged) = create_export_staging_file(destination)?;
    for chunk in bytes.chunks(64 * 1024) {
        if !live() {
            drop(staged);
            return abort_staged_export("check export deadline", temporary, cancelled());
        }
        if let Err(source) = staged.write_all(chunk) {
            drop(staged);
            return abort_staged_export("write staged export", temporary, source);
        }
    }
    if let Err(source) = staged.sync_all() {
        drop(staged);
        return abort_staged_export("sync staged export", temporary, source);
    }
    drop(staged);
    if !live() {
        return abort_staged_export("check export deadline", temporary, cancelled());
    }

    if let Err(source) = fs::hard_link(&temporary, destination) {
        if source.kind() == io::ErrorKind::AlreadyExists {
            // Another writer published this exact destination first, and a
            // new export never replaces one. Reap the staged bytes and name
            // the collision with its purpose-built typed refusal rather
            // than the generic staging-operation error.
            return match fs::remove_file(&temporary) {
                Ok(()) => Err(CliRefusal::ExportDestinationExists(Box::new(
                    destination.to_path_buf(),
                ))),
                Err(cleanup) => Err(CliRefusal::ExportFileCleanup {
                    operation: "publish staged export",
                    temporary: Box::new(temporary),
                    source: Box::new(source),
                    cleanup: Box::new(cleanup),
                }),
            };
        }
        return abort_staged_export("publish staged export", temporary, source);
    }
    if let Err(cleanup) = fs::remove_file(&temporary) {
        return Err(CliRefusal::ExportVisibleCleanup {
            destination: Box::new(destination.to_path_buf()),
            temporary: Box::new(temporary),
            cleanup: Box::new(cleanup),
        });
    }
    Ok(())
}

fn create_export_staging_file(destination: &Path) -> Result<(PathBuf, File), CliRefusal> {
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = destination
        .file_name()
        .ok_or(CliRefusal::ExportDestination)?;
    for _ in 0..EXPORT_TEMPORARY_ATTEMPTS {
        let sequence = NEXT_EXPORT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
        let mut temporary_name = file_name.to_os_string();
        temporary_name.push(format!(
            ".fgit-export-{}-{sequence}.tmp",
            std::process::id()
        ));
        let temporary = parent.join(temporary_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => return Ok((temporary, file)),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(CliRefusal::ExportFile {
                    operation: "create staged export",
                    path: Box::new(temporary),
                    source: Box::new(source),
                });
            }
        }
    }
    Err(CliRefusal::ExportFile {
        operation: "create a unique staged export",
        path: Box::new(destination.to_path_buf()),
        source: Box::new(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "all bounded export staging names already exist",
        )),
    })
}

fn abort_staged_export(
    operation: &'static str,
    temporary: PathBuf,
    source: io::Error,
) -> Result<(), CliRefusal> {
    match fs::remove_file(&temporary) {
        Ok(()) => Err(CliRefusal::ExportFile {
            operation,
            path: Box::new(temporary),
            source: Box::new(source),
        }),
        Err(cleanup) => Err(CliRefusal::ExportFileCleanup {
            operation,
            temporary: Box::new(temporary),
            source: Box::new(source),
            cleanup: Box::new(cleanup),
        }),
    }
}

/// Parses a doctor sample by its own width: 64 hex digits name a SHA-256
/// object, anything else is parsed as SHA-1, so non-canonical input is still
/// refused before any storage is opened. Whether that format is the
/// repository's is checked once the node is open (frankengit-root-doctrine-x2mv.4.48).
fn parse_doctor_sample(sample: &str) -> Result<GitOid, CliRefusal> {
    let format = if sample.len() == 64 {
        GitHashAlgorithm::Sha256
    } else {
        GitHashAlgorithm::Sha1
    };
    GitOid::from_hex(format, sample).map_err(CliRefusal::Object)
}

fn run_doctor_coherence(
    storage_root: &str,
    tenant: &str,
    repository: &str,
    resolution_input: Option<RepositoryResolutionInput>,
) -> Result<CliOutcome, CliRefusal> {
    let tenant_id = TenantId::from_hex(tenant).map_err(CliRefusal::Tenant)?;
    let repository_id = RepositoryId::from_hex(repository).map_err(CliRefusal::Repository)?;
    let budget = command_timeout_override_duration().unwrap_or(fgit_node::DEFAULT_COHERENCE_BUDGET);
    let report = fgit_node::check_repository_sheaf_coherence_at_storage(
        Path::new(storage_root),
        tenant_id,
        repository_id,
        resolution_input,
        budget,
    );
    Ok(CliOutcome::DoctorCoherence(Box::new(report)))
}

/// Read-only Causal SCM latency diagnosis output combining canonical repository
/// authority authentication, live cellular sheaf `H^1` status, and integer-only
/// backdoor-adjusted counterfactual intervention rankings (`frankengit-gbvi9`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorLatencyDiagnosisReport {
    /// Authenticated authority head SHA-256 hex digest (64 hex chars).
    pub authority_head_sha256: String,
    /// Repository-domain lowercase hex commit/head token (40 hex for SHA-1, 64 hex for SHA-256).
    pub domain_git_sha: String,
    /// Authenticated authority head generation.
    pub authority_generation: u64,
    /// Canonical repository incarnation identifier.
    pub repository_incarnation: String,
    /// Permanent repository Git hash domain (`sha1` or `sha256`).
    pub object_format: GitHashAlgorithm,
    /// Live cellular sheaf `H^1 == 0` coherence flag (`ryafl`).
    pub sheaf_h1_trivial: bool,
    /// Live cellular sheaf `H^1` obstruction rank (`ryafl`).
    pub sheaf_h1_obstruction_rank: usize,
    /// Source of loaded telemetry ledger (`explicit_ledger`, `auto_discovered`, or `none`).
    pub evidence_ledger_source: &'static str,
    /// Core integer-only Causal SCM diagnosis report (`auto_repaired = false`).
    pub diagnosis: fgit_statistics::CausalDiagnosisReport,
}

fn load_bounded_causal_observations(
    path: &Path,
) -> Result<Vec<fgit_statistics::CausalObservation>, CliRefusal> {
    let meta = fs::metadata(path).map_err(|err| {
        CliRefusal::CausalDiagnosis(format!("unable to stat evidence ledger: {err}"))
    })?;
    let limit_u64 = u64::try_from(fgit_statistics::MAX_CAUSAL_LEDGER_BYTES).unwrap_or(u64::MAX);
    if meta.len() > limit_u64 {
        return Err(CliRefusal::CausalDiagnosis(format!(
            "evidence ledger exceeds {} byte cap (observed {} bytes)",
            fgit_statistics::MAX_CAUSAL_LEDGER_BYTES,
            meta.len()
        )));
    }
    let raw = fs::read_to_string(path).map_err(|err| {
        CliRefusal::CausalDiagnosis(format!("unable to read evidence ledger: {err}"))
    })?;
    fgit_statistics::parse_causal_observations_ndjson(&raw)
        .map_err(|err| CliRefusal::CausalDiagnosis(err.to_string()))
}

fn run_doctor_diagnose_latency(
    storage_root: &str,
    tenant: &str,
    repository: &str,
    resolution_input: Option<RepositoryResolutionInput>,
    mode: fgit_statistics::CausalMode,
    outcome: fgit_statistics::CausalOutcome,
    evidence_ledger: Option<&Path>,
) -> Result<CliOutcome, CliRefusal> {
    let tenant_id = TenantId::from_hex(tenant).map_err(CliRefusal::Tenant)?;
    let repository_id = RepositoryId::from_hex(repository).map_err(CliRefusal::Repository)?;

    // Strictly read-only authority head authentication with clean Asupersync drain.
    let node = OneNode::open_existing(node_config(
        storage_root,
        tenant,
        repository,
        None,
        resolution_input,
    )?)
    .map_err(CliRefusal::Node)?;
    let inspection = node.runtime().block_on(node.doctor(None));
    let cleanup = node.shutdown();
    let doctor_report = match (inspection, cleanup) {
        (Ok(report), Ok(())) => report,
        (Err(inspection), Ok(())) => return Err(CliRefusal::Node(inspection)),
        (Ok(_), Err(cleanup)) => return Err(CliRefusal::Node(cleanup)),
        (Err(inspection), Err(cleanup)) => {
            return Err(CliRefusal::DoctorCleanup {
                inspection: Box::new(inspection),
                cleanup: Box::new(cleanup),
            });
        }
    };

    // Read-only cellular sheaf coherence snapshot (ryafl).
    let budget = command_timeout_override_duration().unwrap_or(fgit_node::DEFAULT_COHERENCE_BUDGET);
    let sheaf_report = fgit_node::check_repository_sheaf_coherence_at_storage(
        Path::new(storage_root),
        tenant_id,
        repository_id,
        resolution_input,
        budget,
    );

    let (observations, evidence_ledger_source) = if let Some(ledger_path) = evidence_ledger {
        (
            load_bounded_causal_observations(ledger_path)?,
            "explicit_ledger",
        )
    } else {
        let default_ledger = Path::new(storage_root)
            .join("maintenance")
            .join("latency_evidence.ndjson");
        if default_ledger.is_file() {
            (
                load_bounded_causal_observations(&default_ledger)?,
                "auto_discovered",
            )
        } else {
            (Vec::new(), "none")
        }
    };

    let config = fgit_statistics::CausalScmConfig {
        mode,
        outcome,
        ..fgit_statistics::CausalScmConfig::default()
    };
    let diagnosis = fgit_statistics::diagnose_causal_latency(&observations, config)
        .map_err(|err| CliRefusal::CausalDiagnosis(err.to_string()))?;

    let head_digest = fgit_crypto::sha256_digest(doctor_report.authority_head().receipt().body());
    let authority_head_sha256 = encode_hex_bytes(&head_digest);
    let object_format = doctor_report.object_format();
    let domain_git_sha = match object_format {
        GitHashAlgorithm::Sha1 => authority_head_sha256[..40].to_owned(),
        GitHashAlgorithm::Sha256 => authority_head_sha256.clone(),
    };

    Ok(CliOutcome::DoctorLatencyDiagnosis(Box::new(
        DoctorLatencyDiagnosisReport {
            authority_head_sha256,
            domain_git_sha,
            authority_generation: doctor_report.authority_head().receipt().generation().get(),
            repository_incarnation: doctor_report.repository_incarnation_id().to_string(),
            object_format,
            sheaf_h1_trivial: sheaf_report.h1_trivial,
            sheaf_h1_obstruction_rank: sheaf_report.h1_obstruction_rank,
            evidence_ledger_source,
            diagnosis,
        },
    )))
}

fn run_doctor(
    storage_root: &str,
    tenant: &str,
    repository: &str,
    sampled_object: Option<GitOid>,
    resolution_input: Option<RepositoryResolutionInput>,
    show_joint_budget: bool,
    repair_joint_budget: bool,
    allow_open_repair: bool,
) -> Result<CliOutcome, CliRefusal> {
    let config = node_config(storage_root, tenant, repository, None, resolution_input)?;
    let (node, open_repair) = if allow_open_repair || repair_joint_budget {
        let before_repair = fgit_node::snapshot_authority_repair_markers(Path::new(storage_root));
        let opened = OneNode::open_existing(config).map_err(CliRefusal::Node)?;
        let detected =
            fgit_node::detect_open_repair_change(&before_repair, Path::new(storage_root));
        (opened, detected)
    } else {
        let opened = OneNode::open_existing_read_only(config).map_err(CliRefusal::Node)?;
        (opened, None)
    };
    if let Some(sample) = sampled_object
        && sample.algorithm() != node.object_format()
    {
        let refusal = CliRefusal::SampleObjectFormat {
            repository: node.object_format(),
            sample: sample.algorithm(),
        };
        node.shutdown().map_err(CliRefusal::Node)?;
        return Err(refusal);
    }
    let recovery = if repair_joint_budget {
        match node.repair_corrupt_joint_budget_ledger() {
            Ok(outcome) => Some(outcome),
            Err(recovery) => {
                return match node.shutdown() {
                    Ok(()) => Err(CliRefusal::JointBudgetRecovery(recovery)),
                    Err(cleanup) => Err(CliRefusal::JointBudgetRecoveryCleanup {
                        recovery,
                        cleanup: Box::new(cleanup),
                    }),
                };
            }
        }
    } else {
        None
    };
    let inspection = node.runtime().block_on(node.doctor(sampled_object));
    let cleanup = node.shutdown();
    match (inspection, cleanup) {
        (Ok(mut report), Ok(())) => {
            if let Some((backup_path, detail)) = open_repair {
                report.mark_open_repaired_database(backup_path, Some(detail));
            }
            if let Some(recovery) = recovery {
                Ok(CliOutcome::DoctorWithJointBudgetRecovery { report, recovery })
            } else if show_joint_budget {
                Ok(CliOutcome::DoctorWithJointBudget(report))
            } else {
                Ok(CliOutcome::Doctor(report))
            }
        }
        (Err(inspection), Ok(())) => Err(CliRefusal::Node(inspection)),
        (Ok(_), Err(cleanup)) => Err(CliRefusal::Node(cleanup)),
        (Err(inspection), Err(cleanup)) => Err(CliRefusal::DoctorCleanup {
            inspection: Box::new(inspection),
            cleanup: Box::new(cleanup),
        }),
    }
}

/// Canonical CLI spelling for a repository's [`fgit_types::RootLayoutVersion`].
#[must_use]
pub const fn root_layout_cli_name(layout: fgit_types::RootLayoutVersion) -> &'static str {
    match layout {
        fgit_types::RootLayoutVersion::LegacyWholeBody => "legacy",
        fgit_types::RootLayoutVersion::RefStateMerkleV1 => "ref-merkle-v1",
        fgit_types::RootLayoutVersion::RefStateAndObjectClosureMerkleV1 => "ref-object-merkle-v1",
        fgit_types::RootLayoutVersion::RefStateMerkleV2 => "ref-merkle-v2",
        fgit_types::RootLayoutVersion::RefStateAndObjectClosureMerkleV2 => "ref-object-merkle-v2",
        fgit_types::RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2 => {
            "authority-object-merkle-v2"
        }
        fgit_types::RootLayoutVersion::AuthorityBoundForgePositionMerkleV2 => {
            "authority-forge-position-merkle-v2"
        }
    }
}

/// Plain-English statement of what verified reads a repository layout can prove
/// and what remains unproven (`frankengit-verified-read-default-honesty-wtnrm`).
#[must_use]
pub const fn root_layout_verified_read_summary(
    layout: fgit_types::RootLayoutVersion,
) -> &'static str {
    match layout {
        fgit_types::RootLayoutVersion::LegacyWholeBody => {
            "none (legacy whole-body layout cannot prove verified blobs, refs, objects, or forge positions; create a new repository with `fg init ... --root-layout ref-merkle-v2` or `--root-layout authority-object-merkle-v2`; path absence is not proven yet)"
        }
        fgit_types::RootLayoutVersion::RefStateMerkleV1 => {
            "blob-membership,ref-membership,ref-absence (historical v1 layout without authenticated symbolic HEAD; object and forge-position proofs unavailable; path absence is not proven yet)"
        }
        fgit_types::RootLayoutVersion::RefStateAndObjectClosureMerkleV1 => {
            "blob-membership,ref-membership,ref-absence,object-closure-side-digest (historical v1 layout; authority-bound object and forge-position proofs unavailable; path absence is not proven yet)"
        }
        fgit_types::RootLayoutVersion::RefStateMerkleV2 => {
            "blob-membership,ref-membership,ref-absence,symbolic-head (authority-bound object proofs require `--root-layout authority-object-merkle-v2`; forge-position proofs require `--root-layout authority-forge-position-merkle-v2`; path absence is not proven yet)"
        }
        fgit_types::RootLayoutVersion::RefStateAndObjectClosureMerkleV2 => {
            "blob-membership,ref-membership,ref-absence,symbolic-head,object-closure-side-digest (authority-bound object proofs require `--root-layout authority-object-merkle-v2`; path absence is not proven yet)"
        }
        fgit_types::RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2 => {
            "blob-membership,ref-membership,ref-absence,symbolic-head,object-membership,object-absence (forge-position proofs require `--root-layout authority-forge-position-merkle-v2`; path absence is not proven yet)"
        }
        fgit_types::RootLayoutVersion::AuthorityBoundForgePositionMerkleV2 => {
            "blob-membership,ref-membership,ref-absence,symbolic-head,object-membership,object-absence,forge-position (path absence is not proven yet)"
        }
    }
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn encode_derived_id(id: &fgit_types::InternalObjectId) -> String {
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        encode_hex_bytes(id.digest().as_bytes())
    )
}

fn parse_hex_bytes(hex: &str) -> Result<Vec<u8>, CliRefusal> {
    if !hex.len().is_multiple_of(2) {
        return Err(CliRefusal::InvalidPosition(hex.to_string()));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().as_chunks::<2>().0 {
        let high = match chunk[0] {
            b'0'..=b'9' => chunk[0] - b'0',
            b'a'..=b'f' => chunk[0] - b'a' + 10,
            b'A'..=b'F' => chunk[0] - b'A' + 10,
            _ => return Err(CliRefusal::InvalidPosition(hex.to_string())),
        };
        let low = match chunk[1] {
            b'0'..=b'9' => chunk[1] - b'0',
            b'a'..=b'f' => chunk[1] - b'a' + 10,
            b'A'..=b'F' => chunk[1] - b'A' + 10,
            _ => return Err(CliRefusal::InvalidPosition(hex.to_string())),
        };
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

fn parse_position_id<T: std::fmt::Display>(
    token: &str,
    encoded: &str,
    ctor: fn(DigestAlgorithmId, CodecVersion, DigestBytes) -> T,
) -> Result<T, CliRefusal> {
    // Receipts and PositionTarget display the full domain/version/algorithm/id.
    // Only the exact display of the requested type can use that spelling.
    let displayed = encoded.rsplit_once('/');
    let (algorithm, hex_str) = if let Some((prefix, digest)) = displayed {
        let code = prefix
            .rsplit_once("/alg:")
            .and_then(|(_, value)| value.parse::<u16>().ok())
            .ok_or_else(|| CliRefusal::InvalidPosition(token.to_string()))?;
        (code, digest)
    } else if let Some(rest) = encoded.strip_prefix("alg:") {
        let (code_point, digest) = rest
            .split_once(':')
            .ok_or_else(|| CliRefusal::InvalidPosition(token.to_string()))?;
        let code_point = code_point
            .parse::<u16>()
            .map_err(|_| CliRefusal::InvalidPosition(token.to_string()))?;
        (code_point, digest)
    } else {
        (1, encoded)
    };
    if hex_str.len() > 2 * fgit_types::hash::MAX_DIGEST_LEN {
        return Err(CliRefusal::InvalidPosition(token.to_string()));
    }
    let bytes = parse_hex_bytes(hex_str)?;
    let digest =
        DigestBytes::try_new(&bytes).map_err(|_| CliRefusal::InvalidPosition(token.to_string()))?;
    let algorithm = DigestAlgorithmId::try_new(algorithm)
        .map_err(|_| CliRefusal::InvalidPosition(token.to_string()))?;
    let id = ctor(algorithm, CANONICAL_CODEC_VERSION, digest);
    if displayed.is_some() && id.to_string() != encoded {
        return Err(CliRefusal::InvalidPosition(token.to_string()));
    }
    Ok(id)
}

fn parse_position_target(token: &str) -> Result<PositionTarget, CliRefusal> {
    if token.eq_ignore_ascii_case("latest") {
        return Ok(PositionTarget::Latest);
    }
    if let Some(rest) = token.strip_prefix("decision:") {
        let seq = rest
            .parse::<u64>()
            .map_err(|_| CliRefusal::InvalidPosition(token.to_string()))?;
        let seq = DecisionSequence::try_new(seq)
            .map_err(|_| CliRefusal::InvalidPosition(token.to_string()))?;
        return Ok(PositionTarget::Decision(seq));
    }
    if let Some(rest) = token.strip_prefix("commit:") {
        let id = parse_position_id(token, rest, RepositoryCommitId::from_digest)?;
        return Ok(PositionTarget::Commit(id));
    }
    if let Some(rest) = token.strip_prefix("sequence:") {
        let seq = rest
            .parse::<u64>()
            .map_err(|_| CliRefusal::InvalidPosition(token.to_string()))?;
        let seq = RepositorySequence::try_new(seq)
            .map_err(|_| CliRefusal::InvalidPosition(token.to_string()))?;
        return Ok(PositionTarget::Sequence(seq));
    }
    if let Some(rest) = token.strip_prefix("head:") {
        let id = parse_position_id(token, rest, RepositoryAuthorityHeadId::from_digest)?;
        return Ok(PositionTarget::Head(id));
    }
    if let Some(rest) = token.strip_prefix("capsule:") {
        let id = parse_position_id(token, rest, RepositoryCapsuleId::from_digest)?;
        return Ok(PositionTarget::Capsule(id));
    }
    if let Ok(seq) = token.parse::<u64>()
        && let Ok(seq) = DecisionSequence::try_new(seq)
    {
        return Ok(PositionTarget::Decision(seq));
    }
    Err(CliRefusal::InvalidPosition(token.to_string()))
}

fn parse_and_run_at(arguments: &[String]) -> Result<CliOutcome, CliRefusal> {
    if arguments.len() < 5 {
        return Err(CliRefusal::Usage);
    }
    let storage_root = &arguments[1];
    let tenant = &arguments[2];
    let repository = &arguments[3];
    let position = &arguments[4];

    let rest = &arguments[5..];
    let mut verb: Option<&str> = None;
    let mut diff_pos: Option<&str> = None;
    let mut pin = false;
    let mut pr_number = None;
    let mut actor: Option<&str> = None;
    let mut incarnation: Option<RepositoryResolutionInput> = None;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--pin" if !pin => {
                pin = true;
                i += 1;
            }
            "refs" | "prs" | "issues" | "orgs" | "teams" | "evidence" => {
                if verb.is_some() {
                    return Err(CliRefusal::Usage);
                }
                verb = Some(rest[i].as_str());
                i += 1;
            }
            "checks" | "reviews" | "comments" => {
                if verb.is_some() || i + 1 >= rest.len() {
                    return Err(CliRefusal::Usage);
                }
                pr_number = rest[i + 1]
                    .parse::<u64>()
                    .ok()
                    .and_then(fgit_forge::PullRequestNumber::try_new);
                if pr_number.is_none() {
                    return Err(CliRefusal::Usage);
                }
                verb = Some(rest[i].as_str());
                i += 2;
            }
            "diff" => {
                if verb.is_some() || i + 1 >= rest.len() {
                    return Err(CliRefusal::Usage);
                }
                verb = Some("diff");
                diff_pos = Some(rest[i + 1].as_str());
                i += 2;
            }
            "--actor" => {
                if i + 1 >= rest.len() {
                    return Err(CliRefusal::Usage);
                }
                actor = Some(rest[i + 1].as_str());
                i += 2;
            }
            "--expected-incarnation" => {
                if i + 1 >= rest.len() {
                    return Err(CliRefusal::Usage);
                }
                incarnation = Some(parse_resolution_input(
                    &rest[i + 1],
                    RepositoryResolutionInput::CacheEntry,
                )?);
                i += 2;
            }
            _ => return Err(CliRefusal::Usage),
        }
    }

    let opts = AtOptions {
        storage_root,
        tenant,
        repository,
        position,
        subcommand: verb,
        diff_position: diff_pos,
        pin,
        pr_number,
        actor,
        resolution_input: incarnation,
    };
    run_at(opts)
}

struct AtOptions<'a> {
    storage_root: &'a str,
    tenant: &'a str,
    repository: &'a str,
    position: &'a str,
    subcommand: Option<&'a str>,
    diff_position: Option<&'a str>,
    pin: bool,
    pr_number: Option<fgit_forge::PullRequestNumber>,
    actor: Option<&'a str>,
    resolution_input: Option<RepositoryResolutionInput>,
}

fn run_at(opts: AtOptions<'_>) -> Result<CliOutcome, CliRefusal> {
    let position_target = parse_position_target(opts.position)?;
    let diff_target = opts.diff_position.map(parse_position_target).transpose()?;
    let actor_id = opts
        .actor
        .map(|hex| PrincipalId::from_hex(hex).map_err(CliRefusal::Principal))
        .transpose()?;
    let mut node = OneNode::open_existing(node_config(
        opts.storage_root,
        opts.tenant,
        opts.repository,
        None,
        opts.resolution_input,
    )?)
    .map_err(CliRefusal::Node)?;
    // Every page, history walk, and final fence uses this original deadline.
    let request = command_request_context(&node);
    let result = (|| {
        let initial = node
            .runtime()
            .block_on(node.authenticate_authority_head_in(&request))
            .map_err(CliRefusal::Node)?;
        node.bring_into_service(initial.receipt().generation())
            .map_err(|error| {
                CliRefusal::Snapshot(SnapshotRefusal::ConsistencyMismatch {
                    detail: format!("snapshot node cannot enter service: {error}"),
                })
            })?;
        node.runtime().block_on(at::read_in(
            &node,
            &request,
            &initial,
            at::AtQuery {
                target: position_target,
                diff_target,
                subcommand: opts.subcommand,
                pr_number: opts.pr_number,
                actor: actor_id,
                pin: opts.pin,
            },
        ))
    })();
    let cleanup = node.shutdown();
    match (result, cleanup) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup)) => Err(CliRefusal::Node(cleanup)),
        (Err(error), Err(cleanup)) => Err(CliRefusal::AtCleanup {
            inspection: Box::new(error),
            cleanup: Box::new(cleanup),
        }),
    }
}

/// Strips one optional `--receive-principal <principal-id-hex>` pair from a
/// `serve` invocation before positional dispatch.
///
/// Extraction rather than more fixed arms keeps the flag orthogonal to
/// `--expected-incarnation` and the session bounds. The flag is meaningful
/// only for `serve`; anywhere else it stays in place and falls through to the
/// usage refusal, so no other command silently accepts it.
fn extract_receive_principal(
    arguments: &[String],
) -> Result<(Vec<String>, Option<PrincipalId>), CliRefusal> {
    let is_serve = arguments.first().is_some_and(|command| command == "serve");
    let mut retained = Vec::with_capacity(arguments.len());
    let mut principal = None;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if is_serve && argument == "--receive-principal" {
            if principal.is_some() {
                return Err(CliRefusal::Usage);
            }
            let Some(value) = arguments.get(index + 1) else {
                return Err(CliRefusal::Usage);
            };
            principal = Some(PrincipalId::from_hex(value).map_err(CliRefusal::Principal)?);
            index += 2;
            continue;
        }
        retained.push(argument.clone());
        index += 1;
    }
    Ok((retained, principal))
}

fn node_config(
    storage_root: &str,
    tenant: &str,
    repository: &str,
    object_format: Option<GitHashAlgorithm>,
    resolution_input: Option<RepositoryResolutionInput>,
) -> Result<NodeConfig, CliRefusal> {
    let tenant_id = TenantId::from_hex(tenant).map_err(CliRefusal::Tenant)?;
    let repository_id = RepositoryId::from_hex(repository).map_err(CliRefusal::Repository)?;
    let configuration = NodeConfig::new(PathBuf::from(storage_root), tenant_id, repository_id);
    let configuration = match object_format {
        Some(object_format) => configuration.with_object_format(object_format),
        None => configuration,
    };
    Ok(match resolution_input {
        Some(input) => configuration.with_resolution_input(input),
        None => configuration,
    })
}

/// Decodes a caller-provided repository incarnation for one concrete existing
/// resolution path.  The path marker stays explicit, so an operator cannot
/// accidentally present a cache proof as a transport target.
fn parse_resolution_input(
    token: &str,
    wrap: fn(RepositoryIncarnationId) -> RepositoryResolutionInput,
) -> Result<RepositoryResolutionInput, CliRefusal> {
    RepositoryIncarnationId::from_hex(token)
        .map(wrap)
        .map_err(CliRefusal::RepositoryIncarnation)
}

/// Parses the explicit object-format token accepted by `fg init`.
///
/// Only Git's two defined repository formats are accepted, and anything else is
/// a typed refusal rather than a default.
fn object_format(token: &str) -> Result<GitHashAlgorithm, CliRefusal> {
    match token {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        other => Err(CliRefusal::UnsupportedObjectFormat(other.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use fgit_crypto::{GitObjectKind, git_object_id};
    use fgit_node::{NodeConfig, NodeRefusal, OneNode};
    use fgit_types::{GitHashAlgorithm, GitOid, RepositoryId, RepositoryIncarnationId, TenantId};

    use super::{
        AtReport, CliOutcome, CliRefusal, encode_derived_id, extract_init_initial_branch,
        extract_init_root_layout, node_config, run,
    };

    static NEXT_SCRATCH_DIRECTORY: AtomicU64 = AtomicU64::new(1);

    fn write_loose_commit_repository(root: &Path) -> GitOid {
        fs::create_dir_all(root).expect("source repository directory creates");
        let blob = write_loose_object(root, GitObjectKind::Blob, b"first clone fixture\n");
        let mut tree = b"100644 README\0".to_vec();
        tree.extend_from_slice(blob.require_sha1().expect("fixture is SHA-1").as_bytes());
        let tree = write_loose_object(root, GitObjectKind::Tree, &tree);
        let commit = format!(
            "tree {tree}\nauthor FrankenGit <fg@example.invalid> 0 +0000\ncommitter FrankenGit <fg@example.invalid> 0 +0000\n\nfirst clone fixture\n"
        );
        let commit = write_loose_object(root, GitObjectKind::Commit, commit.as_bytes());
        let ref_path = root.join("refs/heads/main");
        fs::create_dir_all(ref_path.parent().expect("source ref parent exists"))
            .expect("source ref directory creates");
        fs::write(ref_path, format!("{commit}\n")).expect("source direct ref writes");
        fs::write(root.join("HEAD"), b"ref: refs/heads/main\n").expect("source HEAD writes");
        commit
    }

    fn write_loose_object(root: &Path, kind: GitObjectKind, body: &[u8]) -> GitOid {
        let identity = git_object_id(GitHashAlgorithm::Sha1, kind, body);
        let text = identity.to_string();
        let (directory, file) = text.split_at(2);
        let path = root.join("objects").join(directory).join(file);
        fs::create_dir_all(path.parent().expect("loose object parent exists"))
            .expect("loose object directory creates");
        let mut framed = format!("{} {}\0", kind.label(), body.len()).into_bytes();
        framed.extend_from_slice(body);
        fs::write(path, zlib_stored_member(&framed)).expect("loose object writes");
        identity
    }

    fn zlib_stored_member(bytes: &[u8]) -> Vec<u8> {
        let length = u16::try_from(bytes.len()).expect("fixture member fits one stored block");
        let mut member = Vec::with_capacity(bytes.len() + 11);
        member.extend_from_slice(&[0x78, 0x01, 0x01]);
        member.extend_from_slice(&length.to_le_bytes());
        member.extend_from_slice(&(!length).to_le_bytes());
        member.extend_from_slice(bytes);
        member.extend_from_slice(&adler32(bytes).to_be_bytes());
        member
    }

    fn adler32(bytes: &[u8]) -> u32 {
        let mut a = 1_u32;
        let mut b = 0_u32;
        for byte in bytes {
            a = (a + u32::from(*byte)) % 65_521;
            b = (b + a) % 65_521;
        }
        (b << 16) | a
    }

    struct ScratchDirectory(PathBuf);

    impl ScratchDirectory {
        fn new() -> Self {
            let sequence = NEXT_SCRATCH_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!(
                "frankengit-cli-doctor-{}-{sequence}",
                std::process::id()
            )))
        }
    }

    impl Drop for ScratchDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn serve_requires_a_complete_bounded_listener_configuration() {
        assert!(matches!(run(&["serve".to_owned()]), Err(CliRefusal::Usage)));
    }

    #[test]
    fn serve_refuses_zero_session_or_in_flight_bounds_before_opening_a_node() {
        let zero_sessions = vec![
            "serve".to_owned(),
            "/missing".to_owned(),
            "11111111111111111111111111111111".to_owned(),
            "22222222222222222222222222222222".to_owned(),
            "127.0.0.1:9418".to_owned(),
            "--max-sessions".to_owned(),
            "0".to_owned(),
            "--max-in-flight".to_owned(),
            "1".to_owned(),
        ];
        assert!(matches!(
            run(&zero_sessions),
            Err(CliRefusal::InvalidServeLimit {
                field: "--max-sessions",
                ..
            })
        ));

        let zero_in_flight = vec![
            "serve".to_owned(),
            "/missing".to_owned(),
            "11111111111111111111111111111111".to_owned(),
            "22222222222222222222222222222222".to_owned(),
            "127.0.0.1:9418".to_owned(),
            "--max-sessions".to_owned(),
            "1".to_owned(),
            "--max-in-flight".to_owned(),
            "0".to_owned(),
        ];
        assert!(matches!(
            run(&zero_in_flight),
            Err(CliRefusal::InvalidServeLimit {
                field: "--max-in-flight",
                ..
            })
        ));
    }

    fn serve_argv(extra: &[&str]) -> Vec<String> {
        let mut argv = vec![
            "serve".to_owned(),
            "/missing".to_owned(),
            "11111111111111111111111111111111".to_owned(),
            "22222222222222222222222222222222".to_owned(),
            "127.0.0.1:0".to_owned(),
        ];
        argv.extend(extra.iter().map(|flag| (*flag).to_owned()));
        argv
    }

    #[test]
    fn serve_envelope_flags_parse_and_strip_from_serve_argv() {
        let (retained, envelope) = super::extract_serve_envelope(&serve_argv(&[
            "--session-timeout-secs",
            "600",
            "--session-secs-per-mib",
            "2",
            "--session-max-extension-secs",
            "900",
            "--receive-max-input-mib",
            "256",
            "--receive-max-expanded-mib",
            "512",
        ]))
        .expect("a complete envelope flag set parses");
        assert_eq!(retained.len(), 5, "only the positional serve argv remains");
        assert_eq!(envelope.session_timeout_secs, Some(600));
        assert_eq!(envelope.session_secs_per_mib, Some(2));
        assert_eq!(envelope.session_max_extension_secs, Some(900));
        assert_eq!(envelope.receive_max_input_mib, Some(256));
        assert_eq!(envelope.receive_max_expanded_mib, Some(512));
    }

    #[test]
    fn pack_compression_is_explicit_scoped_and_independent_of_limits() {
        let configuration = || {
            fgit_node::NodeConfig::new(
                PathBuf::from("not-opened"),
                fgit_types::TenantId::from_bytes([0x11; 16]),
                fgit_types::RepositoryId::from_bytes([0x22; 16]),
            )
            .with_selected_pack_blob_limit(96 << 20)
            .with_pack_cache_bytes(1 << 20)
            .with_received_pack_cache_bytes(0)
        };
        for command in ["serve", "export"] {
            let apply = |envelope: super::ServeEnvelope, configuration| {
                if command == "export" {
                    envelope.apply_pack_envelope(configuration)
                } else {
                    envelope.apply(configuration)
                }
                .unwrap()
            };
            let mut omitted = serve_argv(&[]);
            omitted[0] = command.into();
            let (retained, envelope) = super::extract_serve_envelope(&omitted).unwrap();
            assert_eq!(retained, omitted);
            assert_eq!(envelope.adaptive_pack_compression, None);
            assert!(!apply(envelope, configuration()).adaptive_pack_compression());
            assert!(
                apply(
                    envelope,
                    configuration().with_adaptive_pack_compression(true),
                )
                .adaptive_pack_compression()
            );
            for (value, enabled) in [("default", false), ("adaptive", true)] {
                assert_eq!(super::parse_pack_compression(value).unwrap(), enabled);
                let mut argv = serve_argv(&["--pack-compression", value]);
                argv[0] = command.into();
                let (retained, envelope) = super::extract_serve_envelope(&argv).unwrap();
                assert_eq!(retained.len(), 5);
                assert_eq!(envelope.adaptive_pack_compression, Some(enabled));
                let selected = apply(
                    envelope,
                    configuration().with_adaptive_pack_compression(!enabled),
                );
                assert_eq!(selected.adaptive_pack_compression(), enabled);
                assert_eq!(selected.selected_pack_blob_limit(), Some(96 << 20));
                assert_eq!(selected.pack_cache_bytes(), 1 << 20);
                assert_eq!(selected.received_pack_cache_bytes(), 0);
            }
            for extra in [
                vec!["--pack-compression"],
                vec![
                    "--pack-compression",
                    "default",
                    "--pack-compression",
                    "adaptive",
                ],
                vec![
                    "--pack-compression",
                    "adaptive",
                    "--pack-compression",
                    "adaptive",
                ],
                vec!["--pack-compression", "--pack-max-expanded-mib", "64"],
            ] {
                let mut argv = serve_argv(&extra);
                argv[0] = command.into();
                assert!(super::extract_serve_envelope(&argv).is_err(), "{extra:?}");
            }
            for invalid in [
                "",
                "ADAPTIVE",
                "Default",
                "fixed",
                "true",
                " adaptive",
                "adaptive ",
            ] {
                assert!(matches!(
                    super::parse_pack_compression(invalid),
                    Err(CliRefusal::InvalidPackCompression(_))
                ));
                let mut argv = serve_argv(&["--pack-compression", invalid]);
                argv[0] = command.into();
                assert!(super::extract_serve_envelope(&argv).is_err(), "{invalid:?}");
            }
        }
        for command in ["init", "import", "doctor", "at"] {
            let mut argv = serve_argv(&["--pack-compression", "adaptive"]);
            argv[0] = command.into();
            let (retained, envelope) = super::extract_serve_envelope(&argv).unwrap();
            assert_eq!(retained, argv, "{command} must retain unsupported flags");
            assert_eq!(envelope.adaptive_pack_compression, None);
        }
    }

    #[test]
    fn selected_blob_mib_is_checked_and_reaches_both_export_and_legacy_serve() {
        for (value, bytes) in [
            ("1", 1 << 20),
            ("32", 32 << 20),
            ("33", 33 << 20),
            ("96", 96 << 20),
        ] {
            assert_eq!(super::parse_pack_blob_mib(value).unwrap(), bytes);
            for command in ["serve", "export"] {
                let mut argv = serve_argv(&["--pack-max-blob-mib", value]);
                argv[0] = command.into();
                let (retained, envelope) = super::extract_serve_envelope(&argv).unwrap();
                assert_eq!(retained.len(), 5);
                assert_eq!(envelope.pack_max_blob_bytes, Some(bytes));
                assert_eq!(envelope.pack_max_expanded_mib, None);
                assert_eq!(envelope.receive_max_expanded_mib, None);
                let configuration = fgit_node::NodeConfig::new(
                    PathBuf::from("not-opened"),
                    fgit_types::TenantId::from_bytes([0x11; 16]),
                    fgit_types::RepositoryId::from_bytes([0x22; 16]),
                );
                assert_eq!(configuration.selected_pack_blob_limit(), None);
                let selected = if command == "export" {
                    envelope.apply_pack_envelope(configuration)
                } else {
                    envelope.apply(configuration)
                }
                .unwrap();
                assert_eq!(selected.selected_pack_blob_limit(), Some(bytes));
            }
        }
        let maximum = (u64::MAX / 8 / 1_048_576).min(usize::MAX as u64 / 1_048_576);
        assert_eq!(
            super::parse_pack_blob_mib(&maximum.to_string()).unwrap(),
            usize::try_from(maximum * 1_048_576).unwrap()
        );
        assert!(super::parse_pack_blob_mib(&(maximum + 1).to_string()).is_err());
        for value in [
            "",
            "0",
            "-1",
            "+1",
            "1.5",
            " 1",
            "1 ",
            "18446744073709551615",
            "18446744073709551616",
        ] {
            assert!(matches!(
                super::parse_pack_blob_mib(value),
                Err(CliRefusal::InvalidServeLimit {
                    field: "--pack-max-blob-mib",
                    ..
                })
            ));
            assert!(
                super::extract_serve_envelope(&serve_argv(&["--pack-max-blob-mib", value]))
                    .is_err()
            );
        }
        for command in ["serve", "export"] {
            for flags in [
                vec!["--pack-max-blob-mib"],
                vec!["--pack-max-blob-mib", "32", "--pack-max-blob-mib", "96"],
            ] {
                let mut argv = serve_argv(&flags);
                argv[0] = command.into();
                assert!(matches!(
                    super::extract_serve_envelope(&argv),
                    Err(CliRefusal::Usage)
                ));
            }
        }
        for command in ["init", "doctor", "import"] {
            let mut argv = serve_argv(&["--pack-max-blob-mib", "96"]);
            argv[0] = command.into();
            let (retained, envelope) = super::extract_serve_envelope(&argv).unwrap();
            assert_eq!(retained, argv);
            assert_eq!(envelope.pack_max_blob_bytes, None);
        }
    }

    #[test]
    fn optional_upload_pack_features_are_serve_only_and_independent() {
        for (extra, want_ref, object_info) in [
            (vec![], false, false),
            (vec!["--enable-ref-in-want"], true, false),
            (vec!["--enable-object-info"], false, true),
            (
                vec!["--enable-ref-in-want", "--enable-object-info"],
                true,
                true,
            ),
        ] {
            let (retained, envelope) = super::extract_serve_envelope(&serve_argv(&extra)).unwrap();
            assert_eq!(retained, serve_argv(&[]));
            let config = envelope
                .apply(NodeConfig::new(
                    PathBuf::from("not-opened"),
                    TenantId::from_bytes([0x11; 16]),
                    RepositoryId::from_bytes([0x22; 16]),
                ))
                .unwrap();
            assert_eq!(config.upload_pack_ref_in_want_enabled(), want_ref);
            assert_eq!(config.upload_pack_object_info_enabled(), object_info);
        }
        for flag in ["--enable-ref-in-want", "--enable-object-info"] {
            assert!(matches!(
                super::extract_serve_envelope(&serve_argv(&[flag, flag])),
                Err(CliRefusal::Usage)
            ));
            for command in ["init", "import", "export", "doctor"] {
                let mut argv = serve_argv(&[flag]);
                argv[0] = command.into();
                let (retained, envelope) = super::extract_serve_envelope(&argv).unwrap();
                assert_eq!(retained, argv);
                assert!(!envelope.enable_ref_in_want);
                assert!(!envelope.enable_object_info);
            }
        }
    }

    #[test]
    fn pack_cache_mib_has_one_bounded_decimal_parser_for_every_transport() {
        for (value, bytes) in [("0", 0), ("64", 64 << 20), ("128", 128 << 20)] {
            assert_eq!(super::parse_pack_cache_mib(value).unwrap(), bytes);
            let (retained, envelope) =
                super::extract_serve_envelope(&serve_argv(&["--pack-cache-mib", value])).unwrap();
            assert_eq!(retained.len(), 5);
            assert_eq!(envelope.pack_cache_bytes, Some(bytes));
            let configuration = fgit_node::NodeConfig::new(
                PathBuf::from("not-opened"),
                fgit_types::TenantId::from_bytes([0x11; 16]),
                fgit_types::RepositoryId::from_bytes([0x22; 16]),
            );
            assert_eq!(
                envelope.apply(configuration).unwrap().pack_cache_bytes(),
                bytes
            );
        }
        let upper = super::parse_pack_cache_mib("65536");
        match usize::try_from(65_536_u64 * 1_048_576) {
            Ok(bytes) => assert_eq!(upper.unwrap(), bytes),
            Err(_) => assert!(upper.is_err()),
        }
        for value in ["", "-1", "+1", "1.5", "65537", "18446744073709551615"] {
            assert!(matches!(
                super::parse_pack_cache_mib(value),
                Err(CliRefusal::InvalidServeLimit {
                    field: "--pack-cache-mib",
                    ..
                })
            ));
        }
        for flags in [
            vec!["--pack-cache-mib"],
            vec!["--pack-cache-mib", "0", "--pack-cache-mib", "1"],
        ] {
            assert!(matches!(
                super::extract_serve_envelope(&serve_argv(&flags)),
                Err(CliRefusal::Usage)
            ));
        }
        let mut export = serve_argv(&["--pack-cache-mib", "0"]);
        export[0] = "export".into();
        let (retained, envelope) = super::extract_serve_envelope(&export).unwrap();
        assert_eq!(
            retained, export,
            "serving cache flag is not silently accepted by export"
        );
        assert!(envelope.pack_cache_bytes.is_none());
    }

    #[test]
    fn received_pack_cache_is_independent_canonical_and_serving_only() {
        let configuration = || {
            fgit_node::NodeConfig::new(
                PathBuf::from("not-opened"),
                fgit_types::TenantId::from_bytes([0x11; 16]),
                fgit_types::RepositoryId::from_bytes([0x22; 16]),
            )
        };
        assert_eq!(configuration().received_pack_cache_bytes(), 128 << 20);
        for (value, bytes) in [("0", 0), ("1", 1 << 20), ("256", 256 << 20)] {
            assert_eq!(super::parse_received_pack_cache_mib(value).unwrap(), bytes);
            let (retained, envelope) = super::extract_serve_envelope(&serve_argv(&[
                "--received-pack-cache-mib",
                value,
                "--pack-cache-mib",
                "64",
            ]))
            .unwrap();
            assert_eq!(retained.len(), 5);
            let configured = envelope.apply(configuration()).unwrap();
            assert_eq!(configured.received_pack_cache_bytes(), bytes);
            assert_eq!(configured.pack_cache_bytes(), 64 << 20);
            assert_eq!(configured.clone().received_pack_cache_bytes(), bytes);
        }
        let upper = super::parse_received_pack_cache_mib("65536");
        match usize::try_from(65_536_u64 * 1_048_576) {
            Ok(bytes) => assert_eq!(upper.unwrap(), bytes),
            Err(_) => assert!(upper.is_err()),
        }
        for value in [
            "",
            "00",
            "01",
            "-1",
            "+1",
            "1.5",
            " 1",
            "1 ",
            "65537",
            "18446744073709551615",
        ] {
            assert!(matches!(
                super::parse_received_pack_cache_mib(value),
                Err(CliRefusal::InvalidServeLimit {
                    field: "--received-pack-cache-mib",
                    ..
                })
            ));
        }
        // The established computation-cache parser's grammar remains intact.
        assert_eq!(super::parse_pack_cache_mib("01").unwrap(), 1 << 20);
        for flags in [
            vec!["--received-pack-cache-mib"],
            vec![
                "--received-pack-cache-mib",
                "0",
                "--received-pack-cache-mib",
                "1",
            ],
        ] {
            assert!(matches!(
                super::extract_serve_envelope(&serve_argv(&flags)),
                Err(CliRefusal::Usage)
            ));
        }
        let mut export = serve_argv(&["--received-pack-cache-mib", "0"]);
        export[0] = "export".into();
        let (retained, envelope) = super::extract_serve_envelope(&export).unwrap();
        assert_eq!(retained, export);
        assert!(envelope.received_pack_cache_bytes.is_none());
    }

    #[test]
    fn serve_envelope_flags_refuse_bad_values_before_opening_a_node() {
        for (extra, field) in [
            (
                &["--session-timeout-secs", "0"][..],
                "--session-timeout-secs",
            ),
            (
                &["--session-timeout-secs", "soon"][..],
                "--session-timeout-secs",
            ),
            (
                &["--receive-max-input-mib", "0"][..],
                "--receive-max-input-mib",
            ),
            (
                &["--receive-max-expanded-mib", "lots"][..],
                "--receive-max-expanded-mib",
            ),
        ] {
            assert!(
                matches!(
                    run(&serve_argv(extra)),
                    Err(CliRefusal::InvalidServeLimit { field: observed, .. }) if observed == field
                ),
                "{field} with a bad value is a typed refusal"
            );
        }
    }

    #[test]
    fn serve_envelope_refuses_a_duplicate_flag_and_an_orphan_flag() {
        assert!(matches!(
            run(&serve_argv(&[
                "--session-timeout-secs",
                "600",
                "--session-timeout-secs",
                "700",
            ])),
            Err(CliRefusal::Usage)
        ));
        // Envelope flags on another command stay in place and fall through to
        // the usage refusal rather than being silently accepted there.
        assert!(matches!(
            run(&[
                "doctor".to_owned(),
                "/missing".to_owned(),
                "11111111111111111111111111111111".to_owned(),
                "22222222222222222222222222222222".to_owned(),
                "--session-timeout-secs".to_owned(),
                "5".to_owned(),
            ]),
            Err(CliRefusal::Usage)
        ));
    }

    #[test]
    fn serve_envelope_flat_scaling_refuses_a_ceiling_before_opening_a_node() {
        // A zero per-byte rate with a non-zero extension ceiling names a
        // ceiling no amount of admitted work could ever reach.
        assert!(matches!(
            run(&serve_argv(&[
                "--session-secs-per-mib",
                "0",
                "--session-max-extension-secs",
                "5",
            ])),
            Err(CliRefusal::InvalidServeLimit {
                field: "--session-secs-per-mib",
                ..
            })
        ));
    }

    /// `fg init` accepts Git's two defined repository formats explicitly.
    ///
    /// What this can and cannot assert: the *outcome* is observable, the
    /// resulting repository's format is not. Nothing persists a repository's
    /// object format yet (`NodeConfig::with_object_format` is config-only), so
    /// no API reads it back. That gap is recorded in
    /// `docs/D3_SHA256_REPOSITORY_DECISION.md`; when the format lands in the
    /// persisted `RepositoryConfigurationBody`, this test should assert the
    /// read-back value rather than merely a successful init.
    #[test]
    fn init_accepts_both_defined_object_formats_explicitly() {
        for format in ["sha1", "sha256"] {
            let scratch = ScratchDirectory::new();
            let command = vec![
                "init".to_owned(),
                scratch.0.to_string_lossy().into_owned(),
                "11111111111111111111111111111111".to_owned(),
                "22222222222222222222222222222222".to_owned(),
                format.to_owned(),
            ];
            assert!(
                matches!(run(&command), Ok(CliOutcome::Initialized(_))),
                "fg init must accept the explicit `{format}` repository format"
            );
        }
    }

    #[test]
    fn init_initial_branch_is_a_short_branch_name_and_refused_otherwise() {
        let init = |extra: &[&str]| {
            let mut arguments = vec!["init", "root", "11", "22"]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            arguments.extend(extra.iter().map(|value| (*value).to_owned()));
            extract_init_initial_branch(&arguments)
        };
        let (retained, branch) = init(&["sha256", "--initial-branch", "trunk"]).unwrap();
        assert_eq!(retained, ["init", "root", "11", "22", "sha256"]);
        assert_eq!(
            branch.map(|name| name.as_bytes().to_vec()),
            Some(b"refs/heads/trunk".to_vec())
        );
        let (_, absent) = init(&["sha1"]).unwrap();
        assert!(absent.is_none(), "no flag keeps the genesis default");
        for refused in [
            &["--initial-branch", "refs/heads/trunk"][..],
            &["--initial-branch", "-x"],
            &["--initial-branch", "HEAD"],
            &["--initial-branch", "a..b"],
            &["--initial-branch", "trunk.lock"],
        ] {
            assert!(
                matches!(init(refused), Err(CliRefusal::InvalidInitialBranch(_))),
                "{refused:?}"
            );
        }
        assert!(matches!(
            init(&["--initial-branch", "a", "--initial-branch", "b"]),
            Err(CliRefusal::Usage)
        ));
        assert!(matches!(
            init(&["--initial-branch"]),
            Err(CliRefusal::Usage)
        ));
    }

    #[test]
    fn init_root_layout_is_explicit_and_preserves_creation_key_bytes() {
        use fgit_types::RootLayoutVersion;
        let base = ["init", "storage", "tenant", "repository", "sha256"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(
            extract_init_root_layout(&base).unwrap(),
            (base.clone(), RootLayoutVersion::LegacyWholeBody)
        );
        let mut explicit = base.clone();
        explicit.extend(["--root-layout".to_owned(), "ref-merkle-v2".to_owned()]);
        assert_eq!(
            extract_init_root_layout(&explicit).unwrap(),
            (base.clone(), RootLayoutVersion::RefStateMerkleV2)
        );
        let mut authority_object = base.clone();
        authority_object.extend([
            "--root-layout".to_owned(),
            "authority-object-merkle-v2".to_owned(),
        ]);
        assert_eq!(
            extract_init_root_layout(&authority_object).unwrap(),
            (
                base.clone(),
                RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2
            )
        );
        let mut authority_forge = base.clone();
        authority_forge.extend([
            "--root-layout".to_owned(),
            "authority-forge-position-merkle-v2".to_owned(),
        ]);
        assert_eq!(
            extract_init_root_layout(&authority_forge).unwrap(),
            (base, RootLayoutVersion::AuthorityBoundForgePositionMerkleV2)
        );
        explicit.extend(["--root-layout".to_owned(), "legacy".to_owned()]);
        assert!(extract_init_root_layout(&explicit).is_err());
        let literal = [
            "init",
            "storage",
            "tenant",
            "repository",
            "--creation-idempotency-key",
            "--root-layout",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(
            extract_init_root_layout(&literal).unwrap(),
            (literal.clone(), RootLayoutVersion::LegacyWholeBody)
        );
        let mut invalid = literal[..4].to_vec();
        invalid.extend(["--root-layout".to_owned(), "ref-merkle-v1".to_owned()]);
        assert!(matches!(
            extract_init_root_layout(&invalid),
            Err(CliRefusal::UnsupportedRootLayout(_))
        ));
        invalid.pop();
        invalid.push("newer-layout".to_owned());
        assert!(matches!(
            extract_init_root_layout(&invalid),
            Err(CliRefusal::UnsupportedRootLayout(_))
        ));
    }

    #[test]
    fn cli_initialization_persists_selected_ref_merkle_layout_for_reopening() {
        for (layout_arg, expected_layout) in [
            (
                "ref-merkle-v2",
                fgit_types::RootLayoutVersion::RefStateMerkleV2,
            ),
            (
                "authority-object-merkle-v2",
                fgit_types::RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
            ),
            (
                "authority-forge-position-merkle-v2",
                fgit_types::RootLayoutVersion::AuthorityBoundForgePositionMerkleV2,
            ),
        ] {
            for format in ["sha1", "sha256"] {
                let scratch = ScratchDirectory::new();
                let command = vec![
                    "init".to_owned(),
                    scratch.0.to_string_lossy().into_owned(),
                    "11111111111111111111111111111111".to_owned(),
                    "22222222222222222222222222222222".to_owned(),
                    "--creation-idempotency-key".to_owned(),
                    "proof-layout-initialization".to_owned(),
                    format.to_owned(),
                    "--root-layout".to_owned(),
                    layout_arg.to_owned(),
                ];
                assert!(matches!(run(&command), Ok(CliOutcome::Initialized(_))));
                assert!(matches!(
                    run(&command),
                    Ok(CliOutcome::Initialized(
                        fgit_node::NodeInitialization::IdenticalRetry
                    ))
                ));
                let mut node = OneNode::open_existing(NodeConfig::new(
                    scratch.0.clone(),
                    TenantId::from_bytes([0x11; 16]),
                    RepositoryId::from_bytes([0x22; 16]),
                ))
                .unwrap();
                node.bring_into_service(fgit_types::HeadGeneration::FIRST)
                    .unwrap();
                let materialized = node
                    .runtime()
                    .block_on(node.materialize_admission_in(&node.request_context()))
                    .unwrap();
                assert_eq!(materialized.root_layout(), expected_layout);
                node.shutdown().unwrap();
            }
        }
    }

    #[test]
    fn creation_recovery_and_cache_resolution_are_incarnation_bound() {
        let scratch = ScratchDirectory::new();
        let storage_root = scratch.0.to_string_lossy().into_owned();
        let tenant = "11111111111111111111111111111111".to_owned();
        let repository = "22222222222222222222222222222222".to_owned();
        let keyed_init = vec![
            "init".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            "--creation-idempotency-key".to_owned(),
            "incarnation-create-once".to_owned(),
            "sha256".to_owned(),
        ];

        assert!(matches!(
            run(&keyed_init),
            Ok(CliOutcome::Initialized(
                fgit_node::NodeInitialization::Created
            ))
        ));
        assert!(matches!(
            run(&keyed_init),
            Ok(CliOutcome::Initialized(
                fgit_node::NodeInitialization::IdenticalRetry
            ))
        ));

        let node = OneNode::open_existing(NodeConfig::new(
            scratch.0.clone(),
            TenantId::from_bytes([0x11; 16]),
            RepositoryId::from_bytes([0x22; 16]),
        ))
        .expect("a key-recovered repository opens through its authenticated configuration");
        let current = node.repository_incarnation_id();
        node.shutdown().expect("current-incarnation reader closes");

        let permitted = vec![
            "doctor".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            "--expected-incarnation".to_owned(),
            current.to_string(),
        ];
        assert!(matches!(run(&permitted), Ok(CliOutcome::Doctor(_))));

        let stale = RepositoryIncarnationId::from_bytes([0x59; 16]);
        let stale_cache = vec![
            "doctor".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            "--expected-incarnation".to_owned(),
            stale.to_string(),
        ];
        assert!(matches!(
            run(&stale_cache),
            Err(CliRefusal::Node(NodeRefusal::RepositoryIncarnationMismatch {
                expected,
                observed,
            })) if expected == stale && observed == current
        ));

        let mismatched_retry = vec![
            "init".to_owned(),
            storage_root,
            tenant,
            repository,
            "--creation-idempotency-key".to_owned(),
            "incarnation-create-once".to_owned(),
            "sha1".to_owned(),
        ];
        assert!(matches!(
            run(&mismatched_retry),
            Err(CliRefusal::Node(NodeRefusal::Authority(_)))
        ));
    }

    /// The load-bearing case. An object format is permanent for the life of a
    /// repository, so an unrecognised token must REFUSE and name itself rather
    /// than quietly minting a SHA-1 repository the caller never asked for.
    ///
    /// A test asserting only "init fails" would pass against a refusal for any
    /// reason at all, so this pins the variant and its payload.
    #[test]
    fn init_refuses_an_unrecognised_object_format_instead_of_defaulting() {
        let scratch = ScratchDirectory::new();
        let command = vec![
            "init".to_owned(),
            scratch.0.to_string_lossy().into_owned(),
            "11111111111111111111111111111111".to_owned(),
            "22222222222222222222222222222222".to_owned(),
            "sha512".to_owned(),
        ];

        let refusal = run(&command).expect_err("an unknown object format cannot initialize");
        assert!(
            matches!(&refusal, CliRefusal::UnsupportedObjectFormat(token) if token == "sha512"),
            "the refusal must name the rejected token, got {refusal:?}"
        );
    }

    /// The permitted twin of the refusal above, and the backward-compatibility
    /// guard: the pre-existing four-argument form keeps working untouched.
    /// Without this, a change that broke every `fg init` invocation would still
    /// satisfy the refusal test.
    #[test]
    fn init_without_an_object_format_still_succeeds() {
        let scratch = ScratchDirectory::new();
        let command = vec![
            "init".to_owned(),
            scratch.0.to_string_lossy().into_owned(),
            "11111111111111111111111111111111".to_owned(),
            "22222222222222222222222222222222".to_owned(),
        ];
        assert!(matches!(run(&command), Ok(CliOutcome::Initialized(_))));
    }

    #[test]
    fn doctor_opens_only_an_initialized_authority_head() {
        let scratch = ScratchDirectory::new();
        let storage_root = scratch.0.to_string_lossy().into_owned();
        let tenant = "11111111111111111111111111111111".to_owned();
        let repository = "22222222222222222222222222222222".to_owned();
        let init = vec![
            "init".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
        ];
        assert!(matches!(run(&init), Ok(CliOutcome::Initialized(_))));
        let doctor = vec!["doctor".to_owned(), storage_root, tenant, repository];
        assert!(matches!(run(&doctor), Ok(CliOutcome::Doctor(_))));
    }

    /// A doctor sample is parsed in the repository's own hash domain
    /// (frankengit-root-doctrine-x2mv.4.48). A same-width sample passes the
    /// format check and reaches the node's object lookup: here it is refused
    /// as a missing object, not as a format. The other width is the typed
    /// hash-domain refusal, in both directions.
    #[test]
    fn doctor_parses_its_sample_in_the_repository_object_format() {
        for (format, other) in [
            (GitHashAlgorithm::Sha256, GitHashAlgorithm::Sha1),
            (GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256),
        ] {
            let scratch = ScratchDirectory::new();
            let storage_root = scratch.0.join("node").to_string_lossy().into_owned();
            let tenant = "11".repeat(16);
            let repository = "22".repeat(16);
            let init = vec![
                "init".to_owned(),
                storage_root.clone(),
                tenant.clone(),
                repository.clone(),
                format.as_str().to_owned(),
            ];
            assert!(matches!(run(&init), Ok(CliOutcome::Initialized(_))));
            let doctor = |width: usize| {
                run(&[
                    "doctor".to_owned(),
                    storage_root.clone(),
                    tenant.clone(),
                    repository.clone(),
                    "ab".repeat(width),
                ])
            };
            let own_width = if format == GitHashAlgorithm::Sha1 {
                20
            } else {
                32
            };
            let other_width = if other == GitHashAlgorithm::Sha1 {
                20
            } else {
                32
            };
            assert!(
                matches!(doctor(own_width), Err(CliRefusal::Node(_))),
                "a same-domain sample reaches the node's object lookup"
            );
            assert!(matches!(
                doctor(other_width),
                Err(CliRefusal::SampleObjectFormat { repository, sample })
                    if repository == format && sample == other
            ));
        }
    }

    #[test]
    fn doctor_refuses_a_noncanonical_sample_object_before_opening_the_node() {
        let command = vec![
            "doctor".to_owned(),
            "/unused".to_owned(),
            "11111111111111111111111111111111".to_owned(),
            "22222222222222222222222222222222".to_owned(),
            "not-an-object".to_owned(),
        ];
        assert!(matches!(run(&command), Err(CliRefusal::Object(_))));
    }

    #[test]
    fn doctor_joint_budget_flag_reports_conserved_snapshot_and_rejects_duplicate_flag() {
        let scratch = ScratchDirectory::new();
        let storage_root = scratch.0.join("node").to_string_lossy().into_owned();
        let tenant = "11111111111111111111111111111111".to_owned();
        let repository = "22222222222222222222222222222222".to_owned();
        let init = vec![
            "init".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
        ];
        assert!(matches!(run(&init), Ok(CliOutcome::Initialized(_))));

        let doctor = vec![
            "doctor".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            "--joint-budget".to_owned(),
        ];
        match run(&doctor).expect("doctor --joint-budget succeeds") {
            CliOutcome::DoctorWithJointBudget(report) => {
                let jb = report.joint_budget();
                assert!(jb.pool_conserved);
                assert_eq!(jb.total_outstanding_permits, 0);
                assert_eq!(jb.total_queued_waiters, 0);
                assert!(jb.total_capacity.get(fgit_node::Grade::FailureDomainSlots) > 0);
            }
            other => panic!("expected DoctorWithJointBudget, got {other:?}"),
        }

        let dup = vec![
            "doctor".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            "--joint-budget".to_owned(),
            "--joint-budget".to_owned(),
        ];
        assert!(matches!(run(&dup), Err(CliRefusal::Usage)));

        let dup_repair = vec![
            "doctor".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            "--repair-joint-budget".to_owned(),
            "--repair-joint-budget".to_owned(),
        ];
        assert!(matches!(run(&dup_repair), Err(CliRefusal::Usage)));

        // Corrupt/truncate the cross-process ledger (simulating power-loss empty file),
        // confirm doctor reports fail-closed (pool_conserved=false), then repair via
        // `--repair-joint-budget` and confirm quarantined backup + healthy conserved pool!
        let maint = scratch.0.join("node").join("maintenance");
        fs::create_dir_all(&maint).expect("maintenance dir");
        let ledger = maint.join("joint-budget.v1");
        fs::write(&ledger, b"").expect("write empty corrupt ledger");

        match run(&doctor).expect("doctor observes corrupt ledger") {
            CliOutcome::DoctorWithJointBudget(report) => {
                assert!(!report.joint_budget().pool_conserved);
                assert!(report.joint_budget().closed);
            }
            other => panic!("expected DoctorWithJointBudget, got {other:?}"),
        }

        let repair = vec![
            "doctor".to_owned(),
            storage_root,
            tenant,
            repository,
            "--joint-budget".to_owned(),
            "--repair-joint-budget".to_owned(),
        ];
        match run(&repair).expect("doctor --repair-joint-budget rebuilds corrupt ledger") {
            CliOutcome::DoctorWithJointBudgetRecovery { report, recovery } => {
                assert!(recovery.was_rebuilt());
                if let fgit_node::JointBudgetLedgerRecovery::QuarantinedAndRebuilt {
                    quarantine_path,
                    ..
                } = &recovery
                {
                    assert!(quarantine_path.is_file());
                } else {
                    panic!("expected QuarantinedAndRebuilt");
                }
                assert!(report.joint_budget().pool_conserved);
                assert!(!report.joint_budget().closed);
            }
            other => panic!("expected DoctorWithJointBudgetRecovery, got {other:?}"),
        }

        // Running --repair-joint-budget on a healthy ledger is an idempotent no-op!
        match run(&repair).expect("doctor --repair-joint-budget on healthy ledger") {
            CliOutcome::DoctorWithJointBudgetRecovery { report, recovery } => {
                assert!(matches!(
                    recovery,
                    fgit_node::JointBudgetLedgerRecovery::Healthy { .. }
                ));
                assert!(!recovery.was_rebuilt());
                assert!(report.joint_budget().pool_conserved);
            }
            other => panic!("expected DoctorWithJointBudgetRecovery, got {other:?}"),
        }
    }

    #[test]
    fn import_publishes_a_verified_loose_commit_then_doctor_and_export_follow_it() {
        let scratch = ScratchDirectory::new();
        let storage_root = scratch.0.join("node").to_string_lossy().into_owned();
        let source = scratch.0.join("source.git");
        let imported_commit = write_loose_commit_repository(&source);
        let tenant = "11111111111111111111111111111111".to_owned();
        let repository = "22222222222222222222222222222222".to_owned();
        let principal = "33333333333333333333333333333333".to_owned();
        let init = vec![
            "init".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
        ];
        assert!(matches!(run(&init), Ok(CliOutcome::Initialized(_))));

        let import = vec![
            "import".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            principal,
            "one-node-import-fixture".to_owned(),
            source.to_string_lossy().into_owned(),
        ];
        assert!(matches!(
            run(&import),
            Ok(CliOutcome::Imported { command_count: 1 })
        ));
        assert!(matches!(
            run(&import),
            Ok(CliOutcome::Imported { command_count: 1 })
        ));

        let doctor = vec![
            "doctor".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            imported_commit.to_string(),
        ];
        assert!(matches!(run(&doctor), Ok(CliOutcome::Doctor(_))));

        let destination = scratch.0.join("imported.pack");
        let export = vec![
            "export".to_owned(),
            storage_root,
            tenant,
            repository,
            destination.to_string_lossy().into_owned(),
        ];
        let outcome = run(&export).expect("imported authority closure exports as a real pack");
        let CliOutcome::Exported { bytes, .. } = outcome else {
            panic!("export reports a completed imported pack");
        };
        let pack = fs::read(destination).expect("imported pack is visible");
        assert_eq!(pack.len(), bytes);
        assert_eq!(&pack[..4], b"PACK");
    }

    #[test]
    fn at_reads_a_non_latest_decision_from_authenticated_durable_history() {
        let scratch = ScratchDirectory::new();
        let storage_root = scratch.0.join("node").to_string_lossy().into_owned();
        let source = scratch.0.join("source.git");
        let imported_commit = write_loose_commit_repository(&source);
        let tenant = "11111111111111111111111111111111".to_owned();
        let repository = "22222222222222222222222222222222".to_owned();
        let principal = "33333333333333333333333333333333".to_owned();
        let init = vec![
            "init".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
        ];
        assert!(matches!(run(&init), Ok(CliOutcome::Initialized(_))));
        let first_import = vec![
            "import".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            principal.clone(),
            "historical-import-1".to_owned(),
            source.to_string_lossy().into_owned(),
        ];
        assert!(matches!(
            run(&first_import),
            Ok(CliOutcome::Imported { command_count: 1 })
        ));
        let second_import = vec![
            "import".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            principal,
            "historical-import-2".to_owned(),
            source.to_string_lossy().into_owned(),
        ];
        assert!(matches!(
            run(&second_import),
            Err(CliRefusal::ImportRefused(
                fgit_types::RefusalCode::ExpectedOldRefMismatch
            ))
        ));

        let historical_refs = vec![
            "at".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            "decision:1".to_owned(),
            "refs".to_owned(),
        ];
        let CliOutcome::At(AtReport::Refs { position, refs }) =
            run(&historical_refs).expect("authenticated decision history projects")
        else {
            panic!("historical query returns a refs report");
        };
        assert_eq!(position, "decision:1");
        assert_eq!(
            refs,
            vec![("refs/heads/main".to_owned(), imported_commit.to_string())]
        );

        let historical_summary = vec![
            "at".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            "decision:1".to_owned(),
        ];
        let CliOutcome::At(AtReport::Summary { head_id, .. }) =
            run(&historical_summary).expect("historical head identity is reported")
        else {
            panic!("historical query returns a summary report");
        };
        for position in [format!("head:{head_id}"), "sequence:1".to_owned()] {
            let query = vec![
                "at".to_owned(),
                storage_root.clone(),
                tenant.clone(),
                repository.clone(),
                position.clone(),
                "refs".to_owned(),
            ];
            let outcome = run(&query);
            assert!(
                matches!(
                    outcome,
                    Ok(CliOutcome::At(AtReport::Refs { ref refs, .. })) if refs.len() == 1
                ),
                "{position} must resolve through authenticated history: {outcome:?}"
            );
        }

        let node = OneNode::open_existing(
            node_config(&storage_root, &tenant, &repository, None, None)
                .expect("historical node configuration parses"),
        )
        .expect("historical node reopens");
        let request = node.request_context();
        let history = node
            .runtime()
            .block_on(node.snapshot_history_in(&request))
            .expect("authenticated history loads");
        let record = history[0]
            .batch
            .committed_rcrs
            .first()
            .expect("first decision committed the import");
        let commit_id = fgit_codec::body_id(&fgit_codec::CryptoBodyIdentity, record)
            .and_then(|identity| {
                fgit_types::RepositoryCommitId::from_internal_object_id(identity)
                    .map_err(fgit_codec::CodecRefusal::from)
            })
            .expect("committed record identity derives");
        node.shutdown().expect("historical node closes");
        let commit_query = vec![
            "at".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            format!(
                "commit:{}",
                encode_derived_id(commit_id.as_internal_object_id())
            ),
            "refs".to_owned(),
        ];
        assert!(matches!(
            run(&commit_query),
            Ok(CliOutcome::At(AtReport::Refs { ref refs, .. })) if refs.len() == 1
        ));

        let historical_to_latest = vec![
            "at".to_owned(),
            storage_root,
            tenant,
            repository,
            "decision:1".to_owned(),
            "diff".to_owned(),
            "latest".to_owned(),
        ];
        let CliOutcome::At(AtReport::Diff {
            ref_changes_count,
            pr_changes_count,
            ..
        }) = run(&historical_to_latest).expect("both diff endpoints project")
        else {
            panic!("historical diff returns a diff report");
        };
        assert_eq!(ref_changes_count, 0);
        assert_eq!(pr_changes_count, 0);
    }

    #[test]
    fn import_never_reports_an_expected_old_refusal_as_success() {
        let scratch = ScratchDirectory::new();
        let storage_root = scratch.0.join("node").to_string_lossy().into_owned();
        let first_source = scratch.0.join("first.git");
        let second_source = scratch.0.join("second.git");
        write_loose_commit_repository(&first_source);
        write_loose_commit_repository(&second_source);
        let tenant = "11111111111111111111111111111111".to_owned();
        let repository = "22222222222222222222222222222222".to_owned();
        let principal = "33333333333333333333333333333333".to_owned();
        let init = vec![
            "init".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
        ];
        assert!(matches!(run(&init), Ok(CliOutcome::Initialized(_))));

        let first_import = vec![
            "import".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
            principal.clone(),
            "first-import".to_owned(),
            first_source.to_string_lossy().into_owned(),
        ];
        assert!(matches!(
            run(&first_import),
            Ok(CliOutcome::Imported { command_count: 1 })
        ));

        let conflicting_import = vec![
            "import".to_owned(),
            storage_root,
            tenant,
            repository,
            principal,
            "second-import".to_owned(),
            second_source.to_string_lossy().into_owned(),
        ];
        assert!(matches!(
            run(&conflicting_import),
            Err(CliRefusal::ImportRefused(
                fgit_types::RefusalCode::ExpectedOldRefMismatch
            ))
        ));
    }

    #[test]
    fn export_writes_a_new_authority_selected_pack_without_replacing_a_file() {
        let scratch = ScratchDirectory::new();
        let storage_root = scratch.0.to_string_lossy().into_owned();
        let tenant = "11111111111111111111111111111111".to_owned();
        let repository = "22222222222222222222222222222222".to_owned();
        let init = vec![
            "init".to_owned(),
            storage_root.clone(),
            tenant.clone(),
            repository.clone(),
        ];
        assert!(matches!(run(&init), Ok(CliOutcome::Initialized(_))));

        let destination = scratch.0.join("empty.pack");
        let export = vec![
            "export".to_owned(),
            storage_root,
            tenant,
            repository,
            destination.to_string_lossy().into_owned(),
        ];
        let outcome = run(&export).expect("empty canonical closure exports as a real pack");
        let CliOutcome::Exported {
            destination: reported,
            bytes,
        } = outcome
        else {
            panic!("export command reports its completed pack");
        };
        assert_eq!(reported, destination);
        let pack = fs::read(&destination).expect("new export is visible at its requested path");
        assert_eq!(pack.len(), bytes);
        assert_eq!(&pack[..4], b"PACK");
        assert!(matches!(
            run(&export),
            Err(CliRefusal::ExportDestinationExists(existing)) if *existing == destination
        ));
    }
}

#[cfg(test)]
mod command_time_policy_tests {
    use super::parse_command_timeout;
    use std::path::Path;
    use std::time::Duration;

    #[test]
    fn global_timeout_parses_positive_decimal_seconds_only() {
        for (text, expected) in [
            ("300", Duration::from_secs(300)),
            ("1", Duration::from_secs(1)),
            ("0.5", Duration::from_millis(500)),
            ("0.001", Duration::from_millis(1)),
            (".25", Duration::from_millis(250)),
            ("2.000000001", Duration::new(2, 1)),
        ] {
            assert_eq!(
                parse_command_timeout(text).unwrap().duration(),
                expected,
                "{text}"
            );
        }
        // Refused: zero, empty, signs, units, exponent, too many digits.
        for text in [
            "0",
            "0.0",
            "",
            ".",
            "1.",
            "-1",
            "+1",
            "1s",
            "1e3",
            "0.0000000001",
            "1.2.3",
            " 1",
        ] {
            assert!(parse_command_timeout(text).is_err(), "{text:?}");
        }
    }

    /// Every CLI and MCP command takes its deadline from the one policy, never
    /// from the Database class default (frankengit-root-doctrine-x2mv.4.50,
    /// acceptance 3). Test modules may still mint class contexts for fixtures.
    #[test]
    fn no_command_path_mints_the_class_default_context() {
        fn is_cfg_test_attr(trimmed: &str) -> bool {
            trimmed == "#[cfg(test)]"
                || (trimmed.starts_with("#[cfg(all(")
                    && trimmed.ends_with("))]")
                    && trimmed["#[cfg(all(".len()..trimmed.len() - "))]".len()]
                        .split(',')
                        .any(|part| part.trim() == "test"))
        }

        fn parent_gates_test_mod(parent_dir: &Path, mod_name: &str) -> bool {
            let sibling_rs = parent_dir.with_extension("rs");
            let parent_file = if sibling_rs.is_file() {
                sibling_rs
            } else {
                parent_dir.join("mod.rs")
            };
            let Ok(parent) = std::fs::read_to_string(parent_file) else {
                return false;
            };
            let target_decl = format!("mod {mod_name};");
            let mut gated = false;
            for line in parent.lines() {
                let trimmed = line.split("//").next().unwrap().trim();
                if is_cfg_test_attr(trimmed) {
                    gated = true;
                    continue;
                }
                if gated {
                    if trimmed.starts_with("#[") || trimmed.is_empty() {
                        continue;
                    }
                    if trimmed == target_decl {
                        return true;
                    }
                    gated = false;
                }
            }
            false
        }

        fn visit(dir: &Path, offenders: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    // A `tests/` or `*_tests/` directory is skipped only when
                    // its parent module explicitly gates `mod <name>;` under `cfg(test)`.
                    let gated_tests_dir = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| {
                            (name == "tests" || name.ends_with("_tests"))
                                && parent_gates_test_mod(path.parent().unwrap(), name)
                        });
                    if !gated_tests_dir {
                        visit(&path, offenders);
                    }
                    continue;
                }
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if !name.as_bytes().ends_with(b".rs")
                    || name == "tests.rs"
                    || name.as_bytes().ends_with(b"_tests.rs")
                {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                // Skip only the item a `#[cfg(test)]` gates (an inline test
                // module or fixture), tracking braces; production code after
                // it is still scanned.
                let mut skip_depth: Option<i64> = None;
                let mut gated = false;
                for (index, line) in text.lines().enumerate() {
                    let code = line.split("//").next().unwrap();
                    let braces =
                        code.matches('{').count() as i64 - code.matches('}').count() as i64;
                    if let Some(depth) = skip_depth.as_mut() {
                        *depth += braces;
                        if *depth <= 0 {
                            skip_depth = None;
                        }
                        continue;
                    }
                    let trimmed = code.trim();
                    if is_cfg_test_attr(trimmed) {
                        gated = true;
                        continue;
                    }
                    if gated {
                        if trimmed.starts_with("#[") || trimmed.is_empty() {
                            continue;
                        }
                        gated = false;
                        if braces > 0 {
                            skip_depth = Some(braces);
                        }
                        continue;
                    }
                    if code.contains(".request_context()") {
                        offenders.push(format!("{}:{}", path.display(), index + 1));
                    }
                }
            }
        }
        let mut offenders = Vec::new();
        visit(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut offenders,
        );
        assert!(
            offenders.is_empty(),
            "command paths must use fgit_cli::command_request_context: {offenders:?}"
        );
    }

    /// A clock-stopped export names the command clock and the flag that
    /// lengthens it; a size refusal of the same export does not, because a
    /// longer clock cannot fix it (frankengit-oyq1).
    #[test]
    fn export_deadline_refusal_names_the_command_clock_and_a_size_refusal_does_not() {
        use super::{CliRefusal, command_timeout_duration, decimal_seconds};
        use fgit_node::NodePackMaterializationRefusal;
        use fgit_pack::{PackError, PackWriteError};

        let refusal = |error| {
            CliRefusal::ExportMaterialization(Box::new(NodePackMaterializationRefusal::Pack(
                Box::new(PackWriteError::Pack(error)),
            )))
            .to_string()
        };
        let clock = refusal(PackError::DeadlineExceeded);
        assert!(
            clock.starts_with("cannot materialize authority-selected export: "),
            "{clock}"
        );
        assert!(
            clock.contains(&format!(
                "the command clock ({} s) ran out",
                decimal_seconds(command_timeout_duration())
            )),
            "{clock}"
        );
        assert!(
            clock.ends_with("fg --timeout-secs <seconds> export ..."),
            "{clock}"
        );

        let size = refusal(PackError::TotalExpandedLimit {
            actual: 2,
            limit: 1,
        });
        assert!(
            size.starts_with("cannot materialize authority-selected export: "),
            "{size}"
        );
        assert!(!size.contains("--timeout-secs"), "{size}");
        assert!(!size.contains("command clock"), "{size}");
    }

    /// The clock in that refusal is the operator's own `--timeout-secs`
    /// value, not truncated to whole seconds: `0.5` used to print as `0 s`
    /// and `1.9` as `1 s`. Each rendering parses back to the same clock.
    #[test]
    fn the_export_clock_is_reported_in_exact_decimal_seconds() {
        use super::{decimal_seconds, parse_command_timeout};
        use std::time::Duration;

        for (selected, shown) in [
            ("300", "300"),
            ("0.5", "0.5"),
            ("1.9", "1.9"),
            ("0.001", "0.001"),
            ("2.500", "2.5"),
            ("7.000000001", "7.000000001"),
            (".25", "0.25"),
        ] {
            let clock = parse_command_timeout(selected).expect(selected).duration();
            assert_eq!(decimal_seconds(clock), shown, "--timeout-secs {selected}");
            assert_eq!(
                parse_command_timeout(shown).expect(shown).duration(),
                clock,
                "{shown} parses back to the selected clock"
            );
        }
        assert_eq!(decimal_seconds(Duration::from_secs(300)), "300");
    }

    /// An export over its pack envelope or its per-object limit names
    /// `fg export`'s own flag. It used to tell the operator to raise
    /// `fg serve --pack-max-expanded-mib` (or `--pack-max-blob-mib`), a server
    /// the export never ran (asupersync full-history export, 2026-12-10). The
    /// same refusal served to a clone keeps the serving remedy.
    #[test]
    fn export_envelope_refusal_names_the_export_flag_not_the_server() {
        use super::CliRefusal;
        use fgit_node::NodePackMaterializationRefusal;
        use fgit_pack::{PackError, PackWriteError};

        let export = |text: &str| format!("cannot materialize authority-selected export: {text}");
        for (error, served, exported) in [
            (
                PackWriteError::Pack(PackError::TotalExpandedLimit {
                    actual: 17_191_866_583,
                    limit: 16384 << 20,
                }),
                "pack needs 17191866583 bytes of objects, over this server's upload envelope \
                 (16384 MiB of objects); the operator can raise it with fg serve \
                 --pack-max-expanded-mib",
                "pack needs 17191866583 bytes of objects, over this export's pack envelope \
                 (16384 MiB of objects); the operator can raise it with fg export ... \
                 --pack-max-expanded-mib <MiB>",
            ),
            (
                PackWriteError::OutputLimit {
                    attempted: 3 << 20,
                    limit: 2 << 20,
                },
                "pack needs 3 MiB of pack output, over this server's upload envelope (2 MiB of \
                 pack output); the operator can raise it with fg serve --pack-max-expanded-mib",
                "pack needs 3 MiB of pack output, over this export's pack envelope (2 MiB of \
                 pack output); the operator can raise it with fg export ... \
                 --pack-max-expanded-mib <MiB>",
            ),
            (
                PackWriteError::Pack(PackError::ObjectSizeLimit {
                    actual: 40 << 20,
                    limit: 32 << 20,
                }),
                "an object of 40 MiB is over this server's per-object limit (32 MiB); the \
                 operator can raise the blob limit with fg serve --pack-max-blob-mib",
                "an object of 40 MiB is over this export's per-object limit (32 MiB); the \
                 operator can raise the blob limit with fg export ... --pack-max-blob-mib <MiB>",
            ),
        ] {
            let node = NodePackMaterializationRefusal::Pack(Box::new(error));
            assert_eq!(node.to_string(), served);
            assert_eq!(
                CliRefusal::ExportMaterialization(Box::new(node)).to_string(),
                export(exported)
            );
        }
    }
}
