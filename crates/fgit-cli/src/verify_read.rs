//! Verify complete native blob content against an independently supplied head.
//! Fetching an envelope never establishes the head that the user trusts.

mod floor;
mod http;
mod options;
#[cfg(test)]
mod tests;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

use fgit_types::RepositoryAuthorityHeadId;
use fgit_verified_read::blob::{
    MAX_VERIFIED_BLOB_FRAME_BYTES, decode_verified_blob_envelope, verify_blob_against_head_while,
};
use options::{Input, Options};

const USAGE: &str = "usage: fg [--timeout-secs <seconds>] verify-read
  (--input <proof-file> | --url <http://numeric-loopback:port/repository-route>)
  --trusted-head <alg:algorithm:lowercase-digest>
  (--ref <full-ref> | --ref-hex <raw-ref-hex>)
  (--path <relative-path> | --path-hex <raw-path-hex>)
  [--token-file <file>] [--output <new-file>]
  [--head-floor <file> [--accept-unproven-ancestry]]

The head commitment MUST come from an independently trusted source. The server's
reply cannot choose it. Verification checks that head, its selected configuration,
the exact reference inclusion proof, and every native commit/tree/blob identity
along the requested path. Whole proof and object verification precede output.

Optional client-side freshness tracking (--head-floor <file>): records the newest
verified head per repository atomically and enforces monotonic ancestry via the
shared head-chain guard. Older heads (rollback/backup restore) and forked heads
are refused with both head IDs. Multi-step jumps verify the server head chain
when available; otherwise they refuse with \"newer, ancestry not proven\" and leave
the floor unchanged unless --accept-unproven-ancestry is supplied explicitly.

URL mode uses the authenticated source-read endpoint, requires --token-file,
and accepts numeric loopback HTTP only, matching fg serve-http. No redirects,
DNS, HTTPS downgrade, ambient credentials, or automatic head discovery.
Token files accept ordinary read tokens or canonical fgagent_ bearers. Sponsored
credentials require the independent source-verified-read grant at the server;
source-read does not grant proof disclosure.
Input mode reads a bounded regular canonical proof file and uses no network.

Default output is the exact verified blob bytes on stdout. --output publishes a
new regular file without replacing an existing path, then emits a JSON receipt
including the verified repository root_layout and proof capabilities.
Symlink blobs are emitted as their literal target bytes; no symlink is followed
or created. Legacy root-layout repositories return verified_blob_layout_unavailable
and cannot serve these proofs; select --root-layout ref-merkle-v2 or
authority-object-merkle-v2 explicitly when creating a NEW repository with fg init.
Stale historical heads return snapshot_moved; unknown/fabricated heads return
unknown_trusted_head. Path absence is not proven in any layout yet.
Limits: 16 MiB blob, 16 MiB commit/tree proof data, 64 path components, 100,000
tree entries. HTTP request targets are limited to 4,096 encoded bytes, including
the route, hex reference/path, and head pin; oversize URLs refuse before connect.
Exit 0: verified and written; 2: typed refusal or output failure.";

#[derive(Debug)]
pub struct Error {
    pub(super) kind: &'static str,
    pub(super) server_code: Option<String>,
    pub(super) detail: String,
    verified: bool,
    output_state: &'static str,
}
impl Error {
    fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            server_code: None,
            detail: detail.into(),
            verified: false,
            output_state: "none",
        }
    }
    fn with_server_code(
        kind: &'static str,
        server_code: Option<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            server_code,
            detail: detail.into(),
            verified: false,
            output_state: "none",
        }
    }
    fn after_verification(
        kind: &'static str,
        detail: impl Into<String>,
        output_state: &'static str,
    ) -> Self {
        Self {
            kind,
            server_code: None,
            detail: detail.into(),
            verified: true,
            output_state,
        }
    }
}
pub fn error_json(error: &Error) -> String {
    let server_code_field = error
        .server_code
        .as_deref()
        .map_or_else(String::new, |code| {
            format!(
                ",\"server_code\":{}",
                crate::publication_support::quote(code)
            )
        });
    format!(
        "{{\"type\":\"verified_read_error\",\"schema_version\":1,\"verified\":{},\"output_state\":{},\"code\":{}{server_code_field},\"error\":{}}}",
        error.verified,
        crate::publication_support::quote(error.output_state),
        crate::publication_support::quote(error.kind),
        crate::publication_support::quote(&error.detail)
    )
}

pub fn run(arguments: &[String]) -> Result<(), Error> {
    if arguments == ["--help"] {
        return writeln!(std::io::stdout().lock(), "{USAGE}")
            .map_err(|error| Error::new("output_failed", error.to_string()));
    }
    let options = options::parse(arguments)?;
    let deadline = Instant::now()
        .checked_add(fgit_cli::command_timeout_duration())
        .ok_or_else(|| Error::new("invalid_deadline", "command timeout is not representable"))?;
    let (bytes, resolved_token) = match &options.input {
        Input::File(path) => (
            read_regular(
                path,
                MAX_VERIFIED_BLOB_FRAME_BYTES,
                "proof_file",
                false,
                deadline,
            )?,
            None,
        ),
        Input::Http(url) => {
            let tok = token(
                options.token.as_deref().ok_or_else(|| {
                    Error::new("token_required", "HTTP proof fetch requires --token-file")
                })?,
                deadline,
            )?;
            let fetched = http::fetch(url, &tok, &options, deadline)?;
            (fetched, Some(tok))
        }
    };
    publish_verified_with_chain(
        &options,
        &bytes,
        deadline,
        &|| Instant::now() < deadline,
        &mut |from_head, to_head| match (&options.input, resolved_token.as_deref()) {
            (Input::Http(url), Some(tok)) => {
                http::fetch_head_chain(url, tok, from_head, to_head, deadline)
            }
            _ => http::HeadChainFetch::Unavailable(
                "offline proof file mode cannot query a server for intermediate heads".to_owned(),
            ),
        },
        &mut std::io::stdout().lock(),
    )
}

#[cfg(test)]
fn publish_verified(
    options: &Options,
    bytes: &[u8],
    deadline: Instant,
    output: &mut impl Write,
) -> Result<(), Error> {
    publish_verified_while(options, bytes, &|| Instant::now() < deadline, output)
}

#[cfg(test)]
fn publish_verified_while(
    options: &Options,
    bytes: &[u8],
    live: &dyn Fn() -> bool,
    output: &mut impl Write,
) -> Result<(), Error> {
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    publish_verified_with_chain(
        options,
        bytes,
        deadline,
        live,
        &mut |_, _| {
            http::HeadChainFetch::Unavailable(
                "offline proof verification has no server head-chain channel".to_owned(),
            )
        },
        output,
    )
}

fn publish_verified_with_chain(
    options: &Options,
    bytes: &[u8],
    deadline: Instant,
    live: &dyn Fn() -> bool,
    fetch_chain: &mut dyn FnMut(
        RepositoryAuthorityHeadId,
        RepositoryAuthorityHeadId,
    ) -> http::HeadChainFetch,
    output: &mut impl Write,
) -> Result<(), Error> {
    if !live() {
        return Err(Error::new("deadline_exceeded", "proof deadline expired"));
    }
    let envelope = decode_verified_blob_envelope(bytes)
        .map_err(|error| Error::new("invalid_envelope", error.to_string()))?;
    let verified = verify_blob_against_head_while(
        options.head,
        &options.reference,
        &options.path,
        &envelope,
        live,
    )
    .map_err(|error| Error::new("verification_refused", error.to_string()))?;
    let floor_verdict = if let Some(floor_path) = options.head_floor.as_deref() {
        Some(floor::check_and_update_floor(
            floor_path,
            envelope.head(),
            options.accept_unproven_ancestry,
            deadline,
            |from_head, to_head| fetch_chain(from_head, to_head),
        )?)
    } else {
        None
    };
    if !live() {
        return Err(Error::after_verification(
            "deadline_exceeded",
            "proof deadline expired before output",
            "not_published",
        ));
    }
    let layout = envelope.root_layout();
    let layout_name = fgit_cli::root_layout_cli_name(layout);
    let capabilities = fgit_cli::root_layout_verified_read_summary(layout);
    if let Some(destination) = &options.output {
        fgit_cli::write_new_export_while(destination, verified.bytes, live).map_err(|error| {
            let state = if matches!(error, fgit_cli::CliRefusal::ExportVisibleCleanup { .. }) {
                "published"
            } else {
                "not_published"
            };
            let code = match &error {
                fgit_cli::CliRefusal::ExportFile { source, .. }
                | fgit_cli::CliRefusal::ExportFileCleanup { source, .. }
                    if source.kind() == std::io::ErrorKind::TimedOut =>
                {
                    "deadline_exceeded"
                }
                _ => "output_failed",
            };
            Error::after_verification(code, error.to_string(), state)
        })?;
        output_checkpoint(live, "published")?;
        let floor_field = match &floor_verdict {
            Some(verdict) => format!(
                ",\"head_floor_status\":{}",
                crate::publication_support::quote(verdict.status_tag())
            ),
            None => ",\"head_floor_status\":\"untracked_no_history\"".to_owned(),
        };
        writeln!(output,
            "{{\"type\":\"verified_blob\",\"schema_version\":1,\"verified\":true,\"output_state\":\"published\",\"source_head\":{},\"source_commit\":{},\"object_id\":{},\"kind\":{},\"bytes\":{},\"root_layout\":{},\"verified_read_capabilities\":{},\"path_absence_proven\":false{floor_field},\"output\":{}}}",
            crate::publication_support::quote(&head_token(verified.source_head)),
            crate::publication_support::quote(&verified.source_commit.to_string()),
            crate::publication_support::quote(&verified.object_id.to_string()),
            crate::publication_support::quote(verified.kind.as_str()), verified.bytes.len(),
            crate::publication_support::quote(layout_name),
            crate::publication_support::quote(capabilities),
            crate::publication_support::quote(&destination.display().to_string()))
            .map_err(|error| Error::after_verification("output_receipt_failed", format!("verified file was published; receipt write failed: {error}"), "published"))?;
        output_checkpoint(live, "published")?;
        output.flush().map_err(|error| {
            Error::after_verification(
                "output_receipt_failed",
                format!("verified file was published; receipt flush failed: {error}"),
                "published",
            )
        })?;
        output_checkpoint(live, "published")?;
    } else {
        if let Some(floor::FloorVerdict::FirstSeenNoHistory { head_id, .. }) = floor_verdict {
            let _ = writeln!(
                std::io::stderr().lock(),
                "head_floor: no prior history for this repository; recorded {}",
                head_token(head_id)
            );
        }
        for chunk in verified.bytes.chunks(64 * 1024) {
            output_checkpoint(live, "partial_or_unwritten")?;
            output.write_all(chunk).map_err(|error| {
                Error::after_verification(
                    "output_failed",
                    error.to_string(),
                    "partial_or_unwritten",
                )
            })?;
        }
        output_checkpoint(live, "partial_or_unwritten")?;
        output.flush().map_err(|error| {
            Error::after_verification("output_failed", error.to_string(), "partial_or_unwritten")
        })?;
        output_checkpoint(live, "partial_or_unwritten")?;
    }
    Ok(())
}

fn output_checkpoint(live: &dyn Fn() -> bool, state: &'static str) -> Result<(), Error> {
    if live() {
        Ok(())
    } else {
        Err(Error::after_verification(
            "deadline_exceeded",
            "verified output exceeded the command deadline",
            state,
        ))
    }
}

pub fn read_regular(
    path: &Path,
    maximum: usize,
    kind: &'static str,
    private: bool,
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
    let metadata =
        fs::symlink_metadata(path).map_err(|error| Error::new(kind, error.to_string()))?;
    if !metadata.is_file() || metadata.len() > maximum as u64 {
        return Err(Error::new(
            kind,
            "input must be a bounded regular file, not a symlink or device",
        ));
    }
    let mut file = File::open(path).map_err(|error| Error::new(kind, error.to_string()))?;
    let opened = file
        .metadata()
        .map_err(|error| Error::new(kind, error.to_string()))?;
    stable_file(&metadata, &opened, private, kind)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(opened.len() as usize)
        .map_err(|_| Error::new(kind, "cannot reserve bounded regular file"))?;
    let mut chunk = vec![0_u8; 64 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err(Error::new(
                "deadline_exceeded",
                "regular file read exceeded the command deadline",
            ));
        }
        let wanted = (maximum + 1 - bytes.len()).min(chunk.len());
        let length = file
            .read(&mut chunk[..wanted])
            .map_err(|error| Error::new(kind, error.to_string()))?;
        if length == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..length]);
        if bytes.len() > maximum {
            return Err(Error::new(kind, "input exceeded its byte bound"));
        }
    }
    stable_file(
        &opened,
        &file
            .metadata()
            .map_err(|error| Error::new(kind, error.to_string()))?,
        private,
        kind,
    )?;
    stable_file(
        &opened,
        &fs::symlink_metadata(path).map_err(|error| Error::new(kind, error.to_string()))?,
        private,
        kind,
    )?;
    if bytes.len() as u64 != opened.len() {
        return Err(Error::new(kind, "input changed while reading"));
    }
    Ok(bytes)
}

fn stable_file(
    before: &fs::Metadata,
    after: &fs::Metadata,
    private: bool,
    kind: &'static str,
) -> Result<(), Error> {
    if !before.is_file()
        || !after.is_file()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(Error::new(kind, "input changed while reading"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
            || (private && (before.mode() & 0o077 != 0 || after.mode() & 0o077 != 0))
        {
            return Err(Error::new(
                kind,
                "input identity changed or credential file is not private (mode 0600 required)",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

fn token(path: &Path, deadline: Instant) -> Result<String, Error> {
    let maximum = fgit_node::agent_credentials::TOKEN_PREFIX.len() + 64 + 2;
    let bytes = read_regular(path, maximum, "credential_file", true, deadline)?;
    let token = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(&bytes);
    let ordinary = token.len() == 64
        && token
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte));
    if !ordinary && !fgit_node::agent_credentials::valid_agent_credential_token(token) {
        return Err(Error::new(
            "credential_file",
            "token file must contain an ordinary 64-character lowercase hexadecimal token or canonical fgagent_ bearer and at most one final LF or CRLF",
        ));
    }
    String::from_utf8(token.to_vec())
        .map_err(|_| Error::new("credential_file", "invalid token encoding"))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}
