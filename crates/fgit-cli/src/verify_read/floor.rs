//! Client-side monotonic head-floor record file for `fg verify-read`
//! (`frankengit-verified-read-default-honesty-wtnrm`).
//!
//! Freshness cannot be established from a single proof in isolation because an
//! untrusted server can replay an older head and genuine proofs committed under
//! that head. When `--head-floor <file>` is supplied, this module remembers the
//! newest verified [`RepositoryAuthorityHeadBody`] per `(tenant_id, repository_id)`
//! and enforces monotonicity and continuity through the single existing guard
//! [`fgit_node::enforce_head_floor_with_profile`].

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fgit_authority::authority_head_identity;
use fgit_codec::{DecodeLimits, RepositoryAuthorityHeadBody, decode_body, encode_body};
use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_node::{DeploymentProfile, enforce_head_floor_with_profile};
use fgit_types::RepositoryAuthorityHeadId;
use fgit_verified_read::freshness::{FreshnessRefusal, FreshnessVerdict, HeadChainFloor};

use super::http::HeadChainFetch;
use super::{Error, head_token, hex};

const FLOOR_SCHEMA: &str = "frankengit.verified-read-head-floor.v1";
const REPO_KEY_DOMAIN: &[u8] = b"frankengit.verified-read-head-floor.repo-key.v1\0";
const MAX_FLOOR_FILE_BYTES: u64 = 256 * 1024;
const MAX_FLOOR_ENTRIES: usize = 4096;
const MAX_HEAD_BODY_BYTES: usize = 8 * 1024;
/// Maximum number of bounded `MAX_VERIFIED_HEAD_CHAIN_HOPS` (256-hop) parts
/// `fg verify-read` will fetch in one invocation to bridge a multi-step gap
/// (`16 * 256 = 4,096` hops max per read).
const MAX_HEAD_CHAIN_PARTS: usize = 16;
const MAX_MULTI_PART_HEAD_CHAIN_HOPS: usize =
    MAX_HEAD_CHAIN_PARTS * fgit_node::MAX_VERIFIED_HEAD_CHAIN_HOPS;
/// Dedicated JSON parser limits for the client-side `--head-floor` record so
/// every record accepted by [`write_floor_entries_atomic`] up to
/// [`MAX_FLOOR_FILE_BYTES`] and [`MAX_FLOOR_ENTRIES`] reads back cleanly
/// instead of failing at `fgit_schema::json::REQUEST_LIMITS` (64 KiB / 256 items).
const FLOOR_JSON_LIMITS: fgit_schema::json::Limits = fgit_schema::json::Limits {
    input: MAX_FLOOR_FILE_BYTES as usize,
    depth: 8,
    nodes: 16 + MAX_FLOOR_ENTRIES * 4,
    items: MAX_FLOOR_ENTRIES,
    string: MAX_HEAD_BODY_BYTES * 2,
};

static NEXT_TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

/// Result of checking an offered verified head against the optional client-side
/// floor file and atomically recording any accepted advance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum FloorVerdict {
    /// No prior record existed for this repository; the head is now recorded.
    FirstSeenNoHistory {
        head_id: RepositoryAuthorityHeadId,
        generation: u64,
    },
    /// Same generation and exact head identity as the recorded floor.
    Reaffirmed {
        head_id: RepositoryAuthorityHeadId,
        generation: u64,
    },
    /// Verified uninterrupted predecessor chain from the recorded floor to this
    /// newer head (either direct 1-step predecessor or server-supplied chain
    /// verified hop-by-hop through `enforce_head_floor_with_profile`).
    Advanced {
        previous_head_id: RepositoryAuthorityHeadId,
        head_id: RepositoryAuthorityHeadId,
        generation: u64,
        chain_hops: usize,
    },
    /// Newer generation whose intermediate chain could not be proven, explicitly
    /// accepted because the operator passed `--accept-unproven-ancestry`.
    AcceptedUnprovenAncestry {
        previous_head_id: RepositoryAuthorityHeadId,
        head_id: RepositoryAuthorityHeadId,
        generation: u64,
    },
}

impl FloorVerdict {
    #[must_use]
    pub(super) const fn status_tag(&self) -> &'static str {
        match self {
            Self::FirstSeenNoHistory { .. } => "first_seen_no_history",
            Self::Reaffirmed { .. } => "reaffirmed",
            Self::Advanced { .. } => "advanced",
            Self::AcceptedUnprovenAncestry { .. } => "accepted_unproven_ancestry",
        }
    }
}

#[derive(Clone, Debug)]
struct FloorEntry {
    generation: u64,
    head_id: RepositoryAuthorityHeadId,
    body: RepositoryAuthorityHeadBody,
    body_bytes: Vec<u8>,
}

/// Stable domain-separated per-repository lookup key (`repository_id`).
///
/// Keying strictly by `repository_id` ensures a server that wipes and
/// re-initializes the repository with a fresh genesis head under the same
/// repository ID still hits the recorded floor and is refused as a fork or
/// rollback rather than treated as first use.
fn repo_key_hex(head: &RepositoryAuthorityHeadBody) -> String {
    let mut hasher = Sha256Hasher::new();
    hasher.update(REPO_KEY_DOMAIN);
    hasher.update(head.repository_id.as_bytes());
    hex(&hasher.finish())
}

fn corrupt_floor_error(path: &Path, detail: impl std::fmt::Display) -> Error {
    Error::new(
        "head_floor_corrupt",
        format!(
            "head-floor record {} is corrupt or unreadable ({detail}); verify the repository's current head independently, then remove or replace the damaged head-floor file before retrying",
            path.display()
        ),
    )
}

fn floor_lock_path(path: &Path) -> Result<PathBuf, Error> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| {
            Error::new(
                "invalid_head_floor",
                "--head-floor path must be valid UTF-8",
            )
        })?;
    Ok(parent.join(format!(".{name}.lock")))
}

fn acquire_floor_lock(path: &Path, deadline: Instant) -> Result<File, Error> {
    let lock_path = floor_lock_path(path)?;
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && !meta.file_type().is_file()
    {
        return Err(corrupt_floor_error(
            path,
            "sibling head-floor lock path is not a regular file",
        ));
    }
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock_file = options
        .open(&lock_path)
        .map_err(|error| corrupt_floor_error(path, format!("cannot open lock file: {error}")))?;
    loop {
        match lock_file.try_lock() {
            Ok(()) => return Ok(lock_file),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(Error::new(
                        "deadline_exceeded",
                        "timed out waiting for exclusive lock on head-floor record",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(corrupt_floor_error(
                    path,
                    format!("cannot lock head-floor file: {error}"),
                ));
            }
        }
    }
}

fn decode_hex_bytes(text: &str, max_bytes: usize) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) || text.len() > max_bytes * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => return None,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => return None,
        };
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn load_floor_entries(path: &Path) -> Result<BTreeMap<String, FloorEntry>, Error> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(corrupt_floor_error(path, error)),
    };
    if !metadata.file_type().is_file() {
        return Err(corrupt_floor_error(
            path,
            "path must be a regular file, not a symlink, directory, or device",
        ));
    }
    if metadata.len() == 0 || metadata.len() > MAX_FLOOR_FILE_BYTES {
        return Err(corrupt_floor_error(
            path,
            format!(
                "file size {} is empty or exceeds the {MAX_FLOOR_FILE_BYTES}-byte limit",
                metadata.len()
            ),
        ));
    }
    let mut file = File::open(path).map_err(|error| corrupt_floor_error(path, error))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(usize::try_from(metadata.len()).unwrap_or(0))
        .map_err(|_| corrupt_floor_error(path, "cannot reserve head-floor bytes"))?;
    file.read_to_end(&mut bytes)
        .map_err(|error| corrupt_floor_error(path, error))?;
    if bytes.len() as u64 > MAX_FLOOR_FILE_BYTES {
        return Err(corrupt_floor_error(path, "file grew beyond byte limit"));
    }
    parse_floor_json(path, &bytes)
}

fn parse_floor_json(path: &Path, bytes: &[u8]) -> Result<BTreeMap<String, FloorEntry>, Error> {
    let parsed = fgit_schema::json::parse_with(bytes, FLOOR_JSON_LIMITS)
        .map_err(|error| corrupt_floor_error(path, format!("invalid JSON: {error}")))?;
    let fgit_schema::json::Value::Object(root) = parsed else {
        return Err(corrupt_floor_error(
            path,
            "top-level value must be an object",
        ));
    };
    if root.len() != 3 {
        return Err(corrupt_floor_error(
            path,
            "unexpected top-level field count",
        ));
    }
    match root.get("schema") {
        Some(fgit_schema::json::Value::String(schema)) if schema == FLOOR_SCHEMA => {}
        _ => {
            return Err(corrupt_floor_error(
                path,
                format!("schema must equal {FLOOR_SCHEMA}"),
            ));
        }
    }
    match root.get("schema_version") {
        Some(fgit_schema::json::Value::Number(version)) if version == "1" => {}
        _ => return Err(corrupt_floor_error(path, "schema_version must equal 1")),
    }
    let Some(fgit_schema::json::Value::Object(raw_entries)) = root.get("entries") else {
        return Err(corrupt_floor_error(path, "entries must be an object"));
    };
    if raw_entries.len() > MAX_FLOOR_ENTRIES {
        return Err(corrupt_floor_error(
            path,
            format!("entries exceed limit {MAX_FLOOR_ENTRIES}"),
        ));
    }
    let mut entries = BTreeMap::new();
    for (repo_key, value) in raw_entries {
        if repo_key.len() != 64
            || !repo_key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(corrupt_floor_error(path, "invalid repository key format"));
        }
        let fgit_schema::json::Value::Object(fields) = value else {
            return Err(corrupt_floor_error(path, "entry must be an object"));
        };
        if fields.len() != 3 {
            return Err(corrupt_floor_error(path, "unexpected entry field count"));
        }
        let Some(fgit_schema::json::Value::Number(gen_str)) = fields.get("generation") else {
            return Err(corrupt_floor_error(path, "missing numeric generation"));
        };
        let generation: u64 = gen_str
            .parse()
            .map_err(|_| corrupt_floor_error(path, "invalid u64 generation"))?;
        let Some(fgit_schema::json::Value::String(head_id_str)) = fields.get("head_id") else {
            return Err(corrupt_floor_error(path, "missing string head_id"));
        };
        let Some(fgit_schema::json::Value::String(body_hex)) = fields.get("head_body_hex") else {
            return Err(corrupt_floor_error(path, "missing string head_body_hex"));
        };
        let body_bytes = decode_hex_bytes(body_hex, MAX_HEAD_BODY_BYTES)
            .ok_or_else(|| corrupt_floor_error(path, "invalid head_body_hex"))?;
        let body: RepositoryAuthorityHeadBody = decode_body(&body_bytes, DecodeLimits::DEFAULT)
            .map_err(|error| {
                corrupt_floor_error(path, format!("invalid canonical head body: {error}"))
            })?;
        let derived_id = authority_head_identity(&body).map_err(|error| {
            corrupt_floor_error(path, format!("cannot re-identify head body: {error}"))
        })?;
        if head_token(derived_id) != *head_id_str {
            return Err(corrupt_floor_error(
                path,
                "head_id does not match canonical head_body_hex digest",
            ));
        }
        if body.generation.get() != generation {
            return Err(corrupt_floor_error(
                path,
                "generation field does not match canonical head body",
            ));
        }
        if repo_key_hex(&body) != *repo_key {
            return Err(corrupt_floor_error(
                path,
                "entry key does not match canonical head repository coordinates",
            ));
        }
        entries.insert(
            repo_key.clone(),
            FloorEntry {
                generation,
                head_id: derived_id,
                body,
                body_bytes,
            },
        );
    }
    Ok(entries)
}

fn serialize_floor_entries(entries: &BTreeMap<String, FloorEntry>) -> String {
    let mut out = format!("{{\"schema\":\"{FLOOR_SCHEMA}\",\"schema_version\":1,\"entries\":{{");
    for (idx, (repo_key, entry)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(repo_key);
        out.push_str("\":{\"generation\":");
        out.push_str(&entry.generation.to_string());
        out.push_str(",\"head_id\":\"");
        out.push_str(&head_token(entry.head_id));
        out.push_str("\",\"head_body_hex\":\"");
        out.push_str(&hex(&entry.body_bytes));
        out.push_str("\"}");
    }
    out.push_str("}}\n");
    out
}

fn write_floor_entries_atomic(
    path: &Path,
    entries: &BTreeMap<String, FloorEntry>,
) -> Result<(), Error> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| {
            Error::new(
                "invalid_head_floor",
                "--head-floor path must be valid UTF-8",
            )
        })?;
    if entries.len() > MAX_FLOOR_ENTRIES {
        return Err(Error::new(
            "head_floor_limit",
            format!(
                "head-floor record {} is full ({} repositories exceeds the {MAX_FLOOR_ENTRIES}-entry limit); existing head-floor record was left unchanged — use a separate --head-floor file for additional repositories",
                path.display(),
                entries.len()
            ),
        ));
    }
    let serialized = serialize_floor_entries(entries);
    if serialized.len() as u64 > MAX_FLOOR_FILE_BYTES {
        return Err(Error::new(
            "head_floor_limit",
            format!(
                "head-floor record {} is full ({} bytes exceeds the {MAX_FLOOR_FILE_BYTES}-byte limit); existing head-floor record was left unchanged — use a separate --head-floor file for additional repositories",
                path.display(),
                serialized.len()
            ),
        ));
    }
    // Fail closed BEFORE touching disk if the serialized record would not be
    // readable back through the exact floor parser, preserving the prior file.
    match parse_floor_json(path, serialized.as_bytes()) {
        Ok(roundtrip) if roundtrip.len() == entries.len() => {}
        Ok(_) | Err(_) => {
            return Err(Error::new(
                "head_floor_limit",
                format!(
                    "head-floor record {} cannot be written within reader limits; existing head-floor record was left unchanged — use a separate --head-floor file for additional repositories",
                    path.display()
                ),
            ));
        }
    }
    let nonce = NEXT_TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".{file_name}.tmp.{}.{nonce}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write_result = (|| -> std::io::Result<()> {
        let mut temp_file = options.open(&temp_path)?;
        temp_file.write_all(serialized.as_bytes())?;
        temp_file.sync_all()?;
        drop(temp_file);
        fs::rename(&temp_path, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(Error::new(
            "head_floor_write_failed",
            format!(
                "failed to atomically update head-floor record {}: {error}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Verifies `offered_head` against the client's recorded floor at `path` using
/// the single production guard [`fgit_node::enforce_head_floor_with_profile`],
/// atomically updating the floor on first sight or proven advance.
pub(super) fn check_and_update_floor<F>(
    path: &Path,
    offered_head: &RepositoryAuthorityHeadBody,
    accept_unproven_ancestry: bool,
    deadline: Instant,
    mut fetch_chain: F,
) -> Result<FloorVerdict, Error>
where
    F: FnMut(RepositoryAuthorityHeadId, RepositoryAuthorityHeadId) -> HeadChainFetch,
{
    let offered_id = authority_head_identity(offered_head).map_err(|error| {
        Error::new(
            "verification_refused",
            format!("cannot identify verified head body: {error}"),
        )
    })?;
    let offered_body_bytes = encode_body(offered_head).map_err(|error| {
        Error::new(
            "verification_refused",
            format!("cannot encode verified head body: {error}"),
        )
    })?;
    let _lock = acquire_floor_lock(path, deadline)?;
    let mut entries = load_floor_entries(path)?;
    let key = repo_key_hex(offered_head);
    let offered_tok = head_token(offered_id);

    let Some(recorded) = entries.get(&key).cloned() else {
        if entries.len() >= MAX_FLOOR_ENTRIES {
            return Err(Error::new(
                "head_floor_limit",
                "head-floor record reached the maximum number of tracked repositories",
            ));
        }
        entries.insert(
            key,
            FloorEntry {
                generation: offered_head.generation.get(),
                head_id: offered_id,
                body: offered_head.clone(),
                body_bytes: offered_body_bytes,
            },
        );
        write_floor_entries_atomic(path, &entries)?;
        return Ok(FloorVerdict::FirstSeenNoHistory {
            head_id: offered_id,
            generation: offered_head.generation.get(),
        });
    };

    let recorded_tok = head_token(recorded.head_id);
    let mut floor = HeadChainFloor::anchored_to(&recorded.body)
        .map_err(|error| corrupt_floor_error(path, error))?;
    // Production caller of the single shared freshness guard (`DEG-012`).
    match enforce_head_floor_with_profile(DeploymentProfile::Embedded, &mut floor, offered_head) {
        Ok(FreshnessVerdict::Reaffirms) => Ok(FloorVerdict::Reaffirmed {
            head_id: offered_id,
            generation: offered_head.generation.get(),
        }),
        Ok(FreshnessVerdict::Advances { to }) => {
            entries.insert(
                key,
                FloorEntry {
                    generation: to.get(),
                    head_id: offered_id,
                    body: offered_head.clone(),
                    body_bytes: offered_body_bytes,
                },
            );
            write_floor_entries_atomic(path, &entries)?;
            Ok(FloorVerdict::Advanced {
                previous_head_id: recorded.head_id,
                head_id: offered_id,
                generation: to.get(),
                chain_hops: 1,
            })
        }
        Ok(FreshnessVerdict::AdvancesAcrossUnverifiedGap { from, to }) => {
            match fetch_multi_part_head_chain(&recorded, offered_id, offered_head, &mut fetch_chain)
            {
                HeadChainFetch::Chain(raw_bodies) if !raw_bodies.is_empty() => {
                    verify_chain_through_guard(&recorded, offered_id, offered_head, &raw_bodies)?;
                    entries.insert(
                        key,
                        FloorEntry {
                            generation: to.get(),
                            head_id: offered_id,
                            body: offered_head.clone(),
                            body_bytes: offered_body_bytes,
                        },
                    );
                    write_floor_entries_atomic(path, &entries)?;
                    Ok(FloorVerdict::Advanced {
                        previous_head_id: recorded.head_id,
                        head_id: offered_id,
                        generation: to.get(),
                        chain_hops: raw_bodies.len(),
                    })
                }
                HeadChainFetch::Forked(reason) => Err(Error::new(
                    "head_floor_forked",
                    format!(
                        "refused forked history: recorded head {recorded_tok} (generation {}) is not an ancestor of offered head {offered_tok} (generation {}) ({reason})",
                        from.get(),
                        to.get()
                    ),
                )),
                other @ (HeadChainFetch::Chain(_) | HeadChainFetch::Unavailable(_)) => {
                    let detail = match other {
                        HeadChainFetch::Unavailable(reason) => reason,
                        _ => "server returned an empty intermediate head chain".to_owned(),
                    };
                    if accept_unproven_ancestry {
                        entries.insert(
                            key,
                            FloorEntry {
                                generation: to.get(),
                                head_id: offered_id,
                                body: offered_head.clone(),
                                body_bytes: offered_body_bytes,
                            },
                        );
                        write_floor_entries_atomic(path, &entries)?;
                        Ok(FloorVerdict::AcceptedUnprovenAncestry {
                            previous_head_id: recorded.head_id,
                            head_id: offered_id,
                            generation: to.get(),
                        })
                    } else {
                        Err(Error::new(
                            "head_floor_unproven_ancestry",
                            format!(
                                "newer, ancestry not proven: recorded head {recorded_tok} (generation {}) to offered head {offered_tok} (generation {}) skipped intermediate heads that the server could not prove ({detail}); head-floor record was NOT updated; inspect the intervening history independently or re-run with --accept-unproven-ancestry to consent",
                                from.get(),
                                to.get()
                            ),
                        ))
                    }
                }
            }
        }
        Err((
            FreshnessRefusal::StaleHead {
                floor: f_gen,
                offered: o_gen,
            },
            _,
        )) => Err(Error::new(
            "head_floor_stale",
            format!(
                "refused stale/rolled-back head: offered head {offered_tok} (generation {}) is older than recorded head {recorded_tok} (generation {}); refusing silent rollback (possible restore from old backup or replay)",
                o_gen.get(),
                f_gen.get()
            ),
        )),
        Err((
            FreshnessRefusal::ForkedAtGeneration { generation }
            | FreshnessRefusal::PredecessorAbsent { generation },
            _,
        )) => Err(Error::new(
            "head_floor_forked",
            format!(
                "refused forked history at generation {}: recorded head {recorded_tok} conflicts with offered head {offered_tok}",
                generation.get()
            ),
        )),
        Err((FreshnessRefusal::ChainBreak { .. }, _)) => Err(Error::new(
            "head_floor_forked",
            format!(
                "refused forked history: offered head {offered_tok} (generation {}) does not descend from recorded head {recorded_tok} (generation {})",
                offered_head.generation.get(),
                recorded.generation
            ),
        )),
        Err((FreshnessRefusal::HeadIdentityUnavailable, _)) => Err(Error::new(
            "verification_refused",
            "offered head has no canonical identity",
        )),
    }
}

/// Fetches an ancestry chain `(recorded.head_id, offered_id]` across up to
/// [`MAX_HEAD_CHAIN_PARTS`] bounded server chunks, walking backward from
/// `offered_id` using each decoded chunk's cryptographic `predecessor_head_id`
/// so no untrusted pagination cursor is ever accepted.
fn fetch_multi_part_head_chain<F>(
    recorded: &FloorEntry,
    offered_id: RepositoryAuthorityHeadId,
    offered_head: &RepositoryAuthorityHeadBody,
    fetch_chain: &mut F,
) -> HeadChainFetch
where
    F: FnMut(RepositoryAuthorityHeadId, RepositoryAuthorityHeadId) -> HeadChainFetch,
{
    let total_gap = offered_head
        .generation
        .get()
        .saturating_sub(recorded.generation);
    if total_gap > MAX_MULTI_PART_HEAD_CHAIN_HOPS as u64 {
        return HeadChainFetch::Unavailable(format!(
            "gap of {total_gap} heads exceeds the {MAX_MULTI_PART_HEAD_CHAIN_HOPS}-hop ({MAX_HEAD_CHAIN_PARTS}-part) client head-chain fetch limit"
        ));
    }

    let mut cursor_to_id = offered_id;
    let mut cursor_to_gen = offered_head.generation.get();
    let mut chunks_descending: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut total_bodies: usize = 0;

    for _part in 0..MAX_HEAD_CHAIN_PARTS {
        match fetch_chain(recorded.head_id, cursor_to_id) {
            HeadChainFetch::Forked(reason) => return HeadChainFetch::Forked(reason),
            HeadChainFetch::Unavailable(reason) => return HeadChainFetch::Unavailable(reason),
            HeadChainFetch::Chain(raw_bodies) => {
                let (Some(first_bytes), Some(last_bytes)) = (raw_bodies.first(), raw_bodies.last())
                else {
                    return HeadChainFetch::Unavailable(
                        "server returned an empty intermediate head chain".to_owned(),
                    );
                };
                let Ok(last_body) =
                    decode_body::<RepositoryAuthorityHeadBody>(last_bytes, DecodeLimits::DEFAULT)
                else {
                    return HeadChainFetch::Forked(
                        "server returned undecodable tail head body in chain chunk".to_owned(),
                    );
                };
                let Ok(last_id) = authority_head_identity(&last_body) else {
                    return HeadChainFetch::Forked(
                        "server returned unidentifiable tail head body in chain chunk".to_owned(),
                    );
                };
                if last_id != cursor_to_id
                    || last_body.repository_id != recorded.body.repository_id
                    || last_body.generation.get() != cursor_to_gen
                {
                    return HeadChainFetch::Forked(
                        "head-chain chunk tail did not match the requested target head".to_owned(),
                    );
                }

                let Ok(first_body) =
                    decode_body::<RepositoryAuthorityHeadBody>(first_bytes, DecodeLimits::DEFAULT)
                else {
                    return HeadChainFetch::Forked(
                        "server returned undecodable earliest head body in chain chunk".to_owned(),
                    );
                };
                if first_body.repository_id != recorded.body.repository_id {
                    return HeadChainFetch::Forked(
                        "head-chain chunk contained a head from another repository".to_owned(),
                    );
                }
                let first_gen = first_body.generation.get();
                if first_gen <= recorded.generation || first_gen > cursor_to_gen {
                    return HeadChainFetch::Forked(
                        "head-chain chunk did not make strict backward generation progress"
                            .to_owned(),
                    );
                }

                total_bodies = total_bodies.saturating_add(raw_bodies.len());
                if total_bodies > MAX_MULTI_PART_HEAD_CHAIN_HOPS {
                    return HeadChainFetch::Unavailable(format!(
                        "server head-chain parts exceeded the {MAX_MULTI_PART_HEAD_CHAIN_HOPS}-hop client limit"
                    ));
                }
                chunks_descending.push(raw_bodies);

                let Some(pred_id) = first_body.predecessor_head_id else {
                    return HeadChainFetch::Forked(
                        "head-chain reached genesis without intersecting the recorded floor"
                            .to_owned(),
                    );
                };
                if pred_id == recorded.head_id {
                    chunks_descending.reverse();
                    let mut combined = Vec::with_capacity(total_bodies);
                    for chunk in chunks_descending {
                        combined.extend(chunk);
                    }
                    return HeadChainFetch::Chain(combined);
                }
                let next_gen = first_gen.saturating_sub(1);
                if next_gen <= recorded.generation {
                    return HeadChainFetch::Forked(
                        "head-chain reached the recorded floor generation with a different head identity"
                            .to_owned(),
                    );
                }
                cursor_to_id = pred_id;
                cursor_to_gen = next_gen;
            }
        }
    }

    HeadChainFetch::Unavailable(format!(
        "head-chain exceeded the {MAX_HEAD_CHAIN_PARTS}-part ({MAX_MULTI_PART_HEAD_CHAIN_HOPS}-hop) client fetch limit"
    ))
}

fn verify_chain_through_guard(
    recorded: &FloorEntry,
    offered_id: RepositoryAuthorityHeadId,
    offered_head: &RepositoryAuthorityHeadBody,
    raw_bodies: &[Vec<u8>],
) -> Result<(), Error> {
    let recorded_tok = head_token(recorded.head_id);
    let offered_tok = head_token(offered_id);
    let mut chain_floor = HeadChainFloor::anchored_to(&recorded.body).map_err(|error| {
        Error::new(
            "head_floor_forked",
            format!("cannot anchor recorded head {recorded_tok}: {error}"),
        )
    })?;
    for step_bytes in raw_bodies {
        let step_body: RepositoryAuthorityHeadBody =
            decode_body(step_bytes, DecodeLimits::DEFAULT).map_err(|error| {
                Error::new(
                    "head_floor_forked",
                    format!(
                        "refused invalid intermediate head between {recorded_tok} and {offered_tok}: {error}"
                    ),
                )
            })?;
        if step_body.repository_id != recorded.body.repository_id {
            return Err(Error::new(
                "head_floor_forked",
                format!(
                    "refused cross-repository head in ancestry chain between {recorded_tok} and {offered_tok}"
                ),
            ));
        }
        match enforce_head_floor_with_profile(
            DeploymentProfile::Embedded,
            &mut chain_floor,
            &step_body,
        ) {
            Ok(FreshnessVerdict::Advances { .. }) => {}
            Ok(_) | Err(_) => {
                return Err(Error::new(
                    "head_floor_forked",
                    format!(
                        "refused broken/forked ancestry chain between recorded head {recorded_tok} and offered head {offered_tok}"
                    ),
                ));
            }
        }
    }
    if chain_floor.identity() != offered_id || chain_floor.generation() != offered_head.generation {
        return Err(Error::new(
            "head_floor_forked",
            format!(
                "refused incomplete ancestry chain between recorded head {recorded_tok} and offered head {offered_tok}"
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_codec::harness::genesis_head;
    use fgit_types::{Digest, DigestBytes, HeadGeneration, RepositoryId};
    use std::sync::{Arc, Barrier};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "fg-head-floor-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_chain(
        repo_byte: u8,
        cfg_byte: u8,
        len: usize,
        salt: u64,
    ) -> Vec<RepositoryAuthorityHeadBody> {
        let mut chain = Vec::with_capacity(len);
        let mut head = genesis_head();
        head.repository_id = RepositoryId::from_bytes([repo_byte; 16]);
        head.configuration_root = Digest::new(
            head.configuration_root.algorithm(),
            DigestBytes::try_new(&[cfg_byte; 32]).unwrap(),
        );
        head.latest_repository_sequence =
            Some(fgit_types::RepositorySequence::try_new(salt).unwrap());
        chain.push(head.clone());
        for step in 1..len {
            let prev_id = authority_head_identity(&head).unwrap();
            head.generation = head.generation.next().unwrap();
            head.predecessor_head_id = Some(prev_id);
            head.latest_repository_sequence =
                Some(fgit_types::RepositorySequence::try_new(salt + step as u64).unwrap());
            chain.push(head.clone());
        }
        chain
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    #[test]
    fn floor_covers_first_use_advance_older_fork_unknown_ancestry_damaged_and_concurrent_writers() {
        let dir = TempDir::new("matrix");
        let floor_path = dir.0.join("heads.floor");
        let chain = make_chain(1, 1, 5, 100);
        let ids: Vec<_> = chain
            .iter()
            .map(|h| authority_head_identity(h).unwrap())
            .collect();

        // 1. First use: states no prior history and records atomically.
        let v1 = check_and_update_floor(&floor_path, &chain[0], false, deadline(), |_, _| {
            HeadChainFetch::Unavailable("offline".into())
        })
        .unwrap();
        assert_eq!(
            v1,
            FloorVerdict::FirstSeenNoHistory {
                head_id: ids[0],
                generation: 1
            }
        );

        // Same head reaffirms idempotently.
        let same = check_and_update_floor(&floor_path, &chain[0], false, deadline(), |_, _| {
            HeadChainFetch::Unavailable("offline".into())
        })
        .unwrap();
        assert_eq!(
            same,
            FloorVerdict::Reaffirmed {
                head_id: ids[0],
                generation: 1
            }
        );

        // 2. Single-step advance succeeds and updates atomically.
        let v2 = check_and_update_floor(&floor_path, &chain[1], false, deadline(), |_, _| {
            HeadChainFetch::Unavailable("offline".into())
        })
        .unwrap();
        assert_eq!(
            v2,
            FloorVerdict::Advanced {
                previous_head_id: ids[0],
                head_id: ids[1],
                generation: 2,
                chain_hops: 1
            }
        );

        // 3. Older head (backup restore rollback) is refused with BOTH ids; floor stays at gen 2.
        let stale = check_and_update_floor(&floor_path, &chain[0], false, deadline(), |_, _| {
            HeadChainFetch::Unavailable("offline".into())
        })
        .unwrap_err();
        assert_eq!(stale.kind, "head_floor_stale");
        assert!(
            stale.detail.contains(&head_token(ids[0])),
            "{}",
            stale.detail
        );
        assert!(
            stale.detail.contains(&head_token(ids[1])),
            "{}",
            stale.detail
        );

        // 4a. Fork at same generation is refused with BOTH ids.
        let mut fork_same_gen = chain[1].clone();
        fork_same_gen.latest_repository_sequence =
            Some(fgit_types::RepositorySequence::try_new(999).unwrap());
        let fork_same_id = authority_head_identity(&fork_same_gen).unwrap();
        let fork_err =
            check_and_update_floor(&floor_path, &fork_same_gen, false, deadline(), |_, _| {
                HeadChainFetch::Unavailable("offline".into())
            })
            .unwrap_err();
        assert_eq!(fork_err.kind, "head_floor_forked");
        assert!(
            fork_err.detail.contains(&head_token(ids[1])),
            "{}",
            fork_err.detail
        );
        assert!(
            fork_err.detail.contains(&head_token(fork_same_id)),
            "{}",
            fork_err.detail
        );

        // 4b. Chain break at generation + 1 (wrong predecessor) is refused with BOTH ids.
        let mut fork_next_gen = chain[2].clone();
        fork_next_gen.predecessor_head_id = Some(fork_same_id);
        let fork_next_id = authority_head_identity(&fork_next_gen).unwrap();
        let break_err =
            check_and_update_floor(&floor_path, &fork_next_gen, false, deadline(), |_, _| {
                HeadChainFetch::Unavailable("offline".into())
            })
            .unwrap_err();
        assert_eq!(break_err.kind, "head_floor_forked");
        assert!(
            break_err.detail.contains(&head_token(ids[1])),
            "{}",
            break_err.detail
        );
        assert!(
            break_err.detail.contains(&head_token(fork_next_id)),
            "{}",
            break_err.detail
        );

        // 4c. Replaced repo (fresh genesis under same repository_id with different configuration)
        // at generation 2 is refused as fork with BOTH ids.
        let swapped = make_chain(1, 9, 3, 500);
        let swapped_id = authority_head_identity(&swapped[1]).unwrap();
        let swap_err =
            check_and_update_floor(&floor_path, &swapped[1], false, deadline(), |_, _| {
                HeadChainFetch::Unavailable("offline".into())
            })
            .unwrap_err();
        assert_eq!(swap_err.kind, "head_floor_forked");
        assert!(
            swap_err.detail.contains(&head_token(ids[1])),
            "{}",
            swap_err.detail
        );
        assert!(
            swap_err.detail.contains(&head_token(swapped_id)),
            "{}",
            swap_err.detail
        );

        // 5. Unknown ancestry (gen 2 -> gen 4, no chain): says "newer, ancestry not proven"
        // and does NOT record the new head without consent.
        let gap_refused =
            check_and_update_floor(&floor_path, &chain[3], false, deadline(), |_, _| {
                HeadChainFetch::Unavailable("offline".into())
            })
            .unwrap_err();
        assert_eq!(gap_refused.kind, "head_floor_unproven_ancestry");
        assert!(
            gap_refused.detail.contains("newer, ancestry not proven"),
            "{}",
            gap_refused.detail
        );
        assert!(
            gap_refused.detail.contains(&head_token(ids[1])),
            "{}",
            gap_refused.detail
        );
        assert!(
            gap_refused.detail.contains(&head_token(ids[3])),
            "{}",
            gap_refused.detail
        );
        // Confirm floor remained at gen 2.
        let loaded = load_floor_entries(&floor_path).unwrap();
        assert_eq!(loaded[&repo_key_hex(&chain[1])].generation, 2);

        // 5b. Multi-step advance WITH server-supplied canonical head chain succeeds cleanly!
        let multi =
            check_and_update_floor(&floor_path, &chain[3], false, deadline(), |from, to| {
                assert_eq!(from, ids[1]);
                assert_eq!(to, ids[3]);
                HeadChainFetch::Chain(vec![
                    encode_body(&chain[2]).unwrap(),
                    encode_body(&chain[3]).unwrap(),
                ])
            })
            .unwrap();
        assert_eq!(
            multi,
            FloorVerdict::Advanced {
                previous_head_id: ids[1],
                head_id: ids[3],
                generation: 4,
                chain_hops: 2
            }
        );

        // 5c. Explicit consent (`accept_unproven_ancestry = true`) across a gap succeeds & records!
        let mut g6 = chain[4].clone();
        let g5_id = authority_head_identity(&g6).unwrap();
        g6.generation = HeadGeneration::try_new(6).unwrap();
        g6.predecessor_head_id = Some(g5_id);
        let g6_id = authority_head_identity(&g6).unwrap();
        let consented = check_and_update_floor(&floor_path, &g6, true, deadline(), |_, _| {
            HeadChainFetch::Unavailable("offline".into())
        })
        .unwrap();
        assert_eq!(
            consented,
            FloorVerdict::AcceptedUnprovenAncestry {
                previous_head_id: ids[3],
                head_id: g6_id,
                generation: 6
            }
        );

        // 6. Crash simulation: stray incomplete temp file in parent dir leaves committed floor intact.
        let stray = dir.0.join(".heads.floor.tmp.99999.0");
        fs::write(&stray, b"{\"partial\":").unwrap();
        let intact = load_floor_entries(&floor_path).unwrap();
        assert_eq!(intact[&repo_key_hex(&g6)].head_id, g6_id);

        // 7. Damaged/corrupt/symlink floor file fails closed with a concrete remedy!
        let damaged_path = dir.0.join("damaged.floor");
        fs::write(&damaged_path, b"not-valid-json").unwrap();
        let corrupt =
            check_and_update_floor(&damaged_path, &chain[0], false, deadline(), |_, _| {
                HeadChainFetch::Unavailable("offline".into())
            })
            .unwrap_err();
        assert_eq!(corrupt.kind, "head_floor_corrupt");
        assert!(
            corrupt.detail.contains("remove or replace"),
            "{}",
            corrupt.detail
        );
        // Must not overwrite the corrupt file.
        assert_eq!(fs::read(&damaged_path).unwrap(), b"not-valid-json");

        #[cfg(unix)]
        {
            let link_path = dir.0.join("symlink.floor");
            std::os::unix::fs::symlink(&floor_path, &link_path).unwrap();
            let sym_err =
                check_and_update_floor(&link_path, &chain[0], false, deadline(), |_, _| {
                    HeadChainFetch::Unavailable("offline".into())
                })
                .unwrap_err();
            assert_eq!(sym_err.kind, "head_floor_corrupt");
        }

        // 8. Concurrent writers updating distinct repositories in the same floor file at once.
        let shared = Arc::new(dir.0.join("concurrent.floor"));
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for worker in 0..4_u8 {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let repo_chain = make_chain(10 + worker, 10 + worker, 4, 1000 + u64::from(worker));
                barrier.wait();
                for head in &repo_chain {
                    check_and_update_floor(&shared, head, false, deadline(), |_, _| {
                        HeadChainFetch::Unavailable("offline".into())
                    })
                    .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let final_entries = load_floor_entries(&shared).unwrap();
        assert_eq!(final_entries.len(), 4);
        for worker in 0..4_u8 {
            let repo_chain = make_chain(10 + worker, 10 + worker, 4, 1000 + u64::from(worker));
            let expected_id = authority_head_identity(&repo_chain[3]).unwrap();
            assert_eq!(
                final_entries[&repo_key_hex(&repo_chain[3])].head_id,
                expected_id
            );
        }
    }

    fn make_repo_head(repo_index: u32) -> RepositoryAuthorityHeadBody {
        let mut head = genesis_head();
        let mut repo_bytes = [0_u8; 16];
        repo_bytes[..4].copy_from_slice(&repo_index.to_be_bytes());
        repo_bytes[15] = 0x7a;
        head.repository_id = RepositoryId::from_bytes(repo_bytes);
        head.latest_repository_sequence =
            Some(fgit_types::RepositorySequence::try_new(u64::from(repo_index) + 1).unwrap());
        head
    }

    #[test]
    fn floor_accepts_over_50_repositories_up_to_exact_capacity_and_refuses_overflow_preserving_prior()
     {
        let dir = TempDir::new("capacity");
        let floor_path = dir.0.join("many.floor");

        let mut accepted_heads = Vec::new();
        let mut overflow_head = None;
        for idx in 1_u32..=500 {
            let head = make_repo_head(idx);
            match check_and_update_floor(&floor_path, &head, false, deadline(), |_, _| {
                HeadChainFetch::Unavailable("offline".into())
            }) {
                Ok(FloorVerdict::FirstSeenNoHistory { .. }) => accepted_heads.push(head),
                Err(error) => {
                    assert_eq!(
                        error.kind, "head_floor_limit",
                        "full floor record must return head_floor_limit (never corrupt): {error:?}"
                    );
                    assert!(
                        error.detail.contains("left unchanged"),
                        "refusal must state prior record was preserved: {}",
                        error.detail
                    );
                    overflow_head = Some(head);
                    break;
                }
                Ok(other) => panic!("unexpected verdict for fresh repo {idx}: {other:?}"),
            }
        }

        // Must accommodate far more than 50 repos (specifically > 150 within 256 KiB).
        assert!(
            accepted_heads.len() > 150,
            "expected >150 repositories inside 256 KiB floor, got {}",
            accepted_heads.len()
        );
        let overflow = overflow_head.expect("must hit exact 256 KiB capacity boundary");
        let bytes_before_overflow = fs::read(&floor_path).unwrap();
        assert!(bytes_before_overflow.len() as u64 <= MAX_FLOOR_FILE_BYTES);
        assert!(
            bytes_before_overflow.len() > 65_536,
            "largest accepted record must exceed the old 64 KiB REQUEST_LIMITS cap: {} bytes",
            bytes_before_overflow.len()
        );

        // One more entry is still refused with head_floor_limit and leaves disk bytes untouched.
        let overflow_err =
            check_and_update_floor(&floor_path, &overflow, false, deadline(), |_, _| {
                HeadChainFetch::Unavailable("offline".into())
            })
            .unwrap_err();
        assert_eq!(overflow_err.kind, "head_floor_limit");
        assert_eq!(fs::read(&floor_path).unwrap(), bytes_before_overflow);

        // First, 50th, and last accepted repositories all still read back and reaffirm cleanly!
        for probe in [
            &accepted_heads[0],
            &accepted_heads[49],
            accepted_heads.last().unwrap(),
        ] {
            let verdict = check_and_update_floor(&floor_path, probe, false, deadline(), |_, _| {
                HeadChainFetch::Unavailable("offline".into())
            })
            .unwrap();
            assert!(matches!(verdict, FloorVerdict::Reaffirmed { .. }));
        }
    }

    #[test]
    fn floor_multi_part_head_chain_handles_256_257_4096_refuses_4097_and_detects_deep_fork() {
        let dir = TempDir::new("multipart");
        let chunk_size = fgit_node::MAX_VERIFIED_HEAD_CHAIN_HOPS;
        let max_hops = MAX_MULTI_PART_HEAD_CHAIN_HOPS;

        // Build one canonical chain of length `max_hops + 2` (gen 1 ..= 4098).
        let chain = make_chain(0x44, 0x44, max_hops + 2, 1);
        let ids: Vec<_> = chain
            .iter()
            .map(|h| authority_head_identity(h).unwrap())
            .collect();
        let encoded: Vec<_> = chain.iter().map(|h| encode_body(h).unwrap()).collect();

        let serve_chunk = |from_id: RepositoryAuthorityHeadId,
                           to_id: RepositoryAuthorityHeadId|
         -> HeadChainFetch {
            let Some(from_idx) = ids.iter().position(|&id| id == from_id) else {
                return HeadChainFetch::Forked("unknown from_id".into());
            };
            let Some(to_idx) = ids.iter().position(|&id| id == to_id) else {
                return HeadChainFetch::Forked("unknown to_id".into());
            };
            if to_idx <= from_idx {
                return HeadChainFetch::Forked("not descendant".into());
            }
            let start = (from_idx + 1).max(to_idx.saturating_sub(chunk_size - 1));
            HeadChainFetch::Chain(encoded[start..=to_idx].to_vec())
        };

        // 1. Exactly 256 steps (1 part) succeeds.
        let f256 = dir.0.join("gap256.floor");
        check_and_update_floor(&f256, &chain[0], false, deadline(), serve_chunk).unwrap();
        let mut calls_256 = 0;
        let v256 = check_and_update_floor(&f256, &chain[256], false, deadline(), |f, t| {
            calls_256 += 1;
            serve_chunk(f, t)
        })
        .unwrap();
        assert_eq!(calls_256, 1);
        assert_eq!(
            v256,
            FloorVerdict::Advanced {
                previous_head_id: ids[0],
                head_id: ids[256],
                generation: 257,
                chain_hops: 256,
            }
        );

        // 2. Exactly 257 steps (2 parts: 256 + 1) succeeds cleanly!
        let f257 = dir.0.join("gap257.floor");
        check_and_update_floor(&f257, &chain[0], false, deadline(), serve_chunk).unwrap();
        let mut calls_257 = 0;
        let v257 = check_and_update_floor(&f257, &chain[257], false, deadline(), |f, t| {
            calls_257 += 1;
            serve_chunk(f, t)
        })
        .unwrap();
        assert_eq!(calls_257, 2);
        assert_eq!(
            v257,
            FloorVerdict::Advanced {
                previous_head_id: ids[0],
                head_id: ids[257],
                generation: 258,
                chain_hops: 257,
            }
        );

        // 3. Exactly 4,096 steps (16 parts) succeeds!
        let fmax = dir.0.join("gap4096.floor");
        check_and_update_floor(&fmax, &chain[0], false, deadline(), serve_chunk).unwrap();
        let mut calls_max = 0;
        let vmax = check_and_update_floor(&fmax, &chain[max_hops], false, deadline(), |f, t| {
            calls_max += 1;
            serve_chunk(f, t)
        })
        .unwrap();
        assert_eq!(calls_max, MAX_HEAD_CHAIN_PARTS);
        assert_eq!(
            vmax,
            FloorVerdict::Advanced {
                previous_head_id: ids[0],
                head_id: ids[max_hops],
                generation: (max_hops + 1) as u64,
                chain_hops: max_hops,
            }
        );

        // 4. 4,097 steps (1 over the 16-part cap) refuses with "newer, ancestry not proven"
        //    naming the limit and leaves floor at gen 1!
        let fover = dir.0.join("gap4097.floor");
        check_and_update_floor(&fover, &chain[0], false, deadline(), serve_chunk).unwrap();
        let over_err =
            check_and_update_floor(&fover, &chain[max_hops + 1], false, deadline(), serve_chunk)
                .unwrap_err();
        assert_eq!(over_err.kind, "head_floor_unproven_ancestry");
        assert!(
            over_err.detail.contains("newer, ancestry not proven"),
            "{}",
            over_err.detail
        );
        assert!(over_err.detail.contains("4096"), "{}", over_err.detail);
        assert_eq!(
            load_floor_entries(&fover).unwrap()[&repo_key_hex(&chain[0])].generation,
            1
        );

        // 5. Forked 300-step chain is detected and refused as head_floor_forked.
        let forked = make_chain(0x44, 0x99, 301, 50_000);
        let forked_ids: Vec<_> = forked
            .iter()
            .map(|h| authority_head_identity(h).unwrap())
            .collect();
        let forked_enc: Vec<_> = forked.iter().map(|h| encode_body(h).unwrap()).collect();
        let ffork = dir.0.join("fork300.floor");
        check_and_update_floor(&ffork, &chain[0], false, deadline(), serve_chunk).unwrap();
        let fork_err = check_and_update_floor(&ffork, &forked[300], false, deadline(), |_, to| {
            let to_idx = forked_ids.iter().position(|&id| id == to).unwrap();
            let start = 1.max(to_idx.saturating_sub(chunk_size - 1));
            HeadChainFetch::Chain(forked_enc[start..=to_idx].to_vec())
        })
        .unwrap_err();
        assert_eq!(fork_err.kind, "head_floor_forked");
    }
}
