#![forbid(unsafe_code)]
//! Operator-owned progress, NOT repository authority. Pure std so its actual
//! codec, transition rules and file boundary have a standalone test lane.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[path = "ownership.rs"]
mod ownership;

pub const MAX_REFS: usize = 32;
pub const MAX_STATE_BYTES: usize = 64 * 1024;
const MAGIC_V3: &str = "frankengit-index-worker-v3";
const MAGIC: &str = "frankengit-index-worker-v2";
const LEGACY_MAGIC: &str = "frankengit-index-worker-v1";
const MAX_REFUSAL_CLASS_BYTES: usize = 64;
pub const CHECKPOINT: &str = "checkpoint";
/// The next checkpoint while it is being written.
const UNFINISHED: &str = "checkpoint.next";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CodecVersion {
    V1,
    V2,
    V3,
}

fn validate_refusal_class(text: &str) -> io::Result<()> {
    if text.is_empty()
        || text.len() > MAX_REFUSAL_CLASS_BYTES
        || !text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(invalid("invalid refusal class token"));
    }
    Ok(())
}

/// Durable per-ref suppression watermark for a head-deterministic refusal.
/// Efficiency/availability guard only: never asserts an index is current,
/// never fabricates a generation, and never overrides an armed pending candidate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuppressedRefusalWatermark {
    pub source_head: [u8; 32],
    pub tip_commit: Option<Vec<u8>>,
    pub config_digest: [u8; 32],
    pub refusal_class: String,
}
impl SuppressedRefusalWatermark {
    pub fn validate(&self) -> io::Result<()> {
        if self.source_head == [0; 32] {
            return Err(invalid("zero suppressed source head digest"));
        }
        if self.config_digest == [0; 32] {
            return Err(invalid("zero suppressed config digest"));
        }
        if let Some(tip) = &self.tip_commit
            && tip.len() != 20
            && tip.len() != 32
        {
            return Err(invalid("invalid suppressed tip commit width"));
        }
        validate_refusal_class(&self.refusal_class)?;
        Ok(())
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub fn unhex(text: &str, maximum: usize) -> io::Result<Vec<u8>> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || text.len() > maximum * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("invalid bounded lowercase hex"));
    }
    let digit = |b| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    Ok(text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| digit(p[0]) * 16 + digit(p[1]))
        .collect())
}
pub fn decimal(text: &str, maximum: u64) -> io::Result<u64> {
    if text.is_empty()
        || text.len() > 20
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(invalid("invalid decimal"));
    }
    text.parse::<u64>()
        .ok()
        .filter(|n| *n <= maximum)
        .ok_or_else(|| invalid("decimal exceeds limit"))
}
fn digest(text: &str) -> io::Result<[u8; 32]> {
    let value: [u8; 32] = unhex(text, 32)?
        .try_into()
        .map_err(|_| invalid("invalid digest width"))?;
    if value == [0; 32] {
        return Err(invalid("zero generation digest"));
    }
    Ok(value)
}

/// Both progress versions carry the registered SHA-256 generation digest at codec v1, not a Git ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pin {
    pub digest: [u8; 32],
    pub number: u64,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Row {
    pub floor: Option<Pin>,
    pub pending: Option<[u8; 32]>,
    /// Durable write-ahead marker. A crash before a candidate was recorded
    /// requires operator investigation, not an automatic reset/retry.
    pub running: bool,
    /// Guarded native preparation cannot publish until a durable candidate
    /// replaces this marker. Unlike legacy running, it is safe to abandon
    /// after independently recovering exclusive process ownership.
    pub preparing: bool,
    /// Optional durable watermark suppressing redundant re-traversal when a
    /// head-deterministic refusal has already been observed for the exact
    /// `(source_head, tip_commit, config_digest)` tuple.
    pub suppressed_refusal: Option<SuppressedRefusalWatermark>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    binding: String,
    pub rows: BTreeMap<Vec<u8>, Row>,
}
impl State {
    pub fn new(binding: String, refs: &[Vec<u8>]) -> io::Result<Self> {
        if binding.is_empty()
            || binding.len() > 256
            || !binding
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b' ')
            || refs.is_empty()
            || refs.len() > MAX_REFS
            || refs.iter().map(Vec::len).sum::<usize>() > 16 * 1024
        {
            return Err(invalid("invalid maintenance binding or scope"));
        }
        let mut rows = BTreeMap::new();
        for reference in refs {
            if reference.is_empty()
                || reference.len() > 1024
                || rows.insert(reference.clone(), Row::default()).is_some()
            {
                return Err(invalid("invalid or duplicate reference"));
            }
        }
        Ok(Self { binding, rows })
    }
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let version = if self
            .rows
            .values()
            .any(|row| row.suppressed_refusal.is_some())
        {
            CodecVersion::V3
        } else {
            CodecVersion::V2
        };
        self.encode_version(version)
    }
    fn encode_version(&self, version: CodecVersion) -> io::Result<Vec<u8>> {
        let magic = match version {
            CodecVersion::V1 => LEGACY_MAGIC,
            CodecVersion::V2 => MAGIC,
            CodecVersion::V3 => MAGIC_V3,
        };
        if version == CodecVersion::V3
            && !self
                .rows
                .values()
                .any(|row| row.suppressed_refusal.is_some())
        {
            return Err(invalid(
                "v3 progress requires at least one suppression watermark",
            ));
        }
        let mut out = format!("{magic} {}\n", self.binding);
        for (reference, row) in &self.rows {
            if usize::from(row.running)
                + usize::from(row.preparing)
                + usize::from(row.pending.is_some())
                > 1
                || (version == CodecVersion::V1 && row.preparing)
                || (version != CodecVersion::V3 && row.suppressed_refusal.is_some())
                || (row.suppressed_refusal.is_some()
                    && (row.running || row.preparing || row.pending.is_some()))
            {
                return Err(invalid("contradictory attempt state"));
            }
            let (floor, number) = row
                .floor
                .as_ref()
                .map_or(("-".to_owned(), 0), |p| (hex(&p.digest), p.number));
            if row
                .floor
                .as_ref()
                .is_some_and(|p| p.number == 0 || p.digest == [0; 32])
                || row.pending == Some([0; 32])
            {
                return Err(invalid("invalid progress generation"));
            }
            let pending = row
                .pending
                .as_ref()
                .map_or_else(|| "-".to_owned(), |d| hex(d));
            let phase = if row.preparing {
                "p"
            } else if row.running {
                "1"
            } else {
                "0"
            };
            match version {
                CodecVersion::V1 | CodecVersion::V2 => {
                    writeln!(out, "{} {floor} {number} {pending} {phase}", hex(reference))
                        .expect("writing to a String cannot fail");
                }
                CodecVersion::V3 => {
                    let (sup_head, sup_tip, sup_cfg, sup_class) =
                        if let Some(watermark) = &row.suppressed_refusal {
                            watermark.validate()?;
                            (
                                hex(&watermark.source_head),
                                watermark
                                    .tip_commit
                                    .as_deref()
                                    .map_or_else(|| "-".to_owned(), hex),
                                hex(&watermark.config_digest),
                                watermark.refusal_class.clone(),
                            )
                        } else {
                            (
                                "-".to_owned(),
                                "-".to_owned(),
                                "-".to_owned(),
                                "-".to_owned(),
                            )
                        };
                    writeln!(
                        out,
                        "{} {floor} {number} {pending} {phase} {sup_head} {sup_tip} {sup_cfg} {sup_class}",
                        hex(reference)
                    )
                    .expect("writing to a String cannot fail");
                }
            }
            if out.len() > MAX_STATE_BYTES {
                return Err(invalid("progress size limit"));
            }
        }
        Ok(out.into_bytes())
    }
    pub fn decode(bytes: &[u8], expected: &Self) -> io::Result<Self> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(invalid("progress size limit"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("progress is not UTF-8"))?;
        let mut lines = text.lines();
        let header = lines
            .next()
            .ok_or_else(|| invalid("missing progress header"))?;
        let version = if header == format!("{MAGIC_V3} {}", expected.binding) {
            CodecVersion::V3
        } else if header == format!("{MAGIC} {}", expected.binding) {
            CodecVersion::V2
        } else if header == format!("{LEGACY_MAGIC} {}", expected.binding) {
            CodecVersion::V1
        } else {
            return Err(invalid("progress namespace mismatch"));
        };
        let expected_fields = match version {
            CodecVersion::V1 | CodecVersion::V2 => 5,
            CodecVersion::V3 => 9,
        };
        let mut result = expected.clone();
        let mut seen = BTreeMap::new();
        for line in lines {
            let fields: Vec<_> = line.split(' ').collect();
            if fields.len() != expected_fields {
                return Err(invalid("invalid progress row"));
            }
            let reference = unhex(fields[0], 1024)?;
            let number = decimal(fields[2], u64::MAX)?;
            let floor = match (fields[1], number) {
                ("-", 0) => None,
                ("-", _) | (_, 0) => return Err(invalid("incomplete checkpoint")),
                (value, number) => Some(Pin {
                    digest: digest(value)?,
                    number,
                }),
            };
            let pending = if fields[3] == "-" {
                None
            } else {
                Some(digest(fields[3])?)
            };
            let (running, preparing) = match fields[4] {
                "0" => (false, false),
                "1" => (true, false),
                "p" if version != CodecVersion::V1 => (false, true),
                _ => return Err(invalid("invalid attempt marker")),
            };
            let suppressed_refusal = if version == CodecVersion::V3 {
                match (fields[5], fields[6], fields[7], fields[8]) {
                    ("-", "-", "-", "-") => None,
                    (head_hex, tip_hex, cfg_hex, class_tok) => {
                        let source_head = digest(head_hex)?;
                        let tip_commit = if tip_hex == "-" {
                            None
                        } else {
                            let bytes = unhex(tip_hex, 32)?;
                            if bytes.len() != 20 && bytes.len() != 32 {
                                return Err(invalid("invalid suppressed tip commit width"));
                            }
                            Some(bytes)
                        };
                        let config_digest = digest(cfg_hex)?;
                        validate_refusal_class(class_tok)?;
                        let watermark = SuppressedRefusalWatermark {
                            source_head,
                            tip_commit,
                            config_digest,
                            refusal_class: class_tok.to_owned(),
                        };
                        watermark.validate()?;
                        Some(watermark)
                    }
                }
            } else {
                None
            };
            if !result.rows.contains_key(&reference) || seen.insert(reference.clone(), ()).is_some()
            {
                return Err(invalid("progress reference set mismatch"));
            }
            result.rows.insert(
                reference,
                Row {
                    floor,
                    pending,
                    running,
                    preparing,
                    suppressed_refusal,
                },
            );
        }
        if seen.len() != result.rows.len() || result.encode_version(version)? != bytes {
            return Err(invalid("noncanonical or incomplete progress"));
        }
        Ok(result)
    }
    fn row(&mut self, reference: &[u8]) -> io::Result<&mut Row> {
        self.rows
            .get_mut(reference)
            .ok_or_else(|| invalid("unconfigured reference"))
    }
    #[cfg(test)] // Construct legacy attempt fixtures; production uses the guarded phase.
    pub fn begin(&mut self, reference: &[u8]) -> io::Result<()> {
        let row = self.row(reference)?;
        if row.running || row.preparing || row.pending.is_some() {
            return Err(invalid("unresolved previous attempt"));
        }
        row.running = true;
        row.suppressed_refusal = None;
        Ok(())
    }
    pub fn refuse(&mut self, reference: &[u8]) -> io::Result<()> {
        let row = self.row(reference)?;
        if (!row.running && !row.preparing) || row.pending.is_some() {
            return Err(invalid("no running attempt to refuse"));
        }
        row.running = false;
        row.preparing = false;
        row.suppressed_refusal = None;
        Ok(())
    }
    pub fn refuse_with_suppression(
        &mut self,
        reference: &[u8],
        watermark: SuppressedRefusalWatermark,
    ) -> io::Result<()> {
        watermark.validate()?;
        let row = self.row(reference)?;
        if (!row.running && !row.preparing) || row.pending.is_some() {
            return Err(invalid("no running attempt to refuse"));
        }
        row.running = false;
        row.preparing = false;
        row.suppressed_refusal = Some(watermark);
        Ok(())
    }
    #[allow(dead_code)]
    pub fn clear_suppression(&mut self, reference: &[u8]) -> io::Result<bool> {
        let row = self.row(reference)?;
        Ok(row.suppressed_refusal.take().is_some())
    }
    #[cfg(test)] // Legacy state conversion coverage, never a new publication path.
    pub fn uncertain(&mut self, reference: &[u8], candidate: [u8; 32]) -> io::Result<()> {
        let row = self.row(reference)?;
        if !row.running || row.preparing || row.pending.is_some() || candidate == [0; 32] {
            return Err(invalid("invalid pending transition"));
        }
        row.running = false;
        row.pending = Some(candidate);
        row.suppressed_refusal = None;
        Ok(())
    }
    pub fn begin_preparation(&mut self, reference: &[u8]) -> io::Result<()> {
        let row = self.row(reference)?;
        if row.running || row.preparing || row.pending.is_some() {
            return Err(invalid("unresolved previous attempt"));
        }
        row.preparing = true;
        row.suppressed_refusal = None;
        Ok(())
    }
    pub fn abandon_preparation(&mut self, reference: &[u8]) -> io::Result<()> {
        let row = self.row(reference)?;
        if !row.preparing || row.running || row.pending.is_some() {
            return Err(invalid("not an effect-free preparation"));
        }
        row.preparing = false;
        Ok(())
    }
    fn arm(&mut self, reference: &[u8], candidate: [u8; 32]) -> io::Result<()> {
        let row = self.row(reference)?;
        if !row.preparing || row.running || row.pending.is_some() || candidate == [0; 32] {
            return Err(invalid("candidate must replace one guarded preparation"));
        }
        row.preparing = false;
        row.pending = Some(candidate);
        Ok(())
    }
    /// Only a definitive failed-precondition/CAS result from THIS invocation
    /// authorizes this transition, never a timeout or negative history lookup.
    /// `ProgressFile::clear_unpublished` settles what an earlier owner recorded.
    pub fn publication_refused(&mut self, reference: &[u8], candidate: [u8; 32]) -> io::Result<()> {
        self.withdraw(reference, candidate)
    }
    fn withdraw(&mut self, reference: &[u8], candidate: [u8; 32]) -> io::Result<()> {
        let row = self.row(reference)?;
        if row.running || row.preparing || row.pending != Some(candidate) {
            return Err(invalid(
                "failed publication does not match recorded candidate",
            ));
        }
        row.pending = None;
        Ok(())
    }
    /// A direct success must match the pre-recorded candidate. A current-index
    /// no-op instead finishes the effect-free preparation. Recovery uses the
    /// distinct acknowledge(Some(candidate)) path and may retain a newer head.
    pub fn completed(&mut self, reference: &[u8], pin: Pin) -> io::Result<()> {
        let row = self.row(reference)?;
        if row.running
            || (row.pending.is_none() && !row.preparing)
            || row.pending.is_some_and(|candidate| candidate != pin.digest)
        {
            return Err(invalid("success differs from write-ahead candidate"));
        }
        let candidate = row.pending;
        self.acknowledge(reference, pin, candidate)
    }
    pub fn acknowledge(
        &mut self,
        reference: &[u8],
        pin: Pin,
        recovered: Option<[u8; 32]>,
    ) -> io::Result<()> {
        let row = self.row(reference)?;
        let allowed = match recovered {
            None => (row.running || row.preparing) && row.pending.is_none(),
            Some(id) => !row.running && !row.preparing && row.pending == Some(id),
        };
        if !allowed
            || pin.number == 0
            || pin.digest == [0; 32]
            || row.floor.as_ref().is_some_and(|old| {
                pin.number < old.number || (pin.number == old.number && pin.digest != old.digest)
            })
        {
            return Err(invalid("checkpoint regression or unresolved attempt"));
        }
        row.floor = Some(pin);
        row.pending = None;
        row.running = false;
        row.preparing = false;
        row.suppressed_refusal = None;
        Ok(())
    }
}

/// Exclusive operator progress ownership, not a lock on Git refs or authority.
/// Process-owned locking permits restart after process death, without changing
/// any pending candidate or checkpoint. Drop never releases a live owner; normal
/// release and suspension follow explicit native-node shutdown. Legacy sentinels
/// stay blocked.
pub struct ProgressFile {
    directory: PathBuf,
    owner: ownership::Owner,
    pub state: State,
    /// Candidates that were pending when this owner opened the progress. That is
    /// a fact about this owner and therefore never written to the file.
    inherited: BTreeMap<Vec<u8>, [u8; 32]>,
}
impl ProgressFile {
    pub fn open(directory: &Path, initialize: bool, expected: State) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(directory).map_err(|e| at(directory, e))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(at(
                directory,
                invalid("progress directory must be a real directory"),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(at(
                    directory,
                    invalid("progress directory must be private (0700)"),
                ));
            }
        }
        if !cfg!(unix) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "durable maintenance progress requires the Unix profile",
            ));
        }
        let owner = ownership::Owner::acquire(directory)?;
        let mut result = Self {
            directory: directory.to_path_buf(),
            owner,
            state: expected,
            inherited: BTreeMap::new(),
        };
        let opened = (|| {
            let path = directory.join(CHECKPOINT);
            if initialize {
                match fs::symlink_metadata(&path) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(at(&path, e)),
                    Ok(_) => {
                        return Err(at(
                            &path,
                            io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                "checkpoint exists; use resume",
                            ),
                        ));
                    }
                }
                result.discard_unfinished()?;
                result.save()
            } else {
                result.state = load(&path, &result.state).map_err(|e| at(&path, e))?;
                let rows = result.state.rows.iter();
                result.inherited = rows
                    .filter_map(|(reference, row)| Some((reference.clone(), row.pending?)))
                    .collect();
                result.discard_unfinished()
            }
        })();
        if let Err(error) = opened {
            // No native operation has started. Leave suspect checkpoint bytes
            // intact, but do not strand our newly acquired local ownership.
            result.owner.abort_open();
            return Err(error);
        }
        Ok(result)
    }
    /// Return success ONLY after the candidate file and containing directory
    /// have been synchronized. A failure ends this controller run, so that no
    /// publication can follow it. The next open discards the replacement.
    pub fn arm(&mut self, reference: &[u8], candidate: [u8; 32]) -> io::Result<()> {
        self.state.arm(reference, candidate)?;
        // The same source on the same generation gives the same candidate again.
        // From here on it belongs to this owner.
        self.inherited.remove(reference);
        self.save()
    }
    /// Settle a pending candidate that a lookup made AFTER this open did not
    /// find in the selected history. The checkpoint floor stays.
    ///
    /// Ownership changes hands only after the previous owner's process has ended
    /// or its native node has confirmed its shutdown. None of its work can still
    /// publish then, so the lookup saw the final result of an inherited candidate.
    /// Work of THIS owner may still be on its way: for its own candidate the
    /// answer is `false`, and nothing changes. The next owner settles it.
    pub fn clear_unpublished(&mut self, reference: &[u8], candidate: [u8; 32]) -> io::Result<bool> {
        if self.inherited.get(reference) != Some(&candidate) {
            return Ok(false);
        }
        self.state.withdraw(reference, candidate)?;
        self.save()?;
        self.inherited.remove(reference);
        Ok(true)
    }
    pub fn save(&self) -> io::Result<()> {
        self.owner.check()?;
        let bytes = self.state.encode()?;
        let next = self.directory.join(UNFINISHED);
        private_new(&next)
            .and_then(|mut file| {
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .map_err(|e| at(&next, e))?;
        self.owner.check()?;
        let path = self.directory.join(CHECKPOINT);
        fs::rename(&next, &path).map_err(|e| at(&path, e))?;
        sync_directory(&self.directory)
    }
    /// `save` returns success only after its replacement has been renamed and
    /// the directory synchronized. A replacement that still has its own name
    /// therefore belongs to a save that failed or was cut off, and no effect
    /// was permitted on the strength of it. `checkpoint` holds the last state
    /// that counts, including any pending candidate. The caller owns this
    /// directory exclusively and has authenticated `checkpoint` or its absence.
    fn discard_unfinished(&self) -> io::Result<()> {
        self.owner.check()?;
        let next = self.directory.join(UNFINISHED);
        let Some(bytes) = ownership::unfinished_size(&next, MAX_STATE_BYTES as u64)? else {
            return Ok(());
        };
        fs::remove_file(&next).map_err(|e| at(&next, e))?;
        sync_directory(&self.directory)?;
        let _ = writeln!(
            io::stderr().lock(),
            "Index maintenance: discarded {} ({bytes} bytes). Its save was cut off; the last saved progress is kept.",
            next.display()
        );
        Ok(())
    }
    pub fn release(self) -> io::Result<()> {
        self.owner.release()
    }
    /// End the ownership of a failed run after its native node has confirmed
    /// shutdown. The run marker and all progress stay as after a process death,
    /// so that only a matching resume can continue.
    pub fn suspend(self) {
        self.owner.suspend();
    }
}
fn load(path: &Path, expected: &State) -> io::Result<State> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_STATE_BYTES as u64
    {
        return Err(invalid("invalid checkpoint file"));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_STATE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    State::decode(&bytes, expected)
}
/// Name the file concerned. The kind stays: it tells storage trouble, which can
/// pass, from a refusal, which needs the operator.
fn at(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(|e| at(directory, e))
}
fn private_new(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "checkpoint_tests.rs"]
mod checkpoint_tests;

#[cfg(all(test, unix))]
#[path = "ownership_tests.rs"]
mod ownership_tests;
