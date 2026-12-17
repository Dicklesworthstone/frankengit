//! Pluggable remote transport and pure-Rust local packfile `clone`, `fetch`,
//! and atomic CAS-checked `push` (rejecting stale expected refs).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fgit_types::{GitHashAlgorithm, GitOid, RefName};
use fgit_wire::{Packet, PktLineDecoder, WireLimits};

use crate::PorcelainError;
use crate::config::redact_url_credentials;
use crate::hooks::{HookContext, HookKind, HookPolicy};
use crate::refs::{ExpectedOldOid, HeadTarget, parse_ref_name};
use crate::repo::Repository;

/// One advertised reference from a remote repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdvertisedRef {
    pub name: RefName,
    pub oid: GitOid,
}

/// Discovery response returned by [`RemoteTransport::discover_refs`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteAdvertisement {
    pub format: GitHashAlgorithm,
    pub head_symref: Option<RefName>,
    pub refs: Vec<AdvertisedRef>,
}

/// Encodes a [`RemoteAdvertisement`] into canonical Git pkt-line wire bytes.
pub fn encode_advertisement_pkt_lines(
    adv: &RemoteAdvertisement,
) -> Result<Vec<u8>, PorcelainError> {
    let mut out = Vec::new();
    let format_cap = match adv.format {
        GitHashAlgorithm::Sha1 => "object-format=sha1",
        GitHashAlgorithm::Sha256 => "object-format=sha256",
    };
    let symref_cap = adv
        .head_symref
        .as_ref()
        .map(|h| format!(" symref=HEAD:{h}"))
        .unwrap_or_default();

    if adv.refs.is_empty() {
        let zero = "0".repeat(adv.format.digest_len() * 2);
        let line = format!("{zero} capabilities^{{}}\0{format_cap}{symref_cap}\n");
        let pkt_len = line.len() + 4;
        if pkt_len > fgit_wire::MAX_PKT_LINE_BYTES {
            return Err(PorcelainError::ResourceLimit {
                resource: "pkt_line_bytes",
                limit: fgit_wire::MAX_PKT_LINE_BYTES,
                observed: pkt_len,
            });
        }
        out.extend_from_slice(format!("{pkt_len:04x}").as_bytes());
        out.extend_from_slice(line.as_bytes());
    } else {
        for (idx, r) in adv.refs.iter().enumerate() {
            let line = if idx == 0 {
                format!("{} {}\0{format_cap}{symref_cap}\n", r.oid, r.name)
            } else {
                format!("{} {}\n", r.oid, r.name)
            };
            let pkt_len = line.len() + 4;
            if pkt_len > fgit_wire::MAX_PKT_LINE_BYTES {
                return Err(PorcelainError::ResourceLimit {
                    resource: "pkt_line_bytes",
                    limit: fgit_wire::MAX_PKT_LINE_BYTES,
                    observed: pkt_len,
                });
            }
            out.extend_from_slice(format!("{pkt_len:04x}").as_bytes());
            out.extend_from_slice(line.as_bytes());
        }
    }
    out.extend_from_slice(b"0000");
    Ok(out)
}

/// Decodes Git pkt-line ref advertisement bytes through `fgit-wire::PktLineDecoder`.
pub fn decode_advertisement_pkt_lines(bytes: &[u8]) -> Result<RemoteAdvertisement, PorcelainError> {
    let mut decoder = PktLineDecoder::new(WireLimits::default()).map_err(|err| {
        PorcelainError::CorruptObject {
            detail: format!("wire decoder init failed: {err}"),
        }
    })?;
    let boundary =
        decoder
            .push_until_flush(bytes)
            .map_err(|err| PorcelainError::CorruptObject {
                detail: format!("pkt-line decode failed: {err}"),
            })?;
    if !boundary.found_flush {
        return Err(PorcelainError::CorruptObject {
            detail: "pkt-line advertisement missing terminating 0000 flush".to_owned(),
        });
    }

    let mut format = GitHashAlgorithm::Sha1;
    let mut head_symref = None;
    let mut refs = Vec::new();
    let mut seen_refs = BTreeSet::new();
    for (idx, packet) in boundary.packets.into_iter().enumerate() {
        let Packet::Data(raw) = packet else {
            continue;
        };
        let (head_part, caps_part) = match raw.iter().position(|&b| b == 0) {
            Some(pos) => (&raw[..pos], Some(&raw[pos + 1..])),
            None => (raw.as_slice(), None),
        };
        if idx == 0
            && let Some(caps_raw) = caps_part
        {
            let caps_str =
                std::str::from_utf8(caps_raw).map_err(|_| PorcelainError::CorruptObject {
                    detail: "non-UTF8 capabilities in ref advertisement".to_owned(),
                })?;
            for cap in caps_str.split_whitespace() {
                if let Some(fmt_val) = cap.strip_prefix("object-format=") {
                    format = match fmt_val {
                        "sha1" => GitHashAlgorithm::Sha1,
                        "sha256" => GitHashAlgorithm::Sha256,
                        other => {
                            return Err(PorcelainError::CorruptObject {
                                detail: format!("unsupported advertised object-format '{other}'"),
                            });
                        }
                    };
                } else if let Some(sym) = cap.strip_prefix("symref=HEAD:") {
                    head_symref = Some(parse_ref_name(sym)?);
                }
            }
        }
        let line = std::str::from_utf8(head_part)
            .map_err(|_| PorcelainError::CorruptObject {
                detail: "non-UTF8 ref advertisement line".to_owned(),
            })?
            .trim();
        let Some((oid_str, name_str)) = line.split_once(' ') else {
            return Err(PorcelainError::CorruptObject {
                detail: format!("malformed ref advertisement line '{line}'"),
            });
        };
        if idx == 0 && name_str == "capabilities^{}" {
            continue;
        }
        let oid = GitOid::from_hex(format, oid_str).map_err(|err| PorcelainError::InvalidOid {
            detail: format!("invalid advertised OID '{oid_str}': {err}"),
        })?;
        let name = parse_ref_name(name_str)?;
        if !seen_refs.insert(name.clone()) {
            return Err(PorcelainError::CorruptObject {
                detail: format!("duplicate advertised ref '{name}'"),
            });
        }
        refs.push(AdvertisedRef { name, oid });
    }
    Ok(RemoteAdvertisement {
        format,
        head_symref,
        refs,
    })
}

/// One atomic reference update submitted to a remote during `push`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushRefUpdate {
    /// Local commit/object OID to publish on `remote_ref`.
    pub local_oid: GitOid,
    /// Full remote reference name (e.g. `refs/heads/main`).
    pub remote_ref: RefName,
    /// Required remote predecessor OID (`Exact` implements `--force-with-lease`).
    pub expected_old: ExpectedOldOid,
    /// Whether non-fast-forward updates are allowed when `expected_old` matches.
    pub allow_non_fast_forward: bool,
}

/// Summary returned by [`fetch_remote`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchReport {
    pub updated_refs: Vec<(RefName, GitOid)>,
    pub objects_received: usize,
    pub pack_bytes: usize,
}

/// Summary returned by [`push_remote`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushReport {
    pub accepted_refs: Vec<(RefName, GitOid)>,
    pub objects_transferred: usize,
    pub pack_bytes: usize,
}

/// Options governing [`clone_repository`].
#[derive(Clone, Debug)]
pub struct CloneOptions {
    pub remote_name: String,
    pub branch: Option<String>,
    pub hook_policy: HookPolicy,
}

impl Default for CloneOptions {
    fn default() -> Self {
        Self {
            remote_name: "origin".to_owned(),
            branch: None,
            hook_policy: HookPolicy::Disabled,
        }
    }
}

/// Transport boundary allowing embedders to plug local, SSH, HTTP, or
/// in-memory transports into the porcelain `clone`/`fetch`/`push` engines.
pub trait RemoteTransport {
    /// Redacted remote endpoint URL for configuration and logs.
    fn display_url(&self) -> String;

    /// Discovers remote refs, object format, and symbolic HEAD target.
    fn discover_refs(&self) -> Result<RemoteAdvertisement, PorcelainError>;

    /// Transfers a verified Git v2 packfile covering `wants` excluding `haves`.
    fn fetch_pack(&self, wants: &[GitOid], haves: &[GitOid]) -> Result<Vec<u8>, PorcelainError>;

    /// Unpacks `pack_bytes` into remote quarantine/storage and applies `updates`
    /// atomically under CAS + fast-forward checks. On any stale expected ref,
    /// refuses with [`PorcelainError::StaleExpectedRef`] without mutating refs.
    fn receive_pack_and_update_refs(
        &self,
        pack_bytes: &[u8],
        updates: &[PushRefUpdate],
    ) -> Result<Vec<(RefName, GitOid)>, PorcelainError>;
}

/// Pure-Rust local filesystem remote transport (supports bare and non-bare repos,
/// SHA-1 and SHA-256, zero external `git` subprocesses).
#[derive(Clone, Debug)]
pub struct LocalTransport {
    remote_path: PathBuf,
    configured_url: String,
}

impl LocalTransport {
    /// Connects to a local bare or non-bare Git repository at `path`.
    pub fn open(path: &Path) -> Result<Self, PorcelainError> {
        let _ = Repository::open(path)?;
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Ok(Self {
            configured_url: canonical.display().to_string(),
            remote_path: canonical,
        })
    }

    /// Connects from a local path or `file://` URL string.
    pub fn from_url(url: &str) -> Result<Self, PorcelainError> {
        let stripped = url.strip_prefix("file://").unwrap_or(url);
        if stripped.contains("://") {
            return Err(PorcelainError::UnsupportedCommand {
                detail: format!(
                    "network remote '{}' requires an injected RemoteTransport adapter",
                    redact_url_credentials(url)
                ),
            });
        }
        let path = Path::new(stripped);
        let _ = Repository::open(path)?;
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Ok(Self {
            configured_url: url.to_owned(),
            remote_path: canonical,
        })
    }
}

impl RemoteTransport for LocalTransport {
    fn display_url(&self) -> String {
        redact_url_credentials(&self.configured_url)
    }

    fn discover_refs(&self) -> Result<RemoteAdvertisement, PorcelainError> {
        let remote = Repository::open(&self.remote_path)?;
        let head_symref = match remote.refs().read_head()? {
            HeadTarget::Symbolic(name) => Some(name),
            HeadTarget::Detached(_) => None,
        };
        let refs = remote
            .refs()
            .list_refs()?
            .into_iter()
            .map(|(name, oid)| AdvertisedRef { name, oid })
            .collect();
        let adv = RemoteAdvertisement {
            format: remote.format(),
            head_symref,
            refs,
        };
        // Round-trip through canonical `fgit-wire` pkt-line framing so transport
        // discovery obeys the exact Git wire envelope invariants.
        let pkt_bytes = encode_advertisement_pkt_lines(&adv)?;
        decode_advertisement_pkt_lines(&pkt_bytes)
    }

    fn fetch_pack(&self, wants: &[GitOid], haves: &[GitOid]) -> Result<Vec<u8>, PorcelainError> {
        let remote = Repository::open(&self.remote_path)?;
        let store = remote.objects();
        let closure = store.collect_closure(wants, haves)?;
        store.pack_objects(&closure)
    }

    fn receive_pack_and_update_refs(
        &self,
        pack_bytes: &[u8],
        updates: &[PushRefUpdate],
    ) -> Result<Vec<(RefName, GitOid)>, PorcelainError> {
        let remote = Repository::open(&self.remote_path)?;
        let remote_refs = remote.refs();

        // Phase 1: Validate every update's expected predecessor BEFORE mutating
        // any ref or admitting objects, guaranteeing fail-closed stale-ref rejection.
        let mut observed_map: BTreeMap<RefName, Option<GitOid>> = BTreeMap::new();
        for update in updates {
            if observed_map.contains_key(&update.remote_ref) {
                return Err(PorcelainError::InvalidArguments {
                    detail: format!("duplicate push target reference '{}'", update.remote_ref),
                });
            }
            if update.local_oid.algorithm() != remote.format() {
                return Err(PorcelainError::HashDomainMismatch {
                    expected: remote.format(),
                    observed: update.local_oid.algorithm(),
                });
            }
            if let ExpectedOldOid::Exact(exp) = update.expected_old
                && exp.algorithm() != remote.format()
            {
                return Err(PorcelainError::HashDomainMismatch {
                    expected: remote.format(),
                    observed: exp.algorithm(),
                });
            }
            let observed = remote_refs.resolve_ref(&update.remote_ref)?;
            match update.expected_old {
                ExpectedOldOid::Any => {}
                ExpectedOldOid::MustNotExist => {
                    if observed.is_some() {
                        return Err(PorcelainError::StaleExpectedRef {
                            reference: update.remote_ref.to_string(),
                            expected: None,
                            observed,
                        });
                    }
                }
                ExpectedOldOid::Exact(exp) => {
                    if observed != Some(exp) {
                        return Err(PorcelainError::StaleExpectedRef {
                            reference: update.remote_ref.to_string(),
                            expected: Some(exp),
                            observed,
                        });
                    }
                }
            }
            observed_map.insert(update.remote_ref.clone(), observed);
        }

        // Phase 2: Quarantine, verify, and unpack incoming packfile.
        let _unpacked = remote.objects().unpack_packfile(pack_bytes)?;

        // Phase 3: Verify every target object exists and satisfies fast-forward rules.
        for update in updates {
            if !remote.objects().has_object(&update.local_oid)? {
                return Err(PorcelainError::ObjectNotFound {
                    oid: update.local_oid,
                });
            }
            if !update.allow_non_fast_forward
                && let Some(Some(old_oid)) = observed_map.get(&update.remote_ref)
                && !remote.is_ancestor(old_oid, &update.local_oid)?
            {
                return Err(PorcelainError::NonFastForward {
                    reference: update.remote_ref.to_string(),
                    remote_oid: *old_oid,
                    local_oid: update.local_oid,
                });
            }
        }

        // Phase 4: Commit each ref update via atomic lockfile CAS against the
        // exact predecessor verified in Phase 1.
        let mut accepted = Vec::with_capacity(updates.len());
        for update in updates {
            let cas_expected = match update.expected_old {
                ExpectedOldOid::Any => observed_map
                    .get(&update.remote_ref)
                    .copied()
                    .flatten()
                    .map_or(ExpectedOldOid::MustNotExist, ExpectedOldOid::Exact),
                other => other,
            };
            remote_refs.update_ref_cas(&update.remote_ref, cas_expected, update.local_oid)?;
            accepted.push((update.remote_ref.clone(), update.local_oid));
        }
        Ok(accepted)
    }
}

/// Clones a repository through `transport` into `dest_dir`, initializing `.git`,
/// configuring remote/tracking branches, unpacking verified objects, populating
/// `.git/index`, and materializing the worktree.
pub fn clone_repository(
    transport: &dyn RemoteTransport,
    dest_dir: &Path,
    options: &CloneOptions,
) -> Result<Repository, PorcelainError> {
    crate::validate_remote_name(&options.remote_name)?;
    match fs::symlink_metadata(dest_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PorcelainError::DestinationExists {
                    path: dest_dir.display().to_string(),
                });
            }
            let mut iter = fs::read_dir(dest_dir)
                .map_err(|err| PorcelainError::io("read clone dest", &err))?;
            if iter.next().is_some() {
                return Err(PorcelainError::DestinationExists {
                    path: dest_dir.display().to_string(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(PorcelainError::io("stat clone dest", &err)),
    }
    // Discover remote refs and validate any explicitly requested `-b <branch>`
    // BEFORE creating `dest_dir`, initializing `.git`, or downloading objects.
    let adv = transport.discover_refs()?;
    if let Some(requested_branch) = options.branch.as_deref() {
        let branch_ref = parse_ref_name(&format!("refs/heads/{requested_branch}"))?;
        if !adv.refs.iter().any(|r| r.name == branch_ref) {
            return Err(PorcelainError::RefNotFound {
                reference: branch_ref.to_string(),
            });
        }
    }

    fs::create_dir_all(dest_dir).map_err(|err| PorcelainError::io("create clone dest", &err))?;

    let target_branch = select_clone_branch(&adv, options.branch.as_deref());
    let repo = Repository::init(dest_dir, adv.format, &target_branch)?
        .with_hook_policy(options.hook_policy.clone());

    let mut cfg = repo.load_config()?;
    let remote = &options.remote_name;
    cfg.set(&format!("remote.{remote}.url"), &transport.display_url())?;
    cfg.set(
        &format!("remote.{remote}.fetch"),
        &format!("+refs/heads/*:refs/remotes/{remote}/*"),
    )?;
    cfg.set(&format!("branch.{target_branch}.remote"), remote)?;
    cfg.set(
        &format!("branch.{target_branch}.merge"),
        &format!("refs/heads/{target_branch}"),
    )?;
    repo.save_config(&cfg)?;

    let wants: Vec<GitOid> = adv
        .refs
        .iter()
        .map(|r| r.oid)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !wants.is_empty() {
        let pack_bytes = transport.fetch_pack(&wants, &[])?;
        let _received = repo.objects().unpack_packfile(&pack_bytes)?;
        let local_refs = repo.refs();
        for advertised in &adv.refs {
            let name_str = advertised.name.to_string();
            if let Some(branch) = name_str.strip_prefix("refs/heads/") {
                let tracking = parse_ref_name(&format!("refs/remotes/{remote}/{branch}"))?;
                local_refs.update_ref_cas(&tracking, ExpectedOldOid::Any, advertised.oid)?;
            } else if name_str.starts_with("refs/tags/") {
                local_refs.update_ref_cas(&advertised.name, ExpectedOldOid::Any, advertised.oid)?;
            }
        }
        let branch_ref = parse_ref_name(&format!("refs/heads/{target_branch}"))?;
        if let Some(tip) = adv.refs.iter().find(|r| r.name == branch_ref) {
            local_refs.update_ref_cas(&branch_ref, ExpectedOldOid::Any, tip.oid)?;
            local_refs.write_symbolic_head(&branch_ref)?;
            let tree_oid = repo.commit_tree_oid(&tip.oid)?;
            repo.checkout_tree(&tree_oid)?;
        } else if options.branch.is_some() {
            return Err(PorcelainError::RefNotFound {
                reference: branch_ref.to_string(),
            });
        }
    }

    Ok(repo)
}

/// Fetches updated refs and missing objects from `transport` into `repo`,
/// updating `refs/remotes/<remote_name>/*` atomically.
pub fn fetch_remote(
    repo: &Repository,
    transport: &dyn RemoteTransport,
    remote_name: &str,
) -> Result<FetchReport, PorcelainError> {
    crate::validate_remote_name(remote_name)?;
    let adv = transport.discover_refs()?;
    if adv.format != repo.format() {
        return Err(PorcelainError::HashDomainMismatch {
            expected: repo.format(),
            observed: adv.format,
        });
    }

    let haves: Vec<GitOid> = repo
        .refs()
        .list_refs()?
        .into_values()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut wants = BTreeSet::new();
    let store = repo.objects();
    for advertised in &adv.refs {
        if !store.has_object(&advertised.oid)? {
            wants.insert(advertised.oid);
        }
    }

    let (objects_received, pack_bytes) = if wants.is_empty() {
        (0, 0)
    } else {
        let want_vec: Vec<GitOid> = wants.into_iter().collect();
        let pack = transport.fetch_pack(&want_vec, &haves)?;
        let len = pack.len();
        let count = store.unpack_packfile(&pack)?;
        (count, len)
    };

    let local_refs = repo.refs();
    let mut updated_refs = Vec::new();
    for advertised in &adv.refs {
        let name_str = advertised.name.to_string();
        if let Some(branch) = name_str.strip_prefix("refs/heads/") {
            let tracking = parse_ref_name(&format!("refs/remotes/{remote_name}/{branch}"))?;
            local_refs.update_ref_cas(&tracking, ExpectedOldOid::Any, advertised.oid)?;
            updated_refs.push((tracking, advertised.oid));
        } else if name_str.starts_with("refs/tags/") {
            local_refs.update_ref_cas(&advertised.name, ExpectedOldOid::Any, advertised.oid)?;
            updated_refs.push((advertised.name.clone(), advertised.oid));
        }
    }

    Ok(FetchReport {
        updated_refs,
        objects_received,
        pack_bytes,
    })
}

/// Pushes one or more ref updates through `transport`, executing the `PrePush`
/// hook under policy, packing missing objects, and enforcing atomic CAS
/// expected-old-OID checks on the remote.
pub fn push_remote(
    repo: &Repository,
    transport: &dyn RemoteTransport,
    remote_name: &str,
    updates: &[PushRefUpdate],
) -> Result<PushReport, PorcelainError> {
    crate::validate_remote_name(remote_name)?;
    if updates.is_empty() {
        return Ok(PushReport {
            accepted_refs: Vec::new(),
            objects_transferred: 0,
            pack_bytes: 0,
        });
    }
    for u in updates {
        if u.local_oid.algorithm() != repo.format() {
            return Err(PorcelainError::HashDomainMismatch {
                expected: repo.format(),
                observed: u.local_oid.algorithm(),
            });
        }
        if let ExpectedOldOid::Exact(exp) = u.expected_old
            && exp.algorithm() != repo.format()
        {
            return Err(PorcelainError::HashDomainMismatch {
                expected: repo.format(),
                observed: exp.algorithm(),
            });
        }
    }

    let adv = transport.discover_refs()?;
    if adv.format != repo.format() {
        return Err(PorcelainError::HashDomainMismatch {
            expected: repo.format(),
            observed: adv.format,
        });
    }

    let remote_ref_map: BTreeMap<&RefName, GitOid> =
        adv.refs.iter().map(|r| (&r.name, r.oid)).collect();

    let mut pre_push_lines = Vec::with_capacity(updates.len());
    for u in updates {
        let remote_old = remote_ref_map.get(&u.remote_ref).map_or_else(
            || "0".repeat(repo.format().digest_len() * 2),
            ToString::to_string,
        );
        pre_push_lines.push(format!(
            "{} {} {} {}",
            u.remote_ref, u.local_oid, u.remote_ref, remote_old
        ));
    }
    repo.hooks().execute(&HookContext {
        kind: HookKind::PrePush,
        git_dir: repo.git_dir().to_path_buf(),
        worktree: repo.worktree().map(Path::to_path_buf),
        args: vec![remote_name.to_owned(), transport.display_url()],
        stdin_lines: pre_push_lines,
    })?;

    let wants: Vec<GitOid> = updates.iter().map(|u| u.local_oid).collect();
    let haves: Vec<GitOid> = adv.refs.iter().map(|r| r.oid).collect();
    let closure = repo.objects().collect_closure(&wants, &haves)?;
    let pack = repo.objects().pack_objects(&closure)?;
    let pack_len = pack.len();
    let obj_count = closure.len();

    let accepted = transport.receive_pack_and_update_refs(&pack, updates)?;

    // Update local remote-tracking refs for accepted `refs/heads/*` pushes.
    let local_refs = repo.refs();
    for (remote_ref, new_oid) in &accepted {
        let name_str = remote_ref.to_string();
        if let Some(branch) = name_str.strip_prefix("refs/heads/") {
            let tracking = parse_ref_name(&format!("refs/remotes/{remote_name}/{branch}"))?;
            local_refs.update_ref_cas(&tracking, ExpectedOldOid::Any, *new_oid)?;
        }
    }

    Ok(PushReport {
        accepted_refs: accepted,
        objects_transferred: obj_count,
        pack_bytes: pack_len,
    })
}

fn select_clone_branch(adv: &RemoteAdvertisement, requested: Option<&str>) -> String {
    if let Some(branch) = requested {
        return branch.to_owned();
    }
    if let Some(sym) = &adv.head_symref {
        let s = sym.to_string();
        if let Some(branch) = s.strip_prefix("refs/heads/") {
            return branch.to_owned();
        }
    }
    for r in &adv.refs {
        let s = r.to_string_name();
        if let Some(branch) = s.strip_prefix("refs/heads/") {
            return branch.to_owned();
        }
    }
    "main".to_owned()
}

trait AdvertisedRefExt {
    fn to_string_name(&self) -> String;
}

impl AdvertisedRefExt for AdvertisedRef {
    fn to_string_name(&self) -> String {
        self.name.to_string()
    }
}
