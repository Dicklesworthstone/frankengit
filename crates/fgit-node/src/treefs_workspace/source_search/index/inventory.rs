//! Complete, bounded native TreeFS enumeration. These are temporary builder
//! inputs, not storage or a caller-supplied claim of tree completeness.
mod reconcile;
mod refresh;

use super::super::{
    LocalSearch, SearchCompletion, SearchError, SearchLimits, SourceQuery, SourceSearchReport,
};
use fgit_crypto::{GitHashAlgorithm, GitObjectKind, NativeObjectIdentity};
use fgit_graph::lexical::{LexicalOmission, LexicalOmissionReason};
use fgit_treefs::{
    BaseEntry, BaseError, BaseView, ObjectSource, ObjectSourceError, TreeCapability, TreePath,
};
use fgit_types::{GitHashAlgorithm as Format, GitOid};
use std::collections::BTreeMap;

pub(super) struct Document {
    pub path: Vec<u8>,
    pub blob: GitOid,
    pub bytes: Vec<u8>,
}
pub(super) struct Inventory {
    pub source: SourceSearchReport,
    pub documents: Vec<Document>,
    pub omissions: Vec<LexicalOmission>,
}
pub(super) struct InventoryRequest(pub SourceQuery);

fn check(cancelled: &dyn Fn() -> bool) -> Result<(), SearchError> {
    if cancelled() {
        Err(SearchError::Cancelled)
    } else {
        Ok(())
    }
}
fn native<A: GitHashAlgorithm>(oid: &fgit_crypto::GitOid<A>) -> Result<GitOid, SearchError> {
    let format = match A::DIGEST_LEN {
        20 => Format::Sha1,
        32 => Format::Sha256,
        _ => return Err(SearchError::InvalidObjectFormat),
    };
    let hex: String = oid
        .digest_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    GitOid::from_hex(format, &hex).map_err(|_| SearchError::InvalidObjectFormat)
}
struct Discovery<A: GitHashAlgorithm> {
    files: BTreeMap<TreePath, fgit_crypto::GitOid<A>>,
    entries: usize,
    path_bytes: usize,
    excluded: usize,
}
impl LocalSearch for InventoryRequest {
    type Report = Inventory;
    fn scope(&self) -> &SourceQuery {
        &self.0
    }
    fn maximum_blob_bytes(&self, limits: SearchLimits) -> usize {
        limits.max_total_bytes
    }
    fn empty(&self, source: SourceSearchReport) -> Inventory {
        Inventory {
            source,
            documents: Vec::new(),
            omissions: Vec::new(),
        }
    }
    fn add_non_regular_entries(&self, report: &mut Self::Report, extra: usize) {
        report.source.non_regular_entries = report.source.non_regular_entries.saturating_add(extra);
    }
    fn run<A: GitHashAlgorithm, S: ObjectSource<A>>(
        &self,
        base: &BaseView<A>,
        source: &S,
        capability: &mut TreeCapability,
        now: u64,
        limits: SearchLimits,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Inventory, SearchError> {
        limits.validate()?;
        check(cancelled)?;
        capability
            .authorize_root(now)
            .map_err(SearchError::Capability)?;
        let mut discovery = Discovery {
            files: BTreeMap::new(),
            entries: 0,
            path_bytes: 0,
            excluded: 0,
        };
        discover_selected(
            self.0.prefixes(),
            base,
            source,
            capability,
            now,
            limits,
            cancelled,
            None,
            0,
            &mut discovery,
        )?;
        let mut inventory = self.empty(SourceSearchReport {
            repository: base.repository_id(),
            source_rcr: base.base_rcr_id(),
            source_commit: native::<A>(base.base_commit_oid())?,
            source_tree: native::<A>(base.base_tree_oid())?,
            matches: Vec::new(),
            completion: SearchCompletion::Complete,
            files_selected: discovery.files.len(),
            files_read: 0,
            bytes_read: 0,
            bytes_searched: 0,
            non_regular_entries: discovery.excluded,
        });
        for (path, blob) in discovery.files {
            check(cancelled)?;
            let grant = capability
                .authorize_read(&path, now)
                .map_err(SearchError::Capability)?;
            let body = match base.read_object(source, &blob, GitObjectKind::Blob, &grant) {
                Ok(body) => body,
                Err(ObjectSourceError::TooLarge { observed, .. })
                    if observed > limits.max_file_bytes =>
                {
                    let remaining_total = limits
                        .max_total_bytes
                        .checked_sub(inventory.source.bytes_read)
                        .ok_or(SearchError::Budget("index source bytes"))?;
                    if observed > remaining_total {
                        return Err(SearchError::Budget("index source bytes"));
                    }
                    let verified_len = base
                        .verify_oversized_blob_length(source, &blob, &grant, remaining_total)
                        .map_err(|error| SearchError::Source(Box::new(error)))?;
                    check(cancelled)?;
                    capability
                        .charge_fetch(verified_len as u64)
                        .map_err(SearchError::Capability)?;
                    inventory.source.bytes_read = inventory
                        .source
                        .bytes_read
                        .checked_add(verified_len)
                        .filter(|n| *n <= limits.max_total_bytes)
                        .ok_or(SearchError::Budget("index source bytes"))?;
                    inventory.source.files_read += 1;
                    if verified_len <= limits.max_file_bytes {
                        return Err(SearchError::Source(Box::new(ObjectSourceError::TooLarge {
                            observed: verified_len,
                            limit: limits.max_file_bytes,
                        })));
                    }
                    inventory.omissions.push(LexicalOmission {
                        path: path.as_bytes().to_vec(),
                        blob: native::<A>(&blob)?,
                        source_bytes: verified_len,
                        reason: LexicalOmissionReason::FileBytes,
                        limit: limits.max_file_bytes,
                    });
                    continue;
                }
                Err(error) => return Err(SearchError::Source(Box::new(error))),
            };
            check(cancelled)?;
            capability
                .charge_fetch(body.len() as u64)
                .map_err(SearchError::Capability)?;
            inventory.source.bytes_read = inventory
                .source
                .bytes_read
                .checked_add(body.len())
                .filter(|n| *n <= limits.max_total_bytes)
                .ok_or(SearchError::Budget("index source bytes"))?;
            inventory.source.files_read += 1;
            if body.len() > limits.max_file_bytes {
                inventory.omissions.push(LexicalOmission {
                    path: path.as_bytes().to_vec(),
                    blob: native::<A>(&blob)?,
                    source_bytes: body.len(),
                    reason: LexicalOmissionReason::FileBytes,
                    limit: limits.max_file_bytes,
                });
                continue;
            }
            inventory.documents.push(Document {
                path: path.as_bytes().to_vec(),
                blob: native::<A>(&blob)?,
                bytes: body,
            });
        }
        check(cancelled)?;
        inventory
            .documents
            .sort_unstable_by(|a, b| a.path.cmp(&b.path));
        inventory
            .omissions
            .sort_unstable_by(|a, b| a.path.cmp(&b.path));
        check(cancelled)?;
        Ok(inventory)
    }
}

// Full refresh keeps its existing, unscoped coverage and call contract.
fn discover<A: GitHashAlgorithm, S: ObjectSource<A>>(
    base: &BaseView<A>,
    source: &S,
    capability: &mut TreeCapability,
    now: u64,
    limits: SearchLimits,
    cancelled: &dyn Fn() -> bool,
    directory: Option<&TreePath>,
    depth: usize,
    found: &mut Discovery<A>,
) -> Result<(), SearchError> {
    discover_selected(
        &[],
        base,
        source,
        capability,
        now,
        limits,
        cancelled,
        directory,
        depth,
        found,
    )
}

fn discover_selected<A: GitHashAlgorithm, S: ObjectSource<A>>(
    prefixes: &[TreePath],
    base: &BaseView<A>,
    source: &S,
    capability: &mut TreeCapability,
    now: u64,
    limits: SearchLimits,
    cancelled: &dyn Fn() -> bool,
    directory: Option<&TreePath>,
    depth: usize,
    found: &mut Discovery<A>,
) -> Result<(), SearchError> {
    check(cancelled)?;
    if depth > limits.max_depth {
        return Err(SearchError::Budget("index tree depth"));
    }
    let listing = base
        .list_read_only(source, capability, directory, now)
        .map_err(|error| SearchError::Base(Box::new(error)))?;
    if listing.unrepresentable_entries > 0 {
        found.entries = found
            .entries
            .checked_add(listing.unrepresentable_entries)
            .filter(|count| *count <= limits.max_entries)
            .ok_or(SearchError::Budget("index tree entries"))?;
        if directory.is_some_and(|dir| {
            prefixes.is_empty() || prefixes.iter().any(|prefix| dir.starts_with(prefix))
        }) {
            found.excluded = found
                .excluded
                .checked_add(listing.unrepresentable_entries)
                .ok_or(SearchError::Budget("index tree entries"))?;
        }
    }
    for (name, entry) in listing.entries {
        check(cancelled)?;
        found.entries += 1;
        if found.entries > limits.max_entries {
            return Err(SearchError::Budget("index tree entries"));
        }
        let path = match directory {
            Some(parent) => parent.join(&name, base.path_policy()),
            None => TreePath::parse(&name, base.path_policy()),
        }
        .map_err(|error| SearchError::Base(Box::new(BaseError::Path(error))))?;
        match entry {
            BaseEntry::Directory { .. } => {
                if !prefixes.is_empty()
                    && !prefixes
                        .iter()
                        .any(|prefix| path.starts_with(prefix) || prefix.starts_with(&path))
                {
                    continue;
                }
                discover_selected(
                    prefixes,
                    base,
                    source,
                    capability,
                    now,
                    limits,
                    cancelled,
                    Some(&path),
                    depth + 1,
                    found,
                )?;
            }
            BaseEntry::File { oid, mode } => {
                if !prefixes.is_empty() && !prefixes.iter().any(|prefix| path.starts_with(prefix)) {
                    continue;
                }
                if mode != b"100644" && mode != b"100755" {
                    return Err(SearchError::Budget("unsupported index file mode"));
                }
                // The local selector grants every root of this exact tree.
                // Never claim completeness after silently excluding a file.
                if !capability.admits_disclosure(&path) {
                    return Err(SearchError::Budget("incomplete index scope"));
                }
                if found.files.len() == limits.max_files {
                    return Err(SearchError::Budget("index files"));
                }
                found.path_bytes = found
                    .path_bytes
                    .checked_add(path.as_bytes().len())
                    .filter(|n| *n <= 8 * 1024 * 1024)
                    .ok_or(SearchError::Budget("index path bytes"))?;
                if found.files.insert(path, oid).is_some() {
                    return Err(SearchError::Budget("duplicate index path"));
                }
            }
            BaseEntry::Symlink { .. } | BaseEntry::Submodule { .. } => {
                if prefixes.is_empty() || prefixes.iter().any(|prefix| path.starts_with(prefix)) {
                    found.excluded += 1;
                }
            }
        }
    }
    Ok(())
}
