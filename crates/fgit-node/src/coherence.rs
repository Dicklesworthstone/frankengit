#![forbid(unsafe_code)]

//! Live 8-cover section extractor for Cellular Sheaf Cohomology (`H^1`)
//! coherence checking (`frankengit-ryafl`, `A8`).
//!
//! Strictly read-only (`auto_repaired: false`) and fail-closed on missing or
//! unreadable canonical covers (such as an absent/corrupt `authority.fsqlite`,
//! curing the `FG-051b` silent-skip class). Honors Asupersync request
//! cancellation and an explicit wall-clock budget.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use fgit_authority::{
    capability_revocation_generation_id_from_root,
    read_capability_revocation_generation_by_id_async,
    read_repository_incarnation_configuration_async,
};
use fgit_authority_fsqlite::MultiHeadLimits;
use fgit_codec::{DecodeLimits, decode_body};
use fgit_evidence::sheaf_coherence::{
    CoherenceReport, CoverNodeKind, DEFAULT_COHERENCE_BUDGET_MS, LocalSection, SectionState,
    SheafSnapshot, evaluate_sheaf_coherence,
};
use fgit_graph::GraphGenerationBody;
use fgit_graph::lexical::LexicalNamespace;
use fgit_pack::{ObjectFormat, ReachabilityBitmapIndexV2};
use fgit_types::{GitHashAlgorithm, GitOid, RepositoryId, TenantId};

use crate::storage_maintenance::derived_index_store::derived_index_store_root;
use crate::{
    AUTHORITY_DATABASE_FILE, NodeConfig, NodeRequestContext, OneNode, RepositoryResolutionInput,
    authority_head_id,
};

/// Default wall-clock budget for live sheaf coherence scans.
pub const DEFAULT_COHERENCE_BUDGET: Duration = Duration::from_millis(DEFAULT_COHERENCE_BUDGET_MS);

/// Optional persisted Roaring reachability bitmap filename under `derived-index-store/`.
pub const PACK_BITMAP_FILENAME: &str = "pack-bitmap.v2";

/// Hard pre-allocation ceiling when reading an optional on-disk `pack-bitmap.v2`.
pub const MAX_PACK_BITMAP_READ_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of canonical ref tip objects verified per coherence pass.
const MAX_VERIFIED_REF_TIPS: usize = 16;

/// Maximum directory entries scanned when checking `derived-index-store/bodies`.
const MAX_BODY_FILES_SCAN: usize = 65_536;

impl OneNode {
    /// Inspects all eight repository covers strictly read-only and evaluates
    /// finite cellular sheaf cohomology (`H^1`) under Asupersync cancellation
    /// and a bounded wall-clock `budget`.
    pub async fn check_repository_sheaf_coherence_in(
        &self,
        request: &NodeRequestContext,
        budget: Duration,
    ) -> CoherenceReport {
        let started = Instant::now();
        let tenant_hex = encode_hex(self.tenant_id.as_bytes());
        let repo_hex = encode_hex(self.repository_id.as_bytes());
        let alg_str = self.object_format.as_str().to_owned();
        let mut snapshot = SheafSnapshot::new(tenant_hex, repo_hex, alg_str.clone());

        let is_over_budget = || !request.is_live() || started.elapsed() >= budget;

        if is_over_budget() {
            snapshot.set_section(
                CoverNodeKind::AuthorityHead,
                SectionState::UnobservedCover {
                    reason: "coherence scan cancelled or budget exceeded before authority check"
                        .to_owned(),
                },
            );
            return evaluate_canonical_snapshot(&snapshot);
        }

        // 1. Canonical AuthorityHead cover (mandatory).
        let authenticated = match self.authenticate_authority_head_in(request).await {
            Ok(auth) => auth,
            Err(err) => {
                snapshot.set_section(
                    CoverNodeKind::AuthorityHead,
                    SectionState::UnobservedCover {
                        reason: format!("authority head authentication failed: {err}"),
                    },
                );
                return evaluate_canonical_snapshot(&snapshot);
            }
        };
        let head_body = match authenticated.body() {
            Ok(body) => body,
            Err(err) => {
                snapshot.set_section(
                    CoverNodeKind::AuthorityHead,
                    SectionState::UnobservedCover {
                        reason: format!("authority head body decode failed: {err}"),
                    },
                );
                return evaluate_canonical_snapshot(&snapshot);
            }
        };
        let head_id = match authority_head_id(&head_body) {
            Ok(id) => id,
            Err(err) => {
                snapshot.set_section(
                    CoverNodeKind::AuthorityHead,
                    SectionState::UnobservedCover {
                        reason: format!("authority head identity derivation failed: {err}"),
                    },
                );
                return evaluate_canonical_snapshot(&snapshot);
            }
        };

        let head_id_hex = encode_hex(head_id.as_internal_object_id().digest().as_bytes());
        let generation_seq = authenticated.receipt().generation().get();
        let policy_epoch = head_body.policy_epoch.get();
        let ref_root_hex = encode_hex(head_body.ref_root.bytes().as_bytes());

        // Materialize canonical admission state (refs + symbolic HEAD) to inspect
        // ObjectStore and SqlmodelProjection coherently at the exact same head.
        let admission_result = if is_over_budget() {
            Err("coherence scan cancelled or budget exceeded before admission read".to_owned())
        } else {
            Box::pin(self.materialize_admission_in(request))
                .await
                .map_err(|err| err.to_string())
        };

        let (tip_oid, tip_oid_str, verified_refs) = match &admission_result {
            Ok(materialized) => {
                let snap = materialized.snapshot();
                let tip = snap
                    .head_target
                    .as_ref()
                    .and_then(|target| snap.refs.get(target).copied())
                    .or_else(|| snap.refs.values().next().copied());
                let tip_str = tip.map(|oid| oid.to_string());
                let refs: Vec<GitOid> = snap
                    .refs
                    .values()
                    .copied()
                    .take(MAX_VERIFIED_REF_TIPS)
                    .collect();
                (tip, tip_str, Some(refs))
            }
            Err(_) => (None, None, None),
        };

        // 2. Canonical PolicyEpoch & optional RevocationMap covers.
        let mut active_revocation_epoch: u64 = 0;
        if is_over_budget() {
            snapshot.set_section(
                CoverNodeKind::PolicyEpoch,
                SectionState::UnobservedCover {
                    reason: "coherence scan cancelled or budget exceeded before policy check"
                        .to_owned(),
                },
            );
        } else {
            match read_repository_incarnation_configuration_async(
                &self.authority,
                request.authority(),
                &head_body.configuration_root,
            )
            .await
            {
                Ok(config) => {
                    let config_alg = config.object_format.as_str().to_owned();
                    let config_digest_hex =
                        encode_hex(head_body.configuration_root.bytes().as_bytes());

                    if let Some(rev_root) = config.capability_revocation_root {
                        if is_over_budget() {
                            snapshot.set_section(
                                CoverNodeKind::RevocationMap,
                                SectionState::UnobservedCover {
                                    reason:
                                        "coherence scan cancelled or budget exceeded before revocation check"
                                            .to_owned(),
                                },
                            );
                        } else {
                            let rev_id = capability_revocation_generation_id_from_root(&rev_root);
                            match read_capability_revocation_generation_by_id_async(
                                &self.authority,
                                request.authority(),
                                rev_id,
                            )
                            .await
                            {
                                Ok(rev_gen) => {
                                    let body = rev_gen.body();
                                    if body.tenant_id() != self.tenant_id
                                        || body.repository_id() != self.repository_id
                                        || body.repository_incarnation_id()
                                            != self.repository_incarnation_id()
                                    {
                                        snapshot.set_section(
                                            CoverNodeKind::RevocationMap,
                                            SectionState::UnobservedCover {
                                                reason:
                                                    "revocation generation identity binding disagrees with repository incarnation"
                                                        .to_owned(),
                                            },
                                        );
                                    } else {
                                        let rev_epoch = body.policy_epoch().get();
                                        active_revocation_epoch = rev_epoch;
                                        snapshot.set_section(
                                            CoverNodeKind::RevocationMap,
                                            SectionState::Observed(LocalSection {
                                                head_id_hex: head_id_hex.clone(),
                                                generation_seq,
                                                hash_algorithm: alg_str.clone(),
                                                content_digest_hex: encode_hex(
                                                    rev_root.bytes().as_bytes(),
                                                ),
                                                tip_commit_oid: tip_oid_str.clone(),
                                                revocation_epoch: rev_epoch,
                                                policy_epoch: rev_epoch,
                                            }),
                                        );
                                    }
                                }
                                Err(err) => {
                                    snapshot.set_section(
                                        CoverNodeKind::RevocationMap,
                                        SectionState::UnobservedCover {
                                            reason: format!(
                                                "configured capability_revocation_root unreadable: {err}"
                                            ),
                                        },
                                    );
                                }
                            }
                        }
                    } else {
                        snapshot
                            .set_section(CoverNodeKind::RevocationMap, SectionState::NotConfigured);
                    }

                    snapshot.set_section(
                        CoverNodeKind::PolicyEpoch,
                        SectionState::Observed(LocalSection {
                            head_id_hex: head_id_hex.clone(),
                            generation_seq,
                            hash_algorithm: config_alg,
                            content_digest_hex: config_digest_hex,
                            tip_commit_oid: tip_oid_str.clone(),
                            revocation_epoch: active_revocation_epoch,
                            policy_epoch,
                        }),
                    );
                }
                Err(err) => {
                    snapshot.set_section(
                        CoverNodeKind::PolicyEpoch,
                        SectionState::UnobservedCover {
                            reason: format!(
                                "failed to read canonical incarnation configuration: {err}"
                            ),
                        },
                    );
                }
            }
        }

        // Anchor AuthorityHead with the live authenticated tuple.
        snapshot.set_section(
            CoverNodeKind::AuthorityHead,
            SectionState::Observed(LocalSection {
                head_id_hex: head_id_hex.clone(),
                generation_seq,
                hash_algorithm: alg_str.clone(),
                content_digest_hex: ref_root_hex.clone(),
                tip_commit_oid: tip_oid_str.clone(),
                revocation_epoch: active_revocation_epoch,
                policy_epoch,
            }),
        );

        // 3. Canonical ObjectStore cover (mandatory): verified-whole-read over ref tips.
        if is_over_budget() {
            snapshot.set_section(
                CoverNodeKind::ObjectStore,
                SectionState::UnobservedCover {
                    reason: "coherence scan cancelled or budget exceeded before object-store check"
                        .to_owned(),
                },
            );
        } else if let Some(ref_tips) = verified_refs {
            let mut object_failure: Option<String> = None;
            for oid in ref_tips {
                if is_over_budget() {
                    object_failure = Some(
                        "coherence scan cancelled or budget exceeded during object verification"
                            .to_owned(),
                    );
                    break;
                }
                if let Err(err) = self.read_git_object(oid) {
                    object_failure = Some(format!(
                        "canonical git object {oid} failed verified-whole-read: {err}"
                    ));
                    break;
                }
            }
            if let Some(reason) = object_failure {
                snapshot.set_section(
                    CoverNodeKind::ObjectStore,
                    SectionState::UnobservedCover { reason },
                );
            } else {
                snapshot.set_section(
                    CoverNodeKind::ObjectStore,
                    SectionState::Observed(LocalSection {
                        head_id_hex: head_id_hex.clone(),
                        generation_seq,
                        hash_algorithm: alg_str.clone(),
                        content_digest_hex: ref_root_hex.clone(),
                        tip_commit_oid: tip_oid.map(|o| o.to_string()),
                        revocation_epoch: active_revocation_epoch,
                        policy_epoch,
                    }),
                );
            }
        } else if let Err(err) = &admission_result {
            snapshot.set_section(
                CoverNodeKind::ObjectStore,
                SectionState::UnobservedCover {
                    reason: format!("admission state unavailable for object verification: {err}"),
                },
            );
        }

        // 4. Optional derived PackBitmap cover (`derived-index-store/pack-bitmap.v2`).
        let bitmap_path = derived_index_store_root(&self.storage_root).join(PACK_BITMAP_FILENAME);
        if bitmap_path.exists() {
            if is_over_budget() {
                snapshot.set_section(
                    CoverNodeKind::PackBitmap,
                    SectionState::UnobservedCover {
                        reason: "coherence scan cancelled or budget exceeded before bitmap check"
                            .to_owned(),
                    },
                );
            } else {
                snapshot.set_section(
                    CoverNodeKind::PackBitmap,
                    inspect_pack_bitmap_file(
                        &bitmap_path,
                        tip_oid_str.clone(),
                        active_revocation_epoch,
                        policy_epoch,
                    ),
                );
            }
        } else {
            snapshot.set_section(CoverNodeKind::PackBitmap, SectionState::NotConfigured);
        }

        // 5. Optional derived LexicalIndex and SymbolIndex covers.
        if is_over_budget() {
            snapshot.set_section(
                CoverNodeKind::LexicalIndex,
                SectionState::UnobservedCover {
                    reason: "coherence scan cancelled or budget exceeded before derived index scan"
                        .to_owned(),
                },
            );
            snapshot.set_section(
                CoverNodeKind::SymbolIndex,
                SectionState::UnobservedCover {
                    reason: "coherence scan cancelled or budget exceeded before derived index scan"
                        .to_owned(),
                },
            );
        } else {
            let basis = CanonicalCoverBasis {
                head_id_hex: &head_id_hex,
                generation_seq,
                alg_str: &alg_str,
                ref_root_hex: &ref_root_hex,
                tip_oid_str: tip_oid_str.as_deref(),
                revocation_epoch: active_revocation_epoch,
                policy_epoch,
                latest_committed_rcr_id: head_body.latest_committed_rcr_id,
                forge_position_root: head_body.forge_position_root,
            };
            let (lexical_state, symbol_state) =
                self.inspect_derived_index_covers_in(request, &basis).await;
            snapshot.set_section(CoverNodeKind::LexicalIndex, lexical_state);
            snapshot.set_section(CoverNodeKind::SymbolIndex, symbol_state);
        }

        // 6. SqlmodelProjection cover (materialized read-model view).
        match admission_result {
            Ok(_) => {
                snapshot.set_section(
                    CoverNodeKind::SqlmodelProjection,
                    SectionState::Observed(LocalSection {
                        head_id_hex,
                        generation_seq,
                        hash_algorithm: alg_str,
                        content_digest_hex: ref_root_hex,
                        tip_commit_oid: tip_oid_str,
                        revocation_epoch: active_revocation_epoch,
                        policy_epoch,
                    }),
                );
            }
            Err(err) => {
                snapshot.set_section(
                    CoverNodeKind::SqlmodelProjection,
                    SectionState::UnobservedCover {
                        reason: format!("sqlmodel/admission projection failed: {err}"),
                    },
                );
            }
        }

        evaluate_canonical_snapshot(&snapshot)
    }

    /// Inspects all eight repository covers with a fresh request context.
    pub async fn check_repository_sheaf_coherence(&self, budget: Duration) -> CoherenceReport {
        let request = self.request_context();
        self.check_repository_sheaf_coherence_in(&request, budget)
            .await
    }

    async fn inspect_derived_index_covers_in(
        &self,
        request: &NodeRequestContext,
        basis: &CanonicalCoverBasis<'_>,
    ) -> (SectionState, SectionState) {
        let heads = match self
            .authority
            .list_heads_snapshot(request.authority(), MultiHeadLimits::default())
            .await
        {
            Ok(heads) => heads,
            Err(err) => {
                let reason = format!("failed to list derived index heads: {err}");
                return (
                    SectionState::UnobservedCover {
                        reason: reason.clone(),
                    },
                    SectionState::UnobservedCover { reason },
                );
            }
        };

        let lexical_prefix = fgit_graph::lexical::namespace_key_prefix(LexicalNamespace {
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id(),
            object_format: self.object_format,
        });
        let mut symbol_prefix = b"fgit-symbol-index/v1/".to_vec();
        symbol_prefix.extend_from_slice(self.tenant_id.as_bytes());
        symbol_prefix.extend_from_slice(self.repository_id.as_bytes());
        symbol_prefix.extend_from_slice(self.repository_incarnation_id().as_bytes());
        symbol_prefix.push(match self.object_format {
            GitHashAlgorithm::Sha1 => 1,
            GitHashAlgorithm::Sha256 => 2,
        });

        let mut lexical_heads = Vec::new();
        let mut symbol_heads = Vec::new();
        for head in &heads {
            if let Some(rest) = head.key.strip_prefix(lexical_prefix.as_slice())
                && (rest.starts_with(b"head/") || rest.starts_with(b"scoped-head/"))
            {
                lexical_heads.push(head.body.as_slice());
            } else if let Some(rest) = head.key.strip_prefix(symbol_prefix.as_slice())
                && rest.starts_with(b"head/")
            {
                symbol_heads.push(head.body.as_slice());
            }
        }

        let bodies_dir = derived_index_store_root(&self.storage_root).join("bodies");
        let payload_files = count_regular_files_bounded(&bodies_dir, MAX_BODY_FILES_SCAN);

        let lexical_state =
            evaluate_index_family_section("lexical_index", &lexical_heads, payload_files, basis);
        let symbol_state =
            evaluate_index_family_section("symbol_index", &symbol_heads, payload_files, basis);
        (lexical_state, symbol_state)
    }
}

struct CanonicalCoverBasis<'a> {
    head_id_hex: &'a str,
    generation_seq: u64,
    alg_str: &'a str,
    ref_root_hex: &'a str,
    tip_oid_str: Option<&'a str>,
    revocation_epoch: u64,
    policy_epoch: u64,
    latest_committed_rcr_id: Option<fgit_types::RepositoryCommitId>,
    forge_position_root: fgit_types::Digest,
}

/// Standalone read-only repository cellular sheaf coherence check directly from
/// `storage_root`.
///
/// Crucially, if `authority.fsqlite` is absent, truncated, corrupt, or fails
/// incarnation verification, this NEVER creates files and NEVER silently skips
/// the check: it returns a deterministic [`CoherenceReport`] with
/// `h1_trivial = false`, `ObstructionClass::UnobservedCover`,
/// `recommends_full_fsck = true`, and `auto_repaired = false`.
#[must_use]
pub fn check_repository_sheaf_coherence_at_storage(
    storage_root: &Path,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    resolution_input: Option<RepositoryResolutionInput>,
    budget: Duration,
) -> CoherenceReport {
    let tenant_hex = encode_hex(tenant_id.as_bytes());
    let repo_hex = encode_hex(repository_id.as_bytes());
    let authority_db = storage_root.join(AUTHORITY_DATABASE_FILE);
    if !authority_db.is_file() {
        return unobserved_storage_report(
            tenant_hex,
            repo_hex,
            format!(
                "mandatory canonical authority database missing at {}",
                authority_db.display()
            ),
        );
    }

    let mut config = NodeConfig::new(storage_root.to_path_buf(), tenant_id, repository_id);
    if let Some(input) = resolution_input {
        config = config.with_resolution_input(input);
    }

    let node = match OneNode::open_existing(config) {
        Ok(node) => node,
        Err(err) => {
            return unobserved_storage_report(
                tenant_hex,
                repo_hex,
                format!("canonical authority database failed to open/authenticate: {err}"),
            );
        }
    };

    let report = node
        .runtime()
        .block_on(node.check_repository_sheaf_coherence(budget));
    let _ = node.shutdown();
    report
}

fn unobserved_storage_report(
    tenant_hex: String,
    repo_hex: String,
    reason: String,
) -> CoherenceReport {
    let mut snapshot = SheafSnapshot::new(tenant_hex, repo_hex, "unknown");
    snapshot.set_section(
        CoverNodeKind::AuthorityHead,
        SectionState::UnobservedCover {
            reason: reason.clone(),
        },
    );
    snapshot.set_section(
        CoverNodeKind::ObjectStore,
        SectionState::UnobservedCover {
            reason: format!("cannot verify object store without canonical authority: {reason}"),
        },
    );
    snapshot.set_section(
        CoverNodeKind::PolicyEpoch,
        SectionState::UnobservedCover {
            reason: format!("cannot verify policy epoch without canonical authority: {reason}"),
        },
    );
    evaluate_canonical_snapshot(&snapshot)
}

fn inspect_pack_bitmap_file(
    bitmap_path: &Path,
    tip_oid_str: Option<String>,
    revocation_epoch: u64,
    policy_epoch: u64,
) -> SectionState {
    let meta = match fs::metadata(bitmap_path) {
        Ok(m) => m,
        Err(err) => {
            return SectionState::UnobservedCover {
                reason: format!("failed to stat pack-bitmap.v2: {err}"),
            };
        }
    };
    if !meta.is_file() {
        return SectionState::UnobservedCover {
            reason: "pack-bitmap.v2 is not a regular file".to_owned(),
        };
    }
    if meta.len() > MAX_PACK_BITMAP_READ_BYTES as u64 {
        return SectionState::UnobservedCover {
            reason: format!(
                "pack-bitmap.v2 size {} exceeds pre-allocation ceiling {MAX_PACK_BITMAP_READ_BYTES}",
                meta.len()
            ),
        };
    }
    let bytes = match fs::read(bitmap_path) {
        Ok(b) => b,
        Err(err) => {
            return SectionState::UnobservedCover {
                reason: format!("failed to read pack-bitmap.v2: {err}"),
            };
        }
    };
    match ReachabilityBitmapIndexV2::decode_bounded(&bytes, MAX_PACK_BITMAP_READ_BYTES) {
        Ok(index) => {
            let alg = match index.format() {
                ObjectFormat::Sha1 => "sha1",
                ObjectFormat::Sha256 => "sha256",
            };
            SectionState::Observed(LocalSection {
                head_id_hex: encode_hex(index.authority_head_digest()),
                generation_seq: index.bitmap_generation(),
                hash_algorithm: alg.to_owned(),
                content_digest_hex: String::new(),
                tip_commit_oid: tip_oid_str,
                revocation_epoch,
                policy_epoch,
            })
        }
        Err(err) => SectionState::UnobservedCover {
            reason: format!("pack-bitmap.v2 failed bounded decode/checksum: {err}"),
        },
    }
}

fn evaluate_index_family_section(
    family_name: &str,
    head_bodies: &[&[u8]],
    payload_files: usize,
    basis: &CanonicalCoverBasis<'_>,
) -> SectionState {
    if head_bodies.is_empty() {
        return SectionState::NotConfigured;
    }
    if payload_files == 0 {
        return SectionState::UnobservedCover {
            reason: format!(
                "{family_name} has {} live authority head(s) but derived-index-store/bodies has 0 payload files",
                head_bodies.len()
            ),
        };
    }

    let mut stale_sample: Option<GraphGenerationBody> = None;
    for raw in head_bodies {
        let body = match decode_body::<GraphGenerationBody>(raw, DecodeLimits::default()) {
            Ok(b) => b,
            Err(err) => {
                return SectionState::UnobservedCover {
                    reason: format!("{family_name} head body decode failed: {err}"),
                };
            }
        };
        let rcr_matches = basis.latest_committed_rcr_id == Some(body.source().source_rcr_id);
        let forge_matches = basis.forge_position_root == body.source().source_forge_position_root;
        if !(rcr_matches && forge_matches) && stale_sample.is_none() {
            stale_sample = Some(body);
        }
    }

    if let Some(stale) = stale_sample {
        let stale_rcr_hex = encode_hex(
            stale
                .source()
                .source_rcr_id
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        );
        let stale_forge_hex =
            encode_hex(stale.source().source_forge_position_root.bytes().as_bytes());
        return SectionState::Observed(LocalSection {
            head_id_hex: format!("stale-rcr:{stale_rcr_hex}"),
            generation_seq: basis.generation_seq.saturating_sub(1),
            hash_algorithm: basis.alg_str.to_owned(),
            content_digest_hex: stale_forge_hex,
            tip_commit_oid: None,
            revocation_epoch: basis.revocation_epoch,
            policy_epoch: basis.policy_epoch,
        });
    }

    SectionState::Observed(LocalSection {
        head_id_hex: basis.head_id_hex.to_owned(),
        generation_seq: basis.generation_seq,
        hash_algorithm: basis.alg_str.to_owned(),
        content_digest_hex: basis.ref_root_hex.to_owned(),
        tip_commit_oid: basis.tip_oid_str.map(str::to_owned),
        revocation_epoch: basis.revocation_epoch,
        policy_epoch: basis.policy_epoch,
    })
}

fn evaluate_canonical_snapshot(snapshot: &SheafSnapshot) -> CoherenceReport {
    // The live extractor always constructs exactly the 8 canonical covers and 10 canonical edges,
    // strictly within MAX_COVER_NODES (64) and MAX_OVERLAP_EDGES (256).
    match evaluate_sheaf_coherence(snapshot) {
        Ok(report) => report,
        Err(_) => unreachable!("canonical 8-cover / 10-edge snapshot always fits sheaf bounds"),
    }
}

fn count_regular_files_bounded(dir: &Path, limit: usize) -> usize {
    let mut stack = vec![dir.to_path_buf()];
    let mut count = 0usize;
    let mut visited = 0usize;
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            visited = visited.saturating_add(1);
            if visited > limit {
                return count;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_file() {
                count = count.saturating_add(1);
            } else if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    count
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use fgit_crypto::{GitObjectKind, git_object_id};
    use fgit_evidence::sheaf_coherence::{ObstructionClass, SHEAF_COHERENCE_SCHEMA};
    use fgit_git_object::ObjectType;
    use fgit_pack::{MemoryObjectGraph, ReachabilityBitmapLimits, ReachabilityGraphNode};
    use fgit_types::{PrincipalId, RefName};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "fg-sheaf-coherence-{label}-{}-{}",
                std::process::id(),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_loose_object(
        git_dir: &Path,
        format: GitHashAlgorithm,
        kind: GitObjectKind,
        name: &str,
        body: &[u8],
    ) -> GitOid {
        let id = git_object_id(format, kind, body);
        let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
        let mut encoded = vec![0x78, 0x01];
        let chunks = raw.chunks(usize::from(u16::MAX));
        let count = chunks.len();
        for (ordinal, chunk) in chunks.enumerate() {
            let length = u16::try_from(chunk.len()).expect("chunk fits u16");
            encoded.push(u8::from(ordinal + 1 == count));
            encoded.extend(length.to_le_bytes());
            encoded.extend((!length).to_le_bytes());
            encoded.extend(chunk);
        }
        let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
            let next = (a + u32::from(*byte)) % 65_521;
            (next, (b + next) % 65_521)
        });
        encoded.extend(((b << 16) | a).to_be_bytes());
        let text = id.to_string();
        fs::create_dir_all(git_dir.join("objects").join(&text[..2])).expect("mkdir objects");
        fs::write(
            git_dir.join("objects").join(&text[..2]).join(&text[2..]),
            encoded,
        )
        .expect("write loose object");
        id
    }

    fn init_repo_with_commit(
        root: &Path,
        tenant: TenantId,
        repo: RepositoryId,
        format: GitHashAlgorithm,
        src_body: &[u8],
    ) -> GitOid {
        let config = NodeConfig::new(root.to_path_buf(), tenant, repo).with_object_format(format);
        let (mut node, _) = OneNode::init(config).expect("init node");
        node.bring_into_service_at_current_head()
            .expect("bring init node into service");

        let git_dir = TempDir::new(&format!("seed-git-{}", format.as_str()));
        fs::create_dir_all(git_dir.0.join("refs/heads")).expect("mkdir refs");
        fs::write(git_dir.0.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        fs::write(
            git_dir.0.join("config"),
            match format {
                GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
                GitHashAlgorithm::Sha256 => {
                    "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
                }
            },
        )
        .expect("write config");

        let blob_oid =
            write_loose_object(&git_dir.0, format, GitObjectKind::Blob, "blob", src_body);
        let mut tree_body = Vec::new();
        tree_body.extend_from_slice(b"100644 lib.rs\0");
        tree_body.extend_from_slice(blob_oid.as_bytes());
        let tree_oid =
            write_loose_object(&git_dir.0, format, GitObjectKind::Tree, "tree", &tree_body);
        let commit_body = format!(
            "tree {tree_oid}\nauthor Test <t@example.com> 1700000000 +0000\ncommitter Test <t@example.com> 1700000000 +0000\n\ninitial commit\n"
        );
        let commit_oid = write_loose_object(
            &git_dir.0,
            format,
            GitObjectKind::Commit,
            "commit",
            commit_body.as_bytes(),
        );
        fs::write(git_dir.0.join("refs/heads/main"), format!("{commit_oid}\n"))
            .expect("write main ref");

        let principal = PrincipalId::from_bytes([0x44; 16]);
        let request = node.import_request_context(None);
        node.runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &request,
                &git_dir.0,
                principal,
                b"coherence-init",
            ))
            .expect("import seed repo");
        node.shutdown().expect("shutdown init node");
        commit_oid
    }

    #[test]
    fn live_sheaf_coherence_detects_missing_authority_wiped_index_and_cross_alg_bitmap_both_formats()
     {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let tenant = TenantId::from_bytes([0x11; 16]);
            let repo = RepositoryId::from_bytes([0x22; 16]);

            // 1. Missing authority.fsqlite MUST fail closed with UnobservedCover (zero silent skip!).
            let empty_dir = TempDir::new(&format!("missing-{}", format.as_str()));
            let missing_report = check_repository_sheaf_coherence_at_storage(
                &empty_dir.0,
                tenant,
                repo,
                None,
                DEFAULT_COHERENCE_BUDGET,
            );
            assert!(!missing_report.h1_trivial);
            assert!(
                missing_report
                    .obstructions
                    .iter()
                    .any(|o| o.class == ObstructionClass::UnobservedCover
                        && o.cover_left == CoverNodeKind::AuthorityHead)
            );
            assert!(missing_report.repair_plan.recommends_full_fsck);
            assert!(!missing_report.auto_repaired);
            assert!(!empty_dir.0.join(AUTHORITY_DATABASE_FILE).exists());

            // 2. Populated healthy repo with no derived indexes yet -> H^1 == 0 (NotConfigured != failure).
            let dir = TempDir::new(&format!("live-{}", format.as_str()));
            let _tip = init_repo_with_commit(
                &dir.0,
                tenant,
                repo,
                format,
                b"pub fn coherence_anchor() -> u64 { 42 }\n",
            );
            let healthy = check_repository_sheaf_coherence_at_storage(
                &dir.0,
                tenant,
                repo,
                None,
                DEFAULT_COHERENCE_BUDGET,
            );
            assert!(healthy.h1_trivial, "expected H^1 == 0, got {healthy:?}");
            assert_eq!(healthy.object_format, format.as_str());
            assert_eq!(
                healthy.cover_states.get(&CoverNodeKind::LexicalIndex),
                Some(&"not_configured")
            );
            assert_eq!(
                healthy.cover_states.get(&CoverNodeKind::PackBitmap),
                Some(&"not_configured")
            );

            // 3. Build real lexical + symbol indexes -> H^1 == 0 with Observed covers!
            let mut node = OneNode::open_existing(NodeConfig::new(dir.0.clone(), tenant, repo))
                .expect("open existing");
            let selected = node
                .runtime()
                .block_on(node.authenticate_authority_head())
                .expect("auth head");
            node.bring_into_service(selected.receipt().generation())
                .expect("bring into service");
            let main_ref = RefName::try_new(b"refs/heads/main").unwrap();
            node.runtime().block_on(async {
                let req = node.request_context();
                node.build_source_index_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    None,
                    Default::default(),
                )
                .await
                .expect("build lexical index");
                node.build_source_symbol_index_with_coverage_local_in(
                    &req,
                    &main_ref,
                    None,
                    None,
                    None,
                    Default::default(),
                    &mut |_| Ok(()),
                )
                .await
                .expect("build symbol index");
            });
            let indexed_report = node
                .runtime()
                .block_on(node.check_repository_sheaf_coherence(DEFAULT_COHERENCE_BUDGET));
            assert!(
                indexed_report.h1_trivial,
                "indexed repo must glue with H^1 == 0: {indexed_report:?}"
            );
            assert_eq!(
                indexed_report
                    .cover_states
                    .get(&CoverNodeKind::LexicalIndex),
                Some(&"observed")
            );
            assert_eq!(
                indexed_report.cover_states.get(&CoverNodeKind::SymbolIndex),
                Some(&"observed")
            );

            // 3b. Zero budget -> fail-closed UnobservedCover (never silent skip!).
            let timeout_report = node
                .runtime()
                .block_on(node.check_repository_sheaf_coherence(Duration::ZERO));
            assert!(!timeout_report.h1_trivial);
            assert!(
                timeout_report
                    .obstructions
                    .iter()
                    .any(|o| o.class == ObstructionClass::UnobservedCover)
            );
            node.shutdown().expect("shutdown indexed node");

            // 4. Plant cross-hash-domain PackBitmap -> DerivedGenerationSkew on PackBitmap!
            let wrong_fmt = match format {
                GitHashAlgorithm::Sha1 => ObjectFormat::Sha256,
                GitHashAlgorithm::Sha256 => ObjectFormat::Sha1,
            };
            let dummy_oid = GitOid::from_hex(
                wrong_fmt,
                &match wrong_fmt {
                    ObjectFormat::Sha1 => "5a".repeat(20),
                    ObjectFormat::Sha256 => "5a".repeat(32),
                },
            )
            .expect("valid synthetic oid");
            let mut graph = MemoryObjectGraph::new(wrong_fmt);
            graph.insert(ReachabilityGraphNode {
                oid: dummy_oid,
                kind: ObjectType::Commit,
                size_bytes: 16,
                children: Vec::new(),
                commit_parents: Vec::new(),
            });
            let wrong_bm = ReachabilityBitmapIndexV2::build(
                &graph,
                healthy.canonical_generation.unwrap_or(1),
                [0xaa; 32],
                &[dummy_oid],
                &[],
                &[],
                ReachabilityBitmapLimits::default(),
            )
            .expect("build cross-domain bitmap");
            let bm_bytes = wrong_bm.encode_bounded(1024 * 1024).expect("encode bitmap");
            let bm_path = derived_index_store_root(&dir.0).join(PACK_BITMAP_FILENAME);
            fs::write(&bm_path, bm_bytes).expect("write planted bitmap");

            let bm_report = check_repository_sheaf_coherence_at_storage(
                &dir.0,
                tenant,
                repo,
                None,
                DEFAULT_COHERENCE_BUDGET,
            );
            assert!(!bm_report.h1_trivial);
            assert!(
                bm_report
                    .obstructions
                    .iter()
                    .any(|o| o.mismatched_fields.contains(&"hash_algorithm"))
            );
            assert!(
                bm_report
                    .repair_plan
                    .steps
                    .iter()
                    .any(|s| s.phase == "rebuild_pack_bitmap")
            );
            fs::remove_file(&bm_path).expect("clean planted bitmap");

            // 5. Wipe derived-index-store/bodies -> UnobservedCover on LexicalIndex & SymbolIndex!
            let bodies_dir = derived_index_store_root(&dir.0).join("bodies");
            fs::remove_dir_all(&bodies_dir).expect("wipe derived-index-store/bodies");
            let wiped_report = check_repository_sheaf_coherence_at_storage(
                &dir.0,
                tenant,
                repo,
                None,
                DEFAULT_COHERENCE_BUDGET,
            );
            assert!(!wiped_report.h1_trivial);
            assert!(
                wiped_report
                    .obstructions
                    .iter()
                    .any(|o| o.class == ObstructionClass::UnobservedCover
                        && o.cover_left == CoverNodeKind::LexicalIndex)
            );
            assert!(
                wiped_report
                    .repair_plan
                    .steps
                    .iter()
                    .any(|s| s.phase == "rebuild_lexical_index")
            );
            assert!(
                wiped_report
                    .repair_plan
                    .steps
                    .iter()
                    .any(|s| s.phase == "rebuild_symbol_index")
            );
            assert!(!wiped_report.auto_repaired);
            assert!(wiped_report.to_json().contains(SHEAF_COHERENCE_SCHEMA));
        }
    }
}
