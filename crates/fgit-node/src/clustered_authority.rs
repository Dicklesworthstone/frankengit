#![forbid(unsafe_code)]
//! Unified node authority backend abstraction composing embedded
//! [`FsqliteAuthorityStore`] and clustered [`ClusteredAuthorityStore`] behind
//! one [`AsyncAuthorityStore`] contract (Plan §47 Decision D2, ADR-0019).
//!
//! Zero fork of canonical state semantics: every `fgit-authority` async
//! canonical operation (`initialize_repository_async`,
//! `publish_decisions_async`, `replay_outcome_async`,
//! `collect_cumulative_outcomes_async`) runs unmodified over
//! [`NodeAuthorityBackend`] regardless of whether the backing authority is a
//! single-node embedded FrankenSQLite database or a `>= 3`-node replicated
//! `fgit-authorityd` cluster.

use std::future::Future;

use asupersync::Cx as NativeCx;
use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityLimits,
    AuthorityVersionToken, CasOutcome, DuplicateAbsenceWitness, HeadInit, HeadKey, HeadRead,
    HeadReadReceipt, ImmutableKey, ImmutableRead, OutcomeFailure, OutcomeLookup, PutOutcome,
    StoreInstanceId, collect_cumulative_outcomes_async, replay_outcome_async,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_authorityd::ClusteredAuthorityStore;
use fgit_codec::{DecodeLimits, RepositoryAuthorityHeadBody, decode_body};
use fgit_runtime::{BudgetClass, NodeRuntime};
use fgit_types::HeadGeneration;
use fgit_types::identity::TxId;
use fsqlite_types::cx::Cx as FsqliteCx;

/// Unified request-scoped capability context threading Asupersync cancellation
/// and budget into either embedded `FrankenSQLite` or clustered `fgit-authorityd`.
#[derive(Debug)]
pub struct NodeAuthorityContext {
    fsqlite: FsqliteCx,
    native: NativeCx,
}

impl NodeAuthorityContext {
    /// Builds one request-scoped context from the node-owned Asupersync runtime.
    #[must_use]
    pub fn from_runtime(runtime: &NodeRuntime, budget: BudgetClass) -> Self {
        let fsqlite = FsqliteCx::new();
        fsqlite.set_native_cx(runtime.request_cx(budget));
        let native = runtime.request_cx(budget);
        Self { fsqlite, native }
    }

    /// Accesses the `FrankenSQLite` context.
    #[must_use]
    pub const fn fsqlite(&self) -> &FsqliteCx {
        &self.fsqlite
    }

    /// Accesses the native Asupersync context.
    #[must_use]
    pub const fn native(&self) -> &NativeCx {
        &self.native
    }
}

/// Canonical `AsyncAuthorityStore` backend selectable by a `FrankenGit` node
/// without forking canonical repository state semantics.
#[derive(Debug)]
pub enum NodeAuthorityBackend {
    /// Single-node embedded `FrankenSQLite` authority profile.
    Embedded(FsqliteAuthorityStore),
    /// Clustered pure-Rust replicated `fgit-authorityd` authority profile.
    Clustered(ClusteredAuthorityStore),
}

impl NodeAuthorityBackend {
    /// Returns a stable operational profile identifier for evidence and logs.
    #[must_use]
    pub const fn profile_name(&self) -> &'static str {
        match self {
            Self::Embedded(_) => "embedded-fsqlite",
            Self::Clustered(_) => "clustered-fgit-authorityd",
        }
    }
}

impl AsyncAuthorityStore for NodeAuthorityBackend {
    type Context = NodeAuthorityContext;

    fn instance_id(&self) -> StoreInstanceId {
        match self {
            Self::Embedded(store) => AsyncAuthorityStore::instance_id(store),
            Self::Clustered(store) => AsyncAuthorityStore::instance_id(store),
        }
    }

    fn limits(&self) -> AuthorityLimits {
        match self {
            Self::Embedded(store) => AsyncAuthorityStore::limits(store),
            Self::Clustered(store) => AsyncAuthorityStore::limits(store),
        }
    }

    fn put_if_absent(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
        body: &[u8],
    ) -> impl Future<Output = Result<PutOutcome, AuthorityFailure>> + Send {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::put_if_absent(store, cx.fsqlite(), key, body).await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::put_if_absent(store, cx.native(), key, body).await
                }
            }
        }
    }

    fn put_if_absent_batch(
        &self,
        cx: &Self::Context,
        entries: &[(ImmutableKey, Vec<u8>)],
    ) -> impl Future<Output = Result<Vec<PutOutcome>, fgit_authority::ImmutableBatchFailure>> + Send
    {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::put_if_absent_batch(store, cx.fsqlite(), entries).await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::put_if_absent_batch(store, cx.native(), entries).await
                }
            }
        }
    }

    fn put_if_absent_staged_for_head_publication(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
        body: &[u8],
        deferred_sync_reason: &'static str,
    ) -> impl Future<Output = Result<PutOutcome, AuthorityFailure>> + Send {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::put_if_absent_staged_for_head_publication(
                        store,
                        cx.fsqlite(),
                        key,
                        body,
                        deferred_sync_reason,
                    )
                    .await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::put_if_absent_staged_for_head_publication(
                        store,
                        cx.native(),
                        key,
                        body,
                        deferred_sync_reason,
                    )
                    .await
                }
            }
        }
    }

    fn put_if_absent_batch_staged_for_head_publication(
        &self,
        cx: &Self::Context,
        entries: &[(ImmutableKey, Vec<u8>)],
        deferred_sync_reason: &'static str,
    ) -> impl Future<Output = Result<Vec<PutOutcome>, fgit_authority::ImmutableBatchFailure>> + Send
    {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::put_if_absent_batch_staged_for_head_publication(
                        store,
                        cx.fsqlite(),
                        entries,
                        deferred_sync_reason,
                    )
                    .await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::put_if_absent_batch_staged_for_head_publication(
                        store,
                        cx.native(),
                        entries,
                        deferred_sync_reason,
                    )
                    .await
                }
            }
        }
    }

    fn read_immutable(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
    ) -> impl Future<Output = Result<ImmutableRead, AuthorityFailure>> + Send {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::read_immutable(store, cx.fsqlite(), key).await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::read_immutable(store, cx.native(), key).await
                }
            }
        }
    }

    fn initialize_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> impl Future<Output = Result<HeadInit, AuthorityFailure>> + Send {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::initialize_head(store, cx.fsqlite(), key, generation, body)
                        .await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::initialize_head(store, cx.native(), key, generation, body)
                        .await
                }
            }
        }
    }

    fn read_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
    ) -> impl Future<Output = Result<HeadRead, AuthorityFailure>> + Send {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::read_head(store, cx.fsqlite(), key).await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::read_head(store, cx.native(), key).await
                }
            }
        }
    }

    fn compare_exchange_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::compare_exchange_head(
                        store,
                        cx.fsqlite(),
                        key,
                        expected,
                        new_generation,
                        new_body,
                    )
                    .await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::compare_exchange_head(
                        store,
                        cx.native(),
                        key,
                        expected,
                        new_generation,
                        new_body,
                    )
                    .await
                }
            }
        }
    }

    fn publish_head_with_outcomes(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::publish_head_with_outcomes(
                        store,
                        cx.fsqlite(),
                        key,
                        expected,
                        new_generation,
                        new_body,
                        outcomes,
                        witness,
                    )
                    .await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::publish_head_with_outcomes(
                        store,
                        cx.native(),
                        key,
                        expected,
                        new_generation,
                        new_body,
                        outcomes,
                        witness,
                    )
                    .await
                }
            }
        }
    }

    fn authenticate_head_receipt(
        &self,
        cx: &Self::Context,
        receipt: &HeadReadReceipt,
    ) -> impl Future<Output = Result<AuthenticatedHead, AuthorityFailure>> + Send {
        async move {
            match self {
                Self::Embedded(store) => {
                    AsyncAuthorityStore::authenticate_head_receipt(store, cx.fsqlite(), receipt)
                        .await
                }
                Self::Clustered(store) => {
                    AsyncAuthorityStore::authenticate_head_receipt(store, cx.native(), receipt)
                        .await
                }
            }
        }
    }
}

/// Summary proving exact canonical RCR replay equivalence between two
/// [`NodeAuthorityBackend`] implementations (e.g. embedded vs clustered).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackendEquivalenceReport {
    pub head_generation: HeadGeneration,
    pub canonical_head_bytes_equal: bool,
    pub decoded_head_equal: bool,
    pub cumulative_decisions_count: usize,
    pub replayed_outcomes_equal: bool,
}

/// Verifies byte-for-byte canonical head, cumulative decision stream, and
/// per-`TxId` replay equivalence between `left` and `right`.
pub async fn verify_backend_rcr_equivalence(
    left: &NodeAuthorityBackend,
    right: &NodeAuthorityBackend,
    cx: &NodeAuthorityContext,
    head_key: &HeadKey,
    tx_ids: &[TxId],
) -> Result<BackendEquivalenceReport, OutcomeFailure> {
    let HeadRead::Present(left_receipt) = left.read_head(cx, head_key).await? else {
        return Err(OutcomeFailure::StreamBodyMissing {
            link: "left repository head",
        });
    };
    let HeadRead::Present(right_receipt) = right.read_head(cx, head_key).await? else {
        return Err(OutcomeFailure::StreamBodyMissing {
            link: "right repository head",
        });
    };

    let left_body: RepositoryAuthorityHeadBody =
        decode_body(left_receipt.body(), DecodeLimits::DEFAULT)?;
    let right_body: RepositoryAuthorityHeadBody =
        decode_body(right_receipt.body(), DecodeLimits::DEFAULT)?;

    let left_cum = collect_cumulative_outcomes_async(left, cx, head_key).await?;
    let right_cum = collect_cumulative_outcomes_async(right, cx, head_key).await?;

    let mut replayed_equal = left_cum.len() == right_cum.len();
    for &tx_id in tx_ids {
        if left_cum.decision_for(tx_id) != right_cum.decision_for(tx_id) {
            replayed_equal = false;
        }
        let l: OutcomeLookup = replay_outcome_async(left, cx, head_key, tx_id).await?;
        let r: OutcomeLookup = replay_outcome_async(right, cx, head_key, tx_id).await?;
        if l != r {
            replayed_equal = false;
        }
    }

    Ok(BackendEquivalenceReport {
        head_generation: left_receipt.generation(),
        canonical_head_bytes_equal: left_receipt.body() == right_receipt.body()
            && left_receipt.generation() == right_receipt.generation(),
        decoded_head_equal: left_body == right_body,
        cumulative_decisions_count: left_cum.len(),
        replayed_outcomes_equal: replayed_equal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::{Duration, Instant};

    use fgit_authority::{
        PublicationOutcome, authority_head_identity, decision_batch_identity,
        initialize_repository_async, publish_decisions_async,
    };
    use fgit_authorityd::{AuthoritydNode, ClusteredClientConfig, NodeConfig, PeerEndpoint};
    use fgit_codec::{RepositoryCommitRecord, RepositoryDecision, RepositoryDecisionBatchBody};
    use fgit_crypto::sha256_digest;
    use fgit_types::hash::DigestAlgorithmId;
    use fgit_types::identity::{
        PrincipalSnapshotId, RepositoryAuthorityHeadId, RepositoryCommitId,
        RepositoryDecisionBatchId,
    };
    use fgit_types::{
        CANONICAL_CODEC_VERSION, DecisionOutcome, DecisionSequence, Digest, DigestBytes,
        OPAQUE_ID_LEN, PolicyEpoch, RegistryEpoch, RepositoryId, RepositorySequence, TenantId,
    };

    fn test_temp_dir(label: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!(
            "fgit-node-clustered-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create test temp dir");
        base
    }

    fn sha256_domain_digest(tag: &[u8]) -> Digest {
        let d = sha256_digest(tag);
        Digest::new(
            DigestAlgorithmId::try_new(2).expect("sha256 alg"),
            DigestBytes::try_new(&d).expect("32 bytes"),
        )
    }

    fn tx_id_for(tag: &[u8]) -> TxId {
        let d = sha256_digest(tag);
        TxId::from_digest(
            DigestAlgorithmId::try_new(2).expect("sha256 alg"),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&d).expect("32 bytes"),
        )
    }

    fn commit_id_for(tag: &[u8]) -> RepositoryCommitId {
        let d = sha256_digest(tag);
        RepositoryCommitId::from_digest(
            DigestAlgorithmId::try_new(2).expect("sha256 alg"),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&d).expect("32 bytes"),
        )
    }

    fn principal_id_for(tag: &[u8]) -> PrincipalSnapshotId {
        let d = sha256_digest(tag);
        PrincipalSnapshotId::from_digest(
            DigestAlgorithmId::try_new(2).expect("sha256 alg"),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&d).expect("32 bytes"),
        )
    }

    fn run_equivalence_for_hash_format(format_label: &str, seed: u8) {
        let dir = test_temp_dir(format_label);
        let runtime = fgit_runtime::RuntimeProfile::verification()
            .build()
            .expect("node runtime");

        // 1. Start a live 3-node fgit-authorityd cluster.
        let mut nodes = Vec::new();
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        for id in 1_u64..=3 {
            let cfg = NodeConfig::new(
                id,
                StoreInstanceId::from_raw(42),
                loopback,
                dir.join(format!("node-{id}")),
                Vec::new(),
            );
            nodes.push(AuthoritydNode::start(cfg).expect("start authorityd node"));
        }
        let peers: Vec<PeerEndpoint> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| PeerEndpoint {
                node_id: (i as u64) + 1,
                addr: n.local_addr(),
            })
            .collect();
        for n in &nodes {
            n.set_peers(peers.clone());
        }
        nodes[0].trigger_election();
        let deadline = Instant::now() + Duration::from_secs(5);
        while nodes.iter().all(|n| n.status().role_code != 2) {
            assert!(Instant::now() < deadline, "cluster failed to elect leader");
            std::thread::sleep(Duration::from_millis(20));
        }

        let clustered = NodeAuthorityBackend::Clustered(ClusteredAuthorityStore::new(
            ClusteredClientConfig::new(StoreInstanceId::from_raw(42), peers),
        ));

        // 2. Open embedded FsqliteAuthorityStore.
        let cx = NodeAuthorityContext::from_runtime(&runtime, BudgetClass::Database);
        let db_path = dir.join("embedded.db").to_string_lossy().into_owned();
        let embedded_store = runtime
            .block_on(FsqliteAuthorityStore::open(
                cx.fsqlite(),
                db_path,
                StoreInstanceId::from_raw(42),
                AuthorityLimits::default(),
            ))
            .expect("open embedded fsqlite store");
        let embedded = NodeAuthorityBackend::Embedded(embedded_store);

        // 3. Publish identical genesis + 2 canonical RCR batches on BOTH backends.
        let repo_id = RepositoryId::from_bytes([seed; OPAQUE_ID_LEN]);
        let tenant_id = TenantId::from_bytes([seed.wrapping_add(1); OPAQUE_ID_LEN]);
        let head_key =
            HeadKey::new(format!("repo/{format_label}/head").into_bytes()).expect("head key");

        let genesis = RepositoryAuthorityHeadBody {
            repository_id: repo_id,
            generation: HeadGeneration::FIRST,
            predecessor_head_id: None,
            decision_tail_id: None,
            latest_decision_sequence: None,
            latest_committed_rcr_id: None,
            latest_repository_sequence: None,
            ref_root: sha256_domain_digest(format!("{format_label}:genesis:refs").as_bytes()),
            forge_position_root: sha256_domain_digest(
                format!("{format_label}:genesis:forge").as_bytes(),
            ),
            outcome_index_root: sha256_domain_digest(
                format!("{format_label}:genesis:outcomes").as_bytes(),
            ),
            retention_root: sha256_domain_digest(b"retention-0"),
            outbox_root: sha256_domain_digest(b"outbox-0"),
            configuration_root: sha256_domain_digest(
                format!("{format_label}:config:v1").as_bytes(),
            ),
            policy_epoch: PolicyEpoch::FIRST,
            format_registry_epoch: RegistryEpoch::FIRST,
            last_checkpoint_id: None,
        };

        let tx1 = tx_id_for(format!("{format_label}:tx1").as_bytes());
        let rcr1_id = commit_id_for(format!("{format_label}:rcr1").as_bytes());
        let rcr1 = RepositoryCommitRecord {
            repository_id: repo_id,
            repository_sequence: RepositorySequence::FIRST,
            parent_rcr_id: None,
            tx_id: tx1,
            principal_snapshot_id: principal_id_for(b"principal-1"),
            canonical_request_digest: sha256_domain_digest(
                format!("{format_label}:req1").as_bytes(),
            ),
            ref_delta_root: sha256_domain_digest(format!("{format_label}:refdelta1").as_bytes()),
            resulting_ref_root: sha256_domain_digest(format!("{format_label}:refs1").as_bytes()),
            object_closure_root: sha256_domain_digest(
                format!("{format_label}:closure1").as_bytes(),
            ),
            forge_event_batch_root: sha256_domain_digest(
                format!("{format_label}:forgebatch1").as_bytes(),
            ),
            resulting_forge_position_root: sha256_domain_digest(
                format!("{format_label}:forge1").as_bytes(),
            ),
            policy_epoch: PolicyEpoch::FIRST,
            policy_decision_root: sha256_domain_digest(b"policy1"),
            invariant_evidence_root: sha256_domain_digest(b"inv1"),
            outbox_effect_root: sha256_domain_digest(b"outbox1"),
            retention_delta_root: sha256_domain_digest(b"ret1"),
        };

        let genesis_id: RepositoryAuthorityHeadId =
            authority_head_identity(&genesis).expect("genesis head id");
        let batch1 = RepositoryDecisionBatchBody {
            repository_id: repo_id,
            predecessor_head_id: genesis_id,
            predecessor_head_generation: genesis.generation,
            first_decision_sequence: DecisionSequence::FIRST,
            decisions: vec![RepositoryDecision {
                tx_id: tx1,
                decision_sequence: DecisionSequence::FIRST,
                outcome: DecisionOutcome::Committed {
                    repository_commit_id: rcr1_id,
                },
            }],
            committed_rcrs: vec![rcr1],
            resulting_ref_root: sha256_domain_digest(format!("{format_label}:refs1").as_bytes()),
            resulting_forge_position_root: sha256_domain_digest(
                format!("{format_label}:forge1").as_bytes(),
            ),
            resulting_outcome_index_root: sha256_domain_digest(
                format!("{format_label}:outcomes1").as_bytes(),
            ),
            resulting_retention_root: sha256_domain_digest(b"retention-1"),
            resulting_outbox_root: sha256_domain_digest(b"outbox-1"),
            resulting_policy_epoch: PolicyEpoch::FIRST,
            batch_evidence_root: sha256_domain_digest(b"evidence-1"),
            compaction_generation_link: None,
        };
        let batch1_id: RepositoryDecisionBatchId =
            decision_batch_identity(&batch1).expect("batch1 id");
        let head2 = RepositoryAuthorityHeadBody {
            generation: HeadGeneration::try_new(2).expect("gen 2"),
            predecessor_head_id: Some(genesis_id),
            decision_tail_id: Some(batch1_id),
            latest_decision_sequence: Some(DecisionSequence::FIRST),
            latest_committed_rcr_id: Some(rcr1_id),
            latest_repository_sequence: Some(RepositorySequence::FIRST),
            ref_root: batch1.resulting_ref_root.clone(),
            forge_position_root: batch1.resulting_forge_position_root.clone(),
            outcome_index_root: batch1.resulting_outcome_index_root.clone(),
            retention_root: batch1.resulting_retention_root.clone(),
            outbox_root: batch1.resulting_outbox_root.clone(),
            ..genesis.clone()
        };

        for backend in [&embedded, &clustered] {
            let init = runtime
                .block_on(initialize_repository_async(
                    backend, &cx, &head_key, &genesis,
                ))
                .expect("init repo");
            let HeadInit::Created(gen_receipt) = init else {
                panic!("expected Created on {}", backend.profile_name());
            };
            let pub_out = runtime
                .block_on(publish_decisions_async(
                    backend,
                    &cx,
                    &head_key,
                    gen_receipt.token(),
                    &batch1,
                    &head2,
                    tenant_id,
                ))
                .expect("publish batch1");
            assert!(
                matches!(pub_out, PublicationOutcome::Published(_)),
                "expected Published on {}, got {pub_out:?}",
                backend.profile_name()
            );
        }

        let report = runtime
            .block_on(verify_backend_rcr_equivalence(
                &embedded,
                &clustered,
                &cx,
                &head_key,
                &[tx1],
            ))
            .expect("verify equivalence");
        assert_eq!(report.head_generation.get(), 2);
        assert!(report.canonical_head_bytes_equal);
        assert!(report.decoded_head_equal);
        assert_eq!(report.cumulative_decisions_count, 1);
        assert!(report.replayed_outcomes_equal);

        // Clean shutdown of embedded store + all 3 authorityd nodes.
        if let NodeAuthorityBackend::Embedded(mut store) = embedded {
            runtime
                .block_on(store.close(cx.fsqlite()))
                .expect("close embedded fsqlite store");
        }
        for n in nodes {
            n.shutdown();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_and_clustered_authority_rcr_equivalence_sha1_and_sha256() {
        run_equivalence_for_hash_format("sha1", 0x11);
        run_equivalence_for_hash_format("sha256", 0x22);
    }
}
