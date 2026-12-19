#![forbid(unsafe_code)]
//! Unit, conformance, partition term-fencing, quorum-loss, anti-rollback,
//! atomic `publish_head_with_outcomes`, and SHA-1/SHA-256 RCR replay
//! equivalence tests for `fgit-authorityd`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fgit_authority::{
    AsyncAuthorityStore, AuthorityFailure, AuthorityLimits, AuthorityRefusal, AuthorityStore,
    CasOutcome, DuplicateAbsenceWitness, HeadInit, HeadKey, HeadRead, ImmutableKey, ImmutableRead,
    OutcomeFailure, PublicationOutcome, PutOutcome, StoreInstanceId, authority_head_identity,
    collect_cumulative_outcomes_async, decision_batch_identity, initialize_repository_async,
    outcome_key, publish_decisions_async, replay_outcome_async, run_authority_conformance,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_authorityd::{
    AuthoritydNode, ClusterError, ClusteredAuthorityStore, ClusteredClientConfig, NodeConfig,
    PartitionMatrix, PeerEndpoint,
};
use fgit_codec::{
    RepositoryAuthorityHeadBody, RepositoryCommitRecord, RepositoryDecision,
    RepositoryDecisionBatchBody,
};
use fgit_crypto::sha256_digest;
use fgit_runtime::{BudgetClass, RuntimeProfile};
use fgit_types::hash::DigestAlgorithmId;
use fgit_types::identity::{
    PrincipalSnapshotId, RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryDecisionBatchId,
    TxId,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, DecisionSequence, Digest, DigestBytes,
    HeadGeneration, OPAQUE_ID_LEN, PolicyEpoch, RegistryEpoch, RepositoryId, RepositorySequence,
    TenantId,
};
use fsqlite_types::cx::Cx as FsqliteCx;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "fgit-authorityd-unit-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct LiveCluster {
    dir: PathBuf,
    nodes: Vec<Option<AuthoritydNode>>,
    peers: Vec<PeerEndpoint>,
    instance_id: StoreInstanceId,
    limits: AuthorityLimits,
    partition: Arc<PartitionMatrix>,
}

impl LiveCluster {
    fn start(label: &str, instance_id: StoreInstanceId, limits: AuthorityLimits) -> Self {
        let dir = fresh_temp_dir(label);
        let partition = Arc::new(PartitionMatrix::new());
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut nodes = Vec::new();
        for id in 1_u64..=3 {
            let mut cfg = NodeConfig::new(
                id,
                instance_id,
                loopback,
                dir.join(format!("node-{id}")),
                Vec::new(),
            );
            cfg.limits = limits;
            cfg.election_timeout = Duration::from_millis(160 + id * 60);
            cfg.heartbeat_interval = Duration::from_millis(40);
            cfg.peer_rpc_timeout = Duration::from_millis(150);
            cfg.partition = Some(Arc::clone(&partition));
            nodes.push(Some(AuthoritydNode::start(cfg).expect("start node")));
        }
        let peers: Vec<PeerEndpoint> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| PeerEndpoint {
                node_id: (i as u64) + 1,
                addr: n.as_ref().expect("node").local_addr(),
            })
            .collect();
        for n in nodes.iter().flatten() {
            n.set_peers(peers.clone());
        }
        if let Some(first) = nodes[0].as_ref() {
            first.trigger_election();
        }
        let cluster = Self {
            dir,
            nodes,
            peers,
            instance_id,
            limits,
            partition,
        };
        cluster.wait_for_leader(Duration::from_secs(5));
        cluster
    }

    fn wait_for_leader(&self, timeout: Duration) -> (u64, u64) {
        let deadline = Instant::now() + timeout;
        loop {
            for n in self.nodes.iter().flatten() {
                let st = n.status();
                if st.role_code == 2 && st.commit_index > 0 {
                    return (st.node_id, st.term);
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for cluster leader"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_for_leader_among(
        &self,
        allowed_ids: &[u64],
        min_term: u64,
        timeout: Duration,
    ) -> (u64, u64) {
        let deadline = Instant::now() + timeout;
        loop {
            for n in self.nodes.iter().flatten() {
                let st = n.status();
                if allowed_ids.contains(&st.node_id)
                    && st.role_code == 2
                    && st.term >= min_term
                    && st.commit_index > 0
                {
                    return (st.node_id, st.term);
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for leader among {allowed_ids:?} with term >= {min_term}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn client(&self) -> ClusteredAuthorityStore {
        let mut cfg = ClusteredClientConfig::new(self.instance_id, self.peers.clone());
        cfg.limits = self.limits;
        cfg.rpc_timeout = Duration::from_millis(800);
        cfg.max_failover_attempts = 20;
        ClusteredAuthorityStore::new(cfg)
    }

    fn single_node_client(&self, node_id: u64) -> ClusteredAuthorityStore {
        let peer = self
            .peers
            .iter()
            .find(|p| p.node_id == node_id)
            .expect("peer")
            .clone();
        let mut cfg = ClusteredClientConfig::new(self.instance_id, vec![peer]);
        cfg.limits = self.limits;
        cfg.rpc_timeout = Duration::from_millis(400);
        cfg.max_failover_attempts = 2;
        ClusteredAuthorityStore::new(cfg)
    }

    fn stop_node(&mut self, node_id: u64) {
        let idx = usize::try_from(node_id - 1).expect("node idx");
        if let Some(node) = self.nodes[idx].take() {
            node.shutdown();
        }
    }

    fn restart_node(&mut self, node_id: u64) {
        let idx = usize::try_from(node_id - 1).expect("node idx");
        let addr = self.peers[idx].addr;
        let mut cfg = NodeConfig::new(
            node_id,
            self.instance_id,
            addr,
            self.dir.join(format!("node-{node_id}")),
            self.peers.clone(),
        );
        cfg.limits = self.limits;
        cfg.election_timeout = Duration::from_millis(160 + node_id * 60);
        cfg.heartbeat_interval = Duration::from_millis(40);
        cfg.peer_rpc_timeout = Duration::from_millis(150);
        cfg.partition = Some(Arc::clone(&self.partition));
        self.nodes[idx] = Some(AuthoritydNode::start(cfg).expect("restart node"));
    }

    fn shutdown_all(mut self) {
        for slot in &mut self.nodes {
            if let Some(node) = slot.take() {
                node.shutdown();
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Drop for LiveCluster {
    fn drop(&mut self) {
        for slot in &mut self.nodes {
            if let Some(node) = slot.take() {
                node.shutdown();
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Wrapper tying a live 3-node cluster lifetime to `ClusteredAuthorityStore`
/// so `fgit_authority::suite::run_authority_conformance` runs unmodified!
struct ClusterBackedStore {
    _cluster: LiveCluster,
    client: ClusteredAuthorityStore,
}

impl AuthorityStore for ClusterBackedStore {
    fn instance_id(&self) -> StoreInstanceId {
        AuthorityStore::instance_id(&self.client)
    }

    fn limits(&self) -> AuthorityLimits {
        AuthorityStore::limits(&self.client)
    }

    fn put_if_absent(
        &self,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, AuthorityFailure> {
        AuthorityStore::put_if_absent(&self.client, key, body)
    }

    fn read_immutable(&self, key: &ImmutableKey) -> Result<ImmutableRead, AuthorityFailure> {
        AuthorityStore::read_immutable(&self.client, key)
    }

    fn initialize_head(
        &self,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<HeadInit, AuthorityFailure> {
        AuthorityStore::initialize_head(&self.client, key, generation, body)
    }

    fn read_head(&self, key: &HeadKey) -> Result<HeadRead, AuthorityFailure> {
        AuthorityStore::read_head(&self.client, key)
    }

    fn compare_exchange_head(
        &self,
        key: &HeadKey,
        expected: fgit_authority::AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> Result<CasOutcome, AuthorityFailure> {
        AuthorityStore::compare_exchange_head(&self.client, key, expected, new_generation, new_body)
    }

    fn publish_head_with_outcomes(
        &self,
        key: &HeadKey,
        expected: fgit_authority::AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> Result<CasOutcome, AuthorityFailure> {
        AuthorityStore::publish_head_with_outcomes(
            &self.client,
            key,
            expected,
            new_generation,
            new_body,
            outcomes,
            witness,
        )
    }

    fn authenticate_head_receipt(
        &self,
        receipt: &fgit_authority::HeadReadReceipt,
    ) -> Result<fgit_authority::AuthenticatedHead, AuthorityFailure> {
        AuthorityStore::authenticate_head_receipt(&self.client, receipt)
    }
}

#[test]
fn cluster_passes_unmodified_authority_conformance_suite() {
    let limits = AuthorityLimits {
        body_bytes: 64 * 1024,
        ..AuthorityLimits::default()
    };
    let report = run_authority_conformance(|instance| {
        let cluster = LiveCluster::start("ac", instance, limits);
        let client = cluster.client();
        ClusterBackedStore {
            _cluster: cluster,
            client,
        }
    });
    assert!(
        report.is_pass(),
        "conformance failures: {:?}",
        report
            .failures()
            .map(|c| format!("{}: {}", c.id, c.detail))
            .collect::<Vec<_>>()
    );
    assert!(report.checks().len() >= 20);
}

#[test]
fn cluster_term_fencing_and_split_brain_partition_refusal() {
    let cluster = LiveCluster::start(
        "split-brain",
        StoreInstanceId::from_raw(7),
        AuthorityLimits::default(),
    );
    let (old_leader, old_term) = cluster.wait_for_leader(Duration::from_secs(5));
    let client = cluster.client();

    let key = HeadKey::new(b"repo/split/head".to_vec()).expect("key");
    let HeadInit::Created(gen1) =
        AuthorityStore::initialize_head(&client, &key, HeadGeneration::FIRST, b"body-gen-1")
            .expect("init gen 1")
    else {
        panic!("expected Created");
    };
    let CasOutcome::Committed(gen2) = AuthorityStore::compare_exchange_head(
        &client,
        &key,
        gen1.token(),
        HeadGeneration::try_new(2).expect("gen 2"),
        b"body-gen-2",
    )
    .expect("commit gen 2") else {
        panic!("expected Committed");
    };

    // Partition the old leader away from the surviving 2-node majority.
    cluster.partition.isolate(old_leader, &[1, 2, 3]);
    let survivors: Vec<u64> = [1_u64, 2, 3]
        .into_iter()
        .filter(|&id| id != old_leader)
        .collect();
    let (new_leader, new_term) =
        cluster.wait_for_leader_among(&survivors, old_term + 1, Duration::from_secs(5));
    assert_ne!(new_leader, old_leader);
    assert!(new_term > old_term);

    // Isolated old leader MUST refuse both writes AND stale linearizable reads!
    let stale_client = cluster.single_node_client(old_leader);
    let stale_write = AuthorityStore::compare_exchange_head(
        &stale_client,
        &key,
        gen2.token(),
        HeadGeneration::try_new(3).expect("gen 3"),
        b"stale-leader-write",
    );
    assert!(
        matches!(
            stale_write,
            Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
        ),
        "isolated old leader must refuse writes fail-closed, got {stale_write:?}"
    );
    let stale_read = AuthorityStore::read_head(&stale_client, &key);
    assert!(
        matches!(
            stale_read,
            Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
        ),
        "isolated old leader must refuse stale linearizable reads, got {stale_read:?}"
    );

    // Surviving majority commits gen 3 and gen 4 cleanly using the exact token
    // minted by the old leader (deterministic SHA-256 token verification across terms!).
    let CasOutcome::Committed(gen3) = AuthorityStore::compare_exchange_head(
        &client,
        &key,
        gen2.token(),
        HeadGeneration::try_new(3).expect("gen 3"),
        b"majority-gen-3",
    )
    .expect("majority gen 3") else {
        panic!("expected Committed gen 3");
    };
    let CasOutcome::Committed(gen4) = AuthorityStore::compare_exchange_head(
        &client,
        &key,
        gen3.token(),
        HeadGeneration::try_new(4).expect("gen 4"),
        b"majority-gen-4",
    )
    .expect("majority gen 4") else {
        panic!("expected Committed gen 4");
    };

    // Heal partition: old leader MUST step down to Follower in new_term and catch up.
    cluster.partition.heal_all();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = cluster.nodes[usize::try_from(old_leader - 1).expect("idx")]
            .as_ref()
            .expect("old leader")
            .status();
        let leader_st = cluster.nodes[usize::try_from(new_leader - 1).expect("idx")]
            .as_ref()
            .expect("new leader")
            .status();
        if st.role_code == 0 && st.term == new_term && st.last_applied >= leader_st.commit_index {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "old leader did not step down & catch up: old={st:?} new={leader_st:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let HeadRead::Present(final_head) =
        AuthorityStore::read_head(&client, &key).expect("final read")
    else {
        panic!("expected Present");
    };
    assert_eq!(final_head, gen4);
    assert_eq!(final_head.body(), b"majority-gen-4");
    cluster.shutdown_all();
}

#[test]
fn cluster_minority_quorum_fails_closed_and_recovers_from_wal() {
    let mut cluster = LiveCluster::start(
        "quorum",
        StoreInstanceId::from_raw(9),
        AuthorityLimits::default(),
    );
    let client = cluster.client();
    let key = HeadKey::new(b"repo/quorum/head".to_vec()).expect("key");
    let HeadInit::Created(gen1) =
        AuthorityStore::initialize_head(&client, &key, HeadGeneration::FIRST, b"durable-gen-1")
            .expect("init gen 1")
    else {
        panic!("expected Created");
    };

    // Shut down 2 of 3 nodes -> remaining 1 node is a strict minority (1 < 2).
    cluster.stop_node(2);
    cluster.stop_node(3);

    let solo_client = cluster.single_node_client(1);
    assert!(
        matches!(
            AuthorityStore::compare_exchange_head(
                &solo_client,
                &key,
                gen1.token(),
                HeadGeneration::try_new(2).expect("gen 2"),
                b"minority-must-fail"
            ),
            Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
        ),
        "minority cluster must refuse writes"
    );
    assert!(
        matches!(
            AuthorityStore::read_head(&solo_client, &key),
            Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
        ),
        "minority cluster must refuse linearizable reads"
    );

    // Restart node 2 from its durable WAL -> quorum (2/3) restored!
    cluster.restart_node(2);
    let _ = cluster.wait_for_leader_among(&[1, 2], 1, Duration::from_secs(5));
    let HeadRead::Present(after_recovery) =
        AuthorityStore::read_head(&client, &key).expect("read after quorum restored")
    else {
        panic!("expected Present after recovery");
    };
    assert_eq!(after_recovery.generation(), HeadGeneration::FIRST);
    assert_eq!(after_recovery.body(), b"durable-gen-1");

    let CasOutcome::Committed(gen2) = AuthorityStore::compare_exchange_head(
        &client,
        &key,
        after_recovery.token(),
        HeadGeneration::try_new(2).expect("gen 2"),
        b"recovered-gen-2",
    )
    .expect("commit gen 2 after recovery") else {
        panic!("expected Committed");
    };
    assert_eq!(gen2.body(), b"recovered-gen-2");
    cluster.shutdown_all();
}

#[test]
fn cluster_anti_rollback_refuses_higher_acknowledged_root_unresolved() {
    let cluster = LiveCluster::start(
        "anti-rollback",
        StoreInstanceId::from_raw(13),
        AuthorityLimits::default(),
    );
    let (leader_id, _) = cluster.wait_for_leader(Duration::from_secs(5));
    let client = cluster.client();
    let key = HeadKey::new(b"repo/anti-rollback/head".to_vec()).expect("key");

    let HeadInit::Created(gen1) =
        AuthorityStore::initialize_head(&client, &key, HeadGeneration::FIRST, b"gen-1")
            .expect("init gen 1")
    else {
        panic!("expected Created");
    };

    // Record an acknowledged root floor at generation 5 while observable head is generation 1.
    cluster.nodes[usize::try_from(leader_id - 1).expect("idx")]
        .as_ref()
        .expect("leader")
        .record_acknowledged_root_floor(key.clone(), HeadGeneration::try_new(5).expect("gen 5"))
        .expect("record floor");

    let err = client
        .read_head_checked(&key)
        .expect_err("must refuse silent rollback");
    assert!(
        matches!(
            err,
            ClusterError::HigherAcknowledgedRootUnresolved {
                acknowledged,
                observable: 1,
                ..
            } if acknowledged.get() == 5
        ),
        "expected HigherAcknowledgedRootUnresolved(ack=5, obs=1), got {err:?}"
    );

    // Mutating head against stale gen1 must ALSO fail closed!
    let cas_res = AuthorityStore::compare_exchange_head(
        &client,
        &key,
        gen1.token(),
        HeadGeneration::try_new(2).expect("gen 2"),
        b"silent-rollback-attempt",
    );
    assert!(
        matches!(
            cas_res,
            Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
        ),
        "expected fail-closed refusal under unresolved higher root, got {cas_res:?}"
    );
    cluster.shutdown_all();
}

fn sha256_digest_of(tag: &[u8]) -> Digest {
    let d = sha256_digest(tag);
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("sha256"),
        DigestBytes::try_new(&d).expect("32 bytes"),
    )
}

fn tx_of(tag: &[u8]) -> TxId {
    let d = sha256_digest(tag);
    TxId::from_digest(
        DigestAlgorithmId::try_new(2).expect("sha256"),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&d).expect("32 bytes"),
    )
}

fn commit_id_of(tag: &[u8]) -> RepositoryCommitId {
    let d = sha256_digest(tag);
    RepositoryCommitId::from_digest(
        DigestAlgorithmId::try_new(2).expect("sha256"),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&d).expect("32 bytes"),
    )
}

fn principal_of(tag: &[u8]) -> PrincipalSnapshotId {
    let d = sha256_digest(tag);
    PrincipalSnapshotId::from_digest(
        DigestAlgorithmId::try_new(2).expect("sha256"),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&d).expect("32 bytes"),
    )
}

fn verify_rcr_equivalence_for_format(format_label: &str, seed: u8) {
    let cluster = LiveCluster::start(
        &format!("rcr-{format_label}"),
        StoreInstanceId::from_raw(99),
        AuthorityLimits::default(),
    );
    let clustered = cluster.client();
    let runtime = RuntimeProfile::verification().build().expect("runtime");
    let fsqlite_dir = fresh_temp_dir(&format!("fsqlite-{format_label}"));
    let fsqlite_cx = FsqliteCx::new();
    fsqlite_cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
    let native_cx = runtime.request_cx(BudgetClass::Database);

    let mut embedded = runtime
        .block_on(FsqliteAuthorityStore::open(
            &fsqlite_cx,
            fsqlite_dir.join("auth.db").to_string_lossy().into_owned(),
            StoreInstanceId::from_raw(99),
            AuthorityLimits::default(),
        ))
        .expect("open fsqlite");

    let repo_id = RepositoryId::from_bytes([seed; OPAQUE_ID_LEN]);
    let tenant_id = TenantId::from_bytes([seed.wrapping_add(1); OPAQUE_ID_LEN]);
    let head_key = HeadKey::new(format!("rcr/{format_label}/head").into_bytes()).expect("head key");

    let genesis = RepositoryAuthorityHeadBody {
        repository_id: repo_id,
        generation: HeadGeneration::FIRST,
        predecessor_head_id: None,
        decision_tail_id: None,
        latest_decision_sequence: None,
        latest_committed_rcr_id: None,
        latest_repository_sequence: None,
        ref_root: sha256_digest_of(format!("{format_label}:ref0").as_bytes()),
        forge_position_root: sha256_digest_of(format!("{format_label}:forge0").as_bytes()),
        outcome_index_root: sha256_digest_of(format!("{format_label}:out0").as_bytes()),
        retention_root: sha256_digest_of(b"ret0"),
        outbox_root: sha256_digest_of(b"box0"),
        configuration_root: sha256_digest_of(format!("{format_label}:cfg0").as_bytes()),
        policy_epoch: PolicyEpoch::FIRST,
        format_registry_epoch: RegistryEpoch::FIRST,
        last_checkpoint_id: None,
    };

    let genesis_id: RepositoryAuthorityHeadId =
        authority_head_identity(&genesis).expect("genesis id");
    let tx1 = tx_of(format!("{format_label}:tx1").as_bytes());
    let rcr1_id = commit_id_of(format!("{format_label}:rcr1").as_bytes());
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
        committed_rcrs: vec![RepositoryCommitRecord {
            repository_id: repo_id,
            repository_sequence: RepositorySequence::FIRST,
            parent_rcr_id: None,
            tx_id: tx1,
            principal_snapshot_id: principal_of(b"p1"),
            canonical_request_digest: sha256_digest_of(format!("{format_label}:req1").as_bytes()),
            ref_delta_root: sha256_digest_of(format!("{format_label}:delta1").as_bytes()),
            resulting_ref_root: sha256_digest_of(format!("{format_label}:ref1").as_bytes()),
            object_closure_root: sha256_digest_of(format!("{format_label}:obj1").as_bytes()),
            forge_event_batch_root: sha256_digest_of(format!("{format_label}:fbatch1").as_bytes()),
            resulting_forge_position_root: sha256_digest_of(
                format!("{format_label}:forge1").as_bytes(),
            ),
            policy_epoch: PolicyEpoch::FIRST,
            policy_decision_root: sha256_digest_of(b"pol1"),
            invariant_evidence_root: sha256_digest_of(b"inv1"),
            outbox_effect_root: sha256_digest_of(b"box1"),
            retention_delta_root: sha256_digest_of(b"ret1"),
        }],
        resulting_ref_root: sha256_digest_of(format!("{format_label}:ref1").as_bytes()),
        resulting_forge_position_root: sha256_digest_of(
            format!("{format_label}:forge1").as_bytes(),
        ),
        resulting_outcome_index_root: sha256_digest_of(format!("{format_label}:out1").as_bytes()),
        resulting_retention_root: sha256_digest_of(b"ret1"),
        resulting_outbox_root: sha256_digest_of(b"box1"),
        resulting_policy_epoch: PolicyEpoch::FIRST,
        batch_evidence_root: sha256_digest_of(b"ev1"),
        compaction_generation_link: None,
    };
    let batch1_id: RepositoryDecisionBatchId = decision_batch_identity(&batch1).expect("batch1 id");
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

    // 1. Verify atomic rollback on conflicting outcome key on a separate head slot
    //    via the REAL canonical `publish_decisions_async` -> `publish_head_with_outcomes` path!
    let conflict_head_key =
        HeadKey::new(format!("rcr/{format_label}/conflict-head").into_bytes()).expect("key");
    let HeadInit::Created(conflict_init) = runtime
        .block_on(initialize_repository_async(
            &clustered,
            &native_cx,
            &conflict_head_key,
            &genesis,
        ))
        .expect("conflict init")
    else {
        panic!("expected Created");
    };
    let conflict_tenant = TenantId::from_bytes([seed.wrapping_add(9); OPAQUE_ID_LEN]);
    let poison_key = outcome_key(conflict_tenant, repo_id, tx1).expect("outcome key");
    AuthorityStore::put_if_absent(
        &clustered,
        &poison_key,
        b"corrupt-conflicting-outcome-bytes",
    )
    .expect("seed poison outcome");
    let conflict_err = runtime
        .block_on(publish_decisions_async(
            &clustered,
            &native_cx,
            &conflict_head_key,
            conflict_init.token(),
            &batch1,
            &head2,
            conflict_tenant,
        ))
        .expect_err("conflicting outcome must fail closed atomically");
    assert!(
        matches!(
            conflict_err,
            OutcomeFailure::Codec(_) | OutcomeFailure::AcceleratorConflict { .. }
        ),
        "expected deterministic conflict failure, got {conflict_err:?}"
    );
    let HeadRead::Present(still_gen1) =
        AuthorityStore::read_head(&clustered, &conflict_head_key).expect("read conflict head")
    else {
        panic!("expected Present");
    };
    assert_eq!(
        still_gen1.generation(),
        HeadGeneration::FIRST,
        "rolled-back atomic publish must leave head untouched at generation 1"
    );

    // 2. Initialize + publish identically on Embedded FsqliteAuthorityStore AND Clustered fgit-authorityd.
    let HeadInit::Created(e_init) = runtime
        .block_on(initialize_repository_async(
            &embedded,
            &fsqlite_cx,
            &head_key,
            &genesis,
        ))
        .expect("embedded init")
    else {
        panic!("embedded expected Created");
    };
    let e_pub = runtime
        .block_on(publish_decisions_async(
            &embedded,
            &fsqlite_cx,
            &head_key,
            e_init.token(),
            &batch1,
            &head2,
            tenant_id,
        ))
        .expect("embedded publish");
    assert!(matches!(e_pub, PublicationOutcome::Published(_)));

    let HeadInit::Created(c_init) = runtime
        .block_on(initialize_repository_async(
            &clustered, &native_cx, &head_key, &genesis,
        ))
        .expect("clustered init")
    else {
        panic!("clustered expected Created");
    };
    let c_pub = runtime
        .block_on(publish_decisions_async(
            &clustered,
            &native_cx,
            &head_key,
            c_init.token(),
            &batch1,
            &head2,
            tenant_id,
        ))
        .expect("clustered publish");
    assert!(matches!(c_pub, PublicationOutcome::Published(_)));

    // 3. Verify exact byte-for-byte head + cumulative outcomes + replay equivalence!
    let HeadRead::Present(e_head) = runtime
        .block_on(AsyncAuthorityStore::read_head(
            &embedded,
            &fsqlite_cx,
            &head_key,
        ))
        .expect("e read")
    else {
        panic!("expected embedded head");
    };
    let HeadRead::Present(c_head) = runtime
        .block_on(AsyncAuthorityStore::read_head(
            &clustered, &native_cx, &head_key,
        ))
        .expect("c read")
    else {
        panic!("expected clustered head");
    };
    assert_eq!(e_head.generation(), c_head.generation());
    assert_eq!(e_head.body(), c_head.body());

    let e_cum = runtime
        .block_on(collect_cumulative_outcomes_async(
            &embedded,
            &fsqlite_cx,
            &head_key,
        ))
        .expect("e cum");
    let c_cum = runtime
        .block_on(collect_cumulative_outcomes_async(
            &clustered, &native_cx, &head_key,
        ))
        .expect("c cum");
    assert_eq!(e_cum.len(), c_cum.len());
    assert_eq!(e_cum.decision_for(tx1), c_cum.decision_for(tx1));

    let e_replay = runtime
        .block_on(replay_outcome_async(&embedded, &fsqlite_cx, &head_key, tx1))
        .expect("e replay");
    let c_replay = runtime
        .block_on(replay_outcome_async(&clustered, &native_cx, &head_key, tx1))
        .expect("c replay");
    assert_eq!(e_replay, c_replay);

    // Verify duplicate re-submission via publish_decisions_async classifies idempotently!
    let dup_check: Result<PublicationOutcome, OutcomeFailure> =
        runtime.block_on(publish_decisions_async(
            &clustered,
            &native_cx,
            &head_key,
            c_head.token(),
            &batch1,
            &head2,
            tenant_id,
        ));
    assert!(
        matches!(dup_check, Ok(PublicationOutcome::AlreadyDecided { .. })),
        "re-submitting decided tx must classify idempotently, got {dup_check:?}"
    );

    runtime
        .block_on(embedded.close(&fsqlite_cx))
        .expect("close fsqlite");
    cluster.shutdown_all();
    let _ = std::fs::remove_dir_all(&fsqlite_dir);
}

#[test]
fn cluster_rcr_replay_equivalence_vs_fsqlite_sha1_and_sha256() {
    verify_rcr_equivalence_for_format("sha1", 0x31);
    verify_rcr_equivalence_for_format("sha256", 0x42);
}
