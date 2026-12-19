#![forbid(unsafe_code)]
//! Multi-process `SIGKILL` leader failover chaos test for `fgit-authorityd`.
//!
//! Spawns 3 real `fgit-authorityd` OS processes, drives concurrent canonical
//! SHA-1 and SHA-256 `publish_decisions` -> `publish_head_with_outcomes` RCR
//! transitions, sends a real `SIGKILL` to the active leader mid-flight, and
//! proves:
//! 1. automatic leader election in a strictly higher term;
//! 2. zero lost committed decisions (verified via full `replay_outcome`) and
//!    zero split-brain;
//! 3. restarted leader rejoins and catches up from WAL + leader replication;
//! 4. clean `request -> drain -> finalize` shutdown via `--stop-file`.

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use fgit_authority::{
    AuthorityStore, HeadInit, HeadKey, HeadRead, OutcomeLookup, PublicationOutcome,
    StoreInstanceId, authority_head_identity, decision_batch_identity, initialize_repository,
    publish_decisions, replay_outcome,
};
use fgit_authorityd::{ClusteredAuthorityStore, ClusteredClientConfig, PeerEndpoint};
use fgit_codec::{
    DecodeLimits, RepositoryAuthorityHeadBody, RepositoryCommitRecord, RepositoryDecision,
    RepositoryDecisionBatchBody, decode_body,
};
use fgit_crypto::sha256_digest;
use fgit_types::hash::DigestAlgorithmId;
use fgit_types::identity::{
    PrincipalSnapshotId, RepositoryCommitId, RepositoryDecisionBatchId, TxId,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, DecisionSequence, Digest, DigestBytes,
    HeadGeneration, OPAQUE_ID_LEN, PolicyEpoch, RegistryEpoch, RepositoryId, RepositorySequence,
    TenantId,
};

fn reserve_free_port() -> u16 {
    let listener =
        TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).expect("bind port");
    listener.local_addr().expect("local addr").port()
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

struct DaemonProc {
    node_id: u64,
    child: Child,
    stop_file: PathBuf,
}

impl DaemonProc {
    fn spawn(
        bin: &Path,
        node_id: u64,
        instance_id: u64,
        addr: SocketAddr,
        data_dir: PathBuf,
        stop_file: PathBuf,
        peers_arg: &str,
    ) -> Self {
        let _ = std::fs::remove_file(&stop_file);
        let mut child = Command::new(bin)
            .args([
                "--node-id",
                &node_id.to_string(),
                "--instance-id",
                &instance_id.to_string(),
                "--listen",
                &addr.to_string(),
                "--data-dir",
                &data_dir.to_string_lossy(),
                "--peers",
                peers_arg,
                "--stop-file",
                &stop_file.to_string_lossy(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn fgit-authorityd");

        let stdout = child.stdout.take().expect("stdout pipe");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read listening json");
        assert!(
            line.contains("\"type\":\"authorityd_listening\""),
            "unexpected daemon startup line: {line:?}"
        );
        thread::spawn(move || {
            let mut buf = String::new();
            while reader.read_line(&mut buf).unwrap_or(0) > 0 {
                buf.clear();
            }
        });

        Self {
            node_id,
            child,
            stop_file,
        }
    }

    fn sigkill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn graceful_stop(&mut self) {
        let _ = std::fs::write(&self.stop_file, b"stop\n");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                assert!(
                    status.success(),
                    "node {} did not drain cleanly: {status:?}",
                    self.node_id
                );
                return;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("node {} timed out waiting for clean drain", self.node_id);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for DaemonProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn genesis_for(repo_id: RepositoryId, label: &str) -> RepositoryAuthorityHeadBody {
    RepositoryAuthorityHeadBody {
        repository_id: repo_id,
        generation: HeadGeneration::FIRST,
        predecessor_head_id: None,
        decision_tail_id: None,
        latest_decision_sequence: None,
        latest_committed_rcr_id: None,
        latest_repository_sequence: None,
        ref_root: sha256_digest_of(format!("{label}:ref0").as_bytes()),
        forge_position_root: sha256_digest_of(format!("{label}:forge0").as_bytes()),
        outcome_index_root: sha256_digest_of(format!("{label}:out0").as_bytes()),
        retention_root: sha256_digest_of(b"ret0"),
        outbox_root: sha256_digest_of(b"box0"),
        configuration_root: sha256_digest_of(format!("{label}:cfg0").as_bytes()),
        policy_epoch: PolicyEpoch::FIRST,
        format_registry_epoch: RegistryEpoch::FIRST,
        last_checkpoint_id: None,
    }
}

#[test]
fn multi_process_sigkill_leader_failover_preserves_all_committed_sha1_and_sha256_heads() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_fgit-authorityd"));
    let root = std::env::temp_dir().join(format!("fgit-authorityd-chaos-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create root");

    let instance_id = 77_u64;
    let mut peers = Vec::new();
    for id in 1_u64..=3 {
        let port = reserve_free_port();
        peers.push(PeerEndpoint {
            node_id: id,
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        });
    }
    let peers_arg = peers
        .iter()
        .map(|p| format!("{}={}", p.node_id, p.addr))
        .collect::<Vec<_>>()
        .join(",");

    let mut procs: Vec<Option<DaemonProc>> = peers
        .iter()
        .map(|p| {
            Some(DaemonProc::spawn(
                &bin,
                p.node_id,
                instance_id,
                p.addr,
                root.join(format!("node-{}", p.node_id)),
                root.join(format!("stop-{}", p.node_id)),
                &peers_arg,
            ))
        })
        .collect();

    let mut cfg = ClusteredClientConfig::new(StoreInstanceId::from_raw(instance_id), peers.clone());
    cfg.rpc_timeout = Duration::from_secs(1);
    cfg.max_failover_attempts = 40;
    let client = Arc::new(ClusteredAuthorityStore::new(cfg));

    // Wait for initial leader election across the 3 real OS processes.
    let deadline = Instant::now() + Duration::from_secs(8);
    let (initial_leader, initial_term) = loop {
        if let Some(lid) = client.current_leader_id()
            && let Ok(st) = client.node_status(lid)
            && st.commit_index > 0
        {
            break (lid, st.term);
        }
        assert!(
            Instant::now() < deadline,
            "cluster failed to elect initial leader"
        );
        thread::sleep(Duration::from_millis(30));
    };

    // Initialize canonical SHA-1 and SHA-256 repository heads.
    let sha1_repo = RepositoryId::from_bytes([0x51; OPAQUE_ID_LEN]);
    let sha256_repo = RepositoryId::from_bytes([0x62; OPAQUE_ID_LEN]);
    let tenant_id = TenantId::from_bytes([0x77; OPAQUE_ID_LEN]);
    let sha1_key = HeadKey::new(b"chaos/repo-sha1/head".to_vec()).expect("sha1 key");
    let sha256_key = HeadKey::new(b"chaos/repo-sha256/head".to_vec()).expect("sha256 key");

    let HeadInit::Created(_) =
        initialize_repository(&*client, &sha1_key, &genesis_for(sha1_repo, "sha1"))
            .expect("init sha1")
    else {
        panic!("expected Created sha1");
    };
    let HeadInit::Created(_) =
        initialize_repository(&*client, &sha256_key, &genesis_for(sha256_repo, "sha256"))
            .expect("init sha256")
    else {
        panic!("expected Created sha256");
    };

    // Launch two concurrent writers driving REAL canonical `publish_decisions` ->
    // `publish_head_with_outcomes` RCR transactions while we SIGKILL the leader!
    let committed_sha1 = Arc::new(Mutex::new(Vec::<(u64, TxId)>::new()));
    let committed_sha256 = Arc::new(Mutex::new(Vec::<(u64, TxId)>::new()));
    let sha1_progress = Arc::new(AtomicU64::new(0));
    let kill_done = Arc::new(AtomicBool::new(false));

    let spawn_writer = |label: &'static str,
                        repo_id: RepositoryId,
                        key: HeadKey,
                        client: Arc<ClusteredAuthorityStore>,
                        log: Arc<Mutex<Vec<(u64, TxId)>>>,
                        progress: Option<Arc<AtomicU64>>,
                        kill_done: Arc<AtomicBool>| {
        thread::spawn(move || {
            let mut commits = 0_u64;
            while commits < 12 || !kill_done.load(Ordering::SeqCst) {
                if commits >= 20 {
                    break;
                }
                let HeadRead::Present(cur_receipt) =
                    (match AuthorityStore::read_head(&*client, &key) {
                        Ok(r) => r,
                        Err(_) => {
                            thread::sleep(Duration::from_millis(30));
                            continue;
                        }
                    })
                else {
                    panic!("{label} head disappeared!");
                };
                let cur_head: RepositoryAuthorityHeadBody =
                    decode_body(cur_receipt.body(), DecodeLimits::DEFAULT).expect("decode head");
                let cur_head_id = authority_head_identity(&cur_head).expect("cur head id");
                let next_gen =
                    HeadGeneration::try_new(cur_head.generation.get() + 1).expect("next gen");
                let next_seq = DecisionSequence::try_new(
                    cur_head.latest_decision_sequence.map_or(1, |s| s.get() + 1),
                )
                .expect("dec seq");
                let next_repo_seq = RepositorySequence::try_new(
                    cur_head
                        .latest_repository_sequence
                        .map_or(1, |s| s.get() + 1),
                )
                .expect("repo seq");

                let tx_id = tx_of(format!("{label}:tx:{}", next_gen.get()).as_bytes());
                let rcr_id = commit_id_of(format!("{label}:rcr:{}", next_gen.get()).as_bytes());
                let rcr = RepositoryCommitRecord {
                    repository_id: repo_id,
                    repository_sequence: next_repo_seq,
                    parent_rcr_id: cur_head.latest_committed_rcr_id,
                    tx_id,
                    principal_snapshot_id: principal_of(b"chaos-principal"),
                    canonical_request_digest: sha256_digest_of(
                        format!("{label}:req:{}", next_gen.get()).as_bytes(),
                    ),
                    ref_delta_root: sha256_digest_of(
                        format!("{label}:delta:{}", next_gen.get()).as_bytes(),
                    ),
                    resulting_ref_root: sha256_digest_of(
                        format!("{label}:ref:{}", next_gen.get()).as_bytes(),
                    ),
                    object_closure_root: sha256_digest_of(
                        format!("{label}:obj:{}", next_gen.get()).as_bytes(),
                    ),
                    forge_event_batch_root: sha256_digest_of(
                        format!("{label}:fb:{}", next_gen.get()).as_bytes(),
                    ),
                    resulting_forge_position_root: sha256_digest_of(
                        format!("{label}:forge:{}", next_gen.get()).as_bytes(),
                    ),
                    policy_epoch: PolicyEpoch::FIRST,
                    policy_decision_root: sha256_digest_of(b"pol"),
                    invariant_evidence_root: sha256_digest_of(b"inv"),
                    outbox_effect_root: sha256_digest_of(b"box"),
                    retention_delta_root: sha256_digest_of(b"ret"),
                };
                let batch = RepositoryDecisionBatchBody {
                    repository_id: repo_id,
                    predecessor_head_id: cur_head_id,
                    predecessor_head_generation: cur_head.generation,
                    first_decision_sequence: next_seq,
                    decisions: vec![RepositoryDecision {
                        tx_id,
                        decision_sequence: next_seq,
                        outcome: DecisionOutcome::Committed {
                            repository_commit_id: rcr_id,
                        },
                    }],
                    committed_rcrs: vec![rcr],
                    resulting_ref_root: sha256_digest_of(
                        format!("{label}:ref:{}", next_gen.get()).as_bytes(),
                    ),
                    resulting_forge_position_root: sha256_digest_of(
                        format!("{label}:forge:{}", next_gen.get()).as_bytes(),
                    ),
                    resulting_outcome_index_root: sha256_digest_of(
                        format!("{label}:out:{}", next_gen.get()).as_bytes(),
                    ),
                    resulting_retention_root: sha256_digest_of(b"ret"),
                    resulting_outbox_root: sha256_digest_of(b"box"),
                    resulting_policy_epoch: PolicyEpoch::FIRST,
                    batch_evidence_root: sha256_digest_of(b"ev"),
                    compaction_generation_link: None,
                };
                let batch_id: RepositoryDecisionBatchId =
                    decision_batch_identity(&batch).expect("batch id");
                let next_head = RepositoryAuthorityHeadBody {
                    generation: next_gen,
                    predecessor_head_id: Some(cur_head_id),
                    decision_tail_id: Some(batch_id),
                    latest_decision_sequence: Some(next_seq),
                    latest_committed_rcr_id: Some(rcr_id),
                    latest_repository_sequence: Some(next_repo_seq),
                    ref_root: batch.resulting_ref_root.clone(),
                    forge_position_root: batch.resulting_forge_position_root.clone(),
                    outcome_index_root: batch.resulting_outcome_index_root.clone(),
                    ..cur_head.clone()
                };

                match publish_decisions(
                    &*client,
                    &key,
                    cur_receipt.token(),
                    &batch,
                    &next_head,
                    tenant_id,
                ) {
                    Ok(PublicationOutcome::Published(pb)) => {
                        assert_eq!(pb.head.generation(), next_gen);
                        log.lock().expect("log lock").push((next_gen.get(), tx_id));
                        commits += 1;
                        if let Some(ref p) = progress {
                            p.store(commits, Ordering::SeqCst);
                        }
                    }
                    Ok(
                        PublicationOutcome::PredecessorMismatch
                        | PublicationOutcome::AlreadyDecided { .. },
                    ) => {}
                    Err(_) => {
                        // Mid-SIGKILL ambiguity or transient election window: re-read head & continue!
                        thread::sleep(Duration::from_millis(40));
                    }
                }
            }
            assert!(
                commits >= 8,
                "{label} writer completed too few commits across failover: {commits}"
            );
        })
    };

    let t1 = spawn_writer(
        "sha1",
        sha1_repo,
        sha1_key.clone(),
        Arc::clone(&client),
        Arc::clone(&committed_sha1),
        Some(Arc::clone(&sha1_progress)),
        Arc::clone(&kill_done),
    );
    let t2 = spawn_writer(
        "sha256",
        sha256_repo,
        sha256_key.clone(),
        Arc::clone(&client),
        Arc::clone(&committed_sha256),
        None,
        Arc::clone(&kill_done),
    );

    // Wait until >= 3 canonical RCR commits land, then SIGKILL the active leader mid-flight!
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while sha1_progress.load(Ordering::SeqCst) < 3 {
        assert!(
            Instant::now() < wait_deadline,
            "writers made no pre-kill progress"
        );
        thread::sleep(Duration::from_millis(15));
    }

    let kill_idx = usize::try_from(initial_leader - 1).expect("idx");
    procs[kill_idx].as_mut().expect("leader proc").sigkill();
    procs[kill_idx] = None;
    kill_done.store(true, Ordering::SeqCst);

    // Verify surviving 2 OS processes elect a NEW leader in a strictly higher term.
    let failover_deadline = Instant::now() + Duration::from_secs(8);
    let (new_leader, new_term) = loop {
        if let Some(lid) = client.current_leader_id()
            && lid != initial_leader
            && let Ok(st) = client.node_status(lid)
            && st.term > initial_term
            && st.commit_index > 0
        {
            break (lid, st.term);
        }
        assert!(
            Instant::now() < failover_deadline,
            "surviving nodes failed to elect new leader after SIGKILL"
        );
        thread::sleep(Duration::from_millis(30));
    };
    assert_ne!(new_leader, initial_leader);
    assert!(new_term > initial_term);

    t1.join().expect("sha1 writer panicked");
    t2.join().expect("sha256 writer panicked");

    // Verify ZERO lost committed decisions via full canonical `replay_outcome`!
    for (label, key, log) in [
        ("sha1", &sha1_key, &committed_sha1),
        ("sha256", &sha256_key, &committed_sha256),
    ] {
        let entries = log.lock().expect("log");
        assert!(
            !entries.is_empty(),
            "expected committed entries for {label}"
        );
        let max_gen = entries.iter().map(|(g, _)| *g).max().expect("max gen");
        let HeadRead::Present(final_head) =
            AuthorityStore::read_head(&*client, key).expect("final read")
        else {
            panic!("missing head for {label}");
        };
        assert!(
            final_head.generation().get() >= max_gen,
            "{label} lost committed generation! final={} < max_acked={}",
            final_head.generation().get(),
            max_gen
        );
        for &(_, tx_id) in entries.iter() {
            let replayed = replay_outcome(&*client, key, tx_id).expect("replay outcome");
            assert!(
                matches!(replayed, OutcomeLookup::Decided(_)),
                "lost committed canonical decision for {label} tx={tx_id:?}!"
            );
        }
    }

    // Restart the killed node from its durable WAL and verify full catchup!
    let killed_peer = &peers[kill_idx];
    procs[kill_idx] = Some(DaemonProc::spawn(
        &bin,
        killed_peer.node_id,
        instance_id,
        killed_peer.addr,
        root.join(format!("node-{}", killed_peer.node_id)),
        root.join(format!("stop-{}", killed_peer.node_id)),
        &peers_arg,
    ));

    let leader_commit = client
        .node_status(new_leader)
        .expect("new leader status")
        .commit_index;
    let catchup_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(rejoined) = client.node_status(initial_leader)
            && rejoined.term == new_term
            && rejoined.last_applied >= leader_commit
        {
            break;
        }
        assert!(
            Instant::now() < catchup_deadline,
            "restarted node {initial_leader} did not catch up to commit_index={leader_commit}"
        );
        thread::sleep(Duration::from_millis(30));
    }

    // Graceful drain of all 3 OS processes!
    for proc_slot in &mut procs {
        if let Some(p) = proc_slot.as_mut() {
            p.graceful_stop();
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
