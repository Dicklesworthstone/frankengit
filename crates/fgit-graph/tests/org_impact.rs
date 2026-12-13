//! Comprehensive unit and integration tests for cross-repository dependency
//! and artifact impact explanations at a pinned organization snapshot
//! (`frankengit-9zbb`).

use std::collections::{BTreeMap, BTreeSet};

use fgit_crypto::{IdentityDomain, internal_algorithm_id, internal_digest_value};
use fgit_graph::{
    ArchitectureAdvisoryFence, ArchitectureGraphShape, BuilderProfileId, GraphAuthorityClass,
    GraphGenerationId, ImpactEdge, ImpactEdgeKind, ImpactEvidenceClass, ImpactEvidencePath,
    ImpactNodeKey, ImpactOmission, InvalidationReason, ORG_IMPACT_TIE_BREAK_POLICY,
    OrgAuthorizationView, OrgImpactCheckpoint, OrgImpactEngine, OrgImpactExecutionOutcome,
    OrgImpactRefusal, OrgImpactRequest, OrgImpactSnapshot, OrgImpactStepOutcome,
    OrgImpactWorkBudget, OrgLiveState, RepoLiveAuthority, RepoSnapshotBinding,
};
use fgit_types::{
    CodecVersion, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, GitOidSha1,
    GitOidSha256, PolicyEpoch, PrincipalId, PrincipalSnapshotId, RepositoryAuthorityHeadId,
    RepositoryCommitId, RepositoryId, RepositoryIncarnationId, SchemaFamily, SchemaId, TenantId,
};

fn digest(label: &[u8]) -> Digest {
    let bytes = internal_digest_value(
        IdentityDomain::MerkleLeaf,
        SchemaId::new(SchemaFamily::from_static("org-impact-test-digest"), 1, 0),
        label,
    );
    Digest::new(internal_algorithm_id(IdentityDomain::MerkleLeaf), bytes)
}

fn sha256_digest(seed: u8) -> Digest {
    let raw = [seed; 32];
    Digest::new(
        DigestAlgorithmId::try_new(2).unwrap(),
        DigestBytes::try_new(&raw).unwrap(),
    )
}

fn gen_id(seed: u8) -> GraphGenerationId {
    let raw = [seed; 32];
    GraphGenerationId::from_digest(
        internal_algorithm_id(IdentityDomain::Generation),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&raw).unwrap(),
    )
}

fn rcr_id(seed: u8) -> RepositoryCommitId {
    let raw = [seed; 32];
    RepositoryCommitId::from_digest(
        internal_algorithm_id(IdentityDomain::RepositoryCommitRecord),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&raw).unwrap(),
    )
}

fn auth_head_id(seed: u8) -> RepositoryAuthorityHeadId {
    let raw = [seed; 32];
    RepositoryAuthorityHeadId::from_digest(
        internal_algorithm_id(IdentityDomain::RepositoryAuthorityHead),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&raw).unwrap(),
    )
}

fn policy_snap(seed: u8) -> PrincipalSnapshotId {
    let raw = [seed; 32];
    PrincipalSnapshotId::from_digest(
        internal_algorithm_id(IdentityDomain::PrincipalSnapshot),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&raw).unwrap(),
    )
}

fn repo_id(seed: u8) -> RepositoryId {
    RepositoryId::from_bytes([seed; 16])
}

fn inc_id(seed: u8) -> RepositoryIncarnationId {
    RepositoryIncarnationId::from_bytes([seed; 16])
}

fn commit_sha1(repo: RepositoryId, seed: u8) -> ImpactNodeKey {
    ImpactNodeKey::SourceCommit {
        repo,
        oid: GitOid::Sha1(GitOidSha1::from_bytes([seed; 20])),
    }
}

fn commit_sha256(repo: RepositoryId, seed: u8) -> ImpactNodeKey {
    ImpactNodeKey::SourceCommit {
        repo,
        oid: GitOid::Sha256(GitOidSha256::from_bytes([seed; 32])),
    }
}

fn binding(
    seed: u8,
    hash_algorithm: GitHashAlgorithm,
    class: GraphAuthorityClass,
) -> RepoSnapshotBinding {
    let head_oid = match hash_algorithm {
        GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::from_bytes([seed; 20])),
        GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes([seed; 32])),
    };
    RepoSnapshotBinding {
        repository_id: repo_id(seed),
        incarnation_id: inc_id(seed.wrapping_add(100)),
        hash_algorithm,
        head_oid,
        authority_head_id: auth_head_id(seed),
        decision_root: rcr_id(seed),
        graph_generation_id: gen_id(seed),
        graph_authority_class: class,
        extraction_profile: BuilderProfileId::try_new(b"org-impact-test").unwrap(),
        force_push_epoch: 1,
        retained_generation: true,
    }
}

fn live_from_snapshot(snapshot: &OrgImpactSnapshot) -> OrgLiveState {
    let mut repositories = BTreeMap::new();
    for (&id, b) in &snapshot.repositories {
        repositories.insert(
            id,
            RepoLiveAuthority {
                incarnation_id: b.incarnation_id,
                decision_root: b.decision_root,
                graph_generation_id: b.graph_generation_id,
                force_push_epoch: b.force_push_epoch,
                retained_generation: b.retained_generation,
                active_member: true,
            },
        );
    }
    OrgLiveState {
        organization: snapshot.organization,
        policy_snapshot: snapshot.policy_snapshot,
        policy_epoch: snapshot.policy_epoch,
        membership_epoch: snapshot.membership_epoch,
        repositories,
    }
}

fn edge(
    from: ImpactNodeKey,
    to: ImpactNodeKey,
    kind: ImpactEdgeKind,
    evidence_class: ImpactEvidenceClass,
    prov: &[u8],
    src_gen: GraphGenerationId,
    dst_gen: GraphGenerationId,
) -> ImpactEdge {
    ImpactEdge {
        from,
        to,
        kind,
        evidence_class,
        provenance_digest: digest(prov),
        source_generation: src_gen,
        target_generation: dst_gen,
    }
}

/// Independent brute-force exhaustive DFS simple-path oracle.
///
/// Enumerates EVERY simple path of length `1..=max_depth` from `seed` over
/// deduplicated directed edges, keeps all minimal-hop paths per reachable
/// target, and returns them in canonical order.
fn exhaustive_shortest_simple_paths_oracle(
    edges: &[ImpactEdge],
    seed: &ImpactNodeKey,
    max_depth: u32,
) -> Vec<ImpactEvidencePath> {
    let unique_edges: BTreeSet<ImpactEdge> = edges.iter().cloned().collect();
    let mut adj: BTreeMap<ImpactNodeKey, Vec<ImpactEdge>> = BTreeMap::new();
    let mut superseded: BTreeMap<ImpactNodeKey, Digest> = BTreeMap::new();
    for e in &unique_edges {
        adj.entry(e.from.clone()).or_default().push(e.clone());
        if e.kind == ImpactEdgeKind::SupersedesArtifact
            && let ImpactNodeKey::Artifact { artifact_id, .. } = &e.to
        {
            superseded.insert(e.from.clone(), *artifact_id);
        }
    }

    let mut all_simple: Vec<(Vec<ImpactNodeKey>, Vec<ImpactEdge>)> = Vec::new();
    fn dfs(
        cur: &ImpactNodeKey,
        adj: &BTreeMap<ImpactNodeKey, Vec<ImpactEdge>>,
        max_depth: usize,
        path_nodes: &mut Vec<ImpactNodeKey>,
        path_edges: &mut Vec<ImpactEdge>,
        out: &mut Vec<(Vec<ImpactNodeKey>, Vec<ImpactEdge>)>,
    ) {
        if path_edges.len() >= max_depth {
            return;
        }
        if let Some(list) = adj.get(cur) {
            for e in list {
                if path_nodes.contains(&e.to) {
                    continue;
                }
                path_nodes.push(e.to.clone());
                path_edges.push(e.clone());
                out.push((path_nodes.clone(), path_edges.clone()));
                dfs(&e.to, adj, max_depth, path_nodes, path_edges, out);
                path_edges.pop();
                path_nodes.pop();
            }
        }
    }

    let mut pn = vec![seed.clone()];
    let mut pe = Vec::new();
    dfs(
        seed,
        &adj,
        max_depth as usize,
        &mut pn,
        &mut pe,
        &mut all_simple,
    );

    let mut min_hops: BTreeMap<ImpactNodeKey, usize> = BTreeMap::new();
    for (nodes, edges_vec) in &all_simple {
        let target = nodes.last().unwrap().clone();
        let hops = edges_vec.len();
        min_hops
            .entry(target)
            .and_modify(|best| {
                if hops < *best {
                    *best = hops;
                }
            })
            .or_insert(hops);
    }

    let mut result = Vec::new();
    for (nodes, edges_vec) in all_simple {
        let target = nodes.last().unwrap();
        if edges_vec.len() == min_hops[target] {
            let sup = nodes
                .iter()
                .filter_map(|n| superseded.get(n).map(|d| (n.clone(), *d)))
                .collect();
            result.push(ImpactEvidencePath {
                hops: u32::try_from(edges_vec.len()).unwrap(),
                nodes,
                edges: edges_vec,
                superseded_artifacts: sup,
            });
        }
    }
    result.sort();
    result
}

fn permute_edges(edges: &[ImpactEdge], shift: usize, reverse: bool) -> Vec<ImpactEdge> {
    let mut out = edges.to_vec();
    if reverse {
        out.reverse();
    }
    if !out.is_empty() {
        let k = shift % out.len();
        out.rotate_left(k);
    }
    out
}

#[test]
fn exhaustive_oracle_matches_acyclic_cyclic_tied_and_disconnected_under_edge_permutations() {
    let org = TenantId::from_bytes([0xaa; 16]);
    let principal = PrincipalId::from_bytes([0xbb; 16]);
    let p_snap = policy_snap(1);
    let p_epoch = PolicyEpoch::FIRST;

    let r1 = binding(1, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r2 = binding(2, GitHashAlgorithm::Sha1, GraphAuthorityClass::Exact);
    let r3 = binding(
        3,
        GitHashAlgorithm::Sha256,
        GraphAuthorityClass::DeterministicDerived,
    );
    let r4 = binding(4, GitHashAlgorithm::Sha1, GraphAuthorityClass::Exact);

    let mut repos = BTreeMap::new();
    for b in [&r1, &r2, &r3, &r4] {
        repos.insert(b.repository_id, b.clone());
    }
    let auth = OrgAuthorizationView {
        principal,
        policy_snapshot: p_snap,
        policy_epoch: p_epoch,
        authorized_repos: repos.keys().copied().collect(),
    };

    let n0 = commit_sha256(r1.repository_id, 1);
    let n1 = ImpactNodeKey::Artifact {
        repo: r1.repository_id,
        artifact_id: sha256_digest(10),
        label: "libcore-v1".to_owned(),
    };
    let n2 = ImpactNodeKey::PackageDependency {
        repo: r2.repository_id,
        package_name: "svc-alpha".to_owned(),
        artifact_id: sha256_digest(10),
    };
    let n3 = ImpactNodeKey::PackageDependency {
        repo: r3.repository_id,
        package_name: "svc-beta".to_owned(),
        artifact_id: sha256_digest(10),
    };
    let n4 = ImpactNodeKey::ReleaseManifest {
        repo: r3.repository_id,
        digest: sha256_digest(20),
    };
    let isolated_a = commit_sha1(r4.repository_id, 99);
    let isolated_b = ImpactNodeKey::ReleaseManifest {
        repo: r4.repository_id,
        digest: sha256_digest(99),
    };

    let g1 = r1.graph_generation_id;
    let g2 = r2.graph_generation_id;
    let g3 = r3.graph_generation_id;
    let g4 = r4.graph_generation_id;

    // 1. Acyclic + disconnected component
    let acyclic_edges = vec![
        edge(
            n0.clone(),
            n1.clone(),
            ImpactEdgeKind::BuildsArtifact,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"e01",
            g1,
            g1,
        ),
        edge(
            n1.clone(),
            n2.clone(),
            ImpactEdgeKind::ConsumesArtifact,
            ImpactEvidenceClass::E4SignedAttestation,
            b"e12",
            g1,
            g2,
        ),
        edge(
            n2.clone(),
            n4.clone(),
            ImpactEdgeKind::PublishesRelease,
            ImpactEvidenceClass::E4SignedAttestation,
            b"e24",
            g2,
            g3,
        ),
        edge(
            isolated_a.clone(),
            isolated_b.clone(),
            ImpactEdgeKind::PublishesRelease,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"iso",
            g4,
            g4,
        ),
    ];

    // 2. Tied diamond + downstream extension + disconnected component
    let tied_edges = vec![
        edge(
            n0.clone(),
            n1.clone(),
            ImpactEdgeKind::BuildsArtifact,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"t01",
            g1,
            g1,
        ),
        edge(
            n1.clone(),
            n2.clone(),
            ImpactEdgeKind::ConsumesArtifact,
            ImpactEvidenceClass::E4SignedAttestation,
            b"t12",
            g1,
            g2,
        ),
        edge(
            n1.clone(),
            n3.clone(),
            ImpactEdgeKind::ConsumesArtifact,
            ImpactEvidenceClass::E4SignedAttestation,
            b"t13",
            g1,
            g3,
        ),
        edge(
            n2.clone(),
            n4.clone(),
            ImpactEdgeKind::PublishesRelease,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"t24",
            g2,
            g3,
        ),
        edge(
            n3.clone(),
            n4.clone(),
            ImpactEdgeKind::PublishesRelease,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"t34",
            g3,
            g3,
        ),
        edge(
            isolated_a.clone(),
            isolated_b.clone(),
            ImpactEdgeKind::PublishesRelease,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"iso2",
            g4,
            g4,
        ),
    ];

    // 3. Cyclic graph (back-edge to seed, 3-cycle, self-loop, plus non-minimal chord)
    let cyclic_edges = vec![
        edge(
            n0.clone(),
            n1.clone(),
            ImpactEdgeKind::BuildsArtifact,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"c01",
            g1,
            g1,
        ),
        edge(
            n1.clone(),
            n2.clone(),
            ImpactEdgeKind::ConsumesArtifact,
            ImpactEvidenceClass::E4SignedAttestation,
            b"c12",
            g1,
            g2,
        ),
        edge(
            n2.clone(),
            n3.clone(),
            ImpactEdgeKind::DependsOnPackage,
            ImpactEvidenceClass::E2MeasuredUsage,
            b"c23",
            g2,
            g3,
        ),
        edge(
            n3.clone(),
            n1.clone(),
            ImpactEdgeKind::DependsOnPackage,
            ImpactEvidenceClass::E2MeasuredUsage,
            b"c31",
            g3,
            g1,
        ),
        edge(
            n2.clone(),
            n0.clone(),
            ImpactEdgeKind::DependsOnCommit,
            ImpactEvidenceClass::E2MeasuredUsage,
            b"c20",
            g2,
            g1,
        ),
        edge(
            n2.clone(),
            n2.clone(),
            ImpactEdgeKind::DependsOnPackage,
            ImpactEvidenceClass::E2MeasuredUsage,
            b"c22",
            g2,
            g2,
        ),
        edge(
            n3.clone(),
            n4.clone(),
            ImpactEdgeKind::PublishesRelease,
            ImpactEvidenceClass::E4SignedAttestation,
            b"c34",
            g3,
            g3,
        ),
        edge(
            n1.clone(),
            n4.clone(),
            ImpactEdgeKind::PublishesRelease,
            ImpactEvidenceClass::E4SignedAttestation,
            b"c14-shortcut",
            g1,
            g3,
        ),
    ];

    // 4. Disconnected seed (zero reachable nodes)
    let disconnected_edges = vec![edge(
        isolated_a.clone(),
        isolated_b.clone(),
        ImpactEdgeKind::PublishesRelease,
        ImpactEvidenceClass::E1DeterministicDerivation,
        b"d1",
        g4,
        g4,
    )];

    let scenarios = [
        ("acyclic", acyclic_edges, false, false),
        ("tied", tied_edges, true, false),
        ("cyclic", cyclic_edges, false, true),
        ("disconnected", disconnected_edges, false, false),
    ];

    for (name, base_edges, expect_ties, expect_cycles) in scenarios {
        let oracle = exhaustive_shortest_simple_paths_oracle(&base_edges, &n0, 12);
        let mut baseline_report = None;

        for (shift, reverse) in [(0, false), (1, false), (3, true), (5, false), (2, true)] {
            let edges = permute_edges(&base_edges, shift, reverse);
            let snapshot = OrgImpactSnapshot {
                organization: org,
                policy_snapshot: p_snap,
                policy_epoch: p_epoch,
                membership_epoch: 1,
                repositories: repos.clone(),
                nodes: vec![n0.clone(), isolated_a.clone(), isolated_b.clone()],
                edges,
            };
            let live = live_from_snapshot(&snapshot);
            let req = OrgImpactRequest {
                seed: n0.clone(),
                budget: OrgImpactWorkBudget {
                    max_depth: 12,
                    ..OrgImpactWorkBudget::default()
                },
            };
            let outcome = OrgImpactEngine::run_query(&snapshot, &auth, &live, &req)
                .unwrap_or_else(|e| panic!("scenario {name} failed: {e}"));
            let OrgImpactExecutionOutcome::Explained(report) = outcome else {
                panic!("scenario {name} expected Explained");
            };
            assert_eq!(
                report.authority_fence(),
                ArchitectureAdvisoryFence::AdvisoryOnly
            );
            assert_eq!(
                report.ordered_paths, oracle,
                "scenario {name} diverged from exhaustive oracle"
            );
            assert_eq!(
                !report.ties.is_empty(),
                expect_ties,
                "scenario {name} tie expectation mismatch"
            );
            if expect_ties {
                assert_eq!(report.ties[0].target, n4);
                assert_eq!(report.ties[0].hops, 3);
                assert_eq!(report.ties[0].tied_paths.len(), 2);
                assert_eq!(report.ties[0].tie_break_policy, ORG_IMPACT_TIE_BREAK_POLICY);
            }
            if expect_cycles {
                assert!(report.counters.cycle_back_edges >= 2);
                assert!(
                    matches!(
                        report.architecture.shape,
                        ArchitectureGraphShape::Cyclic { .. }
                    ),
                    "cyclic scenario must report cyclic architecture shape"
                );
                assert!(
                    report
                        .omissions
                        .iter()
                        .any(|o| matches!(o, ImpactOmission::CycleBackEdgePruned { .. }))
                );
            } else {
                assert_eq!(report.counters.cycle_back_edges, 0);
                assert!(matches!(
                    report.architecture.shape,
                    ArchitectureGraphShape::Acyclic { .. }
                ));
            }
            if let Some(ref expected) = baseline_report {
                assert_eq!(
                    &*report, expected,
                    "scenario {name} changed under edge permutation ({shift}, {reverse})"
                );
            } else {
                baseline_report = Some(*report);
            }
        }
    }
}

#[test]
fn interrupt_and_resume_with_serialized_checkpoint_matches_uninterrupted_run() {
    let org = TenantId::from_bytes([0x10; 16]);
    let principal = PrincipalId::from_bytes([0x20; 16]);
    let p_snap = policy_snap(2);
    let r1 = binding(11, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r2 = binding(12, GitHashAlgorithm::Sha1, GraphAuthorityClass::Exact);
    let r3 = binding(13, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);

    let mut repos = BTreeMap::new();
    for b in [&r1, &r2, &r3] {
        repos.insert(b.repository_id, b.clone());
    }
    let auth = OrgAuthorizationView {
        principal,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        authorized_repos: repos.keys().copied().collect(),
    };

    let c1 = commit_sha256(r1.repository_id, 1);
    let art = ImpactNodeKey::Artifact {
        repo: r1.repository_id,
        artifact_id: sha256_digest(31),
        label: "pkg-a".to_owned(),
    };
    let dep_a = ImpactNodeKey::PackageDependency {
        repo: r2.repository_id,
        package_name: "app-1".to_owned(),
        artifact_id: sha256_digest(31),
    };
    let dep_b = ImpactNodeKey::PackageDependency {
        repo: r3.repository_id,
        package_name: "app-2".to_owned(),
        artifact_id: sha256_digest(31),
    };
    let rel = ImpactNodeKey::ReleaseManifest {
        repo: r3.repository_id,
        digest: sha256_digest(41),
    };

    let g1 = r1.graph_generation_id;
    let g2 = r2.graph_generation_id;
    let g3 = r3.graph_generation_id;
    let snapshot = OrgImpactSnapshot {
        organization: org,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        membership_epoch: 7,
        repositories: repos,
        nodes: vec![c1.clone()],
        edges: vec![
            edge(
                c1.clone(),
                art.clone(),
                ImpactEdgeKind::BuildsArtifact,
                ImpactEvidenceClass::E1DeterministicDerivation,
                b"s1",
                g1,
                g1,
            ),
            edge(
                art.clone(),
                dep_a.clone(),
                ImpactEdgeKind::ConsumesArtifact,
                ImpactEvidenceClass::E4SignedAttestation,
                b"s2",
                g1,
                g2,
            ),
            edge(
                art.clone(),
                dep_b.clone(),
                ImpactEdgeKind::ConsumesArtifact,
                ImpactEvidenceClass::E4SignedAttestation,
                b"s3",
                g1,
                g3,
            ),
            edge(
                dep_a.clone(),
                rel.clone(),
                ImpactEdgeKind::PublishesRelease,
                ImpactEvidenceClass::E1DeterministicDerivation,
                b"s4",
                g2,
                g3,
            ),
            edge(
                dep_b.clone(),
                rel.clone(),
                ImpactEdgeKind::PublishesRelease,
                ImpactEvidenceClass::E1DeterministicDerivation,
                b"s5",
                g3,
                g3,
            ),
        ],
    };
    let live = live_from_snapshot(&snapshot);
    let req = OrgImpactRequest {
        seed: c1,
        budget: OrgImpactWorkBudget::default(),
    };

    let OrgImpactExecutionOutcome::Explained(direct) =
        OrgImpactEngine::run_query(&snapshot, &auth, &live, &req).unwrap()
    else {
        panic!("expected Explained");
    };

    for step_cap in [1_u64, 2_u64] {
        let mut session = OrgImpactEngine::begin_query(&snapshot, &auth, &live, &req).unwrap();
        let mut outcome = session.step(&live, step_cap).unwrap();
        let mut suspensions = 0_u64;
        while let OrgImpactStepOutcome::Suspended(cp) = outcome {
            suspensions += 1;
            let raw = cp.encode_bytes().unwrap();
            let decoded = OrgImpactCheckpoint::decode_bytes(&raw).unwrap();
            assert_eq!(decoded, *cp);

            // Tampered checkpoint fails closed.
            let mut tampered = raw.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0xff;
            assert!(matches!(
                OrgImpactCheckpoint::decode_bytes(&tampered),
                Err(OrgImpactRefusal::InvalidCheckpoint(_))
            ));

            outcome =
                OrgImpactEngine::resume_checkpoint(&snapshot, &auth, &live, decoded, step_cap)
                    .unwrap();
        }
        assert!(
            suspensions >= 2,
            "must suspend multiple times for step_cap={step_cap}"
        );
        let OrgImpactStepOutcome::Completed(OrgImpactExecutionOutcome::Explained(resumed)) =
            outcome
        else {
            panic!("expected Completed Explained");
        };
        assert_eq!(resumed.ordered_paths, direct.ordered_paths);
        assert_eq!(resumed.ties, direct.ties);
        assert_eq!(resumed.omissions, direct.omissions);
        assert_eq!(resumed.architecture, direct.architecture);
        assert_eq!(resumed.witness, direct.witness);
        assert_eq!(
            resumed.counters.visited_edges,
            direct.counters.visited_edges
        );
        assert_eq!(resumed.counters.output_bytes, direct.counters.output_bytes);
        assert_eq!(
            resumed.counters.witness_bytes,
            direct.counters.witness_bytes
        );
        assert!(resumed.counters.steps_executed > 1);
    }
}

#[test]
fn mixed_generations_and_invalidation_triggers_fail_closed_with_permitted_twins() {
    let org = TenantId::from_bytes([0x33; 16]);
    let principal = PrincipalId::from_bytes([0x44; 16]);
    let p_snap = policy_snap(3);
    let r_prod = binding(21, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r_cons = binding(22, GitHashAlgorithm::Sha1, GraphAuthorityClass::Exact);
    let r_hidden = binding(23, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);

    let mut repos = BTreeMap::new();
    for b in [&r_prod, &r_cons, &r_hidden] {
        repos.insert(b.repository_id, b.clone());
    }
    let auth = OrgAuthorizationView {
        principal,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        authorized_repos: BTreeSet::from([r_prod.repository_id, r_cons.repository_id]),
    };

    let c1 = commit_sha256(r_prod.repository_id, 1);
    let c2 = commit_sha1(r_cons.repository_id, 2);
    let base_snapshot = OrgImpactSnapshot {
        organization: org,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        membership_epoch: 5,
        repositories: repos,
        nodes: vec![c1.clone(), c2.clone()],
        edges: vec![edge(
            c1.clone(),
            c2.clone(),
            ImpactEdgeKind::DependsOnCommit,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"prod-cons",
            r_prod.graph_generation_id,
            r_cons.graph_generation_id,
        )],
    };
    let base_live = live_from_snapshot(&base_snapshot);
    let req = OrgImpactRequest {
        seed: c1.clone(),
        budget: OrgImpactWorkBudget::default(),
    };

    // Permitted twin succeeds.
    assert!(matches!(
        OrgImpactEngine::run_query(&base_snapshot, &auth, &base_live, &req),
        Ok(OrgImpactExecutionOutcome::Explained(_))
    ));

    // 1. Mixed generation on edge refused.
    let mut mixed_edge_snap = base_snapshot.clone();
    mixed_edge_snap.edges[0].target_generation = gen_id(99);
    assert!(matches!(
        OrgImpactEngine::run_query(&mixed_edge_snap, &auth, &base_live, &req),
        Err(OrgImpactRefusal::MixedGeneration { .. })
    ));

    // 2. Mixed generation in live state refused.
    let mut mixed_live = base_live.clone();
    mixed_live
        .repositories
        .get_mut(&r_cons.repository_id)
        .unwrap()
        .graph_generation_id = gen_id(98);
    assert!(matches!(
        OrgImpactEngine::run_query(&base_snapshot, &auth, &mixed_live, &req),
        Err(OrgImpactRefusal::MixedGeneration { .. })
    ));

    // 3. Hash domain mismatch (SHA-1 commit inside SHA-256 repo) refused.
    let mut bad_domain_snap = base_snapshot.clone();
    bad_domain_snap
        .nodes
        .push(commit_sha1(r_prod.repository_id, 7));
    assert!(matches!(
        OrgImpactEngine::run_query(&bad_domain_snap, &auth, &base_live, &req),
        Err(OrgImpactRefusal::HashDomainMismatch { .. })
    ));

    // 4. Force-push on authorized repo invalidates.
    let mut fp_live = base_live.clone();
    fp_live
        .repositories
        .get_mut(&r_prod.repository_id)
        .unwrap()
        .force_push_epoch = 2;
    assert!(matches!(
        OrgImpactEngine::run_query(&base_snapshot, &auth, &fp_live, &req),
        Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::ForcePushDetected { .. }
        ))
    ));

    // 5. Force-push on UNAUTHORIZED hidden repo does NOT leak or invalidate restricted principal.
    let mut hidden_fp_live = base_live.clone();
    hidden_fp_live
        .repositories
        .get_mut(&r_hidden.repository_id)
        .unwrap()
        .force_push_epoch = 99;
    assert!(matches!(
        OrgImpactEngine::run_query(&base_snapshot, &auth, &hidden_fp_live, &req),
        Ok(OrgImpactExecutionOutcome::Explained(_))
    ));

    // 6. Retained generation loss invalidates.
    let mut loss_live = base_live.clone();
    loss_live
        .repositories
        .get_mut(&r_cons.repository_id)
        .unwrap()
        .retained_generation = false;
    assert!(matches!(
        OrgImpactEngine::run_query(&base_snapshot, &auth, &loss_live, &req),
        Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::RetainedGenerationLost { .. }
        ))
    ));

    // 7. Membership change (epoch bump OR active_member = false) invalidates.
    let mut mem_live = base_live.clone();
    mem_live.membership_epoch = 6;
    assert!(matches!(
        OrgImpactEngine::run_query(&base_snapshot, &auth, &mem_live, &req),
        Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::MembershipChanged { .. }
        ))
    ));

    let mut dropped_live = base_live.clone();
    dropped_live
        .repositories
        .get_mut(&r_cons.repository_id)
        .unwrap()
        .active_member = false;
    assert!(matches!(
        OrgImpactEngine::run_query(&base_snapshot, &auth, &dropped_live, &req),
        Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::MembershipChanged { .. }
        ))
    ));

    // 8. Policy epoch / revocation change invalidates.
    let mut revoked_live = base_live.clone();
    revoked_live.policy_epoch = PolicyEpoch::FIRST.next().unwrap();
    revoked_live.policy_snapshot = policy_snap(4);
    assert!(matches!(
        OrgImpactEngine::run_query(&base_snapshot, &auth, &revoked_live, &req),
        Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::PolicySnapshotChanged { .. }
        ))
    ));
}

#[test]
fn authorization_non_interference_and_revocation_leak_zero_paths_bytes_or_counts() {
    let org = TenantId::from_bytes([0x55; 16]);
    let principal = PrincipalId::from_bytes([0x66; 16]);
    let p_snap_v1 = policy_snap(10);
    let p_snap_v2 = policy_snap(11);
    let epoch_v1 = PolicyEpoch::FIRST;
    let epoch_v2 = epoch_v1.next().unwrap();

    let r_prod = binding(31, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r_cons_old = binding(32, GitHashAlgorithm::Sha1, GraphAuthorityClass::Exact);
    let r_cons_new = binding(33, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r_secret = binding(34, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r_unrelated = binding(35, GitHashAlgorithm::Sha1, GraphAuthorityClass::Exact);

    let c1 = commit_sha256(r_prod.repository_id, 1);
    let c2 = commit_sha256(r_prod.repository_id, 2);
    let art_v1 = ImpactNodeKey::Artifact {
        repo: r_prod.repository_id,
        artifact_id: sha256_digest(101),
        label: "core-1.0".to_owned(),
    };
    let art_v2 = ImpactNodeKey::Artifact {
        repo: r_prod.repository_id,
        artifact_id: sha256_digest(102),
        label: "core-2.0".to_owned(),
    };
    let dep_old = ImpactNodeKey::PackageDependency {
        repo: r_cons_old.repository_id,
        package_name: "legacy-app".to_owned(),
        artifact_id: sha256_digest(101),
    };
    let dep_new = ImpactNodeKey::PackageDependency {
        repo: r_cons_new.repository_id,
        package_name: "modern-app".to_owned(),
        artifact_id: sha256_digest(102),
    };
    let dep_secret = ImpactNodeKey::PackageDependency {
        repo: r_secret.repository_id,
        package_name: "classified-consumer".to_owned(),
        artifact_id: sha256_digest(102),
    };
    let secret_commit = commit_sha256(r_secret.repository_id, 88);
    let unrelated_commit = commit_sha1(r_unrelated.repository_id, 77);

    let g_p = r_prod.graph_generation_id;
    let g_o = r_cons_old.graph_generation_id;
    let g_n = r_cons_new.graph_generation_id;
    let g_s = r_secret.graph_generation_id;

    let build_org = |include_secret: bool, snap: PrincipalSnapshotId, epoch: PolicyEpoch| {
        let mut repos = BTreeMap::new();
        for b in [&r_prod, &r_cons_old, &r_cons_new, &r_unrelated] {
            repos.insert(b.repository_id, b.clone());
        }
        let mut nodes = vec![c1.clone(), c2.clone(), unrelated_commit.clone()];
        let mut edges = vec![
            edge(
                c1.clone(),
                art_v1.clone(),
                ImpactEdgeKind::BuildsArtifact,
                ImpactEvidenceClass::E1DeterministicDerivation,
                b"b1",
                g_p,
                g_p,
            ),
            edge(
                c2.clone(),
                art_v2.clone(),
                ImpactEdgeKind::BuildsArtifact,
                ImpactEvidenceClass::E1DeterministicDerivation,
                b"b2",
                g_p,
                g_p,
            ),
            edge(
                art_v1.clone(),
                art_v2.clone(),
                ImpactEdgeKind::SupersedesArtifact,
                ImpactEvidenceClass::E4SignedAttestation,
                b"sup",
                g_p,
                g_p,
            ),
            edge(
                art_v1.clone(),
                dep_old.clone(),
                ImpactEdgeKind::ConsumesArtifact,
                ImpactEvidenceClass::E4SignedAttestation,
                b"co",
                g_p,
                g_o,
            ),
            edge(
                art_v2.clone(),
                dep_new.clone(),
                ImpactEdgeKind::ConsumesArtifact,
                ImpactEvidenceClass::E4SignedAttestation,
                b"cn",
                g_p,
                g_n,
            ),
        ];
        if include_secret {
            repos.insert(r_secret.repository_id, r_secret.clone());
            nodes.push(secret_commit.clone());
            edges.push(edge(
                art_v2.clone(),
                dep_secret.clone(),
                ImpactEdgeKind::ConsumesArtifact,
                ImpactEvidenceClass::E4SignedAttestation,
                b"cs",
                g_p,
                g_s,
            ));
            edges.push(edge(
                dep_secret.clone(),
                secret_commit.clone(),
                ImpactEdgeKind::DependsOnCommit,
                ImpactEvidenceClass::E1DeterministicDerivation,
                b"sc",
                g_s,
                g_s,
            ));
        }
        OrgImpactSnapshot {
            organization: org,
            policy_snapshot: snap,
            policy_epoch: epoch,
            membership_epoch: 1,
            repositories: repos,
            nodes,
            edges,
        }
    };

    let full_org_v1 = build_org(true, p_snap_v1, epoch_v1);
    let control_org_v1 = build_org(false, p_snap_v1, epoch_v1);
    let full_live_v1 = live_from_snapshot(&full_org_v1);
    let control_live_v1 = live_from_snapshot(&control_org_v1);

    let full_auth_v1 = OrgAuthorizationView {
        principal,
        policy_snapshot: p_snap_v1,
        policy_epoch: epoch_v1,
        authorized_repos: BTreeSet::from([
            r_prod.repository_id,
            r_cons_old.repository_id,
            r_cons_new.repository_id,
            r_secret.repository_id,
            r_unrelated.repository_id,
        ]),
    };
    let restricted_auth_v1 = OrgAuthorizationView {
        principal,
        policy_snapshot: p_snap_v1,
        policy_epoch: epoch_v1,
        authorized_repos: BTreeSet::from([
            r_prod.repository_id,
            r_cons_old.repository_id,
            r_cons_new.repository_id,
            r_unrelated.repository_id,
        ]),
    };

    let req_c2 = OrgImpactRequest {
        seed: c2.clone(),
        budget: OrgImpactWorkBudget::default(),
    };

    // 1. Authorized principal sees secret_consumer BEFORE revocation.
    let OrgImpactExecutionOutcome::Explained(auth_report) =
        OrgImpactEngine::run_query(&full_org_v1, &full_auth_v1, &full_live_v1, &req_c2).unwrap()
    else {
        panic!("expected Explained");
    };
    assert!(
        auth_report
            .ordered_paths
            .iter()
            .any(|p| p.nodes.contains(&dep_secret))
    );
    assert!(
        !auth_report
            .ordered_paths
            .iter()
            .any(|p| p.nodes.contains(&unrelated_commit))
    );

    // 2. Restricted view on FULL org is BIT-FOR-BIT IDENTICAL to CLEAN-ROOM CONTROL org
    //    that never had secret_consumer (zero leaked paths, bytes, counts, or witness).
    let restricted_on_full =
        OrgImpactEngine::run_query(&full_org_v1, &restricted_auth_v1, &full_live_v1, &req_c2)
            .unwrap();
    let restricted_on_control = OrgImpactEngine::run_query(
        &control_org_v1,
        &restricted_auth_v1,
        &control_live_v1,
        &req_c2,
    )
    .unwrap();
    assert_eq!(restricted_on_full, restricted_on_control);

    // 3. Querying an unauthorized secret commit directly is BIT-IDENTICAL to
    //    querying that same nonexistent node in the clean-room control org.
    let req_secret = OrgImpactRequest {
        seed: secret_commit.clone(),
        budget: OrgImpactWorkBudget::default(),
    };
    let hidden_seed_full = OrgImpactEngine::run_query(
        &full_org_v1,
        &restricted_auth_v1,
        &full_live_v1,
        &req_secret,
    )
    .unwrap();
    let hidden_seed_control = OrgImpactEngine::run_query(
        &control_org_v1,
        &restricted_auth_v1,
        &control_live_v1,
        &req_secret,
    )
    .unwrap();
    assert!(matches!(
        hidden_seed_full,
        OrgImpactExecutionOutcome::SeedNotDisclosable { .. }
    ));
    assert_eq!(hidden_seed_full, hidden_seed_control);

    // 4. Suspend an authorized query BEFORE revocation, then revoke r_secret (epoch 1 -> 2):
    //    resuming the stale checkpoint MUST fail closed (zero cached answers),
    //    and a fresh epoch-2 query MUST equal the clean-room epoch-2 control bit-for-bit.
    let mut sess =
        OrgImpactEngine::begin_query(&full_org_v1, &full_auth_v1, &full_live_v1, &req_c2).unwrap();
    let OrgImpactStepOutcome::Suspended(pre_revocation_cp) = sess.step(&full_live_v1, 1).unwrap()
    else {
        panic!("expected suspended checkpoint");
    };

    let full_org_v2 = build_org(true, p_snap_v2, epoch_v2);
    let control_org_v2 = build_org(false, p_snap_v2, epoch_v2);
    let full_live_v2 = live_from_snapshot(&full_org_v2);
    let control_live_v2 = live_from_snapshot(&control_org_v2);
    let revoked_auth_v2 = OrgAuthorizationView {
        principal,
        policy_snapshot: p_snap_v2,
        policy_epoch: epoch_v2,
        authorized_repos: restricted_auth_v1.authorized_repos.clone(),
    };

    assert!(matches!(
        OrgImpactEngine::resume_checkpoint(
            &full_org_v2,
            &revoked_auth_v2,
            &full_live_v2,
            *pre_revocation_cp,
            10,
        ),
        Err(OrgImpactRefusal::SnapshotInvalidated(
            InvalidationReason::PolicySnapshotChanged { .. }
        ))
    ));

    let post_revocation_full =
        OrgImpactEngine::run_query(&full_org_v2, &revoked_auth_v2, &full_live_v2, &req_c2).unwrap();
    let post_revocation_control =
        OrgImpactEngine::run_query(&control_org_v2, &revoked_auth_v2, &control_live_v2, &req_c2)
            .unwrap();
    assert_eq!(post_revocation_full, post_revocation_control);

    // 5. Old artifact after replacement: querying c1 flags art_v1 as Superseded by art_v2
    //    along the path to legacy-app (consumer_old).
    let req_c1 = OrgImpactRequest {
        seed: c1,
        budget: OrgImpactWorkBudget::default(),
    };
    let OrgImpactExecutionOutcome::Explained(c1_report) =
        OrgImpactEngine::run_query(&full_org_v2, &revoked_auth_v2, &full_live_v2, &req_c1).unwrap()
    else {
        panic!("expected Explained for c1");
    };
    let legacy_path = c1_report
        .ordered_paths
        .iter()
        .find(|p| p.nodes.last() == Some(&dep_old))
        .expect("consumer_old must be impacted by c1 via old artifact v1");
    assert_eq!(
        legacy_path.superseded_artifacts,
        vec![(art_v1, sha256_digest(102))]
    );
}

#[test]
fn work_bounds_emit_explicit_omissions_and_preserve_weakest_authority_class() {
    let org = TenantId::from_bytes([0x77; 16]);
    let principal = PrincipalId::from_bytes([0x88; 16]);
    let p_snap = policy_snap(20);
    let r1 = binding(41, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r2 = binding(
        42,
        GitHashAlgorithm::Sha256,
        GraphAuthorityClass::Statistical,
    );

    let mut repos = BTreeMap::new();
    repos.insert(r1.repository_id, r1.clone());
    repos.insert(r2.repository_id, r2.clone());
    let auth = OrgAuthorizationView {
        principal,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        authorized_repos: repos.keys().copied().collect(),
    };

    let n0 = commit_sha256(r1.repository_id, 1);
    let n1 = commit_sha256(r1.repository_id, 2);
    let n2 = commit_sha256(r2.repository_id, 3);
    let n3 = commit_sha256(r2.repository_id, 4);
    let g1 = r1.graph_generation_id;
    let g2 = r2.graph_generation_id;

    let snapshot = OrgImpactSnapshot {
        organization: org,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        membership_epoch: 1,
        repositories: repos,
        nodes: vec![n0.clone()],
        edges: vec![
            edge(
                n0.clone(),
                n1.clone(),
                ImpactEdgeKind::DependsOnCommit,
                ImpactEvidenceClass::E1DeterministicDerivation,
                b"w1",
                g1,
                g1,
            ),
            edge(
                n1.clone(),
                n2.clone(),
                ImpactEdgeKind::DependsOnCommit,
                ImpactEvidenceClass::E1DeterministicDerivation,
                b"w2",
                g1,
                g2,
            ),
            edge(
                n2.clone(),
                n3.clone(),
                ImpactEdgeKind::DependsOnCommit,
                ImpactEvidenceClass::E1DeterministicDerivation,
                b"w3",
                g2,
                g2,
            ),
        ],
    };
    let live = live_from_snapshot(&snapshot);

    // 1. max_depth = 1 emits MaxDepthReached and preserves Statistical class (never promotes).
    let req_depth = OrgImpactRequest {
        seed: n0.clone(),
        budget: OrgImpactWorkBudget {
            max_depth: 1,
            ..OrgImpactWorkBudget::default()
        },
    };
    let OrgImpactExecutionOutcome::Explained(depth_rep) =
        OrgImpactEngine::run_query(&snapshot, &auth, &live, &req_depth).unwrap()
    else {
        panic!("expected Explained");
    };
    assert_eq!(depth_rep.ordered_paths.len(), 1);
    assert_eq!(
        depth_rep.architecture.preserved_authority_class,
        GraphAuthorityClass::Statistical
    );
    assert_eq!(
        depth_rep.authority_fence(),
        ArchitectureAdvisoryFence::AdvisoryOnly
    );
    assert!(
        depth_rep
            .omissions
            .contains(&ImpactOmission::MaxDepthReached {
                at_node: n1.clone(),
                depth: 1,
            })
    );

    // 2. max_paths = 1 emits MaxPathsReached and increments truncated_paths.
    let req_paths = OrgImpactRequest {
        seed: n0.clone(),
        budget: OrgImpactWorkBudget {
            max_paths: 1,
            ..OrgImpactWorkBudget::default()
        },
    };
    let OrgImpactExecutionOutcome::Explained(paths_rep) =
        OrgImpactEngine::run_query(&snapshot, &auth, &live, &req_paths).unwrap()
    else {
        panic!("expected Explained");
    };
    assert_eq!(paths_rep.ordered_paths.len(), 1);
    assert_eq!(paths_rep.counters.truncated_paths, 1);
    assert!(
        paths_rep
            .omissions
            .contains(&ImpactOmission::MaxPathsReached { limit: 1 })
    );

    // 3. max_total_visited_edges = 1 emits MaxVisitedEdgesReached.
    let req_edges = OrgImpactRequest {
        seed: n0.clone(),
        budget: OrgImpactWorkBudget {
            max_total_visited_edges: 1,
            ..OrgImpactWorkBudget::default()
        },
    };
    let OrgImpactExecutionOutcome::Explained(edges_rep) =
        OrgImpactEngine::run_query(&snapshot, &auth, &live, &req_edges).unwrap()
    else {
        panic!("expected Explained");
    };
    assert_eq!(edges_rep.counters.visited_edges, 1);
    assert!(
        edges_rep
            .omissions
            .contains(&ImpactOmission::MaxVisitedEdgesReached { limit: 1 })
    );

    // 4. Tight max_output_bytes = 1 emits MaxOutputBytesReached.
    let req_bytes = OrgImpactRequest {
        seed: n0,
        budget: OrgImpactWorkBudget {
            max_output_bytes: 1,
            ..OrgImpactWorkBudget::default()
        },
    };
    let OrgImpactExecutionOutcome::Explained(bytes_rep) =
        OrgImpactEngine::run_query(&snapshot, &auth, &live, &req_bytes).unwrap()
    else {
        panic!("expected Explained");
    };
    assert_eq!(bytes_rep.ordered_paths.len(), 0);
    assert_eq!(bytes_rep.counters.truncated_paths, 1);
    assert!(
        bytes_rep
            .omissions
            .contains(&ImpactOmission::MaxOutputBytesReached { limit: 1 })
    );
}

#[test]
fn multi_supersession_edges_are_strictly_order_invariant() {
    let org = TenantId::from_bytes([0x91; 16]);
    let principal = PrincipalId::from_bytes([0x92; 16]);
    let p_snap = policy_snap(30);
    let r_prod = binding(61, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r_cons = binding(62, GitHashAlgorithm::Sha1, GraphAuthorityClass::Exact);

    let mut repos = BTreeMap::new();
    repos.insert(r_prod.repository_id, r_prod.clone());
    repos.insert(r_cons.repository_id, r_cons.clone());
    let auth = OrgAuthorizationView {
        principal,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        authorized_repos: repos.keys().copied().collect(),
    };

    let c1 = commit_sha256(r_prod.repository_id, 1);
    let art_v1 = ImpactNodeKey::Artifact {
        repo: r_prod.repository_id,
        artifact_id: sha256_digest(201),
        label: "lib-v1".to_owned(),
    };
    let art_v2a = ImpactNodeKey::Artifact {
        repo: r_prod.repository_id,
        artifact_id: sha256_digest(202),
        label: "lib-v2a".to_owned(),
    };
    let art_v2b = ImpactNodeKey::Artifact {
        repo: r_prod.repository_id,
        artifact_id: sha256_digest(203),
        label: "lib-v2b".to_owned(),
    };
    let pkg = ImpactNodeKey::PackageDependency {
        repo: r_cons.repository_id,
        package_name: "downstream".to_owned(),
        artifact_id: sha256_digest(201),
    };
    let gp = r_prod.graph_generation_id;
    let gc = r_cons.graph_generation_id;

    let forward_edges = vec![
        edge(
            c1.clone(),
            art_v1.clone(),
            ImpactEdgeKind::BuildsArtifact,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"b1",
            gp,
            gp,
        ),
        edge(
            art_v1.clone(),
            art_v2a.clone(),
            ImpactEdgeKind::SupersedesArtifact,
            ImpactEvidenceClass::E4SignedAttestation,
            b"sup-a",
            gp,
            gp,
        ),
        edge(
            art_v1.clone(),
            art_v2b,
            ImpactEdgeKind::SupersedesArtifact,
            ImpactEvidenceClass::E4SignedAttestation,
            b"sup-b",
            gp,
            gp,
        ),
        edge(
            art_v1.clone(),
            pkg.clone(),
            ImpactEdgeKind::ConsumesArtifact,
            ImpactEvidenceClass::E4SignedAttestation,
            b"cons",
            gp,
            gc,
        ),
    ];
    let mut reversed_edges = forward_edges.clone();
    reversed_edges.reverse();

    let snap_fwd = OrgImpactSnapshot {
        organization: org,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        membership_epoch: 1,
        repositories: repos.clone(),
        nodes: vec![c1.clone()],
        edges: forward_edges,
    };
    let snap_rev = OrgImpactSnapshot {
        organization: org,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        membership_epoch: 1,
        repositories: repos,
        nodes: vec![c1.clone()],
        edges: reversed_edges,
    };
    let live = live_from_snapshot(&snap_fwd);
    let req = OrgImpactRequest {
        seed: c1,
        budget: OrgImpactWorkBudget::default(),
    };

    let out_fwd = OrgImpactEngine::run_query(&snap_fwd, &auth, &live, &req).unwrap();
    let out_rev = OrgImpactEngine::run_query(&snap_rev, &auth, &live, &req).unwrap();
    assert_eq!(out_fwd, out_rev);

    let OrgImpactExecutionOutcome::Explained(rep) = out_fwd else {
        panic!("expected Explained");
    };
    let downstream_path = rep
        .ordered_paths
        .iter()
        .find(|p| p.nodes.last() == Some(&pkg))
        .expect("downstream package must be reached");
    // Canonically smallest target artifact (`art_v2a`) wins regardless of edge order.
    assert_eq!(
        downstream_path.superseded_artifacts,
        vec![(art_v1, sha256_digest(202))]
    );
}

#[test]
fn crafted_checkpoint_and_unauthorized_binding_defects_fail_closed_safely() {
    let org = TenantId::from_bytes([0x93; 16]);
    let principal = PrincipalId::from_bytes([0x94; 16]);
    let p_snap = policy_snap(31);
    let r_pub = binding(71, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r_priv = binding(72, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);
    let r_ghost = binding(73, GitHashAlgorithm::Sha256, GraphAuthorityClass::Exact);

    let c_pub = commit_sha256(r_pub.repository_id, 1);
    let c_pub2 = commit_sha256(r_pub.repository_id, 2);
    let c_priv = commit_sha256(r_priv.repository_id, 9);
    let gp = r_pub.graph_generation_id;

    let mut clean_repos = BTreeMap::new();
    clean_repos.insert(r_pub.repository_id, r_pub.clone());
    let mut dirty_unauth_repos = clean_repos.clone();
    // Map key is r_priv, binding says r_ghost: NEITHER is authorized for restricted principal.
    dirty_unauth_repos.insert(r_priv.repository_id, r_ghost);

    let clean_snap = OrgImpactSnapshot {
        organization: org,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        membership_epoch: 1,
        repositories: clean_repos,
        nodes: vec![c_pub.clone(), c_pub2.clone()],
        edges: vec![edge(
            c_pub.clone(),
            c_pub2.clone(),
            ImpactEdgeKind::DependsOnCommit,
            ImpactEvidenceClass::E1DeterministicDerivation,
            b"p1",
            gp,
            gp,
        )],
    };
    let dirty_unauth_snap = OrgImpactSnapshot {
        repositories: dirty_unauth_repos,
        ..clean_snap.clone()
    };
    let live = live_from_snapshot(&clean_snap);
    let restricted_auth = OrgAuthorizationView {
        principal,
        policy_snapshot: p_snap,
        policy_epoch: PolicyEpoch::FIRST,
        authorized_repos: BTreeSet::from([r_pub.repository_id]),
    };
    let req = OrgImpactRequest {
        seed: c_pub,
        budget: OrgImpactWorkBudget::default(),
    };

    // 1. Defect strictly inside unauthorized repositories never leaks errors or alters output.
    let out_clean = OrgImpactEngine::run_query(&clean_snap, &restricted_auth, &live, &req).unwrap();
    let out_dirty =
        OrgImpactEngine::run_query(&dirty_unauth_snap, &restricted_auth, &live, &req).unwrap();
    assert_eq!(out_clean, out_dirty);

    // 2. Crafted checkpoints violating budget ceilings or wire integrity fail closed.
    let mut sess =
        OrgImpactEngine::begin_query(&clean_snap, &restricted_auth, &live, &req).unwrap();
    let OrgImpactStepOutcome::Suspended(valid_cp) = sess.step(&live, 1).unwrap() else {
        panic!("expected suspended checkpoint");
    };

    let mut over_budget_cp = (*valid_cp).clone();
    over_budget_cp.visited_edges = over_budget_cp.budget.max_total_visited_edges + 1;
    assert!(matches!(
        OrgImpactEngine::resume_checkpoint(
            &clean_snap,
            &restricted_auth,
            &live,
            over_budget_cp,
            10
        ),
        Err(OrgImpactRefusal::InvalidCheckpoint(_))
    ));

    let mut over_bytes_cp = (*valid_cp).clone();
    over_bytes_cp.output_bytes = over_bytes_cp.budget.max_output_bytes + 1;
    assert!(matches!(
        OrgImpactEngine::resume_checkpoint(&clean_snap, &restricted_auth, &live, over_bytes_cp, 10),
        Err(OrgImpactRefusal::InvalidCheckpoint(_))
    ));

    let mut wire = valid_cp.encode_bytes().unwrap();
    let mid = wire.len() / 2;
    wire[mid] ^= 0x55;
    assert!(matches!(
        OrgImpactCheckpoint::decode_bytes(&wire),
        Err(OrgImpactRefusal::InvalidCheckpoint(_))
    ));
    let _ = c_priv;

    // Confirm valid untouched checkpoint still resumes cleanly and matches uninterrupted run.
    let OrgImpactStepOutcome::Completed(OrgImpactExecutionOutcome::Explained(resumed_rep)) =
        OrgImpactEngine::resume_checkpoint(&clean_snap, &restricted_auth, &live, *valid_cp, 10)
            .unwrap()
    else {
        panic!("expected Completed(Explained) on valid checkpoint");
    };
    let OrgImpactExecutionOutcome::Explained(clean_rep) = out_clean else {
        panic!("expected Explained on uninterrupted query");
    };
    assert_eq!(resumed_rep.ordered_paths, clean_rep.ordered_paths);
    assert_eq!(resumed_rep.ties, clean_rep.ties);
    assert_eq!(resumed_rep.omissions, clean_rep.omissions);
    assert_eq!(resumed_rep.architecture, clean_rep.architecture);
    assert_eq!(resumed_rep.witness, clean_rep.witness);
    assert_eq!(resumed_rep.counters.steps_executed, 2);
    assert_eq!(clean_rep.counters.steps_executed, 1);
}
