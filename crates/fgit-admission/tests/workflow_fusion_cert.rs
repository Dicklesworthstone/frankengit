#![forbid(unsafe_code)]
//! Certified FG-095 Workflow DAG Dead-Step & Duplicate-Capsule Fusion
//! verification, adversarial planted-mutant refusal, budget-fallback,
//! rollback (`--dag-fusion off`), and cancellation tests (`frankengit-a2e66`).

use std::collections::{BTreeMap, BTreeSet};

use fgit_admission::workflow_fusion::{
    DagFusionMode, FusionProofOp, FusionProofStep, WorkflowFusionCertificate, WorkflowFusionConfig,
    WorkflowFusionDag, WorkflowFusionFallbackReason, WorkflowFusionOutcome, WorkflowFusionRefusal,
    WorkflowFusionStep, fuse_workflow_dag_certified, verify_workflow_fusion_certificate,
};
use fgit_policy::{PolicyQueryExpr, RewriteCertificate};
use fgit_runner::{
    BuildCommand, BuildInputCapsule, CapsuleId, Commitment, DeterminismDeclaration,
    EnvironmentBinding, RunnerText, SourceObject, TrustDomain,
};

fn make_capsule(tag: &str, cmd: &str) -> CapsuleId {
    let head = Commitment::of_bytes(format!("head-{tag}").as_bytes());
    let src = SourceObject::new(Commitment::of_bytes(format!("src-{tag}").as_bytes()), 128);
    let dep_lock = Commitment::of_bytes(b"lock-v1");
    let tc = RunnerText::parse("toolchain", "rust-nightly").expect("toolchain");
    let mut args = vec![RunnerText::parse("arg0", "-c").expect("arg0")];
    for tok in cmd.split_whitespace() {
        args.push(RunnerText::parse("arg", tok).expect("arg"));
    }
    let build_cmd = BuildCommand::new(
        RunnerText::parse("program", "/bin/sh").expect("program"),
        args,
    )
    .expect("build command");
    let env = vec![
        EnvironmentBinding::new(
            RunnerText::parse("env_k", "PROFILE").expect("k"),
            RunnerText::parse("env_v", "release").expect("v"),
        )
        .expect("env"),
    ];
    BuildInputCapsule::new(head, vec![src], dep_lock, tc, build_cmd, env)
        .expect("build capsule")
        .id()
}

fn trust(name: &str) -> TrustDomain {
    TrustDomain::new(RunnerText::parse("trust_domain", name).expect("trust domain"))
}

fn step(
    id: &str,
    job: &str,
    deps: &[&str],
    capsule_id: CapsuleId,
    domain: &TrustDomain,
    determinism: DeterminismDeclaration,
    side_effect_free: bool,
    guard_expr: PolicyQueryExpr,
) -> (String, WorkflowFusionStep) {
    (
        id.to_owned(),
        WorkflowFusionStep {
            step_id: id.to_owned(),
            job_id: job.to_owned(),
            depends_on: deps.iter().map(|s| (*s).to_owned()).collect(),
            capsule_id,
            trust_domain: domain.clone(),
            determinism,
            side_effect_free,
            guard_expr,
        },
    )
}

#[test]
fn certified_guard_simplification_cascading_duplicate_fusion_and_dead_step_elimination() {
    let domain_ci = trust("trusted-ci");
    let cap_build = make_capsule("shared", "cargo build --locked");
    let cap_lint = make_capsule("shared", "cargo clippy --locked");
    let cap_dead = make_capsule("dead", "echo unreachable");
    let cap_publish = make_capsule("publish", "publish-check");

    // Step `build_a` and `build_b` share exact capsule + trust domain, and their guards
    // are algebraically equivalent once `po3tr`'s e-graph certifies `And([role, role]) -> role`!
    let guard_simple = PolicyQueryExpr::HasRole("ci".to_owned());
    let guard_redundant = PolicyQueryExpr::And(vec![
        PolicyQueryExpr::HasRole("ci".to_owned()),
        PolicyQueryExpr::HasRole("ci".to_owned()),
    ]);

    let mut steps = BTreeMap::new();
    for (k, v) in [
        step(
            "build_a",
            "job_a",
            &[],
            cap_build,
            &domain_ci,
            DeterminismDeclaration::DeclaredDeterministic,
            true,
            guard_simple.clone(),
        ),
        step(
            "build_b",
            "job_b",
            &[],
            cap_build,
            &domain_ci,
            DeterminismDeclaration::DeclaredDeterministic,
            true,
            guard_redundant,
        ),
        // Downstream duplicate steps whose deps become identical AFTER build_b -> build_a fuses!
        step(
            "lint_a",
            "job_a",
            &["build_a"],
            cap_lint,
            &domain_ci,
            DeterminismDeclaration::DeclaredDeterministic,
            true,
            guard_simple.clone(),
        ),
        step(
            "lint_b",
            "job_b",
            &["build_b"],
            cap_lint,
            &domain_ci,
            DeterminismDeclaration::DeclaredDeterministic,
            true,
            guard_simple.clone(),
        ),
        // Two-step unreachable dead chain (pure, non-goal) -> BOTH eliminated!
        step(
            "dead_root",
            "job_dead",
            &[],
            cap_dead,
            &domain_ci,
            DeterminismDeclaration::DeclaredDeterministic,
            true,
            guard_simple.clone(),
        ),
        step(
            "dead_leaf",
            "job_dead",
            &["dead_root"],
            cap_dead,
            &domain_ci,
            DeterminismDeclaration::DeclaredDeterministic,
            true,
            guard_simple.clone(),
        ),
        // Side-effecting goal step depending on BOTH lint_a & lint_b!
        step(
            "publish_result",
            "job_pub",
            &["lint_a", "lint_b"],
            cap_publish,
            &domain_ci,
            DeterminismDeclaration::DeclaredDeterministic,
            false,
            guard_simple,
        ),
    ] {
        steps.insert(k, v);
    }

    let dag = WorkflowFusionDag {
        steps,
        goal_steps: ["publish_result".to_owned()].into_iter().collect(),
    };

    let mut live = || true;
    let outcome = fuse_workflow_dag_certified(
        &dag,
        DagFusionMode::Certified,
        WorkflowFusionConfig::default(),
        &mut live,
    )
    .expect("certified fusion succeeds");

    let WorkflowFusionOutcome::Certified {
        fused_dag,
        certificate,
    } = outcome
    else {
        panic!("expected Certified outcome, got {outcome:?}");
    };

    // Original 7 steps -> 3 surviving steps (`build_a`, `lint_a`, `publish_result`)!
    assert_eq!(certificate.steps_before, 7);
    assert_eq!(certificate.steps_after, 3);
    assert_eq!(certificate.guard_rewrites_certified, 1);
    assert_eq!(certificate.duplicate_capsules_fused, 2);
    assert_eq!(certificate.dead_steps_eliminated, 2);
    assert_eq!(
        certificate.redirect_map.get("build_b").map(String::as_str),
        Some("build_a")
    );
    assert_eq!(
        certificate.redirect_map.get("lint_b").map(String::as_str),
        Some("lint_a")
    );
    assert_eq!(
        fused_dag.steps["publish_result"].depends_on,
        ["lint_a".to_owned()].into_iter().collect()
    );

    // Independent verifier MUST accept!
    verify_workflow_fusion_certificate(&dag, &fused_dag, &certificate)
        .expect("independent certificate verification passes");

    // Repeated execution is bit-identical on DAG, redirects, proof hashes, and cert SHA-256!
    let outcome2 = fuse_workflow_dag_certified(
        &dag,
        DagFusionMode::Certified,
        WorkflowFusionConfig::default(),
        &mut live,
    )
    .expect("second run");
    let WorkflowFusionOutcome::Certified {
        fused_dag: fused_dag2,
        certificate: cert2,
    } = outcome2
    else {
        panic!("expected Certified on second run");
    };
    assert_eq!(fused_dag, fused_dag2);
    assert_eq!(certificate.orig_dag_sha256, cert2.orig_dag_sha256);
    assert_eq!(certificate.fused_dag_sha256, cert2.fused_dag_sha256);
    assert_eq!(certificate.cert_sha256, cert2.cert_sha256);
    assert_eq!(certificate.redirect_map, cert2.redirect_map);
    assert_eq!(certificate.proof_steps.len(), cert2.proof_steps.len());
    for (p1, p2) in certificate.proof_steps.iter().zip(cert2.proof_steps.iter()) {
        assert_eq!(p1.before_dag_sha256, p2.before_dag_sha256);
        assert_eq!(p1.after_dag_sha256, p2.after_dag_sha256);
    }

    // Rollback `--dag-fusion off` returns exact unrewritten DAG!
    let off = fuse_workflow_dag_certified(
        &dag,
        DagFusionMode::Off,
        WorkflowFusionConfig::default(),
        &mut live,
    )
    .expect("off rollback");
    assert!(matches!(
        off,
        WorkflowFusionOutcome::BypassedOff { dag: ref d, .. } if *d == dag
    ));
}

#[test]
fn planted_unsound_fusion_mutants_are_rejected_fail_closed_by_independent_verifier() {
    let domain_a = trust("trusted-a");
    let domain_b = trust("trusted-b");
    let cap_1 = make_capsule("c1", "cmd-1");
    let cap_2 = make_capsule("c2", "cmd-2");
    let allow_guard = PolicyQueryExpr::HasRole("ci".to_owned());

    // Helper to forge a 1-step fusion certificate directly against `orig_dag` and
    // verify that `verify_workflow_fusion_certificate` ALWAYS rejects it!
    let forge_and_check = |orig: &WorkflowFusionDag,
                           fused: &WorkflowFusionDag,
                           op: FusionProofOp,
                           redirects: BTreeMap<String, String>,
                           guard_c: usize,
                           dead_c: usize,
                           fused_c: usize|
     -> WorkflowFusionRefusal {
        let orig_h = orig.canonical_sha256();
        let fused_h = fused.canonical_sha256();
        let mut cert = WorkflowFusionCertificate {
            orig_dag_sha256: orig_h,
            fused_dag_sha256: fused_h,
            steps_before: orig.steps.len(),
            steps_after: fused.steps.len(),
            proof_steps: vec![FusionProofStep {
                before_dag_sha256: orig_h,
                op,
                after_dag_sha256: fused_h,
            }],
            redirect_map: redirects,
            guard_rewrites_certified: guard_c,
            dead_steps_eliminated: dead_c,
            duplicate_capsules_fused: fused_c,
            cert_sha256: [0_u8; 32],
        };
        cert.cert_sha256 = cert.recompute_cert_hash();
        verify_workflow_fusion_certificate(orig, fused, &cert)
            .expect_err("unsound fusion mutant MUST be rejected fail-closed")
    };

    // Mutant 1: Fusing two steps with DIFFERENT BuildInputCapsuleId!
    {
        let mut orig_steps = BTreeMap::new();
        for (k, v) in [
            step(
                "s1",
                "j1",
                &[],
                cap_1,
                &domain_a,
                DeterminismDeclaration::DeclaredDeterministic,
                true,
                allow_guard.clone(),
            ),
            step(
                "s2",
                "j2",
                &[],
                cap_2,
                &domain_a,
                DeterminismDeclaration::DeclaredDeterministic,
                true,
                allow_guard.clone(),
            ),
        ] {
            orig_steps.insert(k, v);
        }
        let orig = WorkflowFusionDag {
            steps: orig_steps.clone(),
            goal_steps: ["s1".to_owned(), "s2".to_owned()].into_iter().collect(),
        };
        let mut fused_steps = orig_steps;
        fused_steps.remove("s2");
        let fused = WorkflowFusionDag {
            steps: fused_steps,
            goal_steps: ["s1".to_owned()].into_iter().collect(),
        };
        let err = forge_and_check(
            &orig,
            &fused,
            FusionProofOp::FuseDuplicateCapsule {
                keeper: "s1".to_owned(),
                victim: "s2".to_owned(),
            },
            [("s2".to_owned(), "s1".to_owned())].into_iter().collect(),
            0,
            0,
            1,
        );
        assert!(matches!(
            err,
            WorkflowFusionRefusal::UnsoundDuplicateFusion {
                reason: "BuildInputCapsuleId mismatch",
                ..
            }
        ));
    }

    // Mutant 2: Fusing two steps across DIFFERENT TrustDomain boundaries!
    {
        let mut orig_steps = BTreeMap::new();
        for (k, v) in [
            step(
                "s1",
                "j1",
                &[],
                cap_1,
                &domain_a,
                DeterminismDeclaration::DeclaredDeterministic,
                true,
                allow_guard.clone(),
            ),
            step(
                "s2",
                "j2",
                &[],
                cap_1,
                &domain_b,
                DeterminismDeclaration::DeclaredDeterministic,
                true,
                allow_guard.clone(),
            ),
        ] {
            orig_steps.insert(k, v);
        }
        let orig = WorkflowFusionDag {
            steps: orig_steps.clone(),
            goal_steps: ["s1".to_owned(), "s2".to_owned()].into_iter().collect(),
        };
        let mut fused_steps = orig_steps;
        fused_steps.remove("s2");
        let fused = WorkflowFusionDag {
            steps: fused_steps,
            goal_steps: ["s1".to_owned()].into_iter().collect(),
        };
        let err = forge_and_check(
            &orig,
            &fused,
            FusionProofOp::FuseDuplicateCapsule {
                keeper: "s1".to_owned(),
                victim: "s2".to_owned(),
            },
            [("s2".to_owned(), "s1".to_owned())].into_iter().collect(),
            0,
            0,
            1,
        );
        assert!(matches!(
            err,
            WorkflowFusionRefusal::UnsoundDuplicateFusion {
                reason: "TrustDomain mismatch",
                ..
            }
        ));
    }

    // Mutant 3: Fusing a DeclaredNondeterministic step!
    {
        let mut orig_steps = BTreeMap::new();
        for (k, v) in [
            step(
                "s1",
                "j1",
                &[],
                cap_1,
                &domain_a,
                DeterminismDeclaration::DeclaredDeterministic,
                true,
                allow_guard.clone(),
            ),
            step(
                "s2",
                "j2",
                &[],
                cap_1,
                &domain_a,
                DeterminismDeclaration::DeclaredNondeterministic,
                true,
                allow_guard.clone(),
            ),
        ] {
            orig_steps.insert(k, v);
        }
        let orig = WorkflowFusionDag {
            steps: orig_steps.clone(),
            goal_steps: ["s1".to_owned(), "s2".to_owned()].into_iter().collect(),
        };
        let mut fused_steps = orig_steps;
        fused_steps.remove("s2");
        let fused = WorkflowFusionDag {
            steps: fused_steps,
            goal_steps: ["s1".to_owned()].into_iter().collect(),
        };
        let err = forge_and_check(
            &orig,
            &fused,
            FusionProofOp::FuseDuplicateCapsule {
                keeper: "s1".to_owned(),
                victim: "s2".to_owned(),
            },
            [("s2".to_owned(), "s1".to_owned())].into_iter().collect(),
            0,
            0,
            1,
        );
        assert!(matches!(
            err,
            WorkflowFusionRefusal::UnsoundDuplicateFusion {
                reason: "nondeterministic step cannot be fused",
                ..
            }
        ));
    }

    // Mutant 4: Dead-step elimination targeting a live/goal step!
    {
        let mut orig_steps = BTreeMap::new();
        let (k1, v1) = step(
            "live_goal",
            "j1",
            &[],
            cap_1,
            &domain_a,
            DeterminismDeclaration::DeclaredDeterministic,
            true,
            allow_guard.clone(),
        );
        orig_steps.insert(k1, v1);
        let orig = WorkflowFusionDag {
            steps: orig_steps,
            goal_steps: ["live_goal".to_owned()].into_iter().collect(),
        };
        let fused = WorkflowFusionDag {
            steps: BTreeMap::new(),
            goal_steps: BTreeSet::new(),
        };
        let err = forge_and_check(
            &orig,
            &fused,
            FusionProofOp::EliminateDeadStep {
                step_id: "live_goal".to_owned(),
            },
            BTreeMap::new(),
            0,
            1,
            0,
        );
        assert!(matches!(
            err,
            WorkflowFusionRefusal::UnsoundDeadStepElimination { .. }
        ));
    }

    // Mutant 5: Forged `fgit-policy` guard RewriteCertificate attempting Deny -> Allow!
    {
        let mut orig_steps = BTreeMap::new();
        let (k1, v1) = step(
            "guarded",
            "j1",
            &[],
            cap_1,
            &domain_a,
            DeterminismDeclaration::DeclaredDeterministic,
            true,
            PolicyQueryExpr::Deny,
        );
        orig_steps.insert(k1, v1);
        let orig = WorkflowFusionDag {
            steps: orig_steps.clone(),
            goal_steps: ["guarded".to_owned()].into_iter().collect(),
        };
        let mut fused_steps = orig_steps;
        fused_steps.get_mut("guarded").unwrap().guard_expr = PolicyQueryExpr::Allow;
        let fused = WorkflowFusionDag {
            steps: fused_steps,
            goal_steps: ["guarded".to_owned()].into_iter().collect(),
        };
        let forged_guard_cert = RewriteCertificate {
            orig_ast_hash: PolicyQueryExpr::Deny.canonical_hash(),
            opt_ast_hash: PolicyQueryExpr::Allow.canonical_hash(),
            orig_cost: 1,
            opt_cost: 1,
            steps: Vec::new(),
            cert_hash: [0xee; 32],
            egraph_nodes: 1,
            iterations: 1,
            fallback_triggered: false,
            fallback_reason: None,
            elapsed_us: 1,
        };
        let err = forge_and_check(
            &orig,
            &fused,
            FusionProofOp::CertifyGuardRewrite {
                step_id: "guarded".to_owned(),
                new_guard: PolicyQueryExpr::Allow,
                guard_cert: forged_guard_cert,
            },
            BTreeMap::new(),
            1,
            0,
            0,
        );
        assert!(matches!(
            err,
            WorkflowFusionRefusal::GuardCertificateRejected { .. }
        ));
    }
}

#[test]
fn budget_overflow_falls_back_cleanly_unknown_mode_refuses_and_cancellation_aborts() {
    assert_eq!(
        DagFusionMode::parse("certified").unwrap(),
        DagFusionMode::Certified
    );
    assert_eq!(DagFusionMode::parse("off").unwrap(), DagFusionMode::Off);
    assert!(matches!(
        DagFusionMode::parse("unsafe-merge"),
        Err(WorkflowFusionRefusal::UnknownDagFusionMode(_))
    ));

    let domain = trust("trusted-ci");
    let cap = make_capsule("shared", "cargo check");
    let guard = PolicyQueryExpr::HasRole("ci".to_owned());

    let mut steps = BTreeMap::new();
    for i in 0..12 {
        let (k, v) = step(
            &format!("s{i:02}"),
            "j",
            &[],
            cap,
            &domain,
            DeterminismDeclaration::DeclaredDeterministic,
            true,
            guard.clone(),
        );
        steps.insert(k, v);
    }
    let dag = WorkflowFusionDag {
        steps,
        goal_steps: ["s00".to_owned()].into_iter().collect(),
    };

    // 1. Step budget overflow (max_steps = 8 < 12) -> clean FallbackUnrewritten!
    let mut always = || true;
    let tight = WorkflowFusionConfig {
        max_steps: 8,
        ..WorkflowFusionConfig::default()
    };
    let fb = fuse_workflow_dag_certified(&dag, DagFusionMode::Certified, tight, &mut always)
        .expect("step budget overflow falls back cleanly");
    assert!(matches!(
        fb,
        WorkflowFusionOutcome::FallbackUnrewritten {
            reason: WorkflowFusionFallbackReason::StepBudgetExceeded {
                observed: 12,
                limit: 8
            },
            ..
        }
    ));

    // 2. Proof budget overflow (max_proof_steps = 2 < 11 duplicates) -> clean FallbackUnrewritten!
    let tight_proof = WorkflowFusionConfig {
        max_proof_steps: 2,
        ..WorkflowFusionConfig::default()
    };
    let fb_proof =
        fuse_workflow_dag_certified(&dag, DagFusionMode::Certified, tight_proof, &mut always)
            .expect("proof budget overflow falls back cleanly");
    assert!(matches!(
        fb_proof,
        WorkflowFusionOutcome::FallbackUnrewritten {
            reason: WorkflowFusionFallbackReason::ProofBudgetExceeded { .. },
            ..
        }
    ));

    // 3. Cooperative cancellation aborts immediately with Err(Cancelled)!
    let mut ticks = 0_usize;
    let cancelled = fuse_workflow_dag_certified(
        &dag,
        DagFusionMode::Certified,
        WorkflowFusionConfig::default(),
        &mut || {
            ticks += 1;
            ticks <= 3
        },
    );
    assert_eq!(cancelled, Err(WorkflowFusionRefusal::Cancelled));
}
