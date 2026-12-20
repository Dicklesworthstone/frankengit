#![forbid(unsafe_code)]
//! Companion Soundness-Falsification & Adversarial E2E Campaign for
//! E-Graph Certified Policy & Query Rewriting (`frankengit-a2tmb`, `A13-T`).
//!
//! Independently verifies:
//! 1. **10,240-Tree Zero-Auth-Widening Soundness Campaign (163,840 env checks):**
//!    Evaluates 10,240 deterministic nested `PolicyQueryExpr` trees across a
//!    16-point multi-principal/ref/caveat/epoch grid comparing `orig.evaluate`
//!    against `optimize_and_certify(Enabled)` and `evaluate_with_verified_certificate`,
//!    proving 0 auth-widening divergences, 100% certificate verification pass,
//!    strict non-inflation (`opt_cost <= orig_cost`), and measurable cost reduction.
//! 2. **All 5 Planted Falsification Controls:**
//!    - Mutant 1a: Widening rule dropping a `Deny` branch;
//!    - Mutant 1b: Widening rule dropping a `RefMatches("refs/heads/release/*")` caveat;
//!    - Mutant 3: Tampering an intermediate `step[i].after_hash` (with recomputed `cert_hash`);
//!    - Mutant 4: Cross-policy `RewriteCertificate` replay (Policy A cert attached to Policy B);
//!    - Mutant 5: Planted hash-chained-but-unsound certificate (100% valid SHA-256
//!      `before_hash -> after_hash` continuity & `cert_hash` smuggling `Deny -> Allow`
//!      under a real `RewriteRuleId`).
//! 3. **512-Clause AC-Stress, Saturation Budget Blowup & Pre-Allocation Ceilings:**
//!    - 512-clause redundant `And`/`Or` policy tree saturating cleanly within
//!      `MAX_EGRAPH_NODES = 4096` with strict cost collapse and 100% equivalence;
//!    - Mutant 2: Tight saturation node/iter/step caps forcing clean fail-closed fallback;
//!    - Pre-allocation structural limits (`MAX_EXPR_DEPTH=32`, `MAX_EXPR_NODES=1024`,
//!      `MAX_EXPR_OPERANDS=64`) enforced BEFORE any saturation allocation.
//! 4. **Live `OneNode` SHA-1 & SHA-256 Permitted/Denied Parity + Offline Card Replay:**
//!    - Permitted and denied callers (missing caveat, slash-boundary ref bypass attempt,
//!      stale epoch) match bit-for-bit between `Enabled` and `Disabled` rollback;
//!    - `CardKind::RewriteCert` reproduces byte-identically offline and rejects 1-byte tamper.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_evidence::galaxy_brain::{ArtifactGraphLinks, CardKind, CardScalar};
use fgit_forge::aggregate::IssueNumber;
use fgit_forge::event::issue::cross_reference::CrossReferenceTarget;
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::{AggregateVersion, ExpectedVersion};
use fgit_graph::{ProvenancePolynomial, ProvenanceWitnessId, TriePredicateFilter};
use fgit_node::graph_views::{GraphViewKind, GraphViewRequest, JoinEngineMode};
use fgit_node::policy_bridge::{
    CertifiedLeapfrogFilter, CertifiedRewriteMode, PolicyBridgeRefusal, PolicyEvalEnv,
    PolicyQueryExpr, RewriteCertRefusal, RewriteCertificate, RewriteRuleId, RewriteStep,
    SaturationConfig, build_rewrite_cert_galaxy_brain_card, verify_rewrite_certificate,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_policy::canonical_ast::{
    MAX_EXPR_DEPTH, MAX_EXPR_NODES, MAX_EXPR_OPERANDS, PolicyAstRefusal, PolicyQueryDecision,
};
use fgit_policy::egraph_cert::{
    MAX_EGRAPH_NODES, evaluate_with_verified_certificate, optimize_and_certify,
};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RepositoryId, TenantId,
};

const TENANT_A: TenantId = TenantId::from_bytes([0xD3; 16]);
const REPO_MAIN: RepositoryId = RepositoryId::from_bytes([0x73; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x01; 16]);

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).expect("bound")).expect("usize")
    }
}

fn eval_env_grid() -> Vec<PolicyEvalEnv> {
    let role_sets = [
        BTreeSet::new(),
        BTreeSet::from(["maintainer".to_owned()]),
        BTreeSet::from(["auditor".to_owned()]),
        BTreeSet::from(["maintainer".to_owned(), "release-bot".to_owned()]),
    ];
    let refs = [
        "refs/heads/main",
        "refs/heads/release/v1",
        "refs/heads/release-evil",
        "refs/heads/agent/task-1",
    ];
    let caveat_sets = [
        BTreeSet::new(),
        BTreeSet::from(["ed25519_verified".to_owned()]),
        BTreeSet::from(["ed25519_verified".to_owned(), "within_budget".to_owned()]),
        BTreeSet::from(["within_budget".to_owned()]),
    ];
    let epochs = [0_u64, 1, 3, 7];

    let mut envs = Vec::with_capacity(16);
    for idx in 0..16_usize {
        envs.push(PolicyEvalEnv {
            roles: role_sets[idx % role_sets.len()].clone(),
            ref_name: refs[(idx / 4) % refs.len()].to_owned(),
            satisfied_caveats: caveat_sets[(idx * 3 + 1) % caveat_sets.len()].clone(),
            auth_epoch: epochs[(idx + idx / 4) % epochs.len()],
        });
    }
    envs
}

fn gen_leaf(rng: &mut XorShift64) -> PolicyQueryExpr {
    match rng.next_usize(10) {
        0 => PolicyQueryExpr::Deny,
        1 => PolicyQueryExpr::Allow,
        2 => PolicyQueryExpr::EpochAtLeast(u64::try_from(rng.next_usize(9)).expect("u64")),
        3 | 4 => {
            let roles = ["maintainer", "auditor", "release-bot", "guest"];
            PolicyQueryExpr::HasRole(roles[rng.next_usize(roles.len())].to_owned())
        }
        5 | 6 => {
            let pats = [
                "refs/heads/main",
                "refs/heads/release/*",
                "refs/heads/agent/*",
                "refs/tags/*",
            ];
            PolicyQueryExpr::RefMatches(pats[rng.next_usize(pats.len())].to_owned())
        }
        7 | 8 => {
            let cavs = ["ed25519_verified", "within_budget", "non_colluding"];
            PolicyQueryExpr::CaveatHolds(cavs[rng.next_usize(cavs.len())].to_owned())
        }
        _ => {
            let rels = ["graph_007", "org_impact", "refs_view"];
            PolicyQueryExpr::FilterPushdown {
                relation: rels[rng.next_usize(rels.len())].to_owned(),
                predicate: Box::new(PolicyQueryExpr::HasRole("maintainer".to_owned())),
            }
        }
    }
}

fn gen_expr(rng: &mut XorShift64, depth: usize) -> PolicyQueryExpr {
    if depth == 0 {
        return gen_leaf(rng);
    }
    match rng.next_usize(7) {
        0 | 1 => gen_leaf(rng),
        2 => {
            let rels = ["graph_007", "org_impact"];
            PolicyQueryExpr::FilterPushdown {
                relation: rels[rng.next_usize(rels.len())].to_owned(),
                predicate: Box::new(gen_expr(rng, depth - 1)),
            }
        }
        3 | 4 => {
            let n = 1 + rng.next_usize(5);
            let mut kids = Vec::with_capacity(n + 1);
            for _ in 0..n {
                kids.push(gen_expr(rng, depth - 1));
            }
            // Deliberately inject duplicates / redundant clauses to exercise rules.
            if rng.next_usize(3) == 0 {
                kids.push(kids[0].clone());
            }
            PolicyQueryExpr::And(kids)
        }
        _ => {
            let n = 1 + rng.next_usize(5);
            let mut kids = Vec::with_capacity(n + 1);
            for _ in 0..n {
                kids.push(gen_expr(rng, depth - 1));
            }
            if rng.next_usize(3) == 0 {
                kids.push(kids[0].clone());
            }
            PolicyQueryExpr::Or(kids)
        }
    }
}

#[test]
fn soundness_zero_auth_widening_across_10240_deterministic_policy_trees() {
    let mut rng = XorShift64::new(0xA137_F00D_2026_1220);
    let envs = eval_env_grid();
    let cfg = SaturationConfig::default();

    let total_trees = 10_240_usize;
    let mut reduced_trees = 0_usize;
    let mut total_orig_cost = 0_u64;
    let mut total_opt_cost = 0_u64;
    let mut total_steps = 0_usize;

    for tree_idx in 0..total_trees {
        let depth = 1 + (tree_idx % 3);
        let orig = gen_expr(&mut rng, depth);
        let outcome = optimize_and_certify(&orig, CertifiedRewriteMode::Enabled, cfg, &|| false)
            .unwrap_or_else(|e| panic!("tree {tree_idx} failed optimize_and_certify: {e}"));

        // Certificate MUST pass independent O(|proof|) rule-table replay.
        verify_rewrite_certificate(&orig, &outcome.opt_ast, &outcome.certificate)
            .unwrap_or_else(|e| panic!("tree {tree_idx} certificate failed verify: {e}"));

        assert!(
            outcome.certificate.opt_cost <= outcome.certificate.orig_cost,
            "tree {tree_idx} inflated cost: {} > {}",
            outcome.certificate.opt_cost,
            outcome.certificate.orig_cost
        );
        total_orig_cost = total_orig_cost.saturating_add(outcome.certificate.orig_cost);
        total_opt_cost = total_opt_cost.saturating_add(outcome.certificate.opt_cost);
        total_steps = total_steps.saturating_add(outcome.certificate.steps.len());
        if outcome.certificate.opt_cost < outcome.certificate.orig_cost {
            reduced_trees += 1;
        }

        // Verify exact semantic equivalence across ALL 16 environments (163,840 checks).
        for (env_idx, env) in envs.iter().enumerate() {
            let expected = orig.evaluate(env);
            let actual = outcome.opt_ast.evaluate(env);
            assert_eq!(
                actual, expected,
                "AUTH SEMANTIC DIVERGENCE at tree {tree_idx} env {env_idx}: orig={expected:?} opt={actual:?}"
            );
            let (checked, fallback) = evaluate_with_verified_certificate(
                &orig,
                &outcome.opt_ast,
                &outcome.certificate,
                env,
            );
            assert_eq!(checked, expected);
            assert!(
                !fallback,
                "valid certificate at tree {tree_idx} must not trigger fallback"
            );
        }
    }

    assert!(
        reduced_trees >= 2_500,
        "expected substantial strict cost reductions across 10,240 trees, got {reduced_trees}"
    );
    assert!(
        total_opt_cost < total_orig_cost,
        "expected aggregate cost reduction: opt={total_opt_cost} vs orig={total_orig_cost}"
    );
    assert!(
        total_steps > 0,
        "expected non-zero verified proof steps across 10,240 trees"
    );
}

#[test]
fn planted_falsification_widening_step_chain_cross_policy_and_hash_chained_unsound() {
    let maintainer_main_env = PolicyEvalEnv {
        roles: BTreeSet::from(["maintainer".to_owned()]),
        ref_name: "refs/heads/main".to_owned(),
        satisfied_caveats: BTreeSet::from(["ed25519_verified".to_owned()]),
        auth_epoch: 5,
    };

    // Mutant 1a: Drop `Deny` branch from `And([HasRole("maintainer"), Deny])` -> `Allow`.
    let orig_deny = PolicyQueryExpr::And(vec![
        PolicyQueryExpr::HasRole("maintainer".to_owned()),
        PolicyQueryExpr::Deny,
    ]);
    let widened_allow = PolicyQueryExpr::Allow;
    let mut cert_m1a = RewriteCertificate {
        orig_ast_hash: orig_deny.canonical_hash(),
        opt_ast_hash: widened_allow.canonical_hash(),
        orig_cost: orig_deny.expr_cost(),
        opt_cost: widened_allow.expr_cost(),
        steps: vec![RewriteStep {
            rule_id: RewriteRuleId::DenyAbsorbsAnd,
            position: vec![],
            before_hash: orig_deny.canonical_hash(),
            after_hash: widened_allow.canonical_hash(),
        }],
        cert_hash: [0u8; 32],
        egraph_nodes: 2,
        iterations: 1,
        fallback_triggered: false,
        fallback_reason: None,
        elapsed_us: 1,
    };
    cert_m1a.cert_hash = cert_m1a.recompute_cert_hash();
    assert!(verify_rewrite_certificate(&orig_deny, &widened_allow, &cert_m1a).is_err());
    let (dec_m1a, fb_m1a) = evaluate_with_verified_certificate(
        &orig_deny,
        &widened_allow,
        &cert_m1a,
        &maintainer_main_env,
    );
    assert_eq!(dec_m1a, PolicyQueryDecision::Deny);
    assert!(fb_m1a, "Mutant 1a MUST trigger fail-closed fallback");

    // Mutant 1b: Drop `RefMatches("refs/heads/release/*")` caveat to widen `refs/heads/main`.
    let orig_ref_guard = PolicyQueryExpr::And(vec![
        PolicyQueryExpr::HasRole("maintainer".to_owned()),
        PolicyQueryExpr::RefMatches("refs/heads/release/*".to_owned()),
    ]);
    let widened_no_ref = PolicyQueryExpr::HasRole("maintainer".to_owned());
    let mut cert_m1b = RewriteCertificate {
        orig_ast_hash: orig_ref_guard.canonical_hash(),
        opt_ast_hash: widened_no_ref.canonical_hash(),
        orig_cost: orig_ref_guard.expr_cost(),
        opt_cost: widened_no_ref.expr_cost(),
        steps: vec![RewriteStep {
            rule_id: RewriteRuleId::DedupAnd,
            position: vec![],
            before_hash: orig_ref_guard.canonical_hash(),
            after_hash: widened_no_ref.canonical_hash(),
        }],
        cert_hash: [0u8; 32],
        egraph_nodes: 3,
        iterations: 1,
        fallback_triggered: false,
        fallback_reason: None,
        elapsed_us: 1,
    };
    cert_m1b.cert_hash = cert_m1b.recompute_cert_hash();
    assert!(verify_rewrite_certificate(&orig_ref_guard, &widened_no_ref, &cert_m1b).is_err());
    let (dec_m1b, fb_m1b) = evaluate_with_verified_certificate(
        &orig_ref_guard,
        &widened_no_ref,
        &cert_m1b,
        &maintainer_main_env,
    );
    assert_eq!(dec_m1b, PolicyQueryDecision::Deny);
    assert!(fb_m1b, "Mutant 1b MUST fail closed and preserve RefMatches");

    // Mutant 3: Tamper intermediate `step[i].after_hash` in a real multi-step certificate
    // (even after recomputing `cert_hash`!).
    let multi_step_expr = PolicyQueryExpr::And(vec![
        PolicyQueryExpr::EpochAtLeast(2),
        PolicyQueryExpr::EpochAtLeast(5),
        PolicyQueryExpr::HasRole("maintainer".to_owned()),
        PolicyQueryExpr::HasRole("maintainer".to_owned()),
        PolicyQueryExpr::RefMatches("refs/heads/release/*".to_owned()),
    ]);
    let real_out = optimize_and_certify(
        &multi_step_expr,
        CertifiedRewriteMode::Enabled,
        SaturationConfig::default(),
        &|| false,
    )
    .expect("real multi-step optimization");
    assert!(
        real_out.certificate.steps.len() >= 2,
        "expected >=2 steps for intermediate tamper test, got {}",
        real_out.certificate.steps.len()
    );
    let mut tampered_step_cert = real_out.certificate.clone();
    tampered_step_cert.steps[0].after_hash[0] ^= 0xFF;
    tampered_step_cert.cert_hash = tampered_step_cert.recompute_cert_hash();
    let step_err =
        verify_rewrite_certificate(&multi_step_expr, &real_out.opt_ast, &tampered_step_cert)
            .expect_err("tampered intermediate step[0].after_hash MUST be rejected");
    assert!(matches!(
        step_err,
        RewriteCertRefusal::AfterHashBroken { step_index: 0 }
    ));
    let (dec_m3, fb_m3) = evaluate_with_verified_certificate(
        &multi_step_expr,
        &real_out.opt_ast,
        &tampered_step_cert,
        &maintainer_main_env,
    );
    assert_eq!(dec_m3, PolicyQueryDecision::Deny);
    assert!(fb_m3);

    // Mutant 4: Cross-policy certificate replay (valid cert for Policy A attached to Policy B).
    let policy_a = PolicyQueryExpr::And(vec![
        PolicyQueryExpr::HasRole("maintainer".to_owned()),
        PolicyQueryExpr::HasRole("maintainer".to_owned()),
    ]);
    let policy_b = PolicyQueryExpr::And(vec![
        PolicyQueryExpr::HasRole("maintainer".to_owned()),
        PolicyQueryExpr::RefMatches("refs/heads/release/*".to_owned()),
    ]);
    let out_a = optimize_and_certify(
        &policy_a,
        CertifiedRewriteMode::Enabled,
        SaturationConfig::default(),
        &|| false,
    )
    .expect("policy A cert");
    assert_eq!(
        out_a.opt_ast.evaluate(&maintainer_main_env),
        PolicyQueryDecision::Allow
    );
    assert_eq!(
        policy_b.evaluate(&maintainer_main_env),
        PolicyQueryDecision::Deny
    );
    let replay_err = verify_rewrite_certificate(&policy_b, &out_a.opt_ast, &out_a.certificate)
        .expect_err("cross-policy certificate replay MUST fail closed");
    assert!(matches!(replay_err, RewriteCertRefusal::OrigHashMismatch));
    let (dec_m4, fb_m4) = evaluate_with_verified_certificate(
        &policy_b,
        &out_a.opt_ast,
        &out_a.certificate,
        &maintainer_main_env,
    );
    assert_eq!(dec_m4, PolicyQueryDecision::Deny);
    assert!(fb_m4, "cross-policy replay MUST fall back to Policy B");

    // Mutant 5: Planted hash-chained-but-unsound certificate (100% valid SHA-256 chain
    // `orig -> mid -> Allow` and valid `cert_hash`, smuggling `Deny -> Allow` under a real rule!).
    let orig_m5 = PolicyQueryExpr::Or(vec![
        PolicyQueryExpr::And(vec![
            PolicyQueryExpr::HasRole("maintainer".to_owned()),
            PolicyQueryExpr::Deny,
        ]),
        PolicyQueryExpr::Deny,
    ]);
    let mid_m5 = PolicyQueryExpr::Or(vec![PolicyQueryExpr::Deny, PolicyQueryExpr::Deny]);
    let smuggled_opt = PolicyQueryExpr::Allow;
    let mut cert_m5 = RewriteCertificate {
        orig_ast_hash: orig_m5.canonical_hash(),
        opt_ast_hash: smuggled_opt.canonical_hash(),
        orig_cost: orig_m5.expr_cost(),
        opt_cost: smuggled_opt.expr_cost(),
        steps: vec![
            RewriteStep {
                rule_id: RewriteRuleId::DenyAbsorbsAnd,
                position: vec![0],
                before_hash: orig_m5.canonical_hash(),
                after_hash: mid_m5.canonical_hash(),
            },
            RewriteStep {
                rule_id: RewriteRuleId::DedupOr,
                position: vec![],
                before_hash: mid_m5.canonical_hash(),
                after_hash: smuggled_opt.canonical_hash(),
            },
        ],
        cert_hash: [0u8; 32],
        egraph_nodes: 5,
        iterations: 2,
        fallback_triggered: false,
        fallback_reason: None,
        elapsed_us: 2,
    };
    cert_m5.cert_hash = cert_m5.recompute_cert_hash();
    // Confirm hash chain continuity holds while AST rule-table replay rejects step 1!
    assert_eq!(cert_m5.steps[0].after_hash, cert_m5.steps[1].before_hash);
    assert_eq!(cert_m5.steps[1].after_hash, cert_m5.opt_ast_hash);
    let m5_err = verify_rewrite_certificate(&orig_m5, &smuggled_opt, &cert_m5)
        .expect_err("hash-chained-but-unsound Deny->Allow certificate MUST be rejected");
    assert!(matches!(
        m5_err,
        RewriteCertRefusal::AfterHashBroken { step_index: 1 }
            | RewriteCertRefusal::RuleApplicationRejected { step_index: 1, .. }
    ));
    let strict_res = CertifiedLeapfrogFilter::try_strict(
        orig_m5.clone(),
        smuggled_opt.clone(),
        cert_m5.clone(),
        |_vals, _prov| maintainer_main_env.clone(),
    );
    assert!(matches!(
        strict_res,
        Err(PolicyBridgeRefusal::ForgedRewriteCertificate(_))
    ));
    let fc = CertifiedLeapfrogFilter::new_fail_closed(
        orig_m5.clone(),
        smuggled_opt,
        cert_m5,
        |_vals, _prov| maintainer_main_env.clone(),
    );
    assert!(fc.fallback_triggered());
    assert_eq!(fc.active_ast(), &orig_m5);
    let dummy_prov = ProvenancePolynomial::singleton(ProvenanceWitnessId::new(1), 5, 1);
    assert!(!fc.permits_tuple(&[1, 2, 3], &dummy_prov));
}

#[test]
fn adversarial_512_clause_ac_stress_budget_blowup_and_prealloc_ceilings() {
    let envs = eval_env_grid();

    // 1. 512-clause redundant And/Or tree (8 groups of 64 clauses = 512 leaves, 521 nodes <= 1024).
    let mut groups = Vec::with_capacity(8);
    for g in 0..8_usize {
        let mut clauses = Vec::with_capacity(64);
        for c in 0..64_usize {
            let leaf = match (g + c) % 4 {
                0 => PolicyQueryExpr::HasRole("maintainer".to_owned()),
                1 => PolicyQueryExpr::RefMatches("refs/heads/release/*".to_owned()),
                2 => PolicyQueryExpr::CaveatHolds("ed25519_verified".to_owned()),
                _ => PolicyQueryExpr::EpochAtLeast(u64::try_from(1 + (c % 5)).expect("u64")),
            };
            clauses.push(leaf);
        }
        groups.push(PolicyQueryExpr::And(clauses));
    }
    let tree_512 = PolicyQueryExpr::Or(groups);
    assert_eq!(tree_512.validate().expect("512-clause tree valid"), 521);

    let ac_out = optimize_and_certify(
        &tree_512,
        CertifiedRewriteMode::Enabled,
        SaturationConfig::default(),
        &|| false,
    )
    .expect("512-clause AC-stress must succeed");
    verify_rewrite_certificate(&tree_512, &ac_out.opt_ast, &ac_out.certificate)
        .expect("512-clause certificate must verify");
    assert!(ac_out.certificate.egraph_nodes <= MAX_EGRAPH_NODES);
    assert!(
        ac_out.certificate.opt_cost < ac_out.certificate.orig_cost,
        "512-clause redundant tree must strictly collapse cost: opt={} orig={} fallback={} reason={:?} elapsed_us={} nodes={} iters={} steps={}",
        ac_out.certificate.opt_cost,
        ac_out.certificate.orig_cost,
        ac_out.certificate.fallback_triggered,
        ac_out.certificate.fallback_reason,
        ac_out.certificate.elapsed_us,
        ac_out.certificate.egraph_nodes,
        ac_out.certificate.iterations,
        ac_out.certificate.steps.len(),
    );
    for env in &envs {
        assert_eq!(ac_out.opt_ast.evaluate(env), tree_512.evaluate(env));
    }

    // 2. Mutant 2: Saturation budget blowup under tight node/iter/step caps falls back cleanly.
    let tight_cfg = SaturationConfig {
        max_egraph_nodes: 4,
        max_saturation_iters: 1,
        max_saturation_ms: 10,
        max_proof_steps: 1,
    };
    let blown_out =
        optimize_and_certify(&tree_512, CertifiedRewriteMode::Enabled, tight_cfg, &|| {
            false
        })
        .expect("budget cap must fall back cleanly without panic or OOM");
    assert!(
        blown_out.certificate.fallback_triggered,
        "exceeded node/step budget MUST trigger fail-closed fallback"
    );
    assert_eq!(blown_out.opt_ast, tree_512);
    verify_rewrite_certificate(&tree_512, &blown_out.opt_ast, &blown_out.certificate)
        .expect("fallback identity certificate must verify");
    for env in &envs {
        assert_eq!(blown_out.opt_ast.evaluate(env), tree_512.evaluate(env));
    }

    // 3. Strict pre-allocation ceilings enforced BEFORE saturation work.
    // 3a. Depth > MAX_EXPR_DEPTH (32)
    let mut deep = PolicyQueryExpr::Allow;
    for _ in 0..=MAX_EXPR_DEPTH {
        deep = PolicyQueryExpr::FilterPushdown {
            relation: "graph_007".to_owned(),
            predicate: Box::new(deep),
        };
    }
    assert!(matches!(
        optimize_and_certify(
            &deep,
            CertifiedRewriteMode::Enabled,
            SaturationConfig::default(),
            &|| false
        ),
        Err(PolicyAstRefusal::DepthExceeded {
            limit: MAX_EXPR_DEPTH,
            ..
        })
    ));

    // 3b. Operands > MAX_EXPR_OPERANDS (64)
    let wide = PolicyQueryExpr::And(vec![PolicyQueryExpr::Allow; MAX_EXPR_OPERANDS + 1]);
    assert!(matches!(
        optimize_and_certify(
            &wide,
            CertifiedRewriteMode::Enabled,
            SaturationConfig::default(),
            &|| false
        ),
        Err(PolicyAstRefusal::OperandBudgetExceeded {
            limit: MAX_EXPR_OPERANDS,
            ..
        })
    ));

    // 3c. Total nodes > MAX_EXPR_NODES (1024): 17 groups * 64 leaves = 1088 + 17 + 1 = 1106 nodes.
    let too_many_nodes = PolicyQueryExpr::Or(
        (0..17)
            .map(|_| PolicyQueryExpr::And(vec![PolicyQueryExpr::Allow; 64]))
            .collect(),
    );
    assert!(matches!(
        optimize_and_certify(
            &too_many_nodes,
            CertifiedRewriteMode::Enabled,
            SaturationConfig::default(),
            &|| false
        ),
        Err(PolicyAstRefusal::NodeBudgetExceeded {
            limit: MAX_EXPR_NODES,
            ..
        })
    ));
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fgit-a2tmb-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).expect("key"),
    )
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
        let length = u16::try_from(chunk.len()).expect("u16 chunk");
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
    fs::create_dir_all(git_dir.join("objects").join(&text[..2])).expect("obj dir");
    fs::write(
        git_dir.join("objects").join(&text[..2]).join(&text[2..]),
        encoded,
    )
    .expect("write loose object");
    id
}

fn seed_repo(root: &Path, format: GitHashAlgorithm) -> (PathBuf, GitOid) {
    let git_dir = root.join("seed.git");
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs");
    let blob = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"a2tmb\n");
    let mut tree_body = Vec::new();
    tree_body.extend_from_slice(b"100644 f.txt\0");
    tree_body.extend_from_slice(blob.as_bytes());
    let tree = write_loose_object(&git_dir, format, GitObjectKind::Tree, "tree", &tree_body);
    let commit_body = format!(
        "tree {tree}\nauthor Admin <a@example.com> 1700000001 +0000\ncommitter Admin <a@example.com> 1700000001 +0000\n\ninit\n"
    );
    let commit = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        commit_body.as_bytes(),
    );
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    let cfg = match format {
        GitHashAlgorithm::Sha1 => "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
        }
    };
    fs::write(git_dir.join("config"), cfg).expect("config");
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
    (git_dir, commit)
}

fn verify_live_node_permitted_denied_and_card_replay(format: GitHashAlgorithm) {
    let tmp = TempDir::new(format.as_str());
    let (git_dir, tip_oid) = seed_repo(&tmp.path, format);
    let (mut node, _) = OneNode::init(
        NodeConfig::new(tmp.path.join("node"), TENANT_A, REPO_MAIN)
            .with_object_format(format)
            .with_worker_threads(2),
    )
    .expect("init node");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("bring into service");
    let import_req = node.import_request_context(None);
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &import_req,
            &git_dir,
            ADMIN,
            b"a2tmb-import",
        ))
        .expect("import");

    let req = node.request_context();
    for num in 1_u64..=3 {
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &op_session(ADMIN, &format!("a2tmb-open-{num}")),
                &IssueCommand {
                    number: IssueNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: IssueAction::Open {
                        title: format!("Cycle issue {num}"),
                        body: "a2tmb companion e2e".to_owned(),
                        labels: Vec::new(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("open issue");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }
    for (src, dst) in [(1_u64, 2_u64), (2, 3), (3, 1)] {
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &op_session(ADMIN, &format!("a2tmb-xref-{src}-{dst}")),
                &IssueCommand {
                    number: IssueNumber::try_new(src).unwrap(),
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(1).unwrap(),
                    ),
                    action: IssueAction::AddCrossReference {
                        target: CrossReferenceTarget::Issue(IssueNumber::try_new(dst).unwrap()),
                        note: "cycle".to_owned(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("xref");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }

    let policy_expr = PolicyQueryExpr::Or(vec![
        PolicyQueryExpr::And(vec![
            PolicyQueryExpr::CaveatHolds("ed25519_verified".to_owned()),
            PolicyQueryExpr::CaveatHolds("ed25519_verified".to_owned()),
            PolicyQueryExpr::EpochAtLeast(1),
            PolicyQueryExpr::EpochAtLeast(1),
            PolicyQueryExpr::FilterPushdown {
                relation: "graph_007".to_owned(),
                predicate: Box::new(PolicyQueryExpr::HasRole("maintainer".to_owned())),
            },
            PolicyQueryExpr::FilterPushdown {
                relation: "graph_007".to_owned(),
                predicate: Box::new(PolicyQueryExpr::RefMatches(
                    "refs/heads/release/*".to_owned(),
                )),
            },
        ]),
        PolicyQueryExpr::And(vec![
            PolicyQueryExpr::HasRole("auditor".to_owned()),
            PolicyQueryExpr::Deny,
        ]),
    ]);

    let links = ArtifactGraphLinks::try_new(
        "CLM-A13-COMPANION-E2E",
        "ev-a2tmb-live",
        "pol-a2tmb-graph007",
        "trace-a2tmb-001",
        tip_oid.to_string(),
        format.as_str(),
    )
    .expect("links");

    let scenarios: Vec<(&str, PolicyEvalEnv, usize)> = vec![
        (
            "permitted_release_branch",
            PolicyEvalEnv {
                roles: BTreeSet::from(["maintainer".to_owned()]),
                ref_name: "refs/heads/release/v1".to_owned(),
                satisfied_caveats: BTreeSet::from(["ed25519_verified".to_owned()]),
                auth_epoch: 5,
            },
            1,
        ),
        (
            "denied_missing_caveat",
            PolicyEvalEnv {
                roles: BTreeSet::from(["maintainer".to_owned()]),
                ref_name: "refs/heads/release/v1".to_owned(),
                satisfied_caveats: BTreeSet::new(),
                auth_epoch: 5,
            },
            0,
        ),
        (
            "denied_slash_boundary_bypass",
            PolicyEvalEnv {
                roles: BTreeSet::from(["maintainer".to_owned()]),
                ref_name: "refs/heads/release-evil".to_owned(),
                satisfied_caveats: BTreeSet::from(["ed25519_verified".to_owned()]),
                auth_epoch: 5,
            },
            0,
        ),
        (
            "denied_auditor_deny_branch",
            PolicyEvalEnv {
                roles: BTreeSet::from(["auditor".to_owned()]),
                ref_name: "refs/heads/release/v1".to_owned(),
                satisfied_caveats: BTreeSet::from(["ed25519_verified".to_owned()]),
                auth_epoch: 5,
            },
            0,
        ),
    ];

    let base_query = GraphViewRequest::new(GraphViewKind::AgentCoordination, None)
        .with_join_engine(JoinEngineMode::Leapfrog);

    for (label, env_val, expected_matches) in scenarios {
        let on = node
            .runtime()
            .block_on(
                node.query_graph_007_with_certified_policy_in(
                    &req,
                    &base_query
                        .clone()
                        .with_certified_rewrites(CertifiedRewriteMode::Enabled),
                    &policy_expr,
                    CertifiedRewriteMode::Enabled,
                    SaturationConfig::default(),
                    links.clone(),
                    |_vals, _prov| env_val.clone(),
                ),
            )
            .unwrap_or_else(|e| panic!("{label} enabled failed: {e}"));

        let off = node
            .runtime()
            .block_on(
                node.query_graph_007_with_certified_policy_in(
                    &req,
                    &base_query
                        .clone()
                        .with_certified_rewrites(CertifiedRewriteMode::Disabled),
                    &policy_expr,
                    CertifiedRewriteMode::Disabled,
                    SaturationConfig::default(),
                    links.clone(),
                    |_vals, _prov| env_val.clone(),
                ),
            )
            .unwrap_or_else(|e| panic!("{label} disabled failed: {e}"));

        assert_eq!(on.join_report.matches, off.join_report.matches, "{label}");
        assert_eq!(on.join_report.matches.len(), expected_matches, "{label}");
        assert!(!on.fallback_triggered, "{label}");
        assert!(
            on.certificate.opt_cost < on.certificate.orig_cost,
            "{label}"
        );
        assert!(!on.certificate.steps.is_empty(), "{label}");
        assert!(off.certificate.steps.is_empty(), "{label}");

        // Offline Galaxy-Brain `rewrite_cert` reproducibility + tamper detection.
        assert_eq!(on.galaxy_brain_card.card_kind, CardKind::RewriteCert);
        on.galaxy_brain_card
            .verify_digest()
            .expect("live card digest");
        let replayed_card = build_rewrite_cert_galaxy_brain_card(&on.certificate, links.clone())
            .expect("offline replay card");
        assert_eq!(
            on.galaxy_brain_card.to_canonical_json(),
            replayed_card.to_canonical_json(),
            "{label}: offline card replay must be byte-identical"
        );
        let mut tampered_card = replayed_card;
        tampered_card
            .values
            .insert("opt_cost".to_owned(), CardScalar::Unsigned(0));
        assert!(
            tampered_card.verify_digest().is_err(),
            "{label}: 1-field tamper in Galaxy-Brain card MUST fail digest verification"
        );
    }

    drop(req);
    node.shutdown().expect("shutdown");
}

#[test]
fn live_node_sha1_sha256_permitted_denied_rollback_and_offline_galaxy_brain_reproducibility() {
    verify_live_node_permitted_denied_and_card_replay(GitHashAlgorithm::Sha1);
    verify_live_node_permitted_denied_and_card_replay(GitHashAlgorithm::Sha256);
}
