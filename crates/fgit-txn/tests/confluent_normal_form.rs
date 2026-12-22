#![forbid(unsafe_code)]
//! Cross-entity 9-family Church-Rosser permutation confluence, absorption, and
//! SHA-256 [`NormalFormDerivationReceipt`] verification suite (`frankengit-a2e66`).
//!
//! Exercises ALL 9 `ForgeEventKind` entity families simultaneously in mixed
//! transactions alongside Git `Ref`, `Retention`, and `Outbox` intents across
//! BOTH SHA-1 and SHA-256:
//!   1. `issue`
//!   2. `milestone`
//!   3. `discussion`
//!   4. `notification`
//!   5. `pull_request_comment`
//!   6. `pull_request_labels`
//!   7. `merge_queue`
//!   8. `workflow_check`
//!   9. `agent_credential`

use std::collections::{BTreeMap, BTreeSet};

use fgit_crypto::sha256_digest;
use fgit_reference::effect::{
    AbsorptionReason, FoldBasis, IntentDisposition, NetEffectFolder, ReferenceFolder,
};
use fgit_reference::harness::{IdentityMint, RequestBuilder};
use fgit_reference::intent::{
    ForgeEntityId, ForgeEventKind, ForgeIntent, ForgeStreamId, ForgeStreamPosition, IdempotencyKey,
    Intent, OutboxDeliveryKey, OutboxIntent, RefIntent, RetentionClass, RetentionIntent,
    RetentionRoot, Statement, TransactionRequest,
};
use fgit_reference::refs::ExpectedRefState;
use fgit_txn::{
    DerivationRefusal, IntentEvaluator, NormalFormDerivationReceipt, Workspace, apply_net_effects,
    canonical_effect_bytes, canonical_fold_bytes,
};
use fgit_types::hash::{Digest, DigestAlgorithmId, DigestBytes};
use fgit_types::label::{AsciiSlug, SchemaFamily, SchemaId};
use fgit_types::native::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};
use fgit_types::refs::RefName;
use fgit_types::vocabulary::{MismatchPolicy, RefusalCode};

struct SplitMix64(u64);

impl SplitMix64 {
    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = usize::try_from(self.next_u64() % ((i + 1) as u64)).unwrap_or(0);
            slice.swap(i, j);
        }
    }
}

fn slug(raw: &str) -> AsciiSlug {
    AsciiSlug::try_new("slug", raw.as_bytes()).expect("valid slug")
}

fn ref_name(raw: &str) -> RefName {
    RefName::try_new(raw.as_bytes()).expect("valid ref name")
}

fn oid(alg: GitHashAlgorithm, seed: u64) -> GitOid {
    let h = sha256_digest(&seed.to_be_bytes());
    match alg {
        GitHashAlgorithm::Sha1 => {
            let mut b = [0_u8; 20];
            b.copy_from_slice(&h[..20]);
            GitOid::Sha1(GitOidSha1::from_bytes(b))
        }
        GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes(h)),
    }
}

fn digest_for(seed: u64) -> Digest {
    let h = sha256_digest(&seed.to_le_bytes());
    let alg = DigestAlgorithmId::try_new(2).expect("sha256 algorithm id");
    Digest::new(
        alg,
        DigestBytes::try_new(h.as_slice()).expect("sha256 digest"),
    )
}

fn build_request(
    mint: &mut IdentityMint,
    key: &str,
    statements: Vec<Statement>,
) -> TransactionRequest {
    let mut b = RequestBuilder::new(
        mint.tenant(),
        mint.repository(),
        mint.principal(),
        SchemaId::new(SchemaFamily::from_static("fgit/confluent-txn"), 1, 0),
        IdempotencyKey::new(slug(key)),
    );
    for st in statements {
        b = b.statement(st.mismatch_policy, st.intents);
    }
    b.build(mint)
}

const ALL_NINE_FAMILIES: [&str; 9] = [
    "issue",
    "milestone",
    "discussion",
    "notification",
    "pull_request_comment",
    "pull_request_labels",
    "merge_queue",
    "workflow_check",
    "agent_credential",
];

fn make_family_event(family_idx: usize, seed: u64) -> (ForgeStreamId, ForgeEventKind) {
    let stream_name = format!("stream-fam-{family_idx}-s{}", seed % 7);
    let entity = ForgeEntityId::new(slug(&format!("ent-{family_idx}-{seed}")));
    let target = ref_name(&format!("refs/heads/branch-{}", seed % 5));
    let event = match family_idx % 9 {
        0 => ForgeEventKind::IssueChanged { issue: entity },
        1 => ForgeEventKind::MilestoneChanged { milestone: entity },
        2 => ForgeEventKind::DiscussionChanged { discussion: entity },
        3 => ForgeEventKind::NotificationPreferenceChanged { preference: entity },
        4 => ForgeEventKind::PullRequestCommented {
            conversation: entity,
        },
        5 => ForgeEventKind::PullRequestLabelsChanged { labels: entity },
        6 => ForgeEventKind::MergeQueueChanged {
            queue: entity,
            target,
        },
        7 => ForgeEventKind::WorkflowCheckObserved {
            check: entity,
            source: target,
        },
        _ => ForgeEventKind::AgentCredentialChanged { credential: entity },
    };
    (ForgeStreamId::new(slug(&stream_name)), event)
}

#[test]
fn thousand_random_nine_family_cross_entity_permutations_prove_church_rosser_confluence_sha1_and_sha256()
 {
    let evaluator = IntentEvaluator::new();
    let mut rng = SplitMix64(0xa2e6_6000_2026_1220);

    for (alg_idx, alg) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        for trial in 0_u64..500 {
            let base_seed = (alg_idx as u64) * 100_000 + trial * 97 + 1;

            // Construct a non-trivial basis with pre-existing refs, forge positions,
            // retention roots, and outbox keys.
            let r_overwrite = ref_name("refs/heads/main");
            let r_cancel = ref_name("refs/heads/cancel");
            let r_identity = ref_name("refs/heads/ident");
            let r_noop = ref_name("refs/heads/noop");
            let o_main_0 = oid(alg, base_seed + 1);
            let o_main_1 = oid(alg, base_seed + 2);
            let o_main_2 = oid(alg, base_seed + 3);
            let o_cancel_0 = oid(alg, base_seed + 4);
            let o_cancel_1 = oid(alg, base_seed + 5);
            let o_ident_0 = oid(alg, base_seed + 6);
            let o_noop_0 = oid(alg, base_seed + 7);
            let o_noop_wrong = oid(alg, base_seed + 8);

            let mut basis_refs = BTreeMap::new();
            basis_refs.insert(r_overwrite.clone(), o_main_0);
            basis_refs.insert(r_cancel.clone(), o_cancel_0);
            basis_refs.insert(r_identity.clone(), o_ident_0);
            basis_refs.insert(r_noop.clone(), o_noop_0);

            let mut basis_forge = BTreeMap::new();
            let mut basis_retention = BTreeSet::new();
            let ret_add = RetentionRoot {
                object: o_main_2,
                class: RetentionClass::ReferencedByRef,
            };
            let ret_rem = RetentionRoot {
                object: o_cancel_0,
                class: RetentionClass::GraceTombstone,
            };
            basis_retention.insert(ret_rem);

            let mut basis_outbox = BTreeMap::new();
            let existing_delivery = OutboxDeliveryKey::new(slug("existing-delivery"));
            let existing_params = digest_for(base_seed + 50);
            basis_outbox.insert(existing_delivery, existing_params);

            // Build independent target-disjoint statement groups covering ALL 9 entity
            // families simultaneously + ref overwrite/inverse-cancel/identity/NoOp +
            // retention + outbox duplicate/fresh deliveries!
            let mut groups: Vec<Statement> = Vec::with_capacity(16);

            // 9 independent forge entity-family statements (each with a 2-step RYOW chain!)
            for fam in 0..9 {
                let (stream, ev1) = make_family_event(fam, base_seed + fam as u64 * 11);
                let (_, ev2) = make_family_event(fam, base_seed + fam as u64 * 11 + 1);
                let start_pos = ForgeStreamPosition::new((trial % 3) + 1);
                basis_forge.insert(stream, start_pos);
                groups.push(Statement {
                    mismatch_policy: MismatchPolicy::TxnAbort,
                    intents: vec![
                        Intent::Forge(ForgeIntent {
                            stream,
                            expected_position: start_pos,
                            event: ev1,
                        }),
                        Intent::Forge(ForgeIntent {
                            stream,
                            expected_position: ForgeStreamPosition::new(start_pos.get() + 1),
                            event: ev2,
                        }),
                    ],
                });
            }

            // Ref overwrite group (RYOW: main 0 -> 1 -> 2, intent 0 absorbed as Overwritten!)
            groups.push(Statement {
                mismatch_policy: MismatchPolicy::TxnAbort,
                intents: vec![
                    Intent::Ref(RefIntent::Update {
                        name: r_overwrite.clone(),
                        expected: ExpectedRefState::Exact(o_main_0),
                        new: o_main_1,
                        force: false,
                    }),
                    Intent::Ref(RefIntent::Update {
                        name: r_overwrite.clone(),
                        expected: ExpectedRefState::Exact(o_main_1),
                        new: o_main_2,
                        force: false,
                    }),
                ],
            });

            // Ref inverse-cancel group (cancel 0 -> 1 -> 0, both absorbed as InverseCancelled!)
            groups.push(Statement {
                mismatch_policy: MismatchPolicy::TxnAbort,
                intents: vec![
                    Intent::Ref(RefIntent::Update {
                        name: r_cancel.clone(),
                        expected: ExpectedRefState::Exact(o_cancel_0),
                        new: o_cancel_1,
                        force: false,
                    }),
                    Intent::Ref(RefIntent::Update {
                        name: r_cancel.clone(),
                        expected: ExpectedRefState::Exact(o_cancel_1),
                        new: o_cancel_0,
                        force: false,
                    }),
                ],
            });

            // Identity ref effect + NoOp mismatch statement
            groups.push(Statement {
                mismatch_policy: MismatchPolicy::NoOp,
                intents: vec![
                    Intent::Ref(RefIntent::Update {
                        name: r_identity.clone(),
                        expected: ExpectedRefState::Exact(o_ident_0),
                        new: o_ident_0,
                        force: false,
                    }),
                    Intent::Ref(RefIntent::Update {
                        name: r_noop.clone(),
                        expected: ExpectedRefState::Exact(o_noop_wrong),
                        new: o_main_2,
                        force: false,
                    }),
                ],
            });

            // Retention add + remove
            groups.push(Statement {
                mismatch_policy: MismatchPolicy::TxnAbort,
                intents: vec![
                    Intent::Retention(RetentionIntent::AddRoot(ret_add)),
                    Intent::Retention(RetentionIntent::RemoveRoot(ret_rem)),
                ],
            });

            // Outbox: duplicate identical delivery (absorbed!) + fresh delivery (survives!)
            let fresh_delivery = OutboxDeliveryKey::new(slug("fresh-delivery"));
            let fresh_params = digest_for(base_seed + 99);
            groups.push(Statement {
                mismatch_policy: MismatchPolicy::TxnAbort,
                intents: vec![
                    Intent::Outbox(OutboxIntent {
                        delivery_key: existing_delivery,
                        parameters: existing_params,
                    }),
                    Intent::Outbox(OutboxIntent {
                        delivery_key: fresh_delivery,
                        parameters: fresh_params,
                    }),
                ],
            });

            let basis = FoldBasis {
                refs: &basis_refs,
                forge_positions: &basis_forge,
                retention: &basis_retention,
                outbox: &basis_outbox,
            };

            let mut mint = IdentityMint::new(base_seed);
            let canonical_req = build_request(&mut mint, "canon-req", groups.clone());
            let (orig_report, orig_receipt) = evaluator
                .evaluate_with_receipt(basis, &canonical_req)
                .expect("canonical 9-family fold with receipt");
            orig_receipt
                .verify(&canonical_req, &orig_report)
                .expect("receipt self-verifies");

            // Check exact ReferenceFolder parity!
            let ref_report = ReferenceFolder.fold(basis, &canonical_req);
            assert_eq!(orig_report, ref_report);
            assert_eq!(
                canonical_fold_bytes(&canonical_req, &orig_report).unwrap(),
                canonical_fold_bytes(&canonical_req, &ref_report).unwrap()
            );

            // Confirm ALL 9 ForgeEventKind entity families + ref + retention + outbox recorded!
            for fam in ALL_NINE_FAMILIES {
                assert!(
                    orig_receipt.entity_families_touched.contains(fam),
                    "missing family {fam} in receipt"
                );
            }
            assert!(orig_receipt.entity_families_touched.contains("ref"));
            assert!(orig_receipt.entity_families_touched.contains("retention"));
            assert!(orig_receipt.entity_families_touched.contains("outbox"));
            assert!(!orig_receipt.aborted);
            assert_eq!(
                orig_receipt.surviving_count
                    + orig_receipt.absorbed_count
                    + orig_receipt.statement_error_count,
                orig_receipt.request_intent_count
            );

            // Verify explicit absorption dispositions present!
            let absorbed_reasons: BTreeSet<AbsorptionReason> = orig_receipt
                .entries
                .iter()
                .filter_map(|e| match e.disposition {
                    IntentDisposition::Absorbed(r) => Some(r),
                    _ => None,
                })
                .collect();
            assert!(absorbed_reasons.contains(&AbsorptionReason::IdentityEffect));
            assert!(absorbed_reasons.contains(&AbsorptionReason::OverwrittenBySucceedingIntent));
            assert!(absorbed_reasons.contains(&AbsorptionReason::InverseCancelled));
            assert!(absorbed_reasons.contains(&AbsorptionReason::PreconditionMismatchNoOp));
            assert!(absorbed_reasons.contains(&AbsorptionReason::DuplicateIdenticalDelivery));

            // Now randomly permute the statement groups and prove Church-Rosser confluence!
            let mut permuted_groups = groups;
            rng.shuffle(&mut permuted_groups);
            let perm_req = build_request(&mut mint, "perm-req", permuted_groups);
            let (perm_report, perm_receipt) = evaluator
                .evaluate_with_receipt(basis, &perm_req)
                .expect("permuted 9-family fold with receipt");
            perm_receipt
                .verify(&perm_req, &perm_report)
                .expect("permuted receipt self-verifies");

            let orig_effects = orig_report.effects().expect("orig folded");
            let perm_effects = perm_report.effects().expect("perm folded");
            assert_eq!(orig_effects, perm_effects);
            assert_eq!(
                canonical_effect_bytes(orig_effects).unwrap(),
                canonical_effect_bytes(perm_effects).unwrap(),
                "Church-Rosser net-effect bytes must be bit-identical across permutations"
            );
            assert_eq!(
                orig_receipt.canonical_effects_sha256, perm_receipt.canonical_effects_sha256,
                "receipt canonical_effects_sha256 must be invariant under confluent permutation"
            );

            let ws = Workspace {
                refs: basis_refs.clone(),
                forge: BTreeMap::new(),
                retention: basis_retention.clone(),
                outbox: basis_outbox.clone(),
            };
            assert_eq!(
                apply_net_effects(&ws, orig_effects),
                apply_net_effects(&ws, perm_effects)
            );
        }
    }
}

#[test]
fn derivation_receipt_handles_statement_errors_aborts_and_rejects_tampering() {
    let evaluator = IntentEvaluator::new();
    let r = ref_name("refs/heads/main");
    let o0 = oid(GitHashAlgorithm::Sha256, 100);
    let o1 = oid(GitHashAlgorithm::Sha256, 200);
    let o_wrong = oid(GitHashAlgorithm::Sha256, 300);

    let mut basis_refs = BTreeMap::new();
    basis_refs.insert(r.clone(), o0);
    let basis_forge = BTreeMap::new();
    let basis_retention = BTreeSet::new();
    let basis_outbox = BTreeMap::new();
    let basis = FoldBasis {
        refs: &basis_refs,
        forge_positions: &basis_forge,
        retention: &basis_retention,
        outbox: &basis_outbox,
    };

    let mut mint = IdentityMint::new(0xdead_beef);
    // 1. Statement-local error
    let stmt_err_req = build_request(
        &mut mint,
        "stmt-err-req",
        vec![Statement {
            mismatch_policy: MismatchPolicy::StatementError,
            intents: vec![Intent::Ref(RefIntent::Update {
                name: r.clone(),
                expected: ExpectedRefState::Exact(o_wrong),
                new: o1,
                force: false,
            })],
        }],
    );
    let (err_report, err_receipt) = evaluator
        .evaluate_with_receipt(basis, &stmt_err_req)
        .expect("statement error receipt");
    assert!(!err_receipt.aborted);
    assert_eq!(err_receipt.statement_error_count, 1);
    assert!(matches!(
        err_receipt.entries[0].disposition,
        IntentDisposition::StatementError(RefusalCode::ExpectedOldRefMismatch)
    ));
    err_receipt.verify(&stmt_err_req, &err_report).unwrap();

    // 2. Transaction abort
    let abort_req = build_request(
        &mut mint,
        "abort-req",
        vec![Statement {
            mismatch_policy: MismatchPolicy::TxnAbort,
            intents: vec![Intent::Ref(RefIntent::Update {
                name: r,
                expected: ExpectedRefState::Exact(o_wrong),
                new: o1,
                force: false,
            })],
        }],
    );
    let (abort_report, abort_receipt) = evaluator
        .evaluate_with_receipt(basis, &abort_req)
        .expect("abort receipt");
    assert!(abort_receipt.aborted);
    assert_eq!(
        abort_receipt.abort_code,
        Some(RefusalCode::ExpectedOldRefMismatch)
    );
    assert!(abort_receipt.canonical_effects_sha256.is_none());
    assert!(matches!(
        abort_receipt.entries[0].disposition,
        IntentDisposition::TransactionAborted
    ));
    abort_receipt.verify(&abort_req, &abort_report).unwrap();

    // 3. Adversarial tamper controls: mutated hash / dropped entry / mutated fold hash fail closed!
    let mut bad_hash: NormalFormDerivationReceipt = err_receipt.clone();
    bad_hash.receipt_sha256[0] ^= 0xff;
    assert_eq!(
        bad_hash.verify(&stmt_err_req, &err_report),
        Err(DerivationRefusal::ReceiptDigestMismatch)
    );

    let mut bad_eff = err_receipt.clone();
    bad_eff.canonical_effects_sha256 = Some([0xaa; 32]);
    assert_eq!(
        bad_eff.verify(&stmt_err_req, &err_report),
        Err(DerivationRefusal::EffectsDigestMismatch)
    );

    let mut bad_fold = err_receipt.clone();
    bad_fold.canonical_fold_sha256[0] ^= 0x01;
    assert_eq!(
        bad_fold.verify(&stmt_err_req, &err_report),
        Err(DerivationRefusal::FoldDigestMismatch)
    );

    let mut dropped_entry = err_receipt;
    dropped_entry.entries.clear();
    assert!(matches!(
        dropped_entry.verify(&stmt_err_req, &err_report),
        Err(DerivationRefusal::MappingCountMismatch { .. })
    ));
}
