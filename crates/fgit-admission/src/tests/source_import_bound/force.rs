//! Explicit source rewrite intent through shared lowering, sealing, policy and
//! canonical publication. Native ancestry verification belongs to node tests.

use super::*;
use fgit_authority::{RequestRejection, SealFailure, canonical_request_digest};

const BASE_REF: &[u8] = b"refs/heads/base";

fn update(format: GitObjectFormat, old: u8, new: u8) -> ValidatedSourceImport {
    let updates = [SourceRefUpdate {
        old: native_oid(format, old),
        new: native_oid(format, new),
        ref_name: BASE_REF.to_vec(),
    }];
    let receipt = SourceImportReceipt {
        object_format: format,
        object_count: 1,
        delete_only: false,
        origin: SourceImportOrigin::LocalGitDirectory,
    };
    validate_source_import(&updates, &receipt, closure(format, &[new]))
        .expect("source covers its proposed target")
}

#[test]
fn explicit_force_binds_the_canonical_request_and_survives_model_materialization() {
    for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
        let mut context = super::super::context();
        context.object_format = format;
        let ordinary = update(format, BASE, CANDIDATE);
        let forced = ordinary.clone().request_forced_updates().unwrap();
        assert_eq!(ordinary.updates(), forced.updates());
        assert_eq!(ordinary.receipt(), forced.receipt());
        assert_eq!(ordinary.closure, forced.closure);
        assert_eq!(forced.clone().request_forced_updates().unwrap(), forced);

        let ordinary_request = lower_input(&context, &source_import_input(&ordinary)).unwrap();
        let forced_request = lower_input(&context, &source_import_input(&forced)).unwrap();
        let ordinary_request = &ordinary_request[0];
        let forced_request = &forced_request[0];
        assert!(!ordinary_request.semantic.ref_commands()[0].force);
        assert!(forced_request.semantic.ref_commands()[0].force);
        let mut expected = ordinary_request.semantic.ref_commands()[0].clone();
        expected.force = true;
        assert_eq!(forced_request.semantic.ref_commands(), &[expected]);
        assert_ne!(
            canonical_request_digest(&ordinary_request.semantic).unwrap(),
            canonical_request_digest(&forced_request.semantic).unwrap()
        );
        assert_ne!(
            derive_tx_id(&context, ordinary_request).unwrap(),
            derive_tx_id(&context, forced_request).unwrap()
        );

        // Recovery decodes the same sealed semantic request; it must preserve
        // force even though both variants have the same eventual ref effect.
        let encoded = encode_body(&forced_request.semantic).unwrap();
        let decoded: fgit_authority::SemanticRequest =
            decode_body(&encoded, fgit_codec::DecodeLimits::DEFAULT).unwrap();
        assert_eq!(decoded, forced_request.semantic);
        let model = model_request(
            &context,
            &decoded,
            derive_tx_id(&context, forced_request).unwrap(),
            &forced.closure,
        )
        .unwrap();
        assert!(matches!(
            &model.statements[0].intents[0],
            Intent::Ref(RefIntent::Update { force: true, .. })
        ));
        assert_eq!(
            model.canonical_request_digest,
            canonical_request_digest(&decoded).unwrap()
        );
    }
}

#[test]
fn changing_force_under_the_same_key_rejects_before_decision_and_a_new_key_commits() {
    for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
        let (store, _, projection, context) = fixture(format);
        // A reassertion keeps the exact expected predecessor valid for both
        // admissions, isolating key collision from an expected-old refusal.
        let ordinary = update(format, BASE, BASE);
        let forced = ordinary.clone().request_forced_updates().unwrap();
        let first = committed(admit_validated_source_import(
            &store,
            &context,
            &ordinary,
            AdmissionLimits::default(),
            &projection,
        ));
        let before_collision = read_basis(&store, &context.head_key).unwrap().0;
        let collision = admit_validated_source_import(
            &store,
            &context,
            &forced,
            AdmissionLimits::default(),
            &projection,
        )
        .unwrap_err();
        assert!(matches!(collision, AdmissionError::Seal(failure)
            if matches!(failure.as_ref(), SealFailure::Rejected(rejection)
                if matches!(rejection.as_ref(), RequestRejection::IdempotencyKeyReuse { .. }))));
        assert_eq!(
            read_basis(&store, &context.head_key).unwrap().0.id(),
            before_collision.id(),
            "a changed force intent must not create a second canonical decision"
        );

        let fresh = with_key(&context, b"explicit-force-new-key");
        let accepted = committed(admit_validated_source_import(
            &store,
            &fresh,
            &forced,
            AdmissionLimits::default(),
            &projection,
        ));
        assert_ne!(first.session.tx_ids, accepted.session.tx_ids);
        let after = read_basis(&store, &context.head_key).unwrap().0.id();
        let replay = admit_validated_source_import(
            &store,
            &fresh,
            &forced,
            AdmissionLimits::default(),
            &projection,
        )
        .unwrap();
        assert_eq!(replay, accepted);
        assert_eq!(read_basis(&store, &context.head_key).unwrap().0.id(), after);
    }
}

#[test]
fn forced_updates_keep_expected_old_checks_and_sync_async_publication_equivalent() {
    for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
        let (sync_store, sync_backing, sync_projection, context) = fixture(format);
        let (async_store, async_backing, async_projection, _) = fixture(format);
        let async_view = AsyncView(&async_store);
        for (key, old, expected_refusal) in [
            (b"force-stale".as_slice(), CONCURRENT, true),
            (b"force-permitted".as_slice(), BASE, false),
        ] {
            let context = with_key(&context, key);
            let proof = update(format, old, CANDIDATE)
                .request_forced_updates()
                .unwrap();
            let sync = admit_validated_source_import(
                &sync_store,
                &context,
                &proof,
                AdmissionLimits::default(),
                &sync_projection,
            )
            .unwrap();
            let asynchronous = poll_ready(admit_validated_source_import_async(
                &async_view,
                &(),
                &context,
                &proof,
                AdmissionLimits::default(),
                &async_projection,
            ))
            .unwrap();
            assert_eq!(sync, asynchronous);
            if expected_refusal {
                assert!(matches!(
                    sync.commands[0].terminal.outcome,
                    DecisionOutcome::Refused {
                        code: RefusalCode::ExpectedOldRefMismatch,
                        ..
                    }
                ));
            } else {
                committed(Ok(sync));
            }
            let sync_refs = selected_refs(&sync_store, &context, &sync_backing);
            assert_eq!(
                sync_refs,
                selected_refs(&async_store, &context, &async_backing)
            );
            assert_eq!(
                sync_refs.refs().get(&RefName::try_new(BASE_REF).unwrap()),
                Some(&native_oid(
                    format,
                    if expected_refusal { BASE } else { CANDIDATE }
                ))
            );
            assert_eq!(
                read_basis(&sync_store, &context.head_key).unwrap().0.id(),
                read_basis(&async_store, &context.head_key).unwrap().0.id()
            );
        }
    }
}

#[test]
fn force_opt_in_refuses_any_delete_without_weakening_ordinary_delete_validation() {
    for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
        for mixed in [false, true] {
            let mut updates = vec![SourceRefUpdate {
                old: native_oid(format, BASE),
                new: native_oid(format, 0),
                ref_name: BASE_REF.to_vec(),
            }];
            if mixed {
                updates.push(SourceRefUpdate {
                    old: native_oid(format, 0),
                    new: native_oid(format, CANDIDATE),
                    ref_name: IMPORTED.to_vec(),
                });
            }
            let receipt = SourceImportReceipt {
                object_format: format,
                object_count: u32::from(mixed),
                delete_only: !mixed,
                origin: SourceImportOrigin::LocalGitDirectory,
            };
            let covered = if mixed {
                closure(format, &[CANDIDATE])
            } else {
                closure(format, &[])
            };
            let ordinary = validate_source_import(&updates, &receipt, covered).unwrap();
            assert_eq!(
                ordinary.clone().request_forced_updates(),
                Err(RefusalCode::ForceNotPermitted)
            );
            let (store, backing, projection, context) = fixture(format);
            let selective = ordinary.clone().request_rewrites_of_non_deletes();
            let input = source_import_input(&selective);
            assert!(
                input
                    .updates
                    .iter()
                    .all(|update| update.force != update.new.is_zero())
            );
            committed(admit_validated_source_import(
                &store,
                &context,
                &selective,
                AdmissionLimits::default(),
                &projection,
            ));
            assert!(
                !selected_refs(&store, &context, &backing)
                    .refs()
                    .contains_key(&RefName::try_new(BASE_REF).unwrap())
            );
        }
    }
}

/// Use the actual production branch-protection evaluator at the ordinary
/// canonical materialization seam, with ref state read from the selected basis.
struct ProtectedEvidence {
    context: AdmissionContext,
    backing: Backing,
}

impl AdmissionEvidence for ProtectedEvidence {
    fn commit_evidence(
        &self,
        basis: &PublicationBasis,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
    ) -> Result<CommitEvidence, RefusalCode> {
        let current = self.backing.resolve_ref_state(basis.body().ref_root)?;
        let mut bodies =
            crate::evidence::DecisionEvidenceBodies::derive(&self.context, basis, request, fold)?;
        bodies.record_ref_policies(
            &self.context,
            basis,
            &current,
            fgit_types::RootLayoutVersion::LegacyWholeBody,
            fold,
            vec![RefName::try_new(BASE_REF).unwrap()],
        )?;
        bodies.verify_decision(&self.context, basis, request, fold)?;
        CanonicalFixtureEvidence.commit_evidence(basis, request, fold)
    }

    fn refusal_evidence(
        &self,
        basis: &PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> Result<RefusalMaterialization, RefusalCode> {
        CanonicalFixtureEvidence.refusal_evidence(basis, tx_id, code)
    }
}

#[test]
fn force_requests_permission_and_cannot_bypass_current_branch_protection() {
    for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
        let (store, backing, _, context) = fixture(format);
        let projection = CanonicalAdmissionProjection::new(
            backing.clone(),
            ProtectedEvidence {
                context: context.clone(),
                backing: backing.clone(),
            },
        );
        let forced = update(format, BASE, CANDIDATE)
            .request_forced_updates()
            .unwrap();
        let result = admit_validated_source_import(
            &store,
            &context,
            &forced,
            AdmissionLimits::default(),
            &projection,
        )
        .unwrap();
        assert!(matches!(
            result.commands[0].terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ));
        assert_eq!(
            selected_refs(&store, &context, &backing)
                .refs()
                .get(&RefName::try_new(BASE_REF).unwrap()),
            Some(&native_oid(format, BASE))
        );

        // The same force intent is admitted on an unprotected sibling through
        // the same policy and canonical publication path.
        let allowed = independent(format, IMPORTED, CANDIDATE)
            .request_forced_updates()
            .unwrap();
        committed(admit_validated_source_import(
            &store,
            &with_key(&context, b"force-unprotected-sibling"),
            &allowed,
            AdmissionLimits::default(),
            &projection,
        ));
        assert_eq!(
            selected_refs(&store, &context, &backing)
                .refs()
                .get(&RefName::try_new(IMPORTED).unwrap()),
            Some(&native_oid(format, CANDIDATE))
        );
    }
}
