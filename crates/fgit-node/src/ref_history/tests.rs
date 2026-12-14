use super::*;
#[path = "../../tests/ref_history/support.rs"]
mod support;
use support::*;

fn digest(byte: u8) -> Digest {
    Digest::new(
        fgit_types::DigestAlgorithmId::try_new(2).unwrap(),
        fgit_types::DigestBytes::try_new(&[byte; 32]).unwrap(),
    )
}

#[test]
fn historical_ref_frames_must_exist_and_reproduce_their_named_commitments() {
    use fgit_authority::PutOutcome;
    use fgit_codec::encode_body;
    let scratch = Scratch::new();
    let (node, _, _, _) = fixture_with_layout(
        &scratch,
        GitHashAlgorithm::Sha1,
        RootLayoutVersion::LegacyWholeBody,
    );
    let request = node.request_context();
    let missing = digest(0x81);
    assert!(matches!(
        node.runtime().block_on(node.ref_history_tip_in(
            &request, &reference("refs/heads/main"), missing,
            RootLayoutVersion::LegacyWholeBody, RefHistoryLimits::default(), &mut ReadBudget::default(),
        )),
        Err(RefHistoryRefusal::Materialization(error))
            if matches!(*error, AdmissionMaterializationRefusal::ImmutableAbsent(root) if root == missing)
    ));
    let wrong = digest(0x82);
    let key = admission_immutable_key(ADMISSION_REF_STATE_KEY_PREFIX, node.repository_id(), wrong)
        .unwrap();
    let bytes = encode_body(&CanonicalRefState::default()).unwrap();
    assert_eq!(
        node.runtime()
            .block_on(
                node.authority
                    .put_if_absent(request.authority(), &key, &bytes,)
            )
            .unwrap(),
        PutOutcome::Created
    );
    assert!(matches!(
        node.runtime().block_on(node.ref_history_tip_in(
            &request,
            &reference("refs/heads/main"),
            wrong,
            RootLayoutVersion::LegacyWholeBody,
            RefHistoryLimits::default(),
            &mut ReadBudget::default(),
        )),
        Err(RefHistoryRefusal::InconsistentHistory(
            "ref-state commitment"
        ))
    ));
    node.shutdown().unwrap();
}

#[test]
fn checkpoint_edges_create_no_history_rows_and_still_consume_scan_work() {
    use fgit_chronicle::{
        BackupProfile, CapsuleClosure, activate_frozen_capsule_async, freeze_capsule_async,
    };
    let scratch = Scratch::new();
    let (node, base, _, _) = fixture_with_layout(
        &scratch,
        GitHashAlgorithm::Sha256,
        RootLayoutVersion::LegacyWholeBody,
    );
    let name = reference("refs/heads/topic");
    accepted(apply(
        &node,
        &[create("refs/heads/topic", base)],
        "checkpoint-create",
    ));
    let before = read(&node, &name, RefHistoryQuery::default()).unwrap();
    let selected = snapshot(&node);
    let request = node.request_context();
    let frozen = node
        .runtime()
        .block_on(freeze_capsule_async(
            &node.authority,
            request.authority(),
            &fgit_codec::CryptoBodyIdentity,
            selected.authenticated().receipt(),
            None,
            CapsuleClosure {
                object_closure_root: fgit_admission::permitted_object_closure_root(
                    selected.selected_closure().closure(),
                )
                .unwrap(),
                // External segment commitment only; this decision-history test
                // makes no full-payload backup or retention claim.
                segment_manifest_root: digest(0x91),
                backup_profile: BackupProfile::DecisionHistoryOnly,
            },
        ))
        .unwrap();
    node.runtime()
        .block_on(activate_frozen_capsule_async(
            &node.authority,
            request.authority(),
            selected.authenticated().receipt(),
            &frozen,
        ))
        .unwrap();
    let after = read(&node, &name, RefHistoryQuery::default()).unwrap();
    assert_eq!(after.entries, before.entries);
    assert_ne!(after.source_head, before.source_head);
    assert!(after.history_complete);
    assert!(matches!(
        read(
            &node,
            &name,
            RefHistoryQuery {
                limits: RefHistoryLimits {
                    history_edges: 1,
                    ..Default::default()
                },
                ..Default::default()
            }
        ),
        Err(RefHistoryRefusal::BoundExceeded(
            RefHistoryBound::HistoryEdges
        ))
    ));
    node.shutdown().unwrap();
}

#[test]
fn final_revalidation_rejects_authority_movement_after_historical_reconstruction() {
    let scratch = Scratch::new();
    let (node, base, _, _) = fixture_with_layout(
        &scratch,
        GitHashAlgorithm::Sha1,
        RootLayoutVersion::LegacyWholeBody,
    );
    let name = reference("refs/heads/main");
    let request = node.request_context();
    let selected = snapshot(&node);
    let mut page = read(&node, &name, RefHistoryQuery::default()).unwrap();
    page.entries.clear();
    node.runtime()
        .block_on(node.read_ref_history_page_in(
            &request,
            &selected,
            &name,
            RefHistoryQuery::default(),
            &mut ReadBudget::default(),
            &mut page,
        ))
        .unwrap();
    assert!(!page.entries.is_empty());
    node.runtime()
        .block_on(node.ensure_ref_history_current_in(&request, &selected))
        .unwrap();
    accepted(apply(
        &node,
        &[create("refs/heads/newer", base)],
        "revalidate-newer",
    ));
    assert!(matches!(
        node.runtime()
            .block_on(node.ensure_ref_history_current_in(&request, &selected)),
        Err(RefHistoryRefusal::SnapshotChanged)
    ));
    node.shutdown().unwrap();
}
