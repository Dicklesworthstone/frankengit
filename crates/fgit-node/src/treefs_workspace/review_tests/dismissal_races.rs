//! Real competing publications on the file-backed authority. The projection
//! hook changes scheduling only; all snapshots, votes, policies and CAS writes
//! use the production node and authority implementation.
use super::*;
use crate::treefs_workspace::native_merge::NodeNativeMergeProjection;
use fgit_admission::merge::native::pull_request::reviews::dismissal as admission;
use fgit_forge::event::protection::ProtectionCommand;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

enum CompetingPublication<'a> {
    RevokeAdministrator(&'a ProtectionCommand),
    OtherReview(&'a CandidateReviewCommand, &'a [u8]),
}

struct RacingProjection<'a> {
    inner: NodeNativeMergeProjection<'a>,
    competing: CompetingPublication<'a>,
    fired: AtomicBool,
    attempts: Mutex<Vec<RepositoryAuthorityHeadId>>,
    winner: Mutex<Option<(TxId, TerminalOutcome)>>,
}

impl AsyncAdmissionProjection<FsqliteAuthorityStore> for RacingProjection<'_> {
    fn collect_cumulative_outcomes_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        head_key: &'a fgit_authority::HeadKey,
        head: &'a AuthenticatedHead,
    ) -> impl Future<
        Output = Result<fgit_authority::CumulativeOutcomes, fgit_authority::OutcomeFailure>,
    > + Send
    + 'a {
        self.inner
            .collect_cumulative_outcomes_async(store, cx, head_key, head)
    }

    fn snapshot_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        head: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<AdmissionSnapshot, ProjectionFailure>> + Send + 'a {
        self.inner.snapshot_async(store, cx, basis, head)
    }

    fn materialize_commit_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        request: &'a TransactionRequest,
        fold: &'a fgit_txn::TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a {
        self.inner
            .materialize_commit_async(store, cx, basis, request, fold, closure)
    }

    fn expected_commit_closure_root(
        &self,
        basis: &PublicationBasis,
        closure: &ValidatedClosure,
    ) -> Result<fgit_types::Digest, RefusalCode> {
        self.inner.expected_commit_closure_root(basis, closure)
    }

    fn materialize_refusal_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        tx: TxId,
        code: RefusalCode,
    ) -> impl Future<Output = Result<RefusalMaterialization, ProjectionFailure>> + Send + 'a {
        self.inner
            .materialize_refusal_async(store, cx, basis, tx, code)
    }
}

impl NativeMergeProjection<FsqliteAuthorityStore> for RacingProjection<'_> {
    fn admission_authentication(&self) -> Option<AdmissionAuthentication> {
        self.inner.admission_authentication()
    }

    fn merge_checkpoint(&self, cx: &Cx) -> Result<(), RefusalCode> {
        self.inner.merge_checkpoint(cx)
    }

    fn merge_publication_checkpoint(&self, cx: &Cx) -> Result<(), RefusalCode> {
        self.inner.merge_publication_checkpoint(cx)
    }

    fn publish_merge_objects(&self, cx: &Cx) -> Result<(), RefusalCode> {
        self.inner.publish_merge_objects(cx)
    }

    async fn resolve_merge_basis_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        head: &'a AuthenticatedHead,
    ) -> Result<NativeMergeBasis, ProjectionFailure> {
        let resolved = self
            .inner
            .resolve_merge_basis_async(store, cx, basis, head)
            .await?;
        self.attempts.lock().unwrap().push(basis.id());
        if !self.fired.swap(true, Ordering::SeqCst) {
            let node = self.inner.node;
            let competing = &self.competing;
            let result = std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        let request = node.request_context();
                        node.runtime().block_on(async {
                            match competing {
                                CompetingPublication::RevokeAdministrator(command) => {
                                    Box::pin(node.admit_review_protection_durable_in(
                                        &request,
                                        &session(9, "race-revoke-administrator"),
                                        command,
                                        AdmissionLimits::default(),
                                    ))
                                    .await
                                    .unwrap()
                                }
                                CompetingPublication::OtherReview(command, bundle) => {
                                    Box::pin(node.admit_candidate_review_durable_in(
                                        &request,
                                        &session(4, "race-other-review"),
                                        command,
                                        Some(bundle),
                                        AdmissionLimits::default(),
                                    ))
                                    .await
                                    .unwrap()
                                }
                            }
                        })
                    })
                    .join()
                    .expect("the competing publication thread finishes")
            });
            committed(&result);
            *self.winner.lock().unwrap() = Some(result);
        }
        // Return exactly the old authenticated state. The normal preparation
        // and publication path must lose its CAS and select a new basis.
        Ok(resolved)
    }

    fn validate_merge_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        head: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        self.inner
            .validate_merge_async(store, cx, basis, head, intent)
    }
}

fn racing_dismissal(
    fixture: &Fixture,
    command: &DismissReviewCommand,
    competing: CompetingPublication<'_>,
) -> (TxId, TerminalOutcome) {
    let node = &fixture.node;
    let request = node.request_context();
    let session = session(9, "racing-dismissal");
    let authenticated = session.authenticated_session().unwrap();
    let context = AdmissionContext {
        head_key: node.head_key.clone(),
        tenant_id: node.tenant_id,
        repository_id: node.repository_id,
        principal_id: authenticated.principal_id(),
        idempotency_key: authenticated.client_idempotency_key().clone(),
        object_format: node.object_format,
    };
    let projection = RacingProjection {
        inner: NodeNativeMergeProjection {
            node,
            inner: node
                .durable_admission_projection(&context)
                .unwrap()
                .with_authentication(authenticated.authentication()),
            object_limits: MergeObjectLimits::default(),
            staging: None,
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
        },
        competing,
        fired: AtomicBool::new(false),
        attempts: Mutex::new(Vec::new()),
        winner: Mutex::new(None),
    };
    let (_, attempt) = admission::proposal(&context, command).unwrap();
    let tx_id = attempt.derive().unwrap().0;
    let outcome = node
        .runtime()
        .block_on(admission::admit_async(
            &node.authority,
            request.authority(),
            &context,
            command,
            AdmissionLimits::default(),
            &projection,
        ))
        .unwrap();
    assert!(projection.fired.load(Ordering::SeqCst));
    assert!(projection.winner.lock().unwrap().is_some());
    let attempts = projection.attempts.lock().unwrap();
    assert!(
        attempts.len() >= 2,
        "expected a real publication retry: {attempts:?}"
    );
    assert_ne!(attempts[0], attempts[1]);
    (tx_id, outcome)
}

#[test]
fn administrator_revocation_wins_the_real_cas_and_a_live_administrator_can_retry() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut f = fixture(&scratch, format);
        install_policy(&mut f, &[9, 10], &[3, 4], 1, 9, "race-policy");
        committed(
            &vote(
                &f.node,
                &f.command,
                Some(&f.bundle),
                3,
                "race-target-review",
            )
            .unwrap(),
        );
        let command = dismissal_command(&f, 3);
        let before = snapshot(&f.node);
        let request = f.node.request_context();
        let current = f
            .node
            .runtime()
            .block_on(f.node.read_review_protection_in(&request))
            .unwrap();
        let mut protection = current.protection().unwrap().clone();
        protection.administrators = vec![actor(10)];
        let revoke = ProtectionCommand {
            expected_version: ExpectedVersion::Exactly(current.version().unwrap()),
            expected_epoch: current.policy_epoch,
            protection,
        };
        let result = racing_dismissal(
            &f,
            &command,
            CompetingPublication::RevokeAdministrator(&revoke),
        );
        refused(&result, RefusalCode::EvidenceStale);
        code_unchanged(&before, &snapshot(&f.node));
        let reviews = page(&f.node, None, 100, None).unwrap();
        assert_eq!(reviews.reviews.len(), 1);
        assert_eq!(reviews.reviews[0].event.decision, ReviewDecision::Approve);
        assert_eq!(reviews.reviews[0].version, AggregateVersion::FIRST);

        let mut fresh = command.clone();
        fresh.policy_epoch = snapshot(&f.node).basis().body().policy_epoch;
        refused(
            &dismiss(&f.node, &fresh, 9, "revoked-administrator-new-epoch").unwrap(),
            RefusalCode::ProtectedRefTransitionDenied,
        );
        committed(&dismiss(&f.node, &fresh, 10, "remaining-administrator-retry").unwrap());
        let reviews = page(&f.node, None, 100, None).unwrap();
        assert_eq!(reviews.reviews[0].freshness, ReviewFreshness::Dismissed);
        assert_eq!(reviews.reviews[0].event.actor(), actor(10));
        assert_eq!(
            dismiss(&f.node, &command, 9, "racing-dismissal").unwrap(),
            result
        );
        f.node.shutdown().unwrap();
    }
}

#[test]
fn competing_independent_review_preserves_authority_and_dismissal_retries_successfully() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut f = fixture(&scratch, format);
        install_policy(&mut f, &[9, 10], &[3, 4], 1, 9, "race-policy");
        committed(
            &vote(
                &f.node,
                &f.command,
                Some(&f.bundle),
                3,
                "race-target-review",
            )
            .unwrap(),
        );
        let command = dismissal_command(&f, 3);
        let before = snapshot(&f.node);
        let result = racing_dismissal(
            &f,
            &command,
            CompetingPublication::OtherReview(&f.command, &f.bundle),
        );
        committed(&result);
        code_unchanged(&before, &snapshot(&f.node));
        let reviews = page(&f.node, None, 100, None).unwrap();
        assert_eq!(reviews.reviews.len(), 2);
        assert_eq!(reviews.reviews[0].event.reviewer, actor(3));
        assert_eq!(reviews.reviews[0].freshness, ReviewFreshness::Dismissed);
        assert_eq!(reviews.reviews[0].event.actor(), actor(9));
        assert_eq!(reviews.reviews[1].event.reviewer, actor(4));
        assert_eq!(reviews.reviews[1].event.decision, ReviewDecision::Approve);
        assert_eq!(reviews.reviews[1].freshness, ReviewFreshness::Current);
        let after = snapshot(&f.node);
        assert_eq!(
            dismiss(&f.node, &command, 9, "racing-dismissal").unwrap(),
            result
        );
        assert_eq!(snapshot(&f.node).basis(), after.basis());
        f.node.shutdown().unwrap();
    }
}
