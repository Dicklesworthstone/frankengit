//! Shared real-node/TCP fixture; candidate construction remains the production
//! read-only planner, not a canned pack, fake approval, or alternative engine.
#[path = "../pull_request_http/support.rs"]
pub mod base;
#[path = "wire.rs"]
pub mod wire;
pub use base::*;
pub use wire::{accepted, mutation_bytes, send};

use fgit_forge::event::pull_request::PullRequestData;
use fgit_forge::event::review::CandidateBinding;
use fgit_forge::preparation::{MergeMetadata, MergePreparation, PreparationLimits};
use fgit_node::OneNode;
use fgit_types::{GitHashAlgorithm, PolicyEpoch, PrincipalId};
use fgit_wire::visibility::RefVisibility;
use std::path::Path;

pub const REVIEWER: PrincipalId = PrincipalId::from_bytes([0x44; 16]);
pub const MERGER: PrincipalId = PrincipalId::from_bytes([0x45; 16]);
pub const SECOND: PrincipalId = PrincipalId::from_bytes([0x46; 16]);
pub struct Candidate {
    pub data: PullRequestData,
    pub binding: CandidateBinding,
    pub epoch: PolicyEpoch,
    pub bundle: Vec<u8>,
}
#[must_use]
pub fn prepared(root: &Scratch, format: GitHashAlgorithm) -> (OneNode, Candidate) {
    let (node, data) = fixture(root, format);
    let metadata = MergeMetadata {
        author: "Fixture <fixture@example.invalid>".into(),
        committer: "Fixture <fixture@example.invalid>".into(),
        timestamp: 1,
        message: b"reviewed HTTP candidate\n".to_vec(),
    };
    let request = node.request_context();
    let built = node
        .runtime()
        .block_on(node.prepare_merge_bundle_in(
            &request,
            &data.target_ref,
            &data.source_ref,
            &RefVisibility::new(),
            &metadata,
            PreparationLimits::default(),
        ))
        .unwrap();
    let MergePreparation::Clean(plan) = built.outcome else {
        panic!("clean native fixture");
    };
    let epoch = node
        .runtime()
        .block_on(node.materialize_admission())
        .unwrap()
        .basis()
        .body()
        .policy_epoch;
    let candidate = Candidate {
        data,
        binding: CandidateBinding {
            merge_base: plan.base,
            commit: plan.commit,
        },
        epoch,
        bundle: built.bundle.unwrap(),
    };
    assert!(
        node.read_git_object(candidate.binding.commit).is_err(),
        "preparation must not import the candidate"
    );
    (node, candidate)
}
#[must_use]
pub fn configure(node: &OneNode, path: &Path) -> String {
    let head = grants(node, path);
    replace(
        path,
        &(head.clone()
            + &row('a', OWNER, "outcomes-read,pulls-read,pulls-write")
            + &row('b', REVIEWER, "outcomes-read,reviews-read,reviews-write")
            + &row('c', MERGER, "outcomes-read,merges-write")
            + &row(
                'd',
                FOREIGN,
                "read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write",
            )
            + &row('e', SECOND, "reviews-write")
            + &row('f', FOREIGN, "reviews-read")),
    );
    head
}
pub fn open(endpoint: &Endpoint, candidate: &Candidate) {
    committed(&post(
        endpoint,
        1,
        "open",
        'a',
        "open-review-pr",
        &form(&candidate.data, 0),
        false,
    ));
}
#[must_use]
pub fn common(candidate: &Candidate) -> String {
    wire::common_parts(&candidate.data, candidate.binding, candidate.epoch)
}
#[must_use]
pub fn review_form(candidate: &Candidate, version: u64) -> String {
    wire::review_form_parts(&candidate.data, candidate.binding, candidate.epoch, version)
}
#[must_use]
pub fn merge_form(candidate: &Candidate, reviewers: &[PrincipalId]) -> String {
    let mut body = common(candidate);
    for reviewer in reviewers {
        let _ =
            std::fmt::Write::write_fmt(&mut body, format_args!("&required_reviewer={reviewer}"));
    }
    body
}
pub fn refused(reply: &Reply) {
    status(reply, 409);
    assert!(reply.body.contains("\"outcome\":\"refused\""));
}
#[must_use]
pub fn lookup(endpoint: &Endpoint, token: char, key: &str) -> Reply {
    exchange(
        endpoint,
        &request(
            endpoint,
            "POST",
            "/api/v1/outcomes",
            token,
            &format!("Content-Length: 0\r\nIdempotency-Key: {key}\r\n"),
            &[],
        ),
        true,
    )
}
