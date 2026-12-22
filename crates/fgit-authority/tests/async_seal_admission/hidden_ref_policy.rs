//! The selected policy identity and immutable write verdict apply equally to
//! synchronous replay and the production asynchronous authority surface.

use super::{AsyncView, poll_ready, store};
use fgit_authority::{
    AuthorityStore, IdentityDisagreement, ImmutableRead, OutcomeFailure, PutOutcome, SealFailure,
    body_key, canonical_body_id, read_hidden_ref_policy, read_hidden_ref_policy_async,
    stage_hidden_ref_policy, stage_hidden_ref_policy_async,
};
use fgit_codec::{HiddenRefPolicyBody, encode_body};
use fgit_crypto::IdentityDomain;
use fgit_types::{CANONICAL_CODEC_VERSION, Digest};

fn policy() -> HiddenRefPolicyBody {
    HiddenRefPolicyBody {
        rules: vec![b"refs/private".to_vec(), b"!refs/private/public".to_vec()],
    }
}

#[test]
fn identical_policy_retries_preserve_the_exact_ordered_body_on_both_surfaces() {
    for body in [HiddenRefPolicyBody::default(), policy()] {
        let backing = AsyncView(store());
        let root = stage_hidden_ref_policy(&backing.0, &body).unwrap();
        assert_eq!(stage_hidden_ref_policy(&backing.0, &body).unwrap(), root);
        assert_eq!(
            poll_ready(stage_hidden_ref_policy_async(&backing, &(), &body)).unwrap(),
            root
        );
        assert_eq!(read_hidden_ref_policy(&backing.0, &root).unwrap(), body);
        assert_eq!(
            poll_ready(read_hidden_ref_policy_async(&backing, &(), &root)).unwrap(),
            body
        );
    }
}

#[test]
fn a_different_valid_policy_in_the_selected_slot_is_refused_on_both_surfaces() {
    let expected = policy();
    let requested = canonical_body_id(
        IdentityDomain::HiddenRefPolicy,
        CANONICAL_CODEC_VERSION,
        &expected,
    )
    .unwrap();
    let root = Digest::new(requested.algorithm(), *requested.digest());
    let key = body_key(IdentityDomain::HiddenRefPolicy, &expected).unwrap();
    let mut reversed = expected.clone();
    reversed.rules.reverse();
    for different in [HiddenRefPolicyBody::default(), reversed] {
        let backing = AsyncView(store());
        let bytes = encode_body(&different).unwrap();
        assert_eq!(
            backing.0.put_if_absent(&key, &bytes).unwrap(),
            PutOutcome::Created
        );
        let found = canonical_body_id(
            IdentityDomain::HiddenRefPolicy,
            CANONICAL_CODEC_VERSION,
            &different,
        )
        .unwrap();
        assert_ne!(found, requested);
        let refusal = OutcomeFailure::BodyIdentityMismatch {
            link: "hidden-ref policy",
            identities: Box::new(IdentityDisagreement { requested, found }),
        };
        assert_eq!(
            read_hidden_ref_policy(&backing.0, &root),
            Err(refusal.clone())
        );
        assert_eq!(
            poll_ready(read_hidden_ref_policy_async(&backing, &(), &root)),
            Err(refusal)
        );

        // No caller receives a publishable root after an immutable conflict.
        // Neither driver overwrites the occupied slot to make it agree.
        for result in [
            stage_hidden_ref_policy(&backing.0, &expected),
            poll_ready(stage_hidden_ref_policy_async(&backing, &(), &expected)),
        ] {
            assert!(matches!(
                result,
                Err(OutcomeFailure::Seal(error)) if matches!(
                    *error, SealFailure::SlotContentUnexpected { slot: "hidden-ref policy" }
                )
            ));
        }
        assert_eq!(
            backing.0.read_immutable(&key).unwrap(),
            ImmutableRead::Present(bytes)
        );
    }
}

#[test]
fn missing_and_corrupt_policy_are_never_an_empty_visibility_policy() {
    let backing = AsyncView(store());
    let body = policy();
    let identity = canonical_body_id(
        IdentityDomain::HiddenRefPolicy,
        CANONICAL_CODEC_VERSION,
        &body,
    )
    .unwrap();
    let root = Digest::new(identity.algorithm(), *identity.digest());
    assert_eq!(
        read_hidden_ref_policy(&backing.0, &root),
        Err(OutcomeFailure::ConfigurationUnresolvable)
    );
    assert_eq!(
        poll_ready(read_hidden_ref_policy_async(&backing, &(), &root)),
        Err(OutcomeFailure::ConfigurationUnresolvable)
    );
    let key = body_key(IdentityDomain::HiddenRefPolicy, &body).unwrap();
    backing.0.put_if_absent(&key, b"corrupt policy").unwrap();
    let synchronous = read_hidden_ref_policy(&backing.0, &root);
    let asynchronous = poll_ready(read_hidden_ref_policy_async(&backing, &(), &root));
    assert_eq!(synchronous, asynchronous);
    assert!(matches!(synchronous, Err(OutcomeFailure::Codec(_))));
}
