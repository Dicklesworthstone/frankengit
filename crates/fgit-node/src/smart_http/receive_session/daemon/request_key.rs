//! Tells a repeated request from a new push that has the same bytes
//! (frankengit-repeated-push-ignored-aep8k).
//!
//! git:// and SSH carry no client key, so [`super::retry_key`] derives one from
//! the route and the command bytes. That is right for a client that sends its
//! bytes again after a lost response. It is not enough: Git fills in the old
//! value of each command from the advertisement it has just read. When a ref
//! has gone back to an earlier value, the next push of the same change has the
//! same bytes as the first one, and the first decision must not answer it.
//!
//! The advertisement separates the two cases. If a command was already decided
//! before this session's advertisement, and the advertisement still showed the
//! command's old value, then the client asks for the change again knowing that
//! it is not in place. A retry after a commit sees the new value instead, and a
//! concurrent duplicate is decided after its advertisement. [`asks_again`] has
//! the exact rule. Every other session keeps the retry key and recovers the
//! original outcome.
//!
//! A new request's key binds the retry key and the advertised authority head.
//! Admission alone still derives transaction identities and decides.

use std::collections::HashMap;

use fgit_admission::policy_bridge::receive_session::recovery::SessionRecovery;
use fgit_authority::{IdempotencyKey, TerminalOutcome};
use fgit_chronicle::PublicationBasis;
use fgit_crypto::{DigestHasher, GitHashAlgorithm, Sha256};
use fgit_types::{DecisionOutcome, DecisionSequence, RepositoryAuthorityHeadId};
use fgit_wire::AdvertisedRef;
use fgit_wire::receive::{ReceiveCommand, ReceiveRequest};

use super::{NodeSmartHttpRefusal, drive_request_while, invalid, io_error};
use crate::{AdmissionReceivePackAdvertisement, LoopbackReceiveSession, OneNode};

/// What one session's advertisement showed, and the head it was read from.
pub(super) struct Shown {
    refs: AdmissionReceivePackAdvertisement,
    head: RepositoryAuthorityHeadId,
    decided: Option<DecisionSequence>,
}

impl Shown {
    pub(super) fn new(refs: AdmissionReceivePackAdvertisement, basis: &PublicationBasis) -> Self {
        Self {
            refs,
            head: basis.id(),
            decided: basis.body().latest_decision_sequence,
        }
    }

    /// The key of a new request with the bytes that `retry` was derived from.
    /// Concurrent sessions that saw the same head share it and settle once.
    pub(super) fn new_request_key(
        &self,
        retry: &IdempotencyKey,
    ) -> Result<IdempotencyKey, NodeSmartHttpRefusal> {
        let mut hash = <Sha256 as GitHashAlgorithm>::Hasher::new();
        hash.update(b"frankengit.git-daemon.receive-new-request/v1\0");
        hash.update(retry.as_bytes());
        hash.update(self.head.to_string().as_bytes());
        IdempotencyKey::new(hash.finish().to_vec()).map_err(|_| invalid("derive new request key"))
    }
}

/// An earlier decision about a command with the same bytes.
#[derive(Clone, Copy)]
struct Earlier {
    decision: DecisionSequence,
    committed: bool,
}

impl From<TerminalOutcome> for Earlier {
    fn from(terminal: TerminalOutcome) -> Self {
        Self {
            decision: terminal.decision_sequence,
            committed: matches!(terminal.outcome, DecisionOutcome::Committed { .. }),
        }
    }
}

/// Whether the client asks again for changes that were decided at or before
/// `advertised`, although it was shown the old values.
///
/// - A committed change that was undone makes the push a new request. Answering
///   it with the earlier outcome would report a change that is not in place.
/// - A refused change does so only when the client was shown the old value of
///   every command. Git always sends such a push, because it takes the old
///   values from the advertisement. A client that sends the bytes of an earlier
///   session again, while another of its commands is in place, gets the original
///   report; the refusal in it claims nothing false.
fn asks_again(
    shown: &[AdvertisedRef],
    advertised: Option<DecisionSequence>,
    commands: &[ReceiveCommand],
    earlier: impl Fn(usize) -> Option<Earlier>,
) -> bool {
    let shown: HashMap<&[u8], _> = shown
        .iter()
        .map(|reference| (reference.name.as_slice(), reference.oid))
        .collect();
    let (mut all_shown, mut refused) = (true, false);
    for (index, command) in commands.iter().enumerate() {
        let old_was_shown = shown
            .get(command.ref_name.as_slice())
            .map_or_else(|| command.old.is_zero(), |oid| *oid == command.old);
        if !old_was_shown {
            all_shown = false;
        } else if command.old != command.new
            && let Some(earlier) = earlier(index)
            && Some(earlier.decision) <= advertised
        {
            if earlier.committed {
                return true;
            }
            refused = true;
        }
    }
    refused && all_shown
}

impl OneNode {
    /// Whether `ready` is a new request although `retry`, the session under the
    /// retry key, already has a decision. Reads authority metadata only.
    pub(super) fn repeats_decided_push(
        &self,
        retry: &LoopbackReceiveSession,
        ready: &ReceiveRequest,
        shown: &Shown,
        live: &mut impl FnMut() -> bool,
    ) -> Result<bool, NodeSmartHttpRefusal> {
        let failed = |error: String| {
            io_error(
                "look up an earlier push with the same commands",
                std::io::Error::other(error),
            )
        };
        let request = self.request_context();
        let refs = shown.refs.advertised_refs();
        if ready.has_capability(b"atomic") {
            // One transaction holds the decision of every command.
            let known = drive_request_while(
                self,
                &request,
                self.recover_transaction_in(&request, retry),
                live,
            )
            .map_err(|error| failed(error.to_string()))?;
            let earlier = known.terminal().map(Earlier::from);
            return Ok(asks_again(refs, shown.decided, &ready.commands, |_| {
                earlier
            }));
        }
        let known = drive_request_while(
            self,
            &request,
            self.recover_receive_session_in(&request, retry),
            live,
        )
        .map_err(|error| failed(error.to_string()))?;
        let SessionRecovery::Recovered(known) = known else {
            return Ok(false);
        };
        Ok(asks_again(refs, shown.decided, &ready.commands, |index| {
            let command = known.commands().get(index)?;
            command.recovery().terminal().map(Earlier::from)
        }))
    }
}

#[cfg(test)]
mod tests {
    use fgit_types::GitOid;
    use fgit_wire::WireLimits;

    use super::*;

    fn oid(byte: u8) -> GitOid {
        fgit_crypto::git_object_id(
            fgit_types::GitHashAlgorithm::Sha1,
            fgit_crypto::GitObjectKind::Blob,
            &[byte],
        )
    }

    fn at(position: u64) -> Option<DecisionSequence> {
        Some(DecisionSequence::try_new(position).unwrap())
    }

    fn earlier(position: u64, committed: bool) -> Option<Earlier> {
        at(position).map(|decision| Earlier {
            decision,
            committed,
        })
    }

    fn command(old: GitOid, new: GitOid) -> ReceiveCommand {
        ReceiveCommand {
            old,
            new,
            ref_name: b"refs/heads/x".to_vec(),
        }
    }

    #[test]
    fn only_a_change_asked_for_again_after_its_decision_is_a_new_request() {
        let (zero, a, b, c) = (
            GitOid::from_hex(fgit_types::GitHashAlgorithm::Sha1, &"0".repeat(40)).unwrap(),
            oid(1),
            oid(2),
            oid(3),
        );
        let showing = |value: GitOid| {
            vec![AdvertisedRef::new(value, b"refs/heads/x", &WireLimits::default()).unwrap()]
        };
        // One command has the same answer whether it was committed or refused.
        let ask = |shown: &[AdvertisedRef], old, new, decided: Option<u64>| {
            let [committed, refused] = [true, false].map(|committed| {
                asks_again(shown, at(7), &[command(old, new)], |_| {
                    decided.and_then(|position| earlier(position, committed))
                })
            });
            assert_eq!(committed, refused);
            committed
        };
        // The branch went back to A, or was deleted, after the first push.
        assert!(ask(&showing(a), a, b, Some(5)));
        assert!(ask(&showing(a), a, b, Some(7)));
        assert!(ask(&[], zero, b, Some(5)));
        assert!(ask(&showing(a), a, zero, Some(5)));
        // The first push of this change.
        assert!(!ask(&showing(a), a, b, None));
        // A repeat after a lost response: B, or a later C, is in place.
        assert!(!ask(&showing(b), a, b, Some(5)));
        assert!(!ask(&showing(c), a, b, Some(5)));
        assert!(!ask(&showing(b), zero, b, Some(5)));
        // A concurrent duplicate: decided after this session's advertisement.
        assert!(!ask(&showing(a), a, b, Some(8)));
        // Nothing changes, so the earlier outcome still holds.
        assert!(!ask(&showing(a), a, a, Some(5)));
        // An empty history cannot contain a decision before the advertisement.
        assert!(!asks_again(&showing(a), None, &[command(a, b)], |_| {
            earlier(1, true)
        }));
    }

    #[test]
    fn an_undone_commit_always_counts_and_a_refusal_only_in_a_current_push() {
        let (a, b) = (oid(1), oid(2));
        let reference =
            |value, name: &[u8]| AdvertisedRef::new(value, name, &WireLimits::default()).unwrap();
        let y = ReceiveCommand {
            ref_name: b"refs/heads/y".to_vec(),
            ..command(a, b)
        };
        let commands = [y, command(a, b)];
        let asks = |shown: &[AdvertisedRef], y, x| {
            asks_again(shown, at(7), &commands, |index| [y, x][index])
        };
        let in_place = [reference(b, b"refs/heads/y"), reference(a, b"refs/heads/x")];
        let undone = [reference(a, b"refs/heads/y"), reference(a, b"refs/heads/x")];
        let (committed, refused) = (earlier(5, true), earlier(6, false));

        // Y is in place and X was refused: the bytes of the first session again.
        assert!(!asks(&in_place, committed, refused));
        // Y is in place and X was undone. The first outcome would claim X.
        assert!(asks(&in_place, committed, committed));
        // Everything went back, so the client asks for all of it again.
        assert!(asks(&undone, committed, refused));
        assert!(asks(&undone, refused, refused));
        // One command that was never decided does not hide the other one.
        assert!(asks(&undone, None, refused));
        assert!(asks(&in_place, None, committed));
        assert!(!asks(&undone, None, None));
    }
}
