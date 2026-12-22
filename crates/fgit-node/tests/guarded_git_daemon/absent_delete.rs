//! Conditional absent-ref deletion through a real receive session (l6mb).

use super::*;

#[test]
fn absent_delete_and_create_report_success_and_recover_after_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for atomic in [false, true] {
            let scratch = Scratch::new();
            let config = scratch.config(format, true);
            let node = start(config.clone(), false);
            let path = route(&node);
            let (oid, zero, pack) = pack(format);
            let delete = prefix(format, &[(zero, zero, "refs/tags/absent")], atomic);
            let (node, result, rows) = push(node, &delete, &[], false);
            let deleted = result.unwrap().unwrap();
            assert_eq!(
                rows,
                [b"unpack ok\n".to_vec(), b"ok refs/tags/absent\n".to_vec()]
            );
            assert!(state(&node).1.is_empty());
            if !atomic {
                recovered(&node, &path, &delete, &deleted);
            }

            let commands = prefix(
                format,
                &[
                    (zero, zero, "refs/tags/absent"),
                    (zero, oid, "refs/tags/created"),
                ],
                atomic,
            );
            let (node, result, rows) = push(node, &commands, &pack, false);
            let admitted = result.unwrap().unwrap();
            assert_eq!(
                rows,
                [
                    b"unpack ok\n".to_vec(),
                    b"ok refs/tags/absent\n".to_vec(),
                    b"ok refs/tags/created\n".to_vec(),
                ]
            );
            assert_eq!(
                state(&node).1,
                BTreeMap::from([(RefName::try_new(b"refs/tags/created").unwrap(), oid,)])
            );
            if !atomic {
                recovered(&node, &path, &commands, &admitted);
            }
            let published = state(&node);
            node.shutdown().unwrap();

            let node = start(config, true);
            if !atomic {
                recovered(&node, &path, &delete, &deleted);
                recovered(&node, &path, &commands, &admitted);
            }
            let (node, retry, retried_rows) = push(node, &commands, &pack, false);
            assert_eq!(retry.unwrap().unwrap(), admitted);
            assert_eq!(retried_rows, rows);
            assert_eq!(state(&node), published);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn zero_old_preserves_present_refs_and_only_atomic_mode_refuses_the_other_command() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for atomic in [false, true] {
            let scratch = Scratch::new();
            let node = start(scratch.config(format, true), false);
            let (oid, zero, pack) = pack(format);
            let (node, seeded, _) = push(
                node,
                &prefix(format, &[(zero, oid, "refs/tags/present")], true),
                &pack,
                false,
            );
            assert!(matches!(
                seeded.unwrap().unwrap().commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));

            let commands = prefix(
                format,
                &[
                    (zero, zero, "refs/tags/present"),
                    (zero, oid, "refs/tags/created"),
                ],
                atomic,
            );
            let (node, result, rows) = push(node, &commands, &pack, false);
            let result = result.unwrap().unwrap();
            assert!(matches!(
                result.commands[0].terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ExpectedOldRefMismatch,
                    ..
                }
            ));
            // DIV-TA-004 preserves this command's stale-old refusal in both
            // modes. In atomic mode, one sealed transaction and one canonical
            // TerminalOutcome govern every command so retries and post-restart
            // recovery emit byte-identical wire status without revealing hidden
            // ref state (matching Smart HTTP in receive_transport_parity.rs).
            assert_eq!(rows[1], b"ng refs/tags/present stale info\n".as_slice());
            if atomic {
                assert_eq!(result.commands[0], result.commands[1]);
                assert_eq!(rows[2], b"ng refs/tags/created stale info\n".as_slice());
            } else {
                assert_eq!(rows[2], b"ok refs/tags/created\n".as_slice());
            }
            let current = state(&node).1;
            assert_eq!(
                current.get(&RefName::try_new(b"refs/tags/present").unwrap()),
                Some(&oid)
            );
            assert_eq!(
                current.contains_key(&RefName::try_new(b"refs/tags/created").unwrap()),
                !atomic
            );

            let (node, permitted, permitted_rows) = push(
                node,
                &prefix(format, &[(oid, zero, "refs/tags/present")], atomic),
                &[],
                false,
            );
            assert!(matches!(
                permitted.unwrap().unwrap().commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));
            assert_eq!(
                permitted_rows,
                [b"unpack ok\n".to_vec(), b"ok refs/tags/present\n".to_vec()]
            );
            assert!(
                !state(&node)
                    .1
                    .contains_key(&RefName::try_new(b"refs/tags/present").unwrap())
            );

            // The same bytes once more, after `refs/tags/present` is gone.
            let before_retry = decision_counts(&node);
            let (node, retry, retried_rows) = push(node, &commands, &pack, false);
            let retry = retry.unwrap().unwrap();
            if atomic {
                // The advertisement now shows both old values, so the client
                // asks again for a push that can succeed. Stock Git 2.54.0 and
                // 2.56.1 accept such a push (frankengit-repeated-push-ignored-aep8k).
                assert_ne!(retry.session.tx_ids, result.session.tx_ids);
                assert_eq!(
                    retried_rows,
                    [
                        b"unpack ok\n".to_vec(),
                        b"ok refs/tags/present\n".to_vec(),
                        b"ok refs/tags/created\n".to_vec()
                    ]
                );
                assert_ne!(decision_counts(&node), before_retry);
            } else {
                // `created` is in place, so these are the bytes of the first
                // session. Its terminal decisions and byte-identical rows come
                // back, and nothing is decided.
                assert_eq!(retry, result);
                assert_eq!(retried_rows, rows);
                assert_eq!(decision_counts(&node), before_retry);
            }
            assert!(
                state(&node)
                    .1
                    .contains_key(&RefName::try_new(b"refs/tags/created").unwrap())
            );
            node.shutdown().unwrap();
        }
    }
}
