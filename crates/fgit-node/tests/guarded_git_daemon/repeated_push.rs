//! A push that has the same bytes as an earlier one, after its effect was
//! undone, is a new request (frankengit-repeated-push-ignored-aep8k).

use super::*;

const NAME: &str = "refs/tags/again";

fn value(node: &OneNode) -> Option<GitOid> {
    state(node)
        .1
        .get(&RefName::try_new(NAME.as_bytes()).unwrap())
        .copied()
}

fn accepted() -> [Vec<u8>; 2] {
    [b"unpack ok\n".to_vec(), format!("ok {NAME}\n").into_bytes()]
}

#[test]
fn a_change_pushed_again_after_it_was_undone_is_decided_again() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for atomic in [false, true] {
            let root = Scratch::new();
            let config = root.config(format, true);
            let mut node = start(config.clone(), false);
            let (oid, zero, pack) = pack(format);
            let create = prefix(format, &[(zero, oid, NAME)], atomic);
            let delete = prefix(format, &[(oid, zero, NAME)], atomic);
            let before = decision_counts(&node);
            for round in 0..3 {
                let (returned, result, rows) = push(node, &create, &pack, false);
                assert_eq!(rows, accepted(), "create, round {round}");
                result.unwrap().unwrap();
                assert_eq!(value(&returned), Some(oid), "create, round {round}");
                if round == 2 {
                    node = returned;
                    break;
                }
                // Survives a restart: nothing about it is kept in memory.
                returned.shutdown().unwrap();
                let (returned, result, rows) =
                    push(start(config.clone(), true), &delete, &[], false);
                assert_eq!(rows, accepted(), "delete, round {round}");
                result.unwrap().unwrap();
                assert_eq!(value(&returned), None, "delete, round {round}");
                node = returned;
            }
            let after = decision_counts(&node);
            assert_eq!(after, (before.0 + 5, before.1 + 5));

            // A repeat of the last push, for example after a lost response:
            // its change is in place, so it is answered without a decision.
            let (node, result, rows) = push(node, &create, &pack, false);
            result.unwrap().unwrap();
            assert_eq!(rows, accepted());
            assert_eq!(decision_counts(&node), after);
            assert_eq!(value(&node), Some(oid));
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn a_repeated_push_that_loses_a_race_is_refused_and_not_acknowledged() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format, true);
        let node = start(config.clone(), false);
        let (oid, zero, pack) = pack(format);
        let (other, _, other_pack) = pack_of(format, b'y');
        let create = prefix(format, &[(zero, oid, NAME)], false);
        let (node, result, _) = push(node, &create, &pack, false);
        result.unwrap().unwrap();
        let delete = prefix(format, &[(oid, zero, NAME)], false);
        let (node, result, _) = push(node, &delete, &[], false);
        result.unwrap().unwrap();

        // This session is shown that the ref is absent. Before it sends its
        // commands, somebody else creates the ref with another value.
        let (address, path, worker) = launch(node);
        let mut socket = connect(address, &path);
        assert!(!records(&mut socket)[0].starts_with(b"ERR "));
        let winner = prefix(format, &[(zero, other, NAME)], false);
        let (second, result, rows) = push(start(config, true), &winner, &other_pack, false);
        result.unwrap().unwrap();
        assert_eq!(rows, accepted());
        second.shutdown().unwrap();

        socket.write_all(&create).unwrap();
        socket.write_all(&pack).unwrap();
        assert_eq!(
            records(&mut socket),
            [
                b"unpack ok\n".to_vec(),
                format!("ng {NAME} stale info\n").into_bytes()
            ]
        );
        socket.shutdown(Shutdown::Write).unwrap();
        let (node, result) = worker.join().unwrap();
        result.unwrap().unwrap();
        assert_eq!(value(&node), Some(other));
        node.shutdown().unwrap();
    }
}
