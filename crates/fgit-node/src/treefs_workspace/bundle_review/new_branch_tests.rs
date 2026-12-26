//! A candidate for a branch that does not exist yet has two branch names: the
//! one that holds its base, and the one that its bundle asks for.
use super::*;

fn named(text: &str) -> RefName {
    RefName::try_new(text.as_bytes()).unwrap()
}

fn envelope_for(
    format: GitHashAlgorithm,
    reference: &str,
    base: GitOid,
    candidate: GitOid,
    entries: &[Entry],
) -> Vec<u8> {
    let mut bytes = format!(
        "# v3 git bundle\n@object-format={}\n-{base} parent\n{candidate} {reference}\n\n",
        format.as_str()
    )
    .into_bytes();
    bytes.extend(pack(format, entries));
    bytes
}

#[derive(Clone, Copy)]
struct Request<'a> {
    node: &'a OneNode,
    source: &'a str,
    destination: &'a str,
    base: GitOid,
    candidate: GitOid,
    bytes: &'a [u8],
    hidden: Option<&'a str>,
}

impl Request<'_> {
    fn run<A: fgit_crypto::GitHashAlgorithm>(&self) -> Result<Vec<Vec<u8>>, String> {
        use fgit_treefs::{SparseLimits, TreeCapability, TreePath, WorkspaceId};

        let mut capability = TreeCapability::new(
            WorkspaceId::from_bytes([0x94; 16]),
            self.node.repository_id(),
            vec![TreePath::parse_default(b"file").unwrap()],
            Vec::new(),
        );
        let mut visibility = RefVisibility::new();
        if let Some(name) = self.hidden {
            visibility
                .push_rule(name.as_bytes(), &fgit_wire::WireLimits::default())
                .unwrap();
        }
        let done =
            self.node
                .runtime()
                .block_on(self.node.sparse_new_branch_candidate_manifest_in::<A>(
                    &self.node.request_context(),
                    &named(self.source),
                    &named(self.destination),
                    self.base,
                    self.candidate,
                    self.bytes,
                    &visibility,
                    None,
                    &mut capability,
                    0,
                    SparseLimits {
                        max_entries: 8,
                        max_entry_bytes: 4096,
                        max_payload_bytes: 8192,
                    },
                ));
        match done {
            Ok((_, manifest, digest)) => {
                assert_eq!(digest, sha256_digest(self.bytes));
                Ok(manifest
                    .entries()
                    .iter()
                    .map(|entry| entry.kind().body().unwrap().to_vec())
                    .collect())
            }
            Err(error) => Err(format!("{error:?}")),
        }
    }

    fn answer(&self, format: GitHashAlgorithm) -> Result<Vec<Vec<u8>>, String> {
        match format {
            GitHashAlgorithm::Sha1 => self.run::<fgit_crypto::Sha1>(),
            GitHashAlgorithm::Sha256 => self.run::<fgit_crypto::Sha256>(),
        }
    }
}

#[test]
fn a_candidate_for_a_new_branch_keeps_its_base_branch_and_its_own_name_apart() {
    const MAIN: &str = "refs/heads/main";
    const TOPIC: &str = "refs/heads/topic";
    const NEW: &str = "refs/heads/agent/new";
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, f) = fixture(format);
        let (id, _, entries) = candidate(format, &f, &[f.target], b"on a new branch\n");
        let for_new = envelope_for(format, NEW, f.target, id, &entries);
        let good = Request {
            node: &node,
            source: MAIN,
            destination: NEW,
            base: f.target,
            candidate: id,
            bytes: &for_new,
            hidden: None,
        };
        assert_eq!(good.answer(format), Ok(vec![b"on a new branch\n".to_vec()]));

        // The branch exists already, even if it already holds the right base.
        let for_topic = envelope_for(format, TOPIC, f.target, id, &entries);
        let for_main = envelope_for(format, MAIN, f.target, id, &entries);
        for (destination, bytes) in [(TOPIC, &for_topic), (MAIN, &for_main)] {
            let occupied = Request {
                destination,
                bytes,
                ..good
            };
            assert_eq!(occupied.answer(format).unwrap_err(), "DestinationExists");
        }

        // The bundle asks for another branch than the caller.
        for bytes in [&for_main, &for_topic] {
            let error = Request { bytes, ..good }.answer(format).unwrap_err();
            assert!(error.starts_with("Envelope("), "{error}");
        }

        // The base is not the tip of its branch any more, or never was one.
        let (old, _, old_entries) = candidate(format, &f, &[f.base], b"on an old base\n");
        let for_old = envelope_for(format, NEW, f.base, old, &old_entries);
        let moved = Request {
            base: f.base,
            candidate: old,
            bytes: &for_old,
            ..good
        };
        assert_eq!(moved.answer(format).unwrap_err(), "ParentMoved");

        // A hidden name answers like a missing one, whether it exists or not and
        // whichever of the two it is.
        for (hidden, destination, bytes) in [
            (NEW, NEW, &for_new),
            (TOPIC, TOPIC, &for_topic),
            (MAIN, NEW, &for_new),
        ] {
            let hidden = Request {
                hidden: Some(hidden),
                destination,
                bytes,
                ..good
            };
            assert_eq!(hidden.answer(format).unwrap_err(), "RefUnavailable");
        }
        let missing = Request {
            source: "refs/heads/missing",
            ..good
        };
        assert_eq!(missing.answer(format).unwrap_err(), "RefUnavailable");

        // An update still has to name the branch that it updates.
        let error = inspection(&node, &f, id, &for_new).unwrap_err();
        assert!(matches!(error, BundleInspectionRefusal::Envelope(_)));
        inspection(&node, &f, id, &for_main).unwrap();
        assert!(node.read_git_object(id).is_err(), "nothing was stored");
        node.shutdown().unwrap();
    }
}
