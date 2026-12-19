#![forbid(unsafe_code)]

//! FG-052 commit-graph V1 materialization tests.
//!
//! Each fixture uses a real strict Git commit body and is named by the native
//! SHA-1 or SHA-256 identity of that exact body. The emitted bytes are decoded at
//! the standard chunk boundary; these tests do not claim a pinned-Git
//! differential run.

use fgit_crypto::{GitObjectKind, git_object_id, sha1_digest};
use fgit_pack::{
    CommitGraphInput, CommitGraphLimits, CommitGraphRefusal, CommitGraphSource, CommitGraphV1,
    ObjectFormat, ObjectId, PackError,
};
use fgit_types::{
    CodecVersion, DigestAlgorithmId, DigestBytes, GitOidSha1, RepositoryCommitId, RepositoryId,
};
use std::collections::BTreeMap;

const SHA1_BYTES: usize = 20;
const HEADER_BYTES: usize = 8;
const TOC_ENTRY_BYTES: usize = 12;

const fn repository_id() -> RepositoryId {
    RepositoryId::from_bytes([0x53; 16])
}

fn rcr_id() -> RepositoryCommitId {
    RepositoryCommitId::from_digest(
        DigestAlgorithmId::try_new(0x8053).expect("fixture algorithm code point is nonzero"),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&[0x53; 32]).expect("fixture digest is long enough"),
    )
}

fn oid(byte: u8) -> ObjectId {
    ObjectId::from(GitOidSha1::from_bytes([byte; SHA1_BYTES]))
}

fn source(commit: ObjectId) -> CommitGraphSource {
    CommitGraphSource::new(repository_id(), rcr_id(), commit)
        .expect("fixture source commit is a nonzero native identity")
}

fn commit(tree: ObjectId, parents: &[ObjectId], time: u64) -> CommitGraphInput {
    let mut body = format!("tree {tree}\n").into_bytes();
    for parent in parents {
        body.extend_from_slice(format!("parent {parent}\n").as_bytes());
    }
    body.extend_from_slice(
        format!(
            "author Example <example@invalid> {time} +0000\ncommitter Example <example@invalid> {time} +0000\n\nfixture\n"
        )
        .as_bytes(),
    );
    let native = git_object_id(ObjectFormat::Sha1, GitObjectKind::Commit, &body);
    CommitGraphInput::new(native, body).expect("a native fixture commit has a nonzero ID")
}

/// Builds the same commit body as [`commit`] but takes its native identity in
/// the given object format, so a cross-format input can be constructed without
/// changing what the commit says.
fn commit_in_format(
    format: ObjectFormat,
    tree: ObjectId,
    parents: &[ObjectId],
    time: u64,
) -> CommitGraphInput {
    let mut body = format!("tree {tree}\n").into_bytes();
    for parent in parents {
        body.extend_from_slice(format!("parent {parent}\n").as_bytes());
    }
    body.extend_from_slice(
        format!(
            "author Example <example@invalid> {time} +0000\ncommitter Example <example@invalid> {time} +0000\n\nfixture\n"
        )
        .as_bytes(),
    );
    let native = git_object_id(format, GitObjectKind::Commit, &body);
    CommitGraphInput::new(native, body).expect("a native fixture commit has a nonzero ID")
}

fn read_u32(input: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(
        input[offset..offset + 4]
            .try_into()
            .expect("fixture graph contains a complete u32"),
    )
}

fn chunk_offsets(input: &[u8], format: ObjectFormat) -> BTreeMap<[u8; 4], usize> {
    assert_eq!(&input[..4], b"CGPH");
    assert_eq!(input[4], 1);
    assert_eq!(
        input[5],
        match format {
            ObjectFormat::Sha1 => 1,
            ObjectFormat::Sha256 => 2,
        }
    );
    assert_eq!(input[7], 0, "fixtures use no base graph chain");
    let chunks = usize::from(input[6]);
    let mut offsets = BTreeMap::new();
    for index in 0..=chunks {
        let start = HEADER_BYTES + index * TOC_ENTRY_BYTES;
        let id: [u8; 4] = input[start..start + 4]
            .try_into()
            .expect("chunk table entry has a four-byte name");
        let offset = usize::try_from(u64::from_be_bytes(
            input[start + 4..start + TOC_ENTRY_BYTES]
                .try_into()
                .expect("chunk table entry has a u64 offset"),
        ))
        .expect("fixture graph offset fits usize");
        if id == [0; 4] {
            assert_eq!(index, chunks, "only the final TOC entry terminates");
            assert_eq!(offset, input.len() - format.digest_len());
        } else {
            offsets.insert(id, offset);
        }
    }
    offsets
}

fn oid_position(oid_lookup: &[u8], id: ObjectId) -> usize {
    oid_lookup
        .chunks_exact(id.algorithm().digest_len())
        .position(|candidate| candidate == id.as_bytes())
        .expect("fixture commit identity occurs in its OID lookup chunk")
}

#[test]
fn commit_graph_v1_encodes_closed_native_commit_history_and_extra_edges() {
    let tree = oid(0x11);
    let root = commit(tree, &[], 10);
    let first = commit(tree, &[*root.commit_oid()], 20);
    let side = commit(tree, &[*root.commit_oid()], 25);
    let tip = commit(tree, &[*first.commit_oid()], 30);
    let octopus = commit(
        tree,
        &[*first.commit_oid(), *side.commit_oid(), *tip.commit_oid()],
        40,
    );
    let inputs = vec![
        octopus.clone(),
        side.clone(),
        root.clone(),
        tip.clone(),
        first.clone(),
    ];
    let mut live = || true;
    let graph = CommitGraphV1::write(
        source(*octopus.commit_oid()),
        &inputs,
        &CommitGraphLimits::default(),
        &mut live,
    )
    .expect("all named parents are present and every body has its native identity");

    let receipt = graph.receipt();
    assert_eq!(receipt.commit_count(), 5);
    assert_eq!(receipt.edge_count(), 2, "only the octopus tail uses EDGE");
    assert_eq!(receipt.output_bytes(), graph.bytes().len());
    assert_eq!(
        receipt.checksum().as_bytes(),
        sha1_digest(&graph.bytes()[..graph.bytes().len() - SHA1_BYTES])
    );

    let chunks = chunk_offsets(graph.bytes(), ObjectFormat::Sha1);
    let fanout = chunks[b"OIDF"];
    let oidl = chunks[b"OIDL"];
    let cdat = chunks[b"CDAT"];
    let edge = chunks[b"EDGE"];
    assert_eq!(read_u32(graph.bytes(), fanout + 255 * 4), 5);
    let oid_lookup = &graph.bytes()[oidl..cdat];
    assert!(
        oid_lookup
            .as_chunks::<SHA1_BYTES>()
            .0
            .iter()
            .collect::<Vec<_>>()
            .windows(2)
            .all(|pair| pair[0] < pair[1]),
        "OIDL is the standard ascending native-OID order"
    );

    let root_position = oid_position(oid_lookup, *root.commit_oid());
    let first_position = oid_position(oid_lookup, *first.commit_oid());
    let side_position = oid_position(oid_lookup, *side.commit_oid());
    let tip_position = oid_position(oid_lookup, *tip.commit_oid());
    let octopus_position = oid_position(oid_lookup, *octopus.commit_oid());
    let record_width = SHA1_BYTES + 16;
    let record = cdat + octopus_position * record_width;
    assert_eq!(&graph.bytes()[record..record + SHA1_BYTES], tree.as_bytes());
    assert_eq!(
        read_u32(graph.bytes(), record + SHA1_BYTES),
        u32::try_from(first_position).expect("fixture position fits u32")
    );
    assert_eq!(
        read_u32(graph.bytes(), record + SHA1_BYTES + 4),
        0x8000_0000,
        "second-parent field points at the start of EDGE"
    );
    assert_eq!(
        read_u32(graph.bytes(), record + SHA1_BYTES + 8) >> 2,
        4,
        "generation is one more than the maximum parent generation"
    );
    assert_eq!(read_u32(graph.bytes(), record + SHA1_BYTES + 12), 40);
    assert_eq!(
        read_u32(graph.bytes(), edge),
        u32::try_from(side_position).expect("fixture position fits u32")
    );
    assert_eq!(
        read_u32(graph.bytes(), edge + 4),
        0x8000_0000 | u32::try_from(tip_position).expect("fixture position fits u32")
    );
    assert_ne!(root_position, octopus_position, "history is non-vacuous");
    let exact_parents = BTreeMap::from([
        (*root.commit_oid(), Vec::new()),
        (*first.commit_oid(), vec![*root.commit_oid()]),
        (*side.commit_oid(), vec![*root.commit_oid()]),
        (*tip.commit_oid(), vec![*first.commit_oid()]),
        (
            *octopus.commit_oid(),
            vec![*first.commit_oid(), *side.commit_oid(), *tip.commit_oid()],
        ),
    ]);
    for (commit, exact) in &exact_parents {
        let mut query_live = || true;
        assert_eq!(
            graph
                .parents(commit, &mut query_live)
                .expect("receipt-bound graph accepts its emitted chunks"),
            Some(exact.clone()),
            "accelerated parent walk equals the strict source-commit parent order"
        );
    }
    let mut absent_live = || true;
    assert_eq!(
        graph
            .parents(&oid(0xee), &mut absent_live)
            .expect("an absent graph identity is an ordinary non-answer"),
        None
    );
    let mut cancelled = || false;
    assert_eq!(
        graph.parents(octopus.commit_oid(), &mut cancelled),
        Err(CommitGraphRefusal::Pack(PackError::DeadlineExceeded)),
        "query cancellation refuses before a parent result is exposed"
    );
}

#[test]
fn commit_graph_resolves_raw_hex_without_changing_commit_identity() {
    for &format in ObjectFormat::ALL {
        let width = format.digest_len();
        let tree = ObjectId::from_hex(format, &"ab".repeat(width)).unwrap();
        let left = commit_in_format(format, tree, &[], 1);
        let right = commit_in_format(format, tree, &[], 2);
        let parents = [*right.commit_oid(), *left.commit_oid()];
        let lower = commit_in_format(format, tree, &parents, 3);
        let mut raw = lower.body().to_vec();
        for line in raw.split_mut(|byte| *byte == b'\n') {
            if line.starts_with(b"tree ") {
                for byte in line[5..].iter_mut().step_by(2) {
                    byte.make_ascii_uppercase();
                }
            } else if line.starts_with(b"parent ") {
                line[7..].make_ascii_uppercase();
            }
        }
        let tip = git_object_id(format, GitObjectKind::Commit, &raw);
        assert_ne!(&tip, lower.commit_oid());
        assert!(ObjectId::from_hex(format, &tree.to_string().to_ascii_uppercase()).is_err());
        let inputs = [left, CommitGraphInput::new(tip, raw).unwrap(), right, lower];
        let graph = CommitGraphV1::write(
            source(tip),
            &inputs,
            &CommitGraphLimits::default(),
            &mut || true,
        )
        .unwrap();
        let chunks = chunk_offsets(graph.bytes(), format);
        let cdat = chunks[b"CDAT"];
        let oids = &graph.bytes()[chunks[b"OIDL"]..cdat];
        for id in [tip, *inputs[3].commit_oid()] {
            assert_eq!(
                graph.parents(&id, &mut || true).unwrap(),
                Some(parents.to_vec())
            );
            let offset = cdat + oid_position(oids, id) * (width + 16);
            assert_eq!(&graph.bytes()[offset..offset + width], tree.as_bytes());
        }
    }
}

#[test]
fn commit_graph_refuses_edges_hidden_after_the_committer() {
    for &format in ObjectFormat::ALL {
        let tree = ObjectId::from_hex(format, &"ab".repeat(format.digest_len())).unwrap();
        let parent = commit_in_format(format, tree, &[], 1);
        for (field, edge) in [("tree", tree), ("parent", *parent.commit_oid())] {
            let body = format!(
                "tree {tree}\nauthor A <a@example.org> 2 +0000\ncommitter A <a@example.org> 2 +0000\n{field} {edge}\n\nfixture\n"
            ).into_bytes();
            let tip = git_object_id(format, GitObjectKind::Commit, &body);
            let inputs = [parent.clone(), CommitGraphInput::new(tip, body).unwrap()];
            assert_eq!(
                CommitGraphV1::write(
                    source(tip),
                    &inputs,
                    &CommitGraphLimits::default(),
                    &mut || true
                ),
                Err(CommitGraphRefusal::MalformedReference { commit: tip, field }),
            );
        }
    }
}

#[test]
fn commit_graph_order_is_deterministic_and_receipt_is_source_bound() {
    let tree = oid(0x22);
    let root = commit(tree, &[], 10);
    let tip = commit(tree, &[*root.commit_oid()], 20);
    let inputs = [root.clone(), tip.clone()];
    let reversed = [tip.clone(), root];
    let mut first_live = || true;
    let first = CommitGraphV1::write(
        source(*tip.commit_oid()),
        &inputs,
        &CommitGraphLimits::default(),
        &mut first_live,
    )
    .expect("closed graph materializes");
    let mut second_live = || true;
    let second = CommitGraphV1::write(
        source(*tip.commit_oid()),
        &reversed,
        &CommitGraphLimits::default(),
        &mut second_live,
    )
    .expect("input order cannot affect derived bytes");
    assert_eq!(first.bytes(), second.bytes());
    assert_eq!(first.receipt(), second.receipt());
    assert_eq!(
        first.receipt().source().source_commit_oid(),
        tip.commit_oid()
    );
}

#[test]
fn commit_graph_refuses_body_identity_tampering_and_open_parent_closure() {
    let tree = oid(0x33);
    let root = commit(tree, &[], 10);
    let mut changed_body = root.body().to_vec();
    changed_body.push(b'!');
    let tampered = CommitGraphInput::new(*root.commit_oid(), changed_body)
        .expect("the claimed identity itself remains nonzero");
    let mut live = || true;
    assert!(matches!(
        CommitGraphV1::write(
            source(*root.commit_oid()),
            &[tampered],
            &CommitGraphLimits::default(),
            &mut live,
        ),
        Err(CommitGraphRefusal::CommitIdentityMismatch { .. })
    ));

    let absent_parent = oid(0x44);
    let orphan = commit(tree, &[absent_parent], 20);
    let mut second_live = || true;
    assert!(matches!(
        CommitGraphV1::write(
            source(*orphan.commit_oid()),
            &[orphan],
            &CommitGraphLimits::default(),
            &mut second_live,
        ),
        Err(CommitGraphRefusal::ParentOutsideInput { .. })
    ));
}

#[test]
fn commit_graph_enforces_output_bound_before_emitting_bytes() {
    let tree = oid(0x55);
    let root = commit(tree, &[], 10);
    let mut live = || true;
    let complete = CommitGraphV1::write(
        source(*root.commit_oid()),
        std::slice::from_ref(&root),
        &CommitGraphLimits::default(),
        &mut live,
    )
    .expect("one strict root commit materializes");
    let limits = CommitGraphLimits {
        max_output_bytes: complete.bytes().len() - 1,
        ..CommitGraphLimits::default()
    };
    let mut bounded_live = || true;
    assert!(matches!(
        CommitGraphV1::write(
            source(*root.commit_oid()),
            &[root],
            &limits,
            &mut bounded_live
        ),
        Err(CommitGraphRefusal::OutputBytesExceeded { .. })
    ));
}

/// FG-058 / decision D3: a commit whose identity lives in a different hash
/// domain than the source repository is refused, and the refusal names *which*
/// subject was rejected.
///
/// `CommitGraphRefusal::ObjectFormatMismatch` carries a `subject`, and this
/// crate raises it from more than one place, so asserting the bare variant
/// would not establish that the commit loop is what refused. The `subject`
/// pin is what separates this site from the others.
///
/// The permitted twin runs the identical body through the matching format: a
/// refusal test alone would pass just as well against code that refused every
/// commit, and could not tell "rejects a foreign hash domain" from "rejects
/// everything".
#[test]
fn a_commit_in_another_hash_domain_is_refused_naming_the_subject() {
    let tree = oid(0x66);

    // Permitted twin: same body, matching format, passes the format guard.
    let native = commit_in_format(ObjectFormat::Sha1, tree, &[], 20);
    let mut live = || true;
    assert!(
        CommitGraphV1::write(
            source(*native.commit_oid()),
            std::slice::from_ref(&native),
            &CommitGraphLimits::default(),
            &mut live,
        )
        .is_ok(),
        "the same commit body in the source's own format must be accepted"
    );

    // The refusal: identical body, identity minted in the other domain.
    let foreign = commit_in_format(ObjectFormat::Sha256, tree, &[], 20);
    let mut foreign_live = || true;
    let refusal = CommitGraphV1::write(
        source(oid(0x01)),
        std::slice::from_ref(&foreign),
        &CommitGraphLimits::default(),
        &mut foreign_live,
    )
    .expect_err("a commit in another hash domain cannot enter this graph");

    assert!(
        matches!(
            &refusal,
            CommitGraphRefusal::ObjectFormatMismatch {
                subject,
                expected,
                observed,
            } if *subject == "commit"
                && *expected == ObjectFormat::Sha1
                && *observed == ObjectFormat::Sha256
        ),
        "the refusal must name the commit subject and both formats, got {refusal:?}"
    );
}
