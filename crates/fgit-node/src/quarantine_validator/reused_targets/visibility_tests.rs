//! Source-scope tests use real native hashes, packs and file-backed fabric.
//! Unit tests explicitly choose synthetic visible roots; the integration test
//! derives the disconnected-history case from actual import and ref deletion.
use super::*;
use crate::{ClosureSelectionSource, LoopbackReceiveSession, NodeConfig};
use fgit_authority::IdempotencyKey;
use fgit_crypto::{IdentityDomain, git_object_id};
use fgit_pack::{NativeChecksumVerifier, read_verified_pack};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, DigestBytes, HeadGeneration, PrincipalId, RefName,
    RepositoryCommitId, RepositoryId, TenantId,
};
use fgit_wire::receive::ReceiveCommand;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-input-visibility-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes([0xd1; 16]),
            RepositoryId::from_bytes([0xd2; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[derive(Clone)]
struct Raw {
    id: GitOid,
    kind: ObjectType,
    body: Vec<u8>,
}
fn raw(format: GitHashAlgorithm, kind: ObjectType, body: Vec<u8>) -> Raw {
    Raw {
        id: git_object_id(format, kind, &body),
        kind,
        body,
    }
}
fn tree(format: GitHashAlgorithm, entries: &[(&str, GitOid)]) -> Raw {
    let mut body = Vec::new();
    for (name, id) in entries {
        body.extend(format!("100644 {name}\0").as_bytes());
        body.extend(id.as_bytes());
    }
    raw(format, ObjectType::Tree, body)
}
fn commit(format: GitHashAlgorithm, tree: GitOid, parents: &[GitOid], label: &str) -> Raw {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        writeln!(body, "parent {parent}").expect("writing to a String cannot fail");
    }
    writeln!(
        body,
        "author T <t@example.invalid> 1 +0000\ncommitter T <t@example.invalid> 1 +0000\n\n{label}"
    )
    .expect("writing to a String cannot fail");
    raw(format, ObjectType::Commit, body.into_bytes())
}
fn stored(body: &[u8]) -> Vec<u8> {
    let n = u16::try_from(body.len()).unwrap();
    let mut out = vec![0x78, 0x01, 0x01];
    out.extend(n.to_le_bytes());
    out.extend((!n).to_le_bytes());
    out.extend(body);
    let (a, b) = body.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65521;
        (a, (a + b) % 65521)
    });
    out.extend(((b << 16) | a).to_be_bytes());
    out
}
fn header(kind: u8, mut size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut byte = (kind << 4) | (size & 15) as u8;
    size >>= 4;
    while size != 0 {
        out.push(byte | 128);
        byte = (size & 127) as u8;
        size >>= 7;
    }
    out.push(byte);
    out
}
fn full(object: &Raw) -> Vec<u8> {
    let kind = match object.kind {
        ObjectType::Commit => 1,
        ObjectType::Tree => 2,
        ObjectType::Blob => 3,
        ObjectType::Tag => 4,
    };
    [header(kind, object.body.len()), stored(&object.body)].concat()
}
fn ref_copy(base: &Raw, suffix: &[u8]) -> Vec<u8> {
    assert!(base.body.len() < 100 && !base.body.is_empty() && suffix.len() < 20);
    let mut program = vec![
        base.body.len() as u8,
        (base.body.len() + suffix.len()) as u8,
        0x90,
        base.body.len() as u8,
    ];
    if !suffix.is_empty() {
        program.push(suffix.len() as u8);
        program.extend(suffix);
    }
    [
        header(7, program.len()),
        base.id.as_bytes().to_vec(),
        stored(&program),
    ]
    .concat()
}
fn packed(format: GitHashAlgorithm, entries: &[Vec<u8>]) -> (QuarantinedPack, QuarantineReceipt) {
    let mut bytes = b"PACK\0\0\0\x02".to_vec();
    bytes.extend((entries.len() as u32).to_be_bytes());
    for entry in entries {
        bytes.extend(entry);
    }
    let checksum = match format {
        GitHashAlgorithm::Sha1 => fgit_crypto::sha1_digest(&bytes).to_vec(),
        GitHashAlgorithm::Sha256 => fgit_crypto::sha256_digest(&bytes).to_vec(),
    };
    bytes.extend(checksum);
    let pack = read_verified_pack(
        &bytes,
        format,
        &PackLimits::default(),
        &mut || true,
        &NativeChecksumVerifier,
    )
    .unwrap();
    (
        pack,
        QuarantineReceipt {
            object_format: format,
            object_count: entries.len() as u32,
            pack_bytes: bytes.len(),
            delete_only: false,
        },
    )
}
fn zero(format: GitHashAlgorithm) -> GitOid {
    GitOid::from_hex(format, &"0".repeat(format.digest_len() * 2)).unwrap()
}
fn request(format: GitHashAlgorithm, old: GitOid, new: GitOid, name: &str) -> ReceiveRequest {
    assert_eq!(old.algorithm(), format);
    ReceiveRequest {
        commands: vec![ReceiveCommand {
            old,
            new,
            ref_name: name.as_bytes().to_vec(),
        }],
        capabilities: Vec::new(),
        push_options: Vec::new(),
        certificate: None,
    }
}
fn fixture_validator<'a>(
    node: &'a OneNode,
    originals: &[Raw],
    roots: &[GitOid],
    limits: PackLimits,
) -> ProductionQuarantineValidator<'a> {
    let closure = PermittedObjectClosure::new(originals.iter().map(|o| o.id).collect());
    let selected_closure = AuthoritySelectedClosure {
        root: permitted_object_closure_root(&closure).unwrap(),
        closure,
        source: ClosureSelectionSource::RepositoryCommit(RepositoryCommitId::from_digest(
            IdentityDomain::RepositoryCommitRecord.algorithm().id(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0x61; 32]).unwrap(),
        )),
    };
    ProductionQuarantineValidator {
        node,
        selected_closure,
        visible_roots: roots.iter().copied().collect(),
        pack_limits: limits,
        parse_limits: ParseLimits {
            tree_reference_bytes: node.object_format.digest_len(),
            ..ParseLimits::default()
        },
        authority: None,
        reuse_admitted_blobs: false,
        staging: None,
        resident: super::super::ResidentBudgets::DEFAULT,
        recent_resolver_results: false,
        blob_ceiling: None,
        oversized: std::sync::OnceLock::new(),
    }
}
fn put(node: &OneNode, objects: &[Raw]) {
    for object in objects {
        assert_eq!(
            node.put_git_object(object.kind, object.body.clone())
                .unwrap()
                .identity(),
            object.id
        );
    }
}
fn check(
    v: &ProductionQuarantineValidator<'_>,
    entries: &[Vec<u8>],
    target: GitOid,
) -> Result<ValidatedClosure, RefusalCode> {
    let format = v.node.object_format;
    let (pack, receipt) = packed(format, entries);
    v.validate(
        &request(format, zero(format), target, "refs/tags/result"),
        Some(&pack),
        &receipt,
        &mut || true,
    )
}

#[test]
fn uploaded_wrappers_cannot_publish_hidden_only_graph_inputs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = OneNode::init(scratch.config(format)).unwrap().0;
        let empty = tree(format, &[]);
        let public = commit(format, empty.id, &[], "public");
        let secret = raw(format, ObjectType::Blob, b"not visible\r\n".to_vec());
        let private_tree = tree(format, &[("secret", secret.id)]);
        let private = commit(format, private_tree.id, &[], "private");
        let originals = [
            empty,
            public.clone(),
            secret.clone(),
            private_tree.clone(),
            private.clone(),
        ];
        put(&node, &originals);
        let v = fixture_validator(&node, &originals, &[public.id], PackLimits::default());
        let wrapper_tree = tree(format, &[("copied", secret.id)]);
        let wrapper = commit(format, wrapper_tree.id, &[public.id], "wrapper");
        let parent_wrapper = commit(format, private_tree.id, &[private.id], "hidden parent");
        for (entries, id) in [
            (vec![full(&wrapper_tree), full(&wrapper)], wrapper.id),
            (vec![full(&parent_wrapper)], parent_wrapper.id),
        ] {
            assert_eq!(
                check(&v, &entries, id),
                Err(RefusalCode::ObjectClosureIncomplete)
            );
            assert!(node.read_git_object(id).is_err());
        }
        assert!(node.read_git_object(wrapper_tree.id).is_err());
        let shared = fixture_validator(
            &node,
            &originals,
            &[public.id, private.id],
            PackLimits::default(),
        );
        assert!(check(&shared, &[full(&wrapper_tree), full(&wrapper)], wrapper.id).is_ok());
        node.shutdown().unwrap();
    }
}

#[test]
fn copying_a_hidden_delta_base_including_its_exact_oid_does_not_prove_upload_ownership() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = OneNode::init(scratch.config(format)).unwrap().0;
        let public = raw(format, ObjectType::Blob, b"public".to_vec());
        let secret = raw(format, ObjectType::Blob, b"hidden base".to_vec());
        let originals = [public.clone(), secret.clone()];
        put(&node, &originals);
        let v = fixture_validator(&node, &originals, &[public.id], PackLimits::default());
        for suffix in [b"!".as_slice(), b"".as_slice()] {
            let target = raw(
                format,
                ObjectType::Blob,
                [secret.body.as_slice(), suffix].concat(),
            );
            let (pack, _) = packed(format, &[ref_copy(&secret, suffix)]);
            let bases = v.external_bases(&pack, &mut || true).unwrap();
            let (_, ids, _) = v
                .verified_pack_objects(&pack, &bases, &mut || true)
                .unwrap();
            assert!(
                !independent_uploads(&pack, &ids, &mut || true)
                    .unwrap()
                    .contains(&secret.id)
            );
            assert_eq!(
                check(&v, &[ref_copy(&secret, suffix)], target.id),
                Err(RefusalCode::ObjectClosureIncomplete)
            );
            if target.id != secret.id {
                assert!(node.read_git_object(target.id).is_err());
            }
            let allowed = fixture_validator(&node, &originals, &[secret.id], PackLimits::default());
            assert!(check(&allowed, &[ref_copy(&secret, suffix)], target.id).is_ok());
        }
        node.shutdown().unwrap();
    }
}

#[test]
fn complete_uploaded_bodies_and_forward_deltas_remain_valid_without_visible_originals() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = OneNode::init(scratch.config(format)).unwrap().0;
        let base = raw(format, ObjectType::Blob, b"known uploaded bytes".to_vec());
        put(&node, std::slice::from_ref(&base));
        let v = fixture_validator(
            &node,
            std::slice::from_ref(&base),
            &[],
            PackLimits::default(),
        );
        let result = raw(
            format,
            ObjectType::Blob,
            [base.body.as_slice(), b"!"].concat(),
        );
        for entries in [
            vec![full(&result)],
            vec![full(&base), ref_copy(&base, b"!")],
            vec![ref_copy(&base, b"!"), full(&base)],
        ] {
            assert!(
                check(&v, &entries, result.id)
                    .unwrap()
                    .objects
                    .contains(&result.id)
            );
        }
        node.shutdown().unwrap();
    }
}

#[test]
fn one_visibility_walk_and_kind_cache_keep_the_original_byte_limit_inclusive() {
    let format = GitHashAlgorithm::Sha256;
    let scratch = Scratch::new();
    let node = OneNode::init(scratch.config(format)).unwrap().0;
    let base = raw(format, ObjectType::Blob, b"shared original".to_vec());
    put(&node, std::slice::from_ref(&base));
    let result = raw(
        format,
        ObjectType::Blob,
        [base.body.as_slice(), b"!"].concat(),
    );
    let new_tree = tree(format, &[("a", base.id), ("b", result.id), ("c", base.id)]);
    let entries = [ref_copy(&base, b"!"), full(&new_tree)];
    for (bytes, allowed) in [(base.body.len() - 1, false), (base.body.len(), true)] {
        let v = fixture_validator(
            &node,
            std::slice::from_ref(&base),
            &[base.id],
            PackLimits {
                max_cached_bytes: bytes,
                ..PackLimits::default()
            },
        );
        let answer = check(&v, &entries, new_tree.id);
        if allowed {
            assert_eq!(
                answer.unwrap().objects,
                BTreeSet::from([result.id, new_tree.id])
            );
        } else {
            assert_eq!(answer, Err(RefusalCode::ResourceBudgetExceeded));
            assert!(node.read_git_object(new_tree.id).is_err());
        }
    }
    node.shutdown().unwrap();
}

#[test]
fn irrelevant_visible_blob_contents_are_not_copied_to_prove_another_dependency() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new();
    let node = OneNode::init(scratch.config(format)).unwrap().0;
    let huge = raw(format, ObjectType::Blob, vec![b'x'; 8192]);
    let needed = raw(format, ObjectType::Blob, b"wanted".to_vec());
    let old_tree = tree(format, &[("a-needed", needed.id), ("z-large", huge.id)]);
    let tip = commit(format, old_tree.id, &[], "visible");
    let originals = [huge, needed.clone(), old_tree.clone(), tip.clone()];
    put(&node, &originals);
    let exact = old_tree.body.len() + tip.body.len() + needed.body.len();
    let v = fixture_validator(
        &node,
        &originals,
        &[tip.id],
        PackLimits {
            max_cached_bytes: exact,
            ..PackLimits::default()
        },
    );
    let upload = tree(format, &[("copy", needed.id)]);
    assert_eq!(
        check(&v, &[full(&upload)], upload.id).unwrap().objects,
        BTreeSet::from([upload.id])
    );
    node.shutdown().unwrap();
}

#[test]
fn incomplete_visibility_proof_and_cancellation_never_grant_cached_partial_inputs() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new();
    let node = OneNode::init(scratch.config(format)).unwrap().0;
    let public = raw(format, ObjectType::Blob, b"public".to_vec());
    let private = raw(format, ObjectType::Blob, b"private".to_vec());
    let originals = [public.clone(), private.clone()];
    put(&node, &originals);
    let v = fixture_validator(&node, &originals, &[public.id], PackLimits::default());
    let bases = ExternalBases {
        bases: BTreeMap::new(),
        read_bytes: 0,
    };
    let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
    let mut budget = 10;
    assert_eq!(
        frontier.authorize(
            &BTreeSet::from([public.id, private.id]),
            &mut budget,
            &mut || true
        ),
        Err(RefusalCode::ObjectClosureIncomplete)
    );
    assert_eq!(
        frontier.kind(public.id, &mut || true),
        Err(RefusalCode::ObjectClosureIncomplete)
    );
    frontier
        .authorize(&BTreeSet::from([public.id]), &mut budget, &mut || true)
        .unwrap();
    assert_eq!(
        frontier.kind(public.id, &mut || true).unwrap(),
        ObjectType::Blob
    );
    assert_eq!(
        frontier.authorize(&BTreeSet::from([public.id]), &mut budget, &mut || false),
        Err(RefusalCode::CancellationInProgress)
    );
    assert_eq!(
        frontier.kind(public.id, &mut || true),
        Err(RefusalCode::ObjectClosureIncomplete)
    );
    node.shutdown().unwrap();
}

fn loose(root: &Path, object: &Raw) {
    let hex = object.id.to_string();
    let path = root.join("objects").join(&hex[..2]).join(&hex[2..]);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let bytes = [
        format!("{} {}\0", object.kind.label(), object.body.len()).as_bytes(),
        object.body.as_slice(),
    ]
    .concat();
    std::fs::write(path, stored(&bytes)).unwrap();
}
fn principal() -> PrincipalId {
    PrincipalId::from_bytes([0xd3; 16])
}

#[test]
fn production_factory_cannot_republish_disconnected_history_through_an_uploaded_wrapper() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let root = scratch.0.join("source");
        std::fs::create_dir_all(root.join("refs/heads")).unwrap();
        std::fs::write(root.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        std::fs::write(root.join("config"), match format {
            GitHashAlgorithm::Sha1 => "[core]\nbare=true\nrepositoryformatversion=0\n",
            GitHashAlgorithm::Sha256 => "[core]\nbare=true\nrepositoryformatversion=1\n[extensions]\nobjectformat=sha256\n",
        }).unwrap();
        let empty = tree(format, &[]);
        let public = commit(format, empty.id, &[], "public");
        let secret = raw(format, ObjectType::Blob, b"detached content".to_vec());
        let private_tree = tree(format, &[("secret", secret.id)]);
        let private = commit(format, private_tree.id, &[], "private");
        for object in [&empty, &public, &secret, &private_tree, &private] {
            loose(&root, object);
        }
        std::fs::write(root.join("refs/heads/main"), format!("{}\n", public.id)).unwrap();
        std::fs::write(root.join("refs/heads/private"), format!("{}\n", private.id)).unwrap();
        let (mut node, _) = OneNode::init(scratch.config(format)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let cx = node.request_context();
        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &cx,
                &root,
                principal(),
                b"visibility-import",
            ))
            .unwrap();
        assert!(
            imported
                .commands
                .iter()
                .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
        );
        let before = node
            .runtime()
            .block_on(node.materialize_admission_in(&cx))
            .unwrap();
        let validator = node
            .production_quarantine_validator(
                &before,
                PackLimits::default(),
                ParseLimits {
                    tree_reference_bytes: format.digest_len(),
                    ..ParseLimits::default()
                },
            )
            .unwrap();
        let delete = request(format, private.id, zero(format), "refs/heads/private");
        let receipt = QuarantineReceipt {
            object_format: format,
            object_count: 0,
            pack_bytes: 0,
            delete_only: true,
        };
        let proof = validate_receive_at_basis(
            &delete,
            None,
            &receipt,
            before.basis(),
            &validator,
            &mut || true,
        )
        .unwrap();
        let session = LoopbackReceiveSession::authenticated(
            principal(),
            IdempotencyKey::new(b"detach-private".to_vec()).unwrap(),
        );
        let deleted = node
            .runtime()
            .block_on(node.admit_basis_bound_loopback_receive_durable_in(
                &cx,
                &session,
                &proof,
                fgit_admission::AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            deleted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        node.shutdown().unwrap();

        let mut node = OneNode::open_existing(scratch.config(format)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let cx = node.request_context();
        let before = node
            .runtime()
            .block_on(node.materialize_admission_in(&cx))
            .unwrap();
        assert!(
            before
                .selected_closure()
                .closure()
                .objects()
                .contains(&secret.id)
        );
        assert!(
            !before
                .snapshot()
                .refs
                .contains_key(&RefName::try_new(b"refs/heads/private").unwrap())
        );
        let v = node
            .production_quarantine_validator(
                &before,
                PackLimits::default(),
                ParseLimits {
                    tree_reference_bytes: format.digest_len(),
                    ..ParseLimits::default()
                },
            )
            .unwrap();
        let new_tree = tree(format, &[("stolen", secret.id)]);
        let candidate = commit(format, new_tree.id, &[public.id], "new visible wrapper");
        assert_eq!(
            check(&v, &[full(&new_tree), full(&candidate)], candidate.id),
            Err(RefusalCode::ObjectClosureIncomplete)
        );
        assert!(
            node.read_git_object(candidate.id).is_err()
                && node.read_git_object(new_tree.id).is_err()
        );
        assert_eq!(
            node.runtime()
                .block_on(node.materialize_admission_in(&cx))
                .unwrap()
                .basis(),
            before.basis()
        );
        // Supplying the actual bytes is a different, permitted input: the
        // caller no longer asks the repository to disclose detached content.
        let (pack, receipt) = packed(format, &[full(&secret), full(&new_tree), full(&candidate)]);
        let update = request(format, public.id, candidate.id, "refs/heads/main");
        let proof = validate_receive_at_basis(
            &update,
            Some(&pack),
            &receipt,
            before.basis(),
            &v,
            &mut || true,
        )
        .unwrap();
        let session = LoopbackReceiveSession::authenticated(
            principal(),
            IdempotencyKey::new(b"supplied-content".to_vec()).unwrap(),
        );
        let applied = node
            .runtime()
            .block_on(node.admit_basis_bound_loopback_receive_durable_in(
                &cx,
                &session,
                &proof,
                fgit_admission::AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            applied.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert_eq!(
            node.runtime()
                .block_on(node.materialize_admission_in(&cx))
                .unwrap()
                .snapshot()
                .refs[&RefName::try_new(b"refs/heads/main").unwrap()],
            candidate.id
        );
        node.shutdown().unwrap();
    }
}

/// A linear history in which commit `i` holds one file, `f`, reading
/// `<label> <i>`. Returns every object, then the commits and the file blobs,
/// oldest first.
fn linear_history(
    format: GitHashAlgorithm,
    label: &str,
    length: usize,
) -> (Vec<Raw>, Vec<Raw>, Vec<Raw>) {
    let (mut objects, mut commits, mut blobs) = (Vec::new(), Vec::<Raw>::new(), Vec::new());
    for i in 0..length {
        let blob = raw(
            format,
            ObjectType::Blob,
            format!("{label} {i}\n").into_bytes(),
        );
        let files = tree(format, &[("f", blob.id)]);
        let parents: Vec<GitOid> = commits.last().map(|c| c.id).into_iter().collect();
        let next = commit(format, files.id, &parents, &format!("{label} {i}"));
        objects.extend([blob.clone(), files, next.clone()]);
        blobs.push(blob);
        commits.push(next);
    }
    (objects, commits, blobs)
}

#[test]
fn a_fast_forward_proves_reuse_from_the_snapshot_it_extends_before_any_history() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = OneNode::init(scratch.config(format)).unwrap().0;
        let (mut originals, main, main_files) = linear_history(format, "main", 30);
        let (side_objects, side, _) = linear_history(format, "side", 30);
        originals.extend(side_objects);
        put(&node, &originals);
        let tip = main.last().unwrap().id;
        // A second visible root with its own deep history: whichever of the two
        // sorts first, the root that the push extends is expanded first.
        let v = fixture_validator(
            &node,
            &originals,
            &[tip, side.last().unwrap().id],
            PackLimits::default(),
        );
        let bases = ExternalBases {
            bases: BTreeMap::new(),
            read_bytes: 0,
        };
        // Extending main reuses its old tip and the unchanged file. The tip
        // names its tree and parent (2 edges) and the tree names the file (1),
        // so the proof needs exactly 3 edges however deep history is. Walking
        // parents first, as before, spent 2 edges per ancestor before reaching
        // that tree.
        let reused = BTreeSet::from([tip, main_files.last().unwrap().id]);
        for (budget, answer) in [(3, Ok(())), (2, Err(RefusalCode::ResourceBudgetExceeded))] {
            let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
            let mut left = budget;
            assert_eq!(frontier.authorize(&reused, &mut left, &mut || true), answer);
            if answer.is_ok() {
                assert_eq!(left, 0);
                assert_eq!(
                    frontier.kind(tip, &mut || true).unwrap(),
                    ObjectType::Commit
                );
            }
        }
        // History remains a proof path after the required snapshot: a file
        // only the first commit had (a revert), together with the old tip.
        let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
        let mut left = 1000;
        frontier
            .authorize(
                &BTreeSet::from([tip, main_files[0].id]),
                &mut left,
                &mut || true,
            )
            .unwrap();
        // With no required root the walk is the plain parents-first one: a
        // branch created at the first commit costs 2 edges for each of the 29
        // later commits and reads no tree.
        let one_root = fixture_validator(&node, &originals, &[tip], PackLimits::default());
        for (budget, answer) in [(58, Ok(())), (57, Err(RefusalCode::ResourceBudgetExceeded))] {
            let mut frontier = OriginalFrontier::new(&one_root, &bases).unwrap();
            let mut left = budget;
            assert_eq!(
                frontier.authorize(&BTreeSet::from([main[0].id]), &mut left, &mut || true),
                answer
            );
        }
        // An object no visible root reaches is still refused.
        let hidden = raw(format, ObjectType::Blob, b"never visible".to_vec());
        put(&node, std::slice::from_ref(&hidden));
        let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
        let mut left = 1000;
        assert_eq!(
            frontier.authorize(&BTreeSet::from([hidden.id]), &mut left, &mut || true),
            Err(RefusalCode::ObjectClosureIncomplete)
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn a_branch_from_below_every_tip_proves_reuse_from_its_fork_point_before_older_history() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = OneNode::init(scratch.config(format)).unwrap().0;
        let (mut originals, main, files) = linear_history(format, "main", 30);
        // Commit 27 is no ref's tip. A branch made there reuses it and its
        // unchanged file, as a topic branch merged back long after does.
        let hidden = raw(format, ObjectType::Blob, b"stored, never visible".to_vec());
        originals.push(hidden.clone());
        put(&node, &originals);
        let tip = main.last().unwrap().id;
        let v = fixture_validator(&node, &originals, &[tip], PackLimits::default());
        let bases = ExternalBases {
            bases: BTreeMap::new(),
            read_bytes: 0,
        };
        let fork = main[27].id;
        let reused = BTreeSet::from([fork, files[27].id]);
        // Commits 29 and 28 lead to the fork point (2 edges each), which names
        // its tree and parent (2); its tree names the file (1). Before, the
        // walk read all 30 commits and then the trees of commits 0 to 27, 87
        // edges, so the cost grew with the history below the fork point.
        for (budget, answer) in [(7, Ok(())), (6, Err(RefusalCode::ResourceBudgetExceeded))] {
            let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
            let mut left = budget;
            assert_eq!(frontier.authorize(&reused, &mut left, &mut || true), answer);
            if answer.is_ok() {
                assert_eq!(left, 0);
                assert_eq!(
                    frontier.kind(files[27].id, &mut || true).unwrap(),
                    ObjectType::Blob
                );
            }
        }
        // The fork point's own history remains a proof path after its tree.
        let older_file = BTreeSet::from([fork, files[3].id]);
        let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
        let mut left = 1000;
        frontier
            .authorize(&older_file, &mut left, &mut || true)
            .unwrap();
        // A selected object no visible root reaches is still refused, after the
        // walk has seen the whole visible history.
        let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
        let mut left = 1000;
        assert_eq!(
            frontier.authorize(&BTreeSet::from([fork, hidden.id]), &mut left, &mut || true),
            Err(RefusalCode::ObjectClosureIncomplete)
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn a_fork_point_whose_tree_is_already_queued_by_a_later_commit_is_walked_at_once() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = OneNode::init(scratch.config(format)).unwrap().0;
        let (mut originals, main, files) = linear_history(format, "main", 28);
        let fork = main.last().unwrap().id;
        // A later commit that changes nothing has the fork point's tree, so
        // visiting it queues that tree beneath all older history.
        let unchanged = tree(format, &[("f", files[27].id)]);
        let empty = commit(format, unchanged.id, &[fork], "no change");
        let later = raw(format, ObjectType::Blob, b"later\n".to_vec());
        let later_tree = tree(format, &[("f", later.id)]);
        let tip = commit(format, later_tree.id, &[empty.id], "later");
        originals.extend([empty, later, later_tree, tip.clone()]);
        put(&node, &originals);
        let v = fixture_validator(&node, &originals, &[tip.id], PackLimits::default());
        let bases = ExternalBases {
            bases: BTreeMap::new(),
            read_bytes: 0,
        };
        // The tip and the empty commit (2 edges each), the fork point (2) and
        // its tree, walked again from the top of the stack (1).
        let reused = BTreeSet::from([fork, files[27].id]);
        for (budget, answer) in [(7, Ok(())), (6, Err(RefusalCode::ResourceBudgetExceeded))] {
            let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
            let mut left = budget;
            assert_eq!(frontier.authorize(&reused, &mut left, &mut || true), answer);
        }
        node.shutdown().unwrap();
    }
}

#[test]
fn every_commit_is_visited_before_the_trees_a_merged_side_line_passed() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = OneNode::init(scratch.config(format)).unwrap().0;
        let (mut originals, main, files) = linear_history(format, "main", 30);
        // A side line with its own 30-commit history, merged at the tip. The
        // walk takes a merge's second parent first.
        let (side_objects, _, side_files) = linear_history(format, "side", 30);
        let side_tip = side_objects.last().unwrap().id;
        originals.extend(side_objects);
        let main_tree = tree(format, &[("f", files[29].id)]);
        let merge = commit(format, main_tree.id, &[main[29].id, side_tip], "merge");
        originals.push(merge.clone());
        put(&node, &originals);
        let v = fixture_validator(&node, &originals, &[merge.id], PackLimits::default());
        let bases = ExternalBases {
            bases: BTreeMap::new(),
            read_bytes: 0,
        };
        // A branch created at main's commit 27: the merge (3 edges), the side
        // line's commits (2 each, its first 1), then main's commits 29 and 28
        // (2 each) reach it. Before, the walk expanded the side line's 30
        // trees on its way back to the merge's first parent: 96 edges.
        let branch = BTreeSet::from([main[27].id]);
        for (budget, answer) in [(66, Ok(())), (65, Err(RefusalCode::ResourceBudgetExceeded))] {
            let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
            let mut left = budget;
            assert_eq!(frontier.authorize(&branch, &mut left, &mut || true), answer);
        }
        // Reusing that commit's snapshot adds its tree and parent (2) and the
        // file (1).
        let fork = BTreeSet::from([main[27].id, files[27].id]);
        for (budget, answer) in [(69, Ok(())), (68, Err(RefusalCode::ResourceBudgetExceeded))] {
            let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
            let mut left = budget;
            assert_eq!(frontier.authorize(&fork, &mut left, &mut || true), answer);
        }
        // The trees set aside are still a proof path once no commit is left.
        let side_file = BTreeSet::from([side_files[3].id]);
        let mut frontier = OriginalFrontier::new(&v, &bases).unwrap();
        let mut left = 1000;
        frontier
            .authorize(&side_file, &mut left, &mut || true)
            .unwrap();
        node.shutdown().unwrap();
    }
}
