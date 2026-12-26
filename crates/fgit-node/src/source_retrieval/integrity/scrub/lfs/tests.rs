use super::super::tests::{body_path, publish_ref, publish_ref_with_payloads, setup};
use super::*;
use fgit_treefs::integrity::ObjectKind as GitKind;
use fgit_types::GitHashAlgorithm;
use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

fn custody(node: &OneNode, parent: &Path) -> (PathBuf, LfsStore) {
    let root = parent.join("lfs");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let store = LfsStore::open(
        &root,
        node.tenant_id(),
        node.repository_id(),
        node.repository_incarnation_id(),
    )
    .unwrap();
    (root, store)
}

fn object(payload: &[u8]) -> LfsObject {
    LfsObject {
        oid: LfsOid::of_payload(payload),
        size: payload.len() as u64,
    }
}

fn retain(store: &LfsStore, payload: &[u8]) -> LfsObject {
    let selected = object(payload);
    let live = || true;
    let operation =
        ArtifactOperation::new(MAX_OBJECT_BYTES, Duration::from_secs(300), &live).unwrap();
    store
        .put(selected, &mut Cursor::new(payload), &operation)
        .unwrap();
    selected
}

fn run(
    node: &OneNode,
    root: &Path,
    query: LfsAuditQuery,
) -> Result<SelectedLfsAudit, LfsAuditRefusal> {
    node.runtime()
        .block_on(node.audit_selected_lfs_local_in(&node.request_context(), root, query))
}

// Test-only physical fault location. Production chooses exact scope and identity
// through LfsStore and never discovers membership from a directory listing.
fn payload_path(root: &Path, object: LfsObject) -> PathBuf {
    let id = object.artifact_identity();
    let key = id
        .artifact_id()
        .bytes()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let matches = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path().join(&key))
        .filter(|path| path.is_file())
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1);
    matches[0].clone()
}

fn published(
    node: &OneNode,
    bodies: impl IntoIterator<Item = Vec<u8>>,
) -> (BTreeSet<GitOid>, Vec<GitOid>) {
    publish_ref_with_payloads(node, b"refs/heads/lfs-audit", b"lfs-audit-source", bodies)
}

#[test]
fn healthy_inventory_streams_both_domains_deduplicates_and_ignores_physical_orphans() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (scratch, node) = setup(format);
        let (root, store) = custody(&node, &scratch.0);
        let large = (0..(CHUNK_BYTES * 4 + 17))
            .map(|n| (n % 251) as u8)
            .collect::<Vec<_>>();
        let a = retain(&store, &large);
        let b = retain(&store, b"");
        let c = retain(&store, b"separate payload");
        let (_, pointers) = published(
            &node,
            [a, b, c, a].map(|object| object.pointer().into_bytes()),
        );
        assert_eq!(
            pointers[0], pointers[3],
            "identical pointers preserve native identity"
        );
        let orphan = retain(&store, b"unpublished object");
        node.put_git_object(GitKind::Blob, orphan.pointer().into_bytes())
            .unwrap();
        node.put_git_object(
            GitKind::Blob,
            b"version https://git-lfs.github.com/spec/invalid\n".to_vec(),
        )
        .unwrap();
        let before = node.runtime().block_on(node.read_authority_head()).unwrap();
        let report = run(&node, &root, LfsAuditQuery::default()).unwrap();
        assert!(report.healthy());
        assert!(report.complete());
        assert!(report.pointer_inventory_complete());
        assert_eq!(report.checked_native_objects(), report.selected_objects());
        assert_eq!(report.verified_native_objects(), report.selected_objects());
        assert_eq!(report.pointer_blobs(), 3);
        assert_eq!(report.selected_lfs_objects(), 3);
        assert_eq!(report.checked_lfs_objects(), 3);
        assert_eq!(report.verified_lfs_objects(), 3);
        assert_eq!(report.lfs_payload_bytes(), a.size + b.size + c.size);
        let replay = run(&node, &root, LfsAuditQuery::default()).unwrap();
        assert_eq!(format!("{report:?}"), format!("{replay:?}"));
        assert_eq!(
            node.runtime().block_on(node.read_authority_head()).unwrap(),
            before
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn missing_and_corrupt_payloads_are_both_reported_with_a_permitted_twin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (scratch, node) = setup(format);
        let (root, store) = custody(&node, &scratch.0);
        let payloads: [&[u8]; 3] = [b"missing", b"damaged", b"healthy"];
        let objects = payloads.map(|payload| retain(&store, payload));
        let (_, pointers) = published(&node, objects.map(|object| object.pointer().into_bytes()));
        let missing = payload_path(&root, objects[0]);
        fs::remove_file(&missing).unwrap();
        let corrupt = payload_path(&root, objects[1]);
        let original = fs::read(&corrupt).unwrap();
        let mut damaged = original.clone();
        *damaged.last_mut().unwrap() ^= 1;
        fs::write(&corrupt, damaged).unwrap();
        let report = run(&node, &root, LfsAuditQuery::default()).unwrap();
        assert!(report.complete());
        assert!(report.pointer_inventory_complete());
        assert!(!report.healthy());
        assert_eq!(report.checked_lfs_objects(), 3);
        assert_eq!(report.verified_lfs_objects(), 1);
        assert_eq!(report.findings().len(), 2);
        assert!(
            report
                .findings()
                .iter()
                .any(|finding| finding.pointer == pointers[0]
                    && finding.cause.code() == "lfs_payload_missing"
                    && finding.object == Some(objects[0]))
        );
        assert!(
            report
                .findings()
                .iter()
                .any(|finding| finding.pointer == pointers[1]
                    && matches!(
                        &finding.cause,
                        LfsAuditFindingCause::Payload(ArtifactStorageError::PayloadMismatch)
                    ))
        );
        assert_eq!(
            report.lfs_payload_bytes(),
            objects.iter().map(|object| object.size).sum::<u64>()
        );
        // Restore via LfsStore so recreated custody file preserves required 0o600 mode.
        let _ = retain(&store, payloads[0]);
        fs::write(&corrupt, original).unwrap();
        assert!(
            run(&node, &root, LfsAuditQuery::default())
                .unwrap()
                .healthy()
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn native_failure_never_claims_complete_pointer_coverage_and_does_not_hide_payload_failures() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (scratch, node) = setup(format);
        let (root, store) = custody(&node, &scratch.0);
        let objects = [
            b"unreadable pointer".as_slice(),
            b"absent custody",
            b"kept custody",
        ]
        .map(|payload| retain(&store, payload));
        let (_, pointers) = published(&node, objects.map(|object| object.pointer().into_bytes()));
        let native = body_path(&scratch.0, pointers[0]);
        let original = fs::read(&native).unwrap();
        let mut damaged = original.clone();
        *damaged.last_mut().unwrap() ^= 1;
        fs::write(&native, damaged).unwrap();
        let absent = payload_path(&root, objects[1]);
        fs::remove_file(&absent).unwrap();
        let report = run(&node, &root, LfsAuditQuery::default()).unwrap();
        assert!(report.complete());
        assert!(!report.pointer_inventory_complete());
        assert!(!report.healthy());
        assert_eq!(report.checked_native_objects(), report.selected_objects());
        assert_eq!(
            report.verified_native_objects() + 1,
            report.selected_objects()
        );
        assert_eq!(report.selected_lfs_objects(), 2);
        assert_eq!(report.checked_lfs_objects(), 2);
        assert_eq!(report.verified_lfs_objects(), 1);
        assert_eq!(report.findings().len(), 2);
        assert!(
            report
                .findings()
                .iter()
                .any(|finding| finding.pointer == pointers[0]
                    && finding.cause.code() == "native_object_unverifiable")
        );
        assert!(
            report
                .findings()
                .iter()
                .any(|finding| finding.pointer == pointers[1]
                    && finding.cause.code() == "lfs_payload_missing")
        );
        fs::write(native, original).unwrap();
        // Restore via LfsStore so recreated custody file preserves required 0o600 mode.
        let _ = retain(&store, b"absent custody");
        assert!(
            run(&node, &root, LfsAuditQuery::default())
                .unwrap()
                .healthy()
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn unsupported_client_recognizable_pointers_remain_findings_not_ordinary_blobs() {
    let (scratch, node) = setup(GitHashAlgorithm::Sha256);
    let (root, store) = custody(&node, &scratch.0);
    let selected = retain(&store, b"kept");
    let canonical = selected.pointer();
    let mut invalid_utf8 = canonical.as_bytes().to_vec();
    invalid_utf8.push(0xff);
    let mut oversized = canonical.as_bytes().to_vec();
    oversized.resize(POINTER_BYTES + 1, b'x');
    let mut invalid_extension = b"ext-0-a\xff sha256:".to_vec();
    invalid_extension.extend_from_slice(format!("{}\n{canonical}", selected.oid).as_bytes());
    let invalid = [
        canonical
            .replace(
                "https://git-lfs.github.com/spec/v1",
                "https://hawser.github.com/spec/v1",
            )
            .into_bytes(),
        canonical
            .replace(
                "https://git-lfs.github.com/spec/v1",
                "http://git-media.io/v/2",
            )
            .into_bytes(),
        format!("\u{2003}{canonical}").into_bytes(),
        format!("ext-0-name extension\n{canonical}").into_bytes(),
        invalid_utf8,
        oversized,
        invalid_extension,
    ];
    let mut bodies = invalid.to_vec();
    bodies.push(canonical.into_bytes());
    bodies.push(b"ordinary content\nversion https://git-lfs.github.com/spec/v1\n".to_vec());
    published(&node, bodies);
    let report = run(&node, &root, LfsAuditQuery::default()).unwrap();
    assert!(report.complete());
    assert!(!report.pointer_inventory_complete());
    assert!(!report.healthy());
    assert_eq!(report.pointer_blobs(), 8);
    assert_eq!(report.findings().len(), 7);
    assert!(
        report
            .findings()
            .iter()
            .all(|finding| finding.cause.code() == "lfs_pointer_unsupported")
    );
    assert_eq!(report.verified_lfs_objects(), 1);
    node.shutdown().unwrap();
}

#[test]
fn conflicting_sizes_do_not_double_charge_or_silently_accept_a_pointer() {
    let (scratch, node) = setup(GitHashAlgorithm::Sha1);
    let (root, store) = custody(&node, &scratch.0);
    let selected = retain(&store, b"exact");
    let contradictory = LfsObject {
        size: selected.size + 1,
        ..selected
    };
    published(
        &node,
        [selected, contradictory].map(|object| object.pointer().into_bytes()),
    );
    let report = run(&node, &root, LfsAuditQuery::default()).unwrap();
    assert!(report.complete());
    assert!(!report.pointer_inventory_complete());
    assert!(!report.healthy());
    assert_eq!(report.pointer_blobs(), 2);
    assert_eq!(report.selected_lfs_objects(), 1);
    assert_eq!(report.checked_lfs_objects(), 1);
    assert!(
        report.lfs_payload_bytes() == selected.size
            || report.lfs_payload_bytes() == contradictory.size
    );
    assert!(
        report
            .findings()
            .iter()
            .any(|finding| finding.cause.code() == "lfs_pointer_conflicting_size")
    );
    assert!(matches!(
        run(
            &node,
            &root,
            LfsAuditQuery {
                max_lfs_object_bytes: selected.size,
                ..Default::default()
            }
        ),
        Err(LfsAuditRefusal::Limit {
            field: "LFS object bytes",
            ..
        })
    ));
    assert!(
        run(
            &node,
            &root,
            LfsAuditQuery {
                max_lfs_object_bytes: contradictory.size,
                ..Default::default()
            }
        )
        .unwrap()
        .findings()
        .iter()
        .any(|finding| finding.cause.code() == "lfs_pointer_conflicting_size")
    );
    node.shutdown().unwrap();
}

#[test]
fn custody_in_another_tenant_or_incarnation_never_satisfies_the_pointer() {
    let (scratch, node) = setup(GitHashAlgorithm::Sha256);
    let (root, correct) = custody(&node, &scratch.0);
    let payload = b"same payload, different authenticated custody";
    let selected = object(payload);
    for (tenant, incarnation) in [
        (
            fgit_types::TenantId::from_bytes([0x94; 16]),
            node.repository_incarnation_id(),
        ),
        (
            node.tenant_id(),
            RepositoryIncarnationId::from_bytes([0x95; 16]),
        ),
    ] {
        let foreign = LfsStore::open(&root, tenant, node.repository_id(), incarnation).unwrap();
        assert_eq!(retain(&foreign, payload), selected);
    }
    published(&node, [selected.pointer().into_bytes()]);
    let report = run(&node, &root, LfsAuditQuery::default()).unwrap();
    assert!(report.complete());
    assert!(report.pointer_inventory_complete());
    assert!(!report.healthy());
    assert_eq!(report.findings().len(), 1);
    assert_eq!(report.findings()[0].cause.code(), "lfs_payload_missing");
    assert_eq!(
        fs::read_dir(&root).unwrap().count(),
        2,
        "the missing current namespace stays absent"
    );
    assert_eq!(retain(&correct, payload), selected);
    assert!(
        run(&node, &root, LfsAuditQuery::default())
            .unwrap()
            .healthy()
    );
    node.shutdown().unwrap();
}

#[test]
fn a_native_object_above_the_ceiling_is_not_checked_and_an_absent_one_is_a_finding() {
    let (scratch, mut node) = setup(GitHashAlgorithm::Sha1);
    let (root, store) = custody(&node, &scratch.0);
    let selected = retain(&store, b"keep native discovery independently bounded");
    let (objects, pointers) = published(&node, [selected.pointer().into_bytes()]);
    let original_limit = node.max_object_bytes;
    node.max_object_bytes = 1;
    let bounded = run(&node, &root, LfsAuditQuery::default()).unwrap();
    assert!(bounded.complete());
    assert!(!bounded.pointer_inventory_complete());
    assert!(!bounded.healthy());
    assert_eq!(bounded.native_payload_bytes(), 0);
    assert_eq!(bounded.checked_lfs_objects(), 0);
    assert!(bounded.findings().is_empty());
    let mut unread = 0;
    for object in bounded.not_checked() {
        let length = node.git_object_header(object.oid).unwrap().payload_length;
        assert_eq!((object.payload_bytes, object.maximum), (length, 1));
        unread += 1;
    }
    assert!(
        bounded
            .not_checked()
            .iter()
            .any(|object| object.oid == pointers[0])
    );
    assert!(unread > 1 && unread <= objects.len());
    // One place in the list is not enough for all of them, and says so.
    let short = run(
        &node,
        &root,
        LfsAuditQuery {
            max_findings: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(short.not_checked().len(), 1);
    assert!(!short.complete());
    node.max_object_bytes = original_limit;
    assert!(
        run(&node, &root, LfsAuditQuery::default())
            .unwrap()
            .healthy()
    );
    let native = body_path(&scratch.0, pointers[0]);
    let original = fs::read(&native).unwrap();
    fs::remove_file(&native).unwrap();
    let absent = run(&node, &root, LfsAuditQuery::default()).unwrap();
    assert!(absent.complete());
    assert!(!absent.pointer_inventory_complete());
    assert_eq!(absent.findings().len(), 1);
    assert_eq!(absent.findings()[0].pointer, pointers[0]);
    assert_eq!(
        absent.findings()[0].cause.code(),
        "native_object_unverifiable"
    );
    fs::write(native, original).unwrap();
    assert!(
        run(&node, &root, LfsAuditQuery::default())
            .unwrap()
            .healthy()
    );
    node.shutdown().unwrap();
}

#[test]
fn all_work_limits_have_exact_permitted_twins() {
    let (scratch, node) = setup(GitHashAlgorithm::Sha256);
    let (root, store) = custody(&node, &scratch.0);
    let objects =
        [b"first payload".as_slice(), b"other payload"].map(|payload| retain(&store, payload));
    published(&node, objects.map(|object| object.pointer().into_bytes()));
    let baseline = run(&node, &root, LfsAuditQuery::default()).unwrap();
    let exact = LfsAuditQuery {
        max_selected_objects: baseline.selected_objects(),
        max_lfs_objects: 2,
        max_native_payload_bytes: baseline.native_payload_bytes(),
        max_lfs_object_bytes: objects.iter().map(|object| object.size).max().unwrap(),
        max_lfs_payload_bytes: baseline.lfs_payload_bytes(),
        ..Default::default()
    };
    assert!(run(&node, &root, exact).unwrap().healthy());
    for (query, field) in [
        (
            LfsAuditQuery {
                max_lfs_objects: 1,
                ..exact
            },
            "LFS objects",
        ),
        (
            LfsAuditQuery {
                max_native_payload_bytes: exact.max_native_payload_bytes - 1,
                ..exact
            },
            "native payload bytes",
        ),
        (
            LfsAuditQuery {
                max_lfs_object_bytes: exact.max_lfs_object_bytes - 1,
                ..exact
            },
            "LFS object bytes",
        ),
        (
            LfsAuditQuery {
                max_lfs_payload_bytes: exact.max_lfs_payload_bytes - 1,
                ..exact
            },
            "LFS payload bytes",
        ),
    ] {
        assert!(
            matches!(run(&node, &root, query), Err(LfsAuditRefusal::Limit { field: observed, .. }) if observed == field),
            "{field}"
        );
    }
    assert!(matches!(
        run(
            &node,
            &root,
            LfsAuditQuery {
                max_selected_objects: baseline.selected_objects() - 1,
                ..exact
            }
        ),
        Err(LfsAuditRefusal::Selection(
            ScrubRefusal::SelectionLimit { .. }
        ))
    ));
    assert!(run(&node, &root, exact).unwrap().healthy());
    node.shutdown().unwrap();
}

#[test]
fn finding_cap_truncates_explicitly_and_a_larger_cap_collects_all_damage() {
    let (scratch, node) = setup(GitHashAlgorithm::Sha1);
    let (root, _) = custody(&node, &scratch.0);
    published(
        &node,
        [object(b"first missing"), object(b"second missing")]
            .map(|object| object.pointer().into_bytes()),
    );
    let report = run(
        &node,
        &root,
        LfsAuditQuery {
            max_findings: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!report.complete());
    assert!(!report.healthy());
    assert_eq!(report.findings().len(), 1);
    assert_eq!(report.checked_lfs_objects(), 1);
    let all = run(
        &node,
        &root,
        LfsAuditQuery {
            max_findings: 2,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(all.complete());
    assert!(all.pointer_inventory_complete());
    assert_eq!(all.findings().len(), 2);
    assert_eq!(all.checked_lfs_objects(), 2);
    node.shutdown().unwrap();
}

#[test]
fn cancellation_deadline_and_exact_head_movement_return_no_receipt() {
    let (scratch, node) = setup(GitHashAlgorithm::Sha256);
    let (root, store) = custody(&node, &scratch.0);
    let selected = retain(&store, b"healthy source");
    published(&node, [selected.pointer().into_bytes()]);
    let baseline = run(&node, &root, LfsAuditQuery::default()).unwrap();
    let request = node.request_context();
    request.cancel();
    assert!(matches!(
        node.runtime().block_on(node.audit_selected_lfs_local_in(
            &request,
            &root,
            LfsAuditQuery::default()
        )),
        Err(LfsAuditRefusal::Audit(GraphAuditRefusal::Cancelled { .. }))
    ));
    assert!(matches!(
        run(
            &node,
            &root,
            LfsAuditQuery {
                timeout: Duration::from_nanos(1),
                ..Default::default()
            }
        ),
        Err(LfsAuditRefusal::Audit(GraphAuditRefusal::Deadline)
            | LfsAuditRefusal::Selection(ScrubRefusal::Audit(GraphAuditRefusal::Deadline)))
    ));
    let request = node.request_context();
    assert!(matches!(
        node.runtime().block_on(node.audit_selected_lfs_with_hook(
            &request,
            &root,
            LfsAuditQuery::default(),
            || request.cancel()
        )),
        Err(LfsAuditRefusal::Audit(GraphAuditRefusal::Cancelled { .. }))
    ));
    let request = node.request_context();
    let moved = node.runtime().block_on(node.audit_selected_lfs_with_hook(
        &request,
        &root,
        LfsAuditQuery::default(),
        || {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| publish_ref(&node, b"refs/heads/other", b"audit-head-movement"))
                    .join()
                    .unwrap();
            });
        },
    ));
    assert!(matches!(
        moved,
        Err(LfsAuditRefusal::Audit(GraphAuditRefusal::SnapshotChanged))
    ));
    assert!(matches!(
        run(
            &node,
            &root,
            LfsAuditQuery {
                expected_head: Some(baseline.head()),
                ..Default::default()
            }
        ),
        Err(LfsAuditRefusal::Selection(ScrubRefusal::Audit(
            GraphAuditRefusal::ExpectedHead
        )))
    ));
    assert!(
        run(&node, &root, LfsAuditQuery::default())
            .unwrap()
            .healthy()
    );
    fn require_send(value: impl Send) {
        drop(value);
    }
    require_send(node.audit_selected_lfs_local_in(
        &node.request_context(),
        &root,
        LfsAuditQuery::default(),
    ));
    node.shutdown().unwrap();
}

#[test]
fn root_and_limits_are_read_only_and_invalid_bounds_refuse() {
    let (scratch, node) = setup(GitHashAlgorithm::Sha1);
    let (root, _) = custody(&node, &scratch.0);
    let missing = scratch.0.join("missing-custody");
    assert!(matches!(
        run(&node, &missing, LfsAuditQuery::default()),
        Err(LfsAuditRefusal::Store(_))
    ));
    assert!(!missing.exists());
    assert!(
        run(&node, &root, LfsAuditQuery::default())
            .unwrap()
            .healthy()
    );
    assert_eq!(
        fs::read_dir(&root).unwrap().count(),
        0,
        "an audit creates no custody namespace"
    );
    // The largest accepted limits read the same, and the defaults did not grow.
    let largest = LfsAuditQuery {
        max_native_payload_bytes: MAX_BYTES,
        max_lfs_payload_bytes: MAX_BYTES,
        ..Default::default()
    };
    assert!(run(&node, &root, largest).unwrap().healthy());
    assert_eq!(
        LfsAuditQuery::default().max_lfs_payload_bytes,
        16 * 1024 * 1024 * 1024
    );
    for query in [
        LfsAuditQuery {
            max_selected_objects: 0,
            ..Default::default()
        },
        LfsAuditQuery {
            max_lfs_objects: MAX_OBJECTS + 1,
            ..Default::default()
        },
        LfsAuditQuery {
            max_native_payload_bytes: 0,
            ..Default::default()
        },
        LfsAuditQuery {
            max_lfs_object_bytes: MAX_OBJECT_BYTES + 1,
            ..Default::default()
        },
        LfsAuditQuery {
            max_lfs_payload_bytes: MAX_BYTES + 1,
            ..Default::default()
        },
        LfsAuditQuery {
            max_findings: 0,
            ..Default::default()
        },
        LfsAuditQuery {
            max_findings: MAX_FINDINGS + 1,
            ..Default::default()
        },
        LfsAuditQuery {
            timeout: Duration::ZERO,
            ..Default::default()
        },
    ] {
        assert!(matches!(
            run(&node, &root, query),
            Err(LfsAuditRefusal::InvalidLimit(_))
        ));
    }
    node.shutdown().unwrap();
}
