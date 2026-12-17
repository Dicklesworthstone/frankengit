#![forbid(unsafe_code)]
//! Live Smart HTTP integration tests for persisted and incremental upload-pack
//! visible projections across server restarts, fast-forward pushes, force-pushes,
//! and ref deletions (frankengit-ij46).

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use fgit_crypto::{GitObjectKind, git_object_id, sha1_digest, sha256_digest};
use fgit_git_object::ObjectType;
use fgit_node::{NodeConfig, OneNode, VisibleProjectionPersistenceStats};
use fgit_types::{GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RepositoryId, TenantId};
use fgit_wire::smart_http::{BodyDecoder, BodyFraming, HttpLimits};
use fgit_wire::{Packet, WireLimits, encode_packets};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);
const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fg-ij46-inc-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn base_config(scratch: &Scratch, format: GitHashAlgorithm, persist: bool) -> NodeConfig {
    NodeConfig::new(
        scratch.0.clone(),
        TenantId::from_bytes([0xe1; 16]),
        RepositoryId::from_bytes([0xe2; 16]),
    )
    .with_object_format(format)
    .with_upload_visibility_warmup(false)
    .with_persistent_upload_visibility(persist)
}

fn zero_oid(format: GitHashAlgorithm) -> GitOid {
    GitOid::from_hex(format, &"0".repeat(format.digest_len() * 2)).unwrap()
}

const fn crypto_kind(kind: ObjectType) -> GitObjectKind {
    match kind {
        ObjectType::Commit => GitObjectKind::Commit,
        ObjectType::Tree => GitObjectKind::Tree,
        ObjectType::Blob => GitObjectKind::Blob,
        ObjectType::Tag => GitObjectKind::Tag,
    }
}

fn pack_object_header(kind: u8, size: usize) -> Vec<u8> {
    let mut remaining = size >> 4;
    let mut first = (kind << 4) | (size & 15) as u8;
    if remaining != 0 {
        first |= 128;
    }
    let mut header = vec![first];
    while remaining != 0 {
        let mut byte = (remaining & 127) as u8;
        remaining >>= 7;
        if remaining != 0 {
            byte |= 128;
        }
        header.push(byte);
    }
    header
}

fn stored_zlib(body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap();
    let mut out = vec![0x78, 0x01, 0x01];
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&(!length).to_le_bytes());
    out.extend_from_slice(body);
    let (a, b) = body.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65521;
        (a, (b + a) % 65521)
    });
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

fn build_commit(
    format: GitHashAlgorithm,
    parent: Option<GitOid>,
    filename: &[u8],
    payload: &[u8],
    message: &str,
) -> (GitOid, Vec<(ObjectType, Vec<u8>)>) {
    let blob_id = git_object_id(format, GitObjectKind::Blob, payload);
    let mut tree = Vec::new();
    tree.extend_from_slice(b"100644 ");
    tree.extend_from_slice(filename);
    tree.push(0);
    tree.extend_from_slice(blob_id.as_bytes());
    let tree_id = git_object_id(format, GitObjectKind::Tree, &tree);

    let mut commit = format!("tree {tree_id}\n").into_bytes();
    if let Some(parent) = parent {
        commit.extend_from_slice(format!("parent {parent}\n").as_bytes());
    }
    commit.extend_from_slice(
        format!(
            "author IJ46 <ij46@example.test> 1700000001 +0000\ncommitter IJ46 <ij46@example.test> 1700000001 +0000\n\n{message}\n"
        )
        .as_bytes(),
    );
    let commit_id = git_object_id(format, GitObjectKind::Commit, &commit);
    (
        commit_id,
        vec![
            (ObjectType::Blob, payload.to_vec()),
            (ObjectType::Tree, tree),
            (ObjectType::Commit, commit),
        ],
    )
}

fn http_exchange(address: SocketAddr, request: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request).unwrap();
    let _ = stream.shutdown(Shutdown::Write);
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP response header/body separator");
    let head = String::from_utf8(raw[..split].to_vec()).unwrap();
    let wire = &raw[split + 4..];
    let body = if head
        .lines()
        .any(|line| line.eq_ignore_ascii_case("Transfer-Encoding: chunked"))
    {
        let mut decoder = BodyDecoder::new(BodyFraming::Chunked, HttpLimits::default()).unwrap();
        let mut decoded = Vec::new();
        let mut cursor = 0_usize;
        while cursor < wire.len() {
            let step = decoder.push(&wire[cursor..]).unwrap();
            assert!(step.consumed > 0);
            cursor += step.consumed;
            decoded.extend_from_slice(step.data);
        }
        decoder.finish().unwrap();
        decoded
    } else {
        wire.to_vec()
    };
    (head, body)
}

fn http_v2_ls_refs(address: SocketAddr, route: &str) -> (String, String) {
    let body = encode_packets(
        &[
            Packet::Data(b"command=ls-refs\n".to_vec()),
            Packet::Delimiter,
            Packet::Data(b"peel\n".to_vec()),
            Packet::Data(b"symrefs\n".to_vec()),
            Packet::Data(b"ref-prefix refs/heads/\n".to_vec()),
            Packet::Flush,
        ],
        &WireLimits::default(),
    )
    .unwrap();
    let req = format!(
        "POST {route}/git-upload-pack HTTP/1.1\r\nHost: loopback\r\nAuthorization: Bearer {TOKEN}\r\nGit-Protocol: version=2\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut wire = req.into_bytes();
    wire.extend_from_slice(&body);
    let (head, response_body) = http_exchange(address, &wire);
    (head, String::from_utf8_lossy(&response_body).into_owned())
}

fn http_push(
    address: SocketAddr,
    route: &str,
    format: GitHashAlgorithm,
    old: GitOid,
    new: GitOid,
    ref_name: &str,
    objects: &[(ObjectType, Vec<u8>)],
) {
    let caps = "report-status delete-refs";
    let mut body = encode_packets(
        &[
            Packet::Data(format!("{old} {new} {ref_name}\0{caps}\n").into_bytes()),
            Packet::Flush,
        ],
        &WireLimits::default(),
    )
    .unwrap();
    if !new.is_zero() {
        let mut sorted: Vec<(GitOid, ObjectType, Vec<u8>)> = objects
            .iter()
            .map(|(k, b)| (git_object_id(format, crypto_kind(*k), b), *k, b.clone()))
            .collect();
        sorted.sort_by_key(|(id, _, _)| *id);
        sorted.dedup_by_key(|(id, _, _)| *id);
        let count = u32::try_from(sorted.len()).unwrap();
        let mut pack = b"PACK\0\0\0\x02".to_vec();
        pack.extend_from_slice(&count.to_be_bytes());
        for (_, kind, raw) in &sorted {
            let kind_num = match kind {
                ObjectType::Commit => 1_u8,
                ObjectType::Tree => 2,
                ObjectType::Blob => 3,
                ObjectType::Tag => 4,
            };
            pack.extend_from_slice(&pack_object_header(kind_num, raw.len()));
            pack.extend_from_slice(&stored_zlib(raw));
        }
        let checksum = match format {
            GitHashAlgorithm::Sha1 => sha1_digest(&pack).to_vec(),
            GitHashAlgorithm::Sha256 => sha256_digest(&pack).to_vec(),
        };
        pack.extend_from_slice(&checksum);
        body.extend_from_slice(&pack);
    }
    let req = format!(
        "POST {route}/git-receive-pack HTTP/1.1\r\nHost: loopback\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut wire = req.into_bytes();
    wire.extend_from_slice(&body);
    let (head, response_body) = http_exchange(address, &wire);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    let text = String::from_utf8_lossy(&response_body);
    assert!(text.contains("unpack ok"), "receive-pack failed: {text}");
    assert!(
        text.contains(&format!("ok {ref_name}")),
        "ref update failed: {text}"
    );
}

fn populate_repository(scratch: &Scratch, format: GitHashAlgorithm) -> GitOid {
    let config = base_config(scratch, format, false);
    let (mut node, _) = OneNode::init(config).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    let route = String::from_utf8(node.git_daemon_repository_path().as_bytes().to_vec()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_child = Arc::clone(&stop);
    let server = thread::spawn(move || {
        node.serve_smart_http_until_stopped(
            &listener,
            2,
            sha256_digest(TOKEN.as_bytes()),
            PrincipalId::from_bytes([0xe3; 16]),
            true,
            &|| Ok(stop_child.load(Ordering::Acquire)),
        )
        .unwrap();
        node.shutdown().unwrap();
    });
    let (commit_id, objects) = build_commit(format, None, b"README.md", b"initial\n", "initial");
    http_push(
        address,
        &route,
        format,
        zero_oid(format),
        commit_id,
        "refs/heads/main",
        &objects,
    );
    stop.store(true, Ordering::Release);
    server.join().unwrap();
    commit_id
}

#[test]
fn smart_http_persists_across_restart_and_maintains_incrementally_across_pushes_and_deletes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let tip1 = populate_repository(&scratch, format);

        // Server 1 (cold): first ls-refs performs initial full walk and persists .fguv1.
        let cfg1 = base_config(&scratch, format, true);
        let mut node1 = OneNode::open_existing(cfg1.clone()).unwrap();
        node1.bring_into_service_at_current_head().unwrap();
        let route =
            String::from_utf8(node1.git_daemon_repository_path().as_bytes().to_vec()).unwrap();
        let obs1 = OneNode::open_existing(cfg1).unwrap();
        let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = listener1.local_addr().unwrap();
        let stop1 = Arc::new(AtomicBool::new(false));
        let stop1_child = Arc::clone(&stop1);
        let server1 = thread::spawn(move || {
            let receipt = node1
                .serve_smart_http_until_stopped(
                    &listener1,
                    4,
                    sha256_digest(TOKEN.as_bytes()),
                    PrincipalId::from_bytes([0xe3; 16]),
                    true,
                    &|| Ok(stop1_child.load(Ordering::Acquire)),
                )
                .unwrap();
            node1.shutdown().unwrap();
            receipt
        });

        let (head1, body1) = http_v2_ls_refs(addr1, &route);
        assert!(head1.starts_with("HTTP/1.1 200 OK"), "{head1}");
        assert!(body1.contains(&format!("{tip1} refs/heads/main")));
        assert_eq!(
            obs1.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 0,
                persisted_seeds: 0,
                persisted_writes: 1,
                incremental_deltas: 0,
                full_walks: 1,
            }
        );

        stop1.store(true, Ordering::Release);
        server1.join().unwrap();
        obs1.shutdown().unwrap();

        // Server 2 (brand-new process-equivalent node with empty in-memory cache):
        // 1. First ls-refs at unchanged head hits persisted .fguv1 (zero walk!).
        // 2. Fast-forward push -> next ls-refs takes O(|delta|) incremental path.
        // 3. Branch create -> O(|delta|) incremental path.
        // 4. Force-push + ref delete -> falls back cleanly to seeded walk, persists updated .fguv1.
        let cfg2 = base_config(&scratch, format, true);
        let mut node2 = OneNode::open_existing(cfg2.clone()).unwrap();
        node2.bring_into_service_at_current_head().unwrap();
        let obs2 = OneNode::open_existing(cfg2).unwrap();
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop2_child = Arc::clone(&stop2);
        let server2 = thread::spawn(move || {
            let receipt = node2
                .serve_smart_http_until_stopped(
                    &listener2,
                    4,
                    sha256_digest(TOKEN.as_bytes()),
                    PrincipalId::from_bytes([0xe3; 16]),
                    true,
                    &|| Ok(stop2_child.load(Ordering::Acquire)),
                )
                .unwrap();
            node2.shutdown().unwrap();
            receipt
        });

        let (head2, body2) = http_v2_ls_refs(addr2, &route);
        assert!(head2.starts_with("HTTP/1.1 200 OK"), "{head2}");
        assert!(body2.contains(&format!("{tip1} refs/heads/main")));
        assert_eq!(
            obs2.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 1,
                persisted_seeds: 0,
                persisted_writes: 0,
                incremental_deltas: 0,
                full_walks: 0,
            },
            "cold restart at unchanged head must reuse persisted projection with zero walk"
        );

        // Fast-forward push on main.
        let (tip2, objs2) = build_commit(format, Some(tip1), b"second.txt", b"v2\n", "second");
        http_push(addr2, &route, format, tip1, tip2, "refs/heads/main", &objs2);
        let (head3, body3) = http_v2_ls_refs(addr2, &route);
        assert!(head3.starts_with("HTTP/1.1 200 OK"), "{head3}");
        assert!(body3.contains(&format!("{tip2} refs/heads/main")));
        assert_eq!(
            obs2.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 1,
                persisted_seeds: 0,
                persisted_writes: 1,
                incremental_deltas: 1,
                full_walks: 0,
            },
            "fast-forward push must use O(|delta|) incremental path"
        );

        // Create branch + force-push + delete branch.
        let (feat1, objs_f1) = build_commit(format, Some(tip2), b"feat.txt", b"f1\n", "feat1");
        http_push(
            addr2,
            &route,
            format,
            zero_oid(format),
            feat1,
            "refs/heads/feat",
            &objs_f1,
        );
        let (_, body_f1) = http_v2_ls_refs(addr2, &route);
        assert!(body_f1.contains(&format!("{feat1} refs/heads/feat")));
        assert_eq!(
            obs2.upload_visibility_persistence_stats()
                .incremental_deltas,
            2
        );

        let (feat2, objs_f2) = build_commit(format, Some(tip1), b"alt.txt", b"f2\n", "feat2");
        http_push(
            addr2,
            &route,
            format,
            feat1,
            feat2,
            "refs/heads/feat",
            &objs_f2,
        );
        let (_, body_f2) = http_v2_ls_refs(addr2, &route);
        assert!(body_f2.contains(&format!("{feat2} refs/heads/feat")));
        assert!(!body_f2.contains(&format!("{feat1} refs/heads/feat")));
        assert_eq!(obs2.upload_visibility_persistence_stats().full_walks, 1);

        http_push(
            addr2,
            &route,
            format,
            feat2,
            zero_oid(format),
            "refs/heads/feat",
            &[],
        );
        let (_, body_del) = http_v2_ls_refs(addr2, &route);
        assert!(!body_del.contains("refs/heads/feat"));
        assert!(body_del.contains(&format!("{tip2} refs/heads/main")));

        // In contrast to feat2, tip1 remains reachable through main.
        let merged = "refs/heads/merged";
        let before = obs2.upload_visibility_persistence_stats();
        http_push(addr2, &route, format, zero_oid(format), tip1, merged, &[]);
        let (head, both) = http_v2_ls_refs(addr2, &route);
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert!(both.contains(&format!("{tip1} {merged}")));
        assert!(both.contains(&format!("{tip2} refs/heads/main")));
        http_push(addr2, &route, format, tip1, zero_oid(format), merged, &[]);
        let (head, removed) = http_v2_ls_refs(addr2, &route);
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert_eq!(removed, body_del);
        let after = obs2.upload_visibility_persistence_stats();
        assert_eq!(after.full_walks, before.full_walks);
        assert_eq!(after.incremental_deltas, before.incremental_deltas + 2);
        // Small graphs still save exact checkpoints on both advances.
        assert_eq!(after.persisted_writes, before.persisted_writes + 2);

        stop2.store(true, Ordering::Release);
        server2.join().unwrap();
        obs2.shutdown().unwrap();

        // Server 3 (cold restart after force-push + ref-delete): hits latest persisted .fguv1!
        let cfg3 = base_config(&scratch, format, true);
        let mut node3 = OneNode::open_existing(cfg3.clone()).unwrap();
        node3.bring_into_service_at_current_head().unwrap();
        let obs3 = OneNode::open_existing(cfg3).unwrap();
        let listener3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let stop3 = Arc::new(AtomicBool::new(false));
        let stop3_child = Arc::clone(&stop3);
        let server3 = thread::spawn(move || {
            let receipt = node3
                .serve_smart_http_until_stopped(
                    &listener3,
                    4,
                    sha256_digest(TOKEN.as_bytes()),
                    PrincipalId::from_bytes([0xe3; 16]),
                    false,
                    &|| Ok(stop3_child.load(Ordering::Acquire)),
                )
                .unwrap();
            node3.shutdown().unwrap();
            receipt
        });
        let (head_final, body_final) = http_v2_ls_refs(addr3, &route);
        assert!(head_final.starts_with("HTTP/1.1 200 OK"), "{head_final}");
        assert!(body_final.contains(&format!("{tip2} refs/heads/main")));
        assert!(!body_final.contains("refs/heads/feat"));
        assert_eq!(
            obs3.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 1,
                persisted_seeds: 0,
                persisted_writes: 0,
                incremental_deltas: 0,
                full_walks: 0,
            }
        );
        stop3.store(true, Ordering::Release);
        server3.join().unwrap();
        obs3.shutdown().unwrap();
    }
}
