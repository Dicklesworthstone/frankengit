#![forbid(unsafe_code)]
//! End-to-end live-listener integration tests for background visible-graph
//! projection warm-up (`frankengit-bwhf`) across Smart HTTP, guarded `git://`
//! daemon, and SSH in both SHA-1 and SHA-256.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fgit_crypto::{GitObjectKind, git_object_id, sha1_digest, sha256_digest};
use fgit_identity::deploy_key::{DeployKeyBinding, DeployKeyScope};
use fgit_node::{GitDaemonSessionTimeout, NodeConfig, OneNode, VisibleProjectionCacheStats};
use fgit_ssh::auth::build_userauth_signature_preimage;
use fgit_ssh::crypto::{
    Curve25519Kex, OpenSshChaCha20Poly1305, derive_key, encode_ed25519_public_key, sign_ed25519,
    verify_ed25519,
};
use fgit_ssh::session::{DEFAULT_MAX_PACKET_SIZE, KEX_STRICT_CLIENT, SERVER_IDENTIFICATION, msg};
use fgit_ssh::wire::{WireReader, WireWriter, decode_cleartext_packet, encode_cleartext_packet};
use fgit_ssh::{SigningKey, SshGitService};
use fgit_types::{GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RepositoryId, TenantId};
use fgit_wire::smart_http::{BodyDecoder, BodyFraming, HttpLimits};
use fgit_wire::{Packet, PktLineDecoder, WireLimits, encode_packets};

const TOKEN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static NEXT: AtomicU64 = AtomicU64::new(1);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fg-warmup-e2e-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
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

fn base_config(scratch: &Scratch, format: GitHashAlgorithm) -> NodeConfig {
    NodeConfig::new(
        scratch.0.clone(),
        TenantId::from_bytes([0xd1; 16]),
        RepositoryId::from_bytes([0xd2; 16]),
    )
    .with_object_format(format)
    .with_git_daemon_session_timeout(
        GitDaemonSessionTimeout::try_new(Duration::from_secs(30)).unwrap(),
    )
}

fn object_header(kind: u8, size: usize) -> Vec<u8> {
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

fn commit_pack(
    format: GitHashAlgorithm,
    parent: Option<GitOid>,
    blob: &[u8],
    message: &str,
) -> (GitOid, Vec<u8>) {
    let blob_id = git_object_id(format, GitObjectKind::Blob, blob);
    let mut tree = b"100644 README\0".to_vec();
    tree.extend_from_slice(blob_id.as_bytes());
    let tree_id = git_object_id(format, GitObjectKind::Tree, &tree);
    let parent_line = parent
        .map(|oid| format!("parent {oid}\n"))
        .unwrap_or_default();
    let commit = format!(
        "tree {tree_id}\n{parent_line}author Warmup <warmup@example.test> 1 +0000\ncommitter Warmup <warmup@example.test> 1 +0000\n\n{message}\n"
    )
    .into_bytes();
    let commit_id = git_object_id(format, GitObjectKind::Commit, &commit);
    let mut pack = b"PACK\0\0\0\x02\0\0\0\x03".to_vec();
    for (kind, body) in [(1_u8, commit.as_slice()), (2, tree.as_slice()), (3, blob)] {
        pack.extend_from_slice(&object_header(kind, body.len()));
        pack.extend_from_slice(&stored_zlib(body));
    }
    let checksum = match format {
        GitHashAlgorithm::Sha1 => sha1_digest(&pack).to_vec(),
        GitHashAlgorithm::Sha256 => sha256_digest(&pack).to_vec(),
    };
    pack.extend_from_slice(&checksum);
    (commit_id, pack)
}

fn zero_oid(format: GitHashAlgorithm) -> GitOid {
    GitOid::from_hex(format, &"0".repeat(format.digest_len() * 2)).unwrap()
}

fn http_exchange(address: SocketAddr, request: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream.write_all(request).unwrap();
    let mut response = Vec::new();
    (&mut stream)
        .take(4 * 1024 * 1024)
        .read_to_end(&mut response)
        .unwrap();
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("complete HTTP response");
    let head = std::str::from_utf8(&response[..split]).unwrap().to_owned();
    let wire = &response[split + 4..];
    let body = if head.contains("Transfer-Encoding: chunked") {
        let mut decoder = BodyDecoder::new(BodyFraming::Chunked, HttpLimits::default()).unwrap();
        let mut decoded = Vec::new();
        let mut cursor = 0;
        while cursor < wire.len() {
            let step = decoder.push(&wire[cursor..]).unwrap();
            assert!(step.consumed > 0);
            cursor += step.consumed;
            decoded.extend_from_slice(step.data);
        }
        decoder.finish().unwrap();
        decoded
    } else if let Some(length) = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .and_then(|value| value.trim().parse::<usize>().ok())
    {
        assert_eq!(wire.len(), length);
        wire.to_vec()
    } else {
        wire.to_vec()
    };
    (head, body)
}

fn http_push_commit(address: SocketAddr, route: &str, old: GitOid, new: GitOid, pack: &[u8]) {
    let command = format!("{old} {new} refs/heads/main\0report-status\n").into_bytes();
    let mut body = encode_packets(
        &[Packet::Data(command), Packet::Flush],
        &WireLimits::default(),
    )
    .unwrap();
    body.extend_from_slice(pack);
    let mut request = format!(
        "POST {route}/git-receive-pack HTTP/1.1\r\nHost: loopback\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    let (head, response) = http_exchange(address, &request);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.contains("unpack ok") && text.contains("ok refs/heads/main"),
        "unexpected push response: {text}"
    );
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
    let mut request = format!(
        "POST {route}/git-upload-pack HTTP/1.1\r\nHost: loopback\r\nAuthorization: Bearer {TOKEN}\r\nGit-Protocol: version=2\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    let (head, response) = http_exchange(address, &request);
    (head, String::from_utf8_lossy(&response).into_owned())
}

fn populate_repository(scratch: &Scratch, format: GitHashAlgorithm) -> GitOid {
    let config = base_config(scratch, format);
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
            PrincipalId::from_bytes([0xd3; 16]),
            true,
            &|| Ok(stop_child.load(Ordering::Acquire)),
        )
        .unwrap();
        node.shutdown().unwrap();
    });
    let (commit_id, pack) = commit_pack(format, None, b"initial warmup payload\n", "initial");
    http_push_commit(address, &route, zero_oid(format), commit_id, &pack);
    stop.store(true, Ordering::Release);
    server.join().unwrap();
    commit_id
}

fn wait_for_warmed(node: &OneNode, expected: u64) -> VisibleProjectionCacheStats {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let stats = node.upload_visibility_cache_detailed_stats();
        if stats.warmed >= expected {
            return stats;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for warmed >= {expected}, observed {stats:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn http_startup_warmup_answers_first_ls_remote_from_cache_vs_disabled() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let tip = populate_repository(&scratch, format);

        for warmup_enabled in [true, false] {
            let config =
                base_config(&scratch, format).with_upload_visibility_warmup(warmup_enabled);
            let mut node = OneNode::open_existing(config.clone()).unwrap();
            node.bring_into_service_at_current_head().unwrap();
            let route =
                String::from_utf8(node.git_daemon_repository_path().as_bytes().to_vec()).unwrap();
            let observer = OneNode::open_existing(config).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_child = Arc::clone(&stop);

            let server = thread::spawn(move || {
                let receipt = node
                    .serve_smart_http_until_stopped(
                        &listener,
                        4,
                        sha256_digest(TOKEN.as_bytes()),
                        PrincipalId::from_bytes([0xd3; 16]),
                        false,
                        &|| Ok(stop_child.load(Ordering::Acquire)),
                    )
                    .unwrap();
                node.shutdown().unwrap();
                receipt
            });

            if warmup_enabled {
                let stats = wait_for_warmed(&observer, 1);
                assert_eq!(stats.reused, 0);
                assert_eq!(stats.computed, 0);
                assert_eq!(stats.warmed, 1);
            } else {
                thread::sleep(Duration::from_millis(50));
                assert_eq!(
                    observer.upload_visibility_cache_detailed_stats(),
                    VisibleProjectionCacheStats::default()
                );
            }

            let (head, body) = http_v2_ls_refs(address, &route);
            assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
            assert!(
                body.contains(&format!("{tip} refs/heads/main")),
                "expected {tip} in ls-refs body: {body}"
            );

            let after = observer.upload_visibility_cache_detailed_stats();
            if warmup_enabled {
                assert_eq!(
                    after,
                    VisibleProjectionCacheStats {
                        reused: 1,
                        computed: 0,
                        warmed: 1,
                        single_flight_waits: 0,
                    },
                    "first public ls-refs after startup warm-up must reuse the warmed projection"
                );
            } else {
                assert_eq!(
                    after,
                    VisibleProjectionCacheStats {
                        reused: 0,
                        computed: 1,
                        warmed: 0,
                        single_flight_waits: 0,
                    },
                    "with warm-up disabled the first public ls-refs computes in the session"
                );
            }

            stop.store(true, Ordering::Release);
            let receipt = server.join().unwrap();
            assert_eq!(receipt.completed_sessions(), 1);
            assert_eq!(receipt.refused_sessions(), 0);
            observer.shutdown().unwrap();
        }
    }
}

#[test]
fn guarded_git_daemon_startup_warmup_answers_first_discovery_from_cache_vs_disabled() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let tip = populate_repository(&scratch, format);

        for warmup_enabled in [true, false] {
            let config =
                base_config(&scratch, format).with_upload_visibility_warmup(warmup_enabled);
            let mut node = OneNode::open_existing(config.clone()).unwrap();
            node.bring_into_service_at_current_head().unwrap();
            let route =
                String::from_utf8(node.git_daemon_repository_path().as_bytes().to_vec()).unwrap();
            let observer = OneNode::open_existing(config).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_child = Arc::clone(&stop);

            let server = thread::spawn(move || {
                let receipt = node
                    .serve_guarded_git_daemon_until_stopped(listener, 2, &|| {
                        Ok(stop_child.load(Ordering::Acquire))
                    })
                    .unwrap();
                node.shutdown().unwrap();
                receipt
            });

            if warmup_enabled {
                let stats = wait_for_warmed(&observer, 1);
                assert_eq!(stats.warmed, 1);
                assert_eq!(stats.computed, 0);
            } else {
                thread::sleep(Duration::from_millis(50));
                assert_eq!(
                    observer.upload_visibility_cache_detailed_stats(),
                    VisibleProjectionCacheStats::default()
                );
            }

            let mut stream = TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            let greeting = format!("git-upload-pack {route}\0host=localhost\0").into_bytes();
            let encoded =
                encode_packets(&[Packet::Data(greeting)], &WireLimits::default()).unwrap();
            stream.write_all(&encoded).unwrap();

            let mut decoder = PktLineDecoder::new(WireLimits::default()).unwrap();
            let mut advertised = Vec::new();
            let mut buf = [0_u8; 4096];
            let mut saw_flush = false;
            while !saw_flush {
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0, "unexpected EOF before discovery flush");
                for packet in decoder.push(&buf[..n]).unwrap() {
                    match packet {
                        Packet::Data(data) => advertised.push(data),
                        Packet::Flush => {
                            saw_flush = true;
                            break;
                        }
                        Packet::Delimiter | Packet::ResponseEnd => {}
                    }
                }
            }
            stream.write_all(b"0000").unwrap();
            let _ = stream.shutdown(Shutdown::Write);
            let mut sink = Vec::new();
            let _ = stream.read_to_end(&mut sink);
            let combined: Vec<u8> = advertised.into_iter().flatten().collect();
            let text = String::from_utf8_lossy(&combined);
            assert!(
                text.contains(&format!("{tip} refs/heads/main")),
                "expected {tip} in git:// discovery: {text}"
            );

            let after = observer.upload_visibility_cache_detailed_stats();
            if warmup_enabled {
                assert_eq!(
                    after,
                    VisibleProjectionCacheStats {
                        reused: 1,
                        computed: 0,
                        warmed: 1,
                        single_flight_waits: 0,
                    }
                );
            } else {
                assert_eq!(
                    after,
                    VisibleProjectionCacheStats {
                        reused: 0,
                        computed: 1,
                        warmed: 0,
                        single_flight_waits: 0,
                    }
                );
            }

            stop.store(true, Ordering::Release);
            let receipt = server.join().unwrap();
            assert_eq!(receipt.completed_sessions(), 1);
            observer.shutdown().unwrap();
        }
    }
}

const CLIENT_IDENT: &[u8] = b"SSH-2.0-FrankenGit-Warmup-Test\r\n";
const CLIENT_CHANNEL: u32 = 41;

fn ssh_clear_packet(stream: &mut TcpStream) -> Vec<u8> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length).unwrap();
    let count = u32::from_be_bytes(length) as usize;
    assert!(count <= 64 * 1024);
    let mut bytes = vec![0_u8; count + 4];
    bytes[..4].copy_from_slice(&length);
    stream.read_exact(&mut bytes[4..]).unwrap();
    decode_cleartext_packet(&bytes).unwrap().to_vec()
}

fn ssh_upload_pack_discovery(
    address: SocketAddr,
    host_seed: u8,
    key_seed: u8,
    path: &str,
) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut ident = Vec::new();
    while !ident.ends_with(b"\r\n") {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).unwrap();
        ident.push(byte[0]);
    }
    assert_eq!(ident, format!("{SERVER_IDENTIFICATION}\r\n").as_bytes());
    stream.write_all(CLIENT_IDENT).unwrap();
    let server_kex = ssh_clear_packet(&mut stream);
    assert_eq!(server_kex[0], msg::KEXINIT);
    let mut client_kex = WireWriter::new();
    client_kex.write_u8(msg::KEXINIT);
    client_kex.write_raw(&[0x5a; 16]);
    client_kex.write_name_list(&["curve25519-sha256", KEX_STRICT_CLIENT]);
    client_kex.write_name_list(&["ssh-ed25519"]);
    for _ in 0..2 {
        client_kex.write_name_list(&["chacha20-poly1305@openssh.com"]);
    }
    for _ in 0..4 {
        client_kex.write_name_list(&["none"]);
    }
    for _ in 0..2 {
        client_kex.write_name_list(&[]);
    }
    client_kex.write_bool(false);
    client_kex.write_u32(0);
    let client_kex = client_kex.into_bytes();
    stream
        .write_all(&encode_cleartext_packet(&client_kex, &[0; 16]))
        .unwrap();

    let ephemeral = Curve25519Kex::from_private_bytes([0x34; 32]);
    let mut init = WireWriter::new();
    init.write_u8(msg::KEX_ECDH_INIT);
    init.write_string(ephemeral.public_key());
    stream
        .write_all(&encode_cleartext_packet(&init.into_bytes(), &[0; 16]))
        .unwrap();
    let reply = ssh_clear_packet(&mut stream);
    assert_eq!(ssh_clear_packet(&mut stream), [msg::NEWKEYS]);
    let mut reader = WireReader::new(&reply);
    assert_eq!(reader.read_u8().unwrap(), msg::KEX_ECDH_REPLY);
    let host_blob = reader.read_string().unwrap();
    let server_public: [u8; 32] = reader.read_string().unwrap().try_into().unwrap();
    let signature = reader.read_string().unwrap();
    let shared = ephemeral.compute_shared_secret(&server_public).unwrap();
    let mut encoded_shared = WireWriter::new();
    encoded_shared.write_mpint(&shared);
    let encoded_shared = encoded_shared.into_bytes();
    let mut exchange = WireWriter::new();
    exchange.write_string(&CLIENT_IDENT[..CLIENT_IDENT.len() - 2]);
    exchange.write_string(SERVER_IDENTIFICATION.as_bytes());
    exchange.write_string(&client_kex);
    exchange.write_string(&server_kex);
    exchange.write_string(host_blob);
    exchange.write_string(ephemeral.public_key());
    exchange.write_string(&server_public);
    exchange.write_raw(&encoded_shared);
    let hash = sha256_digest(&exchange.into_bytes());
    let host = SigningKey::from_bytes(&[host_seed; 32]);
    verify_ed25519(&host.verifying_key().to_bytes(), &hash, signature).unwrap();
    let outbound: [u8; 64] = derive_key(&encoded_shared, &hash, b'C', &hash, 64)
        .try_into()
        .unwrap();
    let inbound: [u8; 64] = derive_key(&encoded_shared, &hash, b'D', &hash, 64)
        .try_into()
        .unwrap();
    stream
        .write_all(&encode_cleartext_packet(&[msg::NEWKEYS], &[0; 16]))
        .unwrap();
    let mut out_cipher = OpenSshChaCha20Poly1305::new_with_sequence(&outbound, 0);
    let mut in_cipher = OpenSshChaCha20Poly1305::new_with_sequence(&inbound, 0);
    let send = |stream: &mut TcpStream, cipher: &mut OpenSshChaCha20Poly1305, payload: &[u8]| {
        stream
            .write_all(&cipher.encrypt_packet(payload, &[0; 16]))
            .unwrap();
    };
    let recv = |stream: &mut TcpStream, cipher: &mut OpenSshChaCha20Poly1305| -> Vec<u8> {
        let mut length = [0_u8; 4];
        stream.read_exact(&mut length).unwrap();
        let count = cipher.decrypt_packet_length(&length) as usize;
        let mut bytes = vec![0_u8; 4 + count + 16];
        bytes[..4].copy_from_slice(&length);
        stream.read_exact(&mut bytes[4..]).unwrap();
        cipher.decrypt_packet(&bytes).unwrap()
    };

    let mut svc = WireWriter::new();
    svc.write_u8(msg::SERVICE_REQUEST);
    svc.write_utf8("ssh-userauth");
    send(&mut stream, &mut out_cipher, &svc.into_bytes());
    assert_eq!(recv(&mut stream, &mut in_cipher)[0], msg::SERVICE_ACCEPT);

    let key = SigningKey::from_bytes(&[key_seed; 32]);
    let blob = encode_ed25519_public_key(&key.verifying_key().to_bytes());
    let sig = sign_ed25519(
        &key,
        &build_userauth_signature_preimage(&hash, "git", "ssh-connection", &blob),
    );
    let mut auth = WireWriter::new();
    auth.write_u8(msg::USERAUTH_REQUEST);
    auth.write_utf8("git");
    auth.write_utf8("ssh-connection");
    auth.write_utf8("publickey");
    auth.write_bool(true);
    auth.write_utf8("ssh-ed25519");
    auth.write_string(&blob);
    auth.write_string(&sig);
    send(&mut stream, &mut out_cipher, &auth.into_bytes());
    assert_eq!(recv(&mut stream, &mut in_cipher), [msg::USERAUTH_SUCCESS]);

    let mut open = WireWriter::new();
    open.write_u8(msg::CHANNEL_OPEN);
    open.write_utf8("session");
    open.write_u32(CLIENT_CHANNEL);
    open.write_u32(2 * 1024 * 1024);
    open.write_u32(DEFAULT_MAX_PACKET_SIZE);
    send(&mut stream, &mut out_cipher, &open.into_bytes());
    let conf = recv(&mut stream, &mut in_cipher);
    let mut reader = WireReader::new(&conf);
    assert_eq!(reader.read_u8().unwrap(), msg::CHANNEL_OPEN_CONFIRMATION);
    assert_eq!(reader.read_u32().unwrap(), CLIENT_CHANNEL);
    let remote_channel = reader.read_u32().unwrap();

    let mut exec = WireWriter::new();
    exec.write_u8(msg::CHANNEL_REQUEST);
    exec.write_u32(remote_channel);
    exec.write_utf8("exec");
    exec.write_bool(true);
    exec.write_utf8(&format!("{} '{path}'", SshGitService::UploadPack));
    send(&mut stream, &mut out_cipher, &exec.into_bytes());
    assert_eq!(recv(&mut stream, &mut in_cipher)[0], msg::CHANNEL_SUCCESS);

    let mut data = Vec::new();
    for _ in 0..64 {
        let pkt = recv(&mut stream, &mut in_cipher);
        let mut r = WireReader::new(&pkt);
        let kind = r.read_u8().unwrap();
        assert_eq!(r.read_u32().unwrap(), CLIENT_CHANNEL);
        if kind == msg::CHANNEL_WINDOW_ADJUST {
            continue;
        }
        assert_eq!(kind, msg::CHANNEL_DATA);
        data.extend_from_slice(r.read_string().unwrap());
        if data.ends_with(b"0000") {
            break;
        }
    }

    let mut done = WireWriter::new();
    done.write_u8(msg::CHANNEL_DATA);
    done.write_u32(remote_channel);
    done.write_string(b"0000");
    send(&mut stream, &mut out_cipher, &done.into_bytes());
    let mut eof = WireWriter::new();
    eof.write_u8(msg::CHANNEL_EOF);
    eof.write_u32(remote_channel);
    send(&mut stream, &mut out_cipher, &eof.into_bytes());

    for _ in 0..64 {
        let pkt = recv(&mut stream, &mut in_cipher);
        let mut r = WireReader::new(&pkt);
        let kind = r.read_u8().unwrap();
        assert_eq!(r.read_u32().unwrap(), CLIENT_CHANNEL);
        if kind == msg::CHANNEL_CLOSE {
            let mut close = WireWriter::new();
            close.write_u8(msg::CHANNEL_CLOSE);
            close.write_u32(remote_channel);
            send(&mut stream, &mut out_cipher, &close.into_bytes());
            break;
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

#[test]
fn ssh_startup_warmup_answers_first_discovery_from_cache_vs_disabled() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let tip = populate_repository(&scratch, format);
        let host_seed = 0x19;
        let client_seed = 0x29;

        for warmup_enabled in [true, false] {
            let config =
                base_config(&scratch, format).with_upload_visibility_warmup(warmup_enabled);
            let mut node = OneNode::open_existing(config.clone()).unwrap();
            node.bring_into_service_at_current_head().unwrap();
            let repo_id = node.repository_id();
            let route = format!("{repo_id}.git");
            let observer = OneNode::open_existing(config).unwrap();

            let route_digest = sha256_digest(route.as_bytes());
            let mut route_repo_bytes = [0_u8; 16];
            route_repo_bytes.copy_from_slice(&route_digest[..16]);
            let route_repo_id = RepositoryId::from_bytes(route_repo_bytes);
            let key_bytes = SigningKey::from_bytes(&[client_seed; 32])
                .verifying_key()
                .to_bytes();
            let principal = PrincipalId::from_bytes([0xd4; 16]);
            let bindings = vec![
                DeployKeyBinding::register(
                    repo_id,
                    principal,
                    fgit_crypto::VerifyingKey::from_bytes(key_bytes),
                    &[DeployKeyScope::Read],
                )
                .unwrap(),
                DeployKeyBinding::register(
                    route_repo_id,
                    principal,
                    fgit_crypto::VerifyingKey::from_bytes(key_bytes),
                    &[DeployKeyScope::Read],
                )
                .unwrap(),
            ];

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_child = Arc::clone(&stop);
            let server = thread::spawn(move || {
                let receipt = node
                    .serve_ssh_until_stopped(
                        listener,
                        2,
                        SigningKey::from_bytes(&[host_seed; 32]),
                        bindings,
                        false,
                        &|| Ok(stop_child.load(Ordering::Acquire)),
                    )
                    .unwrap();
                node.shutdown().unwrap();
                receipt
            });

            if warmup_enabled {
                let stats = wait_for_warmed(&observer, 1);
                assert_eq!(stats.warmed, 1);
                assert_eq!(stats.computed, 0);
            } else {
                thread::sleep(Duration::from_millis(50));
                assert_eq!(
                    observer.upload_visibility_cache_detailed_stats(),
                    VisibleProjectionCacheStats::default()
                );
            }

            let adv = ssh_upload_pack_discovery(address, host_seed, client_seed, &route);
            assert!(
                adv.contains(&format!("{tip} refs/heads/main")),
                "expected {tip} in SSH discovery: {adv}"
            );

            let after = observer.upload_visibility_cache_detailed_stats();
            if warmup_enabled {
                assert_eq!(
                    after,
                    VisibleProjectionCacheStats {
                        reused: 1,
                        computed: 0,
                        warmed: 1,
                        single_flight_waits: 0,
                    }
                );
            } else {
                assert_eq!(
                    after,
                    VisibleProjectionCacheStats {
                        reused: 0,
                        computed: 1,
                        warmed: 0,
                        single_flight_waits: 0,
                    }
                );
            }

            stop.store(true, Ordering::Release);
            let receipt = server.join().unwrap();
            assert_eq!(receipt.completed_sessions(), 1);
            observer.shutdown().unwrap();
        }
    }
}

#[test]
fn http_head_change_push_triggers_rewarm_and_next_ls_remote_reuses() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let tip1 = populate_repository(&scratch, format);
        let config = base_config(&scratch, format).with_upload_visibility_warmup(true);
        let mut node = OneNode::open_existing(config.clone()).unwrap();
        node.bring_into_service_at_current_head().unwrap();
        let route =
            String::from_utf8(node.git_daemon_repository_path().as_bytes().to_vec()).unwrap();
        let observer = OneNode::open_existing(config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_child = Arc::clone(&stop);

        let server = thread::spawn(move || {
            let receipt = node
                .serve_smart_http_until_stopped(
                    &listener,
                    4,
                    sha256_digest(TOKEN.as_bytes()),
                    PrincipalId::from_bytes([0xd3; 16]),
                    true,
                    &|| Ok(stop_child.load(Ordering::Acquire)),
                )
                .unwrap();
            node.shutdown().unwrap();
            receipt
        });

        wait_for_warmed(&observer, 1);
        let (head1, body1) = http_v2_ls_refs(address, &route);
        assert!(head1.starts_with("HTTP/1.1 200 OK"), "{head1}");
        assert!(body1.contains(&format!("{tip1} refs/heads/main")));
        assert_eq!(
            observer.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats {
                reused: 1,
                computed: 0,
                warmed: 1,
                single_flight_waits: 0,
            }
        );

        // Push a second commit through the live HTTP server -> head changes ->
        // background warm-up automatically performs one seeded re-walk.
        let (tip2, pack2) = commit_pack(format, Some(tip1), b"second commit payload\n", "second");
        http_push_commit(address, &route, tip1, tip2, &pack2);

        let stats_after_push = wait_for_warmed(&observer, 2);
        assert_eq!(stats_after_push.warmed, 2);
        assert_eq!(stats_after_push.computed, 0);

        let (head2, body2) = http_v2_ls_refs(address, &route);
        assert!(head2.starts_with("HTTP/1.1 200 OK"), "{head2}");
        assert!(body2.contains(&format!("{tip2} refs/heads/main")));
        assert_eq!(
            observer.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats {
                reused: 2,
                computed: 0,
                warmed: 2,
                single_flight_waits: 0,
            },
            "ls-refs after a push must reuse the head-change re-warmed projection"
        );

        stop.store(true, Ordering::Release);
        let receipt = server.join().unwrap();
        assert_eq!(receipt.refused_sessions(), 0);
        observer.shutdown().unwrap();
    }
}

#[test]
fn http_budget_refused_warmup_publishes_nothing_and_listener_stays_healthy() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let tip = populate_repository(&scratch, format);
        let tight_config = base_config(&scratch, format)
            .with_upload_visibility_warmup(true)
            .with_upload_visible_graph_edges(1)
            .unwrap();
        let mut node = OneNode::open_existing(tight_config.clone()).unwrap();
        node.bring_into_service_at_current_head().unwrap();
        let route =
            String::from_utf8(node.git_daemon_repository_path().as_bytes().to_vec()).unwrap();
        let observer = OneNode::open_existing(tight_config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_child = Arc::clone(&stop);

        let server = thread::spawn(move || {
            let receipt = node
                .serve_smart_http_until_stopped(
                    &listener,
                    2,
                    sha256_digest(TOKEN.as_bytes()),
                    PrincipalId::from_bytes([0xd3; 16]),
                    false,
                    &|| Ok(stop_child.load(Ordering::Acquire)),
                )
                .unwrap();
            node.shutdown().unwrap();
            receipt
        });

        // Allow startup warm-up to run and be refused by the 1-edge ceiling.
        thread::sleep(Duration::from_millis(150));
        assert_eq!(
            observer.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats::default(),
            "budget-refused warm-up must publish nothing"
        );

        // Listener remains healthy and serves the client request, enforcing the
        // exact same 1-edge ResourceBudgetExceeded refusal (HTTP 503) rather
        // than crashing or reusing any partial state from the failed warm-up.
        let get_req = format!(
            "GET {route}/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: loopback\r\nAuthorization: Bearer {TOKEN}\r\nGit-Protocol: version=2\r\n\r\n"
        );
        let (head, _body) = http_exchange(address, get_req.as_bytes());
        assert!(
            head.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{head}"
        );
        assert_eq!(
            observer.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats {
                reused: 0,
                computed: 1,
                warmed: 0,
                single_flight_waits: 0,
            },
            "client session must compute fresh and never reuse a refused warm-up"
        );

        stop.store(true, Ordering::Release);
        let receipt = server.join().unwrap();
        assert_eq!(receipt.completed_sessions(), 0);
        assert_eq!(receipt.refused_sessions(), 1);
        observer.shutdown().unwrap();

        // A server opened with normal limits computes normally on the same root.
        let normal_config = base_config(&scratch, format).with_upload_visibility_warmup(false);
        let mut normal_node = OneNode::open_existing(normal_config.clone()).unwrap();
        normal_node.bring_into_service_at_current_head().unwrap();
        let normal_observer = OneNode::open_existing(normal_config).unwrap();
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let address2 = listener2.local_addr().unwrap();
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop2_child = Arc::clone(&stop2);
        let server2 = thread::spawn(move || {
            let receipt = normal_node
                .serve_smart_http_until_stopped(
                    &listener2,
                    2,
                    sha256_digest(TOKEN.as_bytes()),
                    PrincipalId::from_bytes([0xd3; 16]),
                    false,
                    &|| Ok(stop2_child.load(Ordering::Acquire)),
                )
                .unwrap();
            normal_node.shutdown().unwrap();
            receipt
        });
        let (head2, body2) = http_v2_ls_refs(address2, &route);
        assert!(head2.starts_with("HTTP/1.1 200 OK"), "{head2}");
        assert!(body2.contains(&format!("{tip} refs/heads/main")));
        assert_eq!(
            normal_observer.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats {
                reused: 0,
                computed: 1,
                warmed: 0,
                single_flight_waits: 0,
            }
        );
        stop2.store(true, Ordering::Release);
        server2.join().unwrap();
        normal_observer.shutdown().unwrap();
    }
}
