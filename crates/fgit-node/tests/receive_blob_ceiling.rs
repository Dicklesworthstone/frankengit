#![forbid(unsafe_code)]
//! Pushes of blobs above the 32 MiB receive default through real smart HTTP
//! framing, native pack quarantine, staging and durable authority
//! (frankengit-8llu). Packs are written here byte by byte, so each push holds
//! exactly the full objects, in-pack OFS deltas and thin REF deltas it names.
//! Tags intentionally point at blob roots, as in `smart_http_receive`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::{AdmissionLimits, AdmissionResult};
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id, sha1_digest, sha256_digest};
use fgit_node::{LoopbackReceiveSession, NodeConfig, NodeSmartHttpRefusal, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RefName, RepositoryId,
    TenantId,
};
use fgit_wire::smart_http::{HttpLimits, parse_head};
use fgit_wire::{Packet, WireLimits, encode_packets};

const MIB: usize = 1 << 20;
/// The receive envelope's default per-object bound.
const DEFAULT_OBJECT_BYTES: usize = 32 * MIB;
/// A blob just above that default, like asupersync's 35 MiB issue export.
const LARGE: usize = DEFAULT_OBJECT_BYTES + 4096;
const CEILING: usize = 64 * MIB;

const KIND_COMMIT: u8 = 1;
const KIND_TREE: u8 = 2;
const KIND_BLOB: u8 = 3;
const KIND_OFS_DELTA: u8 = 6;
const KIND_REF_DELTA: u8 = 7;

static NEXT: AtomicU64 = AtomicU64::new(1);

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!(
            "frankengit-receive-blob-ceiling-{}-{sequence}",
            std::process::id()
        )))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(scratch: &Scratch, format: GitHashAlgorithm, ceiling: Option<usize>) -> NodeConfig {
    let config = NodeConfig::new(
        scratch.0.clone(),
        TenantId::from_bytes([0xb1; 16]),
        RepositoryId::from_bytes([0xb2; 16]),
    )
    .with_object_format(format);
    match ceiling {
        Some(bytes) => config.with_git_daemon_receive_blob_limit(bytes).unwrap(),
        None => config,
    }
}

fn serving(config: NodeConfig) -> OneNode {
    let (mut node, _) = OneNode::init(config).expect("node initializes");
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    node
}

fn session(key: &[u8]) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        PrincipalId::from_bytes([0xb3; 16]),
        IdempotencyKey::new(key.to_vec()).unwrap(),
    )
}

fn refs(node: &OneNode) -> BTreeMap<RefName, GitOid> {
    node.runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .expect("canonical head materializes")
        .snapshot()
        .refs
        .clone()
}

fn tag(name: &str) -> RefName {
    RefName::try_new(format!("refs/tags/{name}").as_bytes()).unwrap()
}

/// One smart HTTP receive-pack POST of `commands` and `pack`, answered into
/// `output` exactly as the serving process would answer it.
fn post(
    node: &OneNode,
    key: &[u8],
    body: &[u8],
    output: &mut Vec<u8>,
) -> Result<AdmissionResult, NodeSmartHttpRefusal> {
    let route = std::str::from_utf8(node.git_daemon_repository_path().as_bytes()).unwrap();
    let header = format!(
        "POST {route}/git-receive-pack HTTP/1.1\r\nHost: loopback\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let head = parse_head(&header, HttpLimits::default()).unwrap().unwrap();
    node.smart_http_receive_rpc_in(
        &head,
        &session(key),
        body,
        HttpLimits::default(),
        AdmissionLimits::default(),
        &mut || true,
        output,
    )
}

/// Creates each `refs/tags/<name>` at its object, then appends `pack`.
fn push_body(format: GitHashAlgorithm, creates: &[(&str, GitOid)], pack: &[u8]) -> Vec<u8> {
    let zero = "0".repeat(format.digest_len() * 2);
    let name = match format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    };
    let mut packets = Vec::new();
    for (index, (tag, oid)) in creates.iter().enumerate() {
        let mut line = format!("{zero} {oid} refs/tags/{tag}");
        if index == 0 {
            let _ = std::fmt::Write::write_fmt(
                &mut line,
                format_args!("\0report-status object-format={name}"),
            );
        }
        packets.push(Packet::Data(line.into_bytes()));
    }
    packets.push(Packet::Flush);
    let mut body = encode_packets(&packets, &WireLimits::default()).unwrap();
    body.extend_from_slice(pack);
    body
}

fn assert_committed(outcome: &AdmissionResult, commands: usize) {
    assert_eq!(outcome.commands.len(), commands);
    for command in &outcome.commands {
        assert!(
            matches!(command.terminal.outcome, DecisionOutcome::Committed { .. }),
            "{:?}",
            command.terminal.outcome
        );
    }
}

/// The 200 receive-pack body a stock client prints as `fatal: remote error`.
fn assert_refused_as_oversize(
    result: Result<AdmissionResult, NodeSmartHttpRefusal>,
    output: &[u8],
    limit: usize,
) {
    assert!(result.is_err(), "{result:?}");
    let expected = format!(
        "ERR push carries an object larger than this server's receive limit of {limit} bytes \
         (fg serve --receive-max-blob-mib raises it for blobs); no ref decision was attempted"
    );
    assert!(
        output.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{}",
        String::from_utf8_lossy(output)
    );
    assert!(
        output
            .windows(expected.len())
            .any(|window| window == expected.as_bytes()),
        "{}",
        String::from_utf8_lossy(output)
    );
}

/// Deterministic incompressible content: a large blob costs its full size.
fn content(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut bytes = Vec::with_capacity(length + 8);
    while bytes.len() < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(length);
    bytes
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1_u32, 0_u32);
    for chunk in data.chunks(5552) {
        for byte in chunk {
            a += u32::from(*byte);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

/// A zlib stream of stored DEFLATE blocks: exact and cheap to inflate.
fn zlib(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 65_535 * 5 + 16);
    out.extend_from_slice(&[0x78, 0x01]);
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    }
    let mut blocks = data.chunks(65_535).peekable();
    while let Some(block) = blocks.next() {
        out.push(u8::from(blocks.peek().is_none()));
        let length = u16::try_from(block.len()).unwrap();
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn varint(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap();
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

enum Op<'a> {
    Copy { offset: usize, length: usize },
    Insert(&'a [u8]),
}

/// A native delta program over `base`, and the object it reconstructs.
fn delta(base: &[u8], ops: &[Op<'_>]) -> (Vec<u8>, Vec<u8>) {
    let mut result = Vec::new();
    let mut program = Vec::new();
    for op in ops {
        match op {
            Op::Copy { offset, length } => {
                let mut done = 0;
                while done < *length {
                    let size = (*length - done).min(0x00ff_ffff);
                    let start = offset + done;
                    let mut code = 0x80_u8;
                    let mut arguments = Vec::new();
                    for index in 0..4 {
                        let byte = u8::try_from((start >> (8 * index)) & 0xff).unwrap();
                        if byte != 0 {
                            code |= 1 << index;
                            arguments.push(byte);
                        }
                    }
                    for index in 0..3 {
                        let byte = u8::try_from((size >> (8 * index)) & 0xff).unwrap();
                        if byte != 0 {
                            code |= 1 << (4 + index);
                            arguments.push(byte);
                        }
                    }
                    program.push(code);
                    program.extend_from_slice(&arguments);
                    result.extend_from_slice(&base[start..start + size]);
                    done += size;
                }
            }
            Op::Insert(bytes) => {
                for piece in bytes.chunks(127) {
                    program.push(u8::try_from(piece.len()).unwrap());
                    program.extend_from_slice(piece);
                    result.extend_from_slice(piece);
                }
            }
        }
    }
    let mut header = Vec::new();
    varint(base.len(), &mut header);
    varint(result.len(), &mut header);
    header.extend_from_slice(&program);
    (header, result)
}

struct Pack {
    format: GitHashAlgorithm,
    bytes: Vec<u8>,
    count: u32,
}

impl Pack {
    fn new(format: GitHashAlgorithm) -> Self {
        Self {
            format,
            bytes: b"PACK\0\0\0\x02\0\0\0\0".to_vec(),
            count: 0,
        }
    }

    fn header(&mut self, kind: u8, size: usize) -> usize {
        let offset = self.bytes.len();
        let mut byte = (kind << 4) | u8::try_from(size & 0x0f).unwrap();
        let mut rest = size >> 4;
        while rest != 0 {
            self.bytes.push(byte | 0x80);
            byte = u8::try_from(rest & 0x7f).unwrap();
            rest >>= 7;
        }
        self.bytes.push(byte);
        self.count += 1;
        offset
    }

    fn full(&mut self, kind: u8, body: &[u8]) -> usize {
        let offset = self.header(kind, body.len());
        self.bytes.extend_from_slice(&zlib(body));
        offset
    }

    fn ofs_delta(&mut self, base_offset: usize, program: &[u8]) -> usize {
        let offset = self.header(KIND_OFS_DELTA, program.len());
        let mut distance = offset - base_offset;
        let mut encoded = vec![u8::try_from(distance & 0x7f).unwrap()];
        distance >>= 7;
        while distance != 0 {
            distance -= 1;
            encoded.push(0x80 | u8::try_from(distance & 0x7f).unwrap());
            distance >>= 7;
        }
        encoded.reverse();
        self.bytes.extend_from_slice(&encoded);
        self.bytes.extend_from_slice(&zlib(program));
        offset
    }

    fn ref_delta(&mut self, base: GitOid, program: &[u8]) -> usize {
        let offset = self.header(KIND_REF_DELTA, program.len());
        self.bytes.extend_from_slice(base.as_bytes());
        self.bytes.extend_from_slice(&zlib(program));
        offset
    }

    fn finish(mut self) -> Vec<u8> {
        self.bytes[8..12].copy_from_slice(&self.count.to_be_bytes());
        let trailer = match self.format {
            GitHashAlgorithm::Sha1 => sha1_digest(&self.bytes).to_vec(),
            GitHashAlgorithm::Sha256 => sha256_digest(&self.bytes).to_vec(),
        };
        self.bytes.extend_from_slice(&trailer);
        self.bytes
    }
}

fn blob_id(format: GitHashAlgorithm, body: &[u8]) -> GitOid {
    git_object_id(format, GitObjectKind::Blob, body)
}

/// Reads a stored blob back through the bounded, verifying blob stream.
fn read_blob(node: &OneNode, id: GitOid) -> Vec<u8> {
    let mut stream = node
        .open_git_blob_stream(id, u64::try_from(CEILING).unwrap())
        .expect("the received blob is stored");
    let mut body = Vec::new();
    let mut buffer = vec![0_u8; 1 << 16];
    loop {
        let read = stream.read_tentative(&mut buffer).unwrap();
        if read == 0 {
            break;
        }
        body.extend_from_slice(&buffer[..read]);
    }
    assert!(
        stream.is_verified(),
        "native identity and commitment verify"
    );
    body
}

/// The three large blobs of one history: A, B an edit of A, C an edit of B.
struct History {
    a: Vec<u8>,
    b: Vec<u8>,
    b_program: Vec<u8>,
    c: Vec<u8>,
    c_program: Vec<u8>,
}

fn history() -> History {
    let a = content(1, LARGE);
    let half = a.len() / 2;
    let (b_program, b) = delta(
        &a,
        &[
            Op::Copy {
                offset: 0,
                length: half,
            },
            Op::Insert(b"an edit in the middle of the export\n"),
            Op::Copy {
                offset: half,
                length: a.len() - half,
            },
            Op::Insert(b"{\"id\":\"appended\"}\n"),
        ],
    );
    let (c_program, c) = delta(
        &b,
        &[
            Op::Copy {
                offset: 4096,
                length: b.len() - 4096,
            },
            Op::Insert(&content(2, 1500)),
        ],
    );
    assert!(b.len() > DEFAULT_OBJECT_BYTES && c.len() > DEFAULT_OBJECT_BYTES);
    History {
        a,
        b,
        b_program,
        c,
        c_program,
    }
}

/// Push 1 carries A whole and B as an in-pack OFS delta of A; push 2 is
/// thin, carrying only C as a REF delta of the already admitted B.
fn push_history(node: &OneNode, format: GitHashAlgorithm, history: &History) -> [GitOid; 3] {
    let ids = [
        blob_id(format, &history.a),
        blob_id(format, &history.b),
        blob_id(format, &history.c),
    ];
    let mut pack = Pack::new(format);
    let a = pack.full(KIND_BLOB, &history.a);
    pack.ofs_delta(a, &history.b_program);
    let body = push_body(format, &[("a", ids[0]), ("b", ids[1])], &pack.finish());
    let mut output = Vec::new();
    let outcome = post(node, b"full-and-ofs", &body, &mut output).unwrap();
    assert_committed(&outcome, 2);

    let mut pack = Pack::new(format);
    pack.ref_delta(ids[1], &history.c_program);
    let body = push_body(format, &[("c", ids[2])], &pack.finish());
    let mut output = Vec::new();
    let outcome = post(node, b"thin-ref", &body, &mut output).unwrap();
    assert_committed(&outcome, 1);
    ids
}

/// Without a ceiling, a blob above 32 MiB is refused whether its size is
/// declared in the pack or only known once a delta is resolved, and the
/// pusher is told the limit and the flag. Nothing is placed or published.
#[test]
fn the_default_receive_bound_names_itself_for_whole_and_delta_blobs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = serving(config(&scratch, format, None));

        let whole = content(3, LARGE);
        let id = blob_id(format, &whole);
        let mut pack = Pack::new(format);
        pack.full(KIND_BLOB, &whole);
        let body = push_body(format, &[("whole", id)], &pack.finish());
        let mut output = Vec::new();
        let result = post(&node, b"whole", &body, &mut output);
        assert_refused_as_oversize(result, &output, DEFAULT_OBJECT_BYTES);
        drop(whole);

        // A 1 MiB base whose delta copies it 33 times: the pack declares only
        // a short program, so the resolver meets the bound.
        let base = content(4, MIB);
        let ops = (0..33)
            .map(|_| Op::Copy {
                offset: 0,
                length: MIB,
            })
            .collect::<Vec<_>>();
        let (program, result_body) = delta(&base, &ops);
        let base_id = blob_id(format, &base);
        let result_id = blob_id(format, &result_body);
        let mut pack = Pack::new(format);
        let offset = pack.full(KIND_BLOB, &base);
        pack.ofs_delta(offset, &program);
        let body = push_body(
            format,
            &[("base", base_id), ("result", result_id)],
            &pack.finish(),
        );
        let mut output = Vec::new();
        let result = post(&node, b"delta", &body, &mut output);
        assert_refused_as_oversize(result, &output, DEFAULT_OBJECT_BYTES);

        assert!(refs(&node).is_empty());
        for id in [id, base_id, result_id] {
            assert!(node.open_git_blob_stream(id, u64::MAX).is_err());
        }
        node.shutdown().unwrap();
    }
}

/// With the ceiling, blobs above 32 MiB are admitted whole, as in-pack OFS
/// deltas and as thin REF deltas against an admitted blob, and read back
/// byte-identical, also after reopening. Buffered whole-object reads keep
/// their own 32 MiB bound.
#[test]
fn the_receive_blob_ceiling_admits_whole_delta_and_thin_blobs_exactly() {
    let history = history();
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let node = serving(config(&scratch, format, Some(CEILING)));
        let ids = push_history(&node, format, &history);
        let published = refs(&node);
        for (name, id) in [("a", ids[0]), ("b", ids[1]), ("c", ids[2])] {
            assert_eq!(published.get(&tag(name)), Some(&id));
        }
        assert_eq!(read_blob(&node, ids[0]), history.a);
        assert_eq!(read_blob(&node, ids[1]), history.b);
        assert_eq!(read_blob(&node, ids[2]), history.c);
        assert!(node.read_git_object(ids[0]).is_err());
        node.shutdown().unwrap();

        let reopened = OneNode::open_existing(config(&scratch, format, Some(CEILING))).unwrap();
        assert_eq!(refs(&reopened), published);
        assert_eq!(read_blob(&reopened, ids[2]), history.c);
        reopened.shutdown().unwrap();
    }
}

/// The ceiling is exact for blobs, and commits, trees and tags keep the
/// buffered 32 MiB bound however high it is: a 33 MiB commit message is
/// refused with that bound named.
#[test]
fn the_ceiling_is_exact_for_blobs_and_leaves_commits_at_the_buffered_bound() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new();
    let node = serving(config(&scratch, format, Some(LARGE - 1)));
    let whole = content(5, LARGE);
    let mut pack = Pack::new(format);
    pack.full(KIND_BLOB, &whole);
    let body = push_body(
        format,
        &[("whole", blob_id(format, &whole))],
        &pack.finish(),
    );
    let mut output = Vec::new();
    let result = post(&node, b"one-byte-over", &body, &mut output);
    assert_refused_as_oversize(result, &output, LARGE - 1);
    drop(whole);
    node.shutdown().unwrap();

    let scratch = Scratch::new();
    let node = serving(config(&scratch, format, Some(CEILING)));
    let tree = git_object_id(format, GitObjectKind::Tree, b"");
    let mut commit = format!(
        "tree {tree}\nauthor A <a@example.invalid> 0 +0000\ncommitter A <a@example.invalid> 0 +0000\n\n"
    )
    .into_bytes();
    commit.resize(LARGE, b'm');
    commit.push(b'\n');
    let commit_id = git_object_id(format, GitObjectKind::Commit, &commit);
    let mut pack = Pack::new(format);
    pack.full(KIND_TREE, b"");
    pack.full(KIND_COMMIT, &commit);
    let body = push_body(format, &[("commit", commit_id)], &pack.finish());
    let mut output = Vec::new();
    let result = post(&node, b"large-commit", &body, &mut output);
    assert_refused_as_oversize(result, &output, DEFAULT_OBJECT_BYTES);
    assert!(refs(&node).is_empty());
    node.shutdown().unwrap();
}

/// What the ceiling admits is served back once the selected-pack blob limit
/// allows it, and that served pack is itself received again by another node
/// with the ceiling: the same tags at the same blobs, byte-identical.
#[test]
fn received_large_blobs_are_served_back_and_received_again() {
    let format = GitHashAlgorithm::Sha1;
    let history = history();
    let source = Scratch::new();
    let node = serving(config(&source, format, Some(CEILING)));
    let ids = push_history(&node, format, &history);
    node.shutdown().unwrap();

    let node = OneNode::open_existing(
        config(&source, format, Some(CEILING)).with_selected_pack_blob_limit(CEILING),
    )
    .unwrap();
    // The operator's export path: a command context runs under the node's
    // session timeout, not the Database class's flat 15 s, which a debug
    // build spends compressing ~100 MiB of blobs.
    let request = node.command_request_context(None);
    let served = node
        .runtime()
        .block_on(node.authority_selected_pack_payload_in(&request))
        .expect("the selected-pack blob limit serves the large blobs")
        .into_bytes()
        .unwrap();
    node.shutdown().unwrap();

    // The served pack carries the three incompressible blobs whole (~100
    // MiB), above the default 64 MiB input bound, which still refuses it.
    // An operator receiving it raises --receive-max-input-mib alongside the
    // blob ceiling.
    assert!(served.len() > 64 * MIB);
    let target = Scratch::new();
    let node = serving(
        config(&target, format, Some(CEILING))
            .with_git_daemon_receive_byte_envelope(Some(128 * MIB), None),
    );
    let body = push_body(
        format,
        &[("a", ids[0]), ("b", ids[1]), ("c", ids[2])],
        &served,
    );
    let mut output = Vec::new();
    let outcome = post(&node, b"served", &body, &mut output).unwrap();
    assert_committed(&outcome, 3);
    assert_eq!(read_blob(&node, ids[0]), history.a);
    assert_eq!(read_blob(&node, ids[1]), history.b);
    assert_eq!(read_blob(&node, ids[2]), history.c);
    node.shutdown().unwrap();
}
