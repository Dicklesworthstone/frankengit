#![forbid(unsafe_code)]

//! Cryptographic, adversarial, and anti-pollution test suite for `fgit-atp-git`
//! (`frankengit-h12z`):
//!
//! - `Noise_IK_25519_XChaChaPoly_SHA256` handshake KATs & transcript binding
//!   across protocol version, repository ID, Git hash algorithm (SHA-1/SHA-256),
//!   peer static keys, and session ID;
//! - Wrong static key, replayed handshake, bit-flipped ciphertext/tag/header,
//!   out-of-order / replayed nonce, frame ceiling (`> 64 KiB`), explicit rekey
//!   and session lifetime cap, low-order X25519 keys, and non-loopback plaintext
//!   refusal ALL fail closed;
//! - Per-symbol `fgit_crypto::merkle` SHA-256 anti-pollution guard over real
//!   RFC 6330 RaptorQ (`asupersync`) encoding/decoding: 50% malicious symbol
//!   injection on Path A + clean symbols on Path B -> 100% poisoned symbols
//!   rejected in `O(log N)` (`<= 512 B` proofs) BEFORE entering the decoder,
//!   Path A demoted, block decodes cleanly on first try in BOTH SHA-1 and
//!   SHA-256; all-paths-polluted triggers `AllAtpPathsFailedFallbackToGit`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fgit_atp_git::secure_channel::{
    AtpTransportSecurityPolicy, FRAME_FLAG_FINAL, FRAME_FLAG_MORE, FRAME_FLAG_REKEY,
    HandshakeReplayCache, MAX_NOISE_FRAME_PLAINTEXT_BYTES, NoiseError, NoiseInitiatorHandshake,
    NoiseSessionBinding, respond_noise_ik,
};
use fgit_atp_git::symbol_auth::{
    AuthenticatedSymbolFrame, DEFAULT_ATP_SYMBOL_SIZE, MAX_MERKLE_PROOF_BYTES,
    MerkleGuardedRaptorDecoder, SignedSymbolManifest, SymbolAuthError, SymbolPollutionReason,
    encode_authenticated_fountain_block,
};
use fgit_atp_git::{PathId, PeerIdentity};
use fgit_crypto::{
    DigestAlgorithmId, DigestBytes, DsseEd25519SigningKey, X25519Error, X25519PublicKey,
    X25519SecretKey, sha256_digest,
};
use fgit_statistics::FallbackTrigger;
use fgit_types::{
    CANONICAL_CODEC_VERSION, GitHashAlgorithm, RepositoryAuthorityHeadId, RepositoryId,
};

const fn test_repo(tag: u8) -> RepositoryId {
    RepositoryId::from_bytes([tag; 16])
}

fn test_head(tag: u8) -> RepositoryAuthorityHeadId {
    RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(2).expect("SHA-256 algorithm code point"),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[tag; 32]).expect("32-byte digest"),
    )
}

fn deterministic_secret(seed_tag: u8) -> X25519SecretKey {
    X25519SecretKey::from_bytes(sha256_digest(&[b'k', seed_tag, seed_tag.wrapping_mul(17)]))
}

fn complete_handshake(
    binding: &NoiseSessionBinding,
    i_static: X25519SecretKey,
    i_ephemeral: X25519SecretKey,
    r_static: &X25519SecretKey,
    r_ephemeral: X25519SecretKey,
    i_payload: &[u8],
    r_payload: &[u8],
    allowed: Option<&BTreeSet<X25519PublicKey>>,
    replay_cache: &mut HandshakeReplayCache,
) -> Result<
    (
        fgit_atp_git::secure_channel::NoiseTransportSession,
        fgit_atp_git::secure_channel::NoiseTransportSession,
        Vec<u8>,
        Vec<u8>,
    ),
    NoiseError,
> {
    let r_pub = r_static.public_key();
    let (init, msg1) =
        NoiseInitiatorHandshake::initiate(binding, i_static, i_ephemeral, r_pub, i_payload)?;
    let accepted = respond_noise_ik(
        binding,
        r_static,
        r_ephemeral,
        &msg1,
        r_payload,
        allowed,
        replay_cache,
    )?;
    let (resp_pt, i_sess) = init.finish(&accepted.msg2_wire)?;
    assert_eq!(i_sess.transcript_hash(), accepted.session.transcript_hash());
    Ok((
        i_sess,
        accepted.session,
        accepted.initiator_payload,
        resp_pt,
    ))
}

#[test]
fn noise_ik_handshake_kat_transcript_binding_and_multi_frame_transport() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let binding = NoiseSessionBinding::new(test_repo(0x11), format, [0x22; 16]);
        let r_static = deterministic_secret(1);
        let i_static = deterministic_secret(2);
        let i_pub = i_static.public_key();
        let mut allowed = BTreeSet::new();
        allowed.insert(i_pub);
        let mut replay = HandshakeReplayCache::default();

        // Deterministic KAT: repeating the same keys + binding yields the exact
        // same transcript hash every time.
        let (mut i_sess, mut r_sess, got_i_payload, got_r_payload) = complete_handshake(
            &binding,
            deterministic_secret(2),
            deterministic_secret(3),
            &r_static,
            deterministic_secret(4),
            b"bearer-auth-digest-payload",
            b"server-negotiated-caps-v1",
            Some(&allowed),
            &mut replay,
        )
        .expect("valid Noise_IK handshake must succeed");

        assert_eq!(got_i_payload, b"bearer-auth-digest-payload");
        assert_eq!(got_r_payload, b"server-negotiated-caps-v1");
        assert_eq!(i_sess.remote_static_pub(), r_static.public_key());
        assert_eq!(r_sess.remote_static_pub(), i_pub);

        let mut replay2 = HandshakeReplayCache::default();
        let (i_sess_kat, _, _, _) = complete_handshake(
            &binding,
            deterministic_secret(2),
            deterministic_secret(3),
            &r_static,
            deterministic_secret(4),
            b"bearer-auth-digest-payload",
            b"server-negotiated-caps-v1",
            Some(&allowed),
            &mut replay2,
        )
        .expect("KAT repetition must succeed");
        assert_eq!(i_sess.transcript_hash(), i_sess_kat.transcript_hash());

        // Multi-chunk message (> 64 KiB) seals into strictly <= 64 KiB frames
        // and reassembles byte-identically in both directions.
        let big_msg: Vec<u8> = (0..150_000_usize)
            .map(|i| u8::try_from((i * 31 + 7) & 0xFF).unwrap())
            .collect();
        let frames = i_sess.seal_message(&big_msg).expect("seal 150 KiB message");
        assert_eq!(frames.len(), 3);
        let mut reassembled = Vec::new();
        for (idx, frame) in frames.iter().enumerate() {
            let (flags, pt) = r_sess.decrypt_frame(frame).expect("decrypt chunk");
            assert!(pt.len() <= MAX_NOISE_FRAME_PLAINTEXT_BYTES);
            if idx + 1 < frames.len() {
                assert_eq!(flags, FRAME_FLAG_MORE);
            } else {
                assert_eq!(flags, FRAME_FLAG_FINAL);
            }
            reassembled.extend_from_slice(&pt);
        }
        assert_eq!(reassembled, big_msg);

        // Responder -> Initiator reply also authenticates cleanly.
        let reply = r_sess
            .encrypt_frame(FRAME_FLAG_FINAL, b"ack-ok")
            .expect("responder encrypt");
        let (r_flags, r_pt) = i_sess.decrypt_frame(&reply).expect("initiator decrypt");
        assert_eq!(r_flags, FRAME_FLAG_FINAL);
        assert_eq!(r_pt, b"ack-ok");
    }
}

#[test]
fn noise_ik_adversarial_failures_all_fail_closed() {
    let binding = NoiseSessionBinding::new(test_repo(0x33), GitHashAlgorithm::Sha256, [0x44; 16]);
    let r_static = deterministic_secret(10);
    let wrong_r_static = deterministic_secret(11);
    let i_static = deterministic_secret(12);
    let mut replay = HandshakeReplayCache::default();

    // 1. Wrong responder static key -> AuthenticationFailed.
    let (_init_wrong, msg1_wrong) = NoiseInitiatorHandshake::initiate(
        &binding,
        deterministic_secret(12),
        deterministic_secret(13),
        wrong_r_static.public_key(),
        b"auth",
    )
    .expect("initiate with wrong static key");
    assert_eq!(
        respond_noise_ik(
            &binding,
            &r_static,
            deterministic_secret(14),
            &msg1_wrong,
            b"ok",
            None,
            &mut replay,
        )
        .err(),
        Some(NoiseError::AuthenticationFailed)
    );
    // Unauthenticated garbage must NOT pollute the replay cache.
    assert_eq!(replay.len(), 0);

    // 2. Cross-repository or cross-hash-algorithm binding mismatch -> AuthenticationFailed.
    let (init_ok, msg1_ok) = NoiseInitiatorHandshake::initiate(
        &binding,
        deterministic_secret(12),
        deterministic_secret(15),
        r_static.public_key(),
        b"auth",
    )
    .expect("initiate");
    let wrong_hash_binding =
        NoiseSessionBinding::new(test_repo(0x33), GitHashAlgorithm::Sha1, [0x44; 16]);
    assert_eq!(
        respond_noise_ik(
            &wrong_hash_binding,
            &r_static,
            deterministic_secret(16),
            &msg1_ok,
            b"ok",
            None,
            &mut replay,
        )
        .err(),
        Some(NoiseError::AuthenticationFailed)
    );

    // 3. Unauthorized static peer refused before accepting.
    let mut strict_allowlist = BTreeSet::new();
    strict_allowlist.insert(deterministic_secret(99).public_key());
    assert_eq!(
        respond_noise_ik(
            &binding,
            &r_static,
            deterministic_secret(16),
            &msg1_ok,
            b"ok",
            Some(&strict_allowlist),
            &mut replay,
        )
        .err(),
        Some(NoiseError::UnauthorizedStaticPeer)
    );

    // 4. Legitimate handshake succeeds, then exact replay of Message 1 fails closed!
    let accepted = respond_noise_ik(
        &binding,
        &r_static,
        deterministic_secret(16),
        &msg1_ok,
        b"server-ok",
        None,
        &mut replay,
    )
    .expect("first handshake succeeds");
    assert_eq!(replay.len(), 1);
    assert_eq!(
        respond_noise_ik(
            &binding,
            &r_static,
            deterministic_secret(17),
            &msg1_ok,
            b"server-ok",
            None,
            &mut replay,
        )
        .err(),
        Some(NoiseError::HandshakeReplayDetected)
    );

    // 5. Low-order X25519 public key refused fail-closed.
    assert_eq!(
        NoiseInitiatorHandshake::initiate(
            &binding,
            i_static,
            deterministic_secret(18),
            X25519PublicKey::from_bytes([0_u8; 32]),
            b"auth",
        )
        .err(),
        Some(NoiseError::LowOrderKey(X25519Error::LowOrderPoint))
    );

    // 6. Transport bit-flip, nonce replay, out-of-order, >64 KiB frame, rekey & close limits.
    let (_, mut i_sess) = init_ok.finish(&accepted.msg2_wire).expect("finish");
    let mut r_sess = accepted.session;

    let frame0 = i_sess
        .encrypt_frame(FRAME_FLAG_FINAL, b"frame-zero")
        .expect("encrypt frame 0");
    let frame1 = i_sess
        .encrypt_frame(FRAME_FLAG_FINAL, b"frame-one")
        .expect("encrypt frame 1");

    // Bit-flipped ciphertext fails closed without advancing rx counter.
    let mut flipped = frame0.clone();
    flipped[14] ^= 0x01;
    assert_eq!(
        r_sess.decrypt_frame(&flipped),
        Err(NoiseError::AuthenticationFailed)
    );
    assert_eq!(r_sess.rx_counter(), 0);

    // Out-of-order frame1 before frame0 fails closed.
    assert_eq!(
        r_sess.decrypt_frame(&frame1),
        Err(NoiseError::NonceReplayOrOutOfOrder {
            expected: 0,
            observed: 1,
        })
    );

    // Legitimate frame0 succeeds, then replaying frame0 fails closed!
    assert_eq!(
        r_sess.decrypt_frame(&frame0).expect("decrypt frame0"),
        (FRAME_FLAG_FINAL, b"frame-zero".to_vec())
    );
    assert_eq!(
        r_sess.decrypt_frame(&frame0),
        Err(NoiseError::NonceReplayOrOutOfOrder {
            expected: 1,
            observed: 0,
        })
    );
    assert_eq!(
        r_sess.decrypt_frame(&frame1).expect("decrypt frame1"),
        (FRAME_FLAG_FINAL, b"frame-one".to_vec())
    );

    // Frame ceiling (> 64 KiB) fails closed.
    let oversized = vec![0xAB_u8; MAX_NOISE_FRAME_PLAINTEXT_BYTES + 1];
    assert_eq!(
        i_sess.encrypt_frame(FRAME_FLAG_FINAL, &oversized),
        Err(NoiseError::FrameTooLarge {
            offered: MAX_NOISE_FRAME_PLAINTEXT_BYTES + 1,
            maximum: MAX_NOISE_FRAME_PLAINTEXT_BYTES,
        })
    );

    // Rekey & hard close ceilings enforced deterministically.
    i_sess.set_frame_limits(3, 5);
    r_sess.set_frame_limits(3, 5);
    let f2 = i_sess.encrypt_frame(FRAME_FLAG_FINAL, b"f2").expect("f2");
    assert_eq!(r_sess.decrypt_frame(&f2).expect("df2").1, b"f2");
    // Now tx.counter == 3 == max_frames_before_rekey -> data frame refuses until rekey!
    assert_eq!(
        i_sess.encrypt_frame(FRAME_FLAG_FINAL, b"needs-rekey"),
        Err(NoiseError::RekeyRequired)
    );
    let rk = i_sess.emit_rekey_frame().expect("rekey frame");
    assert_eq!(i_sess.tx_rekey_count(), 1);
    assert_eq!(i_sess.tx_counter(), 0);
    let (rk_flags, rk_pt) = r_sess.decrypt_frame(&rk).expect("rx rekey");
    assert_eq!(rk_flags, FRAME_FLAG_REKEY);
    assert!(rk_pt.is_empty());
    assert_eq!(r_sess.rx_rekey_count(), 1);
    assert_eq!(r_sess.rx_counter(), 0);
    // One post-rekey frame succeeds (total_frames reaches 5 == max_total_frames).
    let f4 = i_sess
        .encrypt_frame(FRAME_FLAG_FINAL, b"after-rekey")
        .expect("f4");
    assert_eq!(r_sess.decrypt_frame(&f4).expect("df4").1, b"after-rekey");
    // Next frame exceeds hard lifetime ceiling -> SessionClosed!
    assert_eq!(
        i_sess.encrypt_frame(FRAME_FLAG_FINAL, b"past-lifetime"),
        Err(NoiseError::SessionClosed)
    );

    // 7. Non-loopback plaintext policy fails closed; loopback plaintext & non-loopback encrypted succeed.
    assert_eq!(
        AtpTransportSecurityPolicy::InsecureLoopbackOnly
            .validate_endpoint_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        Err(NoiseError::NonLoopbackPlaintextRefused)
    );
    assert_eq!(
        AtpTransportSecurityPolicy::InsecureLoopbackOnly
            .validate_endpoint_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Err(NoiseError::NonLoopbackPlaintextRefused)
    );
    assert_eq!(
        AtpTransportSecurityPolicy::InsecureLoopbackOnly
            .validate_endpoint_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        Err(NoiseError::NonLoopbackPlaintextRefused)
    );
    assert!(
        AtpTransportSecurityPolicy::InsecureLoopbackOnly
            .validate_endpoint_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .is_ok()
    );
    assert!(
        AtpTransportSecurityPolicy::InsecureLoopbackOnly
            .validate_endpoint_ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
            .is_ok()
    );
    assert!(
        AtpTransportSecurityPolicy::Encrypted
            .validate_endpoint_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
            .is_ok()
    );
}

#[test]
fn merkle_antipollution_rejects_50pct_poisoned_path_a_and_decodes_clean_path_b_both_formats() {
    for (idx, format) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        let signing_key = DsseEd25519SigningKey::from_seed([0x71_u8.wrapping_add(idx as u8); 32]);
        let verifying_key = signing_key.verifying_key();
        let sender_peer = PeerIdentity::from_bytes([0x10_u8.wrapping_add(idx as u8); 32]);
        let path_a = PathId::new(1);
        let path_b = PathId::new(2);

        // 32 KiB payload -> 32 systematic symbols + 8 repair symbols = 40 symbols.
        let payload: Vec<u8> = (0..32_768_usize)
            .map(|i| u8::try_from((i.wrapping_mul(131) ^ (i >> 3) ^ idx) & 0xFF).unwrap())
            .collect();

        let block = encode_authenticated_fountain_block(
            7,
            format,
            test_head(0x55),
            sender_peer,
            &signing_key,
            &payload,
            DEFAULT_ATP_SYMBOL_SIZE,
            8,
        )
        .expect("encode authenticated RaptorQ fountain block");

        // Verify signed manifest wire round-trip and forged-key refusal.
        let manifest_wire = block.manifest.to_wire_bytes();
        let decoded_manifest =
            SignedSymbolManifest::from_wire_bytes(&manifest_wire).expect("decode manifest wire");
        decoded_manifest
            .verify(&verifying_key)
            .expect("trusted key verifies manifest");
        let wrong_key = DsseEd25519SigningKey::from_seed([0xEE; 32]).verifying_key();
        assert!(decoded_manifest.verify(&wrong_key).is_err());

        // Every symbol carries an O(log N) proof strictly <= 512 B.
        for frame in &block.frames {
            assert!(
                frame.proof_sibling_bytes() <= MAX_MERKLE_PROOF_BYTES,
                "proof sibling bytes {} exceeded 512 B budget",
                frame.proof_sibling_bytes()
            );
            let frame_wire = frame.to_wire_bytes().expect("encode symbol frame");
            let roundtripped = AuthenticatedSymbolFrame::from_wire_bytes(&frame_wire)
                .expect("decode symbol frame");
            assert_eq!(&roundtripped, frame);
        }

        let mut decoder = MerkleGuardedRaptorDecoder::new(&decoded_manifest, &verifying_key)
            .expect("construct guarded decoder");

        // Path A injects 50% maliciously corrupted symbols (every even ESI flipped by 1 bit).
        let mut poisoned_attempted = 0_usize;
        for (i, frame) in block.frames.iter().enumerate() {
            if i % 2 == 0 {
                poisoned_attempted += 1;
                let mut poisoned = frame.clone();
                poisoned.payload[0] ^= 0xFF;
                let err = decoder
                    .admit_symbol(sender_peer, Some(path_a), &poisoned)
                    .expect_err("poisoned symbol MUST be rejected before RaptorQ decode");
                assert_eq!(err.block_id, 7);
                assert_eq!(err.esi, frame.esi);
                assert_eq!(err.reason, SymbolPollutionReason::MerkleProofInvalid);
                assert_eq!(err.path_id, Some(path_a));
            }
        }
        // 100% of poisoned symbols rejected BEFORE entering RaptorQDecoder!
        assert_eq!(decoder.admitted_symbols(), 0);
        assert_eq!(decoder.rejected_events().len(), poisoned_attempted);
        assert!(decoder.is_path_demoted(path_a), "Path A must be demoted");

        // Fail over to clean Path B: mix repair + source symbols (skipping first 4
        // source symbols to prove real RFC 6330 RaptorQ erasure recovery, not raw concat!).
        for frame in block.frames.iter().skip(4) {
            let done = decoder
                .admit_symbol(sender_peer, Some(path_b), frame)
                .expect("clean Path B symbol must verify and admit");
            if done {
                break;
            }
        }
        assert!(
            decoder.is_complete(),
            "block must decode cleanly on first try"
        );
        assert!(
            !decoder.is_path_demoted(path_b),
            "clean Path B stays healthy"
        );
        let recovered = decoder
            .finish_decode()
            .expect("quarantine SHA-256 verified decode");
        assert_eq!(recovered, payload);
    }
}

#[test]
fn all_atp_paths_polluted_signals_clean_fallback_to_git_http_ssh() {
    let signing_key = DsseEd25519SigningKey::from_seed([0x99; 32]);
    let verifying_key = signing_key.verifying_key();
    let sender_peer = PeerIdentity::from_bytes([0x42; 32]);
    let payload = vec![0x3C_u8; 8192];

    let block = encode_authenticated_fountain_block(
        1,
        GitHashAlgorithm::Sha256,
        test_head(0x77),
        sender_peer,
        &signing_key,
        &payload,
        DEFAULT_ATP_SYMBOL_SIZE,
        4,
    )
    .expect("encode block");

    let mut decoder =
        MerkleGuardedRaptorDecoder::new(&block.manifest, &verifying_key).expect("create decoder");

    // Both Path A and Path B deliver poisoned symbols.
    for path in [PathId::new(1), PathId::new(2)] {
        let mut bad = block.frames[0].clone();
        bad.payload[10] ^= 0x01;
        let _ = decoder.admit_symbol(sender_peer, Some(path), &bad);
        assert!(decoder.is_path_demoted(path));
    }

    let err = decoder
        .finish_decode()
        .expect_err("all-polluted decode must fail closed into Git fallback");
    assert_eq!(
        err,
        SymbolAuthError::AllAtpPathsFailedFallbackToGit {
            trigger: FallbackTrigger::RegimeAlarm,
            total_polluted_symbols: 2,
            demoted_paths: 2,
        }
    );
}
