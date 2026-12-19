#![forbid(unsafe_code)]

//! RFC 7748 §5.2 & §6.1 test vectors, low-order point refusal, secret
//! redaction, and `XChaCha20-Poly1305` transport AEAD tests for `fgit-crypto`
//! (`frankengit-h12z`).

use fgit_crypto::{
    EnvelopeError, X25519Error, X25519PublicKey, X25519SecretKey, is_all_zero_ct, x25519,
    x25519_base, x25519_checked, xchacha20_poly1305_open, xchacha20_poly1305_seal,
};

fn hex32(input: &str) -> [u8; 32] {
    assert_eq!(input.len(), 64, "expected 64 hex chars");
    let raw = input.as_bytes();
    let nibble = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex byte {b}"),
        }
    };
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        out[idx] = (nibble(chunk[0]) << 4) | nibble(chunk[1]);
    }
    out
}

#[test]
fn rfc7748_section_5_2_single_shot_and_section_6_1_diffie_hellman_vectors() {
    // RFC 7748 §5.2 single-shot scalar multiplication vectors (second input has
    // bit 255 set and must be masked per §5).
    for (scalar, u_coord, expected) in [
        (
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        ),
        (
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        ),
    ] {
        assert_eq!(x25519(&hex32(scalar), &hex32(u_coord)), hex32(expected));
        assert_eq!(
            x25519_checked(&hex32(scalar), &hex32(u_coord)).expect("non-low-order point"),
            hex32(expected)
        );
    }

    // RFC 7748 §6.1 Alice/Bob Diffie-Hellman vector.
    let alice_priv = X25519SecretKey::from_bytes(hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let alice_pub = alice_priv.public_key();
    assert_eq!(
        *alice_pub.as_bytes(),
        hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(x25519_base(&alice_priv.to_bytes()), *alice_pub.as_bytes());

    let bob_priv = X25519SecretKey::from_bytes(hex32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let bob_pub = bob_priv.public_key();
    assert_eq!(
        *bob_pub.as_bytes(),
        hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );

    let expected_shared =
        hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    let shared_ab = alice_priv
        .diffie_hellman(&bob_pub)
        .expect("Alice->Bob DH must succeed");
    let shared_ba = bob_priv
        .diffie_hellman(&alice_pub)
        .expect("Bob->Alice DH must succeed");
    assert_eq!(*shared_ab.as_bytes(), expected_shared);
    assert_eq!(*shared_ba.as_bytes(), expected_shared);
    assert_eq!(format!("{alice_priv:?}"), "X25519SecretKey([REDACTED])");
    assert_eq!(format!("{shared_ab:?}"), "X25519SharedSecret([REDACTED])");
}

#[test]
fn rfc7748_section_5_2_iterated_1_and_1000_vectors() {
    let mut k = hex32("0900000000000000000000000000000000000000000000000000000000000000");
    let mut u = k;
    for round in 1..=1_000 {
        let next = x25519(&k, &u);
        u = k;
        k = next;
        if round == 1 {
            assert_eq!(
                k,
                hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
            );
        }
    }
    assert_eq!(
        k,
        hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    );
}

#[cfg(not(debug_assertions))]
#[test]
fn rfc7748_section_5_2_iterated_1_000_000_vector_release() {
    let mut k = hex32("0900000000000000000000000000000000000000000000000000000000000000");
    let mut u = k;
    for _ in 0..1_000_000 {
        let next = x25519(&k, &u);
        u = k;
        k = next;
    }
    assert_eq!(
        k,
        hex32("7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424")
    );
}

#[test]
fn low_order_curve25519_points_fail_closed_with_all_zero_rejection() {
    let scalar = X25519SecretKey::from_bytes(hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    // Known low-order points on Curve25519 (order 1, 2, 4, 8 and their p-shifted aliases):
    let low_order_points = [
        // 0
        "0000000000000000000000000000000000000000000000000000000000000000",
        // 1
        "0100000000000000000000000000000000000000000000000000000000000000",
        // 325606250916557431795983626356110631294008115727848805560023387167927233504
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        // 39382357235489614581723060781553021112529911719440698176882885853963445705823
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        // p - 1 = 2^255 - 20
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // p = 2^255 - 19
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // p + 1 = 2^255 - 18
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // 2^255 + 0 (high bit set, masks to 0)
        "0000000000000000000000000000000000000000000000000000000000000080",
    ];
    for hex in low_order_points {
        let point = X25519PublicKey::from_bytes(hex32(hex));
        let raw = x25519(&scalar.to_bytes(), point.as_bytes());
        assert!(
            is_all_zero_ct(&raw),
            "expected all-zero raw output for low-order point {hex}"
        );
        assert_eq!(
            scalar.diffie_hellman(&point),
            Err(X25519Error::LowOrderPoint),
            "low-order point {hex} must fail closed"
        );
    }
}

#[test]
fn xchacha20_poly1305_transport_aead_roundtrips_and_rejects_tampering() {
    let key = [0x5A_u8; 32];
    let nonce = [0xA5_u8; 24];
    let aad = b"frankengit/atp-noise-ik/v1";
    let plaintext = b"authenticated-fountain-frame-payload";

    let (ct, tag) = xchacha20_poly1305_seal(&key, &nonce, aad, plaintext);
    assert_ne!(ct.as_slice(), plaintext.as_slice());

    let opened = xchacha20_poly1305_open(&key, &nonce, aad, &ct, &tag).expect("valid seal opens");
    assert_eq!(opened.as_slice(), plaintext.as_slice());

    // Flip 1 bit in ciphertext, tag, aad, nonce, and key -> every one fails closed.
    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0x01;
    assert_eq!(
        xchacha20_poly1305_open(&key, &nonce, aad, &bad_ct, &tag),
        Err(EnvelopeError::Unauthenticated)
    );

    let mut bad_tag = tag;
    bad_tag[15] ^= 0x80;
    assert_eq!(
        xchacha20_poly1305_open(&key, &nonce, aad, &ct, &bad_tag),
        Err(EnvelopeError::Unauthenticated)
    );

    assert_eq!(
        xchacha20_poly1305_open(&key, &nonce, b"wrong-aad", &ct, &tag),
        Err(EnvelopeError::Unauthenticated)
    );

    let mut bad_nonce = nonce;
    bad_nonce[0] ^= 0x01;
    assert_eq!(
        xchacha20_poly1305_open(&key, &bad_nonce, aad, &ct, &tag),
        Err(EnvelopeError::Unauthenticated)
    );

    let mut bad_key = key;
    bad_key[31] ^= 0x01;
    assert_eq!(
        xchacha20_poly1305_open(&bad_key, &nonce, aad, &ct, &tag),
        Err(EnvelopeError::Unauthenticated)
    );
}
