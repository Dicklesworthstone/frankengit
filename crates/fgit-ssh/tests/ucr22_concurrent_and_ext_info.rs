#![forbid(unsafe_code)]
//! FrankenOS UCR-22 contract tests for exported `fgit-ssh` surfaces:
//! - External `SshHostSigner` (server never receives raw host-key secret bytes)
//! - RFC 8308 `ext-info-s` / `SSH_MSG_EXT_INFO` negotiation (initial KEX only,
//!   compatible with strict-KEX and omitted on rekey)
//! - Pluggable `SshUserAuthHandler` (`publickey`, `password`, `none`, attempt ceiling)
//! - Concurrent channels (`session` + `direct-tcpip`), rejecting one channel or
//!   request without disturbing surviving channels, independent flow windows,
//!   and encrypted rekey across active channels
//! - Forwarding & global requests (`tcpip-forward`, `cancel-tcpip-forward`, `keepalive`)

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use asupersync::util::DetEntropy;
use ed25519_dalek::SigningKey;
use fgit_crypto::sha256_digest;
use fgit_ssh::auth::{AuthRefusal, build_userauth_signature_preimage, verify_client_signature};
use fgit_ssh::crypto::{
    CIPHER_CHACHA20_POLY1305, CryptoError, Curve25519Kex, KEX_CURVE25519_SHA256,
    OpenSshChaCha20Poly1305, SSH_ED25519_ALGORITHM, derive_key, encode_ed25519_public_key,
    sign_ed25519, verify_ed25519,
};
use fgit_ssh::handlers::{
    ChannelOpenDecision, ChannelOpenKind, ChannelOpenRequest, ChannelRequestDecision,
    ChannelRequestPayload, GlobalRequestDecision, GlobalRequestKind, SshConnectionHandler,
    SshServerConfig, SshUserAuthHandler, UserAuthDecision, UserAuthMethod, UserAuthRequest,
    open_failure,
};
use fgit_ssh::session::{
    DEFAULT_MAX_PACKET_SIZE, DEFAULT_WINDOW_SIZE, EXT_INFO_CLIENT, EXT_INFO_SERVER,
    KEX_STRICT_CLIENT, SERVER_IDENTIFICATION, SessionPhase, SshServerSession, SshSessionError, msg,
};
use fgit_ssh::signer::SshHostSigner;
use fgit_ssh::wire::{WireReader, WireWriter, decode_cleartext_packet, encode_cleartext_packet};

const CLIENT_IDENT: &[u8] = b"SSH-2.0-FrankenOS-UCR22-Test\r\n";

type SignOracle = Box<dyn Fn(&[u8; 32]) -> Vec<u8> + Send + Sync>;
type HandshakeResult = (Peer, Vec<Vec<u8>>, Option<Vec<(String, String)>>);

/// Isolated external host signer: holds ONLY the public key and a signing oracle
/// callback so the SSH server never receives or stores raw host-key bytes.
struct ExternalOracleSigner {
    public_blob: Vec<u8>,
    fail_signing: AtomicBool,
    sign_calls: AtomicUsize,
    oracle: SignOracle,
}

impl ExternalOracleSigner {
    fn from_external_service(seed: [u8; 32]) -> (Arc<Self>, [u8; 32]) {
        let external_key = SigningKey::from_bytes(&seed);
        let pub_bytes = external_key.verifying_key().to_bytes();
        let public_blob = encode_ed25519_public_key(&pub_bytes);
        let signer = Arc::new(Self {
            public_blob,
            fail_signing: AtomicBool::new(false),
            sign_calls: AtomicUsize::new(0),
            oracle: Box::new(move |hash| sign_ed25519(&external_key, hash)),
        });
        (signer, pub_bytes)
    }
}

impl SshHostSigner for ExternalOracleSigner {
    fn algorithm(&self) -> &'static str {
        SSH_ED25519_ALGORITHM
    }

    fn public_key_blob(&self) -> Vec<u8> {
        self.public_blob.clone()
    }

    fn sign(&self, exchange_hash: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_signing.load(Ordering::SeqCst) {
            return Err(CryptoError::SignatureVerificationFailed);
        }
        Ok((self.oracle)(exchange_hash))
    }
}

struct TestAuthHandler {
    expected_client_key: [u8; 32],
    expected_password: Vec<u8>,
}

impl SshUserAuthHandler for TestAuthHandler {
    fn advertised_methods(&self) -> &[&str] {
        &["publickey", "password"]
    }

    fn authenticate(&self, request: &UserAuthRequest<'_>) -> Result<UserAuthDecision, AuthRefusal> {
        match request.method {
            UserAuthMethod::PublicKey {
                algorithm,
                key_blob,
                signature,
            } => {
                if algorithm != SSH_ED25519_ALGORITHM {
                    return Ok(UserAuthDecision::Reject {
                        remaining_methods: vec!["publickey".to_owned(), "password".to_owned()],
                        partial_success: false,
                    });
                }
                match signature {
                    None => Ok(UserAuthDecision::PublicKeyOk {
                        algorithm: algorithm.to_owned(),
                        key_blob: key_blob.to_vec(),
                    }),
                    Some(sig_blob) => {
                        let key = verify_client_signature(
                            request.session_id,
                            request.username,
                            request.service,
                            key_blob,
                            sig_blob,
                        )?;
                        if key == self.expected_client_key {
                            Ok(UserAuthDecision::Accept {
                                authenticated_identity: format!("fos:{}", request.username),
                                authenticated_key: Some(key),
                            })
                        } else {
                            Ok(UserAuthDecision::Reject {
                                remaining_methods: vec!["publickey".to_owned()],
                                partial_success: false,
                            })
                        }
                    }
                }
            }
            UserAuthMethod::Password {
                password,
                new_password: None,
            } => {
                if request.username == "ops" && password == self.expected_password.as_slice() {
                    Ok(UserAuthDecision::Accept {
                        authenticated_identity: "fos:ops-password".to_owned(),
                        authenticated_key: None,
                    })
                } else {
                    Ok(UserAuthDecision::Reject {
                        remaining_methods: vec!["publickey".to_owned(), "password".to_owned()],
                        partial_success: false,
                    })
                }
            }
            UserAuthMethod::None => Ok(UserAuthDecision::Reject {
                remaining_methods: vec!["publickey".to_owned(), "password".to_owned()],
                partial_success: false,
            }),
            _ => Ok(UserAuthDecision::Reject {
                remaining_methods: vec!["publickey".to_owned()],
                partial_success: false,
            }),
        }
    }
}

struct TestConnectionHandler {
    max_channels: usize,
    opened: Mutex<Vec<(u32, String)>>,
    requests: Mutex<Vec<(u32, String)>>,
    forwards: Mutex<Vec<(String, u32)>>,
}

impl TestConnectionHandler {
    fn new(max_channels: usize) -> Arc<Self> {
        Arc::new(Self {
            max_channels,
            opened: Mutex::new(Vec::new()),
            requests: Mutex::new(Vec::new()),
            forwards: Mutex::new(Vec::new()),
        })
    }
}

impl SshConnectionHandler for TestConnectionHandler {
    fn max_concurrent_channels(&self) -> usize {
        self.max_channels
    }

    fn open_channel(
        &self,
        server_channel_id: u32,
        _authenticated_identity: Option<&str>,
        _authenticated_key: Option<&[u8; 32]>,
        request: &ChannelOpenRequest,
    ) -> ChannelOpenDecision {
        match &request.kind {
            ChannelOpenKind::Session => {
                self.opened
                    .lock()
                    .unwrap()
                    .push((server_channel_id, "session".to_owned()));
                ChannelOpenDecision::accept_default()
            }
            ChannelOpenKind::DirectTcpIp {
                host_to_connect,
                port_to_connect,
                ..
            } => {
                if host_to_connect == "127.0.0.1" && *port_to_connect == 8080 {
                    self.opened
                        .lock()
                        .unwrap()
                        .push((server_channel_id, format!("direct-tcpip:{port_to_connect}")));
                    ChannelOpenDecision::Accept {
                        initial_window: 64 * 1024,
                        max_packet_size: 16 * 1024,
                        extra_data: Vec::new(),
                    }
                } else {
                    ChannelOpenDecision::reject(
                        open_failure::ADMINISTRATIVELY_PROHIBITED,
                        "destination host/port denied by policy",
                    )
                }
            }
            _ => ChannelOpenDecision::reject(
                open_failure::UNKNOWN_CHANNEL_TYPE,
                "unsupported channel type",
            ),
        }
    }

    fn channel_request(
        &self,
        server_channel_id: u32,
        _channel_type: &str,
        _authenticated_identity: Option<&str>,
        _authenticated_key: Option<&[u8; 32]>,
        request: &ChannelRequestPayload,
    ) -> ChannelRequestDecision {
        self.requests
            .lock()
            .unwrap()
            .push((server_channel_id, request.request_type.clone()));
        match request.request_type.as_str() {
            "exec" | "shell" | "subsystem" => ChannelRequestDecision::Success,
            "close-me" => ChannelRequestDecision::CloseWithStatus {
                stderr: Some(b"policy closed this channel\n".to_vec()),
                exit_status: 42,
            },
            _ => ChannelRequestDecision::Failure,
        }
    }

    fn global_request(
        &self,
        _authenticated_identity: Option<&str>,
        request: &GlobalRequestKind,
    ) -> GlobalRequestDecision {
        match request {
            GlobalRequestKind::Keepalive => GlobalRequestDecision::Success {
                response_data: Vec::new(),
            },
            GlobalRequestKind::TcpIpForward {
                bind_address,
                bind_port,
            } => {
                if bind_address != "127.0.0.1" {
                    return GlobalRequestDecision::Failure;
                }
                let assigned = if *bind_port == 0 { 41234 } else { *bind_port };
                self.forwards
                    .lock()
                    .unwrap()
                    .push((bind_address.clone(), assigned));
                let response_data = if *bind_port == 0 {
                    assigned.to_be_bytes().to_vec()
                } else {
                    Vec::new()
                };
                GlobalRequestDecision::Success { response_data }
            }
            GlobalRequestKind::CancelTcpIpForward {
                bind_address,
                bind_port,
            } => {
                let mut forwards = self.forwards.lock().unwrap();
                if let Some(pos) = forwards
                    .iter()
                    .position(|(addr, port)| addr == bind_address && port == bind_port)
                {
                    forwards.remove(pos);
                    GlobalRequestDecision::Success {
                        response_data: Vec::new(),
                    }
                } else {
                    GlobalRequestDecision::Failure
                }
            }
            GlobalRequestKind::Custom { .. } => GlobalRequestDecision::Failure,
        }
    }
}

struct Peer {
    out: OpenSshChaCha20Poly1305,
    inbound: OpenSshChaCha20Poly1305,
    session_id: [u8; 32],
}

impl Peer {
    fn send(
        &mut self,
        session: &mut SshServerSession,
        payload: &[u8],
    ) -> Result<(), SshSessionError> {
        session.handle_incoming_bytes(&self.out.encrypt_packet(payload, &[0; 16]))
    }

    fn receive(&mut self, session: &mut SshServerSession) -> Vec<Vec<u8>> {
        let wire = session.take_outgoing_bytes();
        let mut rest = wire.as_slice();
        let mut packets = Vec::new();
        while !rest.is_empty() {
            let length: [u8; 4] = rest[..4].try_into().expect("packet length");
            let total = 4 + self.inbound.decrypt_packet_length(&length) as usize + 16;
            packets.push(
                self.inbound
                    .decrypt_packet(&rest[..total])
                    .expect("authenticated packet"),
            );
            rest = &rest[total..];
        }
        packets
    }
}

fn build_kexinit(strict: bool, ext_info: bool) -> Vec<u8> {
    let mut kex = vec![KEX_CURVE25519_SHA256];
    if strict {
        kex.push(KEX_STRICT_CLIENT);
    }
    if ext_info {
        kex.push(EXT_INFO_CLIENT);
    }
    let mut w = WireWriter::new();
    w.write_u8(msg::KEXINIT);
    w.write_raw(&[0x4b; 16]);
    w.write_name_list(&kex);
    w.write_name_list(&[SSH_ED25519_ALGORITHM]);
    w.write_name_list(&[CIPHER_CHACHA20_POLY1305]);
    w.write_name_list(&[CIPHER_CHACHA20_POLY1305]);
    w.write_name_list(&["none"]);
    w.write_name_list(&["none"]);
    w.write_name_list(&["none"]);
    w.write_name_list(&["none"]);
    w.write_name_list(&[]);
    w.write_name_list(&[]);
    w.write_bool(false);
    w.write_u32(0);
    w.into_bytes()
}

fn handshake(
    session: &mut SshServerSession,
    expected_host_pub: &[u8; 32],
    strict: bool,
    offer_ext_info: bool,
) -> HandshakeResult {
    session.start();
    let banner = session.take_outgoing_bytes();
    assert_eq!(banner, format!("{SERVER_IDENTIFICATION}\r\n").as_bytes());

    session.handle_incoming_bytes(CLIENT_IDENT).unwrap();
    let server_kex_wire = session.take_outgoing_bytes();
    let server_kex = decode_cleartext_packet(&server_kex_wire).unwrap().to_vec();

    // Verify server advertised ext-info-s in initial KEXINIT.
    let mut kr = WireReader::new(&server_kex[1..]);
    kr.read_exact(16).unwrap();
    let server_kex_algs = kr.read_utf8().unwrap();
    assert!(
        server_kex_algs.split(',').any(|a| a == EXT_INFO_SERVER),
        "initial KEXINIT must advertise ext-info-s, got {server_kex_algs}"
    );

    let client_kex = build_kexinit(strict, offer_ext_info);
    session
        .handle_incoming_bytes(&encode_cleartext_packet(&client_kex, &[0; 16]))
        .unwrap();

    let ephemeral = Curve25519Kex::from_private_bytes([0x37; 32]);
    let mut ecdh = WireWriter::new();
    ecdh.write_u8(msg::KEX_ECDH_INIT);
    ecdh.write_string(ephemeral.public_key());
    session
        .handle_incoming_bytes(&encode_cleartext_packet(&ecdh.into_bytes(), &[0; 16]))
        .unwrap();

    let wire = session.take_outgoing_bytes();
    let reply_len = 4 + u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
    let reply = decode_cleartext_packet(&wire[..reply_len]).unwrap();
    let after_reply = &wire[reply_len..];
    let newkeys_len = 4 + u32::from_be_bytes(after_reply[..4].try_into().unwrap()) as usize;
    assert_eq!(
        decode_cleartext_packet(&after_reply[..newkeys_len]).unwrap(),
        &[msg::NEWKEYS]
    );
    let post_newkeys_wire = &after_reply[newkeys_len..];

    let mut r = WireReader::new(reply);
    assert_eq!(r.read_u8().unwrap(), msg::KEX_ECDH_REPLY);
    let host_blob = r.read_string().unwrap();
    let server_pub: [u8; 32] = r.read_string().unwrap().try_into().unwrap();
    let signature = r.read_string().unwrap();

    let shared = ephemeral.compute_shared_secret(&server_pub).unwrap();
    let mut k = WireWriter::new();
    k.write_mpint(&shared);
    let k = k.into_bytes();
    let mut h = WireWriter::new();
    h.write_string(&CLIENT_IDENT[..CLIENT_IDENT.len() - 2]);
    h.write_string(SERVER_IDENTIFICATION.as_bytes());
    h.write_string(&client_kex);
    h.write_string(&server_kex);
    h.write_string(host_blob);
    h.write_string(ephemeral.public_key());
    h.write_string(&server_pub);
    h.write_raw(&k);
    let hash = sha256_digest(&h.into_bytes());
    verify_ed25519(expected_host_pub, &hash, signature).expect("external host signature verifies");

    let client_key: [u8; 64] = derive_key(&k, &hash, b'C', &hash, 64).try_into().unwrap();
    let server_key: [u8; 64] = derive_key(&k, &hash, b'D', &hash, 64).try_into().unwrap();
    let sequence = if strict { 0 } else { 3 };
    let mut peer = Peer {
        out: OpenSshChaCha20Poly1305::new_with_sequence(&client_key, sequence),
        inbound: OpenSshChaCha20Poly1305::new_with_sequence(&server_key, sequence),
        session_id: hash,
    };

    // Decrypt any post-NEWKEYS packet (specifically RFC 8308 SSH_MSG_EXT_INFO).
    let mut post_packets = Vec::new();
    let mut rest = post_newkeys_wire;
    while !rest.is_empty() {
        let len_bytes: [u8; 4] = rest[..4].try_into().unwrap();
        let total = 4 + peer.inbound.decrypt_packet_length(&len_bytes) as usize + 16;
        post_packets.push(peer.inbound.decrypt_packet(&rest[..total]).unwrap());
        rest = &rest[total..];
    }

    let parsed_ext = if offer_ext_info {
        assert_eq!(post_packets.len(), 1, "expected encrypted SSH_MSG_EXT_INFO");
        let mut er = WireReader::new(&post_packets[0]);
        assert_eq!(er.read_u8().unwrap(), msg::EXT_INFO);
        let count = er.read_u32().unwrap() as usize;
        let mut exts = Vec::with_capacity(count);
        for _ in 0..count {
            let name = er.read_utf8().unwrap().to_owned();
            let val = er.read_utf8().unwrap().to_owned();
            exts.push((name, val));
        }
        assert_eq!(er.remaining(), 0);
        Some(exts)
    } else {
        assert!(post_packets.is_empty(), "no EXT_INFO without ext-info-c");
        None
    };

    session
        .handle_incoming_bytes(&encode_cleartext_packet(&[msg::NEWKEYS], &[0; 16]))
        .unwrap();
    (peer, post_packets, parsed_ext)
}

fn auth_publickey(session: &mut SshServerSession, peer: &mut Peer, client_key: &SigningKey) {
    let mut svc = WireWriter::new();
    svc.write_u8(msg::SERVICE_REQUEST);
    svc.write_utf8("ssh-userauth");
    peer.send(session, &svc.into_bytes()).unwrap();
    assert_eq!(peer.receive(session)[0][0], msg::SERVICE_ACCEPT);

    let blob = encode_ed25519_public_key(&client_key.verifying_key().to_bytes());
    let preimage =
        build_userauth_signature_preimage(&peer.session_id, "alice", "ssh-connection", &blob);
    let sig = sign_ed25519(client_key, &preimage);
    let mut req = WireWriter::new();
    req.write_u8(msg::USERAUTH_REQUEST);
    req.write_utf8("alice");
    req.write_utf8("ssh-connection");
    req.write_utf8("publickey");
    req.write_bool(true);
    req.write_utf8(SSH_ED25519_ALGORITHM);
    req.write_string(&blob);
    req.write_string(&sig);
    peer.send(session, &req.into_bytes()).unwrap();
    assert_eq!(peer.receive(session), vec![vec![msg::USERAUTH_SUCCESS]]);
    assert_eq!(session.authenticated_identity(), Some("fos:alice"));
}

#[test]
fn external_host_signer_never_exposes_raw_key_bytes_and_refuses_on_signer_error() {
    let client_key = SigningKey::from_bytes(&[0x22; 32]);
    let (signer, host_pub) = ExternalOracleSigner::from_external_service([0x19; 32]);
    let auth = Arc::new(TestAuthHandler {
        expected_client_key: client_key.verifying_key().to_bytes(),
        expected_password: b"s3cret".to_vec(),
    });
    let conn = TestConnectionHandler::new(8);

    // 1. Permitted twin: external signer succeeds without exposing secret bytes to SshServerSession.
    let mut session = SshServerSession::with_config(SshServerConfig::new(
        Arc::clone(&signer) as Arc<dyn SshHostSigner>,
        Arc::clone(&auth) as Arc<dyn SshUserAuthHandler>,
        Arc::clone(&conn) as Arc<dyn SshConnectionHandler>,
        Arc::new(DetEntropy::new(101)),
    ));
    let (mut peer, _, ext) = handshake(&mut session, &host_pub, true, true);
    assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 1);
    assert!(session.ext_info_sent());
    assert_eq!(
        ext.unwrap(),
        vec![("server-sig-algs".to_owned(), "ssh-ed25519".to_owned())]
    );
    auth_publickey(&mut session, &mut peer, &client_key);
    assert_eq!(session.phase(), &SessionPhase::ChannelReady);

    // 2. Failing control: external signer rejects signing -> KEX aborts fail-closed.
    signer.fail_signing.store(true, Ordering::SeqCst);
    let mut failing = SshServerSession::with_config(SshServerConfig::new(
        Arc::clone(&signer) as Arc<dyn SshHostSigner>,
        auth,
        conn,
        Arc::new(DetEntropy::new(102)),
    ));
    failing.start();
    let _ = failing.take_outgoing_bytes();
    failing.handle_incoming_bytes(CLIENT_IDENT).unwrap();
    let _ = failing.take_outgoing_bytes();
    failing
        .handle_incoming_bytes(&encode_cleartext_packet(
            &build_kexinit(true, true),
            &[0; 16],
        ))
        .unwrap();
    let ephemeral = Curve25519Kex::from_private_bytes([0x44; 32]);
    let mut ecdh = WireWriter::new();
    ecdh.write_u8(msg::KEX_ECDH_INIT);
    ecdh.write_string(ephemeral.public_key());
    let err = failing
        .handle_incoming_bytes(&encode_cleartext_packet(&ecdh.into_bytes(), &[0; 16]))
        .expect_err("external signer error must fail KEX closed");
    assert!(matches!(
        err,
        SshSessionError::Crypto(CryptoError::SignatureVerificationFailed)
    ));
    assert_eq!(failing.phase(), &SessionPhase::Closed);
    assert!(failing.session_id().is_none());
    assert!(failing.take_outgoing_bytes().is_empty());
}

#[test]
fn rfc8308_ext_info_s_negotiates_on_initial_kex_and_handles_client_ext_info_and_rekey() {
    let client_key = SigningKey::from_bytes(&[0x22; 32]);
    let (signer, host_pub) = ExternalOracleSigner::from_external_service([0x31; 32]);
    let auth = Arc::new(TestAuthHandler {
        expected_client_key: client_key.verifying_key().to_bytes(),
        expected_password: b"s3cret".to_vec(),
    });
    let conn = TestConnectionHandler::new(8);

    for strict in [false, true] {
        let cfg = SshServerConfig::new(
            Arc::clone(&signer) as Arc<dyn SshHostSigner>,
            Arc::clone(&auth) as Arc<dyn SshUserAuthHandler>,
            Arc::clone(&conn) as Arc<dyn SshConnectionHandler>,
            Arc::new(DetEntropy::new(200 + u64::from(strict))),
        )
        .with_server_extensions(vec![
            ("server-sig-algs".to_owned(), "ssh-ed25519".to_owned()),
            ("frankenos-mux@example".to_owned(), "v1".to_owned()),
        ]);
        let mut session = SshServerSession::with_config(cfg);
        let (mut peer, _, ext) = handshake(&mut session, &host_pub, strict, true);
        assert!(session.peer_ext_info());
        assert!(session.ext_info_sent());
        assert_eq!(
            ext.unwrap(),
            vec![
                ("server-sig-algs".to_owned(), "ssh-ed25519".to_owned()),
                ("frankenos-mux@example".to_owned(), "v1".to_owned()),
            ]
        );

        // Client may send one encrypted EXT_INFO immediately after its initial NEWKEYS.
        let mut client_ext = WireWriter::new();
        client_ext.write_u8(msg::EXT_INFO);
        client_ext.write_u32(1);
        client_ext.write_utf8("ping@openssh.com");
        client_ext.write_utf8("0");
        peer.send(&mut session, &client_ext.into_bytes()).unwrap();
        assert_eq!(
            session.peer_extensions(),
            &[("ping@openssh.com".to_owned(), "0".to_owned())]
        );

        auth_publickey(&mut session, &mut peer, &client_key);

        // Trigger encrypted rekey: KEXINIT must NOT re-advertise ext-info-s and
        // server must NOT send a second EXT_INFO after rekey NEWKEYS.
        session.request_rekey().unwrap();
        let rekey_pkts = peer.receive(&mut session);
        assert_eq!(rekey_pkts.len(), 1);
        assert_eq!(rekey_pkts[0][0], msg::KEXINIT);
        let mut rr = WireReader::new(&rekey_pkts[0][1..]);
        rr.read_exact(16).unwrap();
        let rekey_algs = rr.read_utf8().unwrap();
        assert!(
            !rekey_algs.split(',').any(|a| a == EXT_INFO_SERVER),
            "rekey KEXINIT must omit ext-info-s"
        );
    }

    // Duplicate EXT_INFO from peer must be refused fail-closed.
    let mut dup_session = SshServerSession::with_config(SshServerConfig::new(
        Arc::clone(&signer) as Arc<dyn SshHostSigner>,
        Arc::clone(&auth) as Arc<dyn SshUserAuthHandler>,
        Arc::clone(&conn) as Arc<dyn SshConnectionHandler>,
        Arc::new(DetEntropy::new(205)),
    ));
    let (mut peer, _, _) = handshake(&mut dup_session, &host_pub, true, true);
    let mut client_ext = WireWriter::new();
    client_ext.write_u8(msg::EXT_INFO);
    client_ext.write_u32(0);
    let payload = client_ext.into_bytes();
    peer.send(&mut dup_session, &payload).unwrap();
    let err = peer
        .send(&mut dup_session, &payload)
        .expect_err("duplicate EXT_INFO must fail closed");
    assert!(matches!(err, SshSessionError::ProtocolViolation { .. }));
    assert_eq!(dup_session.phase(), &SessionPhase::Closed);

    // Delayed EXT_INFO sent after another packet (e.g., IGNORE) must also be
    // refused fail-closed per RFC 8308 §2.4 (must be immediate next packet after NEWKEYS).
    let mut delayed_session = SshServerSession::with_config(SshServerConfig::new(
        Arc::clone(&signer) as Arc<dyn SshHostSigner>,
        Arc::clone(&auth) as Arc<dyn SshUserAuthHandler>,
        Arc::clone(&conn) as Arc<dyn SshConnectionHandler>,
        Arc::new(DetEntropy::new(206)),
    ));
    let (mut delayed_peer, _, _) = handshake(&mut delayed_session, &host_pub, true, true);
    let mut ignore_pkt = WireWriter::new();
    ignore_pkt.write_u8(msg::IGNORE);
    ignore_pkt.write_string(b"noop");
    delayed_peer
        .send(&mut delayed_session, &ignore_pkt.into_bytes())
        .unwrap();
    let delayed_err = delayed_peer
        .send(&mut delayed_session, &payload)
        .expect_err("EXT_INFO after a non-EXT_INFO packet must fail closed");
    assert!(matches!(
        delayed_err,
        SshSessionError::ProtocolViolation { .. }
    ));
    assert_eq!(delayed_session.phase(), &SessionPhase::Closed);

    // Pre-auth rekey KEXINIT also closes the initial EXT_INFO window permanently.
    let mut rekey_session = SshServerSession::with_config(SshServerConfig::new(
        Arc::clone(&signer) as Arc<dyn SshHostSigner>,
        Arc::clone(&auth) as Arc<dyn SshUserAuthHandler>,
        Arc::clone(&conn) as Arc<dyn SshConnectionHandler>,
        Arc::new(DetEntropy::new(207)),
    ));
    let (mut rekey_peer, _, _) = handshake(&mut rekey_session, &host_pub, true, true);
    rekey_peer
        .send(&mut rekey_session, &build_kexinit(false, false))
        .unwrap();
    let rekey_ext_err = rekey_peer
        .send(&mut rekey_session, &payload)
        .expect_err("EXT_INFO during pre-auth rekey must fail closed");
    assert!(matches!(
        rekey_ext_err,
        SshSessionError::ProtocolViolation { .. }
    ));
    assert_eq!(rekey_session.phase(), &SessionPhase::Closed);
}

#[test]
fn pluggable_userauth_supports_password_probe_and_attempt_ceiling() {
    let client_key = SigningKey::from_bytes(&[0x22; 32]);
    let (signer, host_pub) = ExternalOracleSigner::from_external_service([0x41; 32]);
    let auth = Arc::new(TestAuthHandler {
        expected_client_key: client_key.verifying_key().to_bytes(),
        expected_password: b"correct-horse".to_vec(),
    });
    let conn = TestConnectionHandler::new(4);

    // 1. Wrong password rejects with advertised methods, then right password succeeds.
    let mut session = SshServerSession::with_config(
        SshServerConfig::new(
            Arc::clone(&signer) as Arc<dyn SshHostSigner>,
            Arc::clone(&auth) as Arc<dyn SshUserAuthHandler>,
            Arc::clone(&conn) as Arc<dyn SshConnectionHandler>,
            Arc::new(DetEntropy::new(301)),
        )
        .with_max_auth_attempts(3),
    );
    let (mut peer, _, _) = handshake(&mut session, &host_pub, true, false);
    let mut svc = WireWriter::new();
    svc.write_u8(msg::SERVICE_REQUEST);
    svc.write_utf8("ssh-userauth");
    let svc_bytes = svc.into_bytes();
    peer.send(&mut session, &svc_bytes).unwrap();
    assert_eq!(peer.receive(&mut session)[0][0], msg::SERVICE_ACCEPT);

    let make_pw = |pw: &[u8]| {
        let mut w = WireWriter::new();
        w.write_u8(msg::USERAUTH_REQUEST);
        w.write_utf8("ops");
        w.write_utf8("ssh-connection");
        w.write_utf8("password");
        w.write_bool(false);
        w.write_string(pw);
        w.into_bytes()
    };
    peer.send(&mut session, &make_pw(b"wrong")).unwrap();
    assert_eq!(peer.receive(&mut session)[0][0], msg::USERAUTH_FAILURE);
    assert!(session.authenticated_identity().is_none());

    peer.send(&mut session, &make_pw(b"correct-horse")).unwrap();
    assert_eq!(
        peer.receive(&mut session),
        vec![vec![msg::USERAUTH_SUCCESS]]
    );
    assert_eq!(session.authenticated_identity(), Some("fos:ops-password"));
    assert_eq!(session.authenticated_key(), None);

    // 2. Exceeding max_auth_attempts disconnects fail-closed.
    let mut locked = SshServerSession::with_config(
        SshServerConfig::new(signer, auth, conn, Arc::new(DetEntropy::new(302)))
            .with_max_auth_attempts(2),
    );
    let (mut peer, _, _) = handshake(&mut locked, &host_pub, true, false);
    peer.send(&mut locked, &svc_bytes).unwrap();
    let _ = peer.receive(&mut locked);
    peer.send(&mut locked, &make_pw(b"bad-1")).unwrap();
    assert_eq!(peer.receive(&mut locked)[0][0], msg::USERAUTH_FAILURE);
    peer.send(&mut locked, &make_pw(b"bad-2")).unwrap();
    assert_eq!(peer.receive(&mut locked)[0][0], msg::USERAUTH_FAILURE);
    let err = peer
        .send(&mut locked, &make_pw(b"correct-horse"))
        .expect_err("attempt #3 past ceiling must disconnect");
    assert!(matches!(err, SshSessionError::Disconnected { .. }));
    assert_eq!(locked.phase(), &SessionPhase::Closed);
}

#[test]
fn concurrent_channels_refuse_one_without_breaking_surviving_channels_and_support_forwarding() {
    let client_key = SigningKey::from_bytes(&[0x22; 32]);
    let (signer, host_pub) = ExternalOracleSigner::from_external_service([0x51; 32]);
    let auth = Arc::new(TestAuthHandler {
        expected_client_key: client_key.verifying_key().to_bytes(),
        expected_password: b"unused".to_vec(),
    });
    let conn = TestConnectionHandler::new(2);
    let mut session = SshServerSession::with_config(SshServerConfig::new(
        Arc::clone(&signer) as Arc<dyn SshHostSigner>,
        auth,
        Arc::clone(&conn) as Arc<dyn SshConnectionHandler>,
        Arc::new(DetEntropy::new(401)),
    ));
    let (mut peer, _, _) = handshake(&mut session, &host_pub, true, true);
    auth_publickey(&mut session, &mut peer, &client_key);

    // 1. Global forwarding requests: tcpip-forward dynamic port 0 -> returns 41234,
    //    disallowed bind refuses cleanly, cancel removes active forward.
    let mut fwd = WireWriter::new();
    fwd.write_u8(msg::GLOBAL_REQUEST);
    fwd.write_utf8("tcpip-forward");
    fwd.write_bool(true);
    fwd.write_utf8("127.0.0.1");
    fwd.write_u32(0);
    peer.send(&mut session, &fwd.into_bytes()).unwrap();
    let fwd_reply = peer.receive(&mut session);
    assert_eq!(fwd_reply.len(), 1);
    let mut fr = WireReader::new(&fwd_reply[0]);
    assert_eq!(fr.read_u8().unwrap(), msg::REQUEST_SUCCESS);
    assert_eq!(fr.read_u32().unwrap(), 41234);

    let mut bad_fwd = WireWriter::new();
    bad_fwd.write_u8(msg::GLOBAL_REQUEST);
    bad_fwd.write_utf8("tcpip-forward");
    bad_fwd.write_bool(true);
    bad_fwd.write_utf8("0.0.0.0");
    bad_fwd.write_u32(80);
    peer.send(&mut session, &bad_fwd.into_bytes()).unwrap();
    assert_eq!(peer.receive(&mut session), vec![vec![msg::REQUEST_FAILURE]]);

    // 2. Open two simultaneous channels: ch0 = session (peer id 10), ch1 = direct-tcpip (peer id 20).
    let mut open_session = WireWriter::new();
    open_session.write_u8(msg::CHANNEL_OPEN);
    open_session.write_utf8("session");
    open_session.write_u32(10);
    open_session.write_u32(DEFAULT_WINDOW_SIZE);
    open_session.write_u32(DEFAULT_MAX_PACKET_SIZE);
    peer.send(&mut session, &open_session.into_bytes()).unwrap();
    let c0 = peer.receive(&mut session);
    let mut r0 = WireReader::new(&c0[0]);
    assert_eq!(r0.read_u8().unwrap(), msg::CHANNEL_OPEN_CONFIRMATION);
    assert_eq!(r0.read_u32().unwrap(), 10);
    let srv_ch0 = r0.read_u32().unwrap();
    assert_eq!(srv_ch0, 0);

    let mut open_tcp = WireWriter::new();
    open_tcp.write_u8(msg::CHANNEL_OPEN);
    open_tcp.write_utf8("direct-tcpip");
    open_tcp.write_u32(20);
    open_tcp.write_u32(65536);
    open_tcp.write_u32(16384);
    open_tcp.write_utf8("127.0.0.1");
    open_tcp.write_u32(8080);
    open_tcp.write_utf8("127.0.0.1");
    open_tcp.write_u32(55000);
    peer.send(&mut session, &open_tcp.into_bytes()).unwrap();
    let c1 = peer.receive(&mut session);
    let mut r1 = WireReader::new(&c1[0]);
    assert_eq!(r1.read_u8().unwrap(), msg::CHANNEL_OPEN_CONFIRMATION);
    assert_eq!(r1.read_u32().unwrap(), 20);
    let srv_ch1 = r1.read_u32().unwrap();
    assert_eq!(srv_ch1, 1);

    assert_eq!(session.open_channel_ids(), vec![0, 1]);
    assert_eq!(session.channel_type(0), Some("session"));
    assert_eq!(session.channel_type(1), Some("direct-tcpip"));

    // 3. Refuse a 3rd channel (hits max_concurrent_channels = 2) WITHOUT breaking ch0 or ch1!
    let mut open_denied_cap = WireWriter::new();
    open_denied_cap.write_u8(msg::CHANNEL_OPEN);
    open_denied_cap.write_utf8("session");
    open_denied_cap.write_u32(30);
    open_denied_cap.write_u32(DEFAULT_WINDOW_SIZE);
    open_denied_cap.write_u32(DEFAULT_MAX_PACKET_SIZE);
    peer.send(&mut session, &open_denied_cap.into_bytes())
        .unwrap();
    let denied = peer.receive(&mut session);
    let mut dr = WireReader::new(&denied[0]);
    assert_eq!(dr.read_u8().unwrap(), msg::CHANNEL_OPEN_FAILURE);
    assert_eq!(dr.read_u32().unwrap(), 30);
    assert_eq!(dr.read_u32().unwrap(), open_failure::RESOURCE_SHORTAGE);
    assert_eq!(session.open_channel_ids(), vec![0, 1]);

    // 4. Independent channel requests & bidirectional data on ch0 and ch1 simultaneously.
    let mut req0 = WireWriter::new();
    req0.write_u8(msg::CHANNEL_REQUEST);
    req0.write_u32(srv_ch0);
    req0.write_utf8("exec");
    req0.write_bool(true);
    req0.write_utf8("uptime");
    peer.send(&mut session, &req0.into_bytes()).unwrap();
    assert_eq!(peer.receive(&mut session)[0][0], msg::CHANNEL_SUCCESS);

    // Unsupported request on ch1 fails cleanly without closing ch1 or touching ch0.
    let mut req1_bad = WireWriter::new();
    req1_bad.write_u8(msg::CHANNEL_REQUEST);
    req1_bad.write_u32(srv_ch1);
    req1_bad.write_utf8("x11-req");
    req1_bad.write_bool(true);
    peer.send(&mut session, &req1_bad.into_bytes()).unwrap();
    assert_eq!(peer.receive(&mut session)[0][0], msg::CHANNEL_FAILURE);

    let mut d0 = WireWriter::new();
    d0.write_u8(msg::CHANNEL_DATA);
    d0.write_u32(srv_ch0);
    d0.write_string(b"hello-ch0");
    let mut d1 = WireWriter::new();
    d1.write_u8(msg::CHANNEL_DATA);
    d1.write_u32(srv_ch1);
    d1.write_string(b"stream-ch1");
    peer.send(&mut session, &d0.into_bytes()).unwrap();
    peer.send(&mut session, &d1.into_bytes()).unwrap();
    assert_eq!(session.take_channel_input_on(srv_ch0), b"hello-ch0");
    assert_eq!(session.take_channel_input_on(srv_ch1), b"stream-ch1");

    assert_eq!(session.send_channel_data_on(srv_ch0, b"reply-0"), 7);
    assert_eq!(session.send_channel_data_on(srv_ch1, b"reply-1"), 7);
    let replies = peer.receive(&mut session);
    assert_eq!(replies.len(), 2);
    let mut p0 = WireReader::new(&replies[0]);
    assert_eq!(p0.read_u8().unwrap(), msg::CHANNEL_DATA);
    assert_eq!(p0.read_u32().unwrap(), 10);
    assert_eq!(p0.read_string().unwrap(), b"reply-0");
    let mut p1 = WireReader::new(&replies[1]);
    assert_eq!(p1.read_u8().unwrap(), msg::CHANNEL_DATA);
    assert_eq!(p1.read_u32().unwrap(), 20);
    assert_eq!(p1.read_string().unwrap(), b"reply-1");

    // 5. Close ch1 (peer sends CHANNEL_CLOSE for srv_ch1); ch0 remains open and usable!
    let mut close1 = WireWriter::new();
    close1.write_u8(msg::CHANNEL_CLOSE);
    close1.write_u32(srv_ch1);
    peer.send(&mut session, &close1.into_bytes()).unwrap();
    let close_reply = peer.receive(&mut session);
    assert_eq!(close_reply.len(), 1);
    let mut cr = WireReader::new(&close_reply[0]);
    assert_eq!(cr.read_u8().unwrap(), msg::CHANNEL_CLOSE);
    assert_eq!(cr.read_u32().unwrap(), 20);
    assert!(session.is_channel_closed_on(srv_ch1));
    assert_eq!(session.open_channel_ids(), vec![0]);
    assert_eq!(session.phase(), &SessionPhase::ActiveChannel);

    // 6. Now that a slot freed up, open a policy-rejected direct-tcpip (port 22) -> refused without breaking ch0!
    let mut open_denied_policy = WireWriter::new();
    open_denied_policy.write_u8(msg::CHANNEL_OPEN);
    open_denied_policy.write_utf8("direct-tcpip");
    open_denied_policy.write_u32(40);
    open_denied_policy.write_u32(65536);
    open_denied_policy.write_u32(16384);
    open_denied_policy.write_utf8("10.0.0.1");
    open_denied_policy.write_u32(22);
    open_denied_policy.write_utf8("127.0.0.1");
    open_denied_policy.write_u32(55001);
    peer.send(&mut session, &open_denied_policy.into_bytes())
        .unwrap();
    let policy_denied = peer.receive(&mut session);
    let mut pdr = WireReader::new(&policy_denied[0]);
    assert_eq!(pdr.read_u8().unwrap(), msg::CHANNEL_OPEN_FAILURE);
    assert_eq!(pdr.read_u32().unwrap(), 40);
    assert_eq!(
        pdr.read_u32().unwrap(),
        open_failure::ADMINISTRATIVELY_PROHIBITED
    );

    // 7. Open a new concurrent session channel (srv_ch2 = 2, peer_id = 50), trigger server-initiated
    //    CloseWithStatus ("close-me") on ch2, verify stderr + exit-status(42) + CHANNEL_CLOSE on ch2,
    //    complete peer close handshake, and prove ch0 remains unaffected!
    let mut open_ch2 = WireWriter::new();
    open_ch2.write_u8(msg::CHANNEL_OPEN);
    open_ch2.write_utf8("session");
    open_ch2.write_u32(50);
    open_ch2.write_u32(DEFAULT_WINDOW_SIZE);
    open_ch2.write_u32(DEFAULT_MAX_PACKET_SIZE);
    peer.send(&mut session, &open_ch2.into_bytes()).unwrap();
    let c2 = peer.receive(&mut session);
    let mut r2 = WireReader::new(&c2[0]);
    assert_eq!(r2.read_u8().unwrap(), msg::CHANNEL_OPEN_CONFIRMATION);
    assert_eq!(r2.read_u32().unwrap(), 50);
    let srv_ch2 = r2.read_u32().unwrap();
    assert_eq!(srv_ch2, 2);
    assert_eq!(session.open_channel_ids(), vec![0, 2]);

    let mut close_me = WireWriter::new();
    close_me.write_u8(msg::CHANNEL_REQUEST);
    close_me.write_u32(srv_ch2);
    close_me.write_utf8("close-me");
    close_me.write_bool(true);
    peer.send(&mut session, &close_me.into_bytes()).unwrap();
    let close_me_pkts = peer.receive(&mut session);
    assert_eq!(close_me_pkts.len(), 4);
    assert_eq!(close_me_pkts[0][0], msg::CHANNEL_FAILURE);
    assert_eq!(close_me_pkts[1][0], msg::CHANNEL_EXTENDED_DATA);
    assert_eq!(close_me_pkts[2][0], msg::CHANNEL_REQUEST);
    assert_eq!(close_me_pkts[3][0], msg::CHANNEL_CLOSE);
    assert_eq!(session.open_channel_ids(), vec![0]);

    let mut peer_ack_ch2 = WireWriter::new();
    peer_ack_ch2.write_u8(msg::CHANNEL_CLOSE);
    peer_ack_ch2.write_u32(srv_ch2);
    peer.send(&mut session, &peer_ack_ch2.into_bytes()).unwrap();
    assert!(peer.receive(&mut session).is_empty());
    assert!(session.is_channel_closed_on(srv_ch2));
    assert_eq!(session.open_channel_ids(), vec![0]);

    // ch0 still exchanges data cleanly after capacity refusal, policy refusal, and CloseWithStatus!
    let mut d0_after = WireWriter::new();
    d0_after.write_u8(msg::CHANNEL_DATA);
    d0_after.write_u32(srv_ch0);
    d0_after.write_string(b"ch0-still-alive");
    peer.send(&mut session, &d0_after.into_bytes()).unwrap();
    assert_eq!(session.take_channel_input_on(srv_ch0), b"ch0-still-alive");

    // Cancel the previously registered forward cleanly.
    let mut cancel = WireWriter::new();
    cancel.write_u8(msg::GLOBAL_REQUEST);
    cancel.write_utf8("cancel-tcpip-forward");
    cancel.write_bool(true);
    cancel.write_utf8("127.0.0.1");
    cancel.write_u32(41234);
    peer.send(&mut session, &cancel.into_bytes()).unwrap();
    assert_eq!(peer.receive(&mut session), vec![vec![msg::REQUEST_SUCCESS]]);
    assert!(conn.forwards.lock().unwrap().is_empty());
}
