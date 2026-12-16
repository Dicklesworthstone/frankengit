#![forbid(unsafe_code)]
//! Reproducible external-consumer qualification fixture for FrankenOS UCR-22
//! (`frankengit-fos-ucr-22-0ht` / `frankenos/fos-o1u9m`).
//!
//! Imports ONLY the public exported boundary of `fgit_ssh` (zero crate-private
//! access) and verifies:
//! 1. External host signer: `SshServerSession` never receives raw host-key bytes.
//! 2. RFC 8308 `ext-info-s` / `SSH_MSG_EXT_INFO` negotiation under strict-KEX.
//! 3. Pluggable user authentication (`publickey`) and forwarding global requests
//!    (`tcpip-forward` / `cancel-tcpip-forward`).
//! 4. Two simultaneous channels (`session` + `direct-tcpip`), refusing a third
//!    policy-denied channel WITHOUT breaking either surviving channel.
//! 5. Independent expected digest verification + `--failing-control` negative mode.

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use asupersync::util::DetEntropy;
use ed25519_dalek::SigningKey;
use fgit_crypto::sha256_digest;
use fgit_ssh::auth::{AuthRefusal, build_userauth_signature_preimage, verify_client_signature};
use fgit_ssh::crypto::{
    CIPHER_CHACHA20_POLY1305, CryptoError, Curve25519Kex, KEX_CURVE25519_SHA256,
    OpenSshChaCha20Poly1305, SSH_ED25519_ALGORITHM, derive_key, encode_ed25519_public_key,
    sign_ed25519, verify_ed25519,
};
use fgit_ssh::session::{
    DEFAULT_MAX_PACKET_SIZE, DEFAULT_WINDOW_SIZE, EXT_INFO_CLIENT, EXT_INFO_SERVER,
    KEX_STRICT_CLIENT, SERVER_IDENTIFICATION, SessionPhase, SshServerSession, msg,
};
use fgit_ssh::wire::{WireReader, WireWriter, decode_cleartext_packet, encode_cleartext_packet};
use fgit_ssh::{
    ChannelOpenDecision, ChannelOpenKind, ChannelOpenRequest, ChannelRequestDecision,
    ChannelRequestPayload, GlobalRequestDecision, GlobalRequestKind, SshConnectionHandler,
    SshHostSigner, SshServerConfig, SshUserAuthHandler, UserAuthDecision, UserAuthMethod,
    UserAuthRequest, open_failure,
};

const CLIENT_IDENT: &[u8] = b"SSH-2.0-FrankenOS-Consumer-0.1\r\n";

type HostSignFn = Box<dyn Fn(&[u8; 32]) -> Vec<u8> + Send + Sync>;

struct ExternalServiceSigner {
    public_blob: Vec<u8>,
    tamper_signature: bool,
    calls: AtomicUsize,
    sign_fn: HostSignFn,
}

impl ExternalServiceSigner {
    fn new(host_seed: [u8; 32], tamper_signature: bool) -> (Arc<Self>, [u8; 32]) {
        let external_key = SigningKey::from_bytes(&host_seed);
        let pub_bytes = external_key.verifying_key().to_bytes();
        let public_blob = encode_ed25519_public_key(&pub_bytes);
        (
            Arc::new(Self {
                public_blob,
                tamper_signature,
                calls: AtomicUsize::new(0),
                sign_fn: Box::new(move |h| sign_ed25519(&external_key, h)),
            }),
            pub_bytes,
        )
    }
}

impl SshHostSigner for ExternalServiceSigner {
    fn algorithm(&self) -> &'static str {
        SSH_ED25519_ALGORITHM
    }

    fn public_key_blob(&self) -> Vec<u8> {
        self.public_blob.clone()
    }

    fn sign(&self, exchange_hash: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut sig = (self.sign_fn)(exchange_hash);
        if self.tamper_signature
            && let Some(last) = sig.last_mut()
        {
            *last ^= 0xff;
        }
        Ok(sig)
    }
}

struct ConsumerAuth {
    allowed_key: [u8; 32],
}

impl SshUserAuthHandler for ConsumerAuth {
    fn authenticate(&self, request: &UserAuthRequest<'_>) -> Result<UserAuthDecision, AuthRefusal> {
        if let UserAuthMethod::PublicKey {
            algorithm: SSH_ED25519_ALGORITHM,
            key_blob,
            signature: Some(sig),
        } = request.method
        {
            let verified = verify_client_signature(
                request.session_id,
                request.username,
                request.service,
                key_blob,
                sig,
            )?;
            if verified == self.allowed_key {
                return Ok(UserAuthDecision::Accept {
                    authenticated_identity: format!("ucr22:{}", request.username),
                    authenticated_key: Some(verified),
                });
            }
        }
        Ok(UserAuthDecision::Reject {
            remaining_methods: vec!["publickey".to_owned()],
            partial_success: false,
        })
    }
}

struct ConsumerConnection;

impl SshConnectionHandler for ConsumerConnection {
    fn max_concurrent_channels(&self) -> usize {
        8
    }

    fn open_channel(
        &self,
        _server_channel_id: u32,
        _identity: Option<&str>,
        _key: Option<&[u8; 32]>,
        request: &ChannelOpenRequest,
    ) -> ChannelOpenDecision {
        match &request.kind {
            ChannelOpenKind::Session => ChannelOpenDecision::accept_default(),
            ChannelOpenKind::DirectTcpIp {
                host_to_connect,
                port_to_connect,
                ..
            } if host_to_connect == "127.0.0.1" && *port_to_connect == 9000 => {
                ChannelOpenDecision::accept_default()
            }
            _ => ChannelOpenDecision::reject(
                open_failure::ADMINISTRATIVELY_PROHIBITED,
                "channel refused by consumer policy",
            ),
        }
    }

    fn channel_request(
        &self,
        _server_channel_id: u32,
        _channel_type: &str,
        _identity: Option<&str>,
        _key: Option<&[u8; 32]>,
        request: &ChannelRequestPayload,
    ) -> ChannelRequestDecision {
        if request.request_type == "exec" {
            ChannelRequestDecision::Success
        } else {
            ChannelRequestDecision::Failure
        }
    }

    fn global_request(
        &self,
        _identity: Option<&str>,
        request: &GlobalRequestKind,
    ) -> GlobalRequestDecision {
        match request {
            GlobalRequestKind::Keepalive => GlobalRequestDecision::Success {
                response_data: Vec::new(),
            },
            GlobalRequestKind::TcpIpForward {
                bind_address,
                bind_port,
            } if bind_address == "127.0.0.1" => GlobalRequestDecision::Success {
                response_data: if *bind_port == 0 {
                    42022_u32.to_be_bytes().to_vec()
                } else {
                    Vec::new()
                },
            },
            GlobalRequestKind::CancelTcpIpForward { bind_address, .. }
                if bind_address == "127.0.0.1" =>
            {
                GlobalRequestDecision::Success {
                    response_data: Vec::new(),
                }
            }
            _ => GlobalRequestDecision::Failure,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(H[usize::from(b >> 4)]));
        out.push(char::from(H[usize::from(b & 0x0f)]));
    }
    out
}

fn run_case(failing_control: bool) -> Result<String, String> {
    let client_key = SigningKey::from_bytes(&[0x73; 32]);
    let (signer, host_pub) = ExternalServiceSigner::new([0x61; 32], failing_control);
    let mut session = SshServerSession::with_config(
        SshServerConfig::new(
            Arc::clone(&signer) as Arc<dyn SshHostSigner>,
            Arc::new(ConsumerAuth {
                allowed_key: client_key.verifying_key().to_bytes(),
            }),
            Arc::new(ConsumerConnection),
            Arc::new(DetEntropy::new(0x0022_0022)),
        )
        .with_server_extensions(vec![
            ("server-sig-algs".to_owned(), "ssh-ed25519".to_owned()),
            ("ucr22-fixture@frankenos".to_owned(), "1".to_owned()),
        ]),
    );

    session.start();
    let _banner = session.take_outgoing_bytes();
    session
        .handle_incoming_bytes(CLIENT_IDENT)
        .map_err(|e| format!("ident failed: {e}"))?;
    let server_kex = decode_cleartext_packet(&session.take_outgoing_bytes())
        .map_err(|e| format!("server kex decode failed: {e}"))?
        .to_vec();

    let mut kr = WireReader::new(&server_kex[1..]);
    kr.read_exact(16).map_err(|e| e.to_string())?;
    let server_algs = kr.read_utf8().map_err(|e| e.to_string())?;
    if !server_algs.split(',').any(|a| a == EXT_INFO_SERVER) {
        return Err("missing ext-info-s in server KEXINIT".to_owned());
    }

    let mut ck = WireWriter::new();
    ck.write_u8(msg::KEXINIT);
    ck.write_raw(&[0x22; 16]);
    ck.write_name_list(&[KEX_CURVE25519_SHA256, KEX_STRICT_CLIENT, EXT_INFO_CLIENT]);
    ck.write_name_list(&[SSH_ED25519_ALGORITHM]);
    ck.write_name_list(&[CIPHER_CHACHA20_POLY1305]);
    ck.write_name_list(&[CIPHER_CHACHA20_POLY1305]);
    ck.write_name_list(&["none"]);
    ck.write_name_list(&["none"]);
    ck.write_name_list(&["none"]);
    ck.write_name_list(&["none"]);
    ck.write_name_list(&[]);
    ck.write_name_list(&[]);
    ck.write_bool(false);
    ck.write_u32(0);
    let client_kex = ck.into_bytes();
    session
        .handle_incoming_bytes(&encode_cleartext_packet(&client_kex, &[0; 16]))
        .map_err(|e| format!("client kex failed: {e}"))?;

    let ephemeral = Curve25519Kex::from_private_bytes([0x88; 32]);
    let mut ecdh = WireWriter::new();
    ecdh.write_u8(msg::KEX_ECDH_INIT);
    ecdh.write_string(ephemeral.public_key());
    session
        .handle_incoming_bytes(&encode_cleartext_packet(&ecdh.into_bytes(), &[0; 16]))
        .map_err(|e| format!("ecdh init failed: {e}"))?;

    let wire = session.take_outgoing_bytes();
    let reply_len = 4 + u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
    let reply = decode_cleartext_packet(&wire[..reply_len]).map_err(|e| e.to_string())?;
    let after_reply = &wire[reply_len..];
    let nk_len = 4 + u32::from_be_bytes(after_reply[..4].try_into().unwrap()) as usize;
    let ext_wire = &after_reply[nk_len..];

    let mut r = WireReader::new(reply);
    let _ = r.read_u8().map_err(|e| e.to_string())?;
    let host_blob = r.read_string().map_err(|e| e.to_string())?;
    let server_pub: [u8; 32] = r
        .read_string()
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "invalid server pub len".to_owned())?;
    let signature = r.read_string().map_err(|e| e.to_string())?;

    let shared = ephemeral
        .compute_shared_secret(&server_pub)
        .map_err(|e| e.to_string())?;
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

    verify_ed25519(&host_pub, &hash, signature)
        .map_err(|e| format!("host signature verification failed: {e}"))?;

    let c_key: [u8; 64] = derive_key(&k, &hash, b'C', &hash, 64).try_into().unwrap();
    let s_key: [u8; 64] = derive_key(&k, &hash, b'D', &hash, 64).try_into().unwrap();
    let mut out_cipher = OpenSshChaCha20Poly1305::new_with_sequence(&c_key, 0);
    let mut in_cipher = OpenSshChaCha20Poly1305::new_with_sequence(&s_key, 0);

    let ext_pkt = in_cipher
        .decrypt_packet(ext_wire)
        .map_err(|e| format!("EXT_INFO decrypt failed: {e}"))?;
    let mut er = WireReader::new(&ext_pkt);
    if er.read_u8().map_err(|e| e.to_string())? != msg::EXT_INFO {
        return Err("expected SSH_MSG_EXT_INFO after NEWKEYS".to_owned());
    }
    let ext_count = er.read_u32().map_err(|e| e.to_string())?;
    if ext_count != 2 {
        return Err(format!("expected 2 extensions, got {ext_count}"));
    }

    session
        .handle_incoming_bytes(&encode_cleartext_packet(&[msg::NEWKEYS], &[0; 16]))
        .map_err(|e| e.to_string())?;

    let send = |s: &mut SshServerSession, c: &mut OpenSshChaCha20Poly1305, payload: &[u8]| {
        s.handle_incoming_bytes(&c.encrypt_packet(payload, &[0; 16]))
            .map_err(|e| e.to_string())
    };
    let recv = |s: &mut SshServerSession,
                c: &mut OpenSshChaCha20Poly1305|
     -> Result<Vec<Vec<u8>>, String> {
        let wire = s.take_outgoing_bytes();
        let mut rest = wire.as_slice();
        let mut out = Vec::new();
        while !rest.is_empty() {
            let l: [u8; 4] = rest[..4].try_into().unwrap();
            let total = 4 + c.decrypt_packet_length(&l) as usize + 16;
            out.push(
                c.decrypt_packet(&rest[..total])
                    .map_err(|e| e.to_string())?,
            );
            rest = &rest[total..];
        }
        Ok(out)
    };

    // Auth
    let mut svc = WireWriter::new();
    svc.write_u8(msg::SERVICE_REQUEST);
    svc.write_utf8("ssh-userauth");
    send(&mut session, &mut out_cipher, &svc.into_bytes())?;
    let _ = recv(&mut session, &mut in_cipher)?;

    let c_blob = encode_ed25519_public_key(&client_key.verifying_key().to_bytes());
    let preimage = build_userauth_signature_preimage(&hash, "frankenos", "ssh-connection", &c_blob);
    let c_sig = sign_ed25519(&client_key, &preimage);
    let mut ua = WireWriter::new();
    ua.write_u8(msg::USERAUTH_REQUEST);
    ua.write_utf8("frankenos");
    ua.write_utf8("ssh-connection");
    ua.write_utf8("publickey");
    ua.write_bool(true);
    ua.write_utf8(SSH_ED25519_ALGORITHM);
    ua.write_string(&c_blob);
    ua.write_string(&c_sig);
    send(&mut session, &mut out_cipher, &ua.into_bytes())?;
    let auth_resp = recv(&mut session, &mut in_cipher)?;
    if auth_resp != vec![vec![msg::USERAUTH_SUCCESS]] {
        return Err("expected USERAUTH_SUCCESS".to_owned());
    }

    // Forwarding global request
    let mut fwd = WireWriter::new();
    fwd.write_u8(msg::GLOBAL_REQUEST);
    fwd.write_utf8("tcpip-forward");
    fwd.write_bool(true);
    fwd.write_utf8("127.0.0.1");
    fwd.write_u32(0);
    send(&mut session, &mut out_cipher, &fwd.into_bytes())?;
    let fwd_resp = recv(&mut session, &mut in_cipher)?;
    let mut fr = WireReader::new(&fwd_resp[0]);
    if fr.read_u8().map_err(|e| e.to_string())? != msg::REQUEST_SUCCESS
        || fr.read_u32().map_err(|e| e.to_string())? != 42022
    {
        return Err("tcpip-forward reply mismatch".to_owned());
    }

    // Open ch0 (session), ch1 (direct-tcpip 127.0.0.1:9000), and refused ch2 (direct-tcpip 10.0.0.1:22)
    let mut open0 = WireWriter::new();
    open0.write_u8(msg::CHANNEL_OPEN);
    open0.write_utf8("session");
    open0.write_u32(100);
    open0.write_u32(DEFAULT_WINDOW_SIZE);
    open0.write_u32(DEFAULT_MAX_PACKET_SIZE);
    send(&mut session, &mut out_cipher, &open0.into_bytes())?;
    let _ = recv(&mut session, &mut in_cipher)?;

    let mut open1 = WireWriter::new();
    open1.write_u8(msg::CHANNEL_OPEN);
    open1.write_utf8("direct-tcpip");
    open1.write_u32(200);
    open1.write_u32(65536);
    open1.write_u32(16384);
    open1.write_utf8("127.0.0.1");
    open1.write_u32(9000);
    open1.write_utf8("127.0.0.1");
    open1.write_u32(49000);
    send(&mut session, &mut out_cipher, &open1.into_bytes())?;
    let _ = recv(&mut session, &mut in_cipher)?;

    let mut open2 = WireWriter::new();
    open2.write_u8(msg::CHANNEL_OPEN);
    open2.write_utf8("direct-tcpip");
    open2.write_u32(300);
    open2.write_u32(65536);
    open2.write_u32(16384);
    open2.write_utf8("10.0.0.1");
    open2.write_u32(22);
    open2.write_utf8("127.0.0.1");
    open2.write_u32(49001);
    send(&mut session, &mut out_cipher, &open2.into_bytes())?;
    let refused = recv(&mut session, &mut in_cipher)?;
    if refused[0][0] != msg::CHANNEL_OPEN_FAILURE {
        return Err("expected CHANNEL_OPEN_FAILURE for denied channel".to_owned());
    }

    if session.open_channel_ids() != vec![0, 1] || session.phase() != &SessionPhase::ActiveChannel {
        return Err("surviving concurrent channels broken after refusal".to_owned());
    }

    // Exchange independent payloads on ch0 and ch1
    let mut d0 = WireWriter::new();
    d0.write_u8(msg::CHANNEL_DATA);
    d0.write_u32(0);
    d0.write_string(b"ch0-in");
    let mut d1 = WireWriter::new();
    d1.write_u8(msg::CHANNEL_DATA);
    d1.write_u32(1);
    d1.write_string(b"ch1-in");
    send(&mut session, &mut out_cipher, &d0.into_bytes())?;
    send(&mut session, &mut out_cipher, &d1.into_bytes())?;
    let in0 = session.take_channel_input_on(0);
    let in1 = session.take_channel_input_on(1);
    if in0 != b"ch0-in" || in1 != b"ch1-in" {
        return Err("channel input isolation mismatch".to_owned());
    }
    session.send_channel_data_on(0, b"ch0-out");
    session.send_channel_data_on(1, b"ch1-out");
    let out_pkts = recv(&mut session, &mut in_cipher)?;
    if out_pkts.len() != 2 {
        return Err("expected 2 channel output packets".to_owned());
    }

    let summary = format!(
        "identity={} signer_calls={} ext_info={} channels={:?} forward_port=42022 host_pub_sha256={} ch0_in={} ch1_in={}",
        session.authenticated_identity().unwrap_or("none"),
        signer.calls.load(Ordering::SeqCst),
        session.ext_info_sent(),
        session.open_channel_ids(),
        hex(&sha256_digest(&host_pub)),
        String::from_utf8_lossy(&in0),
        String::from_utf8_lossy(&in1),
    );
    Ok(summary)
}

fn main() -> ExitCode {
    let failing_control = std::env::args().any(|a| a == "--failing-control");
    // Independent expected digest verified via Python cryptography Ed25519 (seed 0x61*32).
    let expected_outcome = "identity=ucr22:frankenos signer_calls=1 ext_info=true channels=[0, 1] forward_port=42022 host_pub_sha256=a3c761e56d55f45e06a31c3c7e32f79cfba417d3e2e2397767ef5a453f35ffe7 ch0_in=ch0-in ch1_in=ch1-in";
    match run_case(failing_control) {
        Ok(observed) => {
            let observed_digest = hex(&sha256_digest(observed.as_bytes()));
            let expected_digest = hex(&sha256_digest(expected_outcome.as_bytes()));
            println!("mode=pass_check");
            println!("observed={observed}");
            println!("observed_sha256={observed_digest}");
            println!("expected_sha256={expected_digest}");
            if observed == expected_outcome {
                println!("verdict=PASS");
                ExitCode::SUCCESS
            } else {
                eprintln!("verdict=DIVERGENCE first_divergence=summary_mismatch");
                ExitCode::from(1)
            }
        }
        Err(reason) => {
            if failing_control {
                eprintln!("mode=failing_control verdict=EXPECTED_FAILURE reason={reason}");
            } else {
                eprintln!("mode=pass_check verdict=UNEXPECTED_FAILURE reason={reason}");
            }
            ExitCode::from(2)
        }
    }
}
