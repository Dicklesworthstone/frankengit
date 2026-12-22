#![forbid(unsafe_code)]
//! Parser, state-machine, and boundary tests for `shallow <oid>` packets in
//! `git-receive-pack` (`frankengit-push-from-shallow-clone-7e4pl`, AC 6 & Deliver 5).

use fgit_pack::Deadline;
use fgit_wire::receive::{
    QuarantineReceipt, ReceiveContext, ReceiveError, ReceiveLimits, ReceivePack, ReceivePhase,
    ReceiveQuarantineHandoff, ReceiveRequest, SignedPushProfile,
};
use fgit_wire::{AnyGitOid, Capabilities, GitObjectFormat, Packet, WireLimits};

const SHA1_A: &str = "1111111111111111111111111111111111111111";
const SHA1_B: &str = "2222222222222222222222222222222222222222";
const SHA1_C: &str = "3333333333333333333333333333333333333333";
const SHA1_ZERO: &str = "0000000000000000000000000000000000000000";

const SHA256_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA256_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA256_ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Default)]
struct RecordingHandoff {
    calls: usize,
    saw_pack: bool,
    request: Option<ReceiveRequest>,
    shallows: Vec<AnyGitOid>,
}

impl ReceiveQuarantineHandoff for RecordingHandoff {
    fn handoff(
        &mut self,
        request: &ReceiveRequest,
        pack: Option<&fgit_pack::QuarantinedPack>,
        _receipt: &QuarantineReceipt,
    ) -> Result<(), ReceiveError> {
        self.calls += 1;
        self.saw_pack = pack.is_some();
        self.request = Some(request.clone());
        Ok(())
    }

    fn handoff_with_deadline_and_shallows(
        &mut self,
        request: &ReceiveRequest,
        pack: Option<&fgit_pack::QuarantinedPack>,
        receipt: &QuarantineReceipt,
        client_shallows: &[AnyGitOid],
        _deadline: &mut dyn Deadline,
    ) -> Result<(), ReceiveError> {
        self.shallows = client_shallows.to_vec();
        self.handoff(request, pack, receipt)
    }
}

fn capabilities(source: &[u8]) -> Capabilities {
    Capabilities::parse_v1(source, &WireLimits::default()).expect("fixture capabilities")
}

fn context_with_limits(format: GitObjectFormat, limits: ReceiveLimits) -> ReceiveContext {
    let fmt_name = match format {
        GitObjectFormat::Sha1 => "sha1",
        GitObjectFormat::Sha256 => "sha256",
    };
    let caps = format!("report-status delete-refs atomic object-format={fmt_name}");
    ReceiveContext::new(
        format,
        capabilities(caps.as_bytes()),
        limits,
        SignedPushProfile::Refuse,
    )
    .expect("fixture receive context")
}

fn signed_context(nonce: &[u8]) -> ReceiveContext {
    ReceiveContext::new(
        GitObjectFormat::Sha1,
        capabilities(b"delete-refs push-cert=nonce-1 report-status object-format=sha1"),
        ReceiveLimits::default(),
        SignedPushProfile::ParseV1 {
            expected_nonce: nonce.to_vec(),
        },
    )
    .expect("fixture signed receive context")
}

fn cmd_packet(old: &str, new: &str, name: &str, caps: Option<&str>) -> Packet {
    let mut line = format!("{old} {new} {name}").into_bytes();
    if let Some(caps) = caps {
        line.push(0);
        line.extend_from_slice(caps.as_bytes());
    }
    Packet::Data(line)
}

fn empty_pack(format: GitObjectFormat) -> Vec<u8> {
    let mut pack = b"PACK\0\0\0\x02\0\0\0\0".to_vec();
    match format {
        GitObjectFormat::Sha1 => pack.extend_from_slice(fgit_crypto::sha1_digest(&pack).as_slice()),
        GitObjectFormat::Sha256 => {
            pack.extend_from_slice(fgit_crypto::sha256_digest(&pack).as_slice());
        }
    }
    pack
}

fn push_valid_cert_packets(
    machine: &mut ReceivePack,
    insert_shallow_in: Option<&str>,
) -> Result<(), ReceiveError> {
    machine.push_packet(Packet::Data(b"push-cert\0report-status push-cert".to_vec()))?;
    machine.push_packet(Packet::Data(b"certificate version 0.1\n".to_vec()))?;
    if insert_shallow_in == Some("header") {
        machine.push_packet(Packet::Data(format!("shallow {SHA1_A}\n").into_bytes()))?;
    }
    machine.push_packet(Packet::Data(
        b"pusher Alice <a@example.invalid> 1 +0000\n".to_vec(),
    ))?;
    machine.push_packet(Packet::Data(
        b"pushee https://example.invalid/repo.git\n".to_vec(),
    ))?;
    machine.push_packet(Packet::Data(b"nonce nonce-1\n".to_vec()))?;
    machine.push_packet(Packet::Data(b"\n".to_vec()))?;
    if insert_shallow_in == Some("commands") {
        machine.push_packet(Packet::Data(format!("shallow {SHA1_A}\n").into_bytes()))?;
    }
    machine.push_packet(Packet::Data(
        format!("{SHA1_ZERO} {SHA1_B} refs/heads/signed\n").into_bytes(),
    ))?;
    machine.push_packet(Packet::Data(b"-----BEGIN PGP SIGNATURE-----\n".to_vec()))?;
    machine.push_packet(Packet::Data(b"iQEzBAABCAAdFiEEtest\n".to_vec()))?;
    machine.push_packet(Packet::Data(b"-----END PGP SIGNATURE-----\n".to_vec()))?;
    machine.push_packet(Packet::Data(b"push-cert-end\n".to_vec()))?;
    machine.push_packet(Packet::Flush)?;
    Ok(())
}

#[test]
fn valid_shallow_packets_before_commands_and_duplicates_are_accepted_and_excluded_from_request() {
    for (format, a, b, zero, fmt_cap) in [
        (GitObjectFormat::Sha1, SHA1_A, SHA1_B, SHA1_ZERO, "sha1"),
        (
            GitObjectFormat::Sha256,
            SHA256_A,
            SHA256_B,
            SHA256_ZERO,
            "sha256",
        ),
    ] {
        let ctx = context_with_limits(format, ReceiveLimits::default());
        let mut shallow_machine = ReceivePack::new(ctx.clone()).unwrap();
        let mut plain_machine = ReceivePack::new(ctx).unwrap();

        // Duplicate shallow packets are harmless and deduplicated.
        shallow_machine
            .push_packet(Packet::Data(format!("shallow {a}").into_bytes()))
            .unwrap();
        shallow_machine
            .push_packet(Packet::Data(format!("shallow {a}\n").into_bytes()))
            .unwrap();
        shallow_machine
            .push_packet(Packet::Data(format!("shallow {b}").into_bytes()))
            .unwrap();

        let caps = format!("report-status object-format={fmt_cap}");
        for m in [&mut shallow_machine, &mut plain_machine] {
            m.push_packet(cmd_packet(zero, b, "refs/heads/main", Some(&caps)))
                .unwrap();
            m.push_packet(Packet::Flush).unwrap();
            m.push_bytes(&empty_pack(format)).unwrap();
        }

        let mut shallow_handoff = RecordingHandoff::default();
        let mut plain_handoff = RecordingHandoff::default();
        let mut live = || true;
        let shallow_done = shallow_machine
            .finish_with_handoff(&mut shallow_handoff, &mut live)
            .expect("shallow receive succeeds");
        let plain_done = plain_machine
            .finish_with_handoff(&mut plain_handoff, &mut live)
            .expect("plain receive succeeds");

        assert_eq!(shallow_handoff.shallows.len(), 2, "duplicates deduplicated");
        assert!(plain_handoff.shallows.is_empty());
        // Deliver 5: ReceiveRequest is byte/field-identical regardless of shallow hints.
        assert_eq!(shallow_done.request, plain_done.request);
    }
}

#[test]
fn shallow_delete_only_push_requires_no_pack() {
    let ctx = context_with_limits(GitObjectFormat::Sha1, ReceiveLimits::default());
    let mut machine = ReceivePack::new(ctx).unwrap();
    machine
        .push_packet(Packet::Data(format!("shallow {SHA1_A}").into_bytes()))
        .unwrap();
    machine
        .push_packet(cmd_packet(
            SHA1_B,
            SHA1_ZERO,
            "refs/heads/delete-me",
            Some("report-status delete-refs"),
        ))
        .unwrap();
    machine.push_packet(Packet::Flush).unwrap();
    assert_eq!(machine.phase(), ReceivePhase::Ready);

    let mut handoff = RecordingHandoff::default();
    let mut live = || true;
    machine
        .finish_with_handoff(&mut handoff, &mut live)
        .expect("shallow delete-only needs no pack");
    assert_eq!(handoff.calls, 1);
    assert!(!handoff.saw_pack);
    assert_eq!(handoff.shallows.len(), 1);
}

#[test]
fn too_many_shallow_packets_refuses_with_accepted_at_limit_twin() {
    let limits = ReceiveLimits {
        max_shallow_lines: 2,
        ..ReceiveLimits::default()
    };
    let ctx = context_with_limits(GitObjectFormat::Sha1, limits);

    // Accepted twin: exactly 2 shallow packets (at limit).
    let mut ok = ReceivePack::new(ctx.clone()).unwrap();
    ok.push_packet(Packet::Data(format!("shallow {SHA1_A}").into_bytes()))
        .unwrap();
    ok.push_packet(Packet::Data(format!("shallow {SHA1_B}").into_bytes()))
        .unwrap();
    ok.push_packet(cmd_packet(
        SHA1_ZERO,
        SHA1_C,
        "refs/heads/ok",
        Some("report-status"),
    ))
    .unwrap();
    ok.push_packet(Packet::Flush).unwrap();
    assert_eq!(ok.phase(), ReceivePhase::Pack);

    // Refused: 3rd shallow packet (even as a duplicate!) exceeds max_shallow_lines=2.
    let mut bad = ReceivePack::new(ctx).unwrap();
    bad.push_packet(Packet::Data(format!("shallow {SHA1_A}").into_bytes()))
        .unwrap();
    bad.push_packet(Packet::Data(format!("shallow {SHA1_A}").into_bytes()))
        .unwrap();
    let err = bad
        .push_packet(Packet::Data(format!("shallow {SHA1_A}").into_bytes()))
        .expect_err("3rd shallow packet must fail closed");
    assert_eq!(err, ReceiveError::TooManyShallowPackets { limit: 2 });
    assert_eq!(bad.phase(), ReceivePhase::Refused);
}

#[test]
fn malformed_shallow_packets_wrong_hash_length_empty_and_zero_id_refuse_with_accepted_twins() {
    // Wrong hash length: SHA-256 OID in SHA-1 repo (and vice versa).
    let sha1_ctx = context_with_limits(GitObjectFormat::Sha1, ReceiveLimits::default());
    let sha256_ctx = context_with_limits(GitObjectFormat::Sha256, ReceiveLimits::default());

    for (ctx, bad_line, good_line) in [
        (
            sha1_ctx.clone(),
            format!("shallow {SHA256_A}"),
            format!("shallow {SHA1_A}"),
        ),
        (
            sha256_ctx,
            format!("shallow {SHA1_A}"),
            format!("shallow {SHA256_A}"),
        ),
        (
            sha1_ctx.clone(),
            "shallow".to_owned(),
            format!("shallow {SHA1_A}"),
        ),
        (
            sha1_ctx.clone(),
            "shallow ".to_owned(),
            format!("shallow {SHA1_A}"),
        ),
        (
            sha1_ctx.clone(),
            format!("shallow {SHA1_ZERO}"),
            format!("shallow {SHA1_A}"),
        ),
        (
            sha1_ctx.clone(),
            format!("shallow {SHA1_A} extra"),
            format!("shallow {SHA1_A}"),
        ),
        (
            sha1_ctx,
            format!("shallow\0report-status"),
            format!("shallow {SHA1_A}"),
        ),
    ] {
        let mut refused = ReceivePack::new(ctx.clone()).unwrap();
        let err = refused
            .push_packet(Packet::Data(bad_line.clone().into_bytes()))
            .expect_err(&format!("must refuse malformed shallow line {bad_line:?}"));
        assert!(
            matches!(err, ReceiveError::MalformedShallowPacket { .. }),
            "expected MalformedShallowPacket for {bad_line:?}, got {err:?}"
        );
        assert_eq!(refused.phase(), ReceivePhase::Refused);

        let mut accepted = ReceivePack::new(ctx).unwrap();
        accepted
            .push_packet(Packet::Data(good_line.into_bytes()))
            .expect("accepted twin must succeed");
        assert_eq!(accepted.client_shallows().len(), 1);
    }
}

#[test]
fn shallow_packet_after_first_command_refuses_with_before_command_twin() {
    let ctx = context_with_limits(GitObjectFormat::Sha1, ReceiveLimits::default());

    // Accepted twin: shallow before first command.
    let mut ok = ReceivePack::new(ctx.clone()).unwrap();
    ok.push_packet(Packet::Data(format!("shallow {SHA1_A}").into_bytes()))
        .unwrap();
    ok.push_packet(cmd_packet(
        SHA1_ZERO,
        SHA1_B,
        "refs/heads/a",
        Some("report-status"),
    ))
    .unwrap();
    ok.push_packet(Packet::Flush).unwrap();
    assert_eq!(ok.phase(), ReceivePhase::Pack);

    // Refused: shallow after first command.
    let mut bad = ReceivePack::new(ctx).unwrap();
    bad.push_packet(cmd_packet(
        SHA1_ZERO,
        SHA1_B,
        "refs/heads/a",
        Some("report-status"),
    ))
    .unwrap();
    let err = bad
        .push_packet(Packet::Data(format!("shallow {SHA1_A}").into_bytes()))
        .expect_err("shallow after command must fail closed");
    assert_eq!(err, ReceiveError::UnexpectedShallowPacket);
    assert_eq!(bad.phase(), ReceivePhase::Refused);
}

#[test]
fn shallow_packet_before_push_cert_succeeds_and_inside_push_cert_refuses() {
    let ctx = signed_context(b"nonce-1");

    // Accepted twin: shallow BEFORE push-cert.
    let mut ok = ReceivePack::new(ctx.clone()).unwrap();
    ok.push_packet(Packet::Data(format!("shallow {SHA1_A}").into_bytes()))
        .unwrap();
    push_valid_cert_packets(&mut ok, None).expect("shallow before push-cert succeeds");
    assert_eq!(ok.phase(), ReceivePhase::Pack);
    assert_eq!(ok.client_shallows().len(), 1);

    // Refused: shallow inside push-cert header section.
    let mut bad_hdr = ReceivePack::new(ctx.clone()).unwrap();
    let err_hdr = push_valid_cert_packets(&mut bad_hdr, Some("header"))
        .expect_err("shallow inside push-cert header must fail closed");
    assert_eq!(err_hdr, ReceiveError::UnexpectedShallowPacket);
    assert_eq!(bad_hdr.phase(), ReceivePhase::Refused);

    // Refused: shallow inside push-cert command section.
    let mut bad_cmd = ReceivePack::new(ctx).unwrap();
    let err_cmd = push_valid_cert_packets(&mut bad_cmd, Some("commands"))
        .expect_err("shallow inside push-cert commands must fail closed");
    assert_eq!(err_cmd, ReceiveError::UnexpectedShallowPacket);
    assert_eq!(bad_cmd.phase(), ReceivePhase::Refused);
}

#[test]
fn shallow_packets_only_without_commands_refuses_missing_commands() {
    let ctx = context_with_limits(GitObjectFormat::Sha1, ReceiveLimits::default());
    let mut bad = ReceivePack::new(ctx).unwrap();
    bad.push_packet(Packet::Data(format!("shallow {SHA1_A}").into_bytes()))
        .unwrap();
    let err = bad
        .push_packet(Packet::Flush)
        .expect_err("shallow-only flush must fail closed");
    assert_eq!(err, ReceiveError::MissingCommands);
    assert_eq!(bad.phase(), ReceivePhase::Refused);
}
