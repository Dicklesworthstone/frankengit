//! frankengit-bqhn: a git:// or SSH upload session whose selected pack is slow
//! to prepare releases its deferred negotiation prefix, then one empty band-1
//! packet per interval, as upstream's `uploadpack.keepAlive`. Without sideband
//! nothing may precede the pack, and a refusal after the prefix can only be a
//! band-3 message.

use super::*;
use crate::{
    GitDaemonSessionDeadline, GitDaemonSessionTimeout, GitDaemonSessionWorkScaling,
    GitDaemonTransportRefusal,
};
use std::fmt::Display;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const PACK: &[u8] = b"PACK standing in for a selected pack";
const SLOW: Duration = Duration::from_millis(80);
const EAGER: UploadKeepalive = UploadKeepalive::from_interval(Duration::from_millis(5));

struct OnePack(Option<Vec<u8>>);
impl PackPayloadSource for OnePack {
    fn next_chunk(&mut self, _: usize) -> Result<Option<Vec<u8>>, WireError> {
        Ok(self.0.take())
    }
}

fn pack() -> OnePack {
    OnePack(Some(PACK.to_vec()))
}

fn oid() -> AnyGitOid {
    AnyGitOid::from_hex(GitHashAlgorithm::Sha1, &"1".repeat(40)).unwrap()
}

fn fetch(version: UploadPackVersion, sideband: bool) -> Vec<u8> {
    let oid = oid();
    if version == UploadPackVersion::V2 {
        packets(&[
            Packet::Data(b"command=fetch\n".to_vec()),
            Packet::Delimiter,
            Packet::Data(format!("want {oid}\n").into_bytes()),
            Packet::Data(b"done\n".to_vec()),
            Packet::Flush,
        ])
    } else {
        let caps = if sideband { " side-band-64k" } else { "" };
        packets(&[
            Packet::Data(format!("want {oid}{caps}\n").into_bytes()),
            Packet::Flush,
            Packet::Data(b"done\n".to_vec()),
        ])
    }
}

fn serve<E: Display, W: Write + Send>(
    version: UploadPackVersion,
    sideband: bool,
    keepalive: UploadKeepalive,
    deadline: Option<&GitDaemonSessionDeadline>,
    writer: &mut W,
    public_refusal: fn(&E) -> Option<Vec<u8>>,
    mut build: impl FnMut() -> Result<OnePack, GitDaemonServeError<E>>,
) -> Result<GitDaemonSessionOutcome, GitDaemonServeError<E>> {
    let repository = Repository(vec![
        AdvertisedRef::new(oid(), b"refs/heads/main", &WireLimits::default()).unwrap(),
    ]);
    let input = fetch(version, sideband);
    serve_git_daemon_upload_pack_after_greeting(
        &mut input.as_slice(),
        writer,
        GitDaemonRequest {
            repository_path: GitDaemonRepositoryPath::parse(b"/repo.git").unwrap(),
            service: GitDaemonService::UploadPack(version),
        },
        &repository,
        Capabilities::parse_v1(b"side-band-64k", &WireLimits::default()).unwrap(),
        WireLimits::default(),
        deadline,
        keepalive,
        public_refusal,
        |_, _| build(),
    )
}

fn decode(bytes: &[u8]) -> Vec<Packet> {
    let mut decoder = fgit_wire::PktLineDecoder::new(WireLimits::default()).unwrap();
    let output = decoder.push(bytes).unwrap();
    decoder.finish().unwrap();
    output
}

fn keepalive() -> Packet {
    Packet::Data(vec![1])
}

fn prefix(version: UploadPackVersion) -> Packet {
    if version == UploadPackVersion::V2 {
        Packet::Data(b"packfile\n".to_vec())
    } else {
        Packet::Data(b"NAK\n".to_vec())
    }
}

fn without_keepalives(packets: &[Packet]) -> Vec<Packet> {
    packets
        .iter()
        .filter(|packet| **packet != keepalive())
        .cloned()
        .collect()
}

fn total_expanded() -> NodePackMaterializationRefusal {
    PackWriteError::Pack(PackError::TotalExpandedLimit {
        actual: 8192,
        limit: 4096,
    })
    .into()
}

#[test]
fn a_quiet_sideband_preparation_releases_its_prefix_then_keepalives_before_the_pack() {
    for version in [
        UploadPackVersion::V0,
        UploadPackVersion::V1,
        UploadPackVersion::V2,
    ] {
        let mut quiet = Vec::new();
        let mut kept = Vec::new();
        for (keepalive, writer) in [(UploadKeepalive::DISABLED, &mut quiet), (EAGER, &mut kept)] {
            serve(version, true, keepalive, None, writer, pack_line, || {
                std::thread::sleep(SLOW);
                Ok::<_, GitDaemonServeError<NodePackMaterializationRefusal>>(pack())
            })
            .unwrap();
        }
        let quiet = decode(&quiet);
        let kept = decode(&kept);
        assert!(
            kept.iter().filter(|packet| **packet == keepalive()).count() >= 2,
            "{version:?}: {kept:?}"
        );
        assert_eq!(without_keepalives(&kept), quiet, "{version:?}");
        let released = kept
            .iter()
            .position(|packet| *packet == prefix(version))
            .unwrap();
        let first = kept
            .iter()
            .position(|packet| *packet == keepalive())
            .unwrap();
        assert!(released < first, "{version:?}: {kept:?}");
        let mut data = vec![1];
        data.extend_from_slice(PACK);
        assert!(
            kept.ends_with(&[Packet::Data(data), Packet::Flush]),
            "{version:?}: {kept:?}"
        );
    }
}

#[test]
fn without_sideband_a_slow_preparation_writes_nothing_early() {
    for version in [UploadPackVersion::V0, UploadPackVersion::V1] {
        let mut quiet = Vec::new();
        let mut kept = Vec::new();
        for (keepalive, writer) in [(UploadKeepalive::DISABLED, &mut quiet), (EAGER, &mut kept)] {
            serve(version, false, keepalive, None, writer, pack_line, || {
                std::thread::sleep(SLOW);
                Ok::<_, GitDaemonServeError<NodePackMaterializationRefusal>>(pack())
            })
            .unwrap();
        }
        // Upstream has no room to say anything without sideband; neither do we.
        assert_eq!(kept, quiet, "{version:?}");
        assert!(kept.ends_with(PACK));
    }
}

#[test]
fn a_public_refusal_after_the_prefix_is_band_three_and_before_it_an_err_packet() {
    let line = pack_line(&total_expanded()).unwrap();
    let text = line
        .strip_prefix(b"ERR ")
        .and_then(|text| text.strip_suffix(b"\n"))
        .unwrap();
    let mut fatal = vec![3];
    fatal.extend_from_slice(text);
    for version in [UploadPackVersion::V0, UploadPackVersion::V2] {
        let mut quiet = Vec::new();
        let mut kept = Vec::new();
        for (keepalive, writer) in [(UploadKeepalive::DISABLED, &mut quiet), (EAGER, &mut kept)] {
            let outcome = serve(version, true, keepalive, None, writer, pack_line, || {
                std::thread::sleep(SLOW);
                Err::<OnePack, _>(GitDaemonServeError::Pack(total_expanded()))
            });
            assert!(
                matches!(&outcome, Err(GitDaemonServeError::Pack(error))
                    if error.to_string() == total_expanded().to_string()),
                "{version:?}: {outcome:?}"
            );
        }
        let quiet = decode(&quiet);
        let kept = decode(&kept);
        // The quiet session keeps the ERR-before-prefix shape.
        assert_eq!(
            quiet.last(),
            Some(&Packet::Data(line.clone())),
            "{version:?}"
        );
        assert!(!quiet.contains(&prefix(version)), "{version:?}: {quiet:?}");
        // After the released prefix only band 3 can carry the same text.
        assert!(
            kept.ends_with(&[Packet::Data(fatal.clone()), Packet::Flush]),
            "{version:?}: {kept:?}"
        );
        let released = kept
            .iter()
            .position(|packet| *packet == prefix(version))
            .unwrap();
        assert!(
            kept[released + 1..kept.len() - 2]
                .iter()
                .all(|packet| *packet == keepalive()),
            "{version:?}: {kept:?}"
        );
    }
}

#[test]
fn an_unlisted_refusal_after_the_prefix_keeps_the_generic_fallback_shape() {
    for version in [UploadPackVersion::V0, UploadPackVersion::V2] {
        let mut quiet = Vec::new();
        let mut kept = Vec::new();
        for (keepalive, writer) in [(UploadKeepalive::DISABLED, &mut quiet), (EAGER, &mut kept)] {
            let outcome = serve(
                version,
                true,
                keepalive,
                None,
                writer,
                |_: &&str| None,
                || {
                    std::thread::sleep(SLOW);
                    Err::<OnePack, _>(GitDaemonServeError::Pack("custom build refusal"))
                },
            );
            assert!(matches!(
                outcome,
                Err(GitDaemonServeError::Pack("custom build refusal"))
            ));
        }
        // The generic fallback already writes the prefix before its band-3
        // message, so the kept-alive session differs only by keepalives.
        let quiet = decode(&quiet);
        assert!(quiet.ends_with(&[
            prefix(version),
            Packet::Data(b"\x03custom build refusal".to_vec()),
            Packet::Flush,
        ]));
        assert_eq!(without_keepalives(&decode(&kept)), quiet, "{version:?}");
    }
}

/// Accepts writes until `cut` is set, then fails every one.
struct Cut {
    cut: Arc<AtomicBool>,
    bytes: Vec<u8>,
}
impl Write for Cut {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.cut.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_keepalive_write_abandons_the_session_work_clock() {
    for (keepalive, abandons) in [(UploadKeepalive::DISABLED, false), (EAGER, true)] {
        let deadline = GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::try_new(Duration::from_secs(60)).unwrap(),
            GitDaemonSessionWorkScaling::FLAT,
        );
        let cut = Arc::new(AtomicBool::new(false));
        let mut writer = Cut {
            cut: Arc::clone(&cut),
            bytes: Vec::new(),
        };
        let mut observed = None;
        let outcome = serve(
            UploadPackVersion::V2,
            true,
            keepalive,
            Some(&deadline),
            &mut writer,
            pack_line,
            || {
                // The client goes away once the advertisement is out; the
                // build polls its session clock as a real one does.
                cut.store(true, Ordering::Release);
                let started = Instant::now();
                while started.elapsed() < Duration::from_millis(400) {
                    if deadline.expired() {
                        observed = Some(started.elapsed());
                        return Err(GitDaemonServeError::Transport(
                            GitDaemonTransportRefusal::SessionDeadlineExceeded {
                                operation: "build selected git pack",
                            },
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(pack())
            },
        );
        assert_eq!(observed.is_some(), abandons, "{keepalive:?}");
        assert_eq!(deadline.expired(), abandons, "{keepalive:?}");
        if abandons {
            // The keepalive write error is the session's outcome.
            assert!(
                matches!(
                    outcome,
                    Err(GitDaemonServeError::Transport(
                        GitDaemonTransportRefusal::Io {
                            operation: "write git-daemon pkt-line response",
                            ..
                        }
                    ))
                ),
                "{outcome:?}"
            );
            assert!(observed.unwrap() < Duration::from_millis(200));
        } else {
            // Nobody wrote early, so nothing noticed; the late prefix write
            // fails on its own.
            assert!(outcome.is_err());
        }
    }
}

/// Records when each write happened.
#[derive(Default)]
struct Stamped {
    bytes: Vec<u8>,
    writes: Vec<Instant>,
}
impl Write for Stamped {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes.push(Instant::now());
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn keepalives_stop_when_the_work_clock_is_spent_and_its_refusal_is_band_three() {
    let timeout = Duration::from_millis(150);
    let deadline = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::try_new(timeout).unwrap(),
        GitDaemonSessionWorkScaling::FLAT,
    );
    let expires = deadline.started + timeout;
    let mut writer = Stamped::default();
    let outcome = serve(
        UploadPackVersion::V2,
        true,
        EAGER,
        Some(&deadline),
        &mut writer,
        pack_line,
        || -> Result<OnePack, GitDaemonServeError<NodePackMaterializationRefusal>> {
            // A build that overruns the clock without checking it.
            while Instant::now() < expires + Duration::from_millis(100) {
                std::thread::sleep(Duration::from_millis(2));
            }
            Ok(pack())
        },
    );
    assert!(
        matches!(
            outcome,
            Err(GitDaemonServeError::Transport(
                GitDaemonTransportRefusal::SessionDeadlineExceeded { .. }
            ))
        ),
        "{outcome:?}"
    );
    let packets = decode(&writer.bytes);
    let line = upload_refusal_transport_line();
    let mut fatal = vec![3];
    fatal.extend_from_slice(
        line.strip_prefix(b"ERR ")
            .and_then(|text| text.strip_suffix(b"\n"))
            .unwrap(),
    );
    assert!(
        packets.ends_with(&[Packet::Data(fatal), Packet::Flush]),
        "{packets:?}"
    );
    assert!(packets.contains(&prefix(UploadPackVersion::V2)));
    assert!(packets.contains(&keepalive()));
    // Beats check the clock before writing, so at most one already in
    // flight lands after expiry; an unchecked 5 ms beat would have written
    // about twenty more before the terminal refusal.
    let terminal = *writer.writes.last().unwrap();
    let late = writer
        .writes
        .iter()
        .filter(|at| **at > expires && **at < terminal)
        .count();
    assert!(late <= 1, "{late} early writes followed the expired clock");
}

fn upload_refusal_transport_line() -> Vec<u8> {
    crate::upload_refusal::transport_line(&GitDaemonTransportRefusal::SessionDeadlineExceeded {
        operation: "build selected git pack",
    })
    .expect("a spent work clock is a public refusal")
}
