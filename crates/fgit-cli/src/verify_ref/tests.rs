use super::*;
use fgit_types::GitHashAlgorithm;
use std::cell::Cell;
use std::time::Duration;

mod fixture;
use fixture::{Proof, proof};

struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fg-verify-ref-command-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn arguments(proof: &Proof) -> Vec<String> {
    vec![
        "--input".into(),
        "proof.bin".into(),
        "--trusted-head".into(),
        head_token(proof.head),
        "--ref-hex".into(),
        hex(proof.reference.as_bytes()),
    ]
}

fn selected(proof: &Proof) -> Options {
    options::parse(&arguments(proof)).unwrap()
}

#[test]
fn verified_presence_and_absence_emit_one_exact_raw_ref_receipt_in_both_hash_domains() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for (name, present) in [
            (b"refs/heads/main".as_slice(), true),
            (b"refs/heads/raw-\xff".as_slice(), true),
            (b"refs/heads/absent-\xff".as_slice(), false),
        ] {
            let proof = proof(format, name, present);
            let mut output = Vec::new();
            publish_verified_while(&selected(&proof), &proof.bytes, &|| true, &mut output).unwrap();
            let text = String::from_utf8(output).unwrap();
            assert_eq!(text.lines().count(), 1);
            assert!(text.ends_with('\n'));
            for field in [
                "\"type\":\"verified_ref\"".to_owned(),
                "\"schema_version\":1".to_owned(),
                "\"verified\":true".to_owned(),
                format!("\"source_head\":\"{}\"", head_token(proof.head)),
                format!("\"repository_id\":\"{}\"", hex(proof.repository.as_bytes())),
                format!("\"object_format\":\"{}\"", format.as_str()),
                format!("\"ref_hex\":\"{}\"", hex(name)),
                format!("\"exists\":{present}"),
                "\"read_only\":true".to_owned(),
                "\"freshness_verified\":false".to_owned(),
            ] {
                assert!(text.contains(&field), "missing {field}: {text}");
            }
            if let Some(oid) = proof.oid {
                assert!(text.contains(&format!("\"object_id\":\"{oid}\"")));
            } else {
                assert!(text.contains("\"object_id\":null"));
            }
        }
    }
}

fn refuses_without_output(options: &Options, bytes: &[u8], code: &str) {
    let mut output = Vec::new();
    let failure = publish_verified_while(options, bytes, &|| true, &mut output).unwrap_err();
    assert_eq!(failure.kind, code);
    assert!(!failure.verified);
    assert_eq!(failure.output_state, "none");
    assert!(output.is_empty());
    let rendered = error_json(&failure);
    assert!(rendered.contains("\"type\":\"verified_ref_error\""));
    assert!(rendered.contains("\"verified\":false"));
}

#[test]
fn wrong_head_name_tampered_or_incomplete_frames_never_publish_claimed_ref_metadata() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for present in [true, false] {
            let proof = proof(format, b"refs/heads/raw-\xff", present);
            let mut options = selected(&proof);
            options.head =
                fgit_authority::authority_head_identity(&fgit_codec::harness::genesis_head())
                    .unwrap();
            refuses_without_output(&options, &proof.bytes, "verification_refused");
            options = selected(&proof);
            options.reference = fgit_types::RefName::try_new(b"refs/heads/other").unwrap();
            refuses_without_output(&options, &proof.bytes, "verification_refused");
            let options = selected(&proof);
            let mut altered = proof.bytes.clone();
            *altered.last_mut().unwrap() ^= 1;
            let mut output = Vec::new();
            let failure =
                publish_verified_while(&options, &altered, &|| true, &mut output).unwrap_err();
            assert!(!failure.verified);
            assert!(output.is_empty());
            refuses_without_output(&options, b"unproven ref lookup", "invalid_envelope");
            refuses_without_output(
                &options,
                &proof.bytes[..proof.bytes.len() - 1],
                "invalid_envelope",
            );
            let mut trailing = proof.bytes.clone();
            trailing.push(0);
            refuses_without_output(&options, &trailing, "invalid_envelope");
            refuses_without_output(
                &options,
                &vec![0; MAX_VERIFIED_REF_FRAME_BYTES + 1],
                "invalid_envelope",
            );
        }
    }
}

#[test]
fn independent_pin_exact_ref_and_offline_input_are_required_without_authority_overrides() {
    let proof = proof(GitHashAlgorithm::Sha256, b"refs/heads/raw-\xff", true);
    let base = arguments(&proof);
    let parsed = options::parse(&base).unwrap();
    assert_eq!(parsed.head, proof.head);
    assert_eq!(parsed.reference, proof.reference);
    let mut literal = base.clone();
    literal[4] = "--ref".into();
    literal[5] = "refs/heads/main".into();
    assert_eq!(
        options::parse(&literal).unwrap().reference.as_bytes(),
        b"refs/heads/main"
    );
    for (range, code) in [
        (0..2, "input_required"),
        (2..4, "trusted_head_required"),
        (4..6, "invalid_selection"),
    ] {
        let mut missing = base.clone();
        missing.drain(range);
        assert_eq!(options::parse(&missing).unwrap_err().kind, code);
        // Parse refusal precedes any attempt to read the nonexistent proof path.
        assert_eq!(run(&missing).unwrap_err().kind, code);
    }
    for tail in [
        vec!["--input", "other.bin"],
        vec!["--trusted-head", "alg:1:ff"],
        vec!["--ref", "refs/heads/main"],
        vec!["--ref-hex", "61"],
        vec!["--url", "http://127.0.0.1:8123/repo.git"],
        vec!["--token-file", "credentials"],
        vec!["--output", "file"],
        vec!["--principal", "admin"],
    ] {
        let mut invalid = base.clone();
        invalid.extend(tail.into_iter().map(str::to_owned));
        assert!(options::parse(&invalid).is_err());
    }
    for invalid in [
        "HEAD",
        "main",
        "notes/main",
        "refs/heads/../main",
        "refs/heads/a\0b",
    ] {
        literal[5] = invalid.into();
        assert_eq!(options::parse(&literal).unwrap_err().kind, "invalid_ref");
    }
    for invalid in ["", "ff0", "FF", "zz", &"61".repeat(1025)] {
        let mut raw = base.clone();
        raw[5] = invalid.into();
        assert!(options::parse(&raw).is_err());
    }
    for invalid in [
        "latest",
        "alg:0:ab",
        "alg:01:ab",
        "alg:+1:ab",
        "alg:1:AB",
        "alg:1:",
        "alg:1:abc",
    ] {
        let mut pin = base.clone();
        pin[3] = invalid.into();
        assert!(options::parse(&pin).is_err());
    }
}

#[test]
fn regular_proof_file_bounds_and_symlink_refusal_are_preserved() {
    let scratch = Scratch::new();
    let path = scratch.0.join("proof.bin");
    let proof = proof(GitHashAlgorithm::Sha256, b"refs/heads/main", true);
    std::fs::write(&path, &proof.bytes).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    assert_eq!(
        read_regular(&path, proof.bytes.len(), "proof_file", false, deadline).unwrap(),
        proof.bytes
    );
    assert!(read_regular(&path, proof.bytes.len() - 1, "proof_file", false, deadline).is_err());
    assert!(
        read_regular(
            &scratch.0,
            MAX_VERIFIED_REF_FRAME_BYTES,
            "proof_file",
            false,
            deadline
        )
        .is_err()
    );
    #[cfg(unix)]
    {
        let link = scratch.0.join("proof-link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            read_regular(
                &link,
                MAX_VERIFIED_REF_FRAME_BYTES,
                "proof_file",
                false,
                deadline
            )
            .is_err()
        );
    }
    let oversized = scratch.0.join("oversized.bin");
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(MAX_VERIFIED_REF_FRAME_BYTES as u64 + 1)
        .unwrap();
    let mut args = arguments(&proof);
    args[1] = oversized.to_str().unwrap().into();
    let failure = run(&args).unwrap_err();
    assert_eq!(failure.kind, "proof_file");
    assert!(!failure.verified);
    assert_eq!(failure.output_state, "none");
    assert_eq!(std::fs::read(&path).unwrap(), proof.bytes);
}

#[test]
fn cancellation_at_each_checkpoint_preserves_whether_a_verified_receipt_was_written() {
    let proof = proof(GitHashAlgorithm::Sha256, b"refs/heads/main", true);
    let options = selected(&proof);
    let total = Cell::new(0);
    let mut complete = Vec::new();
    publish_verified_while(
        &options,
        &proof.bytes,
        &|| {
            total.set(total.get() + 1);
            true
        },
        &mut complete,
    )
    .unwrap();
    for allowed in 0..total.get() {
        let polls = Cell::new(0);
        let mut output = Vec::new();
        let failure = publish_verified_while(
            &options,
            &proof.bytes,
            &|| {
                let previous = polls.get();
                polls.set(previous + 1);
                previous < allowed
            },
            &mut output,
        )
        .unwrap_err();
        assert_eq!(failure.kind, "deadline_exceeded");
        if !failure.verified {
            assert!(output.is_empty());
            assert_eq!(failure.output_state, "none");
        } else if output.is_empty() {
            assert_eq!(failure.output_state, "not_written");
        } else {
            assert_eq!(failure.output_state, "partial_or_unwritten");
            assert_eq!(output, complete);
        }
    }
}

struct BrokenOutput;
impl Write for BrokenOutput {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct BrokenFlush(Vec<u8>);
impl Write for BrokenFlush {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
}

#[test]
fn stdout_failures_preserve_verified_status_without_claiming_complete_output() {
    let proof = proof(GitHashAlgorithm::Sha256, b"refs/heads/absent", false);
    let options = selected(&proof);
    let error =
        publish_verified_while(&options, &proof.bytes, &|| true, &mut BrokenOutput).unwrap_err();
    assert!(error.verified);
    assert_eq!(error.kind, "output_failed");
    assert_eq!(error.output_state, "partial_or_unwritten");
    assert!(error_json(&error).contains("\"verified\":true"));
    let mut output = BrokenFlush::default();
    let error = publish_verified_while(&options, &proof.bytes, &|| true, &mut output).unwrap_err();
    assert!(error.verified);
    assert_eq!(error.kind, "output_failed");
    assert_eq!(error.output_state, "partial_or_unwritten");
    let text = String::from_utf8(output.0).unwrap();
    assert!(text.contains("\"exists\":false"));
    assert!(text.contains("\"object_id\":null"));
}
