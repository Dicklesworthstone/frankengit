use super::*;
use fgit_types::{GitHashAlgorithm, GitOid};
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
            "fg-verify-object-command-{}-{}",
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
        "--oid".into(),
        format!("{}:{}", proof.oid.algorithm().as_str(), proof.oid),
    ]
}
fn selected(proof: &Proof) -> Options {
    options::parse(&arguments(proof)).unwrap()
}

#[test]
fn membership_and_absence_emit_exact_typed_object_receipts_in_both_hash_domains() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for present in [false, true] {
            let proof = proof(format, present);
            let mut output = Vec::new();
            publish_verified_while(&selected(&proof), &proof.bytes, &|| true, &mut output).unwrap();
            let text = String::from_utf8(output).unwrap();
            assert_eq!(text.lines().count(), 1);
            assert!(text.ends_with('\n'));
            for field in [
                "\"type\":\"verified_object\"".to_owned(),
                "\"schema_version\":1".to_owned(),
                "\"verified\":true".to_owned(),
                format!("\"source_head\":\"{}\"", head_token(proof.head)),
                format!("\"repository_id\":\"{}\"", hex(proof.repository.as_bytes())),
                format!("\"object_format\":\"{}\"", format.as_str()),
                format!("\"object_id\":\"{}\"", proof.oid),
                format!("\"exists\":{}", proof.present),
                "\"membership_scope\":\"cumulative_admitted_closure\"".to_owned(),
                "\"read_only\":true".to_owned(),
                "\"freshness_verified\":false".to_owned(),
                "\"reachability_verified\":false".to_owned(),
            ] {
                assert!(text.contains(&field), "missing {field}: {text}");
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
    assert!(error_json(&failure).contains("\"type\":\"verified_object_error\""));
}

#[test]
fn substituted_head_object_domain_or_frame_never_emits_claimed_metadata() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for present in [false, true] {
            let proof = proof(format, present);
            let mut options = selected(&proof);
            options.head =
                fgit_authority::authority_head_identity(&fgit_codec::harness::genesis_head())
                    .unwrap();
            refuses_without_output(&options, &proof.bytes, "verification_refused");
            options = selected(&proof);
            options.object_id =
                GitOid::from_hex(format, &"55".repeat(format.digest_len())).unwrap();
            refuses_without_output(&options, &proof.bytes, "verification_refused");
            let other = if format == GitHashAlgorithm::Sha1 {
                GitHashAlgorithm::Sha256
            } else {
                GitHashAlgorithm::Sha1
            };
            options.object_id = GitOid::from_hex(other, &"37".repeat(other.digest_len())).unwrap();
            refuses_without_output(&options, &proof.bytes, "verification_refused");
            let options = selected(&proof);
            let mut altered = proof.bytes.clone();
            *altered.last_mut().unwrap() ^= 1;
            let mut output = Vec::new();
            assert!(publish_verified_while(&options, &altered, &|| true, &mut output).is_err());
            assert!(output.is_empty());
            refuses_without_output(&options, b"unproven object lookup", "invalid_envelope");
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
                &vec![0; MAX_VERIFIED_OBJECT_FRAME_BYTES + 1],
                "invalid_envelope",
            );
        }
    }
}

#[test]
fn input_pin_and_typed_query_are_mandatory_without_network_or_authority_overrides() {
    let proof = proof(GitHashAlgorithm::Sha256, true);
    let base = arguments(&proof);
    let parsed = options::parse(&base).unwrap();
    assert_eq!(parsed.head, proof.head);
    assert_eq!(parsed.object_id, proof.oid);
    for (range, code) in [
        (0..2, "input_required"),
        (2..4, "trusted_head_required"),
        (4..6, "object_id_required"),
    ] {
        let mut missing = base.clone();
        missing.drain(range);
        assert_eq!(options::parse(&missing).unwrap_err().kind, code);
        assert_eq!(run(&missing).unwrap_err().kind, code);
    }
    for tail in [
        vec!["--input", "other.bin"],
        vec!["--trusted-head", "alg:1:ff"],
        vec!["--oid", "sha1:ff"],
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
        "sha1:ff",
        "sha256:zz",
        "SHA256:37",
        "sha256:",
        "sha256:0",
        "latest",
        &format!("sha256:{}", "AB".repeat(32)),
        &format!("sha1:{}", "37".repeat(32)),
        &"37".repeat(32),
        &format!("sha256:{}", "37".repeat(33)),
    ] {
        let mut args = base.clone();
        args[5] = invalid.into();
        assert_eq!(options::parse(&args).unwrap_err().kind, "invalid_object_id");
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
    let proof = proof(GitHashAlgorithm::Sha256, true);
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
            MAX_VERIFIED_OBJECT_FRAME_BYTES,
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
                MAX_VERIFIED_OBJECT_FRAME_BYTES,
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
        .set_len(MAX_VERIFIED_OBJECT_FRAME_BYTES as u64 + 1)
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
    let proof = proof(GitHashAlgorithm::Sha256, true);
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
    let proof = proof(GitHashAlgorithm::Sha256, false);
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
    assert!(text.contains(&format!("\"object_id\":\"{}\"", proof.oid)));
}
