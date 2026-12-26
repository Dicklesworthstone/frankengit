use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
fn state() -> State {
    State::new(
        "0101 0202 0303 sha256".into(),
        &[b"refs/heads/main".to_vec(), b"refs/heads/z\xff".to_vec()],
    )
    .unwrap()
}
fn pin(number: u64, byte: u8) -> Pin {
    Pin {
        number,
        digest: [byte; 32],
    }
}
const REF: &[u8] = b"refs/heads/main";

#[test]
fn codec_roundtrip_keeps_scope_raw_names_and_exact_checkpoints() {
    let mut s = state();
    s.begin(REF).unwrap();
    s.acknowledge(REF, pin(7, 4), None).unwrap();
    let bytes = s.encode().unwrap();
    assert_eq!(State::decode(&bytes, &state()).unwrap(), s);
    assert_eq!(
        state().encode().unwrap(),
        State::decode(&state().encode().unwrap(), &state())
            .unwrap()
            .encode()
            .unwrap()
    );
}
#[test]
fn changed_namespace_or_reference_set_cannot_reset_progress() {
    let bytes = state().encode().unwrap();
    let other = State::new("0101 0202 0404 sha256".into(), &[REF.to_vec()]).unwrap();
    assert!(State::decode(&bytes, &other).is_err());
    assert!(
        State::decode(
            &bytes,
            &State::new(state().binding, &[REF.to_vec()]).unwrap()
        )
        .is_err()
    );
}
#[test]
fn malformed_noncanonical_truncated_and_oversized_states_refuse() {
    let bytes = state().encode().unwrap();
    for cut in 0..bytes.len() {
        assert!(State::decode(&bytes[..cut], &state()).is_err());
    }
    for suffix in [b"\n".as_slice(), b" ", b"injected"] {
        assert!(State::decode(&[bytes.as_slice(), suffix].concat(), &state()).is_err());
    }
    let text = String::from_utf8(bytes).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert!(
        State::decode(
            format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]).as_bytes(),
            &state()
        )
        .is_err()
    );
    assert!(State::decode(&vec![b'a'; MAX_STATE_BYTES + 1], &state()).is_err());
    for tail in ["- 1 - 0", "- 00 - 0", "- 0 - 2", "a 1 - 0"] {
        let changed = format!("{}\n{} {tail}\n{}\n", lines[0], hex(REF), lines[2]);
        assert!(State::decode(changed.as_bytes(), &state()).is_err());
    }
}
#[test]
fn checkpoint_never_regresses_or_changes_identity_at_the_same_position() {
    let mut s = state();
    s.begin(REF).unwrap();
    s.acknowledge(REF, pin(7, 4), None).unwrap();
    for wrong in [pin(6, 4), pin(7, 5), pin(0, 4), pin(8, 0)] {
        let mut attempt = s.clone();
        attempt.begin(REF).unwrap();
        let unchanged = attempt.clone();
        assert!(attempt.acknowledge(REF, wrong, None).is_err());
        assert_eq!(attempt, unchanged);
    }
    s.begin(REF).unwrap();
    s.acknowledge(REF, pin(7, 4), None).unwrap();
    s.begin(REF).unwrap();
    s.acknowledge(REF, pin(8, 5), None).unwrap();
    assert_eq!(s.rows[REF].floor, Some(pin(8, 5)));
}
#[test]
fn write_ahead_marker_survives_reload_and_blocks_unknown_retries() {
    let mut s = state();
    s.begin(REF).unwrap();
    let mut loaded = State::decode(&s.encode().unwrap(), &state()).unwrap();
    assert!(loaded.rows[REF].running);
    assert!(loaded.begin(REF).is_err());
    assert!(loaded.acknowledge(REF, pin(1, 1), Some([1; 32])).is_err());
}
#[test]
fn pending_candidate_cannot_be_dropped_or_retargeted_by_normal_work() {
    let mut s = state();
    s.begin(REF).unwrap();
    s.uncertain(REF, [4; 32]).unwrap();
    let before = s.clone();
    assert!(s.begin(REF).is_err());
    assert!(s.refuse(REF).is_err());
    assert!(s.acknowledge(REF, pin(2, 5), None).is_err());
    assert!(s.acknowledge(REF, pin(2, 5), Some([3; 32])).is_err());
    assert_eq!(s, before);
    s.acknowledge(REF, pin(2, 5), Some([4; 32])).unwrap();
    assert!(!s.rows[REF].running);
    assert_eq!(s.rows[REF].pending, None);
}
#[test]
fn failed_attempt_preserves_floor_and_leaves_other_refs_untouched() {
    let mut s = state();
    s.begin(REF).unwrap();
    s.acknowledge(REF, pin(4, 2), None).unwrap();
    let old = s.clone();
    s.begin(REF).unwrap();
    s.refuse(REF).unwrap();
    assert_eq!(s, old);
    assert!(s.refuse(REF).is_err());
    assert!(s.begin(b"refs/heads/unconfigured").is_err());
    assert_eq!(s, old);
}
#[test]
fn scope_and_integer_limits_are_not_silently_narrowed() {
    assert!(State::new("ok".into(), &[]).is_err());
    assert!(State::new("ok".into(), &[REF.to_vec(), REF.to_vec()]).is_err());
    assert!(State::new("ok\nnew".into(), &[REF.to_vec()]).is_err());
    assert!(
        State::new(
            "ok".into(),
            &(0..33)
                .map(|n| n.to_string().into_bytes())
                .collect::<Vec<_>>()
        )
        .is_err()
    );
    for n in ["", "00", "-1", "+1", "18446744073709551616", "1\n"] {
        assert!(decimal(n, u64::MAX).is_err());
    }
    assert_eq!(decimal("18446744073709551615", u64::MAX).unwrap(), u64::MAX);
    for h in ["", "a", "FF", "gg"] {
        assert!(unhex(h, 32).is_err());
    }
}

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "fg-index-progress-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
#[cfg(unix)]
fn private_file_save_resume_and_explicit_release_preserve_exact_bytes() {
    let scratch = Scratch::new();
    let mut file = ProgressFile::open(&scratch.0, true, state()).unwrap();
    file.state.begin(REF).unwrap();
    file.save().unwrap();
    file.state.acknowledge(REF, pin(9, 5), None).unwrap();
    file.save().unwrap();
    let expected = file.state.clone();
    file.release().unwrap();
    let file = ProgressFile::open(&scratch.0, false, state()).unwrap();
    assert_eq!(file.state, expected);
    file.release().unwrap();
    assert!(ProgressFile::open(&scratch.0, true, state()).is_err());
    assert!(!scratch.0.join("run.lock").exists());
}
#[test]
#[cfg(unix)]
fn exclusive_and_abandoned_lock_never_gets_automatically_stolen() {
    let scratch = Scratch::new();
    let file = ProgressFile::open(&scratch.0, true, state()).unwrap();
    assert!(ProgressFile::open(&scratch.0, false, state()).is_err());
    drop(file);
    assert!(ProgressFile::open(&scratch.0, false, state()).is_err());
    assert!(scratch.0.join("run.lock").is_file());
}
#[test]
#[cfg(unix)]
fn unknown_crash_and_pending_candidate_survive_file_reopen_without_reset() {
    let scratch = Scratch::new();
    let mut file = ProgressFile::open(&scratch.0, true, state()).unwrap();
    file.state.begin(REF).unwrap();
    file.save().unwrap();
    file.release().unwrap();
    let mut file = ProgressFile::open(&scratch.0, false, state()).unwrap();
    assert!(file.state.begin(REF).is_err());
    file.state.uncertain(REF, [6; 32]).unwrap();
    file.save().unwrap();
    file.release().unwrap();
    let file = ProgressFile::open(&scratch.0, false, state()).unwrap();
    assert_eq!(file.state.rows[REF].pending, Some([6; 32]));
    file.release().unwrap();
}
#[test]
#[cfg(unix)]
fn missing_resume_and_a_symlinked_checkpoint_fail_without_overwrite() {
    use std::os::unix::fs::symlink;
    let scratch = Scratch::new();
    assert!(ProgressFile::open(&scratch.0, false, state()).is_err());
    let file = ProgressFile::open(&scratch.0, true, state()).unwrap();
    file.release().unwrap();
    let original = fs::read(scratch.0.join("checkpoint")).unwrap();
    fs::rename(scratch.0.join("checkpoint"), scratch.0.join("target")).unwrap();
    symlink("target", scratch.0.join("checkpoint")).unwrap();
    assert!(ProgressFile::open(&scratch.0, false, state()).is_err());
    assert_eq!(fs::read(scratch.0.join("target")).unwrap(), original);
}

/// The creation mode of a real save, which a plain `fs::write` lacks.
#[cfg(unix)]
fn private_write(path: &Path, bytes: &[u8]) {
    private_new(path).unwrap().write_all(bytes).unwrap();
}

/// Progress with one armed candidate, as a failed run leaves it.
#[cfg(unix)]
fn suspended_with_candidate(scratch: &Scratch) -> Vec<u8> {
    let mut file = ProgressFile::open(&scratch.0, true, state()).unwrap();
    file.state.begin_preparation(REF).unwrap();
    file.arm(REF, [6; 32]).unwrap();
    file.suspend();
    assert!(scratch.0.join("run.lock").is_file());
    fs::read(scratch.0.join("checkpoint")).unwrap()
}

#[test]
#[cfg(unix)]
fn a_save_that_was_cut_off_is_discarded_and_the_recorded_candidate_is_kept() {
    let mut later = state();
    later.begin_preparation(REF).unwrap();
    let later = later.encode().unwrap();
    for leftover in [&b""[..], &later[..later.len() / 2], &later[..]] {
        let scratch = Scratch::new();
        let original = suspended_with_candidate(&scratch);
        let next = scratch.0.join("checkpoint.next");
        private_write(&next, leftover);
        let file = ProgressFile::open(&scratch.0, false, state()).unwrap();
        assert!(!next.exists());
        assert_eq!(fs::read(scratch.0.join("checkpoint")).unwrap(), original);
        assert_eq!(file.state.rows[REF].pending, Some([6; 32]));
        file.save().unwrap(); // The name is free again for the next save.
        file.release().unwrap();
    }
}

#[test]
#[cfg(unix)]
fn a_leftover_that_no_save_can_have_written_stays_refused_and_untouched() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let places: [(&str, fn(&Path, &Path)); 5] = [
        ("symlink", |next, target| symlink(target, next).unwrap()),
        ("second link", |next, target| {
            fs::hard_link(target, next).unwrap();
        }),
        ("readable by others", |next, _| {
            private_write(next, b"content");
            fs::set_permissions(next, fs::Permissions::from_mode(0o644)).unwrap();
        }),
        ("directory", |next, _| fs::create_dir(next).unwrap()),
        ("too large", |next, _| {
            private_write(next, &vec![b'x'; MAX_STATE_BYTES + 1]);
        }),
    ];
    for (name, place) in places {
        let scratch = Scratch::new();
        let original = suspended_with_candidate(&scratch);
        let next = scratch.0.join("checkpoint.next");
        let target = scratch.0.join("target");
        private_write(&target, b"content");
        place(&next, &target);
        let before = fs::symlink_metadata(&next).unwrap();
        let error = ProgressFile::open(&scratch.0, false, state())
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("checkpoint.next"),
            "{name}: {error}"
        );
        let after = fs::symlink_metadata(&next).unwrap();
        assert_eq!(after.file_type(), before.file_type(), "{name}");
        assert_eq!(after.len(), before.len(), "{name}");
        assert_eq!(
            after.modified().unwrap(),
            before.modified().unwrap(),
            "{name}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"content", "{name}");
        assert_eq!(fs::read(scratch.0.join("checkpoint")).unwrap(), original);
    }
}

#[test]
#[cfg(unix)]
fn a_leftover_beside_untrusted_progress_is_never_discarded() {
    let foreign = State::new("another owner".into(), &[REF.to_vec()]).unwrap();
    for (corrupt, expected) in [(true, state()), (false, foreign)] {
        let scratch = Scratch::new();
        let mut checkpoint = suspended_with_candidate(&scratch);
        if corrupt {
            checkpoint.pop();
            fs::write(scratch.0.join("checkpoint"), &checkpoint).unwrap();
        }
        let next = scratch.0.join("checkpoint.next");
        private_write(&next, b"cut off");
        assert!(ProgressFile::open(&scratch.0, false, expected).is_err());
        assert_eq!(fs::read(&next).unwrap(), b"cut off");
        assert_eq!(fs::read(scratch.0.join("checkpoint")).unwrap(), checkpoint);
        assert!(scratch.0.join("run.lock").is_file());
    }
}

#[test]
#[cfg(unix)]
fn an_initialization_can_be_repeated_until_its_checkpoint_exists() {
    let scratch = Scratch::new();
    let checkpoint = scratch.0.join("checkpoint");
    // Cut off while the run marker was written.
    private_write(&scratch.0.join("run.lock.next"), b"frankengit-index-ow");
    let file = ProgressFile::open(&scratch.0, true, state()).unwrap();
    assert!(!scratch.0.join("run.lock.next").exists());
    file.suspend();
    // Cut off while the first checkpoint was written.
    fs::rename(&checkpoint, scratch.0.join("checkpoint.next")).unwrap();
    let error = ProgressFile::open(&scratch.0, false, state())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(scratch.0.join("checkpoint.next").exists());
    let file = ProgressFile::open(&scratch.0, true, state()).unwrap();
    file.suspend();
    // From here on it is progress, which `init` never replaces.
    let original = fs::read(&checkpoint).unwrap();
    let error = ProgressFile::open(&scratch.0, true, state()).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&checkpoint).unwrap(), original);
}

#[test]
fn v3_suppression_watermark_roundtrips_validates_and_clears_back_to_v2() {
    let other = b"refs/heads/z\xff".as_slice();
    let watermark_sha1 = SuppressedRefusalWatermark {
        source_head: [0x11; 32],
        tip_commit: Some(vec![0x22; 20]),
        config_digest: [0x33; 32],
        refusal_class: "budget_index_files".to_owned(),
    };
    let watermark_sha256_none = SuppressedRefusalWatermark {
        source_head: [0x44; 32],
        tip_commit: None,
        config_digest: [0x55; 32],
        refusal_class: "ref_unavailable".to_owned(),
    };
    let watermark_sha256 = SuppressedRefusalWatermark {
        source_head: [0x66; 32],
        tip_commit: Some(vec![0x77; 32]),
        config_digest: [0x88; 32],
        refusal_class: "budget_source_bytes".to_owned(),
    };

    // Baseline state without suppression encodes canonically as v2.
    let mut s = state();
    assert!(
        s.encode()
            .unwrap()
            .starts_with(b"frankengit-index-worker-v2 ")
    );

    // Recording a suppression watermark emits v3, preserves sibling rows as `- - - -`,
    // and survives canonical roundtrip + truncation refusal at every prefix.
    s.begin_preparation(REF).unwrap();
    s.refuse_with_suppression(REF, watermark_sha1.clone())
        .unwrap();
    let bytes = s.encode().unwrap();
    assert!(bytes.starts_with(b"frankengit-index-worker-v3 "));
    for cut in 0..bytes.len() {
        assert!(State::decode(&bytes[..cut], &state()).is_err());
    }
    let decoded = State::decode(&bytes, &state()).unwrap();
    assert_eq!(decoded, s);
    assert_eq!(decoded.rows[REF].suppressed_refusal, Some(watermark_sha1));
    assert_eq!(decoded.rows[other].suppressed_refusal, None);

    // Also test None tip_commit and 32-byte SHA-256 tip_commit roundtrip.
    let mut s2 = state();
    s2.begin_preparation(REF).unwrap();
    s2.refuse_with_suppression(REF, watermark_sha256_none)
        .unwrap();
    s2.begin_preparation(other).unwrap();
    s2.refuse_with_suppression(other, watermark_sha256).unwrap();
    let b2 = s2.encode().unwrap();
    assert_eq!(State::decode(&b2, &state()).unwrap(), s2);

    // Clearing suppression returns cleanly to canonical v2.
    assert!(s.clear_suppression(REF).unwrap());
    assert!(!s.clear_suppression(REF).unwrap());
    let back_to_v2 = s.encode().unwrap();
    assert!(back_to_v2.starts_with(b"frankengit-index-worker-v2 "));
    assert_eq!(State::decode(&back_to_v2, &state()).unwrap(), state());

    // Reject invalid watermarks (zero head/config, invalid tip width, bad class token).
    for bad in [
        SuppressedRefusalWatermark {
            source_head: [0; 32],
            tip_commit: None,
            config_digest: [1; 32],
            refusal_class: "budget_index_files".into(),
        },
        SuppressedRefusalWatermark {
            source_head: [1; 32],
            tip_commit: None,
            config_digest: [0; 32],
            refusal_class: "budget_index_files".into(),
        },
        SuppressedRefusalWatermark {
            source_head: [1; 32],
            tip_commit: Some(vec![0xaa; 19]),
            config_digest: [2; 32],
            refusal_class: "budget_index_files".into(),
        },
        SuppressedRefusalWatermark {
            source_head: [1; 32],
            tip_commit: None,
            config_digest: [2; 32],
            refusal_class: "Bad Class!".into(),
        },
        SuppressedRefusalWatermark {
            source_head: [1; 32],
            tip_commit: None,
            config_digest: [2; 32],
            refusal_class: String::new(),
        },
    ] {
        let mut attempt = state();
        attempt.begin_preparation(REF).unwrap();
        assert!(attempt.refuse_with_suppression(REF, bad).is_err());
    }

    // Non-canonical v3 header with zero suppressed rows is refused.
    let fake_v3 = format!(
        "frankengit-index-worker-v3 0101 0202 0303 sha256\n{} - 0 - 0 - - - -\n{} - 0 - 0 - - - -\n",
        hex(REF),
        hex(other)
    );
    assert!(State::decode(fake_v3.as_bytes(), &state()).is_err());

    // Contradictory v3 row with both pending candidate AND suppression is refused.
    let contradictory = format!(
        "frankengit-index-worker-v3 0101 0202 0303 sha256\n{} - 0 {} 0 {} - {} budget_index_files\n{} - 0 - 0 - - - -\n",
        hex(REF),
        hex(&[9; 32]),
        hex(&[1; 32]),
        hex(&[2; 32]),
        hex(other)
    );
    assert!(State::decode(contradictory.as_bytes(), &state()).is_err());
}

#[test]
#[cfg(unix)]
fn only_the_candidate_of_an_earlier_owner_can_be_cleared_as_unpublished() {
    let scratch = Scratch::new();
    let path = scratch.0.join("checkpoint");
    let mut file = ProgressFile::open(&scratch.0, true, state()).unwrap();
    file.state.begin(REF).unwrap();
    file.state.acknowledge(REF, pin(7, 4), None).unwrap();
    file.state.begin_preparation(REF).unwrap();
    file.arm(REF, [6; 32]).unwrap();
    let armed = fs::read(&path).unwrap();
    // The write of this owner may still be on its way.
    assert!(!file.clear_unpublished(REF, [6; 32]).unwrap());
    assert_eq!(fs::read(&path).unwrap(), armed);
    file.suspend();

    let mut file = ProgressFile::open(&scratch.0, false, state()).unwrap();
    assert!(!file.clear_unpublished(REF, [9; 32]).unwrap());
    assert!(
        !file
            .clear_unpublished(b"refs/heads/z\xff", [6; 32])
            .unwrap()
    );
    assert_eq!(fs::read(&path).unwrap(), armed);
    assert!(file.clear_unpublished(REF, [6; 32]).unwrap());
    let cleared = fs::read(&path).unwrap();
    let row = &State::decode(&cleared, &state()).unwrap().rows[REF];
    assert_eq!((row.floor.clone(), row.pending), (Some(pin(7, 4)), None));
    assert!(!file.clear_unpublished(REF, [6; 32]).unwrap());

    // An unchanged source gives the same candidate again. It is this owner's now.
    file.state.begin_preparation(REF).unwrap();
    file.arm(REF, [6; 32]).unwrap();
    assert!(!file.clear_unpublished(REF, [6; 32]).unwrap());
    assert_eq!(fs::read(&path).unwrap(), armed);
    file.release().unwrap();

    // A failed save clears nothing, and the next owner can do it.
    let mut file = ProgressFile::open(&scratch.0, false, state()).unwrap();
    let next = scratch.0.join("checkpoint.next");
    fs::create_dir(&next).unwrap();
    assert!(file.clear_unpublished(REF, [6; 32]).is_err());
    assert_eq!(fs::read(&path).unwrap(), armed);
    file.suspend();
    fs::remove_dir(&next).unwrap();
    let mut file = ProgressFile::open(&scratch.0, false, state()).unwrap();
    assert!(file.clear_unpublished(REF, [6; 32]).unwrap());
    assert_eq!(fs::read(&path).unwrap(), cleared);
    file.release().unwrap();
}
