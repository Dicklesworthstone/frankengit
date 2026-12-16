use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Wait (bounded) until `condition` holds, polling the way a preparation's
/// liveness checkpoint would.
fn poll_until(limit: Duration, condition: impl Fn() -> bool) -> bool {
    let started = Instant::now();
    while started.elapsed() < limit {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    condition()
}

#[test]
fn intervals_parse_like_the_operator_flag() {
    assert_eq!(UploadKeepalive::from_secs(0), UploadKeepalive::DISABLED);
    assert_eq!(UploadKeepalive::default(), UploadKeepalive::DISABLED);
    assert_eq!(
        UploadKeepalive::from_secs(UploadKeepalive::DEFAULT_SECS).interval(),
        Some(Duration::from_secs(5))
    );
    assert_eq!(
        UploadKeepalive::from_interval(Duration::from_millis(1)).interval(),
        Some(Duration::from_millis(1))
    );
}

#[test]
fn disabled_keepalive_never_beats_even_for_a_slow_preparation() {
    let mut beats = 0_u32;
    let (value, failure) = prepare_with_keepalive(
        None,
        &mut beats,
        |beats: &mut u32| -> Result<(), ()> {
            *beats += 1;
            Ok(())
        },
        || {
            std::thread::sleep(Duration::from_millis(30));
            7
        },
    )
    .unwrap();
    assert_eq!((value, failure, beats), (7, None, 0));
}

#[test]
fn a_preparation_within_the_interval_writes_nothing_paired_with_a_slow_one_that_beats() {
    // Fast: done long before the first interval elapses.
    let mut beats = 0_u32;
    let ((), failure) = prepare_with_keepalive(
        Some(Duration::from_secs(30)),
        &mut beats,
        |beats: &mut u32| -> Result<(), ()> {
            *beats += 1;
            Ok(())
        },
        || (),
    )
    .unwrap();
    assert_eq!((failure, beats), (None, 0));

    // Slow: the same call shape, with the preparation outlasting several
    // intervals. The first beat waits a full interval.
    let mut stamps: Vec<Instant> = Vec::new();
    let started = Instant::now();
    let interval = Duration::from_millis(20);
    let ((), failure) = prepare_with_keepalive(
        Some(interval),
        &mut stamps,
        |stamps: &mut Vec<Instant>| -> Result<(), ()> {
            stamps.push(Instant::now());
            Ok(())
        },
        || std::thread::sleep(Duration::from_millis(200)),
    )
    .unwrap();
    assert_eq!(failure, None);
    assert!(stamps.len() >= 2, "expected beats, saw {}", stamps.len());
    assert!(stamps[0].duration_since(started) >= interval);
}

#[test]
fn a_failed_beat_ends_the_beats_and_its_latch_stops_the_preparation() {
    // A session's beat makes its failure visible to the preparation (the
    // session deadline's abandon latch) before returning it.
    let abandoned = AtomicBool::new(false);
    let mut calls = 0_u32;
    let observed = AtomicBool::new(false);
    let started = Instant::now();
    let (stopped_early, failure) = prepare_with_keepalive(
        Some(Duration::from_millis(5)),
        &mut calls,
        |calls: &mut u32| {
            *calls += 1;
            if *calls == 2 {
                abandoned.store(true, Ordering::Release);
                Err("broken pipe")
            } else {
                Ok(())
            }
        },
        || {
            // A preparation checks liveness between steps; give it a long
            // budget so only the latch can end it early.
            let stopped = poll_until(Duration::from_secs(10), || {
                abandoned.load(Ordering::Acquire)
            });
            observed.store(stopped, Ordering::Relaxed);
            stopped
        },
    )
    .unwrap();
    assert!(stopped_early);
    assert!(observed.load(Ordering::Relaxed));
    assert_eq!(failure, Some("broken pipe"));
    // No beat follows the failure.
    assert_eq!(calls, 2);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_panicking_preparation_still_joins_its_keepalive_thread() {
    let beats = AtomicUsize::new(0);
    let mut sink = ();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prepare_with_keepalive(
            Some(Duration::from_millis(5)),
            &mut sink,
            |(): &mut ()| -> Result<(), ()> {
                beats.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
            || -> () {
                std::thread::sleep(Duration::from_millis(20));
                panic!("preparation failed");
            },
        )
    }));
    assert!(outcome.is_err());
    // The scope joined the thread before the panic resumed: no beat can
    // happen afterwards.
    let after = beats.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(beats.load(Ordering::Relaxed), after);
}
