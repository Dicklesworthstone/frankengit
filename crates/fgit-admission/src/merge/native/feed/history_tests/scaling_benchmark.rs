//! Opt-in comparison of one authenticated catch-up and tail read as the
//! retained prefix grows. This uses the reference authority store: it measures
//! this reader, not a native server, durable storage, or an end-to-end SLO.

use super::*;
use std::hint::black_box;
use std::time::Instant;

#[test]
#[ignore = "explicit model-store performance comparison; prints raw timing samples"]
fn measure_verified_event_index_catch_up_and_tail_read() {
    const INDEX_BYTES: usize = 32 * 1024 * 1024;
    const SAMPLES: usize = 21;
    for rows in [64usize, 2_048, 16_384] {
        let mut fixture = Fixture::new();
        let mut remaining = rows;
        while remaining != 0 {
            let count = remaining.min(128);
            fixture.append(&vec![1; count]);
            remaining -= count;
        }
        let prefix = ready(VerifiedEventIndex::build_at(
            &fixture.store,
            &(),
            &fixture.basis,
            INDEX_BYTES,
            &|| false,
        ))
        .unwrap();
        let after = Some(cursor(rows as u64, 0));
        fixture.append(&[1]);
        let expected = fixture.page(after, 1).unwrap();
        assert_eq!(expected.events.len(), 1);
        let mut samples = Vec::with_capacity(SAMPLES);
        let mut retained_bytes = 0;
        for sample in 0..SAMPLES + 3 {
            fixture.store.reset();
            let start = Instant::now();
            let extended = ready(prefix.catch_up_at(
                &fixture.store,
                &(),
                &fixture.basis,
                INDEX_BYTES,
                &|| false,
            ))
            .unwrap()
            .unwrap();
            let page = ready(extended.read_page_at(
                &fixture.store,
                &(),
                &fixture.basis,
                after,
                1,
                &|| false,
            ))
            .unwrap();
            retained_bytes = extended.retained_bytes();
            black_box(&page);
            drop(extended);
            let elapsed = start.elapsed().as_nanos();
            assert_eq!(page, expected);
            assert_eq!(fixture.store.count(), 4, "one edge and two event bodies");
            if sample >= 3 {
                samples.push(elapsed);
            }
        }
        eprintln!(
            "{{\"schema\":\"frankengit.event-index-model-benchmark.v1\",\"prefix_rows\":{rows},\"retained_bytes\":{retained_bytes},\"reads_per_sample\":4,\"samples_ns\":{samples:?}}}"
        );
    }
}
