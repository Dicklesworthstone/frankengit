#![forbid(unsafe_code)]
//! Profile-bound verification for `DurableClass::RepositorySegmentStripedV2`
//! (`DUR-002-STRIPED-V2`, `frankengit-738g`).

use fgit_raptorq::{CHUNK_BLOCK_BYTES, MAX_CHUNK_COUNT, STRIPED_DURABLE_CLASS};
use fgit_repair::{DurableClass, ScrubMode, ScrubProfile, ScrubRefusal};
use fgit_resource::{Grade, ResourceVector};

fn repair_budget() -> ResourceVector {
    ResourceVector::from_grades(&[(Grade::Bytes, 32 * 1024 * 1024), (Grade::CpuMicros, 50_000)])
}

fn worker_budget() -> ResourceVector {
    ResourceVector::from_grades(&[
        (Grade::Bytes, 64 * 1024 * 1024),
        (Grade::CpuMicros, 100_000),
    ])
}

#[test]
fn striped_v2_durable_class_admits_large_blobs_and_refuses_above_ceiling() {
    let class = DurableClass::RepositorySegmentStripedV2;
    assert_eq!(class.registry_id(), STRIPED_DURABLE_CLASS);
    assert_eq!(class.registry_id(), "DUR-002-STRIPED-V2");

    let expected_max = (CHUNK_BLOCK_BYTES as u64) * (MAX_CHUNK_COUNT as u64);
    assert_eq!(class.max_source_bytes(), expected_max);
    assert!(class.max_source_bytes() > DurableClass::RepositorySegmentV1.max_source_bytes());

    let ten_mib = 10_u64 * 1024 * 1024;
    let twenty_mib = 20_u64 * 1024 * 1024;

    // Unstriped DUR-002 refuses 10 MiB targets fail-closed.
    let unstriped_err = ScrubProfile::for_class(
        DurableClass::RepositorySegmentV1,
        ScrubMode::Full,
        8,
        ten_mib,
        ResourceVector::ZERO,
        worker_budget(),
        repair_budget(),
    )
    .expect_err("unstriped DUR-002 must refuse >4.125 MiB target");
    assert_eq!(
        unstriped_err,
        ScrubRefusal::TargetBytesOutOfProfile {
            offered: ten_mib,
            maximum: DurableClass::RepositorySegmentV1.max_source_bytes(),
        }
    );

    // Striped DUR-002-STRIPED-V2 admits 10 MiB and 20 MiB targets cleanly.
    let profile_10m = ScrubProfile::for_class(
        class,
        ScrubMode::Full,
        8,
        ten_mib,
        ResourceVector::ZERO,
        worker_budget(),
        repair_budget(),
    )
    .expect("striped v2 must admit 10 MiB target");
    assert_eq!(profile_10m.durable_class(), class);
    assert_eq!(profile_10m.max_target_bytes(), ten_mib);

    let profile_20m = ScrubProfile::for_class(
        class,
        ScrubMode::Full,
        8,
        twenty_mib,
        ResourceVector::ZERO,
        worker_budget(),
        repair_budget(),
    )
    .expect("striped v2 must admit 20 MiB target");
    assert_eq!(profile_20m.max_target_bytes(), twenty_mib);

    // Exact ceiling is admitted; ceiling + 1 is refused fail-closed.
    let profile_max = ScrubProfile::for_class(
        class,
        ScrubMode::Full,
        1,
        expected_max,
        ResourceVector::ZERO,
        worker_budget(),
        repair_budget(),
    )
    .expect("striped v2 exact ceiling must be admitted");
    assert_eq!(profile_max.max_target_bytes(), expected_max);

    let over_err = ScrubProfile::for_class(
        class,
        ScrubMode::Full,
        1,
        expected_max + 1,
        ResourceVector::ZERO,
        worker_budget(),
        repair_budget(),
    )
    .expect_err("striped v2 ceiling + 1 must be refused");
    assert_eq!(
        over_err,
        ScrubRefusal::TargetBytesOutOfProfile {
            offered: expected_max + 1,
            maximum: expected_max,
        }
    );
}
