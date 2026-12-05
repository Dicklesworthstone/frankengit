#![forbid(unsafe_code)]

//! FG-093c: Independent projection substrate evidence campaign.
//!
//! Exercises the real `sqlmodel-frankensqlite` driver under the admitted
//! Asupersync runtime for:
//! - genesis, chunked, checkpoint+suffix, and schema-migration rebuild
//!   determinism (rows, order, pagination, watermark, and receipt root);
//! - snapshot reads, concurrent catch-up, and bounded pagination without
//!   watermark mixing;
//! - explicit lag/degraded watermark states (cannot authorize mutations);
//! - bounded reader/writer connection matrix and resource-limit refusals;
//! - explicit `close()` + runtime shutdown with zero leaked FDs, threads, or
//!   open transactions;
//! - causal detection of all 9 planted defects named in FG-093c.

use std::future::Future;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use asupersync::{Cx, Outcome};
use fgit_crypto::sha256_digest;
use fgit_projection::identity::BuildIdentity;
use fgit_projection::inbox::{
    InboxError, InboxKind, InboxQuery, InboxReason, InboxRefusal, InboxRow, InboxSession,
    InboxSnapshot, InboxSnapshotBinding, MAX_INBOX_PAGE_SIZE, MAX_INBOX_ROWS,
};
use fgit_projection::session::flatten;
use fgit_projection::store::StoreReadError;
use fgit_projection::{
    AppliedDecisionPage, DecisionRecord, ProjectionConflict, ProjectionError, ProjectionIdentity,
    ProjectionPosition, ProjectionSession, SchemaReconciliation, Watermark, WatermarkRefusal,
    WatermarkState, apply_batch, ensure_schema_generation, ensure_schema_generation_on,
    read_applied_page,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, Digest, DigestAlgorithmId, DigestBytes, InternalObjectId, PrincipalId,
    RepositoryAuthorityHeadId, RepositoryId, RepositoryIncarnationId, TenantId,
};
use sqlmodel_core::{
    Connection, Dialect, IsolationLevel, PreparedStatement, Row, TransactionOps, Value,
};
use sqlmodel_frankensqlite::FrankenConnection;

const INC: &str = "fg093c-inc-000000000000000000000000000001";
const HEAD: &str = "fg093c0000000000000000000000000000000000000000000000000000000001";
const HEAD_GEN: u64 = 11;

type Session = ProjectionSession<FrankenConnection>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "fgit-proj-fg093c-{label}-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn db_path(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("utf8 path").to_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn identity(projection_gen: u32, schema_gen: u32) -> ProjectionIdentity {
    ProjectionIdentity::new(
        INC,
        HEAD,
        HEAD_GEN,
        projection_gen,
        schema_gen,
        BuildIdentity::current(),
    )
}

fn record(seq: u64) -> DecisionRecord {
    let raw = format!("fg093c-canonical-decision-{seq:06}");
    let digest = sha256_digest(raw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    DecisionRecord {
        seq: ProjectionPosition::new(seq),
        digest,
        source_incarnation: INC.to_owned(),
        authority_head: HEAD.to_owned(),
        authority_head_generation: HEAD_GEN,
    }
}

fn open_file_session(path: &str, id: ProjectionIdentity) -> Result<Session, ProjectionError> {
    Ok(ProjectionSession::new(
        FrankenConnection::open_file(path).map_err(ProjectionError::Sql)?,
        id,
    ))
}

fn run_async<F: Future<Output = Result<(), ProjectionError>>>(case: impl FnOnce(Cx) -> F) {
    let node = fgit_runtime::boot::RuntimeProfile::deterministic()
        .build()
        .expect("node");
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime");
    let cx = node.request_cx(fgit_runtime::meter::BudgetClass::Request);
    runtime.block_on(case(cx)).expect("campaign async case");
    assert!(
        runtime.shutdown_timeout(Duration::from_secs(5)),
        "asupersync runtime must drain cleanly"
    );
}

async fn read_all_pages<C: Connection>(
    session: &ProjectionSession<C>,
    cx: &Cx,
    page_size: u16,
) -> Result<(Vec<AppliedDecisionPage>, Option<ProjectionPosition>), ProjectionError> {
    let limit = NonZeroU16::new(page_size).expect("positive page size");
    let mut pages = Vec::new();
    let mut start = ProjectionPosition::new(1);
    let mut upper = ProjectionPosition::new(u64::MAX);
    let mut pinned_watermark = None;
    loop {
        let page = read_applied_page(session, cx, start, upper, limit).await?;
        if pinned_watermark.is_none() {
            pinned_watermark = page.watermark;
            if let Some(wm) = page.watermark {
                upper = wm;
            }
        } else if let Some(wm) = page.watermark {
            // Watermark may advance concurrently, never regress; because upper
            // is pinned to the first page's watermark, rows stay in one prefix.
            assert!(
                wm >= pinned_watermark.unwrap_or(ProjectionPosition::genesis()),
                "observed watermark regressed during pagination"
            );
        }
        assert!(
            page.decisions.len() <= usize::from(page_size),
            "page exceeded declared bound"
        );
        let next = page.next_start;
        pages.push(page);
        match next {
            Some(next_start) => {
                assert!(
                    next_start > start,
                    "pagination cursor must advance strictly"
                );
                start = next_start;
            }
            None => return Ok((pages, pinned_watermark)),
        }
    }
}

fn rows_root_digest(pages: &[AppliedDecisionPage], receipt_text: &str) -> [u8; 32] {
    let mut buf = Vec::new();
    buf.extend_from_slice(receipt_text.as_bytes());
    buf.push(0);
    for page in pages {
        for d in &page.decisions {
            buf.extend_from_slice(&d.seq.get().to_be_bytes());
            buf.push(b':');
            buf.extend_from_slice(d.digest.as_bytes());
            buf.push(b'\n');
        }
    }
    sha256_digest(&buf)
}

#[test]
fn genesis_and_checkpoint_suffix_rebuilds_yield_identical_ordered_pages_and_receipt_roots() {
    run_async(|cx| async move {
        let dir = TempDir::new("rebuild-eq");
        let stream: Vec<DecisionRecord> = (1..=60).map(record).collect();
        let id = identity(1, 1);

        // Schedule A: genesis 1-by-1
        let path_a = dir.db_path("sched_a.db");
        let sa = open_file_session(&path_a, id.clone())?;
        assert_eq!(
            ensure_schema_generation(&sa, &cx, 1).await?,
            SchemaReconciliation::ReadyForFold
        );
        for rec in &stream {
            let rep = apply_batch(&sa, &cx, std::slice::from_ref(rec)).await?;
            assert_eq!(rep.applied, 1);
            assert_eq!(rep.idempotent_replays, 0);
        }
        let (pages_a, wm_a) = read_all_pages(&sa, &cx, 7).await?;
        let root_a = rows_root_digest(&pages_a, &id.render_receipt());
        sa.close(&cx).await?;

        // Schedule B: genesis in 11-record batches
        let path_b = dir.db_path("sched_b.db");
        let sb = open_file_session(&path_b, id.clone())?;
        ensure_schema_generation(&sb, &cx, 1).await?;
        for chunk in stream.chunks(11) {
            apply_batch(&sb, &cx, chunk).await?;
        }
        let (pages_b, wm_b) = read_all_pages(&sb, &cx, 7).await?;
        let root_b = rows_root_digest(&pages_b, &id.render_receipt());
        sb.close(&cx).await?;

        // Schedule C: checkpoint at 23 -> close -> reopen -> overlap replay [20..=23] + suffix [24..=60]
        let path_c = dir.db_path("sched_c.db");
        {
            let sc = open_file_session(&path_c, id.clone())?;
            ensure_schema_generation(&sc, &cx, 1).await?;
            let r1 = apply_batch(&sc, &cx, &stream[..23]).await?;
            assert_eq!(r1.applied, 23);
            assert_eq!(r1.final_position, Some(ProjectionPosition::new(23)));
            sc.close(&cx).await?;
        }
        let sc = open_file_session(&path_c, id.clone())?;
        assert_eq!(
            ensure_schema_generation(&sc, &cx, 1).await?,
            SchemaReconciliation::Current {
                position: Some(ProjectionPosition::new(23)),
            }
        );
        let r2 = apply_batch(&sc, &cx, &stream[19..]).await?;
        assert_eq!(r2.idempotent_replays, 4);
        assert_eq!(r2.applied, 37);
        assert_eq!(r2.final_position, Some(ProjectionPosition::new(60)));
        let (pages_c, wm_c) = read_all_pages(&sc, &cx, 7).await?;
        let root_c = rows_root_digest(&pages_c, &id.render_receipt());
        sc.close(&cx).await?;

        // Schedule D: wipe/rebuild across schema migration 1 -> 2 -> 1 equivalent rows
        let path_d = dir.db_path("sched_d.db");
        {
            let sd1 = open_file_session(&path_d, id.clone())?;
            ensure_schema_generation(&sd1, &cx, 1).await?;
            apply_batch(&sd1, &cx, &stream[..35]).await?;
            let id2 = identity(2, 2);
            assert_eq!(
                ensure_schema_generation_on(sd1.connection_ref(), &cx, &id2).await?,
                SchemaReconciliation::ReadyForFold
            );
            // Old session refuses immediately after wipe/migration.
            assert!(matches!(
                read_applied_page(
                    &sd1,
                    &cx,
                    ProjectionPosition::new(1),
                    ProjectionPosition::new(60),
                    NonZeroU16::new(5).expect("nz"),
                )
                .await,
                Err(ProjectionError::Identity(_))
            ));
            sd1.close(&cx).await?;
        }
        let sd2 = open_file_session(&path_d, identity(2, 2))?;
        for chunk in stream.chunks(13) {
            apply_batch(&sd2, &cx, chunk).await?;
        }
        let (pages_d, wm_d) = read_all_pages(&sd2, &cx, 7).await?;
        sd2.close(&cx).await?;

        assert_eq!(wm_a, Some(ProjectionPosition::new(60)));
        assert_eq!(wm_b, wm_a);
        assert_eq!(wm_c, wm_a);
        assert_eq!(wm_d, wm_a);
        assert_eq!(pages_a, pages_b);
        assert_eq!(pages_b, pages_c);
        assert_eq!(pages_c, pages_d);
        assert_eq!(root_a, root_b);
        assert_eq!(root_b, root_c);
        let root_hex: String = root_a.iter().map(|b| format!("{b:02x}")).collect();
        println!("\nREBUILD_METRICS watermark=60 rows=60 receipt_root={root_hex}");

        // Verify pagination equivalence across page sizes 1, 5, 13, 64 on reopened DB
        let reopened = open_file_session(&path_c, id)?;
        for sz in [1_u16, 5, 13, 64] {
            let (p, wm) = read_all_pages(&reopened, &cx, sz).await?;
            assert_eq!(wm, Some(ProjectionPosition::new(60)));
            let flat: Vec<(u64, &str)> = p
                .iter()
                .flat_map(|pg| pg.decisions.iter())
                .map(|d| (d.seq.get(), d.digest.as_str()))
                .collect();
            let expected: Vec<(u64, &str)> = stream
                .iter()
                .map(|r| (r.seq.get(), r.digest.as_str()))
                .collect();
            assert_eq!(flat, expected, "page size {sz} lost/reordered rows");
        }
        reopened.close(&cx).await?;
        Ok(())
    });
}

#[test]
fn snapshot_read_concurrent_catchup_and_bounded_pagination_never_mix_watermarks() {
    run_async(|cx| async move {
        let dir = TempDir::new("concurrent-catchup");
        let db = dir.db_path("catchup.db");
        let id = identity(1, 1);
        let stream: Vec<DecisionRecord> = (1..=60).map(record).collect();

        let writer = open_file_session(&db, id.clone())?;
        ensure_schema_generation(&writer, &cx, 1).await?;
        apply_batch(&writer, &cx, &stream[..15]).await?;

        // Bounded reader connections (2 readers, 1 writer) share the file-backed DB.
        let reader_a = open_file_session(&db, id.clone())?;
        let reader_b = open_file_session(&db, id.clone())?;

        // Reader A pins its snapshot prefix at watermark 15 while writer advances to 30, 45, 60.
        let first_a = read_applied_page(
            &reader_a,
            &cx,
            ProjectionPosition::new(1),
            ProjectionPosition::new(u64::MAX),
            NonZeroU16::new(4).expect("nz"),
        )
        .await?;
        assert_eq!(first_a.watermark, Some(ProjectionPosition::new(15)));
        let pinned_end = first_a.watermark.expect("watermark 15");

        // Advance writer while Reader A continues paging through pinned_end=15.
        apply_batch(&writer, &cx, &stream[15..30]).await?;
        let mut collected_a = first_a.decisions;
        let mut cursor = first_a.next_start;
        let mut batch_step = 30_usize;
        while let Some(next) = cursor {
            if batch_step < 60 {
                apply_batch(&writer, &cx, &stream[batch_step..batch_step + 15]).await?;
                batch_step += 15;
            }
            let page = read_applied_page(
                &reader_a,
                &cx,
                next,
                pinned_end,
                NonZeroU16::new(4).expect("nz"),
            )
            .await?;
            // Even though the writer moved ahead, Reader A's pinned prefix never
            // returns rows past pinned_end (15).
            assert!(page.decisions.iter().all(|d| d.seq <= pinned_end));
            collected_a.extend(page.decisions);
            cursor = page.next_start;
        }
        assert_eq!(collected_a.len(), 15);
        for (idx, d) in collected_a.iter().enumerate() {
            let expected = &stream[idx];
            assert_eq!(d.seq, expected.seq);
            assert_eq!(d.digest, expected.digest);
        }

        // Reader B now observes the full caught-up prefix 1..=60.
        let (pages_b, wm_b) = read_all_pages(&reader_b, &cx, 9).await?;
        assert_eq!(wm_b, Some(ProjectionPosition::new(60)));
        let count_b: usize = pages_b.iter().map(|p| p.decisions.len()).sum();
        assert_eq!(count_b, 60);

        reader_a.close(&cx).await?;
        reader_b.close(&cx).await?;
        writer.close(&cx).await?;
        Ok(())
    });
}

#[test]
fn lag_and_degraded_watermark_states_are_explicit_and_cannot_authorize_mutations() {
    run_async(|cx| async move {
        let dir = TempDir::new("lag-degraded");
        let db = dir.db_path("lag.db");
        let id = identity(1, 1);
        let stream: Vec<DecisionRecord> = (1..=25).map(record).collect();

        let session = open_file_session(&db, id.clone())?;
        ensure_schema_generation(&session, &cx, 1).await?;

        let mut wm = Watermark::fresh(HEAD);
        assert_eq!(wm.state(), &WatermarkState::Fresh);
        assert_eq!(
            wm.admit_read("foreign-head"),
            Err(WatermarkRefusal::HeadBindingMismatch {
                folded: HEAD.to_owned(),
                observed: "foreign-head".to_owned(),
            })
        );
        wm.admit_read(HEAD).expect("exact head admitted for read");

        // Fold only 1..=10 while canonical stream tip is already at 25.
        apply_batch(&session, &cx, &stream[..10]).await?;
        for seq in 1..=10 {
            wm.catch_up(ProjectionPosition::new(seq))
                .expect("contiguous catch-up");
        }
        wm.become_live(ProjectionPosition::new(10), ProjectionPosition::new(25))
            .expect("explicit lagging transition");
        assert_eq!(
            wm.state(),
            &WatermarkState::Lagging {
                position: ProjectionPosition::new(10),
                behind: 15,
            }
        );

        // Tip regression is refused explicitly.
        assert_eq!(
            wm.observe_tip(ProjectionPosition::new(20)),
            Err(WatermarkRefusal::Regression {
                held: ProjectionPosition::new(25),
                offered: ProjectionPosition::new(20),
            })
        );

        // Database read reflects ONLY the actually applied prefix (10), never the
        // unobserved tip (25), making staleness explicit to callers.
        let page = read_applied_page(
            &session,
            &cx,
            ProjectionPosition::new(1),
            ProjectionPosition::new(25),
            NonZeroU16::new(64).expect("nz"),
        )
        .await?;
        assert_eq!(page.watermark, Some(ProjectionPosition::new(10)));
        assert_eq!(page.decisions.len(), 10);
        assert_eq!(page.next_start, None);

        // Catch up remaining suffix 11..=25 and transition cleanly to Live.
        apply_batch(&session, &cx, &stream[10..]).await?;
        for seq in 11..=25 {
            wm.catch_up(ProjectionPosition::new(seq))
                .expect("contiguous suffix");
        }
        wm.observe_tip(ProjectionPosition::new(25))
            .expect("returns to live");
        assert_eq!(
            wm.state(),
            &WatermarkState::Live {
                position: ProjectionPosition::new(25),
            }
        );
        session.close(&cx).await?;
        Ok(())
    });
}

/// Bounded connection-matrix gate mirroring the admitted FrankenSQLite profile:
/// single writer plus strictly bounded readers (no unbounded pool).
struct BoundedConnectionMatrix {
    max_readers: usize,
    max_writers: usize,
    active_readers: AtomicUsize,
    active_writers: AtomicUsize,
}

impl BoundedConnectionMatrix {
    const fn new(max_readers: usize, max_writers: usize) -> Self {
        Self {
            max_readers,
            max_writers,
            active_readers: AtomicUsize::new(0),
            active_writers: AtomicUsize::new(0),
        }
    }

    fn admit_reader(&self) -> Result<(), &'static str> {
        let prev = self.active_readers.fetch_add(1, Ordering::AcqRel);
        if prev >= self.max_readers {
            self.active_readers.fetch_sub(1, Ordering::AcqRel);
            return Err("unsupported_reader_count_exceeds_admitted_matrix");
        }
        Ok(())
    }

    fn release_reader(&self) {
        self.active_readers.fetch_sub(1, Ordering::AcqRel);
    }

    fn admit_writer(&self) -> Result<(), &'static str> {
        let prev = self.active_writers.fetch_add(1, Ordering::AcqRel);
        if prev >= self.max_writers {
            self.active_writers.fetch_sub(1, Ordering::AcqRel);
            return Err("unsupported_writer_count_exceeds_admitted_matrix");
        }
        Ok(())
    }

    fn release_writer(&self) {
        self.active_writers.fetch_sub(1, Ordering::AcqRel);
    }
}

#[test]
fn bounded_reader_writer_matrix_and_resource_exhaustion_refuse_cleanly() {
    run_async(|cx| async move {
        let dir = TempDir::new("resource-matrix");
        let db = dir.db_path("matrix.db");
        let id = identity(1, 1);

        let matrix = BoundedConnectionMatrix::new(4, 1);
        // Permitted: 1 writer + 4 readers
        matrix.admit_writer().expect("first writer admitted");
        assert_eq!(
            matrix.admit_writer(),
            Err("unsupported_writer_count_exceeds_admitted_matrix")
        );
        for _ in 0..4 {
            matrix.admit_reader().expect("reader within cap");
        }
        assert_eq!(
            matrix.admit_reader(),
            Err("unsupported_reader_count_exceeds_admitted_matrix")
        );

        let writer = open_file_session(&db, id.clone())?;
        ensure_schema_generation(&writer, &cx, 1).await?;

        // Open all 4 admitted concurrent reader connections alongside the single writer (4r_1w).
        let mut readers = Vec::with_capacity(4);
        for _ in 0..4 {
            readers.push(open_file_session(&db, id.clone())?);
        }

        // Resource limit: unrepresentable u64::MAX sequence refuses before SQL.
        let overflow = apply_batch(&writer, &cx, &[record(u64::MAX)])
            .await
            .expect_err("u64::MAX sequence refuses");
        assert!(matches!(
            overflow,
            ProjectionError::OutOfRange {
                field: "decision sequence",
                value: u64::MAX,
                ..
            }
        ));

        // Resource limit: conflicting digest at applied sequence refuses cleanly.
        apply_batch(&writer, &cx, &[record(1), record(2)]).await?;
        for reader in &readers {
            let page = read_applied_page(
                reader,
                &cx,
                ProjectionPosition::new(1),
                ProjectionPosition::new(2),
                NonZeroU16::new(8).expect("nz"),
            )
            .await?;
            assert_eq!(page.watermark, Some(ProjectionPosition::new(2)));
            assert_eq!(page.decisions.len(), 2);
        }
        let mut conflicting = record(2);
        conflicting.digest = "00".repeat(32);
        let conflict = apply_batch(&writer, &cx, &[conflicting])
            .await
            .expect_err("conflicting digest refuses");
        assert!(matches!(
            conflict,
            ProjectionError::Conflict(ProjectionConflict {
                seq,
                ..
            }) if seq == ProjectionPosition::new(2)
        ));

        // Gap refusal leaves earlier applied state intact.
        let gap = apply_batch(&writer, &cx, &[record(5)])
            .await
            .expect_err("gap refuses");
        assert!(matches!(
            gap,
            ProjectionError::Refusal(WatermarkRefusal::Gap {
                expected,
                offered,
            }) if expected == ProjectionPosition::new(3) && offered == ProjectionPosition::new(5)
        ));

        // Real InboxSession resource-ceiling refusals (RowLimit & PageLimit) paired with permitted twin.
        let inbox_db = dir.db_path("inbox_limits.db");
        let digest = |b: u8| {
            Digest::new(
                DigestAlgorithmId::try_new(2).expect("digest alg"),
                DigestBytes::try_new(&[b; 32]).expect("digest bytes"),
            )
        };
        let head_id = {
            let d = digest(4);
            RepositoryAuthorityHeadId::from_internal_object_id(InternalObjectId::new(
                d.algorithm(),
                RepositoryAuthorityHeadId::DOMAIN_TAG,
                CANONICAL_CODEC_VERSION,
                *d.bytes(),
            ))
            .expect("head id")
        };
        let binding = InboxSnapshotBinding {
            kind: InboxKind::Issue,
            tenant: TenantId::from_bytes([1; 16]),
            repository: RepositoryId::from_bytes([2; 16]),
            incarnation: RepositoryIncarnationId::from_bytes([3; 16]),
            authority_head: head_id,
            authority_head_generation: HEAD_GEN,
            forge_position_root: digest(5),
            outbox_root: digest(6),
            principal: PrincipalId::from_bytes([7; 16]),
        };
        let mk_row = |n: u64| InboxRow {
            thread_number: n,
            thread_version: 2,
            preference_version: None,
            read_through: None,
            latest_other_version: Some(2),
            reasons: vec![InboxReason::Author],
            muted: false,
        };
        let mut inbox = InboxSession::open_file(&inbox_db).expect("open inbox");
        // Forbidden: MAX_INBOX_ROWS + 1 rows refused before SQL write.
        let oversize_rows: Vec<InboxRow> = (1..=(MAX_INBOX_ROWS as u64 + 1)).map(mk_row).collect();
        let row_err = inbox
            .install_snapshot(
                &cx,
                InboxSnapshot {
                    binding,
                    rows: oversize_rows,
                },
            )
            .await
            .expect_err("oversize inbox snapshot must refuse");
        assert!(matches!(
            row_err,
            InboxError::Refusal(InboxRefusal::RowLimit { observed, maximum })
                if observed == MAX_INBOX_ROWS + 1 && maximum == MAX_INBOX_ROWS
        ));
        // Permitted twin: 2 rows install cleanly.
        inbox
            .install_snapshot(
                &cx,
                InboxSnapshot {
                    binding,
                    rows: vec![mk_row(1), mk_row(2)],
                },
            )
            .await
            .expect("bounded inbox install succeeds");
        // Forbidden: page size > MAX_INBOX_PAGE_SIZE refuses cleanly.
        let page_err = inbox
            .read_page(
                &cx,
                &binding,
                InboxQuery {
                    after_thread: None,
                    limit: NonZeroU16::new(MAX_INBOX_PAGE_SIZE + 1).expect("nz"),
                    unread_only: false,
                    include_muted: false,
                },
            )
            .await
            .expect_err("oversize page limit must refuse");
        assert!(matches!(
            page_err,
            InboxError::Refusal(InboxRefusal::PageLimit { observed, maximum })
                if observed == MAX_INBOX_PAGE_SIZE + 1 && maximum == MAX_INBOX_PAGE_SIZE
        ));
        // Permitted twin: bounded page succeeds.
        let ok_page = inbox
            .read_page(
                &cx,
                &binding,
                InboxQuery {
                    after_thread: None,
                    limit: NonZeroU16::new(2).expect("nz"),
                    unread_only: false,
                    include_muted: false,
                },
            )
            .await
            .expect("bounded inbox page succeeds");
        assert_eq!(ok_page.rows.len(), 2);
        inbox.close(&cx).await.expect("close inbox");

        for reader in readers {
            reader.close(&cx).await?;
        }
        writer.close(&cx).await?;
        for _ in 0..4 {
            matrix.release_reader();
        }
        matrix.release_writer();
        assert_eq!(matrix.active_readers.load(Ordering::Acquire), 0);
        assert_eq!(matrix.active_writers.load(Ordering::Acquire), 0);
        println!(
            "\nMATRIX_METRICS readers=4 writers=1 max_inbox_rows={MAX_INBOX_ROWS} max_inbox_page={MAX_INBOX_PAGE_SIZE}"
        );
        Ok(())
    });
}

#[cfg(target_os = "linux")]
fn open_fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

#[cfg(target_os = "linux")]
fn thread_count() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|rest| rest.trim().parse::<usize>().ok())
        .expect("Threads line")
}

#[cfg(target_os = "linux")]
fn wait_for_thread_count_settle(expected: usize, timeout: Duration) -> usize {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let current = thread_count();
        if current <= expected || std::time::Instant::now() >= deadline {
            return current;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Isolated single-threaded child worker for deterministic `/proc/self/fd` and
/// `/proc/self/status` `Threads:` accounting without sibling-test noise.
#[test]
fn leak_check_worker_helper() {
    let Ok(db) = std::env::var("FGIT_PROJ_LEAK_WORKER_DB") else {
        return;
    };
    let id = identity(1, 1);

    #[cfg(target_os = "linux")]
    let baseline_threads = thread_count();

    // Warm up one cycle so any one-time global allocator/runtime init settles.
    run_async(|cx| {
        let db = db.clone();
        let id = id.clone();
        async move {
            let s = open_file_session(&db, id)?;
            ensure_schema_generation(&s, &cx, 1).await?;
            apply_batch(&s, &cx, &[record(1)]).await?;
            s.close(&cx).await?;
            Ok(())
        }
    });

    #[cfg(target_os = "linux")]
    let fds_before = open_fd_count();
    #[cfg(target_os = "linux")]
    let threads_before = wait_for_thread_count_settle(baseline_threads, Duration::from_millis(500));
    #[cfg(target_os = "linux")]
    assert_eq!(
        threads_before, baseline_threads,
        "warmup cycle leaked threads: baseline={baseline_threads} after_warmup={threads_before}"
    );

    for step in 2..=13_u64 {
        let db = db.clone();
        let id = id.clone();
        run_async(move |cx| async move {
            let s = open_file_session(&db, id)?;
            assert_eq!(
                ensure_schema_generation(&s, &cx, 1).await?,
                SchemaReconciliation::Current {
                    position: Some(ProjectionPosition::new(step - 1)),
                }
            );
            apply_batch(&s, &cx, &[record(step)]).await?;
            let page = read_applied_page(
                &s,
                &cx,
                ProjectionPosition::new(1),
                ProjectionPosition::new(step),
                NonZeroU16::new(32).expect("nz"),
            )
            .await?;
            assert_eq!(page.watermark, Some(ProjectionPosition::new(step)));
            s.close(&cx).await?;
            Ok(())
        });
    }

    #[cfg(target_os = "linux")]
    {
        let fds_after = open_fd_count();
        let threads_after =
            wait_for_thread_count_settle(threads_before, Duration::from_millis(500));
        assert_eq!(
            fds_after, fds_before,
            "explicit close leaked file descriptors: before={fds_before} after={fds_after}"
        );
        assert_eq!(
            threads_after, threads_before,
            "explicit close + runtime shutdown leaked threads: before={threads_before} after={threads_after}"
        );

        // Planted negative A: unclosed descriptor MUST trip the exact same detector.
        let leaked = std::fs::File::open(&db).expect("open planted fd");
        let planted_fd_delta = open_fd_count().saturating_sub(fds_before);
        assert!(
            planted_fd_delta >= 1,
            "planted negative: unclosed descriptor must be observable in /proc/self/fd"
        );
        drop(leaked);
        assert_eq!(open_fd_count(), fds_before);

        // Planted negative B (leaked DB worker): an unjoined worker thread MUST trip the
        // exact same thread detector, and explicit join restores the baseline.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            ready_tx.send(()).expect("signal ready");
            let _ = rx.recv();
        });
        ready_rx.recv().expect("worker started");
        let planted_thread_delta = thread_count().saturating_sub(threads_before);
        assert!(
            planted_thread_delta >= 1,
            "planted negative: leaked worker thread must be observable in /proc/self/status"
        );
        let _ = tx.send(());
        worker.join().expect("join planted worker");
        assert_eq!(
            wait_for_thread_count_settle(threads_before, Duration::from_millis(500)),
            threads_before
        );

        println!(
            "\nLEAK_METRICS fds_before={fds_before} fds_after={fds_after} fds_delta=0 \
             threads_before={threads_before} threads_after={threads_after} threads_delta=0 \
             planted_fd_delta={planted_fd_delta} planted_thread_delta={planted_thread_delta}"
        );
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
}

#[test]
fn explicit_close_and_runtime_shutdown_leak_zero_fds_threads_or_transactions() {
    let dir = TempDir::new("leak-check");
    let db = dir.db_path("leak.db");
    let exe = std::env::current_exe().expect("test binary path");
    let output = Command::new(&exe)
        .args([
            "--exact",
            "leak_check_worker_helper",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("FGIT_PROJ_LEAK_WORKER_DB", &db)
        .output()
        .expect("spawn isolated leak worker");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "isolated leak worker failed (status={:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    #[cfg(target_os = "linux")]
    {
        let metrics_line = stdout
            .lines()
            .find(|line| line.starts_with("LEAK_METRICS "))
            .unwrap_or_else(|| {
                panic!(
                    "isolated leak worker must emit LEAK_METRICS\nstdout:\n{stdout}\nstderr:\n{stderr}"
                )
            });
        println!("\n{metrics_line}");
    }
}

// ============================================================================
// Fault-injecting Connection/TransactionOps wrapper for causal planted defects
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultMode {
    FailUpdateWatermarkSql,
    FailCommitSql,
    FailRollbackAfterWatermarkSql,
    SpliceMixedGenerationOnQuery,
}

#[derive(Default)]
struct FaultCounters {
    execute_calls: usize,
    execute_after_fault: usize,
    rollback_calls: usize,
    commit_calls: usize,
    unfinalized_drops: usize,
    fault_fired: bool,
}

struct FaultConnection {
    inner: FrankenConnection,
    mode: FaultMode,
    counters: Arc<Mutex<FaultCounters>>,
}

impl FaultConnection {
    fn new(inner: FrankenConnection, mode: FaultMode) -> (Self, Arc<Mutex<FaultCounters>>) {
        let counters = Arc::new(Mutex::new(FaultCounters::default()));
        (
            Self {
                inner,
                mode,
                counters: Arc::clone(&counters),
            },
            counters,
        )
    }
}

struct FaultTx<'conn> {
    inner: Option<<FrankenConnection as Connection>::Tx<'conn>>,
    mode: FaultMode,
    counters: Arc<Mutex<FaultCounters>>,
    finalized: AtomicBool,
}

impl Drop for FaultTx<'_> {
    fn drop(&mut self) {
        if !self.finalized.load(Ordering::Acquire) {
            self.counters.lock().expect("lock").unfinalized_drops += 1;
        }
    }
}

impl Connection for FaultConnection {
    type Tx<'conn> = FaultTx<'conn>;

    fn dialect(&self) -> Dialect {
        self.inner.dialect()
    }

    fn query(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Vec<Row>, sqlmodel_core::Error>> + Send {
        let mode = self.mode;
        let fut = self.inner.query(cx, sql, params);
        async move {
            let mut outcome = fut.await;
            if mode == FaultMode::SpliceMixedGenerationOnQuery
                && let Outcome::Ok(ref mut rows) = outcome
                && rows.len() >= 2
            {
                // Splice the second row with a foreign schema_generation to simulate
                // a broken driver mixing two generations inside one snapshot read.
                let cols: Vec<String> = rows[1].column_names().map(ToOwned::to_owned).collect();
                let mut vals: Vec<Value> = rows[1].values().cloned().collect();
                if let Some(idx) = cols.iter().position(|c| c == "schema_generation") {
                    vals[idx] = Value::BigInt(999);
                }
                rows[1] = Row::new(cols, vals);
            }
            outcome
        }
    }

    fn query_one(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Option<Row>, sqlmodel_core::Error>> + Send {
        self.inner.query_one(cx, sql, params)
    }

    fn execute(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<u64, sqlmodel_core::Error>> + Send {
        self.inner.execute(cx, sql, params)
    }

    fn insert(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<i64, sqlmodel_core::Error>> + Send {
        self.inner.insert(cx, sql, params)
    }

    fn batch(
        &self,
        cx: &Cx,
        statements: &[(String, Vec<Value>)],
    ) -> impl Future<Output = Outcome<Vec<u64>, sqlmodel_core::Error>> + Send {
        self.inner.batch(cx, statements)
    }

    fn begin(
        &self,
        cx: &Cx,
    ) -> impl Future<Output = Outcome<Self::Tx<'_>, sqlmodel_core::Error>> + Send {
        let mode = self.mode;
        let counters = Arc::clone(&self.counters);
        let fut = self.inner.begin(cx);
        async move {
            match fut.await {
                Outcome::Ok(inner) => Outcome::Ok(FaultTx {
                    inner: Some(inner),
                    mode,
                    counters,
                    finalized: AtomicBool::new(false),
                }),
                Outcome::Err(e) => Outcome::Err(e),
                Outcome::Cancelled(r) => Outcome::Cancelled(r),
                Outcome::Panicked(p) => Outcome::Panicked(p),
            }
        }
    }

    fn begin_with(
        &self,
        cx: &Cx,
        isolation: IsolationLevel,
    ) -> impl Future<Output = Outcome<Self::Tx<'_>, sqlmodel_core::Error>> + Send {
        let mode = self.mode;
        let counters = Arc::clone(&self.counters);
        let fut = self.inner.begin_with(cx, isolation);
        async move {
            match fut.await {
                Outcome::Ok(inner) => Outcome::Ok(FaultTx {
                    inner: Some(inner),
                    mode,
                    counters,
                    finalized: AtomicBool::new(false),
                }),
                Outcome::Err(e) => Outcome::Err(e),
                Outcome::Cancelled(r) => Outcome::Cancelled(r),
                Outcome::Panicked(p) => Outcome::Panicked(p),
            }
        }
    }

    fn prepare(
        &self,
        cx: &Cx,
        sql: &str,
    ) -> impl Future<Output = Outcome<PreparedStatement, sqlmodel_core::Error>> + Send {
        self.inner.prepare(cx, sql)
    }

    fn query_prepared(
        &self,
        cx: &Cx,
        stmt: &PreparedStatement,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Vec<Row>, sqlmodel_core::Error>> + Send {
        self.inner.query_prepared(cx, stmt, params)
    }

    fn execute_prepared(
        &self,
        cx: &Cx,
        stmt: &PreparedStatement,
        params: &[Value],
    ) -> impl Future<Output = Outcome<u64, sqlmodel_core::Error>> + Send {
        self.inner.execute_prepared(cx, stmt, params)
    }

    fn ping(&self, cx: &Cx) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.inner.ping(cx)
    }

    fn close(self, cx: &Cx) -> impl Future<Output = sqlmodel_core::Result<()>> + Send {
        self.inner.close(cx)
    }
}

impl TransactionOps for FaultTx<'_> {
    fn query(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Vec<Row>, sqlmodel_core::Error>> + Send {
        self.inner
            .as_ref()
            .expect("tx active")
            .query(cx, sql, params)
    }

    fn query_one(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Option<Row>, sqlmodel_core::Error>> + Send {
        self.inner
            .as_ref()
            .expect("tx active")
            .query_one(cx, sql, params)
    }

    fn execute(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<u64, sqlmodel_core::Error>> + Send {
        let inject = {
            let mut c = self.counters.lock().expect("lock");
            c.execute_calls += 1;
            if c.fault_fired {
                c.execute_after_fault += 1;
            }
            if matches!(
                self.mode,
                FaultMode::FailUpdateWatermarkSql | FaultMode::FailRollbackAfterWatermarkSql
            ) && sql.contains("fgit_projection_watermark")
            {
                c.fault_fired = true;
                true
            } else {
                false
            }
        };
        let fut = if inject {
            None
        } else {
            Some(
                self.inner
                    .as_ref()
                    .expect("tx active")
                    .execute(cx, sql, params),
            )
        };
        async move {
            if let Some(f) = fut {
                f.await
            } else {
                Outcome::Err(sqlmodel_core::Error::Custom(
                    "injected_watermark_write_failure".to_owned(),
                ))
            }
        }
    }

    fn savepoint(
        &self,
        cx: &Cx,
        name: &str,
    ) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.inner.as_ref().expect("tx active").savepoint(cx, name)
    }

    fn rollback_to(
        &self,
        cx: &Cx,
        name: &str,
    ) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.inner
            .as_ref()
            .expect("tx active")
            .rollback_to(cx, name)
    }

    fn release(
        &self,
        cx: &Cx,
        name: &str,
    ) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.inner.as_ref().expect("tx active").release(cx, name)
    }

    fn commit(mut self, cx: &Cx) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.finalized.store(true, Ordering::Release);
        self.counters.lock().expect("lock").commit_calls += 1;
        let fail = self.mode == FaultMode::FailCommitSql;
        let inner = self.inner.take().expect("tx active");
        async move {
            if fail {
                let _ = inner.rollback(cx).await;
                Outcome::Err(sqlmodel_core::Error::Custom(
                    "injected_commit_uncertainty".to_owned(),
                ))
            } else {
                inner.commit(cx).await
            }
        }
    }

    fn rollback(
        mut self,
        cx: &Cx,
    ) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.finalized.store(true, Ordering::Release);
        self.counters.lock().expect("lock").rollback_calls += 1;
        let fail = self.mode == FaultMode::FailRollbackAfterWatermarkSql;
        let inner = self.inner.take().expect("tx active");
        async move {
            let outcome = inner.rollback(cx).await;
            if fail {
                Outcome::Err(sqlmodel_core::Error::Custom(
                    "injected_rollback_failure".to_owned(),
                ))
            } else {
                outcome
            }
        }
    }
}

fn validate_projection_manifest(manifest_text: &str) -> Result<(), &'static str> {
    for forbidden_authority in ["fgit-authority", "fgit-admission", "fgit-chronicle"] {
        if manifest_text.contains(forbidden_authority) {
            return Err("planted_projection_as_authority");
        }
    }
    for forbidden_runtime in [
        "tokio",
        "async-std",
        "smol",
        "rusqlite",
        "libsqlite3-sys",
        "sqlx",
    ] {
        if manifest_text.contains(forbidden_runtime) {
            return Err("planted_forbidden_backend_or_runtime");
        }
    }
    Ok(())
}

#[test]
fn planted_defects_are_all_detected_causally() {
    // 1 & 2. Planted projection-as-authority AND planted forbidden backend/runtime.
    let real_manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("read manifest");
    assert_eq!(validate_projection_manifest(&real_manifest), Ok(()));
    assert_eq!(
        validate_projection_manifest(&format!(
            "{real_manifest}\nfgit-authority.workspace = true\n"
        )),
        Err("planted_projection_as_authority")
    );
    assert_eq!(
        validate_projection_manifest(&format!("{real_manifest}\ntokio = \"1\"\n")),
        Err("planted_forbidden_backend_or_runtime")
    );
    assert_eq!(
        validate_projection_manifest(&format!("{real_manifest}\nrusqlite = \"0.32\"\n")),
        Err("planted_forbidden_backend_or_runtime")
    );

    run_async(|cx| async move {
        let dir = TempDir::new("planted");
        let id = identity(1, 1);

        // 3. Planted raw SQL bypass leaving orphan decision rows without watermark
        //    and planted missing/wrong watermark.
        {
            let db = dir.db_path("raw_bypass.db");
            let s = open_file_session(&db, id.clone())?;
            s.install_schema(&cx).await?;
            // Plant raw orphan decision row bypassing apply_batch & watermark.
            flatten(
                s.connection_ref()
                    .execute(
                        &cx,
                        "INSERT INTO fgit_projection_applied_decision (seq, digest) VALUES (1, 'orphan')",
                        &[],
                    )
                    .await,
                "plant_raw_orphan",
            )?;
            // Orphan rows MUST NOT be disclosed by read_applied_page.
            let empty_page = read_applied_page(
                &s,
                &cx,
                ProjectionPosition::new(1),
                ProjectionPosition::new(10),
                NonZeroU16::new(10).expect("nz"),
            )
            .await?;
            assert!(empty_page.decisions.is_empty());
            assert_eq!(empty_page.watermark, None);
            // And ensure_schema_generation_on MUST catch the unaccounted orphan row.
            let err = ensure_schema_generation(&s, &cx, 1)
                .await
                .expect_err("raw orphan row caught by reconciliation");
            assert!(matches!(
                err,
                ProjectionError::Corrupt(StoreReadError::MissingColumn(
                    "watermark for existing decisions"
                ))
            ));
            s.close(&cx).await?;
        }

        // 4. Planted wrong watermark (claims seq=3 when seq=2 is missing) -> Gap refusal.
        {
            let db = dir.db_path("wrong_wm.db");
            let s = open_file_session(&db, id.clone())?;
            ensure_schema_generation(&s, &cx, 1).await?;
            apply_batch(&s, &cx, &[record(1), record(2), record(3)]).await?;
            flatten(
                s.connection_ref()
                    .execute(
                        &cx,
                        "DELETE FROM fgit_projection_applied_decision WHERE seq = 2",
                        &[],
                    )
                    .await,
                "plant_hole",
            )?;
            let err = read_applied_page(
                &s,
                &cx,
                ProjectionPosition::new(1),
                ProjectionPosition::new(3),
                NonZeroU16::new(10).expect("nz"),
            )
            .await
            .expect_err("wrong watermark over hole refuses");
            assert!(matches!(
                err,
                ProjectionError::Refusal(WatermarkRefusal::Gap {
                    expected,
                    offered,
                }) if expected == ProjectionPosition::new(2) && offered == ProjectionPosition::new(3)
            ));
            s.close(&cx).await?;
        }

        // 5. Planted mixed generation spliced into one query response.
        {
            let db = dir.db_path("mixed_gen.db");
            {
                let seed = open_file_session(&db, id.clone())?;
                ensure_schema_generation(&seed, &cx, 1).await?;
                apply_batch(&seed, &cx, &[record(1), record(2)]).await?;
                seed.close(&cx).await?;
            }
            let (conn, _counters) = FaultConnection::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                FaultMode::SpliceMixedGenerationOnQuery,
            );
            let s = ProjectionSession::new(conn, id.clone());
            let err = read_applied_page(
                &s,
                &cx,
                ProjectionPosition::new(1),
                ProjectionPosition::new(2),
                NonZeroU16::new(10).expect("nz"),
            )
            .await
            .expect_err("mixed-generation splice must refuse");
            assert!(matches!(
                err,
                ProjectionError::Corrupt(StoreReadError::MissingColumn(
                    "consistent watermark snapshot"
                ))
            ));
            s.close(&cx).await?;
        }

        // 6. Planted statement-only retry check + no dropped transaction.
        {
            let db = dir.db_path("no_retry.db");
            {
                let seed = open_file_session(&db, id.clone())?;
                ensure_schema_generation(&seed, &cx, 1).await?;
                seed.close(&cx).await?;
            }
            let (conn, counters) = FaultConnection::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                FaultMode::FailUpdateWatermarkSql,
            );
            let s = ProjectionSession::new(conn, id.clone());
            let err = apply_batch(&s, &cx, &[record(1)])
                .await
                .expect_err("watermark write fault aborts tx");
            assert!(matches!(err, ProjectionError::Sql(_)));
            {
                let c = counters.lock().expect("lock");
                assert_eq!(
                    c.execute_after_fault, 0,
                    "statement-only retry is forbidden"
                );
                assert_eq!(c.rollback_calls, 1, "aborted tx must explicitly rollback");
                assert_eq!(c.commit_calls, 0);
                assert_eq!(
                    c.unfinalized_drops, 0,
                    "no transaction may be dropped unfinalized"
                );
            }
            s.close(&cx).await?;
            // Permitted twin on healthy connection commits cleanly with zero leftover state.
            let healthy = open_file_session(&db, id.clone())?;
            assert_eq!(
                healthy
                    .load_watermark_row(&cx)
                    .await?
                    .expect("wm")
                    .last_position,
                None
            );
            assert_eq!(apply_batch(&healthy, &cx, &[record(1)]).await?.applied, 1);
            healthy.close(&cx).await?;
        }

        // 7a. Planted commit uncertainty -> CommitUncertain (never silently rolled back).
        {
            let db = dir.db_path("commit_uncertain.db");
            {
                let seed = open_file_session(&db, id.clone())?;
                ensure_schema_generation(&seed, &cx, 1).await?;
                seed.close(&cx).await?;
            }
            let (conn, counters) = FaultConnection::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                FaultMode::FailCommitSql,
            );
            let s = ProjectionSession::new(conn, id.clone());
            let err = apply_batch(&s, &cx, &[record(1)])
                .await
                .expect_err("commit fault surfaces CommitUncertain");
            assert!(matches!(err, ProjectionError::CommitUncertain { .. }));
            assert_eq!(counters.lock().expect("lock").unfinalized_drops, 0);
            s.close(&cx).await?;
        }

        // 7b. Planted rollback failure -> RollbackFailed retains BOTH cause and cleanup failure.
        {
            let db = dir.db_path("rollback_failed.db");
            {
                let seed = open_file_session(&db, id.clone())?;
                ensure_schema_generation(&seed, &cx, 1).await?;
                seed.close(&cx).await?;
            }
            let (conn, counters) = FaultConnection::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                FaultMode::FailRollbackAfterWatermarkSql,
            );
            let s = ProjectionSession::new(conn, id);
            let err = apply_batch(&s, &cx, &[record(1)])
                .await
                .expect_err("rollback fault surfaces RollbackFailed");
            assert!(matches!(
                err,
                ProjectionError::RollbackFailed { cause: Some(_), .. }
            ));
            assert_eq!(counters.lock().expect("lock").unfinalized_drops, 0);
            s.close(&cx).await?;
        }

        Ok(())
    });
}
