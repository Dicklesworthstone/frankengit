//! Payloads of one build become durable together, before the authority write
//! that could name them, or not at all.

use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::BudgetClass;
use fsqlite_types::cx::Cx;

use super::*;

static NEXT: AtomicU64 = AtomicU64::new(0);
const CANCELLED: AuthorityFailure =
    AuthorityFailure::Ambiguous(fgit_authority::AmbiguityReason::Cancelled);

struct Fixture {
    runtime: NodeRuntime,
    cx: Cx,
    root: PathBuf,
    authority: FsqliteAuthorityStore,
}

impl Fixture {
    fn new() -> Self {
        let runtime = RuntimeProfile::deterministic().build().unwrap();
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Transfer));
        let root = std::env::temp_dir().join(format!(
            "fg-derived-index-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let authority = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                root.join("authority.sqlite").to_str().unwrap().to_owned(),
                StoreInstanceId::from_raw(1),
                AuthorityLimits::default(),
            ))
            .unwrap();
        Self {
            runtime,
            cx,
            root,
            authority,
        }
    }

    fn store(&self) -> DerivedIndexStore<'_> {
        DerivedIndexStore::new(&self.authority, &self.root)
    }

    fn put(
        &self,
        store: &DerivedIndexStore<'_>,
        n: usize,
        body: &[u8],
    ) -> Result<PutOutcome, AuthorityFailure> {
        self.runtime
            .block_on(store.put_if_absent(&self.cx, &payload(n), body))
    }

    fn read(&self, store: &DerivedIndexStore<'_>, n: usize) -> ImmutableRead {
        self.runtime
            .block_on(store.read_immutable(&self.cx, &payload(n)))
            .unwrap()
    }

    fn activate(&self, store: &DerivedIndexStore<'_>) -> Result<HeadInit, AuthorityFailure> {
        self.runtime.block_on(store.initialize_head(
            &self.cx,
            &head(),
            HeadGeneration::FIRST,
            b"generation",
        ))
    }

    fn active(&self) -> bool {
        let read = self.runtime.block_on(AsyncAuthorityStore::read_head(
            &self.authority,
            &self.cx,
            &head(),
        ));
        matches!(read.unwrap(), HeadRead::Present(_))
    }

    /// Files under their final name, and files under a temporary one.
    fn files(&self) -> (usize, usize) {
        let bodies = bodies_dir(&derived_index_store_root(&self.root));
        let Ok(shards) = fs::read_dir(bodies) else {
            return (0, 0);
        };
        let names: Vec<_> = shards
            .flat_map(|shard| fs::read_dir(shard.unwrap().path()).unwrap())
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        let published = names.iter().filter(|n| n.ends_with(".fgitidx")).count();
        let staged = names.iter().filter(|n| n.starts_with(".tmp-")).count();
        assert_eq!(published + staged, names.len(), "{names:?}");
        (published, staged)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.runtime.block_on(self.authority.close(&self.cx));
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn payload(n: usize) -> ImmutableKey {
    ImmutableKey::new(format!("fgit-symbol-index/v1/test/{n}").into_bytes()).unwrap()
}

fn head() -> HeadKey {
    HeadKey::new(b"test/head".to_vec()).unwrap()
}

#[test]
fn payloads_get_their_final_name_together_and_before_the_authority_write() {
    let fixture = Fixture::new();
    let store = fixture.store();
    // More than two groups, so that some files are synced and closed early.
    let count = 2 * SYNC_GROUP + 3;
    for n in 0..count {
        let body = format!("body {n}");
        assert_eq!(
            fixture.put(&store, n, body.as_bytes()),
            Ok(PutOutcome::Created)
        );
    }
    assert_eq!(fixture.files(), (0, count));
    // The build sees its own payloads. Nobody else does.
    assert_eq!(
        fixture.read(&store, 7),
        ImmutableRead::Present(b"body 7".to_vec())
    );
    assert_eq!(fixture.read(&fixture.store(), 7), ImmutableRead::Absent);
    assert_eq!(
        fixture.put(&store, 7, b"body 7"),
        Ok(PutOutcome::IdenticalRetry)
    );
    assert_eq!(fixture.put(&store, 7, b"other"), Ok(PutOutcome::Conflict));

    assert!(matches!(fixture.activate(&store), Ok(HeadInit::Created(_))));
    assert_eq!(fixture.files(), (count, 0));
    let reader = fixture.store();
    for n in 0..count {
        let body = format!("body {n}").into_bytes();
        assert_eq!(fixture.read(&reader, n), ImmutableRead::Present(body));
    }
    assert_eq!(
        fixture.put(&reader, 7, b"body 7"),
        Ok(PutOutcome::IdenticalRetry)
    );
    assert_eq!(fixture.put(&reader, 7, b"other"), Ok(PutOutcome::Conflict));
}

#[test]
fn a_new_folder_and_its_parents_are_part_of_what_is_synced() {
    let fixture = Fixture::new();
    let store = fixture.store();
    fixture.put(&store, 1, b"body").unwrap();
    let (shard, _, _) = store.payload_path(&payload(1));
    let store_root = derived_index_store_root(&fixture.root);
    let expected = BTreeSet::from([
        fixture.root.clone(),
        bodies_dir(&store_root),
        store_root,
        shard.clone(),
    ]);
    assert_eq!(store.staging.lock().unwrap().folders, expected);
    fixture.activate(&store).unwrap();
    assert!(store.staging.lock().unwrap().folders.is_empty());

    // An identical payload that is already there still needs its folder: the
    // build that wrote it may not have synced it yet.
    let next = fixture.store();
    fixture.put(&next, 1, b"body").unwrap();
    assert_eq!(
        next.staging.lock().unwrap().folders,
        BTreeSet::from([shard])
    );
}

#[test]
fn a_failed_sync_stops_the_authority_write_and_every_later_one() {
    let fixture = Fixture::new();
    let store = fixture.store();
    fixture.put(&store, 1, b"body").unwrap();
    let missing = fixture.root.join("missing");
    store
        .staging
        .lock()
        .unwrap()
        .folders
        .insert(missing.clone());
    assert_eq!(fixture.activate(&store), Err(UNAVAILABLE));
    assert!(!fixture.active());
    // A second sync could succeed although the first one lost something.
    fs::create_dir(&missing).unwrap();
    assert_eq!(fixture.activate(&store), Err(UNAVAILABLE));
    assert_eq!(fixture.put(&store, 2, b"body"), Err(UNAVAILABLE));
    assert!(!fixture.active());

    // The same build without the fault.
    let twin = fixture.store();
    fixture.put(&twin, 1, b"body").unwrap();
    twin.staging.lock().unwrap().folders.insert(missing);
    assert!(matches!(fixture.activate(&twin), Ok(HeadInit::Created(_))));
    assert!(fixture.active());
}

#[test]
fn cancelling_stops_before_the_authority_write_and_the_build_can_still_finish() {
    let fixture = Fixture::new();
    let store = fixture.store();
    for n in 0..5 {
        fixture.put(&store, n, b"body").unwrap();
    }
    let limit = fixture.authority.limits().body_bytes;
    // Three checks pass: one at the start and one for each of two payloads.
    let mut checks = 0;
    let result = store.staging.lock().unwrap().publish(limit, &mut || {
        checks += 1;
        checks <= 3
    });
    assert_eq!(result, Err(CANCELLED));
    assert_eq!(fixture.files(), (2, 3));
    assert!(!fixture.active());
    assert!(fixture.activate(&store).is_ok());
    assert_eq!(fixture.files(), (5, 0));
}

#[test]
fn a_dropped_build_takes_only_its_own_unpublished_files_with_it() {
    let fixture = Fixture::new();
    let other = fixture.store();
    fixture.put(&other, 1, b"body").unwrap();
    let store = fixture.store();
    for n in 0..SYNC_GROUP + 1 {
        fixture.put(&store, n, b"body").unwrap();
    }
    assert_eq!(fixture.files(), (0, SYNC_GROUP + 2));
    drop(store);
    assert_eq!(fixture.files(), (0, 1));
    assert!(fixture.activate(&other).is_ok());
    assert_eq!(fixture.files(), (1, 0));
}

#[test]
fn two_builds_may_publish_the_same_payload_but_not_different_ones() {
    let fixture = Fixture::new();
    let (first, second, third) = (fixture.store(), fixture.store(), fixture.store());
    fixture.put(&first, 1, b"body").unwrap();
    fixture.put(&second, 1, b"body").unwrap();
    fixture.put(&third, 1, b"other").unwrap();
    assert!(matches!(fixture.activate(&first), Ok(HeadInit::Created(_))));
    assert!(matches!(
        fixture.activate(&second),
        Ok(HeadInit::IdenticalRetry(_))
    ));
    assert_eq!(fixture.activate(&third), Err(UNAVAILABLE));
    assert_eq!(
        fixture.read(&fixture.store(), 1),
        ImmutableRead::Present(b"body".to_vec())
    );
}

#[test]
fn a_damaged_payload_under_its_final_name_is_refused_and_never_replaced() {
    let fixture = Fixture::new();
    let store = fixture.store();
    fixture.put(&store, 1, b"body").unwrap();
    fixture.put(&store, 2, b"body").unwrap();
    fixture.activate(&store).unwrap();
    let (_, damaged, _) = store.payload_path(&payload(1));
    let torn = fs::read(&damaged).unwrap()[..20].to_vec();
    fs::write(&damaged, &torn).unwrap();

    let next = fixture.store();
    assert_eq!(fixture.put(&next, 1, b"body"), Err(UNAVAILABLE));
    assert_eq!(
        fixture.put(&next, 2, b"body"),
        Ok(PutOutcome::IdenticalRetry)
    );
    assert_eq!(fs::read(&damaged).unwrap(), torn);
}
