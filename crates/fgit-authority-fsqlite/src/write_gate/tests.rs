use std::future::poll_fn;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::BudgetClass;
use fsqlite_types::cx::Cx;

use super::{WRITE_GATE_LOCK_SUFFIX, WriteGate};
use crate::engine::EngineError;
use crate::retry::TransientClass;

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "fgit-write-gate-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&directory).expect("scratch directory");
        Self(directory)
    }

    fn database(&self) -> String {
        self.0
            .join("authority.fsqlite")
            .to_string_lossy()
            .into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn runtime() -> NodeRuntime {
    RuntimeProfile::deterministic().build().expect("runtime")
}

fn context(node: &NodeRuntime) -> Cx {
    let cx = Cx::new();
    cx.set_native_cx(node.request_cx(BudgetClass::Request));
    cx
}

fn refused(class: TransientClass) -> Result<(), EngineError> {
    Err(EngineError::Engine(class))
}

#[test]
fn the_second_writer_enters_when_the_first_has_left() {
    let scratch = Scratch::new("order");
    let database = scratch.database();
    let lock = format!("{database}{WRITE_GATE_LOCK_SUFFIX}");
    let (mut first, mut second) = (WriteGate::beside(&database), WriteGate::beside(&database));
    assert!(!Path::new(&lock).exists(), "a handle that never writes");
    let node = runtime();
    let cx = context(&node);
    node.block_on(async {
        first.acquire(&cx).await.expect("nobody writes");
        first
            .acquire(&cx)
            .await
            .expect("the holder is not its own rival");
        assert!(Path::new(&lock).is_file());
        {
            let mut waiting = std::pin::pin!(second.acquire(&cx));
            poll_fn(|task| {
                assert!(waiting.as_mut().poll(task).is_pending(), "must wait");
                Poll::Ready(())
            })
            .await;
            first.release();
            waiting.await.expect("the first writer has left");
        }
        // Both directions, and a release by somebody who holds nothing.
        first.release();
        first.max_wait = Duration::ZERO;
        assert_eq!(first.acquire(&cx).await, refused(TransientClass::Busy));
        second.release();
        first.acquire(&cx).await.expect("free again");
    });
}

#[test]
fn a_writer_that_has_just_finished_cannot_overtake_the_next_one() {
    let scratch = Scratch::new("turns");
    let database = scratch.database();
    let (mut busy, mut next) = (WriteGate::beside(&database), WriteGate::beside(&database));
    let node = runtime();
    let cx = context(&node);
    node.block_on(async {
        busy.acquire(&cx).await.expect("nobody writes");
        busy.max_wait = Duration::ZERO;
        {
            let mut waiting = std::pin::pin!(next.acquire(&cx));
            poll_fn(|task| {
                assert!(waiting.as_mut().poll(task).is_pending(), "must wait");
                Poll::Ready(())
            })
            .await;
            busy.release();
            // Nobody holds the writers' lock now, but it is not this one's turn.
            assert_eq!(busy.acquire(&cx).await, refused(TransientClass::Busy));
            waiting.await.expect("its turn");
        }
        next.release();
        busy.acquire(&cx).await.expect("nobody is waiting");
        {
            let mut waiting = std::pin::pin!(next.acquire(&cx));
            poll_fn(|task| {
                assert!(waiting.as_mut().poll(task).is_pending(), "must wait");
                Poll::Ready(())
            })
            .await;
            // Given up without an answer.
        }
        busy.release();
        busy.acquire(&cx).await.expect("its place is free again");
    });
}

#[test]
fn a_wait_ends_at_its_limit_or_with_its_caller() {
    let scratch = Scratch::new("bounded");
    let database = scratch.database();
    let (mut holder, mut waiter) = (WriteGate::beside(&database), WriteGate::beside(&database));
    let node = runtime();
    let (cx, cancelled) = (context(&node), context(&node));
    node.block_on(async {
        holder.acquire(&cx).await.expect("nobody writes");
        waiter.max_wait = Duration::from_millis(40);
        assert_eq!(waiter.acquire(&cx).await, refused(TransientClass::Busy));
        waiter.max_wait = Duration::from_secs(3600);
        {
            let mut waiting = std::pin::pin!(waiter.acquire(&cancelled));
            poll_fn(|task| {
                assert!(waiting.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            cancelled.cancel();
            assert_eq!(waiting.await, refused(TransientClass::Cancelled));
        }
        // Neither refusal took or broke the lock.
        waiter.max_wait = Duration::ZERO;
        assert_eq!(waiter.acquire(&cx).await, refused(TransientClass::Busy));
        // Closing the holder's file, as the death of its process would.
        drop(holder);
        waiter.acquire(&cx).await.expect("the holder is gone");
    });
}

#[test]
fn a_database_that_no_other_handle_can_open_has_no_lock() {
    let node = runtime();
    let cx = context(&node);
    node.block_on(async {
        for database in [":memory:", ""] {
            let (mut one, mut two) = (WriteGate::beside(database), WriteGate::beside(database));
            one.acquire(&cx).await.expect("nothing to exclude");
            two.acquire(&cx).await.expect("nothing to exclude");
            assert!(one.file.is_none() && two.file.is_none());
        }
    });
}
