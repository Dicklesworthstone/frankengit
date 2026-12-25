//! Transactions that another writer publishes between the checks of a branch
//! command and its publication. They run on the real node and on the thread
//! that polls the command, so a test decides exactly which round loses the
//! head.

use crate::OneNode;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;

/// Publishes something on the node before the waiting command does.
pub type Rival = Box<dyn for<'n> FnOnce(&'n OneNode) -> Pin<Box<dyn Future<Output = ()> + 'n>>>;

thread_local! {
    static BEFORE_CHECKS: RefCell<Option<Rival>> = const { RefCell::new(None) };
    static WAITING: RefCell<VecDeque<Rival>> = const { RefCell::new(VecDeque::new()) };
}

/// Lets the next branch commands of this thread meet one rival per round.
pub fn meet(rivals: Vec<Rival>) {
    WAITING.set(rivals.into());
}

/// Lets the next branch command meet a rival after it has looked for an
/// earlier decision and before it checks anything.
pub fn meet_before_checks(rival: Rival) {
    BEFORE_CHECKS.set(Some(rival));
}

/// Rivals that no round has met yet.
pub fn waiting() -> usize {
    WAITING.with_borrow(VecDeque::len)
}

/// Called once by a branch command before its first round.
pub async fn publish_before_checks(node: &OneNode) {
    if let Some(rival) = BEFORE_CHECKS.take() {
        rival(node).await;
    }
}

/// Called by every round of a branch command after its checks.
pub async fn publish_next(node: &OneNode) {
    // A rival may itself be a branch command, which must not meet the others.
    let mut later = WAITING.take();
    if let Some(rival) = later.pop_front() {
        rival(node).await;
    }
    WAITING.set(later);
}
