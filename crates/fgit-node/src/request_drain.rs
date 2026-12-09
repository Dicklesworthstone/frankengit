//! Drive one owned operation to completion while observing caller-owned stop signals.

use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::OneNode;

/// Consume each completed tick once. A replacement may already be ready when
/// first polled, so do not poll it here and discard that completion. Wake the
/// owner to register or consume the replacement on its next bounded poll.
pub(crate) fn rearm_stop_tick<T: Future<Output = ()>>(
    mut tick: Pin<&mut T>,
    context: &mut Context<'_>,
    next: impl FnOnce() -> T,
) {
    if tick.as_mut().poll(context).is_ready() {
        tick.set(next());
        context.waker().wake_by_ref();
    }
}

/// A peer reset or caller stop does not wake a parked authority future.
pub(crate) async fn drain_with_checkpoints<F: Future>(
    node: &OneNode,
    operation: F,
    next_tick: impl Fn() -> Duration,
    mut observe_stop: impl FnMut(),
) -> F::Output {
    let mut operation = pin!(operation);
    let mut tick = pin!(asupersync::time::sleep(node.runtime().now(), next_tick()));
    poll_fn(|context| {
        observe_stop();
        if let Poll::Ready(result) = operation.as_mut().poll(context) {
            return Poll::Ready(result);
        }
        rearm_stop_tick(tick.as_mut(), context, || {
            asupersync::time::sleep(node.runtime().now(), next_tick())
        });
        Poll::Pending
    })
    .await
}
