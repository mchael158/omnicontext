//! Runtime-independent futures for waiting on cancellation and deadlines.

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Instant,
};

use crate::{cancellation::Node, timer, CancellationToken, ContextError, Result};

/// Future that resolves when a token is cancelled or a deadline elapses.
///
/// Returned by [`crate::Context::done`] and [`CancellationToken::cancelled`]. It
/// works with any executor (including a plain `block_on`): cancellation wakes it
/// directly and deadlines are served by one shared background thread. Dropping
/// it removes its registrations.
///
/// It resolves to [`ContextError::Cancelled`] or [`ContextError::DeadlineExceeded`];
/// when both hold, cancellation is reported, matching [`crate::Context::checkpoint`].
#[must_use = "futures do nothing unless polled"]
#[derive(Debug)]
pub struct Done {
    token: CancellationToken,
    deadline: Option<Instant>,
    registrations: Vec<(Arc<Node>, u64)>,
    timer: Option<timer::TimerKey>,
}

impl Done {
    pub(crate) fn new(token: CancellationToken, deadline: Option<Instant>) -> Self {
        Self {
            token,
            deadline,
            registrations: Vec::new(),
            timer: None,
        }
    }

    fn reason(&self) -> Option<ContextError> {
        if self.token.is_cancelled() {
            return Some(ContextError::Cancelled);
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Some(ContextError::DeadlineExceeded);
        }
        None
    }

    fn release(&mut self) {
        for (node, key) in self.registrations.drain(..) {
            node.deregister(key);
        }
        if let Some(key) = self.timer.take() {
            timer::deregister(key);
        }
    }
}

impl Future for Done {
    type Output = ContextError;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(reason) = this.reason() {
            this.release();
            return Poll::Ready(reason);
        }

        // Register on every node of the chain: cancelling an ancestor wakes only the
        // wakers stored on that ancestor.
        if this.registrations.is_empty() {
            let nodes: Vec<Arc<Node>> = this.token.chain().cloned().collect();
            for node in nodes {
                let key = node.register(None, cx.waker());
                this.registrations.push((node, key));
            }
        } else {
            for (node, key) in &this.registrations {
                node.register(Some(*key), cx.waker());
            }
        }

        if let Some(deadline) = this.deadline {
            match timer::register(deadline, this.timer, cx.waker()) {
                Some(key) => this.timer = Some(key),
                // No timer thread: ask to be polled again rather than hang forever.
                None => cx.waker().wake_by_ref(),
            }
        }

        // Re-check after registering so a cancel racing with registration is not lost.
        match this.reason() {
            Some(reason) => {
                this.release();
                Poll::Ready(reason)
            }
            None => Poll::Pending,
        }
    }
}

impl Drop for Done {
    fn drop(&mut self) {
        self.release();
    }
}

/// Future returned by [`crate::Context::until_done`].
///
/// Resolves to `Ok(output)` when the inner future finishes first, or to the
/// context error when the context is cancelled or expires first. On error the
/// inner future is dropped at its current await point. This is still
/// cooperative: a future that blocks inside a single `poll` is not interrupted.
#[must_use = "futures do nothing unless polled"]
pub struct UntilDone<F> {
    done: Done,
    future: Pin<Box<F>>,
}

impl<F> UntilDone<F> {
    pub(crate) fn new(done: Done, future: F) -> Self {
        Self {
            done,
            future: Box::pin(future),
        }
    }
}

impl<F> std::fmt::Debug for UntilDone<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UntilDone")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<F: Future> Future for UntilDone<F> {
    type Output = Result<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        // Context first: if both are ready, the context failure wins, as in `run_tool`.
        if let Poll::Ready(error) = Pin::new(&mut this.done).poll(cx) {
            return Poll::Ready(Err(error));
        }
        this.future.as_mut().poll(cx).map(Ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BudgetLimits, Context};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Wake, Waker},
        thread,
        time::Duration,
    };

    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting_waker() -> (Arc<CountingWaker>, Waker) {
        let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        (counter.clone(), Waker::from(counter))
    }

    #[test]
    fn done_resolves_on_cancel_from_another_thread_without_a_runtime() {
        let root = Context::builder().build();
        let child = root
            .child(None, BudgetLimits::default())
            .expect("child should build");
        let canceller = root.clone();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            canceller.cancel();
        });
        assert_eq!(pollster::block_on(child.done()), ContextError::Cancelled);
        handle.join().expect("canceller thread");
    }

    #[test]
    fn done_resolves_when_the_deadline_passes() {
        let root = Context::builder()
            .timeout(Duration::from_millis(30))
            .build();
        let started = Instant::now();
        assert_eq!(
            pollster::block_on(root.done()),
            ContextError::DeadlineExceeded
        );
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert!(!root.is_cancelled(), "a deadline does not cancel the token");
    }

    #[test]
    fn until_done_drops_a_pending_future_on_cancel() {
        let root = Context::builder().build();
        let canceller = root.clone();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            canceller.cancel();
        });
        let result = pollster::block_on(root.until_done(std::future::pending::<()>()));
        assert_eq!(result, Err(ContextError::Cancelled));
        handle.join().expect("canceller thread");
    }

    #[test]
    fn until_done_returns_the_output_when_the_future_wins() {
        let root = Context::builder().timeout(Duration::from_secs(5)).build();
        let result = pollster::block_on(root.until_done(async { 7 }));
        assert_eq!(result, Ok(7));
    }

    #[test]
    fn dropping_done_removes_its_wakers_and_timer() {
        let root = Context::builder().timeout(Duration::from_secs(60)).build();
        let child = root
            .child(None, BudgetLimits::default())
            .expect("child should build");
        let (_counter, waker) = counting_waker();
        let mut cx = TaskContext::from_waker(&waker);
        let mut done = child.done();
        assert!(Pin::new(&mut done).poll(&mut cx).is_pending());
        assert!(Pin::new(&mut done).poll(&mut cx).is_pending());
        assert_eq!(root.cancellation_token().node().waiter_count(), 1);
        assert_eq!(child.cancellation_token().node().waiter_count(), 1);
        let key = done.timer.expect("deadline registered");
        assert!(timer::is_registered(key));
        drop(done);
        assert_eq!(root.cancellation_token().node().waiter_count(), 0);
        assert_eq!(child.cancellation_token().node().waiter_count(), 0);
        assert!(!timer::is_registered(key));
    }

    #[test]
    fn cancelling_a_parent_wakes_a_registered_child_waiter() {
        let root = Context::builder().build();
        let child = root
            .child(None, BudgetLimits::default())
            .expect("child should build");
        let (counter, waker) = counting_waker();
        let mut cx = TaskContext::from_waker(&waker);
        let mut done = child.done();
        assert!(Pin::new(&mut done).poll(&mut cx).is_pending());
        root.cancel();
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            Pin::new(&mut done).poll(&mut cx),
            Poll::Ready(ContextError::Cancelled)
        );
    }
}
