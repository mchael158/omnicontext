//! Parent-to-child cancellation signals.
//!
//! Each token is a node in a tree. [`CancellationToken::cancel`] sets that node
//! and wakes futures waiting on it. A waiter also watches every ancestor, so
//! cancelling a parent wakes descendants. Child cancellation does not travel
//! up or sideways.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    task::Waker,
};

use crate::wait::Done;

/// A clonable, thread-safe cancellation signal with parent-to-child propagation.
///
/// Clones share the same signal. [`Self::child_token`] creates a new signal that
/// observes its ancestors but never cancels them.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    node: Arc<Node>,
}

/// One cancellation signal in the tree, plus the wakers of futures waiting on it.
#[derive(Debug, Default)]
pub(crate) struct Node {
    cancelled: AtomicBool,
    parent: Option<Arc<Node>>,
    waiters: Mutex<Waiters>,
}

#[derive(Debug, Default)]
struct Waiters {
    next_key: u64,
    wakers: HashMap<u64, Waker>,
}

impl Node {
    fn waiters(&self) -> MutexGuard<'_, Waiters> {
        // The map stays consistent even if a waker panicked while the lock was held.
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_set(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Registers or refreshes a waker. Returns the key to use for later updates.
    pub(crate) fn register(&self, key: Option<u64>, waker: &Waker) -> u64 {
        let mut waiters = self.waiters();
        let key = key.unwrap_or_else(|| {
            let key = waiters.next_key;
            waiters.next_key = waiters.next_key.wrapping_add(1);
            key
        });
        match waiters.wakers.get_mut(&key) {
            Some(existing) if existing.will_wake(waker) => {}
            _ => {
                waiters.wakers.insert(key, waker.clone());
            }
        }
        key
    }

    pub(crate) fn deregister(&self, key: u64) {
        self.waiters().wakers.remove(&key);
    }

    #[cfg(test)]
    pub(crate) fn waiter_count(&self) -> usize {
        self.waiters().wakers.len()
    }
}

impl CancellationToken {
    /// Creates a new, active root cancellation token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cancellation for this token and its clones. It does not cancel its parent.
    ///
    /// Futures returned by [`Self::cancelled`] (and by `Context::done`) on this token or
    /// any descendant are woken.
    pub fn cancel(&self) {
        // Store first, then drain: a waiter that registers after the drain sees the flag
        // when it re-checks, so no wake-up is lost.
        self.node.cancelled.store(true, Ordering::Release);
        let wakers: Vec<Waker> = self.node.waiters().wakers.drain().map(|(_, w)| w).collect();
        for waker in wakers {
            waker.wake();
        }
    }

    /// Returns true when this token or any ancestor has been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.chain().any(|node| node.is_set())
    }

    /// Creates a child token. Parent cancellation propagates down, but child cancellation
    /// does not propagate upward or sideways to sibling tokens.
    pub fn child_token(&self) -> Self {
        Self {
            node: Arc::new(Node {
                cancelled: AtomicBool::new(false),
                parent: Some(self.node.clone()),
                waiters: Mutex::default(),
            }),
        }
    }

    /// Returns a future that resolves once this token or an ancestor is cancelled.
    ///
    /// The future needs no particular async runtime. It resolves to
    /// [`crate::ContextError::Cancelled`].
    pub fn cancelled(&self) -> Done {
        Done::new(self.clone(), None)
    }

    /// Iterates over this node and all its ancestors, nearest first.
    pub(crate) fn chain(&self) -> impl Iterator<Item = &Arc<Node>> {
        std::iter::successors(Some(&self.node), |node| node.parent.as_ref())
    }

    #[cfg(test)]
    pub(crate) fn node(&self) -> &Arc<Node> {
        &self.node
    }
}
