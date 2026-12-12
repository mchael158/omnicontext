//! Execution scopes: identifiers, deadlines, budgets, baggage, and events.
//!
//! [`Context`] is cheap to clone. Clones share cancellation, budgets, baggage,
//! and the event sink. [`ContextId`] values come from a process-local counter.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime},
};

use crate::wait::{Done, UntilDone};
use crate::{
    event::SharedSink, Budget, BudgetLimits, CancellationToken, ContextError, ContextEvent,
    EventKind, EventSink, NoopEventSink, Resource, Result,
};

/// Opaque process-local identifier for a context.
///
/// Values are correlation ids, not secrets or authentication credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContextId(u128);

impl ContextId {
    /// Returns the identifier as a 128-bit integer.
    pub fn as_u128(self) -> u128 {
        self.0
    }
}

/// Shared execution scope for one piece of work and its children.
///
/// The value is cloned by reference-counted handles. Cancelling a context does
/// not cancel its parent or its siblings. A child deadline is the earlier of the
/// parent deadline and the child's own timeout. Budgets on a child include every
/// ancestor budget, so a charge can fail because the parent is exhausted even
/// when the child's own limit still has room.
#[derive(Clone)]
pub struct Context {
    id: ContextId,
    parent_id: Option<ContextId>,
    cancellation: CancellationToken,
    deadline: Option<Instant>,
    budgets: Arc<[Arc<Budget>]>,
    baggage: Arc<BTreeMap<String, String>>,
    sink: SharedSink,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("id", &self.id)
            .field("parent_id", &self.parent_id)
            .field("cancelled", &self.is_cancelled())
            .field("expired", &self.is_expired())
            .field("deadline", &self.deadline)
            .finish()
    }
}

/// Builder for a root execution context.
pub struct ContextBuilder {
    timeout: Option<Duration>,
    limits: BudgetLimits,
    baggage: BTreeMap<String, String>,
    sink: SharedSink,
}

impl Default for ContextBuilder {
    fn default() -> Self {
        Self {
            timeout: None,
            limits: BudgetLimits::default(),
            baggage: BTreeMap::new(),
            sink: Arc::new(NoopEventSink),
        }
    }
}

impl ContextBuilder {
    /// Creates a builder with unlimited budgets and no deadline.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum lifetime of this context.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets cooperative operation and byte limits.
    pub fn limits(mut self, limits: BudgetLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Adds a non-secret propagation value. Do not put credentials in baggage.
    pub fn baggage(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.baggage.insert(key.into(), value.into());
        self
    }

    /// Sets an event sink.
    pub fn event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sink = sink;
        self
    }

    /// Builds the root context.
    pub fn build(self) -> Context {
        let id = new_id();
        let deadline = self
            .timeout
            .and_then(|timeout| Instant::now().checked_add(timeout));
        Context {
            id,
            parent_id: None,
            cancellation: CancellationToken::new(),
            deadline,
            budgets: vec![Budget::new(self.limits)].into(),
            baggage: Arc::new(self.baggage),
            sink: self.sink,
        }
    }
}

impl Context {
    /// Creates a root-context builder.
    pub fn builder() -> ContextBuilder {
        ContextBuilder::new()
    }

    /// Returns this context's identifier.
    pub fn id(&self) -> ContextId {
        self.id
    }

    /// Returns the parent identifier, if this is a child context.
    pub fn parent_id(&self) -> Option<ContextId> {
        self.parent_id
    }

    /// Returns the cancellation token shared by this context tree.
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    /// Requests cancellation for this context and its descendants.
    pub fn cancel(&self) {
        self.cancellation.cancel();
        self.emit(EventKind::Cancelled);
    }

    /// Returns true when this context or an ancestor was cancelled.
    ///
    /// A deadline on its own does not cancel the token. Use [`Self::is_expired`]
    /// or [`Self::checkpoint`] to observe deadlines.
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    /// Returns true when this context's deadline has elapsed.
    pub fn is_expired(&self) -> bool {
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    /// Returns the remaining time before the deadline.
    pub fn time_remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    /// Checks cancellation and deadline. Call between units of work and await points.
    ///
    /// This is a poll, not a preemption point: code that never calls it (or
    /// [`Self::charge_operation`], [`Self::charge_bytes`], [`Self::progress`], or awaits
    /// [`Self::until_done`]) keeps running after cancellation or the deadline.
    pub fn checkpoint(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(ContextError::Cancelled);
        }
        if self.is_expired() {
            return Err(ContextError::DeadlineExceeded);
        }
        Ok(())
    }

    /// Charges one instrumented operation against this context and all ancestors.
    ///
    /// Checks [`Self::checkpoint`] first. Budgets are cooperative counters: they only
    /// see work that is explicitly charged and never interrupt code that does not call
    /// this method. A failed charge leaves every ancestor budget unchanged.
    pub fn charge_operation(&self) -> Result<()> {
        self.charge(Resource::Operations, 1)
    }

    /// Charges bytes against this context and all ancestors.
    ///
    /// Same cooperative semantics as [`Self::charge_operation`]. Zero is rejected with
    /// [`ContextError::ZeroAmount`].
    pub fn charge_bytes(&self, amount: u64) -> Result<()> {
        self.charge(Resource::Bytes, amount)
    }

    /// Returns remaining budget for the tightest limit in the context tree.
    pub fn remaining(&self, resource: Resource) -> Option<u64> {
        self.budgets
            .iter()
            .filter_map(|budget| budget.remaining(resource))
            .min()
    }

    fn charge(&self, resource: Resource, amount: u64) -> Result<()> {
        self.checkpoint()?;
        let mut reserved: Vec<&Arc<Budget>> = Vec::with_capacity(self.budgets.len());
        for budget in self.budgets.iter() {
            if let Err(error) = budget.reserve(resource, amount) {
                for previous in reserved {
                    previous.rollback(resource, amount);
                }
                return Err(error);
            }
            reserved.push(budget);
        }
        self.emit(EventKind::ResourceCharged { resource, amount });
        Ok(())
    }

    /// Returns a future that resolves when this context is cancelled or its deadline
    /// passes, yielding the reason.
    ///
    /// Works with any executor and needs no runtime feature. Cancellation of this
    /// context or any ancestor wakes the future immediately; deadlines are served by a
    /// shared background thread.
    pub fn done(&self) -> Done {
        Done::new(self.cancellation.clone(), self.deadline)
    }

    /// Runs `future` until it completes or this context is cancelled or expires.
    ///
    /// On cancellation or deadline the future is dropped at its current await point and
    /// the context error is returned. If both become ready in the same poll, the
    /// context error wins. A future that blocks inside one `poll` call is not
    /// interrupted: this is still cooperative.
    pub fn until_done<F: std::future::Future>(&self, future: F) -> UntilDone<F> {
        UntilDone::new(self.done(), future)
    }

    /// Returns a propagated baggage value.
    pub fn baggage_value(&self, key: &str) -> Option<&str> {
        self.baggage.get(key).map(String::as_str)
    }

    /// Returns an immutable view of propagated baggage.
    pub fn baggage(&self) -> &BTreeMap<String, String> {
        &self.baggage
    }

    /// Creates a child with inherited cancellation, deadline, and budgets, plus a local budget.
    ///
    /// A child may shorten the parent deadline, but it cannot extend it.
    pub fn child(&self, timeout: Option<Duration>, limits: BudgetLimits) -> Result<Self> {
        self.checkpoint()?;
        let local_deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let deadline = match (self.deadline, local_deadline) {
            (Some(parent), Some(local)) => Some(parent.min(local)),
            (Some(parent), None) => Some(parent),
            (None, Some(local)) => Some(local),
            (None, None) => None,
        };
        let id = new_id();
        let mut budgets = self.budgets.to_vec();
        budgets.push(Budget::new(limits));
        let child = Self {
            id,
            parent_id: Some(self.id),
            cancellation: self.cancellation.child_token(),
            deadline,
            budgets: budgets.into(),
            baggage: self.baggage.clone(),
            sink: self.sink.clone(),
        };
        child.emit(EventKind::ChildCreated);
        Ok(child)
    }

    /// Emits a progress event. Progress values are informational and not security assertions.
    pub fn progress(
        &self,
        current: u64,
        total: Option<u64>,
        message: impl Into<String>,
    ) -> Result<()> {
        self.checkpoint()?;
        self.emit(EventKind::Progress {
            current,
            total,
            message: message.into(),
        });
        Ok(())
    }

    fn emit(&self, kind: EventKind) {
        self.sink.emit(ContextEvent {
            context_id: self.id,
            at: SystemTime::now(),
            kind,
        });
    }
}

fn new_id() -> ContextId {
    // Monotonic within the process. Not a security token and not unique across processes.
    static NEXT: AtomicU64 = AtomicU64::new(1);
    ContextId(u128::from(NEXT.fetch_add(1, Ordering::Relaxed)))
}
