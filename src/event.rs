//! Events emitted when a scope is created, cancelled, charged, or reports progress.
//!
//! [`EventSink::emit`] runs on the caller thread. [`BoundedEventSink`] moves
//! delivery onto a worker and drops events when the queue is full.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    mpsc::{self, SyncSender, TrySendError},
    Arc,
};
use std::time::SystemTime;

use crate::{ContextId, Resource};

/// Lifecycle and accounting events emitted by a context.
#[derive(Debug, Clone)]
pub struct ContextEvent {
    /// Context that emitted the event.
    pub context_id: ContextId,
    /// Event timestamp.
    pub at: SystemTime,
    /// Event kind.
    pub kind: EventKind,
}

/// Supported event categories.
#[derive(Debug, Clone)]
pub enum EventKind {
    /// A child context was created.
    ChildCreated,
    /// Cancellation was requested.
    Cancelled,
    /// A resource was charged.
    ResourceCharged {
        /// Resource that was charged.
        resource: Resource,
        /// Amount charged.
        amount: u64,
    },
    /// Progress update.
    Progress {
        /// Completed work units.
        current: u64,
        /// Total work units, if known.
        total: Option<u64>,
        /// Human-readable progress description.
        message: String,
    },
}

/// Receives context events.
///
/// `emit` runs synchronously on the thread that charges, cancels, or reports
/// progress, so implementations must be fast and must not block. Wrap a slow
/// sink in [`BoundedEventSink`] to move delivery to a worker thread.
pub trait EventSink: Send + Sync + 'static {
    /// Publishes an event.
    fn emit(&self, event: ContextEvent);
}

/// Event sink that discards all events.
#[derive(Debug, Default)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn emit(&self, _: ContextEvent) {}
}

/// Error returned by [`BoundedEventSink::try_emit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EventSinkError {
    /// The queue is full; the event was not delivered.
    #[error("event queue is full; event dropped")]
    Full,
    /// The worker thread stopped (for example, the inner sink panicked).
    #[error("event worker stopped; event dropped")]
    Disconnected,
}

/// Event sink that forwards events to an inner sink through a bounded queue.
///
/// A dedicated worker thread calls the inner sink, so a slow sink no longer slows
/// the caller. When the queue is full the event is dropped, never waited on:
/// [`EventSink::emit`] counts it in [`Self::dropped`], and [`Self::try_emit`]
/// returns the failure explicitly. Neither path blocks.
///
/// The worker drains the queue and exits once every clone of the sink handle
/// (including those held by contexts) has been dropped.
#[derive(Debug, Clone)]
pub struct BoundedEventSink {
    sender: SyncSender<ContextEvent>,
    dropped: Arc<AtomicU64>,
}

impl BoundedEventSink {
    /// Spawns the worker thread. `capacity` is raised to at least one.
    ///
    /// Returns an error if the operating system cannot spawn the thread.
    pub fn spawn(inner: Arc<dyn EventSink>, capacity: usize) -> std::io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel::<ContextEvent>(capacity.max(1));
        std::thread::Builder::new()
            .name("omnicontext-events".into())
            .spawn(move || {
                for event in receiver {
                    inner.emit(event);
                }
            })?;
        Ok(Self {
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Queues an event without blocking, reporting a full queue or a dead worker.
    ///
    /// A failed call also increments [`Self::dropped`].
    pub fn try_emit(&self, event: ContextEvent) -> Result<(), EventSinkError> {
        self.sender.try_send(event).map_err(|error| {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            match error {
                TrySendError::Full(_) => EventSinkError::Full,
                TrySendError::Disconnected(_) => EventSinkError::Disconnected,
            }
        })
    }

    /// Number of events dropped so far because the queue was full or the worker stopped.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl EventSink for BoundedEventSink {
    fn emit(&self, event: ContextEvent) {
        let _ = self.try_emit(event);
    }
}

pub(crate) type SharedSink = Arc<dyn EventSink>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BudgetLimits, Context};
    use std::sync::{Barrier, Mutex};
    use std::time::{Duration, Instant};

    struct SlowSink {
        gate: Arc<Barrier>,
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl EventSink for SlowSink {
        fn emit(&self, event: ContextEvent) {
            if let EventKind::Progress { message, .. } = event.kind {
                if message == "block" {
                    self.gate.wait();
                }
                self.seen.lock().expect("lock").push(message);
            }
        }
    }

    #[test]
    fn bounded_sink_drops_instead_of_blocking_on_a_slow_sink() {
        let gate = Arc::new(Barrier::new(2));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = BoundedEventSink::spawn(
            Arc::new(SlowSink {
                gate: gate.clone(),
                seen: seen.clone(),
            }),
            1,
        )
        .expect("worker should spawn");
        let root = Context::builder()
            .event_sink(Arc::new(sink.clone()))
            .build();

        let started = Instant::now();
        root.progress(0, None, "block").expect("progress");
        // Give the worker time to pick up the blocking event, then overfill the queue.
        std::thread::sleep(Duration::from_millis(20));
        for index in 0..10 {
            root.progress(index, None, "burst").expect("progress");
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "emit must not block"
        );
        assert!(sink.dropped() >= 9, "dropped {}", sink.dropped());
        let event = ContextEvent {
            context_id: root.id(),
            at: SystemTime::now(),
            kind: EventKind::Cancelled,
        };
        assert_eq!(sink.try_emit(event), Err(EventSinkError::Full));
        gate.wait();
    }

    #[test]
    fn bounded_sink_delivers_events_in_order() {
        let gate = Arc::new(Barrier::new(1));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = BoundedEventSink::spawn(
            Arc::new(SlowSink {
                gate,
                seen: seen.clone(),
            }),
            16,
        )
        .expect("worker should spawn");
        let root = Context::builder()
            .event_sink(Arc::new(sink.clone()))
            .build();
        let child = root
            .child(None, BudgetLimits::default())
            .expect("child should build");
        child.progress(1, Some(2), "first").expect("progress");
        child.progress(2, Some(2), "second").expect("progress");
        let deadline = Instant::now() + Duration::from_secs(2);
        while seen.lock().expect("lock").len() < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*seen.lock().expect("lock"), vec!["first", "second"]);
        assert_eq!(sink.dropped(), 0);
    }
}
