//! Process-wide deadline timer used by [`crate::Done`].
//!
//! One lazily started `std` thread sleeps until the earliest registered deadline and
//! wakes the matching futures. This keeps deadline waits independent of any async
//! runtime. If the thread cannot be spawned, registration reports it and the waiting
//! future falls back to re-polling instead of hanging.

use std::{
    collections::BTreeMap,
    sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError},
    task::Waker,
    thread,
    time::Instant,
};

/// Identifies one registered deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TimerKey {
    at: Instant,
    id: u64,
}

#[derive(Default)]
struct State {
    next_id: u64,
    entries: BTreeMap<TimerKey, Waker>,
}

struct Timer {
    state: Mutex<State>,
    changed: Condvar,
    running: bool,
}

impl Timer {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn timer() -> &'static Timer {
    static TIMER: OnceLock<Timer> = OnceLock::new();
    TIMER.get_or_init(|| {
        // The spawned thread calls `timer()` again; `get_or_init` makes it wait until
        // this initializer has returned, so it always sees the finished value.
        let running = thread::Builder::new()
            .name("omnicontext-timer".into())
            .spawn(|| run(timer()))
            .is_ok();
        Timer {
            state: Mutex::default(),
            changed: Condvar::new(),
            running,
        }
    })
}

fn run(timer: &'static Timer) {
    let mut state = timer.state();
    loop {
        let now = Instant::now();
        let mut due = Vec::new();
        while let Some(entry) = state.entries.first_entry() {
            if entry.key().at > now {
                break;
            }
            due.push(entry.remove());
        }
        if !due.is_empty() {
            drop(state);
            for waker in due {
                waker.wake();
            }
            state = timer.state();
            continue;
        }
        state = match state.entries.keys().next().map(|key| key.at) {
            Some(at) => {
                let wait = at.saturating_duration_since(now);
                timer
                    .changed
                    .wait_timeout(state, wait)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            }
            None => timer
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner),
        };
    }
}

/// Registers `waker` to be woken at `at`, or refreshes an existing registration.
///
/// Returns `None` when the timer thread is unavailable; the caller must then
/// arrange to be polled again by other means.
pub(crate) fn register(at: Instant, existing: Option<TimerKey>, waker: &Waker) -> Option<TimerKey> {
    let timer = timer();
    if !timer.running {
        return None;
    }
    let mut state = timer.state();
    let key = match existing {
        Some(key) => key,
        None => {
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            TimerKey { at, id }
        }
    };
    let is_new = match state.entries.get(&key) {
        Some(current) if current.will_wake(waker) => false,
        Some(_) => {
            state.entries.insert(key, waker.clone());
            false
        }
        // Either brand new, or it already fired and was removed: (re)insert.
        None => {
            state.entries.insert(key, waker.clone());
            true
        }
    };
    drop(state);
    if is_new {
        timer.changed.notify_one();
    }
    Some(key)
}

/// Removes a registration. Safe to call after the timer already fired.
pub(crate) fn deregister(key: TimerKey) {
    let timer = timer();
    if timer.running {
        timer.state().entries.remove(&key);
    }
}

#[cfg(test)]
pub(crate) fn is_registered(key: TimerKey) -> bool {
    timer().state().entries.contains_key(&key)
}
