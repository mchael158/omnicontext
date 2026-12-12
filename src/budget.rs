//! Cooperative operation and byte counters.
//!
//! Limits are not operating-system quotas. Only [`crate::Context::charge_operation`]
//! and [`crate::Context::charge_bytes`] move them.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use crate::{ContextError, Result};

/// Resources that can be accounted for cooperatively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// Number of instrumented operations.
    Operations,
    /// Bytes explicitly charged by the application.
    Bytes,
}

/// Upper bounds for cooperative resource accounting.
#[derive(Debug, Clone, Copy, Default)]
pub struct BudgetLimits {
    /// Maximum number of operations. `None` means unlimited.
    pub operations: Option<u64>,
    /// Maximum number of bytes. `None` means unlimited.
    pub bytes: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct Budget {
    limits: BudgetLimits,
    operations: AtomicU64,
    bytes: AtomicU64,
}

impl Budget {
    pub(crate) fn new(limits: BudgetLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            operations: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        })
    }

    pub(crate) fn used(&self, resource: Resource) -> u64 {
        match resource {
            Resource::Operations => self.operations.load(Ordering::Acquire),
            Resource::Bytes => self.bytes.load(Ordering::Acquire),
        }
    }

    pub(crate) fn limit(&self, resource: Resource) -> Option<u64> {
        match resource {
            Resource::Operations => self.limits.operations,
            Resource::Bytes => self.limits.bytes,
        }
    }

    pub(crate) fn reserve(&self, resource: Resource, amount: u64) -> Result<()> {
        if amount == 0 {
            return Err(ContextError::ZeroAmount);
        }
        let counter = match resource {
            Resource::Operations => &self.operations,
            Resource::Bytes => &self.bytes,
        };
        loop {
            let used = counter.load(Ordering::Acquire);
            let next = used
                .checked_add(amount)
                .ok_or(ContextError::BudgetExceeded {
                    resource,
                    requested: amount,
                    remaining: 0,
                })?;
            if let Some(limit) = self.limit(resource) {
                if next > limit {
                    return Err(ContextError::BudgetExceeded {
                        resource,
                        requested: amount,
                        remaining: limit.saturating_sub(used),
                    });
                }
            }
            if counter
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    pub(crate) fn rollback(&self, resource: Resource, amount: u64) {
        let counter = match resource {
            Resource::Operations => &self.operations,
            Resource::Bytes => &self.bytes,
        };
        let _ = counter.fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
            Some(used.saturating_sub(amount))
        });
    }

    pub(crate) fn remaining(&self, resource: Resource) -> Option<u64> {
        self.limit(resource)
            .map(|limit| limit.saturating_sub(self.used(resource)))
    }
}
