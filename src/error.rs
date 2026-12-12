//! Failures returned by scope checks and budget charges.

use crate::Resource;

/// Result type used by execution-context operations.
pub type Result<T> = std::result::Result<T, ContextError>;

/// Errors produced by context lifecycle and budget checks.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ContextError {
    /// The operation or one of its ancestors was cancelled.
    #[error("operation cancelled")]
    Cancelled,
    /// The context deadline has elapsed.
    #[error("operation deadline exceeded")]
    DeadlineExceeded,
    /// A resource budget could not accommodate the requested amount.
    #[error("{resource:?} budget exceeded: requested {requested}, remaining {remaining}")]
    BudgetExceeded {
        /// Resource whose limit was reached.
        resource: Resource,
        /// Amount requested by the operation.
        requested: u64,
        /// Amount remaining before the failed request.
        remaining: u64,
    },
    /// A requested amount was zero where a positive amount was required.
    #[error("amount must be greater than zero")]
    ZeroAmount,
}
