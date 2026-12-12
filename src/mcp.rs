//! Helpers for applying OmniContext policies to MCP tool handlers.
//!
//! This module does not implement the MCP wire protocol and does not authenticate a
//! remote peer. Integrate these helpers inside handlers built with the official
//! `rmcp` SDK (see `examples/mcp_server`). Bind [`AuthenticatedPrincipal`] only after
//! the transport layer verified the peer's credentials, never from tool arguments.
//!
//! Order of checks for one call: the host authenticates the transport, then
//! [`require_scope`], then [`run_tool`]. `run_tool` checks the parent, opens a
//! child context, charges one operation, races the handler against cancellation
//! and the deadline, and checks the child again.

use std::{future::Future, time::Duration};

use crate::{BudgetLimits, Context, ContextError, Result};

/// Identity established by an application authentication layer, never from tool arguments.
#[derive(Debug, Clone)]
pub struct AuthenticatedPrincipal {
    subject: String,
    scopes: Vec<String>,
}

impl AuthenticatedPrincipal {
    /// Creates a principal. The caller is responsible for prior authentication.
    ///
    /// Call this only from the code that verified the transport credentials (a
    /// bearer token, mTLS certificate, OAuth introspection, ...). Never build a
    /// principal from tool JSON arguments or from baggage.
    pub fn new(subject: impl Into<String>, scopes: impl IntoIterator<Item = String>) -> Self {
        Self {
            subject: subject.into(),
            scopes: scopes.into_iter().collect(),
        }
    }

    /// Returns the authenticated subject identifier.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Checks whether this principal has a scope.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|candidate| candidate == scope)
    }
}

/// Per-invocation limits for an MCP tool.
#[derive(Debug, Clone, Copy)]
pub struct ToolLimits {
    /// Maximum duration of this invocation.
    pub timeout: Duration,
    /// Maximum number of explicitly charged operations.
    pub operations: u64,
    /// Maximum number of explicitly charged bytes.
    pub bytes: u64,
}

impl Default for ToolLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            operations: 10_000,
            bytes: 16 * 1024 * 1024,
        }
    }
}

/// Context supplied to one MCP tool invocation.
#[derive(Debug, Clone)]
pub struct ToolContext {
    context: Context,
    principal: AuthenticatedPrincipal,
}

impl ToolContext {
    /// Returns the underlying execution context.
    pub fn execution(&self) -> &Context {
        &self.context
    }

    /// Returns the authenticated principal.
    pub fn principal(&self) -> &AuthenticatedPrincipal {
        &self.principal
    }

    /// Checks cancellation and deadline.
    pub fn checkpoint(&self) -> Result<()> {
        self.context.checkpoint()
    }

    /// Charges one operation.
    pub fn charge_operation(&self) -> Result<()> {
        self.context.charge_operation()
    }

    /// Charges bytes.
    pub fn charge_bytes(&self, bytes: u64) -> Result<()> {
        self.context.charge_bytes(bytes)
    }

    /// Reports progress to the configured event sink.
    pub fn progress(
        &self,
        current: u64,
        total: Option<u64>,
        message: impl Into<String>,
    ) -> Result<()> {
        self.context.progress(current, total, message)
    }
}

/// Creates an invocation context and runs a handler with pre/post cancellation checks.
///
/// Steps: check `parent`; create a child context with `limits.timeout` (never longer
/// than the parent's deadline) and `limits.operations`/`limits.bytes`; charge one
/// operation for the invocation itself (so a zero operation budget fails with
/// [`ContextError::BudgetExceeded`] before the handler runs); run the handler raced
/// against [`Context::until_done`]; check the context again.
///
/// The handler must still cooperate: cancellation and the deadline are observed at
/// its `checkpoint`/`charge_*` calls and at its await points, never inside a
/// blocking section.
///
/// Precedence: a context failure (cancellation, deadline, budget) observed after the
/// handler returns takes precedence over the handler result, including a successful
/// one and including a handler error. A handler error is only reported as
/// [`ToolError::Handler`] when the context is still healthy.
pub async fn run_tool<T, E, F, Fut>(
    parent: &Context,
    principal: AuthenticatedPrincipal,
    limits: ToolLimits,
    handler: F,
) -> std::result::Result<T, ToolError<E>>
where
    E: std::fmt::Display,
    F: FnOnce(ToolContext) -> Fut,
    Fut: Future<Output = std::result::Result<T, E>>,
{
    parent.checkpoint().map_err(ToolError::Context)?;
    let context = parent
        .child(
            Some(limits.timeout),
            BudgetLimits {
                operations: Some(limits.operations),
                bytes: Some(limits.bytes),
            },
        )
        .map_err(ToolError::Context)?;
    context.charge_operation().map_err(ToolError::Context)?;
    let tool_context = ToolContext {
        context: context.clone(),
        principal,
    };
    let result = context
        .until_done(handler(tool_context))
        .await
        .map_err(ToolError::Context)?;
    context.checkpoint().map_err(ToolError::Context)?;
    result.map_err(ToolError::Handler)
}

/// Error returned by an MCP tool invocation.
#[derive(Debug, thiserror::Error)]
pub enum ToolError<E> {
    /// Context cancellation, deadline, or budget failure.
    #[error(transparent)]
    Context(#[from] ContextError),
    /// Application-defined tool handler error.
    #[error("tool handler failed: {0}")]
    Handler(E),
}

/// Authorization failure raised when a principal lacks a required scope.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("principal is missing required scope: {scope}")]
pub struct AuthorizationError {
    scope: String,
}

impl AuthorizationError {
    /// Returns the scope that was required.
    pub fn scope(&self) -> &str {
        &self.scope
    }
}

/// Validates a required authorization scope before invoking a tool.
pub fn require_scope(
    principal: &AuthenticatedPrincipal,
    scope: &str,
) -> std::result::Result<(), AuthorizationError> {
    if principal.has_scope(scope) {
        Ok(())
    } else {
        Err(AuthorizationError {
            scope: scope.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BudgetLimits, Resource};

    #[test]
    fn require_scope_reports_the_missing_scope() {
        let principal = AuthenticatedPrincipal::new("user", ["tools.read".to_owned()]);
        assert!(require_scope(&principal, "tools.read").is_ok());
        let error = require_scope(&principal, "tools.write").expect_err("missing scope");
        assert_eq!(error.scope(), "tools.write");
    }

    #[test]
    fn run_tool_rejects_a_budget_that_cannot_cover_the_invocation() {
        let root = Context::builder().build();
        let principal = AuthenticatedPrincipal::new("user", ["tools.read".to_owned()]);
        let limits = ToolLimits {
            operations: 0,
            ..ToolLimits::default()
        };
        let error = pollster::block_on(run_tool(&root, principal, limits, |_| async {
            Ok::<(), String>(())
        }))
        .expect_err("zero operation budget cannot start");
        assert!(matches!(
            error,
            ToolError::Context(ContextError::BudgetExceeded { .. })
        ));
    }

    fn principal() -> AuthenticatedPrincipal {
        AuthenticatedPrincipal::new("user", ["tools.read".to_owned()])
    }

    #[test]
    fn handler_error_is_reported_when_the_context_is_healthy() {
        let root = Context::builder().build();
        let error = pollster::block_on(run_tool(
            &root,
            principal(),
            ToolLimits::default(),
            |_| async { Err::<(), _>("bad input".to_owned()) },
        ))
        .expect_err("handler fails");
        assert!(matches!(error, ToolError::Handler(ref message) if message == "bad input"));
    }

    #[test]
    fn context_failure_after_the_handler_wins_over_a_handler_error() {
        let root = Context::builder().build();
        let canceller = root.clone();
        let error = pollster::block_on(run_tool(
            &root,
            principal(),
            ToolLimits::default(),
            |_| async move {
                canceller.cancel();
                Err::<(), _>("handler also failed".to_owned())
            },
        ))
        .expect_err("cancelled");
        assert!(matches!(error, ToolError::Context(ContextError::Cancelled)));
    }

    #[test]
    fn exhausted_byte_budget_fails_with_budget_exceeded() {
        let root = Context::builder().build();
        let limits = ToolLimits {
            bytes: 4,
            ..ToolLimits::default()
        };
        let error = pollster::block_on(run_tool(&root, principal(), limits, |tool| async move {
            tool.charge_bytes(3)?;
            tool.charge_bytes(3)?;
            Ok::<(), ContextError>(())
        }))
        .expect_err("over budget");
        assert!(matches!(
            error,
            ToolError::Handler(ContextError::BudgetExceeded {
                resource: Resource::Bytes,
                ..
            })
        ));
    }

    #[test]
    fn timeout_interrupts_a_handler_parked_at_an_await_point() {
        let root = Context::builder().build();
        let limits = ToolLimits {
            timeout: Duration::from_millis(30),
            ..ToolLimits::default()
        };
        let error = pollster::block_on(run_tool(&root, principal(), limits, |_| async {
            std::future::pending::<std::result::Result<(), String>>().await
        }))
        .expect_err("deadline");
        assert!(matches!(
            error,
            ToolError::Context(ContextError::DeadlineExceeded)
        ));
    }

    #[test]
    fn parent_cancellation_stops_the_invocation_at_the_next_checkpoint() {
        let root = Context::builder().build();
        let canceller = root.clone();
        let error = pollster::block_on(run_tool(
            &root,
            principal(),
            ToolLimits::default(),
            |tool| async move {
                tool.checkpoint()?;
                canceller.cancel();
                tool.checkpoint()?;
                Ok::<(), ContextError>(())
            },
        ))
        .expect_err("cancelled");
        // The handler surfaced the checkpoint failure, but the post-handler
        // checkpoint classifies it as a context error.
        assert!(matches!(error, ToolError::Context(ContextError::Cancelled)));
    }

    #[test]
    fn cancelled_parent_does_not_start_the_handler() {
        let root = Context::builder().build();
        root.cancel();
        let mut ran = false;
        let error = pollster::block_on(run_tool(&root, principal(), ToolLimits::default(), |_| {
            ran = true;
            async { Ok::<(), String>(()) }
        }))
        .expect_err("cancelled");
        assert!(matches!(error, ToolError::Context(ContextError::Cancelled)));
        assert!(!ran);
    }

    #[test]
    fn run_tool_charges_the_invocation_and_returns_the_handler_value() {
        let root = Context::builder()
            .limits(BudgetLimits {
                operations: Some(4),
                bytes: Some(1024),
            })
            .build();
        let principal = AuthenticatedPrincipal::new("user", ["tools.read".to_owned()]);
        let value = pollster::block_on(run_tool(
            &root,
            principal,
            ToolLimits::default(),
            |tool| async move {
                tool.charge_bytes(8)?;
                tool.progress(1, Some(1), "done")?;
                Ok::<_, ContextError>(tool.principal().subject().to_owned())
            },
        ))
        .expect("handler should succeed");
        assert_eq!(value, "user");
        assert_eq!(root.remaining(Resource::Operations), Some(3));
        assert_eq!(root.remaining(Resource::Bytes), Some(1016));
    }
}
