//! Helpers for applying OmniContext policies to MCP tool handlers.
//!
//! This module does not implement the MCP wire protocol. A principal exists only
//! after [`CredentialStore::authenticate`] or [`TransportAuth::authenticate`]
//! accepts a credential. There is no constructor that takes a subject string, so
//! tool JSON cannot be turned into an identity inside this crate.
//!
//! Order of checks for one call: the host authenticates the transport, then
//! [`require_scope`], then [`run_tool`]. `run_tool` checks the parent, opens a
//! child context, charges one operation, races the handler against cancellation
//! and the deadline, and checks the child again.

use std::{future::Future, time::Duration};

use subtle::ConstantTimeEq;

use crate::{BudgetLimits, Context, ContextError, Result};

/// Identity produced by a successful credential check.
///
/// Construct it with [`CredentialStore`] or [`TransportAuth`]. Handlers receive
/// it from [`ToolContext`] and cannot mint another one.
#[derive(Debug, Clone)]
pub struct AuthenticatedPrincipal {
    subject: String,
    scopes: Vec<String>,
}

impl AuthenticatedPrincipal {
    fn from_verified(
        subject: String,
        scopes: Vec<String>,
    ) -> std::result::Result<Self, AuthenticationError> {
        if subject.is_empty() {
            return Err(AuthenticationError::EmptySubject);
        }
        Ok(Self { subject, scopes })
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

/// Why a credential did not become a principal.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthenticationError {
    /// The presented credential was empty, so the verifier was not called.
    #[error("credential is empty")]
    EmptyCredential,
    /// A verifier returned a principal with an empty subject.
    #[error("authenticated subject is empty")]
    EmptySubject,
    /// No stored credential matched.
    #[error("credential was rejected")]
    Rejected,
}

/// Bearer tokens checked before a principal is issued.
///
/// Tokens are compared across the whole store without returning on the first
/// match. The subject stored next to a token is not itself a credential:
/// presenting the subject string does not authenticate.
#[derive(Debug, Default)]
pub struct CredentialStore {
    records: Vec<CredentialRecord>,
}

#[derive(Debug)]
struct CredentialRecord {
    token: Vec<u8>,
    subject: String,
    scopes: Vec<String>,
}

impl CredentialStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `token` for `subject` and `scopes`.
    ///
    /// Rejects an empty token or an empty subject.
    pub fn insert(
        &mut self,
        token: impl AsRef<[u8]>,
        subject: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> std::result::Result<(), AuthenticationError> {
        let token = token.as_ref();
        if token.is_empty() {
            return Err(AuthenticationError::EmptyCredential);
        }
        let subject = subject.into();
        if subject.is_empty() {
            return Err(AuthenticationError::EmptySubject);
        }
        self.records.push(CredentialRecord {
            token: token.to_vec(),
            subject,
            scopes: scopes.into_iter().map(Into::into).collect(),
        });
        Ok(())
    }

    /// Issues a principal when `presented` matches a registered token.
    pub fn authenticate(
        &self,
        presented: &[u8],
    ) -> std::result::Result<AuthenticatedPrincipal, AuthenticationError> {
        if presented.is_empty() {
            return Err(AuthenticationError::EmptyCredential);
        }
        let mut matched = None;
        for (index, record) in self.records.iter().enumerate() {
            if tokens_equal(&record.token, presented) && matched.is_none() {
                matched = Some(index);
            }
        }
        let record = matched
            .map(|index| &self.records[index])
            .ok_or(AuthenticationError::Rejected)?;
        AuthenticatedPrincipal::from_verified(record.subject.clone(), record.scopes.clone())
    }
}

/// Host verifier for a credential that is not a shared bearer token.
///
/// The closure must check `credential` (a certificate binding, an introspection
/// result, a pre-verified peer id). It returns the subject and scopes to issue.
/// An empty credential never reaches the closure. Returning a subject without
/// looking at `credential` accepts every non-empty input.
pub struct TransportAuth<F> {
    verify: F,
}

impl<F> TransportAuth<F>
where
    F: Fn(&[u8]) -> std::result::Result<(String, Vec<String>), AuthenticationError>,
{
    /// Wraps the host verifier.
    pub fn new(verify: F) -> Self {
        Self { verify }
    }

    /// Issues a principal when the host verifier accepts `credential`.
    pub fn authenticate(
        &self,
        credential: &[u8],
    ) -> std::result::Result<AuthenticatedPrincipal, AuthenticationError> {
        if credential.is_empty() {
            return Err(AuthenticationError::EmptyCredential);
        }
        let (subject, scopes) = (self.verify)(credential)?;
        AuthenticatedPrincipal::from_verified(subject, scopes)
    }
}

fn tokens_equal(stored: &[u8], presented: &[u8]) -> bool {
    if stored.len() != presented.len() {
        let mut acc = 0u8;
        for byte in stored {
            acc |= byte;
        }
        let _ = acc;
        return false;
    }
    stored.ct_eq(presented).into()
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
        let principal = issued("user", &["tools.read"]);
        assert!(require_scope(&principal, "tools.read").is_ok());
        let error = require_scope(&principal, "tools.write").expect_err("missing scope");
        assert_eq!(error.scope(), "tools.write");
    }

    #[test]
    fn run_tool_rejects_a_budget_that_cannot_cover_the_invocation() {
        let root = Context::builder().build();
        let principal = issued("user", &["tools.read"]);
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
        issued("user", &["tools.read"])
    }

    fn issued(subject: &str, scopes: &[&str]) -> AuthenticatedPrincipal {
        let mut store = CredentialStore::new();
        store
            .insert(b"test-credential", subject, scopes.iter().copied())
            .expect("credential");
        store
            .authenticate(b"test-credential")
            .expect("authenticate")
    }

    #[test]
    fn subject_string_is_not_a_credential() {
        let mut store = CredentialStore::new();
        store
            .insert(b"secret-token", "alice", ["tools.read"])
            .expect("insert");
        assert!(matches!(
            store.authenticate(b"alice"),
            Err(AuthenticationError::Rejected)
        ));
        assert!(matches!(
            store.authenticate(b""),
            Err(AuthenticationError::EmptyCredential)
        ));
        assert_eq!(
            store
                .authenticate(b"secret-token")
                .expect("token")
                .subject(),
            "alice"
        );
        assert!(store
            .insert("", "alice", std::iter::empty::<&str>())
            .is_err());
        assert!(store
            .insert("token", "", std::iter::empty::<&str>())
            .is_err());
    }

    #[test]
    fn transport_auth_does_not_call_the_verifier_for_an_empty_credential() {
        let auth = TransportAuth::new(|_| {
            panic!("verifier must not see an empty credential");
        });
        assert!(matches!(
            auth.authenticate(b""),
            Err(AuthenticationError::EmptyCredential)
        ));
        let auth = TransportAuth::new(|credential| {
            assert_eq!(credential, b"peer-cert");
            Ok(("alice".to_owned(), vec!["tools.read".to_owned()]))
        });
        assert_eq!(
            auth.authenticate(b"peer-cert").expect("peer").subject(),
            "alice"
        );
        let auth = TransportAuth::new(|_| Ok((String::new(), Vec::new())));
        assert!(matches!(
            auth.authenticate(b"peer-cert"),
            Err(AuthenticationError::EmptySubject)
        ));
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
        let principal = issued("user", &["tools.read"]);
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
