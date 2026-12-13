#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! Cooperative execution scopes for Rust.
//!
//! A [`Context`] is a thread-safe handle for one unit of work. It carries
//! cancellation, a deadline, hierarchical operation and byte budgets, string
//! baggage, and an event sink. Child contexts inherit that state and may only
//! tighten it. This crate does not sandbox a process: cancellation and budgets
//! are observed when the caller checks them.
//!
//! # Scope
//!
//! Build a root with [`Context::builder`], then derive children with
//! [`Context::child`].
//!
//! ```
//! use std::time::Duration;
//! use omnicontext::{BudgetLimits, Context};
//!
//! # fn main() -> omnicontext::Result<()> {
//! let root = Context::builder()
//!     .timeout(Duration::from_secs(30))
//!     .limits(BudgetLimits {
//!         operations: Some(1_000),
//!         bytes: Some(8 * 1024 * 1024),
//!     })
//!     .baggage("request.kind", "demo")
//!     .build();
//!
//! let child = root.child(
//!     Some(Duration::from_secs(5)),
//!     BudgetLimits {
//!         operations: Some(100),
//!         bytes: Some(1024 * 1024),
//!     },
//! )?;
//! child.checkpoint()?;
//! child.charge_operation()?;
//! # Ok(())
//! # }
//! ```
//!
//! # Cancellation and deadlines
//!
//! [`CancellationToken`] propagates from parent to child only. [`Context::cancel`]
//! wakes waiters on that token and its descendants. [`Context::is_cancelled`]
//! reports the token. An elapsed deadline is [`Context::is_expired`] and
//! [`ContextError::DeadlineExceeded`] from [`Context::checkpoint`]. When both are
//! true, checkpoint reports cancellation.
//!
//! [`Context::checkpoint`], [`Context::charge_operation`], [`Context::charge_bytes`],
//! and [`Context::progress`] are the cooperative poll points. Code that never
//! calls them keeps running. [`Context::done`] and [`Context::until_done`] are
//! futures with no runtime dependency: cancellation wakes them directly, and
//! deadlines are served by one process-wide background thread. `until_done`
//! drops the inner future at its next poll once the scope is finished. A future
//! that blocks inside a single `poll` is not interrupted.
//!
//! # Budgets
//!
//! [`BudgetLimits`] counts work the application charges explicitly. A charge is
//! reserved on the context and every ancestor. If any level refuses, every
//! reservation from that attempt is rolled back. `None` means unlimited.
//! [`Context::remaining`] returns the tightest remaining limit, or `None` when
//! every level on that resource is unlimited.
//!
//! # Baggage and events
//!
//! Baggage is an inherited string map for correlation. Do not store secrets,
//! credentials, or authorization decisions in it. [`EventSink::emit`] runs on the
//! caller thread. [`BoundedEventSink`] moves delivery to a worker and drops
//! events when its queue is full instead of blocking.
//!
//! # Envelopes
//!
//! [`crypto::AeadKey`] seals bytes with AES-256-GCM under a 256-bit session key
//! that the caller already established. The nonce comes from the operating-system
//! CSPRNG and must not be reused under that key. [`crypto::AeadKey::open_once`]
//! records a nonce in [`crypto::ReplayGuard`] only after authentication succeeds.
//! The guard is in-memory, bounded, and fails closed when full.
//!
//! The `pq` feature adds `MlKem768Provider` (FIPS 203), `MlDsa65Provider`
//! (FIPS 204), and `SlhDsaSha2_128sProvider` (FIPS 205) as adapters over the
//! RustCrypto `ml-kem`, `ml-dsa`, and `slh-dsa` crates. This crate contains no
//! lattice or hash-tree implementation. `KemAlgorithm::X25519MlKem768` has no
//! provider: hybrid key agreement belongs in a TLS stack. Enabling `pq` raises
//! the supported Rust version to 1.89. The default build supports Rust 1.80.
//! On toolchains older than 1.85, pin `zeroize` to 1.8.1, because current
//! `zeroize` releases require 1.85 and Cargo 1.80 does not select dependencies
//! by minimum supported Rust version.
//!
//! # Tool handlers
//!
//! [`mcp`] applies one scope to a single tool invocation. [`mcp::CredentialStore`]
//! or [`mcp::TransportAuth`] is the only way to obtain a principal; a subject
//! string is not a credential. Call [`mcp::require_scope`], then [`mcp::run_tool`].
//! The module does not implement a wire protocol. A context error observed after
//! the handler returns replaces the handler result.
//!
//! # Transport
//!
//! The `rustls` feature adds the `tls` module. Configurations are TLS 1.3 only
//! and offer a single key-exchange group, `X25519MLKEM768`, from aws-lc-rs.
//! [`tls::server_config`] requires a client certificate that chains to the
//! caller-supplied roots. [`tls::client_config`] accepts one server certificate,
//! compared byte for byte; it does not check that certificate's name, expiry,
//! chain, or revocation. Handshake signatures are still verified.
//! [`tls::require_hybrid`] checks the negotiated group.
//! [`tls::authenticate_peer`] passes the peer end-entity certificate to
//! [`mcp::TransportAuth`]. [`tls::export_session_key`] derives a 32-byte
//! [`crypto::AeadKey`] with the TLS exporter (RFC 5705 / RFC 8446 §7.5) and
//! zeroes the exported buffer. The same label and context yield the same key
//! on both peers. The module does not send an application confirmation: in
//! TLS 1.3 the client finishes before the server has verified the client
//! certificate. It has no async runtime and re-exports the `rustls` crate it
//! was built against.
//!
//! # Status
//!
//! Version 0.1.2 has not had an independent cryptographic review. Do not treat
//! it as the only security boundary of a deployed system. Threat-model notes
//! live in `ARCHITECTURE.md`.

mod budget;
mod cancellation;
mod context;
mod error;
mod event;
mod timer;
mod wait;

pub mod crypto;
pub mod mcp;
#[cfg(feature = "rustls")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
pub mod tls;

pub(crate) use budget::Budget;
pub use budget::{BudgetLimits, Resource};
pub use cancellation::CancellationToken;
pub use context::{Context, ContextBuilder, ContextId};
pub use error::{ContextError, Result};
pub use event::{
    BoundedEventSink, ContextEvent, EventKind, EventSink, EventSinkError, NoopEventSink,
};
pub use wait::{Done, UntilDone};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn child_inherits_cancellation_and_deadline() {
        let root = Context::builder().timeout(Duration::from_secs(5)).build();
        let child = root
            .child(Some(Duration::from_secs(1)), BudgetLimits::default())
            .expect("child should build");
        root.cancel();
        assert_eq!(child.checkpoint(), Err(ContextError::Cancelled));
    }

    #[test]
    fn child_cancellation_does_not_cancel_parent_or_siblings() {
        let root = Context::builder().build();
        let first = root
            .child(None, BudgetLimits::default())
            .expect("child should build");
        let second = root
            .child(None, BudgetLimits::default())
            .expect("child should build");
        first.cancel();
        assert_eq!(first.checkpoint(), Err(ContextError::Cancelled));
        assert!(root.checkpoint().is_ok());
        assert!(second.checkpoint().is_ok());
    }

    #[test]
    fn child_budget_is_bounded_by_parent() {
        let root = Context::builder()
            .limits(BudgetLimits {
                operations: Some(2),
                bytes: Some(100),
            })
            .build();
        let child = root
            .child(
                None,
                BudgetLimits {
                    operations: Some(1),
                    bytes: Some(50),
                },
            )
            .expect("child should build");
        child
            .charge_operation()
            .expect("first operation should fit");
        assert!(matches!(
            child.charge_operation(),
            Err(ContextError::BudgetExceeded {
                resource: Resource::Operations,
                ..
            })
        ));
        assert_eq!(root.remaining(Resource::Operations), Some(1));
    }

    #[test]
    fn failed_child_charge_does_not_consume_parent_budget() {
        let root = Context::builder()
            .limits(BudgetLimits {
                operations: Some(10),
                bytes: Some(100),
            })
            .build();
        let child = root
            .child(
                None,
                BudgetLimits {
                    operations: Some(10),
                    bytes: Some(5),
                },
            )
            .expect("child should build");
        assert!(child.charge_bytes(6).is_err());
        assert_eq!(root.remaining(Resource::Bytes), Some(100));
    }

    #[test]
    fn siblings_share_the_parent_budget_only() {
        let root = Context::builder()
            .limits(BudgetLimits {
                operations: Some(3),
                bytes: None,
            })
            .build();
        let first = root
            .child(
                None,
                BudgetLimits {
                    operations: Some(2),
                    bytes: None,
                },
            )
            .expect("child should build");
        let second = root
            .child(
                None,
                BudgetLimits {
                    operations: Some(2),
                    bytes: None,
                },
            )
            .expect("child should build");
        first.charge_operation().expect("first charge");
        first.charge_operation().expect("second charge");
        assert!(first.charge_operation().is_err());
        second
            .charge_operation()
            .expect("sibling still has parent budget");
        assert!(matches!(
            second.charge_operation(),
            Err(ContextError::BudgetExceeded {
                resource: Resource::Operations,
                ..
            })
        ));
    }

    #[test]
    fn baggage_is_inherited() {
        let root = Context::builder().baggage("trace", "abc").build();
        let child = root
            .child(None, BudgetLimits::default())
            .expect("child should build");
        assert_eq!(child.baggage_value("trace"), Some("abc"));
    }

    #[test]
    fn zero_timeout_expires_without_cancelling() {
        let root = Context::builder().timeout(Duration::ZERO).build();
        assert!(!root.is_cancelled());
        assert!(root.is_expired());
        assert_eq!(root.checkpoint(), Err(ContextError::DeadlineExceeded));
    }

    #[test]
    fn child_cannot_extend_parent_deadline() {
        let root = Context::builder()
            .timeout(Duration::from_millis(50))
            .build();
        let child = root
            .child(Some(Duration::from_secs(3600)), BudgetLimits::default())
            .expect("child should build");
        let remaining = child.time_remaining().expect("child inherits a deadline");
        assert!(remaining < Duration::from_secs(10));
    }

    #[test]
    fn zero_charge_is_rejected() {
        let root = Context::builder().build();
        assert_eq!(root.charge_bytes(0), Err(ContextError::ZeroAmount));
        assert_eq!(root.remaining(Resource::Bytes), None);
    }

    #[test]
    fn context_ids_are_unique() {
        let first = Context::builder().build();
        let second = Context::builder().build();
        assert_ne!(first.id(), second.id());
    }
}
