//! Tour of the whole crate in one synchronous binary (no async runtime needed):
//! parent/child contexts, charges, progress events, waiting on cancellation,
//! ML-KEM-768 + AES-256-GCM sealing with replay protection, ML-DSA-65 and
//! SLH-DSA-SHA2-128s signatures,
//! and one tool invocation through `mcp::run_tool`.
//!
//! The networked MCP server (rmcp, transport authentication, sealed results) is a
//! separate binary: `cargo run --example mcp_server`.

use std::sync::Arc;
use std::time::Duration;

use omnicontext::crypto::{
    kem_provider, signature_provider, AeadKey, KemAlgorithm, ReplayGuard, SignatureAlgorithm,
};
use omnicontext::mcp::{self, CredentialStore, ToolLimits};
use omnicontext::{
    BoundedEventSink, BudgetLimits, Context, ContextError, ContextEvent, EventKind, EventSink,
    Resource,
};

struct PrintSink;

impl EventSink for PrintSink {
    fn emit(&self, event: ContextEvent) {
        if let EventKind::Progress {
            current,
            total,
            message,
        } = event.kind
        {
            println!(
                "  event: {:?} progress {current}/{total:?} {message}",
                event.context_id
            );
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Contexts: the child shortens the deadline and adds a tighter local budget.
    let events = BoundedEventSink::spawn(Arc::new(PrintSink), 64)?;
    let root = Context::builder()
        .timeout(Duration::from_secs(10))
        .limits(BudgetLimits {
            operations: Some(100),
            bytes: Some(1024 * 1024),
        })
        .baggage("request.kind", "demo") // non-secret metadata only
        .event_sink(Arc::new(events.clone()))
        .build();
    let worker = root.child(
        Some(Duration::from_secs(2)),
        BudgetLimits {
            operations: Some(10),
            bytes: Some(4096),
        },
    )?;
    worker.checkpoint()?;
    worker.charge_operation()?;
    worker.charge_bytes(128)?;
    worker.progress(1, Some(1), "processed sample payload")?;
    println!(
        "worker {:?}: remaining ops={:?} bytes={:?}; root remaining ops={:?}",
        worker.id(),
        worker.remaining(Resource::Operations),
        worker.remaining(Resource::Bytes),
        root.remaining(Resource::Operations),
    );

    // 2. Waiting on cancellation without a runtime: cancel a sibling from a thread.
    let sibling = root.child(None, BudgetLimits::default())?;
    let canceller = sibling.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        canceller.cancel();
    });
    let outcome = pollster::block_on(sibling.until_done(std::future::pending::<()>()));
    println!(
        "sibling until_done -> {outcome:?}; root still healthy: {:?}",
        root.checkpoint()
    );

    // 3. Key establishment with ML-KEM-768, then the session key seals a payload.
    //    FIPS 203 allows the 32-byte shared secret to be used as a symmetric key.
    //    This shows the building blocks only; it is not an authenticated handshake.
    let receiver = kem_provider(KemAlgorithm::MlKem768)?;
    let sender = kem_provider(KemAlgorithm::MlKem768)?;
    let (kem_ciphertext, sender_secret) = sender.encapsulate(&receiver.public_key())?;
    let receiver_secret = receiver.decapsulate(&kem_ciphertext)?;
    let sealing_key = AeadKey::try_from_slice(&sender_secret)?;
    let opening_key = AeadKey::try_from_slice(&receiver_secret)?;

    let envelope = sealing_key.seal(b"sensitive tool result", b"request-123")?;
    let guard = ReplayGuard::new(1024);
    let plaintext = opening_key.open_once(&envelope, b"request-123", &guard)?;
    assert_eq!(plaintext, b"sensitive tool result");
    let replay = opening_key.open_once(&envelope, b"request-123", &guard);
    println!(
        "sealed {} bytes with an ML-KEM-768 session key; replay -> {:?}",
        envelope.to_bytes().len(),
        replay.err()
    );
    println!(
        "hybrid X25519MLKEM768 provider: {:?}",
        kem_provider(KemAlgorithm::X25519MlKem768).err()
    );

    // 4. Post-quantum signatures over a tool manifest: lattice-based ML-DSA-65 and
    //    hash-based SLH-DSA-SHA2-128s (smaller, slower to sign).
    let manifest = b"tool=sealed_echo scope=tools.echo";
    for algorithm in [
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::SlhDsaSha2_128s,
    ] {
        let signer = signature_provider(algorithm)?;
        let signature = signer.sign(manifest)?;
        signer.verify(&signer.public_key(), manifest, &signature)?;
        println!(
            "{algorithm:?} signature: {} bytes, verified",
            signature.len()
        );
    }

    // 5. One tool invocation. The principal comes from a credential check.
    let mut credentials = CredentialStore::new();
    credentials.insert("demo-alice-token", "alice", ["tools.echo"])?;
    let principal = credentials.authenticate(b"demo-alice-token")?;
    mcp::require_scope(&principal, "tools.echo")?;
    let limits = ToolLimits {
        timeout: Duration::from_secs(1),
        operations: 4,
        bytes: 256,
    };
    let reply = pollster::block_on(mcp::run_tool(
        &worker,
        principal.clone(),
        limits,
        |tool| async move {
            tool.charge_bytes(5)?;
            tool.progress(1, Some(1), "tool finished")?;
            Ok::<_, ContextError>(format!("hello {}", tool.principal().subject()))
        },
    ))?;
    println!("tool reply: {reply}");
    println!(
        "missing scope -> {}",
        mcp::require_scope(&principal, "tools.admin").expect_err("scope is absent")
    );

    // Give the event worker a moment to print, then report drops (should be zero).
    std::thread::sleep(Duration::from_millis(50));
    println!("events dropped by the bounded sink: {}", events.dropped());
    println!("next: cargo run --example mcp_server");
    Ok(())
}
