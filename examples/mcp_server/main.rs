//! End-to-end MCP demo: an `rmcp` server that authenticates the peer at the transport
//! edge, authorizes each tool by scope, runs it inside an OmniContext invocation
//! context, and returns the result sealed with AES-256-GCM.
//!
//! Run with `cargo run --example mcp_server`. The binary starts the server on an
//! ephemeral loopback port, drives it with an `rmcp` client, prints what happened, and
//! exits. See `server.rs` for the wire layout and its limits.

mod server;

use std::time::Duration;

use omnicontext::{mcp::ToolLimits, Context};
use serde_json::json;

use server::{ClientError, DemoClient, ServerSettings, ADMIN_TOOL, ECHO_TOOL, SCOPE_ECHO};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = Context::builder()
        .baggage("service", "omnicontext-mcp-demo")
        .build();

    let settings = ServerSettings {
        echo_limits: ToolLimits {
            timeout: Duration::from_secs(2),
            operations: 16,
            bytes: 4096,
        },
        admin_limits: ToolLimits::default(),
    };
    let server = server::start(settings, root).await?;
    println!("server: listening on {}", server.addr);

    let alice = server.issue("alice", [SCOPE_ECHO])?;
    let client = DemoClient::connect(server.addr, &alice, &server.tls_certificate).await?;
    println!(
        "client: authenticated as alice; tools = {:?}",
        client.tool_names().await?
    );

    // The "subject" argument is ignored: identity comes from the transport edge.
    let sealed = client
        .call_sealed(
            ECHO_TOOL,
            json!({ "text": "hello from omnicontext", "work_units": 3, "subject": "mallory" }),
        )
        .await?;
    println!(
        "client: sealed result ({} hex chars): {}...",
        sealed.len(),
        &sealed[..32]
    );
    let opened = client.open(ECHO_TOOL, &sealed)?;
    println!("client: opened result = {opened}");
    match client.open(ECHO_TOOL, &sealed) {
        Err(ClientError::Crypto(error)) => println!("client: second open refused ({error})"),
        other => return Err(format!("replay was not rejected: {other:?}").into()),
    }

    match client.call(ADMIN_TOOL, json!({})).await {
        Err(ClientError::Mcp(error)) => println!(
            "client: {ADMIN_TOOL} refused before the handler: code {} ({})",
            error.code.0, error.message
        ),
        other => return Err(format!("missing scope was not enforced: {other:?}").into()),
    }

    let intruder = server::start(
        ServerSettings {
            echo_limits: ToolLimits::default(),
            admin_limits: ToolLimits::default(),
        },
        Context::builder().build(),
    )
    .await?;
    let forged = intruder.issue("alice", [SCOPE_ECHO])?;
    match DemoClient::connect(server.addr, &forged, &server.tls_certificate).await {
        Err(ClientError::Tls(_)) => {
            println!("client: certificate from another CA refused during TLS")
        }
        Err(other) => return Err(other.into()),
        Ok(_) => return Err("foreign client certificate was accepted".into()),
    }
    intruder.shutdown();

    client.close().await;
    let stats = server.stats.clone();
    server.shutdown();
    println!(
        "server: handler runs = {}, rejected handshakes = {}",
        stats
            .handler_runs
            .load(std::sync::atomic::Ordering::Relaxed),
        stats
            .rejected_handshakes
            .load(std::sync::atomic::Ordering::Relaxed)
    );
    Ok(())
}
