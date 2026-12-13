//! End-to-end tests for `examples/mcp_server`: real TCP, real `rmcp` client and server.

#[path = "../examples/mcp_server/server.rs"]
mod server;

use std::{sync::atomic::Ordering, time::Duration};

use omnicontext::{crypto::CryptoError, mcp::ToolLimits, Context};
use rmcp::ErrorData;
use serde_json::{json, Value};

use server::{
    ClientError, DemoClient, RunningServer, ServerSettings, ADMIN_TOOL, CONTEXT_FAILED, ECHO_TOOL,
    FORBIDDEN, SCOPE_ECHO,
};

async fn start(echo_limits: ToolLimits) -> RunningServer {
    server::start(
        ServerSettings {
            echo_limits,
            admin_limits: ToolLimits::default(),
        },
        Context::builder().build(),
    )
    .await
    .expect("server should start")
}

async fn connect(server: &RunningServer, subject: &str, scopes: &[&str]) -> DemoClient {
    let credential = server
        .issue(subject, scopes.iter().copied())
        .expect("issue client certificate");
    DemoClient::connect(server.addr, &credential, &server.tls_certificate)
        .await
        .expect("connect")
}

fn limits() -> ToolLimits {
    ToolLimits {
        timeout: Duration::from_secs(5),
        operations: 32,
        bytes: 1024,
    }
}

fn handler_runs(server: &RunningServer) -> u64 {
    server.stats.handler_runs.load(Ordering::SeqCst)
}

fn expect_mcp(result: Result<Value, ClientError>) -> ErrorData {
    match result {
        Err(ClientError::Mcp(error)) => error,
        other => panic!("expected a JSON-RPC error, got {other:?}"),
    }
}

fn kind(error: &ErrorData) -> &str {
    error
        .data
        .as_ref()
        .and_then(|data| data.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[tokio::test]
async fn authorized_call_returns_a_sealed_result_bound_to_the_transport_identity() {
    let server = start(limits()).await;
    let client = connect(&server, "alice", &[SCOPE_ECHO]).await;

    let sealed = client
        .call_sealed(
            ECHO_TOOL,
            json!({ "text": "secret payload", "work_units": 2, "subject": "admin" }),
        )
        .await
        .expect("call");
    assert!(
        !sealed.contains(&hex("SECRET PAYLOAD")),
        "result must be encrypted"
    );

    let opened = client.open(ECHO_TOOL, &sealed).expect("open");
    assert_eq!(opened["echo"], "SECRET PAYLOAD");
    // Identity comes from the token, not from the JSON "subject" argument.
    assert_eq!(opened["subject"], "alice");
    assert!(matches!(
        client.open(ECHO_TOOL, &sealed),
        Err(ClientError::Crypto(CryptoError::Replay))
    ));
    assert_eq!(handler_runs(&server), 1);
    client.close().await;
    server.shutdown();
}

#[tokio::test]
async fn sealed_result_does_not_open_under_another_subjects_associated_data() {
    let server = start(limits()).await;
    // Claims to be "mallory" locally, but the server binds the result to the certificate subject.
    let client = connect(&server, "alice", &[SCOPE_ECHO])
        .await
        .expect_subject("mallory");
    let result = client.call(ECHO_TOOL, json!({ "text": "x" })).await;
    assert!(matches!(
        result,
        Err(ClientError::Crypto(CryptoError::Authentication))
    ));
    client.close().await;
    server.shutdown();
}

#[tokio::test]
async fn client_certificate_from_another_ca_is_refused() {
    let server = start(limits()).await;
    let other = start(limits()).await;
    let forged = other.issue("alice", [SCOPE_ECHO]).expect("other authority");
    let result = DemoClient::connect(server.addr, &forged, &server.tls_certificate).await;
    assert!(matches!(result, Err(ClientError::Tls(_))));
    assert_eq!(server.stats.rejected_handshakes.load(Ordering::SeqCst), 1);
    assert_eq!(handler_runs(&server), 0);
    server.shutdown();
}

#[tokio::test]
async fn missing_scope_fails_before_the_handler_runs() {
    let server = start(limits()).await;
    let alice = connect(&server, "alice", &[SCOPE_ECHO]).await;
    let error = expect_mcp(alice.call(ADMIN_TOOL, json!({})).await);
    assert_eq!(error.code, FORBIDDEN);

    let bob = connect(&server, "bob", &[]).await;
    let error = expect_mcp(bob.call(ECHO_TOOL, json!({ "text": "hi" })).await);
    assert_eq!(error.code, FORBIDDEN);

    assert_eq!(handler_runs(&server), 0);
    alice.close().await;
    bob.close().await;
    server.shutdown();
}

#[tokio::test]
async fn zero_operation_budget_fails_with_budget_exceeded_before_the_handler() {
    let server = start(ToolLimits {
        operations: 0,
        ..limits()
    })
    .await;
    let client = connect(&server, "alice", &[SCOPE_ECHO]).await;
    let error = expect_mcp(client.call(ECHO_TOOL, json!({ "text": "hi" })).await);
    assert_eq!(error.code, CONTEXT_FAILED);
    assert_eq!(kind(&error), "budget_exceeded");
    assert_eq!(handler_runs(&server), 0);
    client.close().await;
    server.shutdown();
}

#[tokio::test]
async fn exhausted_budgets_fail_with_budget_exceeded() {
    let server = start(ToolLimits {
        operations: 3,
        bytes: 4,
        ..limits()
    })
    .await;
    let client = connect(&server, "alice", &[SCOPE_ECHO]).await;

    // 1 operation for the invocation + 5 work units > 3.
    let error = expect_mcp(
        client
            .call(ECHO_TOOL, json!({ "text": "hi", "work_units": 5 }))
            .await,
    );
    assert_eq!(kind(&error), "budget_exceeded");
    assert_eq!(error.data.as_ref().unwrap()["resource"], "operations");

    // 12 bytes > 4.
    let error = expect_mcp(
        client
            .call(
                ECHO_TOOL,
                json!({ "text": "twelve bytes", "work_units": 1 }),
            )
            .await,
    );
    assert_eq!(kind(&error), "budget_exceeded");
    assert_eq!(error.data.as_ref().unwrap()["resource"], "bytes");
    client.close().await;
    server.shutdown();
}

#[tokio::test]
async fn timeout_fails_with_deadline_exceeded() {
    let server = start(ToolLimits {
        timeout: Duration::from_millis(100),
        ..limits()
    })
    .await;
    let client = connect(&server, "alice", &[SCOPE_ECHO]).await;
    let started = std::time::Instant::now();
    let error = expect_mcp(
        client
            .call(
                ECHO_TOOL,
                json!({ "text": "slow", "work_units": 1, "delay_ms": 10_000 }),
            )
            .await,
    );
    assert_eq!(kind(&error), "deadline_exceeded");
    assert!(started.elapsed() < Duration::from_secs(5));
    client.close().await;
    server.shutdown();
}

#[tokio::test]
async fn cancelling_the_parent_context_cancels_the_invocation() {
    let server = start(limits()).await;
    let client = connect(&server, "alice", &[SCOPE_ECHO]).await;
    let root = server.root.clone();
    let (result, ()) = tokio::join!(
        client.call(
            ECHO_TOOL,
            json!({ "text": "long", "work_units": 100, "delay_ms": 20 }),
        ),
        async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            root.cancel();
        }
    );
    let error = expect_mcp(result);
    assert_eq!(kind(&error), "cancelled");
    assert_eq!(handler_runs(&server), 1);
    client.close().await;
    server.shutdown();
}

#[tokio::test]
async fn handler_error_is_a_tool_result_with_is_error() {
    let server = start(limits()).await;
    let client = connect(&server, "alice", &[SCOPE_ECHO]).await;
    let result = client.call(ECHO_TOOL, json!({ "text": "" })).await;
    assert!(
        matches!(result, Err(ClientError::ToolFailed(ref message)) if message.contains("empty"))
    );
    assert_eq!(handler_runs(&server), 1);

    let error = expect_mcp(client.call(ECHO_TOOL, json!({ "work_units": 1 })).await);
    assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    client.close().await;
    server.shutdown();
}

#[tokio::test]
async fn client_rejects_a_certificate_it_did_not_pin() {
    let server = start(limits()).await;
    let other = server::untrusted_certificate_der().expect("certificate");
    let credential = server.issue("alice", [SCOPE_ECHO]).expect("issue");
    let result = DemoClient::connect(server.addr, &credential, &other).await;
    assert!(matches!(result, Err(ClientError::Tls(_))));
    server.shutdown();
}

fn hex(text: &str) -> String {
    text.bytes().map(|byte| format!("{byte:02x}")).collect()
}
