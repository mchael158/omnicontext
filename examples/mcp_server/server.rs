//! MCP server and client used by the `mcp_server` example and by `tests/mcp_server.rs`.
//!
//! Wire layout of one TCP connection:
//!
//! 1. Transport edge, before any MCP byte: the client sends one line
//!    `OMNI-AUTH/1 <bearer-token> <ml-kem-768-public-key-hex>`. The server checks the
//!    token against its [`TokenStore`]. On failure it answers `ERR unauthorized` and
//!    closes. On success it encapsulates to the client's ML-KEM-768 key and answers
//!    `OK <ciphertext-hex>`; both sides now hold a 32-byte session key.
//! 2. The rest of the stream is handed to the official `rmcp` SDK (newline-delimited
//!    JSON-RPC). The [`AuthenticatedPrincipal`] is bound to the connection from step 1
//!    and is never read from tool arguments.
//! 3. Each `tools/call` runs `require_scope`, then `omnicontext::mcp::run_tool`, and
//!    returns the result sealed with AES-256-GCM under the session key.
//!
//! This handshake is a demo, not a reviewed protocol: the token travels in clear text
//! over loopback TCP, and ML-KEM by itself does not authenticate the server. In
//! production, run MCP over TLS (with a hybrid X25519MLKEM768 group when post-quantum
//! protection is required) and authenticate the client with mTLS or OAuth.

// This file is compiled into two crates (the example and its integration test);
// each uses a different subset of it.
#![allow(dead_code)]

use std::{
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use omnicontext::{
    crypto::{
        AeadKey, CryptoError, EncryptedEnvelope, MlKem768Provider, PqKeyEncapsulation, ReplayGuard,
    },
    mcp::{self, AuthenticatedPrincipal, ToolContext, ToolError, ToolLimits},
    BudgetLimits, Context, ContextError, Resource,
};
use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorCode,
        Implementation, JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities,
        ServerConfig, Tool,
    },
    service::{RequestContext, RunningService},
    ErrorData, RoleClient, RoleServer, ServerHandler, ServiceError, ServiceExt,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

/// Tool that echoes text back, sealed for the caller. Requires [`SCOPE_ECHO`].
pub const ECHO_TOOL: &str = "sealed_echo";
/// Administrative tool. Requires [`SCOPE_ADMIN`].
pub const ADMIN_TOOL: &str = "rotate_keys";
/// Scope for [`ECHO_TOOL`].
pub const SCOPE_ECHO: &str = "tools.echo";
/// Scope for [`ADMIN_TOOL`].
pub const SCOPE_ADMIN: &str = "tools.admin";

/// JSON-RPC error code: the authenticated principal lacks the tool's scope.
pub const FORBIDDEN: ErrorCode = ErrorCode(-32001);
/// JSON-RPC error code: the invocation context was cancelled, expired, or ran out of budget.
pub const CONTEXT_FAILED: ErrorCode = ErrorCode(-32010);

const HANDSHAKE_PREFIX: &str = "OMNI-AUTH/1";
const HANDSHAKE_LINE_LIMIT: u64 = 8 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Associated data binding a sealed result to its subject and tool.
pub fn result_aad(subject: &str, tool: &str) -> String {
    format!("omnicontext-mcp-demo/v1|{subject}|{tool}")
}

// ---------------------------------------------------------------------------
// Transport-edge authentication
// ---------------------------------------------------------------------------

/// Bearer tokens accepted at the transport edge, each bound to a subject and scopes.
#[derive(Default)]
pub struct TokenStore {
    entries: Vec<(Vec<u8>, String, Vec<String>)>,
}

impl TokenStore {
    /// Registers a token for `subject` with `scopes`.
    pub fn insert<'a>(
        &mut self,
        token: &str,
        subject: &str,
        scopes: impl IntoIterator<Item = &'a str>,
    ) {
        self.entries.push((
            token.as_bytes().to_vec(),
            subject.to_owned(),
            scopes.into_iter().map(str::to_owned).collect(),
        ));
    }

    /// Returns the principal for a presented token. The only place a principal is built.
    fn authenticate(&self, presented: &[u8]) -> Option<AuthenticatedPrincipal> {
        // Compare against every entry without early exit (lengths may still leak).
        let mut found = None;
        for (token, subject, scopes) in &self.entries {
            if constant_time_eq(token, presented) {
                found = Some(AuthenticatedPrincipal::new(subject.clone(), scopes.clone()));
            }
        }
        found
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |acc, (l, r)| acc | (l ^ r))
            == 0
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<String> {
    let mut line = String::new();
    reader
        .take(HANDSHAKE_LINE_LIMIT)
        .read_line(&mut line)
        .await?;
    if !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handshake line missing or too long",
        ));
    }
    Ok(line.trim_end().to_owned())
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// Per-tool limits and the accepted tokens.
pub struct ServerSettings {
    /// Accepted bearer tokens.
    pub tokens: TokenStore,
    /// Limits for each [`ECHO_TOOL`] invocation.
    pub echo_limits: ToolLimits,
    /// Limits for each [`ADMIN_TOOL`] invocation.
    pub admin_limits: ToolLimits,
}

/// Counters observed by tests and the demo.
#[derive(Debug, Default)]
pub struct Stats {
    /// Number of times a tool handler body started.
    pub handler_runs: AtomicU64,
    /// Number of connections refused at the transport edge.
    pub rejected_handshakes: AtomicU64,
}

/// Handle to a server accepting connections on loopback.
pub struct RunningServer {
    /// Bound address.
    pub addr: SocketAddr,
    /// Parent context of every connection and invocation. Cancelling it cancels them all.
    pub root: Context,
    /// Shared counters.
    pub stats: Arc<Stats>,
    accept: JoinHandle<()>,
}

impl RunningServer {
    /// Cancels every in-flight invocation and stops accepting connections.
    pub fn shutdown(self) {
        self.root.cancel();
        self.accept.abort();
    }
}

/// Starts the server on `127.0.0.1` with an ephemeral port.
pub async fn start(settings: ServerSettings, root: Context) -> io::Result<RunningServer> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let stats = Arc::new(Stats::default());
    let settings = Arc::new(settings);
    let accept = {
        let root = root.clone();
        let stats = stats.clone();
        tokio::spawn(async move {
            let mut stopped = root.done();
            loop {
                let stream = tokio::select! {
                    _ = &mut stopped => break,
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => stream,
                        Err(_) => continue,
                    },
                };
                let connection = Connection {
                    settings: settings.clone(),
                    root: root.clone(),
                    stats: stats.clone(),
                };
                tokio::spawn(connection.run(stream));
            }
        })
    };
    Ok(RunningServer {
        addr,
        root,
        stats,
        accept,
    })
}

struct Connection {
    settings: Arc<ServerSettings>,
    root: Context,
    stats: Arc<Stats>,
}

impl Connection {
    async fn run(self, stream: TcpStream) {
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let established =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.handshake(&mut reader, &mut write)).await;
        let (principal, session) = match established {
            Ok(Ok(established)) => established,
            Ok(Err(reason)) => {
                self.stats
                    .rejected_handshakes
                    .fetch_add(1, Ordering::Relaxed);
                let _ = write.write_all(format!("ERR {reason}\n").as_bytes()).await;
                return;
            }
            Err(_) => {
                self.stats
                    .rejected_handshakes
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        // One context per connection: closing the connection or cancelling the server
        // root cancels every invocation running on it.
        let Ok(connection_context) = self.root.child(None, BudgetLimits::default()) else {
            return;
        };
        let handler = OmniServer {
            connection: connection_context.clone(),
            principal,
            session: Arc::new(session),
            settings: self.settings,
            stats: self.stats,
        };
        if let Ok(service) = handler.serve((reader, write)).await {
            let _ = service.waiting().await;
        }
        connection_context.cancel();
    }

    /// Authenticates the peer. Runs before any MCP message is read.
    async fn handshake(
        &self,
        reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
        write: &mut tokio::net::tcp::OwnedWriteHalf,
    ) -> Result<(AuthenticatedPrincipal, AeadKey), &'static str> {
        let line = read_line_limited(reader)
            .await
            .map_err(|_| "malformed handshake")?;
        let mut parts = line.split(' ');
        let (Some(HANDSHAKE_PREFIX), Some(token), Some(public_key), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed handshake");
        };
        let principal = self
            .settings
            .tokens
            .authenticate(token.as_bytes())
            .ok_or("unauthorized")?;
        let public_key = from_hex(public_key).ok_or("malformed handshake")?;
        // Encapsulation only uses the peer's public key; this provider's own key is unused.
        let kem = MlKem768Provider::generate().map_err(|_| "server error")?;
        let (ciphertext, shared) = kem
            .encapsulate(&public_key)
            .map_err(|_| "invalid ML-KEM-768 public key")?;
        let session = AeadKey::try_from_slice(&shared).map_err(|_| "server error")?;
        write
            .write_all(format!("OK {}\n", to_hex(&ciphertext)).as_bytes())
            .await
            .map_err(|_| "io error")?;
        Ok((principal, session))
    }
}

/// `rmcp` handler bound to one authenticated connection.
struct OmniServer {
    connection: Context,
    principal: AuthenticatedPrincipal,
    session: Arc<AeadKey>,
    settings: Arc<ServerSettings>,
    stats: Arc<Stats>,
}

/// Failure inside a tool handler.
#[derive(Debug)]
enum ToolFailure {
    /// The handler's own checkpoint or charge failed.
    Context(ContextError),
    /// Bad input the model can correct; reported as a tool result with `isError`.
    Invalid(String),
    /// Sealing the result failed.
    Crypto(CryptoError),
}

impl From<ContextError> for ToolFailure {
    fn from(error: ContextError) -> Self {
        Self::Context(error)
    }
}

impl std::fmt::Display for ToolFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Context(error) => write!(f, "{error}"),
            Self::Invalid(message) => f.write_str(message),
            Self::Crypto(error) => write!(f, "{error}"),
        }
    }
}

struct EchoArgs {
    text: String,
    work_units: u64,
    delay: Duration,
}

impl EchoArgs {
    /// Parses tool arguments. Unknown fields, including any "subject", are ignored:
    /// identity comes from the connection, never from JSON.
    fn parse(arguments: Option<&JsonObject>) -> Result<Self, ErrorData> {
        let empty = JsonObject::new();
        let arguments = arguments.unwrap_or(&empty);
        let text = arguments
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| ErrorData::invalid_params("`text` (string) is required", None))?
            .to_owned();
        let work_units = arguments
            .get("work_units")
            .map(|value| value.as_u64().ok_or(()))
            .transpose()
            .map_err(|()| ErrorData::invalid_params("`work_units` must be an integer", None))?
            .unwrap_or(1);
        let delay_ms = arguments
            .get("delay_ms")
            .map(|value| value.as_u64().ok_or(()))
            .transpose()
            .map_err(|()| ErrorData::invalid_params("`delay_ms` must be an integer", None))?
            .unwrap_or(0);
        Ok(Self {
            text,
            work_units,
            delay: Duration::from_millis(delay_ms),
        })
    }
}

async fn echo_handler(
    tool: ToolContext,
    args: EchoArgs,
    session: Arc<AeadKey>,
    stats: Arc<Stats>,
) -> Result<Value, ToolFailure> {
    stats.handler_runs.fetch_add(1, Ordering::Relaxed);
    if args.text.is_empty() {
        return Err(ToolFailure::Invalid("`text` must not be empty".into()));
    }
    for unit in 1..=args.work_units {
        tool.checkpoint()?;
        tool.charge_operation()?;
        if !args.delay.is_zero() {
            tokio::time::sleep(args.delay).await;
        }
        tool.progress(unit, Some(args.work_units), "echo work unit")?;
    }
    let length = u64::try_from(args.text.len()).unwrap_or(u64::MAX);
    tool.charge_bytes(length)?;
    tool.checkpoint()?;

    let subject = tool.principal().subject().to_owned();
    let payload = json!({ "subject": subject, "echo": args.text.to_uppercase() }).to_string();
    let aad = result_aad(&subject, ECHO_TOOL);
    let envelope = session
        .seal(payload.as_bytes(), aad.as_bytes())
        .map_err(ToolFailure::Crypto)?;
    Ok(json!({ "envelope": to_hex(&envelope.to_bytes()), "aad": aad }))
}

async fn admin_handler(tool: ToolContext, stats: Arc<Stats>) -> Result<Value, ToolFailure> {
    stats.handler_runs.fetch_add(1, Ordering::Relaxed);
    tool.checkpoint()?;
    Ok(json!({ "rotated": true }))
}

/// Maps an authorization failure to a JSON-RPC error. The handler never ran.
fn forbidden(error: mcp::AuthorizationError) -> ErrorData {
    ErrorData::new(
        FORBIDDEN,
        error.to_string(),
        Some(json!({ "required_scope": error.scope() })),
    )
}

/// Maps a context failure to a JSON-RPC error: the invocation did not complete.
pub fn context_error(error: &ContextError) -> ErrorData {
    let data = match error {
        ContextError::Cancelled => json!({ "kind": "cancelled" }),
        ContextError::DeadlineExceeded => json!({ "kind": "deadline_exceeded" }),
        ContextError::BudgetExceeded {
            resource,
            requested,
            remaining,
        } => json!({
            "kind": "budget_exceeded",
            "resource": match resource {
                Resource::Operations => "operations",
                Resource::Bytes => "bytes",
            },
            "requested": requested,
            "remaining": remaining,
        }),
        ContextError::ZeroAmount => json!({ "kind": "zero_amount" }),
    };
    ErrorData::new(CONTEXT_FAILED, error.to_string(), Some(data))
}

/// Maps a `run_tool` outcome to an MCP response.
///
/// * `ToolError::Context`, and a handler failure caused by its own checkpoint or
///   charge, become a JSON-RPC error with [`CONTEXT_FAILED`]; `run_tool` already lets a
///   post-handler context failure win over the handler result.
/// * `ToolError::Handler` with bad input becomes a tool result with `isError: true`,
///   so the model can see and correct it.
/// * A sealing failure becomes a JSON-RPC internal error.
fn to_response(
    outcome: Result<Value, ToolError<ToolFailure>>,
) -> Result<CallToolResponse, ErrorData> {
    match outcome {
        Ok(value) => Ok(CallToolResult::structured(value).into()),
        Err(ToolError::Context(error)) | Err(ToolError::Handler(ToolFailure::Context(error))) => {
            Err(context_error(&error))
        }
        Err(ToolError::Handler(ToolFailure::Invalid(message))) => {
            Ok(CallToolResult::error(vec![ContentBlock::text(message)]).into())
        }
        Err(ToolError::Handler(ToolFailure::Crypto(error))) => {
            Err(ErrorData::internal_error(error.to_string(), None))
        }
    }
}

fn tool_definitions() -> Vec<Tool> {
    let echo_schema = json!({
        "type": "object",
        "properties": {
            "text": { "type": "string" },
            "work_units": { "type": "integer", "minimum": 0 },
            "delay_ms": { "type": "integer", "minimum": 0 }
        },
        "required": ["text"]
    });
    let empty_schema = json!({ "type": "object", "properties": {} });
    let as_object = |value: Value| match value {
        Value::Object(object) => Arc::new(object),
        _ => Arc::new(JsonObject::new()),
    };
    vec![
        Tool::new(
            ECHO_TOOL,
            "Echoes text in upper case, sealed with the session key",
            as_object(echo_schema),
        ),
        Tool::new(
            ADMIN_TOOL,
            "Administrative demo tool",
            as_object(empty_schema),
        ),
    ]
}

impl ServerHandler for OmniServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            Implementation::new("omnicontext-demo", env!("CARGO_PKG_VERSION")),
        )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tool_definitions()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let (scope, limits) = match request.name.as_ref() {
            ECHO_TOOL => (SCOPE_ECHO, self.settings.echo_limits),
            ADMIN_TOOL => (SCOPE_ADMIN, self.settings.admin_limits),
            other => {
                return Err(ErrorData::invalid_params(
                    format!("unknown tool `{other}`"),
                    None,
                ))
            }
        };
        // Authorization happens before argument parsing and before the handler.
        mcp::require_scope(&self.principal, scope).map_err(forbidden)?;
        let echo_args = match request.name.as_ref() {
            ECHO_TOOL => Some(EchoArgs::parse(request.arguments.as_ref())?),
            _ => None,
        };

        // Per-request parent: cancelled when the client sends notifications/cancelled
        // (rmcp's request token), when the connection closes, or when the server root
        // is cancelled.
        let request_context = self
            .connection
            .child(None, BudgetLimits::default())
            .map_err(|error| context_error(&error))?;
        let watcher = {
            let token = context.ct.clone();
            let request_context = request_context.clone();
            tokio::spawn(async move {
                token.cancelled().await;
                request_context.cancel();
            })
        };

        let principal = self.principal.clone();
        let stats = self.stats.clone();
        let outcome = match echo_args {
            Some(args) => {
                let session = self.session.clone();
                mcp::run_tool(&request_context, principal, limits, |tool| {
                    echo_handler(tool, args, session, stats)
                })
                .await
            }
            None => {
                mcp::run_tool(&request_context, principal, limits, |tool| {
                    admin_handler(tool, stats)
                })
                .await
            }
        };
        watcher.abort();
        to_response(outcome)
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Client-side failures.
#[derive(Debug)]
pub enum ClientError {
    /// Socket error.
    Io(io::Error),
    /// The server refused the bearer token at the transport edge.
    Unauthorized,
    /// The handshake was malformed or refused for another reason.
    Handshake(String),
    /// The server answered with a JSON-RPC error.
    Mcp(ErrorData),
    /// Another rmcp failure (transport closed, initialization, ...).
    Service(String),
    /// The tool ran and reported `isError: true`.
    ToolFailed(String),
    /// The sealed result did not authenticate or was replayed.
    Crypto(CryptoError),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "io: {error}"),
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::Handshake(reason) => write!(f, "handshake failed: {reason}"),
            Self::Mcp(error) => write!(f, "mcp error {}: {}", error.code.0, error.message),
            Self::Service(reason) => write!(f, "service error: {reason}"),
            Self::ToolFailed(reason) => write!(f, "tool failed: {reason}"),
            Self::Crypto(error) => write!(f, "crypto: {error}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Authenticated MCP client holding the session key for sealed results.
pub struct DemoClient {
    service: RunningService<RoleClient, ()>,
    session: AeadKey,
    replay: ReplayGuard,
    subject: String,
}

impl DemoClient {
    /// Connects, authenticates with `token`, and initializes the MCP session.
    ///
    /// `subject` is what the client was told its token maps to; it only selects the
    /// associated data used to open results.
    pub async fn connect(
        addr: SocketAddr,
        token: &str,
        subject: &str,
    ) -> Result<Self, ClientError> {
        let stream = TcpStream::connect(addr).await.map_err(ClientError::Io)?;
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let kem = MlKem768Provider::generate().map_err(ClientError::Crypto)?;
        let hello = format!("{HANDSHAKE_PREFIX} {token} {}\n", to_hex(&kem.public_key()));
        write
            .write_all(hello.as_bytes())
            .await
            .map_err(ClientError::Io)?;
        let reply = read_line_limited(&mut reader)
            .await
            .map_err(|error| ClientError::Handshake(error.to_string()))?;
        let ciphertext = match reply.split_once(' ') {
            Some(("OK", hex)) => {
                from_hex(hex).ok_or_else(|| ClientError::Handshake("bad ciphertext".into()))?
            }
            Some(("ERR", "unauthorized")) => return Err(ClientError::Unauthorized),
            _ => return Err(ClientError::Handshake(reply)),
        };
        let shared = kem.decapsulate(&ciphertext).map_err(ClientError::Crypto)?;
        let session = AeadKey::try_from_slice(&shared).map_err(ClientError::Crypto)?;
        let service = ()
            .serve((reader, write))
            .await
            .map_err(|error| ClientError::Service(error.to_string()))?;
        Ok(Self {
            service,
            session,
            replay: ReplayGuard::new(1024),
            subject: subject.to_owned(),
        })
    }

    /// Lists tool names.
    pub async fn tool_names(&self) -> Result<Vec<String>, ClientError> {
        let tools = self.service.list_all_tools().await.map_err(service_error)?;
        Ok(tools
            .into_iter()
            .map(|tool| tool.name.into_owned())
            .collect())
    }

    /// Calls a tool and returns the hex-encoded sealed envelope without opening it.
    pub async fn call_sealed(&self, tool: &str, arguments: Value) -> Result<String, ClientError> {
        let arguments = match arguments {
            Value::Object(object) => object,
            _ => JsonObject::new(),
        };
        let params = CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments);
        let result = self
            .service
            .call_tool(params)
            .await
            .map_err(service_error)?;
        if result.is_error == Some(true) {
            let message = result
                .content
                .iter()
                .find_map(|block| block.as_text().map(|text| text.text.clone()))
                .unwrap_or_default();
            return Err(ClientError::ToolFailed(message));
        }
        result
            .structured_content
            .as_ref()
            .and_then(|value| value.get("envelope"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| ClientError::Service("result has no sealed envelope".into()))
    }

    /// Opens a sealed envelope once; a second open of the same envelope is a replay.
    pub fn open(&self, tool: &str, envelope_hex: &str) -> Result<Value, ClientError> {
        let bytes =
            from_hex(envelope_hex).ok_or(ClientError::Crypto(CryptoError::InvalidEnvelope))?;
        let envelope = EncryptedEnvelope::from_bytes(&bytes).map_err(ClientError::Crypto)?;
        let aad = result_aad(&self.subject, tool);
        let plaintext = self
            .session
            .open_once(&envelope, aad.as_bytes(), &self.replay)
            .map_err(ClientError::Crypto)?;
        serde_json::from_slice(&plaintext).map_err(|error| ClientError::Service(error.to_string()))
    }

    /// Calls a tool and opens its sealed result.
    pub async fn call(&self, tool: &str, arguments: Value) -> Result<Value, ClientError> {
        let sealed = self.call_sealed(tool, arguments).await?;
        self.open(tool, &sealed)
    }

    /// Closes the MCP session.
    pub async fn close(mut self) {
        let _ = self.service.close().await;
    }
}

fn service_error(error: ServiceError) -> ClientError {
    match error {
        ServiceError::McpError(error) => ClientError::Mcp(error),
        other => ClientError::Service(other.to_string()),
    }
}
