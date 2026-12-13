//! MCP server and client used by the `mcp_server` example and by `tests/mcp_server.rs`.
//!
//! Wire layout of one TCP connection:
//!
//! 1. TLS 1.3 with rustls. Both sides offer only the hybrid `X25519MLKEM768` group
//!    and abort otherwise. The client accepts only the server certificate minted for
//!    this process. The server requires a client certificate signed by this process's
//!    CA and previously issued for a subject and scopes.
//! 2. The server writes one confirmation byte. TLS 1.3 finishes on the client before
//!    the server has verified the client certificate, so this byte is how the client
//!    learns that verification succeeded. A rejected certificate surfaces as a TLS
//!    alert or a closed stream on that read.
//! 3. The AES-256-GCM key for tool results is exported from that TLS session
//!    (RFC 5705). It is not a second key exchange.
//! 4. The rest of the stream is handed to the official `rmcp` SDK (newline-delimited
//!    JSON-RPC). The [`AuthenticatedPrincipal`] comes from the client certificate,
//!    never from tool arguments.
//! 5. Each `tools/call` runs `require_scope`, then `omnicontext::mcp::run_tool`, and
//!    returns the result sealed under the exported session key.
//!
//! The TLS stack is rustls with the aws-lc-rs provider, configured through
//! `omnicontext::tls`. This example does not invent a key-exchange combiner.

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

use omnicontext::tls::{
    self,
    rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        CommonState, RootCertStore,
    },
};
use omnicontext::{
    crypto::{AeadKey, CryptoError, EncryptedEnvelope, ReplayGuard},
    mcp::{self, AuthenticatedPrincipal, ToolContext, ToolError, ToolLimits, TransportAuth},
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
use std::collections::HashMap;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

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

const TLS_HOST: &str = "localhost";
const EXPORTER_LABEL: &[u8] = b"omnicontext tool-result v1";
/// Sent only after rustls and the issuance directory have accepted the client certificate.
const CLIENT_AUTH_ACK: u8 = 0x01;

struct IssuedIdentity {
    subject: String,
    scopes: Vec<String>,
}

struct Directory {
    ca_cert: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
    issued: std::sync::Mutex<HashMap<Vec<u8>, IssuedIdentity>>,
}

/// Client certificate and key issued by one server process.
pub struct ClientCredential {
    /// End-entity certificate, DER.
    pub certificate: Vec<u8>,
    /// PKCS#8 private key, DER.
    pub private_key: Vec<u8>,
    /// Subject bound into this certificate at issuance.
    pub subject: String,
}

struct LocalTls {
    acceptor: TlsAcceptor,
    certificate: CertificateDer<'static>,
    directory: Arc<Directory>,
}

fn local_tls() -> io::Result<LocalTls> {
    let ca_key = rcgen::KeyPair::generate().map_err(io_other)?;
    let mut ca_params =
        rcgen::CertificateParams::new(vec!["OmniContext Local CA".into()]).map_err(io_other)?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).map_err(io_other)?;

    let server_key = rcgen::KeyPair::generate().map_err(io_other)?;
    let mut server_params =
        rcgen::CertificateParams::new(vec![TLS_HOST.to_owned()]).map_err(io_other)?;
    server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .map_err(io_other)?;
    let certificate = server_cert.der().clone();

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).map_err(io_other)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der()));
    let config = tls::server_config(vec![certificate.clone()], key, roots).map_err(io_other)?;
    Ok(LocalTls {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        certificate,
        directory: Arc::new(Directory {
            ca_cert,
            ca_key,
            issued: std::sync::Mutex::new(HashMap::new()),
        }),
    })
}

impl Directory {
    fn issue(
        &self,
        subject: &str,
        scopes: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> io::Result<ClientCredential> {
        if subject.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "subject is empty",
            ));
        }
        let scopes: Vec<String> = scopes
            .into_iter()
            .map(|scope| scope.as_ref().to_owned())
            .collect();
        let key = rcgen::KeyPair::generate().map_err(io_other)?;
        let mut params =
            rcgen::CertificateParams::new(vec![subject.to_owned()]).map_err(io_other)?;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(io_other)?;
        let der = cert.der().to_vec();
        self.issued
            .lock()
            .map_err(|_| io::Error::other("client directory lock poisoned"))?
            .insert(
                der.clone(),
                IssuedIdentity {
                    subject: subject.to_owned(),
                    scopes,
                },
            );
        Ok(ClientCredential {
            certificate: der,
            private_key: key.serialize_der(),
            subject: subject.to_owned(),
        })
    }

    fn principal(&self, state: &CommonState) -> Result<AuthenticatedPrincipal, tls::TlsError> {
        let auth = TransportAuth::new(|presented: &[u8]| {
            let issued = self
                .issued
                .lock()
                .map_err(|_| omnicontext::mcp::AuthenticationError::Rejected)?;
            issued
                .get(presented)
                .map(|identity| (identity.subject.clone(), identity.scopes.clone()))
                .ok_or(omnicontext::mcp::AuthenticationError::Rejected)
        });
        tls::authenticate_peer(&auth, state)
    }
}

/// DER of a certificate this process will not present. Used to prove the client pins.
pub fn untrusted_certificate_der() -> io::Result<Vec<u8>> {
    Ok(local_tls()?.certificate.as_ref().to_vec())
}

fn io_other(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

/// Associated data binding a sealed result to its subject and tool.
pub fn result_aad(subject: &str, tool: &str) -> String {
    format!("omnicontext-mcp-demo/v1|{subject}|{tool}")
}

// ---------------------------------------------------------------------------
// Transport-edge authentication
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// Per-tool limits.
pub struct ServerSettings {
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
    /// DER encoding of the certificate this process presents. Clients must pin it.
    pub tls_certificate: Vec<u8>,
    directory: Arc<Directory>,
    accept: JoinHandle<()>,
}

impl RunningServer {
    /// Issues a client certificate for `subject` and `scopes`.
    ///
    /// Only a certificate returned from this server is accepted on its listener.
    pub fn issue(
        &self,
        subject: &str,
        scopes: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> io::Result<ClientCredential> {
        self.directory.issue(subject, scopes)
    }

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
    let tls = local_tls()?;
    let tls_certificate = tls.certificate.as_ref().to_vec();
    let acceptor = tls.acceptor;
    let directory = tls.directory;
    let accept_directory = Arc::clone(&directory);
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
                    tls: acceptor.clone(),
                    directory: Arc::clone(&accept_directory),
                };
                tokio::spawn(connection.run(stream));
            }
        })
    };
    Ok(RunningServer {
        addr,
        root,
        stats,
        tls_certificate,
        directory,
        accept,
    })
}

struct Connection {
    settings: Arc<ServerSettings>,
    root: Context,
    stats: Arc<Stats>,
    tls: TlsAcceptor,
    directory: Arc<Directory>,
}

impl Connection {
    async fn run(self, stream: TcpStream) {
        let mut tls = match self.tls.accept(stream).await {
            Ok(tls) => tls,
            Err(_) => {
                self.stats
                    .rejected_handshakes
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let established = {
            let connection = tls.get_ref().1;
            tls::require_hybrid(connection).and_then(|()| {
                Ok((
                    self.directory.principal(connection)?,
                    tls::export_session_key(connection, EXPORTER_LABEL, Some(b"v1"))?,
                ))
            })
        };
        let Ok((principal, session)) = established else {
            self.stats
                .rejected_handshakes
                .fetch_add(1, Ordering::Relaxed);
            return;
        };
        if tls.write_all(&[CLIENT_AUTH_ACK]).await.is_err() || tls.flush().await.is_err() {
            self.stats
                .rejected_handshakes
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let (read, write) = tokio::io::split(tls);
        let reader = BufReader::new(read);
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
    /// Socket or TLS failure, including a certificate or key-exchange mismatch.
    Tls(String),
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
            Self::Tls(error) => write!(f, "tls: {error}"),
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
    /// Connects with `credential`, checks the pinned server certificate, and initializes MCP.
    ///
    /// The subject used to open sealed results is the subject in `credential`.
    /// [`Self::expect_subject`] replaces that local name and will fail to open
    /// results the server sealed for the certificate subject.
    pub async fn connect(
        addr: SocketAddr,
        credential: &ClientCredential,
        server_certificate: &[u8],
    ) -> Result<Self, ClientError> {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|error| ClientError::Tls(error.to_string()))?;
        let expected = CertificateDer::from(server_certificate.to_vec());
        let client_cert = CertificateDer::from(credential.certificate.clone());
        let client_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(credential.private_key.clone()));
        let config = tls::client_config(expected, vec![client_cert], client_key)
            .map_err(|error| ClientError::Tls(error.to_string()))?;
        let name =
            ServerName::try_from(TLS_HOST).map_err(|error| ClientError::Tls(error.to_string()))?;
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(|error| ClientError::Tls(error.to_string()))?;
        tls::require_hybrid(tls.get_ref().1)
            .map_err(|error| ClientError::Tls(error.to_string()))?;
        let mut ack = [0u8; 1];
        tls.read_exact(&mut ack)
            .await
            .map_err(|error| ClientError::Tls(error.to_string()))?;
        if ack[0] != CLIENT_AUTH_ACK {
            return Err(ClientError::Tls(
                "server did not confirm client authentication".into(),
            ));
        }
        let session = tls::export_session_key(tls.get_ref().1, EXPORTER_LABEL, Some(b"v1"))
            .map_err(|error| ClientError::Tls(error.to_string()))?;
        let (read, write) = tokio::io::split(tls);
        let reader = BufReader::new(read);
        let service = ()
            .serve((reader, write))
            .await
            .map_err(|error| ClientError::Service(error.to_string()))?;
        Ok(Self {
            service,
            session,
            replay: ReplayGuard::new(1024),
            subject: credential.subject.clone(),
        })
    }

    /// Opens later results as `subject` instead of the certificate subject.
    pub fn expect_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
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
