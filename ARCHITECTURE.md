# Architecture and security notes

> Prototype, not audited. Nothing here has received external cryptographic review.

## Layout

One crate, four surfaces, plus examples:

1. **Root module** (`context`, `cancellation`, `budget`, `event`, `wait`, `timer`): cooperative execution state only. It is not an OS sandbox.
   - `CancellationToken` is a tree of nodes. Each node keeps an atomic flag and the wakers of futures waiting on it. `cancel()` sets the flag, then drains and wakes those wakers. A waiting future registers on every node from its own up to the root, so cancelling any ancestor wakes it, and it re-checks after registering so a concurrent cancel is never lost.
   - `Done` (from `Context::done` / `CancellationToken::cancelled`) resolves on cancellation or on the deadline. Deadlines use one process-wide `std` thread (`timer.rs`) that sleeps until the earliest registered instant. Dropping a `Done` removes all its registrations. If that thread cannot be spawned, `Done` keeps asking to be re-polled instead of hanging.
   - `UntilDone` polls `Done` first, then the inner future, so a context failure wins a tie.
   - Budgets: a context holds its own `Budget` plus all ancestors' budgets. A charge reserves at every level with CAS and rolls back on the first refusal.
   - Events: `EventSink::emit` is synchronous. `BoundedEventSink` puts a `sync_channel` and a worker thread in front of a slow sink. It never blocks the caller: a full queue drops the event and counts it.
2. **`crypto`**: `AeadKey` seals payloads with AES-256-GCM under an already-established session key. It does not negotiate keys. `open_once` authenticates, then records the nonce in `ReplayGuard`. With the `pq` feature, `MlKem768Provider` / `MlDsa65Provider` / `SlhDsaSha2_128sProvider` adapt RustCrypto `ml-kem` / `ml-dsa` / `slh-dsa` to the `PqKeyEncapsulation` / `PqSignature` traits.
3. **`mcp`**: `CredentialStore` and `TransportAuth` are the only issuers of `AuthenticatedPrincipal`. `run_tool` turns one invocation into a child context (timeout, operations, bytes), charges the invocation, races the handler against the context, and re-checks afterwards. `require_scope` checks authorization on a principal that already exists.
4. **`tls`** (feature `rustls`): the transport edge, and no handshake of its own. `hybrid_provider` is aws-lc-rs with `X25519MLKEM768` as its only key-exchange group; cipher suites and signature algorithms stay the provider defaults. `server_config` and `client_config` are TLS 1.3 only. The server uses `WebPkiClientVerifier` against the roots the caller passes. The client uses `PinnedServerCertVerifier`: the end-entity must match the pinned DER byte for byte, and name, expiry, chain, and revocation are not checked. Handshake signatures are verified. After the handshake, `require_hybrid` reads the negotiated group, `peer_certificate` returns the end-entity DER, `authenticate_peer` gives that DER to a `TransportAuth`, and `export_session_key` fills 32 bytes from the TLS exporter (RFC 5705 / RFC 8446 §7.5), builds an `AeadKey`, and zeroes the buffer. The same label and context match on both peers. The call fails while the handshake is still in progress. There is no async runtime: pass rustls connection state (`stream.get_ref().1` with `tokio-rustls`). The module re-exports `rustls`. The hybrid combiner is rustls/aws-lc-rs, not this crate. The module does not issue certificates and does not write a confirmation byte.

`examples/mcp_server/` (shared with `tests/mcp_server.rs` via `#[path]`) is the integration with the official `rmcp` SDK. It is kept out of the library so that the core does not depend on tokio, rmcp, serde, or schemars. Its TLS setup comes from the `tls` module.

```
TCP accept ──► omnicontext::tls  (TLS 1.3, only X25519MLKEM768)
                    │ client: end-entity pin (byte equality)
                    │ server: client certificate must chain to this process CA
                    │ other group, other pin, or foreign CA ──► rustls closes
                    ▼
               authenticate_peer ── directory of certificates this process issued
                    │ not in the directory ──► close, no confirmation byte
                    ▼
               server exports the session key, then writes 0x01
                    │ client reads 0x01, then exports the same key
                    ▼
               AeadKey = TLS exporter, label "omnicontext tool-result v1", context "v1"
                    ▼
          rmcp server (AuthenticatedPrincipal bound to the connection)
                    │ tools/call
                    ▼
          require_scope ──► -32001                 (handler not run)
                    │
          run_tool(parent = connection ctx → request ctx ← rmcp request token)
                    │ Context error ──► -32010 {kind}
                    │ handler bad input ──► CallToolResult { isError: true }
                    ▼
          seal(result, aad = subject|tool) ──► structured { envelope, aad }
```

The example server uses `server_config` / `client_config` and accepts only `X25519MLKEM768`. The client pins the server end-entity. rustls rejects a client certificate from another CA. The process directory is a separate check: a certificate that chains to the CA but was not issued here fails `authenticate_peer`, and the example closes without writing `0x01`. The client treats a missing byte as a TLS failure. That is how it learns the server's decision: TLS 1.3 lets the client finish the handshake before the server has verified the client certificate. The tool-result key is the exporter output for that label and context, not a second key exchange. Secret storage and durable replay remain the host's responsibility.

## Error precedence in `run_tool`

1. Parent already cancelled or expired → `ToolError::Context`, handler not called.
2. Child creation or the invocation charge fails (for example operations = 0) → `ToolError::Context(BudgetExceeded)`, handler not called.
3. Context cancelled or expired while the handler is parked at an await point → handler dropped, `ToolError::Context`.
4. Handler returns, but the post-handler checkpoint fails → `ToolError::Context`, whatever the handler returned.
5. Otherwise the handler's `Ok` or `Err` (as `ToolError::Handler`).

## Post-quantum integration boundary

The crate ships no home-grown lattice or hash-tree code. The ML-KEM-768, ML-DSA-65 and SLH-DSA-SHA2-128s providers are thin adapters over maintained RustCrypto crates, behind the optional `pq` feature (Rust 1.89). The hybrid `X25519MlKem768` identifier has no provider and fails closed: a hybrid needs a reviewed combiner, which belongs in the TLS stack. The `rustls` feature is that path: `tls` uses rustls's `X25519MLKEM768` group from aws-lc-rs. Do not assume that AES-GCM alone makes a session post-quantum secure.

## Known prototype limitations

- Context identifiers are a process-local counter, not distributed trace IDs and not secrets.
- Cancellation, deadlines, and budgets are cooperative. Code that never checkpoints, charges, or awaits keeps running.
- The deadline timer is a single shared thread. Wake-ups are prompt, but this is not a high-resolution timer wheel.
- `BoundedEventSink` drops events under pressure by design. Use `try_emit` or `dropped()` when loss matters.
- `ReplayGuard` is in memory and bounded. Exhaustion fails closed; rotate the session rather than evicting old nonces.
- `MlKem768Provider::encapsulate` panics if the OS RNG fails (inherited from `ml-kem`). `SlhDsaSha2_128sProvider::generate` also panics on OS RNG failure (the `slh-dsa` key-generation API is infallible). ML-KEM/ML-DSA key generation and all signing report RNG failure as errors.
- The dev profile optimizes dependencies and this crate (`opt-level = 3`) because SLH-DSA signing is extremely slow unoptimized; debug assertions stay on.
- `PinnedServerCertVerifier` compares the end-entity certificate byte for byte and checks nothing else (chain, name, expiry, revocation); rotating the server certificate means distributing a new pin.
- In TLS 1.3 the client completes the handshake before the server verifies the client certificate. `tls` does not add a confirmation; the example sends one byte.
- Client identity in the example is the certificate issued by that process. A certificate from another CA is rejected by rustls.
- The symmetric envelope format is a prototype and has not received external cryptographic review.
