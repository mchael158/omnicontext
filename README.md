# omnicontext

Cooperative execution scopes for Rust: cancellation, deadlines, hierarchical operation and byte budgets, and AES-256-GCM payload envelopes.

Version 0.1.2 has not had an independent cryptographic review. Do not use it as the only security boundary of a deployed system. The threat model is in [ARCHITECTURE.md](ARCHITECTURE.md). API documentation is in the crate docs (`cargo doc --open --features pq,rustls`).

## Install

```toml
[dependencies]
omnicontext = "0.1"
```

The default build uses Rust 1.80 or newer. On 1.80 through 1.84, pin `zeroize` once in the consuming project:

```sh
cargo update -p zeroize --precise 1.8.1
```

Current `zeroize` releases require Rust 1.85, and Cargo 1.80 does not select dependency versions from a crate's stated minimum.

## Usage

```rust
use std::time::Duration;
use omnicontext::{BudgetLimits, Context};

let root = Context::builder()
    .timeout(Duration::from_secs(30))
    .limits(BudgetLimits {
        operations: Some(1_000),
        bytes: Some(8 * 1024 * 1024),
    })
    .build();

let child = root.child(
    Some(Duration::from_secs(5)),
    BudgetLimits {
        operations: Some(100),
        bytes: Some(1024 * 1024),
    },
)?;
child.checkpoint()?;
child.charge_operation()?;
```

`checkpoint`, charges, and `progress` are poll points. They do not preempt code that never calls them. `Context::done` and `Context::until_done` wait for cancellation or the deadline on any executor, with no runtime feature. A child can shorten a parent deadline and cannot extend it. A failed charge rolls back every ancestor reservation made for that attempt.

`crypto::AeadKey` seals bytes under a session key the caller already has. Associated data is required and is bound to the domain `omnicontext-aead-v1`. `open_once` records the nonce only after authentication succeeds. `ReplayGuard` is the process-local `NonceStore`; a durable store implements the same trait. A full store refuses new nonces and keeps the ones it already accepted.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| *(none)* | yes | Scopes, AES-256-GCM envelopes, tool-handler helpers. Rust 1.80. |
| `pq` | no | `MlKem768Provider`, `MlDsa65Provider`, and `SlhDsaSha2_128sProvider` over RustCrypto `ml-kem`, `ml-dsa`, and `slh-dsa`. Rust 1.89. |
| `rustls` | no | `omnicontext::tls`: TLS 1.3 only, aws-lc-rs, `X25519MLKEM768` as the only group. The server requires a client certificate chaining to the roots it is given. The client pins one server certificate byte for byte. The session `AeadKey` comes from the TLS exporter. Builds aws-lc-rs (needs a C toolchain and CMake). |

`pq` does not implement a hybrid X25519 + ML-KEM combiner. That belongs in the TLS stack. AES-256-GCM does not establish a post-quantum session key.

```toml
omnicontext = { version = "0.1", features = ["pq", "rustls"] }
```

## TLS

`omnicontext::tls` (feature `rustls`) is the transport edge the rest of the crate assumes already exists: a peer certificate and a session key. It does not implement a handshake. Key exchange, certificates, and the exporter are rustls with aws-lc-rs. Cipher suites and signature algorithms are that provider's defaults. The module re-exports the `rustls` crate it links, so callers can name `CertificateDer` and the connection types without a second, possibly mismatched, dependency.

There is no async runtime. The helpers take rustls connection state. With `tokio-rustls`, that state is `stream.get_ref().1` (`ServerConnection` or `ClientConnection`). Both deref to the state `require_hybrid` and `authenticate_peer` borrow, and to the `ConnectionCommon` that `export_session_key` borrows.

```rust,ignore
use omnicontext::tls;

// Server: TLS 1.3, X25519MLKEM768 only. A client certificate must chain to `client_roots`.
let config = tls::server_config(chain, key, client_roots)?;
// Client: same group restriction. The server end-entity must equal `pinned_server_cert`.
let config = tls::client_config(pinned_server_cert, client_chain, client_key)?;

// After the handshake:
tls::require_hybrid(connection)?;
let principal = tls::authenticate_peer(&transport_auth, connection)?; // server
let session = tls::export_session_key(connection, b"my-app tool-result", Some(b"v1"))?;
```

`server_config` does not decide subjects or scopes. rustls checks the client chain against the roots; `authenticate_peer` then gives the end-entity DER to a `TransportAuth` verifier. `client_config` pins that one certificate and does not check its name, expiry, chain, or revocation. Handshake signatures are still verified against the certificate that was presented. Replacing the server certificate means distributing a new pin.

`export_session_key` asks the TLS exporter (RFC 5705 / RFC 8446 §7.5) for 32 bytes and turns them into an `AeadKey`. The same label and context produce the same key on both peers; a different label or context does not. The call fails if the handshake has not finished, and the exported buffer is zeroed either way. It is not a second key exchange.

In TLS 1.3 the client finishes the handshake before the server has verified the client certificate. This module does not add a confirmation byte. A client that must observe the server's decision needs one byte, or an equivalent signal, from the application.

## Tool handlers

`omnicontext::mcp` binds one scope to a single invocation through `require_scope` and `run_tool`. It does not speak a wire protocol. `CredentialStore::authenticate` and `TransportAuth::authenticate` are the only ways to obtain an `AuthenticatedPrincipal`.

The `mcp_server` example is that wire, on top of `omnicontext::tls`. Each process mints its own CA. The server certificate carries the ServerAuth extended key usage; client certificates carry ClientAuth. The client pins the server end-entity. rustls rejects a client certificate that does not chain to that CA. A certificate that does chain, but was not issued into this process's directory, fails `authenticate_peer`. The server derives the session key and then writes one byte, `0x01`. The client reads that byte before it derives the same key. Both sides use the label `omnicontext tool-result v1` and the context `v1`. The sealed result's associated data includes the certificate subject. Both examples require the `pq` feature, and `mcp_server` also `rustls` (the repository's dev-dependencies turn both on):

```sh
cargo run --example basic --features pq
cargo run --example mcp_server --features pq,rustls
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
