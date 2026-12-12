# omnicontext

Cooperative execution scopes for Rust: cancellation, deadlines, hierarchical operation and byte budgets, and AES-256-GCM payload envelopes.

Version 0.1.0 has not had an independent cryptographic review. Do not use it as the only security boundary of a deployed system. The threat model is in [ARCHITECTURE.md](ARCHITECTURE.md). API documentation is in the crate docs (`cargo doc --open --features pq`).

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

`crypto::AeadKey` seals bytes under a session key the caller already has. `open_once` records the nonce only after authentication succeeds. `ReplayGuard` is process-local and refuses new nonces when it is full.

## Features

| Feature | Default | Effect |
| --- | --- | --- |
| *(none)* | yes | Scopes, AES-256-GCM envelopes, tool-handler helpers. Rust 1.80. |
| `pq` | no | `MlKem768Provider`, `MlDsa65Provider`, and `SlhDsaSha2_128sProvider` over RustCrypto `ml-kem`, `ml-dsa`, and `slh-dsa`. Rust 1.89. |

`pq` does not implement a hybrid X25519 + ML-KEM combiner. That belongs in the TLS stack. AES-256-GCM does not establish a post-quantum session key.

```toml
omnicontext = { version = "0.1", features = ["pq"] }
```

## Tool handlers

`omnicontext::mcp` binds one scope to a single invocation through `require_scope` and `run_tool`. It does not speak a wire protocol and does not authenticate the peer. Authenticate at the transport edge, then construct `AuthenticatedPrincipal`. The `mcp_server` example shows that split with the `rmcp` crate. Both examples require the `pq` feature:

```sh
cargo run --example basic --features pq
cargo run --example mcp_server --features pq
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
