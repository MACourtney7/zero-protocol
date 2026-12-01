# Zero Protocol

Shared Rust workspace providing cryptographic primitives and the mesh coordinator
used across the project.

## Crates

- **`zero_protocol`** — cryptographic primitives and wire formats:
  - X25519 key agreement
  - Ed25519 signatures
  - ChaCha20-Poly1305 authenticated encryption
  - HMAC-SHA256
  - Wire envelopes for serializing protocol messages
- **`zero_mesh`** — WebRTC/Wasm mesh coordinator built on top of `zero_protocol`.

## Prerequisites

- A Rust toolchain (stable). Install via [rustup](https://rustup.rs/).
- For Wasm builds, add the target:

  ```bash
  rustup target add wasm32-unknown-unknown
  ```

## Testing

Run the workspace test suite:

```bash
cargo test
```
