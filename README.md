# kmip-rs

> This project is a **WORK IN PROGRESS**

[![Test](https://github.com/phsym/kmip-rs/actions/workflows/test.yaml/badge.svg)](https://github.com/phsym/kmip-rs/actions/workflows/test.yaml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A pure-Rust implementation of the [OASIS Key Management Interoperability
Protocol (KMIP)](https://www.oasis-open.org/committees/kmip/), targeting
KMIP 1.0–1.4. The workspace provides a typed synchronous client, server-side
primitives for building a KMIP service, and the underlying TTLV
(Tag-Type-Length-Value) codec as a standalone crate that can be reused in
isolation.

## Workspace layout

| Crate         | Description                                                                                          |
| ------------- | ---------------------------------------------------------------------------------------------------- |
| `kmip`        | KMIP protocol types, request/response payloads, attributes, and a synchronous TLS client and server. |
| `ttlv`        | Standalone KMIP TTLV (binary and XML) encoder/decoder, with a `Stream` adapter for I/O.              |
| `ttlv-derive` | Proc-macro crate providing `#[derive(Encodable, Decodable, Enum)]`.                                  |

## Installation

The crates are not yet published to crates.io. Add as git dependencies:

```toml
[dependencies]
kmip = { git = "https://github.com/phsym/kmip-rs" }
```

## Quick start

Connect to a KMIP server with rustls (the default TLS backend) and create an
AES-256 symmetric key:

```rust,no_run
use kmip::{
    CryptographicUsageMask,
    attributes::{Attribute, CryptographicLength},
    client::Client,
    enums::{CryptographicAlgorithm, ObjectType},
    payloads::CreateRequestPayload,
    types::TemplateAttribute,
};

let mut client = Client::builder()
    .add_root_certificate_file("ca.pem").unwrap()
    .identity_file("client.pem", "client.key").unwrap()
    .connect("kmip.example.com:5696", "kmip.example.com").unwrap();

let response = client.request(CreateRequestPayload {
    object_type: ObjectType::SymmetricKey,
    attributes: TemplateAttribute::new(vec![
        Attribute::new(CryptographicAlgorithm::AES),
        Attribute::new(CryptographicLength(256)),
        Attribute::new(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
    ]),
}).unwrap();

println!("created key: {:?}", response);
```

The same operation written with the fluent helpers on `Client`:

```rust,no_run
use kmip::{CryptographicUsageMask, client::Client};

let mut client = Client::builder()
    .add_root_certificate_file("ca.pem").unwrap()
    .identity_file("client.pem", "client.key").unwrap()
    .connect("kmip.example.com:5696", "kmip.example.com").unwrap();

let response = client
    .create()
    .aes(256, CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt)
    .exec().unwrap();

println!("created key: {:?}", response);
```

Each operation has a dedicated builder under [`client::exec`](kmip/src/client/exec)
(`create`, `create_keypair`, `register`, `rekey`, `locate`, `get`, `encrypt`,
`decrypt`, `sign`, `mac`, `add_attribute`, …). For batched requests use
`client.batch(...)`, and for raw `RequestMessage` exchange use
`client.roundtrip(&msg)`. Protocol version is auto-negotiated against the
server's `Discover Versions` response.

## Connection pooling

A `Client` owns a single connection, so concurrent callers each need their own.
The optional `pool` feature (built on [`r2d2`](https://docs.rs/r2d2)) provides a
bounded, thread-safe pool that hands out clients on demand:

```toml
kmip = { version = "*", features = ["pool"] }
```

```rust,ignore
use kmip::client::Client;

// `.pool(addr, domain)` finishes the transport setup (opening no connection yet)
// and returns a pool builder; the final `.build()` opens the initial connections.
let pool = Client::builder()
    .add_root_certificate_file("ca.pem").unwrap()
    .identity_file("client.pem", "client.key").unwrap()
    .pool("kmip.example.com:5696", "kmip.example.com").unwrap()
    .max_size(8)
    .build().unwrap();

// `ClientPool` is `Clone + Send + Sync`; share it across threads.
let mut client = pool.get().unwrap(); // owned guard, derefs to `&mut Client`
let response = client.create()
    .aes(256, kmip::CryptographicUsageMask::Encrypt | kmip::CryptographicUsageMask::Decrypt)
    .exec().unwrap();
// The connection returns to the pool when `client` is dropped.
```

Sizing and timeouts (`max_size`, `min_idle`, `connection_timeout`,
`idle_timeout`, `max_lifetime`, …) are set on the `ClientPoolBuilder`;
`.configure(..)` exposes the raw `r2d2::Builder` for anything else (`r2d2` is
re-exported as `kmip::client::r2d2`). Checkout validation is off by default
since the client self-heals dropped connections. Enable it with
`.test_on_check_out(true)`. Protocol settings (`with_middleware` / `with_version`
/ `with_supported_versions`) go on the builder before `.pool()`.

## TLS backends

The `kmip` crate compiles against several TLS implementations. The backend is
chosen by a `TransportBackend` implementation passed to `ClientBuilder::new`
rather than a per-backend method.

| Feature       | Backend type       | Notes                                                       |
| ------------- | ------------------ | ----------------------------------------------------------- |
| `tls-rustls`  | `RustlsBackend`    | **Default.** Pure Rust, uses the platform trust store.      |
| `tls-native`  | `NativeTlsBackend` | Delegates to the OS (SChannel / SecureTransport / OpenSSL). |
| `tls-openssl` | `OpenSslBackend`   | Requires a system OpenSSL.                                  |
| `tls-boring`  | `BoringBackend`    | Useful when matching a BoringSSL-based server stack.        |

> **Note:** with `NativeTlsBackend`, the client identity private key passed to
> `ClientBuilder::identity` / `identity_file` must be PKCS#8-encoded
> (`-----BEGIN PRIVATE KEY-----`). The other backends also accept PKCS#1
> (`-----BEGIN RSA PRIVATE KEY-----`) and SEC1 (`-----BEGIN EC PRIVATE KEY-----`)
> keys. Convert with `openssl pkcs8 -topk8 -nocrypt` if needed.

Pick a backend at runtime by passing its type to `ClientBuilder::new`:

```rust,no_run
use kmip::client::{ClientBuilder, RustlsBackend};

let mut client = ClientBuilder::new(RustlsBackend)
    .connect("kmip.example.com:5696", "kmip.example.com").unwrap();
```

The `default-tls-rustls` feature (on by default) selects rustls as the built-in
default: it's what `Client::builder()` (used above) constructs. That entry point
is only available when `default-tls-rustls` is enabled; with it disabled, use
`ClientBuilder::new(backend)` to choose a backend explicitly.

Multiple backends can be enabled at once and selected per-client via
`ClientBuilder::new`, with one exception: `tls-boring` and `tls-openssl`
cannot be enabled together (they export conflicting symbols).

## Optional features

| Feature               | Default | Effect                                                                        |
| --------------------- | ------- | ----------------------------------------------------------------------------- |
| `tls-rustls`          | yes     | Enables the rustls client backend (see above).                                |
| `default-tls-rustls`  | yes     | Makes rustls the built-in default (enables `Client::builder()`). |
| `uuid`                | yes     | Implements unique-identifier helpers using the `uuid` crate.                  |
| `pool`                | no      | Connection pooling for the client via `r2d2` (see below).                     |
| `cluster`             | no      | Multi-endpoint client with failover and load balancing (`ClientBuilder::connect_cluster`). |
| `serde`               | no      | Derives `serde::Serialize` on protocol types for logging/inspection.          |
| `arbitrary`           | no      | Derives `arbitrary::Arbitrary` for fuzzing.                                   |
| `interop-rust-crypto` | no      | Cryptographic interop using pure-Rust crates (`rsa`, `p256`, `p384`, `p521`). |
| `interop-openssl`     | no      | Cryptographic interop using OpenSSL.                                          |
| `interop-boring`      | no      | Cryptographic interop using BoringSSL.                                        |

With `interop-rust-crypto`, RSA public keys whose modulus is smaller than 1024
bits are rejected: converting such a key, in any format (Transparent, PKCS#1
or X.509), fails with a `KeyError::ConversionError`. This limit comes from the
`rsa` crate, starting from version 0.10. RSA private keys whose prime factors
are wider than half the modulus (unbalanced primes) are also rejected, in every
format, so that imported keys keep the `rsa` crate's fast CRT representation.
PKCS#8 and X.509 RSA keys identified as `id-RSASSA-PSS` are rejected too,
since `rsa` keys cannot carry that restriction and would re-export them as
`rsaEncryption`.

The `ttlv` crate has its own feature flags (`xml`, `text`, `derive`, `chrono`,
`serde`, `arbitrary`, `bitflags`), all opt-in (empty default set). See
[`ttlv/README.md`](ttlv/README.md#cargo-features). When using `kmip` you
don't need to set them: `kmip` already enables the ttlv features it depends
on.

## Minimum supported Rust version

**Rust 1.95.0**, edition 2024. The MSRV is checked in CI; bumping it is
considered a non-breaking change.

## Implementation status

> **Legend:**
>
> - N/A : Not Applicable
> - ✅ : Fully compatible
> - ❌ : Not implemented or reviewed
> - 🚧 : Work in progress / Partially compatible
> - 💀 : Deprecated

### Messages

|                  | v1.0 | v1.1 | v1.2 | v1.3 | v1.4 |
| ---------------- | ---- | ---- | ---- | ---- | ---- |
| Request Message  | ✅   | ✅   | ✅   | ✅   | ✅   |
| Response Message | ✅   | ✅   | ✅   | ✅   | ✅   |

### Operations

| Operation            | v1.0 | v1.1 | v1.2 | v1.3 | v1.4 |
| -------------------- | ---- | ---- | ---- | ---- | ---- |
| Create               | ✅   | ✅   | ✅   | ✅   | ✅   |
| Create Key Pair      | ✅   | ✅   | ✅   | ✅   | ✅   |
| Register             | ✅   | ✅   | ✅   | ✅   | ✅   |
| Re-key               | ✅   | ✅   | ✅   | ✅   | ✅   |
| DeriveKey            | ❌   | ❌   | ❌   | ❌   | ❌   |
| Certify              | ❌   | ❌   | ❌   | ❌   | ❌   |
| Re-certify           | ❌   | ❌   | ❌   | ❌   | ❌   |
| Locate               | ✅   | ✅   | ✅   | ✅   | ✅   |
| Check                | ❌   | ❌   | ❌   | ❌   | ❌   |
| Get                  | ✅   | ✅   | ✅   | ✅   | ✅   |
| Get Attributes       | ✅   | ✅   | ✅   | ✅   | ✅   |
| Get Attribute List   | ✅   | ✅   | ✅   | ✅   | ✅   |
| Add Attribute        | ✅   | ✅   | ✅   | ✅   | ✅   |
| Modify Attribute     | ✅   | ✅   | ✅   | ✅   | ✅   |
| Delete Attribute     | ✅   | ✅   | ✅   | ✅   | ✅   |
| Obtain Lease         | ✅   | ✅   | ✅   | ✅   | ✅   |
| Get Usage Allocation | ✅   | ✅   | ✅   | ✅   | ✅   |
| Activate             | ✅   | ✅   | ✅   | ✅   | ✅   |
| Revoke               | ✅   | ✅   | ✅   | ✅   | ✅   |
| Destroy              | ✅   | ✅   | ✅   | ✅   | ✅   |
| Archive              | ✅   | ✅   | ✅   | ✅   | ✅   |
| Recover              | ✅   | ✅   | ✅   | ✅   | ✅   |
| Validate             | ❌   | ❌   | ❌   | ❌   | ❌   |
| Query                | ✅   | ✅   | ✅   | ✅   | ✅   |
| Cancel               | ❌   | ❌   | ❌   | ❌   | ❌   |
| Poll                 | ❌   | ❌   | ❌   | ❌   | ❌   |
| Notify               | ❌   | ❌   | ❌   | ❌   | ❌   |
| Put                  | ❌   | ❌   | ❌   | ❌   | ❌   |
| Discover             | N/A  | ✅   | ✅   | ✅   | ✅   |
| Re-key Key Pair      | N/A  | ✅   | ✅   | ✅   | ✅   |
| Encrypt              | N/A  | N/A  | ✅   | ✅   | ✅   |
| Decrypt              | N/A  | N/A  | ✅   | ✅   | ✅   |
| Sign                 | N/A  | N/A  | ✅   | ✅   | ✅   |
| Signature Verify     | N/A  | N/A  | ✅   | ✅   | ✅   |
| MAC                  | N/A  | N/A  | ✅   | ✅   | ✅   |
| MAC Verify           | N/A  | N/A  | ✅   | ✅   | ✅   |
| RNG Retrieve         | N/A  | N/A  | ❌   | ❌   | ❌   |
| RNG Seed             | N/A  | N/A  | ❌   | ❌   | ❌   |
| Hash                 | N/A  | N/A  | ❌   | ❌   | ❌   |
| Create Split Key     | N/A  | N/A  | ❌   | ❌   | ❌   |
| Join Split Key       | N/A  | N/A  | ❌   | ❌   | ❌   |
| Export               | N/A  | N/A  | N/A  | N/A  | ✅   |
| Import               | N/A  | N/A  | N/A  | N/A  | ✅   |

### Managed Objects

| Object        | v1.0 | v1.1 | v1.2 | v1.3 | v1.4 |
| ------------- | ---- | ---- | ---- | ---- | ---- |
| Certificate   | ✅   | ✅   | ✅   | ✅   | ✅   |
| Symmetric Key | ✅   | ✅   | ✅   | ✅   | ✅   |
| Public Key    | ✅   | ✅   | ✅   | ✅   | ✅   |
| Private Key   | ✅   | ✅   | ✅   | ✅   | ✅   |
| Split Key     | ✅   | ✅   | ✅   | ✅   | ✅   |
| Template      | ✅   | ✅   | ✅   | 💀   | 💀   |
| Secret Data   | ✅   | ✅   | ✅   | ✅   | ✅   |
| Opaque Object | ✅   | ✅   | ✅   | ✅   | ✅   |
| PGP Key       | N/A  | N/A  | ✅   | ✅   | ✅   |

### Base Objects

| Object                                   | v1.0 | v1.1 | v1.2 | v1.3 | v1.4 |
| ---------------------------------------- | ---- | ---- | ---- | ---- | ---- |
| Attribute                                | ✅   | ✅   | ✅   | ✅   | ✅   |
|  Credential                              | ✅   | ✅   | ✅   | ✅   | ✅   |
|  Key Block                               | ✅   | ✅   | ✅   | ✅   | ✅   |
| Key Value                                | ✅   | ✅   | ✅   | ✅   | ✅   |
| Key Wrapping Data                        | ✅   | ✅   | ✅   | ✅   | ✅   |
| Key Wrapping Specification               | ✅   | ✅   | ✅   | ✅   | ✅   |
| Transparent Key Structures               | 🚧   | 🚧   | 🚧   | 🚧   | 🚧   |
| Template-Attribute Structures            | ✅   | ✅   | ✅   | ✅   | ✅   |
| Extension Information                    | N/A  | ✅   | ✅   | ✅   | ✅   |
| Data                                     | N/A  | N/A  | ✅   | ✅   | ✅   |
| Data Length                              | N/A  | N/A  | ❌   | ❌   | ❌   |
| Signature Data                           | N/A  | N/A  | ✅   | ✅   | ✅   |
| MAC Data                                 | N/A  | N/A  | ✅   | ✅   | ✅   |
| Nonce                                    | N/A  | N/A  | ✅   | ✅   | ✅   |
| Correlation Value                        | N/A  | N/A  | N/A  | ✅   | ✅   |
| Init Indicator                           | N/A  | N/A  | N/A  | ✅   | ✅   |
| Final Indicator                          | N/A  | N/A  | N/A  | ✅   | ✅   |
| RNG Parameter                            | N/A  | N/A  | N/A  | ✅   | ✅   |
| Profile Information                      | N/A  | N/A  | N/A  | ✅   | ✅   |
| Validation Information                   | N/A  | N/A  | N/A  | ✅   | ✅   |
| Capability Information                   | N/A  | N/A  | N/A  | ✅   | ✅   |
| Authenticated Encryption Additional Data | N/A  | N/A  | N/A  | N/A  | ✅   |
| Authenticated Encryption Tag             | N/A  | N/A  | N/A  | N/A  | ✅   |

#### Transparent Key Structures

| Object                   | v1.0 | v1.1 | v1.2 | v1.3 | v1.4 |
| ------------------------ | ---- | ---- | ---- | ---- | ---- |
| Symmetric Key            | ✅   | ✅   | ✅   | ✅   | ✅   |
| DSA Private/Public Key   | ❌   | ❌   | ❌   | ❌   | ❌   |
| RSA Private/Public Key   | ✅   | ✅   | ✅   | ✅   | ✅   |
| DH Private/Public Key    | ❌   | ❌   | ❌   | ❌   | ❌   |
| ECDSA Private/Public Key | ✅   | ✅   | ✅   | 💀   | 💀   |
| ECDH Private/Public Key  | ❌   | ❌   | ❌   | 💀   | 💀   |
| ECMQV Private/Public     | ❌   | ❌   | ❌   | 💀   | 💀   |
| EC Private/Public        | N/A  | N/A  | N/A  | ✅   | ✅   |

### Attributes

| Attribute                        | v1.0 | v1.1 | v1.2 | v1.3 | v1.4 |
| -------------------------------- | ---- | ---- | ---- | ---- | ---- |
| Unique Identifier                | ✅   | ✅   | ✅   | ✅   | ✅   |
| Name                             | ✅   | ✅   | ✅   | ✅   | ✅   |
| Object Type                      | ✅   | ✅   | ✅   | ✅   | ✅   |
| Cryptographic Algorithm          | ✅   | ✅   | ✅   | ✅   | ✅   |
| Cryptographic Length             | ✅   | ✅   | ✅   | ✅   | ✅   |
| Cryptographic Parameters         | ✅   | ✅   | ✅   | ✅   | ✅   |
| Cryptographic Domain Parameters  | ✅   | ✅   | ✅   | ✅   | ✅   |
| Certificate Type                 | ✅   | ✅   | ✅   | ✅   | ✅   |
| Certificate Identifier           | ✅   | 💀   | 💀   | 💀   | 💀   |
| Certificate Subject              | ✅   | 💀   | 💀   | 💀   | 💀   |
| Certificate Issuer               | ✅   | 💀   | 💀   | 💀   | 💀   |
| Digest                           | ✅   | ✅   | ✅   | ✅   | ✅   |
| Operation Policy Name            | ✅   | ✅   | ✅   | 💀   | 💀   |
| Cryptographic Usage Mask         | ✅   | ✅   | ✅   | ✅   | ✅   |
| Lease Time                       | ✅   | ✅   | ✅   | ✅   | ✅   |
| Usage Limits                     | ✅   | ✅   | ✅   | ✅   | ✅   |
| State                            | ✅   | ✅   | ✅   | ✅   | ✅   |
| Initial Date                     | ✅   | ✅   | ✅   | ✅   | ✅   |
| Activation Date                  | ✅   | ✅   | ✅   | ✅   | ✅   |
| Process Start Date               | ✅   | ✅   | ✅   | ✅   | ✅   |
| Protect Stop Date                | ✅   | ✅   | ✅   | ✅   | ✅   |
| Deactivation Date                | ✅   | ✅   | ✅   | ✅   | ✅   |
| Destroy Date                     | ✅   | ✅   | ✅   | ✅   | ✅   |
| Compromise Occurrence Date       | ✅   | ✅   | ✅   | ✅   | ✅   |
| Compromise Date                  | ✅   | ✅   | ✅   | ✅   | ✅   |
| Revocation Reason                | ✅   | ✅   | ✅   | ✅   | ✅   |
| Archive Date                     | ✅   | ✅   | ✅   | ✅   | ✅   |
| Object Group                     | ✅   | ✅   | ✅   | ✅   | ✅   |
| Link                             | ✅   | ✅   | ✅   | ✅   | ✅   |
| Application Specific Information | ✅   | ✅   | ✅   | ✅   | ✅   |
| Contact Information              | ✅   | ✅   | ✅   | ✅   | ✅   |
| Last Change Date                 | ✅   | ✅   | ✅   | ✅   | ✅   |
| Custom Attribute                 | ✅   | ✅   | ✅   | ✅   | ✅   |
| Certificate Length               | N/A  | ✅   | ✅   | ✅   | ✅   |
| X.509 Certificate Identifier     | N/A  | ✅   | ✅   | ✅   | ✅   |
| X.509 Certificate Subject        | N/A  | ✅   | ✅   | ✅   | ✅   |
| X.509 Certificate Issuer         | N/A  | ✅   | ✅   | ✅   | ✅   |
| Digital Signature Algorithm      | N/A  | ✅   | ✅   | ✅   | ✅   |
| Fresh                            | N/A  | ✅   | ✅   | ✅   | ✅   |
| Alternative Name                 | N/A  | N/A  | ✅   | ✅   | ✅   |
| Key Value Present                | N/A  | N/A  | ✅   | ✅   | ✅   |
| Key Value Location               | N/A  | N/A  | ✅   | ✅   | ✅   |
| Original Creation Date           | N/A  | N/A  | ✅   | ✅   | ✅   |
| Random Number Generator          | N/A  | N/A  | N/A  | ✅   | ✅   |
| PKCS#12 Friendly Name            | N/A  | N/A  | N/A  | N/A  | ✅   |
| Description                      | N/A  | N/A  | N/A  | N/A  | ✅   |
| Comment                          | N/A  | N/A  | N/A  | N/A  | ✅   |
| Sensitive                        | N/A  | N/A  | N/A  | N/A  | ✅   |
| Always Sensitive                 | N/A  | N/A  | N/A  | N/A  | ✅   |
| Extractable                      | N/A  | N/A  | N/A  | N/A  | ✅   |
| Never Extractable                | N/A  | N/A  | N/A  | N/A  | ✅   |

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
