//! HTTP/3 client and server
#![deny(missing_docs, clippy::self_named_module_files)]
// This vendored upstream crate is patched in as a path dependency, so Cargo
// surfaces its rustc warnings during Ferrum CI. Keep those upstream-maintenance
// lints quiet here without weakening Ferrum's own `clippy -D warnings` gate.
#![allow(
    dead_code,
    mismatched_lifetime_syntaxes,
    unused_imports,
    unused_variables
)]
#![allow(clippy::derive_partial_eq_without_eq)]

pub mod client;

mod config;
//pub mod error;
pub mod ext;
pub mod quic;

pub mod server;

//pub use error::Error;

mod buf;

mod shared_state;

#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
pub use shared_state::{ConnectionState, SharedState};

pub mod error;

#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod connection;
#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod frame;
#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod proto;
#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(dead_code, missing_docs)]
pub mod qpack;
#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod stream;
#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod webtransport;

#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod connection;
#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod frame;
#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod proto;
#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
#[allow(dead_code)]
mod qpack;
#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod stream;
#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod webtransport;

// Integration tests in `src/tests/` reference a sibling `h3-quinn` crate via
// a relative path (`../../../h3-quinn/src/lib.rs`) and are dropped from the
// vendored copy — we only need this crate as a library dependency, not as a
// standalone test target. The module unit tests (`frame.rs::tests`,
// `proto::headers::tests`, `ext::tests`, ...) remain in place and run via
// `cargo test --manifest-path vendor/h3-0.0.9-ferrum-patched/Cargo.toml --lib`.
#[cfg(test)]
extern crate self as h3;
