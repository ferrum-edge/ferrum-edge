//! Unit Tests
//!
//! Tests for individual modules and components in isolation.
//! These tests do not require any external services or the gateway binary.
//!
//! The unit suite is four test targets so CI compiles them in parallel
//! instead of one 642k-line rustc frontend:
//!   - `unit_tests` (this file): config, admin, tls, identity, secrets, cli,
//!     notifications, util, build, logging, openapi
//!   - `unit_plugins_a_tests`: plugin tests whose file names start with a–j
//!   - `unit_plugins_b_tests`: plugin tests whose file names start with k–z
//!   - `unit_gateway_core_tests`: core data structures and runtime
//!
//! Run with: cargo test --test unit_tests [filter]
//! (or `cargo test unit::plugins::cors_tests` to search every target)

// Process-wide tracing interest floor shared by every thread-local log
// capture in this binary (see tests/support/diagnostic_interest.rs).
#[allow(dead_code, unused_imports, unused_macros)]
#[path = "support/diagnostic_interest.rs"]
pub(crate) mod diagnostic_test_interest;

// `ring`'s rustls provider for fixtures; the one deprecated rustls call in the
// test tree (see tests/support/ring_provider.rs).
#[allow(dead_code)]
#[path = "support/ring_provider.rs"]
pub(crate) mod ring_provider;

// A TLS server that reports session reuse, for clients a library builds (see
// tests/support/session_ticket_server.rs).
#[allow(dead_code)]
#[path = "support/session_ticket_server.rs"]
pub(crate) mod session_ticket_server;

#[path = "common/isolated_audit_fallback.rs"]
mod isolated_audit_fallback;
pub use isolated_audit_fallback::isolated_audit_fallback_dir;

#[allow(dead_code)]
#[path = "scaffolding/port_registry.rs"]
pub(crate) mod port_registry;

mod scaffolding {
    pub(crate) use super::port_registry;
}

mod unit;
