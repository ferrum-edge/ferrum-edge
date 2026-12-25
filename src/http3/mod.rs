//! HTTP/3 (QUIC) server and client support for Ferrum Edge

pub mod address_validation;
pub mod client;
pub mod config;
pub mod connect_udp;
pub mod cross_protocol;
pub mod frontend_stream;
pub mod peer_identity;
pub mod response_buffer;
pub(crate) mod route_deadline;
pub mod server;
pub(crate) mod stream_util;
pub mod upload_batch;
pub(crate) mod websocket;
