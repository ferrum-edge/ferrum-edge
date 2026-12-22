//! Recognizing a backend that speaks a different HTTP version.
//!
//! The gateway picks the backend protocol of a plaintext target from the
//! request: a gRPC content type gets HTTP/2, everything else HTTP/1.1. A target
//! that speaks only the other one is not broken, so its answer must not count
//! against its health. This module holds the evidence for the HTTP/1.1
//! direction. The HTTP/2 direction is decided where the gRPC pool dials
//! (`grpc_proxy::attribute_grpc_establishment_failure`).
//!
//! The evidence is always the backend's own answer: an HTTP/2 SETTINGS frame on
//! an HTTP/1.1 connection, or a TLS server that refuses ALPN `http/1.1`. A
//! connection that is refused, reset, closed or silent proves nothing and stays
//! a backend failure.

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::proxy::h2c_preface::{SETTINGS_FRAME_HEADER_LEN, is_initial_settings_header};
use crate::retry::{self, BackendResponse, ErrorClass, ResponseBody};

/// Client-visible body for an HTTP/1.1 request to an HTTP/2-only backend.
pub const HTTP2_ONLY_BACKEND_ERROR_BODY: &str = r#"{"error":"Backend does not support HTTP/1.1"}"#;

/// Typed marker for an HTTP/1.1 dial that an HTTP/2-only backend answered.
/// Carried as an error source by the dials that cannot surface hyper's own
/// typed error (WebSocket handshakes, a TLS refusal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Http2OnlyBackend;

impl fmt::Display for Http2OnlyBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("backend answered an HTTP/1.1 connection in HTTP/2")
    }
}

impl Error for Http2OnlyBackend {}

/// Whether `error` or any of its sources proves that the backend answered an
/// HTTP/1.1 connection in HTTP/2.
///
/// Typed only: hyper reports the backend's SETTINGS frame as
/// `is_parse_version_h2()` (vendored patch 013). Error path only.
pub fn is_http2_only_backend(error: &(dyn Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(node) = current {
        if node.is::<Http2OnlyBackend>()
            || node
                .downcast_ref::<hyper::Error>()
                .is_some_and(hyper::Error::is_parse_version_h2)
        {
            return true;
        }
        current = node.source();
    }
    false
}

/// Whether a TLS handshake failed because the server has no ALPN protocol in
/// common with the ones the gateway offered.
pub(crate) fn is_no_application_protocol_alert(error: &std::io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::NoApplicationProtocol
        ))
    )
}

/// The error class of a failed reqwest backend dispatch.
///
/// The shared `retry::classify_reqwest_error` also serves plugin and control
/// traffic, whose targets the gateway does not route by request type, so the
/// protocol check belongs to the backend dispatchers alone.
pub(crate) fn classify_reqwest_dispatch_error(error: &reqwest::Error) -> ErrorClass {
    if is_http2_only_backend(error) {
        ErrorClass::DispatchPolicyRejected
    } else {
        retry::classify_reqwest_error(error)
    }
}

/// The gateway's answer to an HTTP/1.1 request that an HTTP/2-only backend
/// refused: never retried and neutral to the backend's health.
pub(crate) fn http2_only_backend_response(resolved_ip: Option<String>) -> BackendResponse {
    let mut response = super::http_backend_dispatch_error_response(
        ErrorClass::DispatchPolicyRejected,
        resolved_ip,
    );
    response.body = ResponseBody::buffered(HTTP2_ONLY_BACKEND_ERROR_BODY.as_bytes().to_vec());
    response
}

/// [`super::http_backend_dispatch_error_response`], with the specific client
/// body when `error` proves an HTTP/2-only backend.
pub(crate) fn http_dispatch_error_response(
    error: &(dyn Error + 'static),
    error_class: ErrorClass,
    resolved_ip: Option<String>,
) -> BackendResponse {
    if is_http2_only_backend(error) {
        http2_only_backend_response(resolved_ip)
    } else {
        super::http_backend_dispatch_error_response(error_class, resolved_ip)
    }
}

/// Watches the first bytes of a plaintext backend connection for an HTTP/2
/// server preface. Used by the WebSocket dials, whose HTTP/1.1 parser reports
/// only a generic parse error.
pub(crate) struct Http2AnswerProbe {
    answered: Arc<AtomicBool>,
    header: [u8; SETTINGS_FRAME_HEADER_LEN],
    len: usize,
}

impl Http2AnswerProbe {
    pub(crate) fn new(answered: Arc<AtomicBool>) -> Self {
        Self {
            answered,
            header: [0; SETTINGS_FRAME_HEADER_LEN],
            len: 0,
        }
    }

    /// Feed the next bytes read. Returns `true` once the verdict is in, after
    /// which the probe can be dropped.
    pub(crate) fn observe(&mut self, bytes: &[u8]) -> bool {
        let copied = bytes.len().min(self.header.len() - self.len);
        self.header[self.len..self.len + copied].copy_from_slice(&bytes[..copied]);
        self.len += copied;
        if self.len < self.header.len() {
            return false;
        }
        if is_initial_settings_header(&self.header) {
            self.answered.store(true, Ordering::Release);
        }
        true
    }
}

/// Replace a failed WebSocket handshake's error with the typed marker when the
/// backend's first bytes were an HTTP/2 server preface, or its TLS server
/// refused ALPN `http/1.1`.
pub(crate) fn websocket_handshake_error(
    error: tokio_tungstenite::tungstenite::Error,
    http2_answer: &AtomicBool,
) -> Box<dyn Error + Send + Sync> {
    let refused_http1 = matches!(
        &error,
        tokio_tungstenite::tungstenite::Error::Io(io_error)
            if is_no_application_protocol_alert(io_error)
    );
    if refused_http1 || http2_answer.load(Ordering::Acquire) {
        Box::new(Http2OnlyBackend)
    } else {
        error.into()
    }
}

/// The client body of a failed WebSocket dial: the specific one when the
/// backend answered in HTTP/2, otherwise `default`.
pub(crate) fn websocket_failure_body(
    error: &(dyn Error + 'static),
    default: &'static str,
) -> &'static str {
    if is_http2_only_backend(error) {
        HTTP2_ONLY_BACKEND_ERROR_BODY
    } else {
        default
    }
}

/// The targets one gRPC request has already found not to speak HTTP/2.
///
/// A mismatch may move the request to another target, but repeating it on the
/// same one cannot succeed. Holds nothing, and allocates nothing, until a
/// request meets its first mismatch.
#[derive(Debug, Default)]
pub struct MismatchedTargets(Vec<(String, u16)>);

impl MismatchedTargets {
    /// Record `current` if the attempt that just failed was a mismatch, then
    /// say whether the retry may go ahead. `next` is the target the retry would
    /// move to, or `None` when it would repeat `current`.
    pub fn permit_retry(
        &mut self,
        current_mismatched: bool,
        current: Option<(&str, u16)>,
        next: Option<(&str, u16)>,
    ) -> bool {
        if current_mismatched && let Some((host, port)) = current {
            self.0.push((host.to_string(), port));
        }
        match next.or(current) {
            Some((host, port)) => !self
                .0
                .iter()
                .any(|(seen_host, seen_port)| seen_host == host && *seen_port == port),
            // A route without targets has only its one backend.
            None => !current_mismatched,
        }
    }
}
