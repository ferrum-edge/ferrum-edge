//! Extensions for the HTTP/3 protocol.

use std::str::FromStr;

/// Describes the `:protocol` pseudo-header for extended connect
///
/// See: <https://www.rfc-editor.org/rfc/rfc8441#section-4>
#[derive(Copy, PartialEq, Debug, Clone)]
pub struct Protocol(ProtocolInner);

impl Protocol {
    /// WebTransport protocol
    pub const WEB_TRANSPORT: Protocol = Protocol(ProtocolInner::WebTransport);
    /// RFC 9298 protocol
    pub const CONNECT_UDP: Protocol = Protocol(ProtocolInner::ConnectUdp);
    /// RFC 9484 protocol
    pub const CONNECT_IP: Protocol = Protocol(ProtocolInner::ConnectIp);
    /// RFC 9220 (WebSocket) protocol
    pub const WEBSOCKET: Protocol = Protocol(ProtocolInner::WebSocket);

    /// Return a &str representation of the `:protocol` pseudo-header value
    #[inline]
    pub fn as_str(&self) -> &str {
        match self.0 {
            ProtocolInner::WebTransport => "webtransport",
            ProtocolInner::ConnectUdp => "connect-udp",
            ProtocolInner::ConnectIp => "connect-ip",
            ProtocolInner::WebSocket => "websocket",
        }
    }
}

#[derive(Copy, PartialEq, Debug, Clone)]
enum ProtocolInner {
    WebTransport,
    ConnectUdp,
    ConnectIp,
    WebSocket,
}

/// Error when parsing the protocol
pub struct InvalidProtocol;

impl FromStr for Protocol {
    type Err = InvalidProtocol;

    // FERRUM PATCH 002: registered `:protocol` tokens are matched
    // ASCII-case-insensitively. They are HTTP Upgrade Token Registry entries
    // (RFC 8441 section 4, RFC 9220 section 3), and RFC 9110 section 7.8 says
    // a protocol-name token is case-insensitive and recipients SHOULD compare
    // it case-insensitively. An exact match turns `:protocol = WebSocket` into
    // an `H3_MESSAGE_ERROR` stream reset before the application sees it.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("webtransport") {
            Ok(Self(ProtocolInner::WebTransport))
        } else if s.eq_ignore_ascii_case("connect-udp") {
            Ok(Self(ProtocolInner::ConnectUdp))
        } else if s.eq_ignore_ascii_case("connect-ip") {
            Ok(Self(ProtocolInner::ConnectIp))
        } else if s.eq_ignore_ascii_case("websocket") {
            Ok(Self(ProtocolInner::WebSocket))
        } else {
            Err(InvalidProtocol)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Protocol {
        // `InvalidProtocol` intentionally doesn't impl `Debug`, so `.expect()`
        // and `.unwrap()` don't compile against `Result<Protocol, InvalidProtocol>`.
        match s.parse::<Protocol>() {
            Ok(p) => p,
            Err(_) => panic!("expected `{}` to parse as a known Protocol", s),
        }
    }

    #[test]
    fn protocol_token_from_str_round_trips() {
        for (value, expected) in [
            ("websocket", Protocol::WEBSOCKET),
            ("webtransport", Protocol::WEB_TRANSPORT),
            ("connect-udp", Protocol::CONNECT_UDP),
            ("connect-ip", Protocol::CONNECT_IP),
        ] {
            let p = parse(value);
            assert_eq!(p, expected);
            assert_eq!(p.as_str(), value);
        }
    }

    #[test]
    fn protocol_token_from_str_is_ascii_case_insensitive() {
        for (value, expected) in [
            ("WebSocket", Protocol::WEBSOCKET),
            ("WEBSOCKET", Protocol::WEBSOCKET),
            ("WebTransport", Protocol::WEB_TRANSPORT),
            ("CONNECT-UDP", Protocol::CONNECT_UDP),
            ("Connect-IP", Protocol::CONNECT_IP),
        ] {
            let p = parse(value);
            assert_eq!(p, expected);
            // The canonical lowercase token is what the application sees.
            assert_eq!(p.as_str(), expected.as_str());
        }
    }

    #[test]
    fn unknown_protocol_token_is_still_rejected() {
        for value in ["unknownproto", "websockets", "web socket", ""] {
            assert!(value.parse::<Protocol>().is_err(), "{value:?}");
        }
    }
}
