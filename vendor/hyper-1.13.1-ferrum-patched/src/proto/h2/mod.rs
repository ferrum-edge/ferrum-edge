use std::error::Error as StdError;
use std::future::Future;
use std::io::IoSlice;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Buf;
use futures_core::ready;
use h2::SendStream;
use http::header::{HeaderName, CONNECTION, TRANSFER_ENCODING, UPGRADE};
use http::HeaderMap;
use pin_project_lite::pin_project;

use crate::body::Body;

pub(crate) mod ping;
pub(crate) mod upgrade;

cfg_client! {
    pub(crate) mod client;
    pub(crate) use self::client::ClientTask;
}

cfg_server! {
    pub(crate) mod server;
    pub(crate) use self::server::Server;
}

/// Default initial stream window size defined in HTTP2 spec.
pub(crate) const SPEC_WINDOW_SIZE: u32 = 65_535;

// List of connection headers from RFC 9110 Section 7.6.1
//
// TE headers are allowed in HTTP/2 requests as long as the value is "trailers", so they're
// tested separately.
static CONNECTION_HEADERS: [HeaderName; 4] = [
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    TRANSFER_ENCODING,
    UPGRADE,
];

#[derive(Clone, Copy)]
enum MessageKind {
    #[cfg(feature = "client")]
    Request,
    #[cfg(feature = "server")]
    Response,
}

fn strip_connection_headers(headers: &mut HeaderMap, kind: MessageKind) {
    for header in &CONNECTION_HEADERS {
        if headers.remove(header).is_some() {
            warn!("Connection header illegal in HTTP/2: {}", header.as_str());
        }
    }

    #[cfg(not(feature = "client"))]
    let _ = kind;
    #[cfg(feature = "client")]
    if matches!(kind, MessageKind::Request) {
        if headers
            .get(http::header::TE)
            .map_or(false, |te_header| te_header != "trailers")
        {
            warn!("TE headers not set to \"trailers\" are illegal in HTTP/2 requests");
            headers.remove(http::header::TE);
        }
    } else if headers.remove(http::header::TE).is_some() {
        warn!("TE headers illegal in HTTP/2 responses");
    }

    if let http::header::Entry::Occupied(entry) = headers.entry(CONNECTION) {
        warn!(
            "Connection header illegal in HTTP/2: {}",
            CONNECTION.as_str()
        );
        // A `Connection` header may have a comma-separated list of names of other headers that
        // are meant for only this specific connection.
        //
        // Iterate these names and remove them as headers. Connection-specific headers are
        // forbidden in HTTP2, as that information has been moved into frame types of the h2
        // protocol.
        let (_, values) = entry.remove_entry_mult();
        let values: Vec<_> = values.collect();
        for header in values {
            if let Ok(header_contents) = header.to_str() {
                for name in header_contents.split(',') {
                    let name = name.trim();
                    headers.remove(name);
                }
            }
        }
    }
}

// body adapters used by both Client and Server

pin_project! {
    pub(crate) struct PipeToSendStream<S>
    where
        S: Body,
    {
        body_tx: SendStream<SendBuf<S::Data>>,
        data_done: bool,
        // FERRUM PATCH 002: a polled DATA chunk (and its end-of-stream flag)
        // waiting for any positive assigned capacity (empty DATA needs none).
        pending_data: Option<(S::Data, bool)>,
        #[pin]
        stream: S,
    }
}

impl<S> PipeToSendStream<S>
where
    S: Body,
{
    fn new(stream: S, tx: SendStream<SendBuf<S::Data>>) -> PipeToSendStream<S> {
        PipeToSendStream {
            body_tx: tx,
            data_done: false,
            pending_data: None,
            stream,
        }
    }

    #[cfg(feature = "client")]
    fn send_reset(self: Pin<&mut Self>, reason: h2::Reason) {
        self.project().body_tx.send_reset(reason);
    }
}

impl<S> Future for PipeToSendStream<S>
where
    S: Body,
    S::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    type Output = crate::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut me = self.project();
        loop {
            // Register for RST_STREAM notification while we wait for the next
            // body chunk or for send capacity, so the task wakes up if the
            // peer resets the stream.
            if let Poll::Ready(reason) = me
                .body_tx
                .poll_reset(cx)
                .map_err(crate::Error::new_body_write)?
            {
                debug!("stream received RST_STREAM: {:?}", reason);
                return Poll::Ready(Err(crate::Error::new_body_write(::h2::Error::from(reason))));
            }

            // FERRUM PATCH 002: a ready chunk must make progress with every
            // legal peer window. Waiting for a fixed minimum can deadlock when
            // the peer advertises a smaller stream window or only one byte of
            // connection capacity remains.
            if let Some((chunk, is_eos)) = me.pending_data.take() {
                while chunk.has_remaining() && me.body_tx.capacity() == 0 {
                    match me.body_tx.poll_capacity(cx) {
                        Poll::Pending => {
                            *me.pending_data = Some((chunk, is_eos));
                            return Poll::Pending;
                        }
                        Poll::Ready(Some(Ok(_))) => {}
                        Poll::Ready(Some(Err(e))) => {
                            return Poll::Ready(Err(crate::Error::new_body_write(e)))
                        }
                        Poll::Ready(None) => {
                            return Poll::Ready(Err(crate::Error::new_body_write(
                                "send stream capacity unexpectedly closed",
                            )));
                        }
                    }
                }
                me.body_tx
                    .send_data(SendBuf::Buf(chunk), is_eos)
                    .map_err(crate::Error::new_body_write)?;
                if is_eos {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }

            // Poll the body before reserving capacity. An idle body must not
            // pin connection window needed by another stream.
            match ready!(me.stream.as_mut().poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if frame.is_data() {
                        let chunk = frame.into_data().unwrap_or_else(|_| unreachable!());
                        let is_eos = me.stream.is_end_stream();
                        trace!(
                            "send body chunk: {} bytes, eos={}",
                            chunk.remaining(),
                            is_eos,
                        );

                        // Reserve only real DATA, so an idle body pins no
                        // window, and reserve all of it: h2 assigns no more
                        // than what is asked for, and patch 005 decides on
                        // the assigned amount. Stock hyper reserves one byte
                        // here, which would read as a one-byte window.
                        me.body_tx.reserve_capacity(chunk.remaining());
                        *me.pending_data = Some((chunk, is_eos));
                        continue;
                    } else if frame.is_trailers() {
                        // no more DATA, so give any capacity back
                        me.body_tx.reserve_capacity(0);
                        me.body_tx
                            .send_trailers(frame.into_trailers().unwrap_or_else(|_| unreachable!()))
                            .map_err(crate::Error::new_body_write)?;
                        return Poll::Ready(Ok(()));
                    } else {
                        trace!("discarding unknown frame");
                        // loop again
                    }
                }
                Some(Err(e)) => return Poll::Ready(Err(me.body_tx.on_user_err(e))),
                None => {
                    // no more frames means we're done here
                    // but at this point, we haven't sent an EOS DATA, or
                    // any trailers, so send an empty EOS DATA.
                    return Poll::Ready(me.body_tx.send_eos_frame());
                }
            }
        }
    }
}

trait SendStreamExt {
    fn on_user_err<E>(&mut self, err: E) -> crate::Error
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>;
    fn send_eos_frame(&mut self) -> crate::Result<()>;
}

impl<B: Buf> SendStreamExt for SendStream<SendBuf<B>> {
    fn on_user_err<E>(&mut self, err: E) -> crate::Error
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let err = crate::Error::new_user_body(err);
        debug!("send body user stream error: {}", err);
        self.send_reset(err.h2_reason());
        err
    }

    fn send_eos_frame(&mut self) -> crate::Result<()> {
        trace!("send body eos");
        self.send_data(SendBuf::None, true)
            .map_err(crate::Error::new_body_write)
    }
}

#[repr(usize)]
enum SendBuf<B> {
    Buf(B),
    Cursor(upgrade::TrackedCursor),
    None,
}

impl<B: Buf> Buf for SendBuf<B> {
    #[inline]
    fn remaining(&self) -> usize {
        match self {
            Self::Buf(b) => b.remaining(),
            Self::Cursor(c) => Buf::remaining(c),
            Self::None => 0,
        }
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        match self {
            Self::Buf(b) => b.chunk(),
            Self::Cursor(c) => c.chunk(),
            Self::None => &[],
        }
    }

    #[inline]
    fn advance(&mut self, cnt: usize) {
        match self {
            Self::Buf(b) => b.advance(cnt),
            Self::Cursor(c) => c.advance(cnt),
            Self::None => {}
        }
    }

    fn chunks_vectored<'data>(&'data self, dst: &mut [IoSlice<'data>]) -> usize {
        match self {
            Self::Buf(b) => b.chunks_vectored(dst),
            Self::Cursor(c) => c.chunks_vectored(dst),
            Self::None => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_connection_headers_multiple_values() {
        let mut headers = HeaderMap::new();
        headers.append(CONNECTION, "x-a".parse().unwrap());
        headers.append(CONNECTION, "x-b, x-c".parse().unwrap());
        headers.insert("x-a", "1".parse().unwrap());
        headers.insert("x-b", "2".parse().unwrap());
        headers.insert("x-c", "3".parse().unwrap());
        headers.insert("x-d", "4".parse().unwrap());

        strip_connection_headers(&mut headers, MessageKind::Request);

        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("x-d"));
    }
}

#[cfg(test)]
mod ferrum_h2_flow_control_progress_tests {
    //! FERRUM PATCH 002 regressions (hyperium/hyper#4212): every positive
    //! amount of assigned send capacity must allow a ready body to progress.
    use bytes::Bytes;
    use http_body_util::Full;

    use super::{PipeToSendStream, SendBuf};

    #[tokio::test]
    async fn body_progresses_with_a_peer_window_below_one_kibibyte() {
        const PEER_STREAM_WINDOW: u32 = 512;
        const BODY_LEN: usize = 2048;

        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let (received_tx, received_rx) = tokio::sync::oneshot::channel::<usize>();

        tokio::spawn(async move {
            let mut builder = h2::server::Builder::new();
            builder.initial_window_size(PEER_STREAM_WINDOW);
            let mut conn = builder
                .handshake::<_, Bytes>(server_io)
                .await
                .expect("server handshake");
            let (request, response) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });

            let _response = response;
            let mut body = request.into_body();
            let mut received = 0;
            while let Some(frame) = body.data().await {
                let data = frame.expect("request DATA");
                received += data.len();
                body.flow_control()
                    .release_capacity(data.len())
                    .expect("release receive capacity");
            }
            let _ = received_tx.send(received);
        });

        let (mut client, conn) = h2::client::Builder::new()
            .handshake::<_, SendBuf<Bytes>>(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let (_response, send) = client
            .send_request(http::Request::post("http://t/body").body(()).unwrap(), false)
            .unwrap();
        let pipe = PipeToSendStream::new(Full::new(Bytes::from(vec![b'B'; BODY_LEN])), send);
        tokio::spawn(pipe);

        let received = tokio::time::timeout(std::time::Duration::from_secs(5), received_rx)
            .await
            .expect("body must make progress with a 512-byte peer stream window")
            .expect("received_rx");
        assert_eq!(received, BODY_LEN);
    }

    #[tokio::test]
    async fn body_uses_the_last_byte_of_connection_capacity() {
        // Leave exactly one byte of the 65535-byte initial connection window.
        const STREAM_A_LEN: usize = 65534;
        const STREAM_B_LEN: usize = 10_000;

        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let (stream_a_full_tx, stream_a_full_rx) = tokio::sync::oneshot::channel::<()>();
        let (first_b_tx, first_b_rx) = tokio::sync::oneshot::channel::<usize>();

        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.expect("server handshake");
            let (req_a, respond_a) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move {
                let _respond_a = respond_a;
                let mut body_a = req_a.into_body();
                let mut received = 0usize;
                while received < STREAM_A_LEN {
                    match body_a.data().await {
                        Some(Ok(f)) => received += f.len(),
                        _ => return,
                    }
                }
                let _ = stream_a_full_tx.send(());
                std::future::pending::<()>().await;
            });
            let (req_b, _respond_b) = conn.accept().await.unwrap().unwrap();
            // Keep the connection driven for the rest of the test.
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut body_b = req_b.into_body();
            if let Some(Ok(first)) = body_b.data().await {
                let _ = first_b_tx.send(first.len());
            }
            std::future::pending::<()>().await;
        });

        let (mut client, conn) = h2::client::Builder::new()
            .handshake::<_, SendBuf<Bytes>>(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // Stream A spends the connection window down to one byte.
        let (_resp_a, mut send_a) = client
            .send_request(http::Request::post("http://t/a").body(()).unwrap(), false)
            .unwrap();
        send_a.reserve_capacity(STREAM_A_LEN);
        let mut sent = 0;
        while sent < STREAM_A_LEN {
            let take = (STREAM_A_LEN - sent).min(16_384);
            send_a
                .send_data(SendBuf::Buf(Bytes::from(vec![b'A'; take])), false)
                .unwrap();
            sent += take;
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), stream_a_full_rx)
            .await
            .expect("stream A must consume all but one byte of connection capacity")
            .expect("stream_a_full_rx");

        // Stream B pipes a 10 KB body against that one byte.
        let mut client = client.ready().await.expect("client ready");
        let (_resp_b, send_b) = client
            .send_request(http::Request::post("http://t/b").body(()).unwrap(), false)
            .unwrap();
        let pipe = PipeToSendStream::new(Full::new(Bytes::from(vec![b'B'; STREAM_B_LEN])), send_b);
        tokio::spawn(pipe);

        let first_b = tokio::time::timeout(std::time::Duration::from_secs(5), first_b_rx)
            .await
            .expect("stream B must use the remaining connection capacity")
            .expect("first_b_rx");
        assert_eq!(first_b, 1);
    }
}
