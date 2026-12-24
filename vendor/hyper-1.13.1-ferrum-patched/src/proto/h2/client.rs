use std::{
    convert::Infallible,
    future::Future,
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use crate::rt::{Read, Write};
use bytes::Bytes;
use futures_channel::mpsc::{Receiver, Sender};
use futures_channel::{mpsc, oneshot};
use futures_core::{ready, FusedFuture, FusedStream, Stream};
use h2::client::{Builder, Connection, SendRequest};
use h2::{RecvStream, SendStream};
use http::{Method, StatusCode};
use pin_project_lite::pin_project;

use super::ping::{Ponger, Recorder};
use super::{ping, PipeToSendStream, SendBuf};
use crate::body::{Body, Incoming as IncomingBody};
use crate::client::dispatch::{Callback, SendWhen, TrySendError};
use crate::common::either::Either;
use crate::common::io::Compat;
use crate::common::time::Time;
use crate::ext::Protocol;
use crate::headers;
use crate::proto::Dispatched;
use crate::rt::bounds::{Http2ClientConnExec, Http2UpgradedExec};
use crate::upgrade::Upgraded;
use crate::{Request, Response};
use h2::client::ResponseFuture;

type ClientRx<B> = crate::client::dispatch::Receiver<Request<B>, Response<IncomingBody>>;

///// An mpsc channel is used to help notify the `Connection` task when *all*
///// other handles to it have been dropped, so that it can shutdown.
type ConnDropRef = mpsc::Sender<Infallible>;

///// A oneshot channel watches the `Connection` task, and when it completes,
///// the "dispatch" task will be notified and can shutdown sooner.
type ConnEof = oneshot::Receiver<Infallible>;

// Our defaults are chosen for the "majority" case, which usually are not
// resource constrained, and so the spec default of 64kb can be too limiting
// for performance.
const DEFAULT_CONN_WINDOW: u32 = 1024 * 1024 * 5; // 5mb
const DEFAULT_STREAM_WINDOW: u32 = 1024 * 1024 * 2; // 2mb
const DEFAULT_MAX_FRAME_SIZE: u32 = 1024 * 16; // 16kb
const DEFAULT_MAX_SEND_BUF_SIZE: usize = 1024 * 1024; // 1mb
const DEFAULT_MAX_HEADER_LIST_SIZE: u32 = 1024 * 16; // 16kb

// The maximum number of concurrent streams that the client is allowed to open
// before it receives the initial SETTINGS frame from the server.
// This default value is derived from what the HTTP/2 spec recommends as the
// minimum value that endpoints advertise to their peers. It means that using
// this value will minimize the chance of the failure where the local endpoint
// attempts to open too many streams and gets rejected by the remote peer with
// the `REFUSED_STREAM` error.
const DEFAULT_INITIAL_MAX_SEND_STREAMS: usize = 100;

#[derive(Clone, Debug)]
pub(crate) struct Config {
    pub(crate) adaptive_window: bool,
    pub(crate) initial_conn_window_size: u32,
    pub(crate) initial_stream_window_size: u32,
    pub(crate) initial_max_send_streams: usize,
    pub(crate) max_frame_size: Option<u32>,
    pub(crate) max_header_list_size: u32,
    pub(crate) keep_alive_interval: Option<Duration>,
    pub(crate) keep_alive_timeout: Duration,
    pub(crate) keep_alive_while_idle: bool,
    pub(crate) max_concurrent_reset_streams: Option<usize>,
    pub(crate) max_send_buffer_size: usize,
    pub(crate) max_pending_accept_reset_streams: Option<usize>,
    pub(crate) max_local_error_reset_streams: Option<usize>,
    pub(crate) header_table_size: Option<u32>,
    pub(crate) max_concurrent_streams: Option<u32>,
    pub(crate) reset_stream_duration: Option<Duration>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            adaptive_window: false,
            initial_conn_window_size: DEFAULT_CONN_WINDOW,
            initial_stream_window_size: DEFAULT_STREAM_WINDOW,
            initial_max_send_streams: DEFAULT_INITIAL_MAX_SEND_STREAMS,
            max_frame_size: Some(DEFAULT_MAX_FRAME_SIZE),
            max_header_list_size: DEFAULT_MAX_HEADER_LIST_SIZE,
            keep_alive_interval: None,
            keep_alive_timeout: Duration::from_secs(20),
            keep_alive_while_idle: false,
            max_concurrent_reset_streams: None,
            max_send_buffer_size: DEFAULT_MAX_SEND_BUF_SIZE,
            max_pending_accept_reset_streams: None,
            max_local_error_reset_streams: Some(1024),
            header_table_size: None,
            max_concurrent_streams: None,
            reset_stream_duration: None,
        }
    }
}

fn new_builder(config: &Config) -> Builder {
    let mut builder = Builder::default();
    builder
        .initial_max_send_streams(config.initial_max_send_streams)
        .initial_window_size(config.initial_stream_window_size)
        .initial_connection_window_size(config.initial_conn_window_size)
        .max_header_list_size(config.max_header_list_size)
        .max_send_buffer_size(config.max_send_buffer_size)
        .max_local_error_reset_streams(config.max_local_error_reset_streams)
        .enable_push(false);
    if let Some(max) = config.max_frame_size {
        builder.max_frame_size(max);
    }
    if let Some(max) = config.max_concurrent_reset_streams {
        builder.max_concurrent_reset_streams(max);
    }
    if let Some(max) = config.max_pending_accept_reset_streams {
        builder.max_pending_accept_reset_streams(max);
    }
    if let Some(size) = config.header_table_size {
        builder.header_table_size(size);
    }
    if let Some(max) = config.max_concurrent_streams {
        builder.max_concurrent_streams(max);
    }
    if let Some(dur) = config.reset_stream_duration {
        builder.reset_stream_duration(dur);
    }
    builder
}

fn new_ping_config(config: &Config) -> ping::Config {
    ping::Config {
        bdp_initial_window: if config.adaptive_window {
            Some(config.initial_stream_window_size)
        } else {
            None
        },
        keep_alive_interval: config.keep_alive_interval,
        keep_alive_timeout: config.keep_alive_timeout,
        keep_alive_while_idle: config.keep_alive_while_idle,
    }
}

pub(crate) async fn handshake<T, B, E>(
    io: T,
    req_rx: ClientRx<B>,
    config: &Config,
    mut exec: E,
    timer: Time,
) -> crate::Result<ClientTask<B, E, T>>
where
    T: Read + Write + Unpin,
    B: Body + 'static,
    B::Data: Send + 'static,
    E: Http2ClientConnExec<B, T> + Clone + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (h2_tx, mut conn) = new_builder(config)
        .handshake::<_, SendBuf<B::Data>>(Compat::new(io))
        .await
        .map_err(crate::Error::new_h2)?;

    // An mpsc channel is used entirely to detect when the
    // 'Client' has been dropped. This is to get around a bug
    // in h2 where dropping all SendRequests won't notify a
    // parked Connection.
    let (conn_drop_ref, conn_drop_rx) = mpsc::channel(1);
    let (cancel_tx, conn_eof) = oneshot::channel();

    let ping_config = new_ping_config(config);

    let (conn, ping) = if ping_config.is_enabled() {
        let pp = conn.ping_pong().expect("conn.ping_pong");
        let (recorder, ponger) = ping::channel(pp, &ping_config, timer.clone());

        let conn: Conn<_, B> = Conn::new(ponger, conn);
        (Either::left(conn), recorder)
    } else {
        (Either::right(conn), ping::disabled())
    };
    let conn: ConnMapErr<T, B> = ConnMapErr {
        conn,
        is_terminated: false,
    };

    exec.execute_h2_future(H2ClientFuture::Task {
        task: Box::pin(ConnTask::new(conn, conn_drop_rx, cancel_tx)),
    });

    Ok(ClientTask {
        ping,
        timer,
        conn_drop_ref,
        conn_eof,
        executor: exec,
        h2_tx,
        req_rx,
        fut_ctx: None,
        closing: None,
        marker: PhantomData,
    })
}

pin_project! {
    struct Conn<T, B>
    where
        B: Body,
    {
        #[pin]
        ponger: Ponger,
        #[pin]
        conn: Connection<Compat<T>, SendBuf<<B as Body>::Data>>,
    }
}

impl<T, B> Conn<T, B>
where
    B: Body,
    T: Read + Write + Unpin,
{
    fn new(ponger: Ponger, conn: Connection<Compat<T>, SendBuf<<B as Body>::Data>>) -> Self {
        Conn { ponger, conn }
    }
}

impl<T, B> Future for Conn<T, B>
where
    B: Body,
    T: Read + Write + Unpin,
{
    type Output = Result<(), h2::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        match this.ponger.poll(cx) {
            Poll::Ready(ping::Ponged::SizeUpdate(wnd)) => {
                this.conn.set_target_window_size(wnd);
                this.conn.set_initial_window_size(wnd)?;
            }
            Poll::Ready(ping::Ponged::KeepAliveTimedOut) => {
                debug!("connection keep-alive timed out");
                return Poll::Ready(Ok(()));
            }
            Poll::Pending => {}
        }

        Pin::new(&mut this.conn).poll(cx)
    }
}

pin_project! {
    struct ConnMapErr<T, B>
    where
        B: Body,
        T: Read,
        T: Write,
        T: Unpin,
    {
        #[pin]
        conn: Either<Conn<T, B>, Connection<Compat<T>, SendBuf<<B as Body>::Data>>>,
        #[pin]
        is_terminated: bool,
    }
}

impl<T, B> Future for ConnMapErr<T, B>
where
    B: Body,
    T: Read + Write + Unpin,
{
    type Output = Result<(), ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();

        if *this.is_terminated {
            return Poll::Pending;
        }
        let polled = this.conn.poll(cx);
        if polled.is_ready() {
            *this.is_terminated = true;
        }
        polled.map_err(|_e| {
            debug!(error = %_e, "connection error");
        })
    }
}

impl<T, B> FusedFuture for ConnMapErr<T, B>
where
    B: Body,
    T: Read + Write + Unpin,
{
    fn is_terminated(&self) -> bool {
        self.is_terminated
    }
}

pin_project! {
    pub struct ConnTask<T, B>
    where
        B: Body,
        T: Read,
        T: Write,
        T: Unpin,
    {
        #[pin]
        drop_rx: Receiver<Infallible>,
        #[pin]
        cancel_tx: Option<oneshot::Sender<Infallible>>,
        #[pin]
        conn: ConnMapErr<T, B>,
    }
}

impl<T, B> ConnTask<T, B>
where
    B: Body,
    T: Read + Write + Unpin,
{
    fn new(
        conn: ConnMapErr<T, B>,
        drop_rx: Receiver<Infallible>,
        cancel_tx: oneshot::Sender<Infallible>,
    ) -> Self {
        Self {
            drop_rx,
            cancel_tx: Some(cancel_tx),
            conn,
        }
    }
}

impl<T, B> Future for ConnTask<T, B>
where
    B: Body,
    T: Read + Write + Unpin,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();

        if !this.conn.is_terminated() && Pin::new(&mut this.conn).poll(cx).is_ready() {
            // ok or err, the `conn` has finished.
            return Poll::Ready(());
        }

        if !this.drop_rx.is_terminated() && Pin::new(&mut this.drop_rx).poll_next(cx).is_ready() {
            // mpsc has been dropped, hopefully polling
            // the connection some more should start shutdown
            // and then close.
            trace!("send_request dropped, starting conn shutdown");
            drop(this.cancel_tx.take().expect("ConnTask Future polled twice"));
        }

        Poll::Pending
    }
}

pin_project! {
    #[project = H2ClientFutureProject]
    pub enum H2ClientFuture<B, T, E>
    where
        B: http_body::Body,
        B: 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        T: Read,
        T: Write,
        T: Unpin,
    {
        Pipe {
            #[pin]
            pipe: PipeMap<B>,
        },
        Send {
            #[pin]
            send_when: SendWhen<B, E>,
        },
        Task {
            // FERRUM PATCH 009: boxed. One connection task is spawned per
            // connection, but inline it set the size of this enum, so every
            // per-request `Pipe` and `Send` task was allocated and copied at
            // the size of the whole h2 connection.
            task: Pin<Box<ConnTask<T, B>>>,
        },
    }
}

impl<B, T, E> Future for H2ClientFuture<B, T, E>
where
    B: http_body::Body + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: Read + Write + Unpin,
    E: Http2UpgradedExec<B::Data>,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> std::task::Poll<Self::Output> {
        let this = self.project();

        match this {
            H2ClientFutureProject::Pipe { pipe } => pipe.poll(cx),
            H2ClientFutureProject::Send { send_when } => send_when.poll(cx),
            H2ClientFutureProject::Task { task } => task.as_mut().poll(cx),
        }
    }
}

struct FutCtx<B>
where
    B: Body,
{
    is_connect: bool,
    is_head: bool,
    eos: bool,
    fut: ResponseFuture,
    // FERRUM PATCH 014: the response, if `fut` has already returned it.
    response: Option<Box<Response<RecvStream>>>,
    body_tx: SendStream<SendBuf<B::Data>>,
    body: B,
    cb: Callback<Request<B>, Response<IncomingBody>>,
    // FERRUM PATCH 004: the request's `Http2BodyWriteTimeout`, if any.
    write_timeout: Option<crate::ext::Http2BodyWriteTimeout>,
    // FERRUM PATCH 007: the request's `Http2BodyDeadline`, if any.
    body_deadline: Option<crate::ext::Http2BodyDeadline>,
}

impl<B: Body> Unpin for FutCtx<B> {}

pub(crate) struct ClientTask<B, E, T>
where
    B: Body,
    E: Unpin,
{
    ping: ping::Recorder,
    // FERRUM PATCH 004: the connection's timer, for request body write
    // timeouts.
    timer: Time,
    conn_drop_ref: ConnDropRef,
    conn_eof: ConnEof,
    executor: E,
    h2_tx: SendRequest<SendBuf<B::Data>>,
    req_rx: ClientRx<B>,
    fut_ctx: Option<FutCtx<B>>,
    closing: Option<crate::Result<Dispatched>>,
    marker: PhantomData<T>,
}

impl<B, E, T> ClientTask<B, E, T>
where
    B: Body + 'static,
    E: Http2ClientConnExec<B, T> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: Read + Write + Unpin,
{
    pub(crate) fn is_extended_connect_protocol_enabled(&self) -> bool {
        self.h2_tx.is_extended_connect_protocol_enabled()
    }
    pub(crate) fn current_max_send_streams(&self) -> usize {
        self.h2_tx.current_max_send_streams()
    }
    pub(crate) fn current_max_recv_streams(&self) -> usize {
        self.h2_tx.current_max_recv_streams()
    }
}

pin_project! {
    pub struct PipeMap<S>
    where
        S: Body,
    {
        #[pin]
        pipe: PipeToSendStream<S>,
        #[pin]
        conn_drop_ref: Option<Sender<Infallible>>,
        #[pin]
        ping: Option<Recorder>,
        cancel_rx: Option<oneshot::Receiver<()>>,
        // FERRUM PATCH 007: the request's absolute body deadline, if any.
        deadline: Option<Pin<Box<dyn crate::rt::Sleep>>>,
    }
}

impl<B> Future for PipeMap<B>
where
    B: http_body::Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> std::task::Poll<Self::Output> {
        let mut this = self.project();

        // Check if the client cancelled the request (e.g. dropped the
        // response future due to a timeout). If so, reset the h2 stream
        // so that a RST_STREAM is sent and flow-control capacity is freed.
        let cancel_result = this.cancel_rx.as_mut().map(|rx| Pin::new(rx).poll(cx));
        match cancel_result {
            Some(Poll::Ready(Ok(()))) => {
                debug!("client request body send cancelled, resetting stream");
                this.pipe.as_mut().send_reset(h2::Reason::CANCEL);
                drop(this.conn_drop_ref.take().expect("Future polled twice"));
                drop(this.ping.take().expect("Future polled twice"));
                return Poll::Ready(());
            }
            Some(Poll::Ready(Err(_))) => {
                // Sender dropped without cancelling (normal response or error).
                // Stop polling the receiver.
                *this.cancel_rx = None;
            }
            Some(Poll::Pending) | None => {}
        }

        // FERRUM PATCH 007: the request's absolute body deadline. Polled here,
        // ahead of the pipe, so it fires whatever the pipe is parked on: the
        // body, or peer flow control with a chunk it cannot yet send.
        if let Some(deadline) = this.deadline.as_mut() {
            if deadline.as_mut().poll(cx).is_ready() {
                debug!("client request body deadline elapsed, resetting stream");
                this.pipe.as_mut().send_reset(h2::Reason::CANCEL);
                drop(this.conn_drop_ref.take().expect("Future polled twice"));
                drop(this.ping.take().expect("Future polled twice"));
                return Poll::Ready(());
            }
        }

        match Pin::new(&mut this.pipe).poll(cx) {
            Poll::Ready(result) => {
                if let Err(_e) = result {
                    debug!("client request body error: {}", _e);
                }
                drop(this.conn_drop_ref.take().expect("Future polled twice"));
                drop(this.ping.take().expect("Future polled twice"));
                return Poll::Ready(());
            }
            Poll::Pending => (),
        }
        Poll::Pending
    }
}

impl<B, E, T> ClientTask<B, E, T>
where
    B: Body + 'static + Unpin,
    B::Data: Send,
    E: Http2ClientConnExec<B, T> + Clone + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: Read + Write + Unpin,
{
    fn poll_pipe(&mut self, f: FutCtx<B>, cx: &mut Context<'_>) {
        let ping = self.ping.clone();

        // A one-shot channel so that send_task can tell pipe_task to
        // reset the stream when the client cancels the request.
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();

        let send_stream = if !f.is_connect {
            if !f.eos {
                // FERRUM PATCH 005: coalesce DATA frames cut from small
                // window increments, bounded by the connection's timer.
                let mut pipe = PipeToSendStream::new(f.body, f.body_tx)
                    .with_coalescing(self.timer.clone());
                if let Some(signal) = f.write_timeout {
                    pipe = pipe.with_write_timeout(super::WriteTimeout::new(
                        signal,
                        self.timer.clone(),
                    ));
                }

                // eagerly see if the body pipe is ready and
                // can thus skip allocating in the executor
                match Pin::new(&mut pipe).poll(cx) {
                    Poll::Ready(_) => (),
                    Poll::Pending => {
                        let conn_drop_ref = self.conn_drop_ref.clone();
                        // keep the ping recorder's knowledge of an
                        // "open stream" alive while this body is
                        // still sending...
                        let ping = ping.clone();

                        // FERRUM PATCH 007: arm the body deadline from the
                        // connection's timer. Extraction already dropped it on
                        // a connection without one.
                        let deadline = f.body_deadline.map(|deadline| {
                            self.timer.sleep(
                                deadline
                                    .deadline()
                                    .saturating_duration_since(self.timer.now()),
                            )
                        });

                        let pipe = PipeMap {
                            pipe,
                            conn_drop_ref: Some(conn_drop_ref),
                            ping: Some(ping),
                            cancel_rx: Some(cancel_rx),
                            deadline,
                        };
                        // Clear send task
                        self.executor
                            .execute_h2_future(H2ClientFuture::Pipe { pipe });
                    }
                }
            }

            None
        } else {
            Some(f.body_tx)
        };

        self.executor.execute_h2_future(H2ClientFuture::Send {
            send_when: SendWhen {
                when: ResponseFutMap {
                    fut: f.fut,
                    response: f.response,
                    is_head: f.is_head,
                    ping: Some(ping),
                    send_stream: Some(send_stream),
                    exec: self.executor.clone(),
                    cancel_tx: Some(cancel_tx),
                },
                call_back: Some(f.cb),
            },
        });
    }
}

pin_project! {
    pub(crate) struct ResponseFutMap<B, E>
    where
        B: Body,
        B: 'static,
    {
        #[pin]
        fut: ResponseFuture,
        // FERRUM PATCH 014: the response, if `fut` has already returned it.
        response: Option<Box<Response<RecvStream>>>,
        is_head: bool,
        ping: Option<Recorder>,
        #[pin]
        send_stream: Option<Option<SendStream<SendBuf<<B as Body>::Data>>>>,
        exec: E,
        cancel_tx: Option<oneshot::Sender<()>>,
    }
}

impl<B: Body + 'static, E> ResponseFutMap<B, E> {
    /// Signal the `pipe_task` to reset the stream (e.g. on client cancellation).
    pub(crate) fn cancel(self: Pin<&mut Self>) {
        if let Some(cancel_tx) = self.project().cancel_tx.take() {
            let _ = cancel_tx.send(());
        }
    }
}

impl<B, E> Future for ResponseFutMap<B, E>
where
    B: Body + 'static,
    E: Http2UpgradedExec<B::Data>,
{
    type Output = Result<Response<crate::body::Incoming>, (crate::Error, Option<Request<B>>)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.as_mut().project();

        let result = match this.response.take() {
            Some(response) => Ok(*response),
            None => ready!(this.fut.poll(cx)),
        };

        let ping = this.ping.take().expect("Future polled twice");
        let send_stream = this.send_stream.take().expect("Future polled twice");

        match result {
            Ok(res) => {
                // record that we got the response headers
                ping.record_non_data();

                let content_length = if *this.is_head {
                    // HEAD Content-Length describes the corresponding GET response body.
                    Some(0)
                } else {
                    headers::content_length_parse_all(res.headers())
                };
                if let (Some(mut send_stream), StatusCode::OK) = (send_stream, res.status()) {
                    if content_length.map_or(false, |len| len != 0) {
                        warn!("h2 connect response with non-zero body not supported");

                        send_stream.send_reset(h2::Reason::INTERNAL_ERROR);
                        return Poll::Ready(Err((
                            crate::Error::new_h2(h2::Reason::INTERNAL_ERROR.into()),
                            None::<Request<B>>,
                        )));
                    }
                    let (parts, recv_stream) = res.into_parts();
                    let mut res = Response::from_parts(parts, IncomingBody::empty());

                    let (pending, on_upgrade) = crate::upgrade::pending();

                    let (h2_up, up_task) = super::upgrade::pair(send_stream, recv_stream, ping);
                    self.exec.execute_upgrade(up_task);
                    let upgraded = Upgraded::new(h2_up, Bytes::new());

                    pending.fulfill(upgraded);
                    res.extensions_mut().insert(on_upgrade);

                    Poll::Ready(Ok(res))
                } else {
                    let res = res.map(|stream| {
                        let ping = ping.for_stream(&stream);
                        IncomingBody::h2(stream, content_length.into(), ping)
                    });
                    Poll::Ready(Ok(res))
                }
            }
            Err(err) => {
                ping.ensure_not_timed_out().map_err(|e| (e, None))?;

                debug!("client response error: {}", err);
                Poll::Ready(Err((crate::Error::new_h2(err), None::<Request<B>>)))
            }
        }
    }
}

impl<B, E, T> Future for ClientTask<B, E, T>
where
    B: Body + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    E: Http2ClientConnExec<B, T> + Clone + Unpin,
    T: Read + Write + Unpin,
{
    type Output = crate::Result<Dispatched>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.closing.is_none() {
            let res = ready!(self.poll_dispatch(cx));
            self.closing = Some(res);
        }
        ready!(self.req_rx.poll_close(cx));
        Poll::Ready(self.closing.take().expect("Future polled twice"))
    }
}

impl<B, E, T> ClientTask<B, E, T>
where
    B: Body + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    E: Http2ClientConnExec<B, T> + Clone + Unpin,
    T: Read + Write + Unpin,
{
    /// FERRUM PATCH 014: settles a request that h2 already holds when its
    /// connection stops taking requests.
    ///
    /// h2 writes the request's HEADERS as soon as a stream slot frees up,
    /// possibly before this task runs again. So neither a canceled error nor
    /// the connection's own error may be reported for it: a caller reads the
    /// first, and a graceful `GOAWAY`, as proof that the peer did not process
    /// the request, and may send it again. The stream's own outcome says what
    /// is known: the response, or an error that includes the one real proof, a
    /// `GOAWAY` whose last stream ID excludes this stream.
    fn settle_handed_off(&mut self, mut f: FutCtx<B>, cx: &mut Context<'_>) {
        let outcome = match Pin::new(&mut f.fut).poll(cx) {
            Poll::Ready(Ok(response)) => {
                f.response = Some(Box::new(response));
                self.poll_pipe(f, cx);
                return;
            }
            Poll::Ready(Err(err)) => crate::Error::new_h2(err),
            // The peer stopped taking new streams without refusing this one.
            // Dropping its handles cancels it, whether or not it was opened.
            Poll::Pending => crate::Error::new_h2(::h2::Error::from(::h2::Reason::CANCEL)),
        };
        let error = match self.ping.ensure_not_timed_out() {
            Ok(()) => outcome,
            Err(timed_out) => timed_out,
        };
        f.cb.send(Err(TrySendError {
            error,
            message: None,
        }));
    }

    fn poll_dispatch(&mut self, cx: &mut Context<'_>) -> Poll<crate::Result<Dispatched>> {
        loop {
            match ready!(self.h2_tx.poll_ready(cx)) {
                Ok(()) => (),
                Err(err) => {
                    // A request may be parked in fut_ctx waiting for its
                    // stream to open. Settle it here instead of letting it
                    // fall through to Callback::drop, which reports a
                    // misleading DispatchGone user error.
                    if let Some(f) = self.fut_ctx.take() {
                        self.settle_handed_off(f, cx);
                    }
                    self.ping.ensure_not_timed_out()?;
                    let graceful = err.reason() == Some(::h2::Reason::NO_ERROR);
                    return if graceful {
                        trace!("connection gracefully shutdown");
                        Poll::Ready(Ok(Dispatched::Shutdown))
                    } else {
                        Poll::Ready(Err(crate::Error::new_h2(err)))
                    };
                }
            }

            // If we were waiting on pending open
            // continue where we left off.
            if let Some(f) = self.fut_ctx.take() {
                self.poll_pipe(f, cx);
                continue;
            }

            match self.req_rx.poll_recv(cx) {
                Poll::Ready(Some((req, cb))) => {
                    // check that future hasn't been canceled already
                    if cb.is_canceled() {
                        trace!("request callback is canceled");
                        continue;
                    }
                    let (head, body) = req.into_parts();
                    let mut req = ::http::Request::from_parts(head, ());
                    super::strip_connection_headers(req.headers_mut(), super::MessageKind::Request);
                    if let Some(len) = body.size_hint().exact() {
                        if len != 0 || headers::method_has_defined_payload_semantics(req.method()) {
                            headers::set_content_length_if_missing(req.headers_mut(), len);
                        }
                    }

                    let is_connect = req.method() == Method::CONNECT;
                    let is_head = req.method() == Method::HEAD;
                    let eos = body.is_end_stream();

                    if is_connect
                        && headers::content_length_parse_all(req.headers())
                            .map_or(false, |len| len != 0)
                    {
                        debug!("h2 connect request with non-zero body not supported");
                        cb.send(Err(TrySendError {
                            error: crate::Error::new_user_invalid_connect(),
                            message: None,
                        }));
                        continue;
                    }

                    if let Some(protocol) = req.extensions_mut().remove::<Protocol>() {
                        req.extensions_mut().insert(protocol.into_inner());
                    }

                    // FERRUM PATCH 004: a body write timeout needs the
                    // connection's timer. Without one, fail the request rather
                    // than send a body that nothing bounds.
                    let write_timeout = req
                        .extensions_mut()
                        .remove::<crate::ext::Http2BodyWriteTimeout>();
                    if write_timeout.is_some() && matches!(self.timer, Time::Empty) {
                        debug!("h2 body write timeout requested without a timer");
                        cb.send(Err(TrySendError {
                            error: crate::Error::new_body_write(
                                "HTTP/2 body write timeout requires a timer",
                            ),
                            message: None,
                        }));
                        continue;
                    }

                    // FERRUM PATCH 007: an absolute body deadline is armed from
                    // the connection's timer; without one it is ignored.
                    let body_deadline = req
                        .extensions_mut()
                        .remove::<crate::ext::Http2BodyDeadline>()
                        .filter(|_| !matches!(self.timer, Time::Empty));

                    #[cfg(test)]
                    let pause = req
                        .extensions_mut()
                        .remove::<ferrum_parked_request_tests::HandOffPause>();

                    let (fut, body_tx) = match self.h2_tx.send_request(req, !is_connect && eos) {
                        Ok(ok) => ok,
                        Err(err) => {
                            debug!("client send request error: {}", err);
                            cb.send(Err(TrySendError {
                                error: crate::Error::new_h2(err),
                                message: None,
                            }));
                            continue;
                        }
                    };

                    #[cfg(test)]
                    if let Some(pause) = pause {
                        pause.wait();
                    }

                    let f = FutCtx {
                        is_connect,
                        is_head,
                        eos,
                        fut,
                        response: None,
                        body_tx,
                        body,
                        cb,
                        write_timeout,
                        body_deadline,
                    };

                    // Check poll_ready() again.
                    // If the call to send_request() resulted in the new stream being pending open
                    // we have to wait for the open to complete before accepting new requests.
                    match self.h2_tx.poll_ready(cx) {
                        Poll::Pending => {
                            // Save Context
                            self.fut_ctx = Some(f);
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(())) => (),
                        Poll::Ready(Err(_)) => {
                            // FERRUM PATCH 014: the connection's error says
                            // nothing about a request that h2 already holds.
                            self.settle_handed_off(f, cx);
                            continue;
                        }
                    }
                    self.poll_pipe(f, cx);
                }

                Poll::Ready(None) => {
                    trace!("client::dispatch::Sender dropped");
                    return Poll::Ready(Ok(Dispatched::Shutdown));
                }

                Poll::Pending => match ready!(Pin::new(&mut self.conn_eof).poll(cx)) {
                    // As of Rust 1.82, this pattern is no longer needed, and emits a warning.
                    // But we cannot remove it as long as MSRV is less than that.
                    #[allow(unused)]
                    Ok(never) => match never {},
                    Err(_conn_is_eof) => {
                        trace!("connection task is closed, closing dispatch task");
                        return Poll::Ready(Ok(Dispatched::Shutdown));
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod ferrum_client_conn_task_box_tests {
    //! FERRUM PATCH 009 regression: the per-request client tasks (`Pipe`,
    //! `Send`) must not be sized by the per-connection task (`Task`).
    use std::io;
    use std::mem::size_of;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use http_body_util::Full;

    use super::{ConnTask, H2ClientFuture, PipeMap, SendWhen};

    /// An I/O type that only has to satisfy the bounds of the types measured.
    struct NoIo;

    impl crate::rt::Read for NoIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: crate::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl crate::rt::Write for NoIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[test]
    fn per_request_tasks_are_not_sized_by_the_connection_task() {
        type Body = Full<Bytes>;

        let spawned = size_of::<H2ClientFuture<Body, NoIo, ()>>();
        let connection = size_of::<ConnTask<NoIo, Body>>();
        let per_request = size_of::<PipeMap<Body>>().max(size_of::<SendWhen<Body, ()>>());

        // Stored inline, the connection task is a lower bound on the size of
        // the enum, so this fails if it is ever held inline again.
        assert!(
            spawned < connection,
            "spawned future {spawned} bytes must not hold the {connection}-byte connection task inline"
        );
        // What the executor allocates and copies for every request is the
        // largest per-request variant plus the enum tag.
        assert!(
            spawned <= per_request + 2 * size_of::<usize>(),
            "spawned future {spawned} bytes, per-request tasks {per_request} bytes"
        );
    }
}

#[cfg(test)]
mod ferrum_parked_request_tests {
    //! FERRUM PATCH 014: a request that h2 already holds when its connection
    //! stops taking requests gets its own stream's outcome. It is never
    //! reported as canceled or with the connection's error.
    use std::error::Error as _;
    use std::future::{poll_fn, Future};
    use std::pin::pin;
    use std::sync::{mpsc, Arc, Mutex};
    use std::task::Poll;
    use std::time::Duration;

    use bytes::Bytes;
    use http_body_util::Empty;

    use crate::common::io::Compat;

    const WAIT: Duration = Duration::from_secs(5);

    #[derive(Clone)]
    struct TokioExecutor;

    impl<F> crate::rt::Executor<F> for TokioExecutor
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        fn execute(&self, fut: F) {
            tokio::spawn(fut);
        }
    }

    enum End {
        /// The transport closes with no `GOAWAY`.
        Transport,
        /// `GOAWAY(NO_ERROR)` whose last stream ID is the first request's.
        Refused,
        /// The first `GOAWAY(NO_ERROR)` of a graceful shutdown, which does
        /// not exclude any stream, and then the first response, which frees
        /// the slot the second request waits for.
        Graceful,
    }

    /// Fills the peer's only stream slot, parks a second request, ends the
    /// connection as `end` says, and returns the second request's error.
    async fn parked_request_error(end: End) -> crate::Error {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .max_concurrent_streams(1)
                .handshake::<_, Bytes>(server_io)
                .await
                .expect("server handshake");
            let (_first, mut respond) = conn.accept().await.expect("a request").expect("accepted");
            let _ = accepted_tx.send(());
            // Keep answering SETTINGS until the second request is parked.
            {
                let mut parked = pin!(parked_rx);
                poll_fn(|cx| {
                    if parked.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(());
                    }
                    let _ = conn.poll_closed(cx);
                    Poll::Pending
                })
                .await;
            }
            match end {
                End::Transport => return,
                End::Refused => conn.abrupt_shutdown(h2::Reason::NO_ERROR),
                End::Graceful => {
                    conn.graceful_shutdown();
                    respond
                        .send_response(http::Response::new(()), true)
                        .expect("answer the first request");
                }
            }
            let _ = poll_fn(|cx| conn.poll_closed(cx)).await;
        });

        let (mut sender, conn) = crate::client::conn::http2::Builder::new(TokioExecutor)
            // Learn the peer's limit before the second request is sent.
            .initial_max_send_streams(1)
            .handshake::<_, Empty<Bytes>>(Compat::new(client_io))
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = || {
            http::Request::get("http://t/")
                .body(Empty::<Bytes>::new())
                .expect("request")
        };
        let _first = tokio::spawn(sender.send_request(request()));
        tokio::time::timeout(WAIT, accepted_rx)
            .await
            .expect("the first request arrives")
            .expect("server task");

        let mut second = pin!(sender.send_request(request()));
        // Give the connection time to take the second request and park it.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), second.as_mut())
                .await
                .is_err(),
            "the second request waits for the only stream slot"
        );
        parked_tx.send(()).expect("server task");
        tokio::time::timeout(WAIT, second)
            .await
            .expect("the parked request fails when its connection ends")
            .expect_err("the connection ended")
    }

    fn source<E: std::error::Error + 'static>(err: &crate::Error) -> &E {
        assert!(
            !err.is_canceled(),
            "canceled claims it was never sent: {err:?}"
        );
        assert!(!err.is_user(), "the caller did nothing wrong: {err:?}");
        err.source()
            .and_then(|source| source.downcast_ref::<E>())
            .unwrap_or_else(|| panic!("not the stream's own error: {err:?}"))
    }

    #[tokio::test]
    async fn a_lost_transport_is_reported_as_one() {
        let err = parked_request_error(End::Transport).await;
        // `crate::Error::new_h2` takes the I/O error out of the `h2::Error`.
        source::<std::io::Error>(&err);
    }

    #[tokio::test]
    async fn a_goaway_that_excludes_the_stream_is_reported_as_a_refusal() {
        let err = parked_request_error(End::Refused).await;
        let source = source::<h2::Error>(&err);
        assert!(source.is_go_away() && source.is_remote(), "{err:?}");
        assert_eq!(source.reason(), Some(h2::Reason::NO_ERROR));
    }

    #[tokio::test]
    async fn a_goaway_that_does_not_exclude_the_stream_proves_nothing() {
        let err = parked_request_error(End::Graceful).await;
        let source = source::<h2::Error>(&err);
        assert!(!source.is_go_away() && !source.is_remote(), "{err:?}");
        assert_eq!(source.reason(), Some(h2::Reason::CANCEL));
    }

    /// A request extension that stops the dispatch task right after it handed
    /// the request to h2, until the test lets it go on.
    #[derive(Clone)]
    pub(super) struct HandOffPause(Arc<Mutex<mpsc::Receiver<()>>>);

    impl HandOffPause {
        pub(super) fn wait(self) {
            tokio::task::block_in_place(|| {
                self.0
                    .lock()
                    .expect("only the dispatch task waits")
                    .recv_timeout(WAIT)
                    .expect("the peer lets the dispatch task go on");
            });
        }
    }

    /// Sends a ping and drives `conn` until the client has answered it, which
    /// it does after it has read everything `conn` wrote before the ping.
    async fn round_trip(
        conn: &mut h2::server::Connection<tokio::io::DuplexStream, Bytes>,
        ping: &mut h2::PingPong,
    ) {
        ping.send_ping(h2::Ping::opaque())
            .expect("one ping at a time");
        poll_fn(|cx| {
            let _ = conn.poll_closed(cx);
            ping.poll_pong(cx)
        })
        .await
        .expect("the client answers the ping");
    }

    /// The outcome of a request whose dispatch task was stopped right after
    /// the handoff to h2. Meanwhile the peer got the request, answered it if
    /// `answer` is set, and sent `GOAWAY(NO_ERROR)` frames that include it.
    async fn outcome_after_a_goaway(
        answer: bool,
    ) -> crate::Result<http::Response<crate::body::Incoming>> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (go_on, paused) = mpsc::channel();
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io)
                .await
                .expect("server handshake");
            let mut ping = conn.ping_pong().expect("the first call");
            let (_request, mut respond) =
                conn.accept().await.expect("a request").expect("accepted");
            // The stream stays open, or h2 would close the idle connection
            // before the client has answered the second ping.
            let _body = answer.then(|| {
                let response = http::Response::builder()
                    .status(http::StatusCode::ACCEPTED)
                    .body(())
                    .expect("response");
                respond.send_response(response, false).expect("answer")
            });
            round_trip(&mut conn, &mut ping).await;
            conn.graceful_shutdown();
            round_trip(&mut conn, &mut ping).await;
            go_on.send(()).expect("the dispatch task waits");
            let _ = poll_fn(|cx| conn.poll_closed(cx)).await;
        });

        let (mut sender, conn) = crate::client::conn::http2::Builder::new(TokioExecutor)
            .handshake::<_, Empty<Bytes>>(Compat::new(client_io))
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::post("http://t/")
            .extension(HandOffPause(Arc::new(Mutex::new(paused))))
            .body(Empty::<Bytes>::new())
            .expect("request");
        tokio::time::timeout(2 * WAIT, sender.send_request(request))
            .await
            .expect("the request has an outcome")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_goaway_right_after_the_handoff_proves_nothing() {
        let err = outcome_after_a_goaway(false)
            .await
            .expect_err("the connection takes no more requests");
        let source = source::<h2::Error>(&err);
        assert!(!source.is_go_away() && !source.is_remote(), "{err:?}");
        assert_eq!(source.reason(), Some(h2::Reason::CANCEL));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_response_that_arrived_before_the_goaway_is_delivered() {
        let response = outcome_after_a_goaway(true)
            .await
            .expect("the peer answered before it closed");
        assert_eq!(response.status(), http::StatusCode::ACCEPTED);
    }
}
