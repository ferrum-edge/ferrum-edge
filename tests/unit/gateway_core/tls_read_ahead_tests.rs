//! `TlsReadAheadIo`: whole-record ciphertext reads below rustls. Every test
//! compares against the same bytes read without the wrapper, or counts the
//! reads that reach the transport.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ferrum_edge::proxy::client_write_stall::ClientWriteStallIo;
use ferrum_edge::proxy::tls_read_ahead::{READ_AHEAD_BYTES, RUSTLS_READ_STEP, TlsReadAheadIo};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::relay_shards_tests::test_tls_configs;

/// One answer of a scripted transport. An exhausted script reports EOF.
enum Step {
    Data(Vec<u8>),
    Pending,
    Error(io::ErrorKind),
}

struct Script(VecDeque<Step>);

impl Script {
    fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        Self(steps.into_iter().collect())
    }
}

impl AsyncRead for Script {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let steps = &mut self.get_mut().0;
        match steps.pop_front() {
            Some(Step::Data(mut data)) => {
                let rest = data.split_off(data.len().min(buf.remaining()));
                buf.put_slice(&data);
                if !rest.is_empty() {
                    steps.push_front(Step::Data(rest));
                }
                Poll::Ready(Ok(()))
            }
            Some(Step::Pending) => Poll::Pending,
            Some(Step::Error(kind)) => Poll::Ready(Err(kind.into())),
            None => Poll::Ready(Ok(())),
        }
    }
}

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}

fn poll_once<T: AsyncRead + Unpin>(io: &mut T, room: usize) -> Poll<io::Result<Vec<u8>>> {
    let mut storage = vec![0u8; room];
    let mut buf = ReadBuf::new(&mut storage);
    let mut cx = Context::from_waker(Waker::noop());
    Pin::new(io)
        .poll_read(&mut cx, &mut buf)
        .map_ok(|()| buf.filled().to_vec())
}

/// Reads to the end with the given offers, cycled. Returns the bytes and the
/// terminal: `None` for EOF, else the error kind.
fn drain(steps: Vec<Step>, offers: &[usize]) -> (Vec<u8>, Option<io::ErrorKind>) {
    let mut io = TlsReadAheadIo::new(Script::new(steps));
    let mut got = Vec::new();
    for room in offers.iter().copied().cycle() {
        let held = io.held_bytes();
        match poll_once(&mut io, room) {
            Poll::Ready(Ok(data)) if data.is_empty() => return (got, None),
            Poll::Ready(Ok(data)) => got.extend(data),
            Poll::Ready(Err(err)) => return (got, Some(err.kind())),
            Poll::Pending => assert_eq!(held, 0, "Pending while bytes were held"),
        }
    }
    unreachable!("offers is never empty")
}

#[test]
fn bytes_survive_a_transport_split_at_every_boundary() {
    let sent = payload(3 * RUSTLS_READ_STEP + 57);
    for cut in 0..=sent.len() {
        let mut steps = vec![Step::Data(sent[cut..].to_vec())];
        if cut > 0 {
            steps.insert(0, Step::Pending);
            steps.insert(0, Step::Data(sent[..cut].to_vec()));
        }
        if cut == sent.len() {
            steps.pop();
        }
        let (got, terminal) = drain(steps, &[RUSTLS_READ_STEP]);
        assert!(got == sent, "bytes changed with a split at {cut}");
        assert_eq!(terminal, None);
    }
}

#[test]
fn bytes_survive_coalesced_transports_and_uneven_offers() {
    let sent = payload(5 * READ_AHEAD_BYTES + 11);
    let offers = [
        vec![RUSTLS_READ_STEP],
        vec![1],
        vec![RUSTLS_READ_STEP, 1, 700, RUSTLS_READ_STEP + 1, 5],
        vec![RUSTLS_READ_STEP - 1, 3 * RUSTLS_READ_STEP],
    ];
    for chunk in [1, 5, 1400, RUSTLS_READ_STEP, READ_AHEAD_BYTES, sent.len()] {
        for offers in &offers {
            let steps = sent
                .chunks(chunk)
                .map(|part| Step::Data(part.to_vec()))
                .collect();
            let (got, terminal) = drain(steps, offers);
            assert!(got == sent, "chunk {chunk}, offers {offers:?}");
            assert_eq!(terminal, None);
        }
    }
}

#[test]
fn an_error_or_eof_never_overtakes_held_bytes() {
    let sent = payload(10_000);
    for terminal in [None, Some(io::ErrorKind::ConnectionReset)] {
        let mut steps = vec![Step::Data(sent.clone())];
        steps.extend(terminal.map(Step::Error));
        let (got, seen) = drain(steps, &[RUSTLS_READ_STEP]);
        assert!(got == sent, "bytes before {terminal:?} were lost");
        assert_eq!(seen, terminal);
    }
}

#[test]
fn a_large_offer_and_an_empty_offer_go_straight_through() {
    let sent = payload(3 * READ_AHEAD_BYTES);
    let mut io = TlsReadAheadIo::new(Script::new([Step::Data(sent.clone())]));
    let Poll::Ready(Ok(bulk)) = poll_once(&mut io, 2 * READ_AHEAD_BYTES) else {
        panic!("bulk read did not complete");
    };
    assert_eq!(bulk.len(), 2 * READ_AHEAD_BYTES);
    assert_eq!(io.held_bytes(), 0);

    let Poll::Ready(Ok(small)) = poll_once(&mut io, 100) else {
        panic!("small read did not complete");
    };
    let held = io.held_bytes();
    assert_eq!(small.len() + held, READ_AHEAD_BYTES);
    assert!(matches!(poll_once(&mut io, 0), Poll::Ready(Ok(data)) if data.is_empty()));
    assert_eq!(io.held_bytes(), held);
}

/// The relay-shard handoff moves the raw socket. It must be refused, with
/// nothing lost, while bytes that left the socket are still held.
#[test]
fn detach_is_refused_until_the_held_bytes_are_taken() {
    let sent = payload(10_000);
    let script = Script::new([Step::Data(sent.clone())]);
    let mut io = TlsReadAheadIo::new(ClientWriteStallIo::new(script, 60));
    assert!(io.can_detach());

    let Poll::Ready(Ok(mut got)) = poll_once(&mut io, RUSTLS_READ_STEP) else {
        panic!("first read did not complete");
    };
    assert_eq!(io.held_bytes(), sent.len() - RUSTLS_READ_STEP);
    assert!(!io.can_detach());
    let Err(mut io) = io.try_into_parts() else {
        panic!("detached with bytes still held");
    };

    while io.held_bytes() > 0 {
        let Poll::Ready(Ok(more)) = poll_once(&mut io, RUSTLS_READ_STEP) else {
            panic!("a held read did not complete");
        };
        got.extend(more);
    }
    assert!(got == sent);
    assert!(io.can_detach());
    let Ok((_, timeout)) = io.try_into_parts() else {
        panic!("could not detach with nothing held");
    };
    assert_eq!(timeout, Some(Duration::from_secs(60)));
}

/// A client that negotiates `h2` turns the read-ahead off after the handshake,
/// possibly with bytes already held.
#[test]
fn disabling_delivers_the_held_bytes_and_then_reads_no_further_ahead() {
    let sent = payload(3 * READ_AHEAD_BYTES);
    let mut io = TlsReadAheadIo::new(Script::new([Step::Data(sent.clone())]));
    let Poll::Ready(Ok(mut got)) = poll_once(&mut io, 100) else {
        panic!("first read did not complete");
    };
    assert_eq!(io.held_bytes(), READ_AHEAD_BYTES - 100);
    io.disable();
    loop {
        let held = io.held_bytes();
        let Poll::Ready(Ok(more)) = poll_once(&mut io, RUSTLS_READ_STEP) else {
            panic!("a read did not complete");
        };
        if more.is_empty() {
            break;
        }
        got.extend(more);
        assert!(io.held_bytes() < held || io.held_bytes() == 0);
    }
    assert!(got == sent);
}

/// Idle cost per connection: one empty `Bytes`, which owns no allocation, and
/// a flag.
#[test]
fn the_wrapper_adds_at_most_40_bytes_to_an_idle_connection() {
    assert!(size_of::<TlsReadAheadIo<TcpStream>>() <= size_of::<TcpStream>() + 40);
}

/// Real TLS over pipes that fragment the ciphertext at every pipe size, and
/// records of every size class.
#[tokio::test]
async fn tls_plaintext_survives_fragmented_ciphertext() {
    let (server_config, client_config) = test_tls_configs();
    // `accept` flushes TLS 1.3 tickets before it returns. This client only
    // writes, so over the smallest pipe both sides would wait for each other.
    let mut server_config = (*server_config).clone();
    server_config.send_tls13_tickets = 0;
    let server_config = Arc::new(server_config);
    let writes = [1, 100, 4000, 4096, 10_240, 16_384, 40_000];
    let expected: Vec<u8> = writes.iter().flat_map(|&len| payload(len)).collect();
    for pipe in [7, 1000, 4096, 4097, 10_262, 18_432, 262_144] {
        let (client, server) = tokio::io::duplex(pipe);
        let connector = TlsConnector::from(client_config.clone());
        let writer = tokio::spawn(async move {
            let name = ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(name, client).await.unwrap();
            for len in writes {
                tls.write_all(&payload(len)).await.unwrap();
                tls.flush().await.unwrap();
            }
            tls.shutdown().await.unwrap();
            tls
        });
        let received = async {
            let mut tls = TlsAcceptor::from(server_config.clone())
                .accept(TlsReadAheadIo::new(server))
                .await
                .unwrap();
            let mut got = Vec::new();
            tls.read_to_end(&mut got).await.unwrap();
            writer.await.unwrap();
            got
        };
        let got = tokio::time::timeout(Duration::from_secs(30), received)
            .await
            .unwrap_or_else(|_| panic!("the transfer stalled over a {pipe}-byte pipe"));
        assert!(got == expected, "plaintext changed over a {pipe}-byte pipe");
    }
}

/// Counts the reads that returned bytes from the socket.
struct CountedReads {
    stream: TcpStream,
    reads: Arc<AtomicUsize>,
}

impl AsyncRead for CountedReads {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
        polled
    }
}

impl AsyncWrite for CountedReads {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Socket reads rustls needs for one 10 KiB record that is already queued.
async fn socket_reads_for_one_record<S>(wrap: impl FnOnce(CountedReads) -> S) -> usize
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    const RECORD: usize = 10 * 1024;
    let (server_config, client_config) = test_tls_configs();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut tls = TlsConnector::from(client_config)
            .connect(name, tcp)
            .await
            .unwrap();
        tls.write_all(b"ready").await.unwrap();
        let mut go = [0u8; 2];
        tls.read_exact(&mut go).await.unwrap();
        tls.write_all(&payload(RECORD)).await.unwrap();
        tls.flush().await.unwrap();
        tls
    });

    let (stream, _) = listener.accept().await.unwrap();
    let probe = stream.into_std().unwrap();
    let stream = TcpStream::from_std(probe.try_clone().unwrap()).unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = CountedReads {
        stream,
        reads: Arc::clone(&reads),
    };
    let mut tls = TlsAcceptor::from(server_config)
        .accept(wrap(counted))
        .await
        .unwrap();
    let mut ready = [0u8; 5];
    tls.read_exact(&mut ready).await.unwrap();
    tls.write_all(b"go").await.unwrap();
    tls.flush().await.unwrap();

    // Count only once the whole record is queued, so the reads depend on what
    // rustls asks for and not on how the bytes arrived.
    let mut peeked = vec![0u8; 2 * RECORD];
    tokio::time::timeout(Duration::from_secs(30), async {
        while !matches!(probe.peek(&mut peeked), Ok(queued) if queued > RECORD) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the record never arrived");
    reads.store(0, Ordering::Relaxed);
    let mut got = vec![0u8; RECORD];
    tls.read_exact(&mut got).await.unwrap();
    assert!(got == payload(RECORD));
    drop(client.await.unwrap());
    reads.load(Ordering::Relaxed)
}

#[tokio::test]
async fn one_socket_read_fetches_a_queued_10_kib_record() {
    // The cost being removed. If rustls changes its read step, this wrapper's
    // reason to exist needs another look.
    assert_eq!(socket_reads_for_one_record(|io| io).await, 3);
    assert_eq!(socket_reads_for_one_record(TlsReadAheadIo::new).await, 1);
}
