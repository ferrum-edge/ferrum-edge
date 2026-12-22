//! Request DATA relayed to a native HTTP/3 backend is batched from the chunks
//! the client has already delivered, never by waiting for more.
//!
//! The first group drives the production batching rule (`H3UploadBatch` and
//! `may_join_batch`) over a scripted client. The structural test pins that the
//! three relay loops use it and send a batch before they handle the read that
//! ended it. On-the-wire proof: `functional_h3_upload_*` in
//! `functional_protocol_h3_request_body_test.rs`.

use std::collections::VecDeque;

use bytes::Bytes;
use ferrum_edge::_test_support::H3RequestBodyLength;
use ferrum_edge::http3::upload_batch::{H3_UPLOAD_BATCH_MAX_BYTES, H3UploadBatch, may_join_batch};

const CLIENT: &str = include_str!("../../../src/http3/client.rs");
const SERVER: &str = include_str!("../../../src/http3/server.rs");

/// One poll of the scripted client.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Read {
    Data(Bytes),
    End,
    Reset,
}

fn data(len: usize, fill: u8) -> Read {
    Read::Data(Bytes::from(vec![fill; len]))
}

/// What one relay pass did with the reads that were ready.
#[derive(Debug)]
struct Relayed {
    /// The one write the backend got.
    sent: Bytes,
    /// The read that ended the batch, to be handled after the write.
    carried: Option<Read>,
    /// Reads left with the client.
    unread: usize,
    total: usize,
}

/// Batch `first` with the `ready` reads, under a declared length and a body
/// ceiling. Running out of `ready` is the client having nothing more yet.
fn relay(first: Bytes, ready: &[Read], declared: Option<u64>, max_body_bytes: usize) -> Relayed {
    let mut ready: VecDeque<Read> = ready.iter().cloned().collect();
    let mut length = H3RequestBodyLength::new(declared);
    length.on_data(first.len()).expect("the first chunk fits");
    let mut total = first.len();
    let mut batch = H3UploadBatch::new(first);
    let carried = batch.top_up(
        || ready.pop_front(),
        |read, room| match read {
            Read::Data(chunk)
                if may_join_batch(chunk.len(), room, &mut length, &mut total, max_body_bytes) =>
            {
                Ok(chunk)
            }
            read => Err(read),
        },
    );
    Relayed {
        sent: batch.into_bytes(),
        carried,
        unread: ready.len(),
        total,
    }
}

#[test]
fn ready_chunks_merge_in_order_and_an_idle_client_flushes_the_batch() {
    let relayed = relay(
        Bytes::from_static(b"one "),
        &[
            Read::Data(Bytes::from_static(b"two ")),
            Read::Data(Bytes::from_static(b"three")),
        ],
        None,
        0,
    );
    assert_eq!(relayed.sent, "one two three");
    assert_eq!(relayed.carried, None);
    assert_eq!(relayed.total, 13);
}

#[test]
fn a_lone_chunk_is_sent_as_it_arrived_without_a_copy() {
    let chunk = Bytes::from(vec![7u8; 1_400]);
    let source = chunk.as_ptr();
    let relayed = relay(chunk, &[], None, 0);
    assert_eq!(relayed.sent.len(), 1_400);
    assert_eq!(
        relayed.sent.as_ptr(),
        source,
        "a lone chunk must not be copied"
    );

    // The end of the body right behind it does not force a copy either.
    let chunk = Bytes::from(vec![7u8; 1_400]);
    let source = chunk.as_ptr();
    let relayed = relay(chunk, &[Read::End], None, 0);
    assert_eq!(relayed.sent.as_ptr(), source);
    assert_eq!(relayed.carried, Some(Read::End));
}

#[test]
fn a_batch_never_exceeds_its_cap() {
    let packets: Vec<Read> = std::iter::repeat_n(data(1_400, 1), 64).collect();
    let relayed = relay(Bytes::from(vec![0u8; 1_400]), &packets, None, 0);
    let whole_chunks = H3_UPLOAD_BATCH_MAX_BYTES / 1_400;
    assert_eq!(relayed.sent.len(), whole_chunks * 1_400);
    // The chunk that did not fit is carried whole, and nothing behind it is read.
    assert_eq!(relayed.carried, Some(data(1_400, 1)));
    assert_eq!(relayed.unread, 64 - whole_chunks);
    assert_eq!(relayed.total, relayed.sent.len());

    // A batch that is exactly full, and a first chunk larger than the cap, stop
    // reading at once.
    for len in [H3_UPLOAD_BATCH_MAX_BYTES, H3_UPLOAD_BATCH_MAX_BYTES + 1] {
        let relayed = relay(Bytes::from(vec![0u8; len]), &[data(1, 1)], None, 0);
        assert_eq!(relayed.sent.len(), len);
        assert_eq!((relayed.carried, relayed.unread), (None, 1));
    }
}

#[test]
fn an_overrun_ends_the_batch_before_any_of_its_bytes_and_is_not_accounted() {
    for (case, declared, max_body_bytes) in [
        ("declared content-length", Some(2_500), 0),
        ("request-body ceiling", None, 2_500),
    ] {
        let relayed = relay(
            Bytes::from(vec![0u8; 1_000]),
            &[data(1_000, 1), data(1_000, 2), data(1_000, 3)],
            declared,
            max_body_bytes,
        );
        assert_eq!(relayed.sent.len(), 2_000, "{case}");
        assert!(
            !relayed.sent.contains(&2),
            "{case}: the overrun was batched"
        );
        // Handed back whole, so the loop's own check refuses it and answers.
        assert_eq!(relayed.carried, Some(data(1_000, 2)), "{case}");
        assert_eq!(relayed.unread, 1, "{case}: read past the violation");
        assert_eq!(relayed.total, 2_000, "{case}: the overrun was accounted");
    }

    // Exactly the declared length is not an overrun.
    let relayed = relay(
        Bytes::from(vec![0u8; 1_000]),
        &[data(1_000, 1), Read::End],
        Some(2_000),
        2_000,
    );
    assert_eq!(relayed.sent.len(), 2_000);
    assert_eq!(relayed.carried, Some(Read::End));
}

#[test]
fn an_end_or_a_reset_behind_ready_chunks_is_carried_past_the_batch() {
    for end in [Read::End, Read::Reset] {
        let relayed = relay(
            Bytes::from_static(b"valid "),
            &[Read::Data(Bytes::from_static(b"bytes")), end.clone()],
            None,
            0,
        );
        assert_eq!(relayed.sent, "valid bytes", "{end:?}");
        assert_eq!(relayed.carried, Some(end));
    }
}

#[test]
fn an_empty_chunk_ends_the_batch() {
    // A flood of empty DATA frames must not hold back the bytes before it, and
    // the loop checks the upload bound for each one.
    let relayed = relay(Bytes::from_static(b"x"), &[data(0, 0), data(1, 1)], None, 0);
    assert_eq!(relayed.sent, "x");
    assert_eq!(relayed.carried, Some(data(0, 0)));
    assert_eq!(relayed.unread, 1);
}

/// The body of the item that starts at `start`, with all whitespace removed.
fn squeezed_item(src: &str, start: &str, end: &str) -> String {
    let (_, rest) = src
        .split_once(start)
        .unwrap_or_else(|| panic!("missing {start:?}"));
    let (body, _) = rest
        .split_once(end)
        .unwrap_or_else(|| panic!("unbounded item after {start:?}"));
    body.split_whitespace().collect()
}

/// Every relay loop reads the carried read first, tops its batch up only from
/// reads that are ready, and accounts the batch only after the backend took it.
#[test]
fn every_native_h3_upload_loop_batches_ready_reads_and_accounts_after_the_send() {
    for (source, start, end, probe, send, account) in [
        (
            CLIENT,
            "async fn do_request_streaming_body(",
            "\n    }\n",
            "frontend_stream.recv_data().now_or_never()?",
            "await_h3_upload_write_under_authorization(",
            "bytes_seen.fetch_add(",
        ),
        (
            CLIENT,
            "async fn forward_incoming_body_and_read_response(",
            "\n    }\n",
            "frontend_body.frame().now_or_never()",
            "await_h3_upload_write_under_authorization(",
            "bytes_seen.fetch_add(",
        ),
        (
            SERVER,
            "async fn run_h3_grpc_upload_pump(",
            "\n}\n",
            "frontend_recv.recv_data().now_or_never()?",
            "backend_send.send_data(data)",
            "upload.add_bytes(",
        ),
    ] {
        let relay = squeezed_item(source, start, end);
        let mut at = 0;
        for step in [
            "matchcarried.take(){Some(read)=>read,None=>",
            "carried=batch.top_up(",
            probe,
            "may_join_batch(",
            send,
            "tap.push(",
            account,
        ] {
            at += relay[at..]
                .find(step)
                .unwrap_or_else(|| panic!("{start}: no {step:?} in order"));
        }
    }
}
