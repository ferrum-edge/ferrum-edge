# `recv_data` reports the end of the body for an empty DATA frame

## Summary

`RequestStream::poll_recv_data` returns `Ok(None)` when it receives a DATA frame
with length 0. Callers read `None` as the end of the body, so a valid message
with an empty DATA frame in the middle is cut short.

RFC 9114 §7.2.1 sets no minimum length for a DATA frame, and §4.1 allows a
body to consist of any number of them.

## Reproduction

Send this on a request stream (or as a response):

```text
HEADERS, DATA("a"), DATA(""), DATA("b"), FIN
```

`recv_data` returns `Some("a")`, then `None`. `recv_trailers`, which
applications call next, then receives `DATA("b")` and fails with
`H3_FRAME_UNEXPECTED`. That is a connection error, so all other requests on the
connection fail as well.

## Cause

When no payload is pending, `poll_recv_data` calls `poll_next`. For a DATA frame
it falls through to `poll_data`, which has nothing to return for an empty frame:
`remaining_data` is `Some(0)`, `has_data()` is false, and the result is
`Ok(None)`.

## Expected behaviour

An empty DATA frame carries nothing and does not end the body. `recv_data`
should go on to the next frame and return `None` only at the end of the stream
or at trailers. A long run of empty frames should not occupy a single poll
without limit.
