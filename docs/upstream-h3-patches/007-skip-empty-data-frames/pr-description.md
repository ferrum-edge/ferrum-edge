# Summary

- `RequestStream::poll_recv_data` reads past empty DATA frames instead of
  returning `Ok(None)` for them
- one poll takes at most 64 frames, then wakes its task and returns `Pending`

Fixes #NNN.

# Motivation

RFC 9114 allows a zero-length DATA frame anywhere in a body. `recv_data`
returned `None` for one, which applications read as the end of the body. The
body was cut short, and the following `recv_trailers` met the next DATA frame
and closed the connection with `H3_FRAME_UNEXPECTED`.

FIN, trailers, resets, truncated frames and unexpected frames are handled as
before. The per-poll limit follows the one in `FrameStream::poll_next`.

# Testing

- `cargo test -p h3`

The new tests in `frame.rs` feed raw frames through `RequestStream`: empty DATA
frames first, in the middle, in a row, before FIN and before trailers, a run
longer than the per-poll limit, and errors after an empty frame.
