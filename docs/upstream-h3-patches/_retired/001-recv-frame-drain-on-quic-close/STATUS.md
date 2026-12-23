# Retired: h3 001 — drain buffered frames before propagating QUIC `CONNECTION_CLOSE`

- **Retired with:** the move from vendored h3 0.0.8 to h3 0.0.9 (vendored at
  `vendor/h3-0.0.9-ferrum-patched/`, which then carried patches 002–005 only).
- **Why it could retire:** h3 0.0.9 changed `FrameStream::poll_next` to decode
  frames already buffered in the stream before it polls the transport
  ([hyperium/h3#344](https://github.com/hyperium/h3/pull/344)), and to hand
  buffered `DATA` payload out before polling for more
  ([hyperium/h3#400](https://github.com/hyperium/h3/pull/400)). A HEADERS frame
  that arrived in the same batch as `STREAM(FIN)` and
  `CONNECTION_CLOSE(H3_NO_ERROR)` is therefore decoded before the connection
  error surfaces, which is the behaviour this patch added.
- **Upstream record:** issue [hyperium/h3#338](https://github.com/hyperium/h3/issues/338)
  and PR [hyperium/h3#339](https://github.com/hyperium/h3/pull/339) are still open;
  the release fixed the defect through #344 and #400 instead.
- **Behavioural coverage that stays:** `tests/integration/http3_integration_tests.rs`
  (`h3_buffered_response_survives_graceful_close_race`,
  `h3_goaway_after_complete_body_is_treated_as_graceful`,
  `h3_stream_reset_after_partial_body_is_not_treated_as_graceful`) and
  `tests/functional/scripted_backend_h3_tests.rs`.
- **Local cleanup:** the patch's README, issue draft, PR text, and diff were removed
  from `docs/upstream-h3-patches/`; they remain in git history before the h3 0.0.9
  adoption commit.
