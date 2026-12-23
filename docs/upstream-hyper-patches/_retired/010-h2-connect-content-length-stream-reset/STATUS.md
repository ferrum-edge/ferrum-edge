# Retired: hyper 010 — reset only the stream on HTTP/2 CONNECT with nonzero `Content-Length`

- **Retired with:** the move from vendored hyper 1.10.0 to hyper 1.13.1 (vendored at
  `vendor/hyper-1.13.1-ferrum-patched/`, which then carried patches 001–009 and 014).
- **Why it could retire:** [hyperium/hyper#4235](https://github.com/hyperium/hyper/pull/4235)
  (merge commit `88520c3eaea391f8ba49591a84f8439998b76191`) made the same change: the
  server's accept loop continues after it resets the stream. It shipped in hyper
  [v1.13.0](https://github.com/hyperium/hyper/releases/tag/v1.13.0).
- **Behavioural coverage that stays:** `tests/unit/gateway_core/h2_connect_content_length_tests.rs`,
  which replaces the vendored `ferrum_connect_content_length_tests` module and drives the
  same exchange through hyper's public server API. Upstream's own regression is in its
  `tests/server.rs`, which the vendored copy does not retain.
- **Local cleanup:** the patch's README and diff were removed from
  `docs/upstream-hyper-patches/`; they remain in git history before the hyper 1.13.1
  adoption commit.
