# Retired: hyper 012 — stop re-polling the HTTP/1 write side once the dispatcher is closing

- **Retired with:** the move from vendored hyper 1.10.0 to hyper 1.13.1 (vendored at
  `vendor/hyper-1.13.1-ferrum-patched/`, which then carried patches 001–009 and 014).
- **Why it could retire:** the patch was a backport of
  [hyperium/hyper#4086](https://github.com/hyperium/hyper/pull/4086) (merge commit
  `c6cb906fdcbc3df64fc3fb613be57430e0387e48`, for issue
  [hyperium/hyper#4085](https://github.com/hyperium/hyper/issues/4085)), which shipped in
  hyper [v1.10.1](https://github.com/hyperium/hyper/releases/tag/v1.10.1). The bounded
  `merged_release_hold` (reviewed 2026-12-15, expiring 2027-01-14) closed with this
  adoption, before it expired.
- **Behavioural coverage that stays:** `tests/unit/gateway_core/h1_closing_dispatcher_tests.rs`
  and `h1_unpumped_stalled_upload_closes_the_client_connection_after_the_response` in
  `tests/functional/scripted_backend_tests.rs` (issue #8062).
- **Local cleanup:** the patch's README and diff were removed from
  `docs/upstream-hyper-patches/`; they remain in git history before the hyper 1.13.1
  adoption commit.
