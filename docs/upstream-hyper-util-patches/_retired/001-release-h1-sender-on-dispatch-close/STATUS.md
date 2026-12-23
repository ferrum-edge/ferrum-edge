# Retired: hyper-util 001 — release an HTTP/1 sender once its dispatcher stops reading

- **Retired with:** the move from vendored hyper 1.10.0 to hyper 1.13.1. hyper-util stays
  vendored at 0.1.21 for patch 002; its `src/client/legacy/client.rs` is the published
  file again.
- **Why it could retire:** the request was stranded inside hyper, not hyper-util
  ([hyperium/hyper#4202](https://github.com/hyperium/hyper/issues/4202)). Since
  [hyperium/hyper#4222](https://github.com/hyperium/hyper/pull/4222) (merge commit
  `97fff93e53f9e6a993f2d6a25d50883b7b8752a7`, shipped in hyper
  [v1.13.0](https://github.com/hyperium/hyper/releases/tag/v1.13.0)) the HTTP/1 dispatcher
  closes its request channel and waits until every send already in progress has been
  published and canceled before it finishes. The request fails as canceled, with the
  request handed back, although hyper-util still holds the sender. That is the outcome this
  patch produced.
- **What keeps an older hyper out:** the gateway pins `hyper` to the exact vendored
  version, and `scripts/verify_dependency_security_chain.py` requires every lockfile that
  builds the gateway to resolve exactly one `hyper`, the vendored copy.
- **Ferrum's own pools:** `src/proxy/h1_send_release.rs` stays. It gives the same guarantee
  for a connection task that is dropped before it finishes, which hyper's drain does not
  cover.
- **Behavioural coverage that stays:** `tests/unit/gateway_core/h1_dispatch_close_tests.rs`
  checks that hyper's HTTP/1 dispatcher drains before it finishes, and
  `backend_accepts_then_rst_returns_502__*` in the functional suite covers the
  reset-at-dispatch shape end to end. hyper-util's own `tests/legacy_client.rs` no longer
  runs in CI: it ran to cover the patched send path, and two of its assertions expect the
  error shape of hyper before 1.13.0.
- **Local cleanup:** the patch's README, issue text and diff were removed from
  `docs/upstream-hyper-util-patches/`; they remain in git history before the hyper 1.13.1
  adoption commit.
