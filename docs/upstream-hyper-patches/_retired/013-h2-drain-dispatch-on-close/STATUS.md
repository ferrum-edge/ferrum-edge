# Retired: hyper 013 — cancel queued HTTP/2 requests before the client dispatcher ends

- **Retired with:** the move from vendored hyper 1.10.0 to hyper 1.13.1 (vendored at
  `vendor/hyper-1.13.1-ferrum-patched/`, which then carried patches 001–009 and 014).
- **Why it could retire:** the patch was a backport of
  [hyperium/hyper#4242](https://github.com/hyperium/hyper/pull/4242) (merge commit
  `5634b91d607ba1b781699765b22f16fd6ec1c8b7`) and the `Receiver::poll_close` helper of
  [hyperium/hyper#4222](https://github.com/hyperium/hyper/pull/4222) (merge commit
  `97fff93e53f9e6a993f2d6a25d50883b7b8752a7`). Both shipped in hyper
  [v1.13.0](https://github.com/hyperium/hyper/releases/tag/v1.13.0). The bounded
  `merged_release_hold` (reviewed 2026-12-22, expiring 2027-01-21) closed with this
  adoption, before it expired.
- **Follow-up change it left out:** [hyperium/hyper#4275](https://github.com/hyperium/hyper/pull/4275)
  arrives with 1.13.0 as well. Ferrum adjusts the error it reports in
  [patch 014](../../014-h2-parked-request-outcome/README.md).
- **Behavioural coverage that stays:** `tests/unit/gateway_core/h2_dispatch_close_tests.rs`.
- **Local cleanup:** the patch's README and diff were removed from
  `docs/upstream-hyper-patches/`; they remain in git history before the hyper 1.13.1
  adoption commit.
