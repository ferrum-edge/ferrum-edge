# Retired: hyper 011 — flush HTTP/1 bytes buffered by the write re-check before yielding

- **Retired with:** the move from vendored hyper 1.10.0 to hyper 1.13.1 (vendored at
  `vendor/hyper-1.13.1-ferrum-patched/`, which then carried patches 001–009 and 014).
- **Why it could retire:** the patch was a backport of
  [hyperium/hyper#4143](https://github.com/hyperium/hyper/pull/4143) (merge commit
  `f660f5bf6eed3fe793f899507ff5bb9e266d4b0d`), which shipped in hyper
  [v1.11.1](https://github.com/hyperium/hyper/releases/tag/v1.11.1). The bounded
  `merged_release_hold` (reviewed 2026-12-13, expiring 2027-01-12) closed with this
  adoption, before it expired.
- **Behavioural coverage that stays:** `tests/unit/gateway_core/h1_write_recheck_flush_tests.rs`
  (issue #7614).
- **Local cleanup:** the patch's README and diff were removed from
  `docs/upstream-hyper-patches/`; they remain in git history before the hyper 1.13.1
  adoption commit.
