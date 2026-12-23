# Retired: h3 006 — refuse repeated pseudo-headers, late pseudo-headers, and repeated `host`

- **Retired with:** the move from vendored h3 0.0.8 to h3 0.0.9 (vendored at
  `vendor/h3-0.0.9-ferrum-patched/`, which then carried patches 002–005 only).
- **Why it could retire:** the patch was a backport of
  [hyperium/h3#395](https://github.com/hyperium/h3/pull/395) (merge commit
  `84856726b074ce7711b8c2c610bfdecf22a22e55`) plus the pseudo-header ordering
  check of [hyperium/h3#359](https://github.com/hyperium/h3/pull/359). Both
  shipped in h3 [v0.0.9](https://github.com/hyperium/h3/releases/tag/h3-v0.0.9);
  0.0.9's `src/proto/headers.rs` is a superset of the backport. The bounded
  `merged_release_hold` (reviewed 2026-12-14, expiring 2027-01-13) closed with
  this adoption, before it expired.
- **Behavioural coverage that stays:** upstream's own `--lib headers` tests in the
  vendored crate (run by the `test-vendor-patches` job) and
  `tests/functional/functional_h3_malformed_request_test.rs` (issue #7679).
- **Local cleanup:** the patch's README and diff were removed from
  `docs/upstream-h3-patches/`; they remain in git history before the h3 0.0.9
  adoption commit.
