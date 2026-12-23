# Upstream h3 patches

> Governance: tracked in [docs/dependency-policy.md](../dependency-policy.md). Any
> change to `vendor/h3-0.0.9-ferrum-patched/` must regenerate the drift manifest
> (`scripts/update_vendor_integrity.sh`).

Tracks fixes we've drafted for [hyperium/h3](https://github.com/hyperium/h3) that address bugs surfacing in our HTTP/3 backend dispatch path. Each numbered subdirectory is a self-contained patch with the issue draft, PR description, unified diff, and a lifecycle README explaining how to file the upstream artifacts and how to retire the patch when it merges.

## Active patches

| ID | Title | Crate | Status | Tracked by |
|---|---|---|---|---|
| [002](002-extended-connect-websocket-protocol/) | ext: parse `:protocol` tokens ASCII-case-insensitively (h3 0.0.9 ships `Protocol::WEBSOCKET`) | `h3` | Applied (vendored at [`vendor/h3-0.0.9-ferrum-patched/`](../../vendor/h3-0.0.9-ferrum-patched/)) | Ferrum Edge WebSocket-over-HTTP/3 (RFC 9220) support |
| [003](003-peek-buffered-trailers-before-fin/) | stream: peek already-buffered trailers before terminal FIN | `h3` | Applied (vendored at [`vendor/h3-0.0.9-ferrum-patched/`](../../vendor/h3-0.0.9-ferrum-patched/)) | Ferrum Edge delayed-FIN backend trailer preservation (#1948) |
| [004](004-send-stream-stopped-watch/) | quic: observe peer STOP_SENDING without exclusive send-stream access | `h3` | Applied (vendored at [`vendor/h3-0.0.9-ferrum-patched/`](../../vendor/h3-0.0.9-ferrum-patched/)) | Ferrum Edge H3 destination-permit release on per-stream cancel (#3775) |
| [005](005-max-buffered-frame-len/) | frame: configurable ceiling on the declared length of buffered HEADERS/PUSH_PROMISE/SETTINGS frames, narrowing h3 0.0.9's fixed limits | `h3` | Applied (vendored at [`vendor/h3-0.0.9-ferrum-patched/`](../../vendor/h3-0.0.9-ferrum-patched/)) | Ferrum Edge HTTP/3 unauthenticated declared-frame-length OOM (#4261) |
| [007](007-skip-empty-data-frames/) | stream: an empty DATA frame must not end the body | `h3` | Applied (vendored at [`vendor/h3-0.0.9-ferrum-patched/`](../../vendor/h3-0.0.9-ferrum-patched/)) | Ferrum Edge HTTP/3 bodies that contain an empty DATA frame (#8236); follows [hyperium/h3#373](https://github.com/hyperium/h3/pull/373) |

Each `.patch` is a diff against stock `h3` 0.0.9 stacked on the lower-numbered
active patches: apply 002, 003, 004, 005, 007 in order to reproduce the
vendored source (the vendored copy additionally drops upstream's `src/tests/` harness and
its `server::connection::cancellation_tests`, adds a crate-level lint
allow in `src/lib.rs`, and strips one trailing-whitespace hard break from the
crate `README.md` so the repository diff check passes).

## Retired patches

| ID | Title | Retired with | Record |
|---|---|---|---|
| 001 | frame: drain buffered bytes before propagating QUIC connection error | h3 0.0.9 (decode-before-poll, hyperium/h3#344 and #400) | [`_retired/001-recv-frame-drain-on-quic-close/STATUS.md`](_retired/001-recv-frame-drain-on-quic-close/STATUS.md) |
| 006 | headers: refuse repeated pseudo-headers, late pseudo-headers, and repeated `host` | h3 0.0.9 (hyperium/h3#395, #359) | [`_retired/006-reject-malformed-pseudo-header-sections/STATUS.md`](_retired/006-reject-malformed-pseudo-header-sections/STATUS.md) |

## Conventions

Each subdirectory is `NNN-short-kebab-summary/` with:

- `README.md` — Status, links, hand-off steps, and retirement plan
- `issue.md` — Bug report draft for upstream
- `pr-description.md` — PR description draft for upstream (007 has neither draft: upstream already has an issue and a PR for it)
- `<file>.patch` — The unified diff against the pinned upstream version

When a patch is upstreamed and we've bumped past the affected version, move its directory to `_retired/NNN-...` with a STATUS.md noting the merge commit and the local cleanup that closed it out.

## Why this exists

The H3 / QUIC stack is young enough that we hit upstream bugs faster than they release. Vendoring patched crates is sometimes the right call — but vendoring without a written retirement plan creates dead code that nobody knows how to remove. This directory is the retirement plan, written in advance.

See also: [`docs/http3.md`](../http3.md) for the runtime behavior these patches affect.
