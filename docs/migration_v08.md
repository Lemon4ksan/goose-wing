# Migrating from goose-wing v0.7.0 to v0.8.0

This guide covers upgrading Goose projects from `goose-wing v0.7.0` to `v0.8.0`,
composing subsystems with `wing_base` dotted imports, and running the automated
codemod [`scripts/migrate_v07_to_v08.py`](../scripts/migrate_v07_to_v08.py).

## Quick upgrade with the codemod

Run the stdlib-only migration script in `--dry-run`, `--check`, or `--write`
mode against your Goose source tree:

```bash
python3 scripts/migrate_v07_to_v08.py --dry-run path/to/project
python3 scripts/migrate_v07_to_v08.py --check path/to/project
python3 scripts/migrate_v07_to_v08.py --write --backup-ext .bak path/to/project
```

The script is idempotent (a second `--check` exits `0`), writes files atomically
(with optional `--backup-ext` snapshots), skips symlinks pointing outside a
scanned directory, and does four rewrites plus diagnostics:

1. Updates `goose-wing@v0.7.x` import tags to `goose-wing@v0.8.0`.
2. Rewrites `import core from "...goose-wing..."` to `import wing_core from
   "...goose-wing..."` without touching `Lemon4ksan/goose-core@v0.1.0`.
3. Consolidates two or more sourced imports from the same `goose-wing`
   repository (`wing_tls`, `wing_http2`, `wing_dns`, `wing_auth`, `wing_h1`,
   `wing_spar`, `wing_core`) onto one `wing_base` anchor with dotted subsystem
   imports (`wing_base.tls`, `wing_base.http2`, `wing_base.dns`, etc.).
4. Rewrites `wing_server::parse_http1_request_line` /
   `wing_server::RequestTargetMode` to `wing_wire::*` and single-cell
   `wing_security::{GcraConfig,GcraCell,GcraDecision,new_gcra_config,gcra_check,gcra_peek,gcra_penalize,gcra_reset}`
   to `wing_core::*` in code tokens only when every reference in the file can be
   migrated together (retaining transitional `wing_security` calls if `.wait_ns`
   is read, since `wing_core::GcraDecision` uses `retry_after_ns`).
5. Emits `[advisory]` messages when code handles `TlsBackendStatus.Closed`
   without `TlsBackendStatus.UnexpectedEof`, reads legacy `.wait_ns`, or uses
   transitional `wing_server` / `wing_security` aliases without local `wire` /
   `core` aliases.

## Old to new reference table

### Root entrypoints and imports

| v0.7.0 | v0.8.0 | Notes |
| :--- | :--- | :--- |
| `import wing from "...goose-wing@v0.7.0";` | `import wing from "...goose-wing@v0.8.0";` | Umbrella root (all 237+ modules); unchanged API |
| `import core from "...goose-wing@v0.7.0";` | `import wing_core from "...goose-wing@v0.8.0";` | Avoids collision with `goose-core`'s `core/` directory (`core.goose` kept internally) |
| Two sourced roots (`wing_tls` + `wing_http2`) | `import wing_base from "...@v0.8.0";` + `import wing_base.tls;` + `import wing_base.http2;` | Fixes Goose `same root` error using single-repo dotted imports |
| `wing_dns` (required `crypto` and `url`) | `import wing_dns from "...@v0.8.0";` (only `goose_core`) | Detached from `goose-crypto`, `goose-url`, and `core.compress`; 1 C shim (`shim/core_base.c`) |
| `rfc` (required `crypto`) | `import rfc from "...@v0.8.0";` (`goose_core` + `url`) | Zero `goose-crypto` dependency |

### Relocated and updated symbols

| v0.7.0 | v0.8.0 | Compatibility |
| :--- | :--- | :--- |
| `server::parse_http1_request_line` (`server/h1_codec.goose`) | `wire::parse_http1_request_line` (`wire/h1.goose`) | Transitional `server::parse_http1_request_line` kept in v0.8 |
| `server::RequestTargetMode` (`server/h1_codec.goose`) | `wire::RequestTargetMode` (`wire/h1.goose`) | Transitional `server::RequestTargetMode` kept in v0.8 |
| `security::new_gcra_config`, `GcraConfig`, `GcraCell`, `GcraDecision`, `gcra_check`, `gcra_peek`, `gcra_penalize`, `gcra_reset` | `core::new_gcra_config`, `GcraConfig`, `GcraCell`, `GcraDecision`, `gcra_check`, `gcra_peek`, `gcra_penalize`, `gcra_reset` (`core/gcra.goose`, `core/time/gcra.goose`) | Transitional `security::*` kept in v0.8; `core::GcraDecision` uses `retry_after_ns` (no `wait_ns` field); `GatewayRateLimiter` and `EdgeRateLimiter` remain in `security/gcra.goose` |
| `TlsBackendStatus.Error` on raw TCP FIN without `close_notify` | `TlsBackendStatus.UnexpectedEof` (RFC 8446 Section 6.1) | Behavioral change: update exhaustive `match` blocks on `TlsBackendStatus` |
| `wing_tcp_last_error`: `EMFILE`/`ENOBUFS`/`ENOMEM` -> `12`, `ECONNABORTED` -> `104` | Distinct errno codes (`24` `EMFILE`, `105` `ENOBUFS`, `12` `ENOMEM`, `103` `ECONNABORTED`, `104` `ECONNRESET`) | Behavioral change if tests asserted `12` for `EMFILE` |
| `wing_epoll_wait_impl` returned `0` on `EINTR` / `EBADF` | Returns `-4` on `EINTR` and `-1` on other errors (`EBADF`, etc.) | Behavioral change: check `< 0` rather than treating `0` as timeout-only |
| `net::batch_recv_messages(queue, fd)` (blocked 10 ms) | `net::batch_recv_messages(queue, fd, timeout_ms: u32 = 0)` | Default `timeout_ms` changed from `10` to `0` (non-blocking) |
| UDP IPv4 `recvfrom`/`sendto_ip4`/`sendmmsg`/`recvmmsg` network byte order | Host byte order (matches `0x7F000001` documented in `net/udp.goose`) | Behavioral change: pass host-order `u32` IPv4 addresses |
| `net::tcp_set_incoming_cpu` gated by `WING_INCOMING_CPU` env | Always active; accepts `-1` to clear affinity | Behavioral change: no env var required |
| HPACK `ENHANCE_YOUR_CALM` mid-block left partial table state | Returns `rfc::H2_ERR_COMPRESSION_ERROR` and rolls back table (RFC 9113 Section 4.3) | Behavioral change: prevents dynamic table desync |

## Composing subsystems with `wing_base`

Goose does not support subdirectories in remote `owner/repo@ref` package specs,
and two sourced imports pointing at the same repository root fail with `same
root`. In `v0.8.0`, anchor once on `wing_base` (a thin zero-global, zero-crypto
root) and import only the subsystems you need with dotted module paths:

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing_base from "github.com/Lemon4ksan/goose-wing@v0.8.0";
import wing_base.dns;
import wing_base.tls;
import wing_base.http2;
import wing_base.wire;
import wing_base.core.gcra;

namespace core = wing_core;
namespace dns = wing_dns;
namespace http2 = wing_http2;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;
```

Available dotted subsystem entrypoints under `wing_base`:

- Zero-crypto: `wing_base.dns`, `wing_base.spar`, `wing_base.h1`,
  `wing_base.rfc`, `wing_base.core.gcra`, `wing_base.core.time.gcra`,
  `wing_base.core.time.tick_timer`.
- Sans-IO protocol engines: `wing_base.tls` (add `wing_base.tls.stream` for
  socket-backed `TlsStream`), `wing_base.http2`, `wing_base.wire` (H1/H2
  framing, `parse_http1_request_line`, HPACK, budgets, `WirePipeline`,
  `LayeredService`).
- Full stack subsystems: `wing_base.wing_core`, `wing_base.http`,
  `wing_base.auth`, `wing_base.cookie`, `wing_base.security`, `wing_base.net`,
  `wing_base.quic`, `wing_base.http3`, `wing_base.proxy`, `wing_base.realtime`,
  `wing_base.fingerprint`, `wing_base.client`, `wing_base.server`,
  `wing_base.grpc`.

Goose loads the `.build` sidecar matching the anchored package name
(`wing_base.build`), which registers all 14 platform C11 shims so any subsystem
combination links on Linux, macOS, and Windows. For DNS-only builds that compile
only `shim/core_base.c`, import `wing_dns` directly without `crypto` or `url`.

## Measured compile cost (`-O2`, Linux x86_64)

Measured on `goose v2026.5` + `gcc 14.2 -O2` (cold `GOOSE_HOME`, full peak RSS
of `goose + gcc` via `RUSAGE_CHILDREN`):

| Target | Generated `.c` | Ratio vs `wing` | Wall time (`gcc`) | Peak RSS (`gcc`) |
| :--- | ---: | ---: | ---: | ---: |
| `wing` (umbrella) | 2.42 MiB | 1.00x | 44.38 s (25.15 s) | 1,889.2 MiB (359.8 MiB) |
| `wing_tls` | 2.12 MiB | 0.88x | 26.86 s (23.60 s) | 510.7 MiB (332.5 MiB) |
| `wing_http2` | 0.74 MiB | 0.31x | 3.49 s (2.27 s) | 182.7 MiB (139.2 MiB) |
| `wing_dns` (with `crypto` + `url` headers) | 0.55 MiB | 0.23x | 2.33 s (1.75 s) | 126.7 MiB (126.7 MiB) |
| `wing_dns` (minimal, `goose_core` only) | 0.21 MiB | 0.09x | 1.66 s (1.26 s) | 69.6 MiB (69.6 MiB) |
| `wing_core` (alongside `goose-core`) | 1.72 MiB | 0.71x | 18.52 s (16.62 s) | 293.7 MiB (243.1 MiB) |
| `wing_base` + `wing_base.dns` | 0.21 MiB | 0.09x | 1.70 s (1.27 s) | 67.8 MiB (67.8 MiB) |
| `wing_base` + `wing_base.wire` + `wing_base.core.gcra` | 1.46 MiB | 0.60x | 4.21 s (2.80 s) | 169.5 MiB (169.5 MiB) |
| `wing_base` + `wing_base.tls` + `wing_base.http2` + `wing_base.dns` | 2.21 MiB | 0.91x | 28.05 s (23.86 s) | 613.2 MiB (341.1 MiB) |

## Summary of v0.8.0 changes

### Breaking and behavioral changes

- `tls::TlsBackendStatus.UnexpectedEof`: raw TCP FIN without TLS `close_notify`
  now returns `UnexpectedEof` instead of `Error` (clean `close_notify` remains
  `Closed`).
- `TlsStream` inline size dropped from 33,364 B to 56 B by moving wire staging
  buffers into worker-local pools.
- `net::batch_recv_messages` defaults to `timeout_ms = 0` (non-blocking).
- UDP IPv4 address helpers (`recvfrom`, `sendto_ip4`, `sendmmsg`, `recvmmsg`)
  consistently use host byte order.
- `wing_tcp_last_error` distinguishes `EMFILE` (24), `ENOBUFS` (105), `ENOMEM`
  (12), `ECONNABORTED` (103), and `ECONNRESET` (104), preserving `errno` across
  `closesocket`.
- `wing_epoll_wait_impl` returns `-4` on `EINTR` and `-1` on other errors
  instead of `0`.
- `net::set_cpu_affinity` respects the caller's `sched_getaffinity` allowed mask
  and uses `CPU_ALLOC`; `net::tcp_set_incoming_cpu` no longer requires
  `WING_INCOMING_CPU`.
- `wire::decode_hpack_to_map` returns `H2_ERR_COMPRESSION_ERROR` and rolls back
  the dynamic table when an oversized header block trips `ENHANCE_YOUR_CALM`.

### New additive APIs

- Packaging and relocation: `wing_base.goose`, `wing_core.goose`, dotted
  subsystem roots (`dns`, `tls`, `http2`, `wire`, `net`, `http`, `auth`,
  `cookie`, `security`, `quic`, `http3`, `proxy`, `grpc`, `realtime`,
  `fingerprint`, `client`, `server`, `spar`, `h1`),
  `wire::parse_http1_request_line`, `core/gcra.goose`.
- OS networking (`wing_net`): `fdtable_reserve`, `nofile_limits`,
  `tcp_send_once`, `epoll_wait_events`, `EPOLL_RDHUP`, `EPOLL_EXCLUSIVE`,
  `LISTEN_FLAG_V6ONLY` / `DEFER_ACCEPT` / `NODELAY`, `UDP_FLAG_V6ONLY`,
  `BinEndpoint`, `tcp_accept_bin`, `tcp_accept_batch_bin`,
  `tcp_getsockname_bin`, `tcp_getpeername_bin`, `TcpConnectBinOptions`,
  `tcp_connect_bin` (IPv6 `IP_BIND_ADDRESS_NO_PORT`, `TCP_WINDOW_CLAMP`,
  `IP_LOCAL_PORT_RANGE`), `pipe_create_sized`, `tcp_splice_burst`,
  `udp_set_gro_batch`, `udp_batch_send_dual`, `udp_batch_recv_dual`,
  `unix_seq_listen`, `unix_seq_accept_nb`, `unix_seq_connect`, `scm_send_fds`,
  `scm_recv_fds`.
- Zero-copy parsers: `http::parse_header_spans`,
  `net::parse_authority_host_port_slice`, `net::parse_socks5_userpass_slices`,
  `net::parse_proxy_v2_ip` (`ProxyProtoStatus.Ok` / `NeedMore` / `Invalid`).
- DNS (`wing_dns`): `AddrCache` (1,024 slots, O(1) lookup, NXDOMAIN quota),
  `AsyncUdpResolver` (non-blocking UDP DNS state machine).
- Timers and `io_uring`: `core::IntrusiveTimerWheel` (`u16` mod 4096, up to
  3,600+ s idle timeouts), `UringPoller` batched submit/reap and `events=0`
  hangup detection, per-instance `ReactorAccelRuntime` extended generation
  isolation, `net_internal::uring_register_files_sparse`,
  `uring_register_files_update`, `uring_pbuf_addr`, `uring_recycle_pbuf_batch`,
  `uring_prep_splice` (`MAX_RINGS = 256`).
- Protocol and crypto fixes: `grpc::ClientKeepaliveConfig` and idle `timeout_ms
  = 0` stream survival past 5 s, `proxy::H2UpstreamSession` initial
  `WINDOW_UPDATE(0)`, atomic `TlsClientCtx` certificate rotation, OpenSSL
  `X25519MLKEM768` client support, and zero-allocation in-place
  `core::chacha20_xor` / `core::chacha20_xor_inplace`.
