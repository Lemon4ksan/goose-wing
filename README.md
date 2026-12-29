# goose-wing

[![CI](https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-wing/ci.yml?branch=main&style=flat-square)](https://github.com/Lemon4ksan/goose-wing/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lemon4ksan/goose-wing?style=flat-square)](https://github.com/Lemon4ksan/goose-wing/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square)](LICENSE)
[![Goose](https://img.shields.io/badge/goose-v2026.5+-1f2328.svg?style=flat-square)](https://github.com/aardappel/goose)

`goose-wing` is an HTTP/1.1, HTTP/2, HTTP/3, QUIC, and TLS 1.3 library for the
[Goose programming language](https://github.com/aardappel/goose) with
fixed-capacity `u8[..N]` buffers, borrowed `const u8[:]` slices, and zero
link-time OpenSSL, Schannel, or `liburing` dependencies.

Supported platforms: Linux `x86_64`, macOS `arm64`, and Windows `x86_64` (GCC or
Clang compiles C11 shims in `shim/`).

![goose-wing layers](.github/assets/layers-light.svg#gh-light-mode-only)
![goose-wing layers](.github/assets/layers-dark.svg#gh-dark-mode-only)

## Choose an import style

Since `v0.8.0`, `goose-wing` supports three ways to import packages depending on
how much of the stack you want to compile.

### 1. Full stack (`wing`)

Import the umbrella root when you need the client, server, TLS, HTTP/1-3, QUIC,
or gRPC together:

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "Lemon4ksan/goose-wing@v0.8.0";
```

### 2. Composable subsystems (`wing_base` + dotted imports)

Goose does not support subdirectories in remote `owner/repo@ref` package specs,
and two sourced imports pointing at the same repository fail with `same root`.
Anchor once on `wing_base` (zero-global, zero-crypto) and pull only the
subsystems you need:

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing_base from "Lemon4ksan/goose-wing@v0.8.0";
import wing_base.dns;
import wing_base.tls;
import wing_base.http2;
import wing_base.wire;
import wing_base.core.gcra;

namespace core = wing_core;
namespace dns = wing_dns;
namespace http2 = wing_http2;
namespace tls = wing_tls;
namespace wire = wing_wire;
```

Add `url` and `crypto` only when the selected dotted subsystems need them (for
example, `wing_base` + `wing_base.dns` needs only `goose_core`).
`wing_base.build` registers all 15 platform C11 shims so any subsystem
combination links on Linux, macOS, and Windows.

Available dotted entrypoints under `wing_base`:

- Zero-crypto: `dns`, `spar`, `h1`, `rfc`, `core.gcra`, `core.time.gcra`,
  `core.time.tick_timer`.
- Sans-IO engines: `tls` (add `tls.stream` for socket-backed `TlsStream`),
  `http2`, `wire` (`parse_http1_request_line`, H1/H2 framing, HPACK, budgets,
  `WirePipeline`, `LayeredService`).
- Full stack: `wing_core`, `http`, `auth`, `cookie`, `security`, `net`, `quic`,
  `http3`, `proxy`, `realtime`, `fingerprint`, `client`, `server`, `grpc`.

### 3. Standalone single-purpose root

When a program uses one subsystem and wants the smallest C shim set and fastest
build, import its standalone root directly (for example, `wing_dns` emits 0.21
MiB `.c` / 1.66 s vs `wing`'s 2.42 MiB / 44.38 s on `gcc 14.2 -O2`):

```goose
import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import wing_dns from "Lemon4ksan/goose-wing@v0.8.0";

namespace dns = wing_dns;
```

### Entrypoints

Every root pairs with a `.build` file listing the C11 shims it compiles:

| Entrypoint | Namespace | `goose-core` | `goose-url` | `goose-crypto` | C shims | Best for |
| :--- | :--- | :--- | :--- | :--- | ---: | :--- |
| [`wing.goose`](wing.goose) | `wing` | Yes | Yes | Yes | 14 | Full client, server, TLS, H1-H3, QUIC, gRPC |
| [`wing_base.goose`](wing_base.goose) | `wing_core` | Yes | Per subsys | Per subsys | 15 | Anchor for dotted `wing_base.<subsys>` imports |
| [`wing_core.goose`](wing_core.goose) | `wing_core` | Yes | Yes | Yes | 5 | Core I/O, compression, crypto, time, GCRA |
| [`wing_tls.goose`](wing_tls.goose) | `wing_tls` | Yes | Yes | Yes | 7 | Sans-IO TLS 1.3, X.509/PKI, ECH, ML-KEM-768 |
| [`wing_http2.goose`](wing_http2.goose) | `wing_http2` | Yes | Yes | Yes | 5 | Sans-IO HTTP/2 framing, HPACK, stream FSM |
| [`wing_auth.goose`](wing_auth.goose) | `wing_auth` | Yes | Yes | Yes | 6 | JWT/JWS/JWE, JWKS, PKCE, DPoP, Digest, ACME |
| [`wing_h1_crypto.goose`](wing_h1_crypto.goose) | `wing_h1`, `wing_core` | Yes | Yes | Yes | 7/OS | HTTP/1.1 + TCP with CSPRNG and CT helpers |
| [`wing_h1.goose`](wing_h1.goose) | `wing_h1` | Yes | Yes | No | 6/OS | Minimal HTTP/1.1 client/server with TCP |
| [`wing_dns.goose`](wing_dns.goose) | `wing_dns` | Yes | No | No | 1 | DNS wire codec, SVCB/HTTPS, DoH, DoT, cache |
| [`wing_spar.goose`](wing_spar.goose) | `wing_spar` | Yes | No | No | 1 | Zero-global, zero-`[>..]` Sans-IO H1/H2 slice |
| [`rfc.goose`](rfc.goose) | `wing_rfc` | Yes | Yes | No | 0 | Wire constants, PSL DAFSA, Huffman tables |
| [`core_base.goose`](core_base.goose) | `wing_core` | Yes | No | No | 1 | Zero-global I/O cursors, Nest, UFCS bridges |

- `core.goose` is internal only; external consumers use `wing_core.goose` to
  avoid colliding with `goose-core`'s `core/` directory.
- Exported namespaces use `wing_*` to avoid colliding with `gslib` or other
  packages. Use file-local aliases such as `namespace http = wing_http;`.
- Upgrading from `v0.7.0`? See [`docs/migration_v08.md`](docs/migration_v08.md)
  (compile-cost table, behavioral changes) and run
  `python3 scripts/migrate_v07_to_v08.py --dry-run <project>`.

## Quick start

### HTTP client session

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "Lemon4ksan/goose-wing@v0.8.0";

namespace client = wing_client;
namespace fingerprint = wing_fingerprint;

fn main() {
    var sess = client::new_session("https://api.example.com") { s =>
        s.set_profile(fingerprint::Profile.Wing);
        s.set_timeout_ms(5000);
        s.default_header("Accept", "application/json");
    };

    let res, err = sess.get("/v1/status");
    guard err.ok() && res.is_success() else {
        print("Request failed: ", err.message[..]);
        return;
    }

    print("Status: ", res.status_code);
    print("Body: ", res.body[..]);
}
```

### Non-blocking HTTP server

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "Lemon4ksan/goose-wing@v0.8.0";

namespace net = wing_net;
namespace server = wing_server;

fn main() {
    let listener = net::tcp_listen("127.0.0.1", 8080, 128);
    guard listener > 0 else { return; }
    defer net::tcp_close(listener);

    var srv = server::new_http_server("127.0.0.1", 8080);
    srv.add_static_get_route("/health", "application/json", "{\"ok\":true}", 1);
    srv.add_get_route("/api/v1/users/{id}", 2);

    srv.serve_reactor(listener);
}
```

See [`examples/standalone_server.goose`](examples/standalone_server.goose) for a
socket-free H1/H2 example,
[`examples/resilient_client.goose`](examples/resilient_client.goose) for retry
budgets and circuit breakers, and [`spar/README.md`](spar/README.md) for the
zero-crypto `wing_spar` slice. For opt-in `SO_REUSEPORT` multi-worker scaling
(requires `goose build`), import `server.workers` and call
`server::serve_workers`.

> [!NOTE]
> `tls::TlsBackendKind.Auto` loads OpenSSL at runtime when available, falls back
> to Windows Schannel for clients, and otherwise uses `PureGoose` TLS 1.3 (not
> yet independently audited). For internet-facing services, set
> `tls::TlsBackendKind.SystemOnly` or `SystemOpenSsl`. See
> [`tls/README.md`](tls/README.md).

## Packages

| Directory | Files | Scope and key features |
| :--- | ---: | :--- |
| [`core/`](core/README.md) | 58 | I/O, Brotli/Zstd/Gzip/Deflate, crypto, time, GCRA, rings, UFCS |
| [`rfc/`](rfc/README.md) | 10 | Wire constants, PSL DAFSA bridge, Huffman tables |
| [`http/`](http/README.md) | 57 | `HeaderMap`, scanners, cache, RFC 9421/9457/9530, OHTTP/BHTTP |
| [`http2/`](http2/README.md) | 9 | RFC 9113 framing, HPACK (RFC 7541), Rapid Reset limits |
| [`http3/`](http3/README.md) | 10 | RFC 9114 framing, QPACK (RFC 9204), session FSMs |
| [`quic/`](quic/README.md) | 21 | RFC 9000/9369 packets, ACK tracker, BBR, migration |
| [`tls/`](tls/README.md) | 51 | TLS 1.3 (RFC 8446), X.509/OCSP/CRL/mTLS, ECH, HPKE, ML-KEM-768 |
| [`auth/`](auth/README.md) | 24 | JWT/JWS/JWE, JWKS, PKCE, DPoP, Digest, ACME (RFC 8555) |
| [`security/`](security/README.md) | 13 | CORS, CSRF, `CryptoJar`, Privacy Pass, SSRF/GCRA limiters |
| [`cookie/`](cookie/README.md) | 8 | RFC 6265bis jar, PSL, eviction, storage |
| [`dns/`](dns/README.md) | 6 | Wire codec, SVCB/HTTPS (RFC 9460), DoH, DoT, cache |
| [`net/`](net/README.md) | 42 | TCP/UDP, poller, pool, SOCKS5, PROXY v1-v2, DST |
| [`client/`](client/README.md) | 30 | `Session`, stages, redirects, streaming |
| [`server/`](server/README.md) | 38 | `HttpServer`, radix router, reactor, H2 mux |
| [`proxy/`](proxy/README.md) | 7 | Reverse proxy, LB, health checks, stream relay |
| [`grpc/`](grpc/README.md) | 11 | Framing, status codes, Connect, dispatch |
| [`realtime/`](realtime/README.md) | 10 | WebSocket (RFC 6455), SSE, `TopicTree`, WebTransport |
| [`fingerprint/`](fingerprint/README.md) | 8 | JA4, p0f, Akamai H2 fingerprints, profiles |
| [`wire/`](wire/README.md) | 11 | Sans-IO codecs, `parse_http1_request_line`, budgets, `WirePipeline` |
| [`h1/`](h1/README.md) | 7 | Standalone `wing_h1` HTTP/1.1 package |
| [`spar/`](spar/README.md) | 10 | Zero-global, zero-crypto Sans-IO H1/H2 slice |
| [`cli/`](cli/README.md) | 6 | Standalone `wing` CLI |

OS shims (`shim/`): Windows RIO, Linux `io_uring`, macOS/BSD `kqueue`, `AF_XDP`,
DPDK, SmartNIC, TCP, and SPSC/page rings.

Internal names (see [`docs/architecture.md`](docs/architecture.md)): `spar`
(crypto-free Sans-IO slice), `quill` (12-byte offset header record table),
`tunnel` (seeded simulated wire transport), `logbook` (`docs/logbook/` generated
from source tags), `molt` (quarantine/drain slot lifecycle), `nest`
(generational typed pool), and `airbrake` (burst, Slowloris, and Rapid Reset
limiter).

## Checks and tests

```bash
just check                                     # goose-lit check .
just lit                                       # goose-lit tests
goose check --bce-lines wing_spar.goose        # standalone wing_spar BCE check
goose-lit tests/lit/wire_cross/verify_spar_dst.goose  # wing_spar DST suite
just fmt-check                                 # goose format --check .
just md-lint                                   # goosemarklint check .
just logbook-check                             # verify docs/logbook/ has no drift
just shims                                     # compile C shims with -Wall -Wextra -Werror
```

CLI from source: `goose run cli/main.goose -- https://example.com` or
`goose run cli/main.goose -- serve --port 8080`.

## Benchmarks (`wing_h1` vs `goose-http v0.8.13`)

Standalone `wing_h1` (zero `goose-crypto`; opt-in crypto helpers live in
`wing_h1_crypto.goose`) compared against `kaitk/goose-http v0.8.13` (`7fe2ae30`)
on `goose v2026.6`, `gcc 13.3 -O2`, Docker `ubuntu:24.04` (Ryzen 5 5500U / WSL2,
`--memo on`, 14 B `Server`, 57 B JSON body, `wrk -t4 -c256`, `errs=0`):

| Metric | `goose-http v0.8.13` | `wing_h1` |
| :--- | ---: | ---: |
| Cold / warm build (static) | 12.92s / 12.71s | **5.07s / 4.00s** |
| Cold / warm build (dyn) | 16.11s / 16.80s | **5.10s / 3.63s** |
| Stripped binary (static / dyn) | 420 KB / 424 KB | **138 KB / 142 KB** |
| `.bss` | 159.0 KB | **3.0 KB** |
| RSS idle / peak (`epoll 1w` / `4w`) | 2.24-2.70 / 2.30-2.81 MB | **1.92-2.30 / 1.92-2.30 MB** |
| RSS idle / peak (`uring 1w` / `4w`) | 2.30-2.84 / 2.70-5.16 MB | **2.03-2.61 / 2.28-3.61 MB** |
| `uring 4w` pinned `pt_pipe16` / `pt_1x` | 1.89M / 189k req/s | **1.92M / 192k req/s** |

Full tables (including monolith `wing_server` RSS -39%..-69% and `dyn_1x` up to
224k req/s, plus WSL2 variance notes) are in
[`docs/benchmarks.md`](docs/benchmarks.md).

## Documentation

- [`docs/migration_v08.md`](docs/migration_v08.md) and
  [`scripts/migrate_v07_to_v08.py`](scripts/migrate_v07_to_v08.py)
- [`docs/architecture.md`](docs/architecture.md) and
  [`docs/cookbook.md`](docs/cookbook.md)
- [`docs/caller_reference.md`](docs/caller_reference.md) and
  [`docs/features_and_nuances.md`](docs/features_and_nuances.md)
- [`docs/rfc_conformance.md`](docs/rfc_conformance.md) and
  [`docs/conformance_matrix.md`](docs/conformance_matrix.md)
- [`docs/security_defenses.md`](docs/security_defenses.md) and
  [`docs/benchmarks.md`](docs/benchmarks.md)
- [`docs/soak_test_report.md`](docs/soak_test_report.md)
- Generated logbook: [`defenses.md`](docs/logbook/defenses.md),
  [`invariants.md`](docs/logbook/invariants.md),
  [`quirks.md`](docs/logbook/quirks.md),
  [`module_maps.md`](docs/logbook/module_maps.md)
- [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md)

## License

Apache License 2.0. See [`LICENSE`](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
