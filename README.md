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

## Quick start

### HTTP client session

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "Lemon4ksan/goose-wing@v0.7.0";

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
import wing from "Lemon4ksan/goose-wing@v0.7.0";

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

## Pick your entrypoint

Every root entrypoint pairs with a `.build` file listing the C11 shims it
compiles. Every root requires
`import goose_core from "Lemon4ksan/goose-core@v0.1.0";`; all roots except
`wing_base.goose`, `wing_dns.goose`, `wing_spar.goose`, and `core_base.goose`
also require `import url from "Lemon4ksan/goose-url@v0.1.0";`; and all roots
except `wing_base.goose`, `wing_dns.goose`, `rfc.goose`, `wing_spar.goose`,
`wing_h1.goose`, and `core_base.goose` require
`import crypto from "SorinS/goose-crypto@v1.0.0";`.

| Entrypoint | Namespace | C shims | `goose-crypto` | Best for |
| :--- | :--- | ---: | :--- | :--- |
| [`wing.goose`](wing.goose) | `wing` | 14 | Yes | Full client, server, TLS, H1-H3, QUIC, gRPC |
| [`wing_base.goose`](wing_base.goose) | `wing_core` | 14 | No | Thin anchor for composable dotted imports (`wing_base.<subsys>`) |
| [`wing_core.goose`](wing_core.goose) | `wing_core` | 5 | Yes | Collision-free core I/O, compression, crypto, time, GCRA |
| [`wing_tls.goose`](wing_tls.goose) | `wing_tls` | 7 | Yes | Sans-IO TLS 1.3, X.509/PKI, ECH, ML-KEM-768 |
| [`wing_h1.goose`](wing_h1.goose) | `wing_h1` | 6 | No | Minimal HTTP/1.1 client/server with TCP |
| [`wing_auth.goose`](wing_auth.goose) | `wing_auth` | 6 | Yes | JWT/JWS/JWE, JWKS, PKCE, DPoP, Digest, ACME |
| [`wing_dns.goose`](wing_dns.goose) | `wing_dns` | 1 | No | Zero-crypto DNS wire codec, SVCB/HTTPS, DoH, DoT, cache |
| [`wing_http2.goose`](wing_http2.goose) | `wing_http2` | 5 | Yes | Sans-IO HTTP/2 framing, HPACK, stream FSM |
| [`core_base.goose`](core_base.goose) | `wing_core` | 1 | No | Zero-global I/O cursors, Nest, and UFCS bridges |
| [`core.goose`](core.goose) | `wing_core` | 5 | Yes | Internal core root (external callers use `wing_core.goose`) |
| [`rfc.goose`](rfc.goose) | `wing_rfc` | 0 | No | Wire constants, PSL DAFSA, and Huffman tables |
| [`wing_spar.goose`](wing_spar.goose) | `wing_spar` | 1 | No | Zero-global, zero-`[>..]` Sans-IO H1/H2 slice |

To compose multiple subsystems in one file without Goose's `same root` error or
the full umbrella compile cost, anchor once on `wing_base` and add dotted
imports (`import wing_base.dns;`, `import wing_base.tls;`,
`import wing_base.http2;`, `import wing_base.wire;`, `import wing_base.net;`,
`import wing_base.core.gcra;`). See
[`docs/migration_v08.md`](docs/migration_v08.md).

Modules export `wing_*` namespaces to avoid colliding with `gslib` or other
packages. Use file-local aliases such as `namespace http = wing_http;` for
shorter calls.

## Protocol scope

- HTTP/1.1, HTTP/2 (RFC 9113, HPACK RFC 7541, Rapid Reset limits), HTTP/3 and
  QUIC (RFC 9000/9369/9114/9204, BBR).
- TLS 1.3 (RFC 8446), X.509/OCSP/CRL/mTLS, ECH (RFC 9849), HPKE (RFC 9180),
  hybrid ML-KEM-768, Zstd cert compression.
- Auth and security: JWT/JWS/JWE/JWKS, PKCE, DPoP, Digest, RFC 9421 HTTP
  signatures, ACME (RFC 8555), CORS, CSRF, SSRF CIDR guard, GCRA limiter,
  Privacy Pass.
- Transports and framing: DNS (DoH/DoT/SVCB), SOCKS5/PROXY v1-v2, gRPC/Connect,
  WebSocket (RFC 6455), SSE, WebTransport, RFC 6265bis cookies,
  Brotli/Zstd/Gzip/Deflate, BHTTP/OHTTP.
- OS shims (`shim/`): Windows RIO, Linux `io_uring`, macOS/BSD `kqueue`,
  `AF_XDP`, DPDK, SmartNIC, TCP, SPSC/page rings.

## Package map and internal names

| Directory | Goose files | Contents |
| :--- | ---: | :--- |
| [`core/`](core/README.md) | 57 | I/O, compression, crypto, time, rings, UFCS |
| [`rfc/`](rfc/README.md) | 10 | Wire constants, PSL bridge, Huffman tables |
| [`http/`](http/README.md) | 57 | `HeaderMap`, scanners, cache, OHTTP/BHTTP |
| [`http2/`](http2/README.md) | 9 | RFC 9113 framing, HPACK, session FSMs |
| [`http3/`](http3/README.md) | 10 | RFC 9114 framing, QPACK, session FSMs |
| [`quic/`](quic/README.md) | 21 | Packets, ACK tracker, BBR, migration |
| [`tls/`](tls/README.md) | 51 | TLS 1.3, X.509/OCSP/CRL, ECH, ML-KEM-768 |
| [`auth/`](auth/README.md) | 24 | JWT, JWS, JWE, JWKS, PKCE, DPoP, ACME |
| [`security/`](security/README.md) | 13 | CORS, CSRF, `CryptoJar`, Privacy Pass, GCRA |
| [`cookie/`](cookie/README.md) | 8 | RFC 6265bis jar, PSL, eviction, storage |
| [`dns/`](dns/README.md) | 6 | Wire codec, SVCB/HTTPS, DoH, DoT, cache |
| [`net/`](net/README.md) | 42 | TCP/UDP, poller, pool, SOCKS5, PROXY, DST |
| [`client/`](client/README.md) | 30 | `Session`, stages, redirects, streaming |
| [`server/`](server/README.md) | 38 | `HttpServer`, radix router, reactor, H2 mux |
| [`proxy/`](proxy/README.md) | 7 | Reverse proxy, LB, health, stream relay |
| [`grpc/`](grpc/README.md) | 11 | Framing, status codes, Connect, dispatch |
| [`realtime/`](realtime/README.md) | 10 | WebSocket, SSE, `TopicTree`, WebTransport |
| [`fingerprint/`](fingerprint/README.md) | 8 | JA4, p0f, Akamai H2 fingerprints, profiles |
| [`wire/`](wire/README.md) | 11 | Sans-IO codecs, RAM budgets, `WirePipeline` |
| [`h1/`](h1/README.md) | 7 | Standalone `wing_h1` HTTP/1.1 package |
| [`spar/`](spar/README.md) | 10 | Zero-global, zero-crypto Sans-IO H1/H2 slice |
| [`cli/`](cli/README.md) | 6 | Standalone `wing` CLI |

Internal names: `spar` (crypto-free Sans-IO slice), `quill` (12-byte offset
header record table), `tunnel` (seeded simulated wire transport), `logbook`
(`docs/logbook/` generated from source tags), `molt` (quarantine/drain slot
lifecycle), `nest` (generational typed pool), and `airbrake` (burst, Slowloris,
and Rapid Reset limiter).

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

Standalone `wing_h1` (zero `goose-crypto` import; opt-in crypto helpers live in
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

- [`docs/architecture.md`](docs/architecture.md),
  [`docs/cookbook.md`](docs/cookbook.md), and
  [`docs/migration_v08.md`](docs/migration_v08.md)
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
