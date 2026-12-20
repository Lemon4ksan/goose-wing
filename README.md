# goose-wing

[![Goose Language](https://img.shields.io/badge/lang-goose-blue.svg?style=flat-square)](https://github.com/aardappel/goose) [![License](https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square)](LICENSE) [![CI](https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-wing/ci.yml?branch=main&style=flat-square)](https://github.com/Lemon4ksan/goose-wing/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Lemon4ksan/goose-wing?style=flat-square)](https://github.com/Lemon4ksan/goose-wing/releases) [![Platform: Linux x64](https://img.shields.io/badge/platform-Linux%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-wing/releases) [![Platform: macOS arm64](https://img.shields.io/badge/platform-macOS%20arm64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-wing/releases) [![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-wing/releases)

`goose-wing` is an HTTP/1.1, HTTP/2, HTTP/3, QUIC, and TLS 1.3 library for the
[Goose programming language](https://github.com/aardappel/goose). Wire parsers
use fixed-capacity `u8[..N]` buffers and borrowed `const u8[:]` slices, backed
by platform C11 shims in `shim/`.

Current version: `0.4.0` ([`version.txt`](version.txt), pre-1.0, Apache-2.0).
CI tests against Goose `v2026.5` on Linux `x86_64`, macOS `arm64`, and Windows
`x86_64`.

## Pick your entrypoint

Every root entrypoint has a matching `.build` file listing the C11 shims it
compiles. Import only the entrypoint you need:

| Entrypoint | Namespace | C shims | C shim LOC | `goose-crypto` dep | Best for |
| :--- | :--- | ---: | ---: | :--- | :--- |
| [`wing.goose`](wing.goose) | `wing` | 14 | 20,500 | Yes | Full client, server, TLS, HTTP/1-3, QUIC, gRPC, proxy |
| [`wing_tls.goose`](wing_tls.goose) | `wing_tls` | 7 | 11,037 | Yes | Sans-IO TLS 1.3, X.509/PKI, ECH, ML-KEM-768 |
| [`wing_h1.goose`](wing_h1.goose) | `wing_h1` | 3 | 8,080 | Yes | Minimal HTTP/1.1 client/server with TCP sockets |
| [`wing_auth.goose`](wing_auth.goose) | `wing_auth` | 6 | 5,371 | Yes | JWT/JWS/JWE, JWKS, PKCE, DPoP, Digest, ACME |
| [`wing_dns.goose`](wing_dns.goose) | `wing_dns` | 5 | 5,318 | Yes | DNS wire codec, SVCB/HTTPS, DoH, DoT, LRU cache |
| [`wing_http2.goose`](wing_http2.goose) | `wing_http2` | 5 | 5,318 | Yes | Sans-IO HTTP/2 framing, HPACK, stream FSM |
| [`core.goose`](core.goose) | `wing_core` | 5 | 5,318 | Yes | Bytes, math, time, URLs, compression, crypto, I/O rings |
| [`rfc.goose`](rfc.goose) | `wing_rfc` | 0 | 0 | Yes | Wire constants and Huffman tables only |
| [`wing_spar.goose`](wing_spar.goose) | `wing_spar` | 1 | 163 | No | Zero-global, zero-`[>..]` Sans-IO H1/H2/proxy slice |

Why every root except `wing_spar.goose` requires `goose-crypto`: `core/crypto/`
delegates bignum and constant-time operations to `SorinS/goose-crypto@v0.9.9`.
`wing.goose`, `wing_tls.goose`, `wing_auth.goose`, `wing_dns.goose`,
`wing_http2.goose`, `core.goose`, and `rfc.goose` import `core` (which pulls in
`core.crypto`). `wing_h1.goose` skips `import core;`, but imports
`core.crypto.ct` and `core.crypto.csprng`, which also pull in `goose-crypto`.
`wing_spar.goose` avoids `core.crypto` and `core`'s mutable globals (`g_sim`,
`g_opaque_nonce_counter`, `G_BROTLI_DICT_IDX`, `G_CTABLES`) by importing only
`core.bytes.*`, `core.math.*`, `core.io.cursor`, `core.ufcs_base`, and
`rfc.huffman_tables_internal`, and taking `wing_secure_zeroize` from
[`shim/core_base.c`](shim/core_base.c).

```goose
// Required in your root file for every entrypoint except wing_spar:
import crypto from "SorinS/goose-crypto@v0.9.9";

// Pick one entrypoint:
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
// import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.4.0";
// import core from "github.com/Lemon4ksan/goose-wing@v0.4.0";
// import rfc from "github.com/Lemon4ksan/goose-wing@v0.4.0";

// No goose-crypto dependency:
// import wing_spar from "github.com/Lemon4ksan/goose-wing@v0.4.0";
```

Modules export `wing_*` namespaces (`wing_http`, `wing_client`, `wing_server`,
`wing_net`, `wing_tls`, and so on) to avoid colliding with `gslib` or other
packages. Add file-local aliases if you want shorter names, for example
`namespace http = wing_http;`.

Building any entrypoint compiles its C11 shims and requires GCC or Clang. No
link-time OpenSSL, Schannel, or `liburing` libraries are required.

## Quickstart

### HTTP client session

This snippet uses the `wing_client` session API
([`client/client.goose`](client/client.goose),
[`examples/unified_demo.goose`](examples/unified_demo.goose)):

```goose
import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";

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
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";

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

For a server example that feeds raw HTTP/1.1 and HTTP/2 preface bytes without
opening a socket, see
[`examples/standalone_server.goose`](examples/standalone_server.goose). For
retry budgets and circuit breakers, see
[`examples/resilient_client.goose`](examples/resilient_client.goose). For the
crypto-free, global-free `wing_spar` slice, see [`spar/README.md`](spar/README.md)
and [`tests/lit/verify_spar_dst.goose`](tests/lit/verify_spar_dst.goose).

### TLS backend defaults

`tls::TlsBackendKind.Auto` (the default) loads OpenSSL at runtime via `dlopen`
or `LoadLibraryA` when available, falls back to Windows Schannel for clients,
and otherwise uses the pure-Goose TLS 1.3 implementation (`PureGoose`).
`PureGoose` and `core/crypto/` have not had an independent third-party audit
yet. For internet-facing services, set `tls::TlsBackendKind.SystemOnly` (or
`SystemOpenSsl`) so startup fails if no audited system TLS library is present.

All backends enforce `tls::TlsMinVersion.Tls13` by default; TLS 1.2 fallback
requires setting `TlsMinVersion.Tls12` on a system backend. OS root CAs load by
default only when no custom `tls_ca_file` or `trust_store` is configured. Set
`tls_use_system_roots: false` to disable OS roots and fail closed without
explicit roots. See [`tls/README.md`](tls/README.md) for backend details.

## What's inside

| Area | Scope |
| :--- | :--- |
| HTTP/1.1 | `HeaderMap` (64 inline slots, 256-bit SipHash-1-3 Bloom filter, 8 KB buffer plus overflow arena), SWAR tokenizer, RFC 9112 chunked/trailer FSM, CL/TE desync checks, RFC 9111/5861/9875 caching |
| HTTP/2 | RFC 9113 framing and `CONTINUATION` FSM, RFC 7541 HPACK with Huffman tables, signed 64-bit flow control, RFC 9218 priority, Rapid Reset limits |
| HTTP/3 and QUIC | RFC 9000 v1 and RFC 9369 v2 packet framing, ACK and loss tracking, BBR congestion control, RFC 9114 HTTP/3 frames, RFC 9204 QPACK |
| TLS 1.3 and PKI | RFC 8446 record layer and handshake FSM, X.509 ASN.1 DER verifier, OCSP, CRL, mTLS, ECH (RFC 9849), HPKE (RFC 9180), hybrid ML-KEM-768, Zstd cert compression (RFC 8879), optional OpenSSL/Schannel/SecureTransport shim |
| Auth and security | JWT/JWS (RFC 7515/7519), JWKS (RFC 7517), JWE, PKCE (RFC 7636), DPoP (RFC 9449), Digest (RFC 7616), HTTP Message Signatures (RFC 9421), ACME (RFC 8555), CORS, CSRF, SSRF IP/CIDR guard, GCRA rate limiter, Privacy Pass (RFC 9576-9578) |
| DNS | RFC 1035 wire codec, RFC 9460 SVCB/HTTPS, DoH (RFC 8484), DoT, LRU cache |
| Proxy and routing | Compressed radix trie router, connection pool, HTTP CONNECT, SOCKS5/SOCKS5h (RFC 1928/1929), HAProxy PROXY protocol v1/v2, reverse proxy and stream relay, `Client-Cert` sanitizer (RFC 9440) |
| gRPC and Connect | Length-prefixed gRPC and gRPC-Web framing, Connect protocol, health checks, client and server dispatch |
| WebSocket and SSE | RFC 6455 framing with 64-bit XOR masking and permessage-deflate, Extended CONNECT (RFC 8441), Server-Sent Events, `TopicTree` pub/sub, WebTransport |
| Cookies | RFC 6265bis cookie jar, CHIPS partitioned cookies, `__Host-` and `__Secure-` rules, Mozilla Public Suffix List, `CryptoJar` authenticated cookies |
| Compression | Brotli (RFC 7932) with static dictionary, dictionary-compressed Brotli/Zstd (RFC 9842), Zstandard (RFC 8478), Deflate, Gzip, Zlib |
| OS shims | C11 backends for Windows RIO (`shim/rio.c`), Linux `io_uring` (`shim/uring.c`), macOS/BSD `kqueue` (`shim/kqueue.c`), `AF_XDP`, DPDK, SmartNIC, TCP, page rings, SPSC rings, SIMD/CT helpers, TLS backend |

Also included: Binary HTTP (RFC 9292), Oblivious HTTP (RFC 9458), and a
standalone `wing` CLI (`cli/main.goose`).

## Package map

| Directory | Goose files | C files | Contents |
| :--- | ---: | ---: | :--- |
| [`core/`](core/README.md) | 75 | 0 | Bytes, math, time, URLs, compression, crypto, I/O cursors and rings, UFCS helpers |
| [`rfc/`](rfc/README.md) | 11 | 0 | Wire constants, DAFSA, PSL, and Huffman tables |
| [`http/`](http/README.md) | 56 | 0 | `HeaderMap`, lexical and chunked scanners, cache, SFV, signatures, OHTTP/BHTTP |
| [`http2/`](http2/README.md) | 9 | 0 | RFC 9113 frame codec, HPACK, connection and server session FSMs |
| [`http3/`](http3/README.md) | 10 | 0 | RFC 9114 frame codec, QPACK, connection and server session FSMs |
| [`quic/`](quic/README.md) | 21 | 0 | Packet/frame codecs, ACK tracker, BBR, flow control, endpoints, migration |
| [`tls/`](tls/README.md) | 51 | 0 | TLS 1.3 handshake/records, X.509/OCSP/CRL/CSR, ECH, ML-KEM-768, `TlsEndpoint` |
| [`auth/`](auth/README.md) | 24 | 0 | JWT, JWS, JWE, JWKS, PKCE, DPoP, Digest, device grant, ACME |
| [`security/`](security/README.md) | 14 | 0 | CORS, CSRF, `CryptoJar`, SSRF guard, GCRA limiter, Privacy Pass |
| [`cookie/`](cookie/README.md) | 8 | 0 | RFC 6265bis jar, PSL matcher, canonicalization, eviction, storage |
| [`dns/`](dns/README.md) | 6 | 0 | Wire codec, SVCB/HTTPS, DoH, DoT, cache |
| [`net/`](net/README.md) | 42 | 0 | TCP/UDP, poller, event loop, pool, Happy Eyeballs, SOCKS5, PROXY protocol, DST |
| [`client/`](client/README.md) | 30 | 0 | `Session` verbs, stages, redirects, SSRF, replay guard, streaming, interceptors |
| [`server/`](server/README.md) | 37 | 0 | `HttpServer`, radix router, `SoAConnTable`, reactor, H2 mux, streaming, pipeline |
| [`proxy/`](proxy/README.md) | 7 | 0 | Reverse proxy, load balancer, health checks, stream relay, H2 upstream |
| [`grpc/`](grpc/README.md) | 11 | 0 | Framing, status codes, Connect, health, client and server dispatch |
| [`realtime/`](realtime/README.md) | 10 | 0 | WebSocket, permessage-deflate, SSE, `TopicTree` pub/sub, WebTransport |
| [`fingerprint/`](fingerprint/README.md) | 8 | 0 | JA4, p0f, Akamai H2 fingerprints, client profiles |
| [`wire/`](wire/README.md) | 11 | 0 | Sans-IO H1/H2/H3/HPACK codecs, RAM budgets, `WirePipeline`, service combinators |
| [`h1/`](h1/README.md) | 5 | 0 | Standalone `wing_h1` HTTP/1.1 transport, codec, router, pipeline, client |
| [`spar/`](spar/README.md) | 7 | 0 | Zero-global, zero-`[>..]`, zero-crypto Sans-IO H1/H2/proxy slice and DST tunnel |
| [`cli/`](cli/README.md) | 6 | 0 | Standalone `wing` CLI (`goose run cli/main.goose -- ...`) |
| `shim/` | 0 | 14 | C11 platform I/O, ring, SIMD/CT, lock, and dynamic TLS backend shims |

## Internal names

RFC terms keep their standard names. Non-RFC mechanisms use these internal
names:

| Name | Status | Meaning |
| :--- | :--- | :--- |
| `spar` | Implemented | Minimal zero-global, zero-`[>..]`, zero-crypto Sans-IO H1/H2/proxy slice ([`spar/`](spar/README.md)) |
| `quill` | Implemented | Zero-copy header record table using 12-byte offset entries (`spar/quill.goose`) |
| `tunnel` | Implemented | Seeded deterministic simulated wire transport for `spar` tests (`spar/tunnel.goose`) |
| `logbook` | Implemented | Source-tag extractor generating `docs/logbook/` via `scripts/gen_encyclopedia_docs.py` |
| `molt` | Pattern | Quarantine and generation-drain slot lifecycle |
| `nest` | Planned | Unified typed pool replacing per-engine `g_*` freelists |
| `airbrake` | Planned | Unified burst, Slowloris, and Rapid Reset limiter |

## Running checks and tests

With [`just`](https://github.com/casey/just) installed (recipes live in
[`Justfile`](Justfile)):

```bash
just check                                     # goose-lit check .
python tools/test_runner.py --check-only       # typecheck libs, examples, tests
just lit                                       # goose-lit tests
goose check --bce-lines wing_spar.goose        # standalone wing_spar BCE check
goose-lit tests/lit/verify_spar_dst.goose      # wing_spar DST suite (8 checks)
python scripts/run_flights.py --list           # list isolated flight tests
just fmt-check                                 # goose format --check .
just md-lint                                   # goosemarklint check .
just logbook                                   # regenerate docs/logbook/ with --lint
just logbook-check                             # verify docs/logbook/ has no drift
just shims                                     # compile C shims with -Wall -Wextra -Werror
```

Run the per-file gate (format, check, G-CRAP threshold) with:

```bash
python scripts/verify_wing_gate.py "path/to/file.goose" --max-gcrap 25
```

Run the CLI directly from source:

```bash
goose run cli/main.goose -- https://example.com
goose run cli/main.goose -- serve --port 8080
```

See [`AGENTS.md`](AGENTS.md) if your environment runs `goose`, `goose-lit`, and
`goosemarklint` remotely via `laptop-run`. On memory-constrained Windows hosts,
pass `--cc clang`, `-O1`, or `--debug -O0` when building full-stack `wing`
binaries.

## Where to read next

- [`docs/architecture.md`](docs/architecture.md): memory model, ingress
  boundaries, module layout, and request/response flow.
- [`docs/cookbook.md`](docs/cookbook.md): copy-paste recipes for clients,
  servers, TLS/mTLS, H2/H3, auth, proxies, gRPC, and `wing_spar`.
- [`docs/caller_reference.md`](docs/caller_reference.md): container capacities,
  time arithmetic, and concurrency primitives.
- Logbook index generated from source tags:
  [`defenses.md`](docs/logbook/defenses.md),
  [`invariants.md`](docs/logbook/invariants.md),
  [`quirks.md`](docs/logbook/quirks.md),
  [`module_maps.md`](docs/logbook/module_maps.md).
- [`docs/rfc_conformance.md`](docs/rfc_conformance.md) and
  [`docs/conformance_matrix.md`](docs/conformance_matrix.md): RFC coverage and
  external conformance suites.
- [`docs/features_and_nuances.md`](docs/features_and_nuances.md) and
  [`docs/security_defenses.md`](docs/security_defenses.md): buffer budgets,
  thresholds, and protocol defenses.
- [`docs/benchmarks.md`](docs/benchmarks.md) and
  [`docs/soak_test_report.md`](docs/soak_test_report.md): benchmark methods,
  measured tables, and soak results.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md):
  workflow, static rules, and vulnerability reporting.

## License

`goose-wing` uses the Apache License, Version 2.0. See [`LICENSE`](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
