# goose-wing

<p>
  <a href="https://github.com/Lemon4ksan/goose-wing/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-wing/ci.yml?branch=main&style=flat-square" alt="CI"></a>
  <a href="https://github.com/Lemon4ksan/goose-wing/releases"><img src="https://img.shields.io/github/v/release/Lemon4ksan/goose-wing?style=flat-square" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square" alt="License"></a>
  <a href="https://github.com/aardappel/goose"><img src="https://img.shields.io/badge/goose-v2026.5+-1f2328.svg?style=flat-square" alt="Goose"></a>
</p>

HTTP/1.1, HTTP/2, HTTP/3, QUIC, and TLS 1.3 protocol library for the [Goose programming language](https://github.com/aardappel/goose), with fixed-capacity `u8[..N]` buffers, borrowed `const u8[:]` slices, and zero link-time OpenSSL, Schannel, or `liburing` dependencies.

Supported platforms: Linux `x86_64`, macOS `arm64`, Windows `x86_64` (GCC or Clang compiles C11 shims in `shim/`).

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/layers-dark.svg">
    <img alt="goose-wing entrypoint layers" src=".github/assets/layers-light.svg" width="700">
  </picture>
</p>

## Quick start

### HTTP client session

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

See [`examples/standalone_server.goose`](examples/standalone_server.goose) for a socket-free H1/H2 example, [`examples/resilient_client.goose`](examples/resilient_client.goose) for retry budgets and circuit breakers, and [`spar/README.md`](spar/README.md) for the zero-crypto `wing_spar` slice.

> [!NOTE]
> `tls::TlsBackendKind.Auto` loads OpenSSL at runtime when available, falls back to Windows Schannel for clients, and otherwise uses `PureGoose` TLS 1.3 (not yet independently audited). For internet-facing services, set `tls::TlsBackendKind.SystemOnly` or `SystemOpenSsl`. See [`tls/README.md`](tls/README.md).

## Pick your entrypoint

Every root entrypoint pairs with a `.build` file listing the C11 shims it compiles. Every root except `wing_spar.goose` requires `import crypto from "SorinS/goose-crypto@v0.9.9";`.

| Entrypoint | Namespace | C shims | `goose-crypto` | Best for |
| :--- | :--- | ---: | :--- | :--- |
| [`wing.goose`](wing.goose) | `wing` | 14 | Yes | Full client, server, TLS, H1-H3, QUIC, gRPC, proxy |
| [`wing_tls.goose`](wing_tls.goose) | `wing_tls` | 7 | Yes | Sans-IO TLS 1.3, X.509/PKI, ECH, ML-KEM-768 |
| [`wing_h1.goose`](wing_h1.goose) | `wing_h1` | 3 | Yes | Minimal HTTP/1.1 client/server with TCP sockets |
| [`wing_auth.goose`](wing_auth.goose) | `wing_auth` | 6 | Yes | JWT/JWS/JWE, JWKS, PKCE, DPoP, Digest, ACME |
| [`wing_dns.goose`](wing_dns.goose) | `wing_dns` | 5 | Yes | DNS wire codec, SVCB/HTTPS, DoH, DoT, LRU cache |
| [`wing_http2.goose`](wing_http2.goose) | `wing_http2` | 5 | Yes | Sans-IO HTTP/2 framing, HPACK, stream FSM |
| [`core.goose`](core.goose) | `wing_core` | 5 | Yes | Bytes, math, time, URLs, compression, crypto, rings |
| [`rfc.goose`](rfc.goose) | `wing_rfc` | 0 | Yes | Wire constants and Huffman tables only |
| [`wing_spar.goose`](wing_spar.goose) | `wing_spar` | 1 | No | Zero-global, zero-`[>..]` Sans-IO H1/H2/proxy slice |

Modules export `wing_*` namespaces to avoid colliding with `gslib` or other packages. Use file-local aliases such as `namespace http = wing_http;` for shorter calls.

## Protocol scope

- HTTP/1.1, HTTP/2 (RFC 9113, HPACK RFC 7541, Rapid Reset limits), HTTP/3 and QUIC (RFC 9000/9369/9114/9204, BBR).
- TLS 1.3 (RFC 8446), X.509/OCSP/CRL/mTLS, ECH (RFC 9849), HPKE (RFC 9180), hybrid ML-KEM-768, Zstd cert compression.
- Auth and security: JWT/JWS/JWE/JWKS, PKCE, DPoP, Digest, RFC 9421 HTTP signatures, ACME (RFC 8555), CORS, CSRF, SSRF CIDR guard, GCRA rate limiting, Privacy Pass.
- Transports and framing: DNS (DoH/DoT/SVCB), SOCKS5/PROXY v1-v2, gRPC/Connect, WebSocket (RFC 6455), SSE, WebTransport, RFC 6265bis cookies, Brotli/Zstd/Gzip/Deflate, BHTTP/OHTTP.
- OS shims (`shim/`): Windows RIO, Linux `io_uring`, macOS/BSD `kqueue`, `AF_XDP`, DPDK, SmartNIC, TCP, SPSC/page rings.

<details>
<summary>Package map and internal names</summary>

| Directory | Goose files | Contents |
| :--- | ---: | :--- |
| [`core/`](core/README.md) | 75 | Bytes, math, time, URLs, compression, crypto, I/O rings, UFCS helpers |
| [`rfc/`](rfc/README.md) | 11 | Wire constants, DAFSA, PSL, and Huffman tables |
| [`http/`](http/README.md) | 56 | `HeaderMap`, lexical/chunked scanners, cache, SFV, signatures, OHTTP/BHTTP |
| [`http2/`](http2/README.md) | 9 | RFC 9113 frame codec, HPACK, connection/server session FSMs |
| [`http3/`](http3/README.md) | 10 | RFC 9114 frame codec, QPACK, connection/server session FSMs |
| [`quic/`](quic/README.md) | 21 | Packet/frame codecs, ACK tracker, BBR, flow control, migration |
| [`tls/`](tls/README.md) | 51 | TLS 1.3 handshake/records, X.509/OCSP/CRL/CSR, ECH, ML-KEM-768 |
| [`auth/`](auth/README.md) | 24 | JWT, JWS, JWE, JWKS, PKCE, DPoP, Digest, device grant, ACME |
| [`security/`](security/README.md) | 14 | CORS, CSRF, `CryptoJar`, SSRF guard, GCRA limiter, Privacy Pass |
| [`cookie/`](cookie/README.md) | 8 | RFC 6265bis jar, PSL matcher, canonicalization, eviction, storage |
| [`dns/`](dns/README.md) | 6 | Wire codec, SVCB/HTTPS, DoH, DoT, cache |
| [`net/`](net/README.md) | 42 | TCP/UDP, poller, event loop, pool, Happy Eyeballs, SOCKS5, PROXY, DST |
| [`client/`](client/README.md) | 30 | `Session` verbs, stages, redirects, SSRF, replay guard, streaming |
| [`server/`](server/README.md) | 37 | `HttpServer`, radix router, `SoAConnTable`, reactor, H2 mux, pipeline |
| [`proxy/`](proxy/README.md) | 7 | Reverse proxy, load balancer, health checks, stream relay, H2 upstream |
| [`grpc/`](grpc/README.md) | 11 | Framing, status codes, Connect, health, client/server dispatch |
| [`realtime/`](realtime/README.md) | 10 | WebSocket, permessage-deflate, SSE, `TopicTree` pub/sub, WebTransport |
| [`fingerprint/`](fingerprint/README.md) | 8 | JA4, p0f, Akamai H2 fingerprints, client profiles |
| [`wire/`](wire/README.md) | 11 | Sans-IO H1/H2/H3/HPACK codecs, RAM budgets, `WirePipeline` |
| [`h1/`](h1/README.md) | 5 | Standalone `wing_h1` HTTP/1.1 transport, codec, router, client |
| [`spar/`](spar/README.md) | 7 | Zero-global, zero-`[>..]`, zero-crypto Sans-IO H1/H2/proxy slice |
| [`cli/`](cli/README.md) | 6 | Standalone `wing` CLI (`goose run cli/main.goose -- ...`) |

Internal names: `spar` (crypto-free Sans-IO slice), `quill` (12-byte offset header record table), `tunnel` (seeded simulated wire transport), `logbook` (`docs/logbook/` generated from source tags), `molt` (quarantine/drain slot lifecycle), `nest` (generational typed pool), `airbrake` (burst/Slowloris/Rapid Reset limiter).

</details>

## Checks and tests

```bash
just check                                     # goose-lit check .
just lit                                       # goose-lit tests
goose check --bce-lines wing_spar.goose        # standalone wing_spar BCE check
goose-lit tests/lit/verify_spar_dst.goose      # wing_spar DST suite (8 checks)
just fmt-check                                 # goose format --check .
just md-lint                                   # goosemarklint check .
just logbook-check                             # verify docs/logbook/ has no drift
just shims                                     # compile C shims with -Wall -Wextra -Werror
```

CLI from source: `goose run cli/main.goose -- https://example.com` or `goose run cli/main.goose -- serve --port 8080`.

## Documentation

- [`docs/architecture.md`](docs/architecture.md) and [`docs/cookbook.md`](docs/cookbook.md)
- [`docs/caller_reference.md`](docs/caller_reference.md) and [`docs/features_and_nuances.md`](docs/features_and_nuances.md)
- [`docs/rfc_conformance.md`](docs/rfc_conformance.md) and [`docs/conformance_matrix.md`](docs/conformance_matrix.md)
- [`docs/security_defenses.md`](docs/security_defenses.md) and [`docs/benchmarks.md`](docs/benchmarks.md)
- [`docs/soak_test_report.md`](docs/soak_test_report.md)
- Generated logbook: [`defenses.md`](docs/logbook/defenses.md), [`invariants.md`](docs/logbook/invariants.md), [`quirks.md`](docs/logbook/quirks.md), [`module_maps.md`](docs/logbook/module_maps.md)
- [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md)

## License

Apache License 2.0. See [`LICENSE`](LICENSE). Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
