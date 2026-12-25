# Test suites layout

This directory contains four test tiers:

- `unit/`: Standalone `*_test.goose` unit and integration suites discovered
  recursively by `tools/test_runner.py` (excluding `lit/`, `flights/`,
  `fuzz/`, and `wasm_runner.goose`).
- `flights/`: Single-build, subprocess-isolated regression flights driven by
  `scripts/run_flights.py` via `tests/flights/main.goose` and companion
  `checks/*.check` FileCheck files.
- `lit/`: Native `goose-lit` wire and protocol suites discovered recursively
  by `scripts/test_lit.py`, organized into domain subdirectories alongside
  shared `wire_kit.goose`.
- `fuzz/`: Fuzz entrypoints and Go/C differential oracles (unchanged paths).

Root helper kept in place for `.litconfig`: `tests/wasm_runner.goose`.

## Directory summary

| Directory | `.goose` files | Purpose |
| :--- | ---: | :--- |
| `tests/` | 1 | `wasm_runner.goose` |
| `tests/unit/core/` | 14 | `core/*`, AEAD, telemetry |
| `tests/unit/auth/` | 3 | Auth, deep auth, cookies |
| `tests/unit/http/` | 8 | H1/H2/H3, cache, multipart, OHTTP, wire |
| `tests/unit/net/` | 8 | TCP, transport, proxy, gRPC, QUIC, WS, shutdown, FP |
| `tests/unit/app/` | 8 | Client, server, compat, fuzz smoke |
| `tests/unit/tls/` | 3 | TLS 1.3, advanced TLS, PQ/PKI |
| `tests/unit/security/` | 18 | Scan regressions, CVE, perimeter, waves |
| `tests/unit/regress/` | 4 | Un-folded regression suites (incl. CLI check) |
| `tests/flights/` | 17 | `main.goose` + 16 regression flights (4 `.check`) |
| `tests/lit/` | 111 | `wire_kit.goose` + 10 domain directories |
| `tests/fuzz/` | 10 | OSS-Fuzz, differential oracles, spar fuzz |

Total: 205 `.goose` files (down from 232) and 4 `.check` files (down from 7).

## Path mapping from flat layout

### Removed duplicates (superseded by `tests/flights/regress/`)

19 files had 100% of their checks and comments already present in
`tests/flights/regress/` (`core_auth_review` had +16 lines and
`server_proxy_review` had +391 lines newer in `flights/`):

| Old path | New path |
| :--- | :--- |
| `tests/regress_anti_cut_corners_test.goose` | `tests/flights/regress/anti_cut_corners.goose` |
| `tests/regress_core_auth_sec_uncut_test.goose` | `tests/flights/regress/core_auth_sec.goose` |
| `tests/regress_cr_client_cli_test.goose` | `tests/flights/regress/client_cli_review.goose` |
| `tests/regress_cr_core_auth_test.goose` | `tests/flights/regress/core_auth_review.goose` |
| `tests/regress_cr_quic_http_test.goose` | `tests/flights/regress/quic_http_review.goose` |
| `tests/regress_cr_server_proxy_test.goose` | `tests/flights/regress/server_proxy_review.goose` |
| `tests/regress_cr_tls_shim_test.goose` | `tests/flights/regress/tls_shim_review.goose` |
| `tests/regress_h1_uncut_test.goose` | `tests/flights/regress/h1_modular.goose` |
| `tests/regress_h2_window_recv_test.goose` | `tests/flights/regress/h2_window_recv.goose` |
| `tests/regress_http_h2_fp_uncut_test.goose` | `tests/flights/regress/http_h2_fp.goose` |
| `tests/regress_quic_h3_masque_uncut_test.goose` | `tests/flights/regress/quic_h3_masque.goose` |
| `tests/regress_tls_simd_uncut_test.goose` | `tests/flights/regress/tls_simd.goose` |
| `tests/lit/verify_regression_app_builder_c1.goose` + `_c2.goose` | `tests/flights/regress/app_builder.goose` |
| `tests/lit/verify_regression_crypto_auth_c1.goose` + `_c2.goose` | `tests/flights/regress/crypto_auth.goose` |
| `tests/lit/verify_regression_protocol_smuggler_c1.goose` + `_c2.goose` | `tests/flights/regress/protocol_smuggler.goose` |
| `tests/lit/verify_regression_review_fixes.goose` | `tests/flights/regress/review_fixes.goose` |

### Merged unit suites

- `tests/security_tls_pki_{net_scan,scan,slot_scan,ticket_scan}_test.goose` ->
  `tests/unit/security/security_tls_pki_test.goose`
- `tests/{wave2_security_audit,wave3_security_audit,wave5_audit}_test.goose` ->
  `tests/unit/security/wave_audit_test.goose`

### Renamed unit and regression suites

| Old path | New path |
| :--- | :--- |
| `tests/security_client_rt_scan_test.goose` | `tests/unit/security/security_client_realtime_test.goose` |
| `tests/security_cookie_url_scan_test.goose` | `tests/unit/security/security_cookie_url_test.goose` |
| `tests/security_core_scan_test.goose` | `tests/unit/security/security_core_test.goose` |
| `tests/security_http_scan_test.goose` | `tests/unit/security/security_http_test.goose` |
| `tests/security_net_scan_test.goose` | `tests/unit/security/security_net_test.goose` |
| `tests/security_pr36_regress_test.goose` | `tests/unit/security/security_pr36_test.goose` |
| `tests/security_quic_h3_scan_test.goose` | `tests/unit/security/security_quic_h3_test.goose` |
| `tests/security_server_scan_test.goose` | `tests/unit/security/security_server_test.goose` |
| `tests/security_tls_core_scan_test.goose` | `tests/unit/security/security_tls_core_test.goose` |
| `tests/regress_client_rt_cli_uncut_test.goose` | `tests/unit/regress/client_realtime_cli_test.goose` |
| `tests/regress_cr_grpc_tests_test.goose` | `tests/unit/regress/grpc_review_test.goose` |
| `tests/regress_net_shims_uncut_test.goose` | `tests/unit/regress/net_shims_test.goose` |
| `tests/regress_server_proxy_grpc_uncut_test.goose` | `tests/unit/regress/server_proxy_grpc_test.goose` |

All other `tests/<name>_test.goose` files moved unchanged in filename into
`tests/unit/{core,auth,http,net,app,tls,security}/`.

### `tests/lit/` domain subdirectories

Filenames keep their `lit_*` / `verify_*` prefixes so
`scripts/ci_select_tests.py` filename globs continue matching without edits:

- `tests/lit/auth/` (4): `lit_auth_and_jwt`, `verify_acme_client_live`,
  `verify_acme_csr_and_jws`, `verify_rfc7520_jose`
- `tests/lit/core/` (10): `lit_cookie_and_psl`, `lit_core_and_simd`,
  `lit_core_bughunt`, `lit_cs_core`, `lit_url_and_query`,
  `verify_alloc_counter`, `verify_blake3`, `verify_molt_nest_core`,
  `verify_pure_goose_ports`, `verify_wave1_ds`
- `tests/lit/crypto_tls/` (20): `lit_asn1_and_crypto`, `lit_tls_and_ech`,
  `verify_bogo_x509_limbo`, `verify_constant_time_dudect`,
  `verify_crypto_constant_time_hardening`, `verify_openssl_shared_ctx`,
  `verify_pem_pkcs8`, `verify_rfc8448_tls13`, `verify_tls13_h2_loopback`,
  `verify_tls13_server_compat`, `verify_tls_backend_shim_hardening`,
  `verify_tls_control_knobs`, `verify_tls_ct_sct_handshake`,
  `verify_tls_lazy_slots`, `verify_tls_ocsp_mtls_chain`,
  `verify_tls_pq_and_pki_hardening`, `verify_tls_prehandshake_sni`,
  `verify_tls_quic_handshake`, `verify_tls_rpk`, `verify_tls_session_hardening`
- `tests/lit/http/` (10): `lit_cache_bughunt`, `lit_http1_and_sfv`,
  `verify_h1_fast_path`, `verify_h1_fast_server`, `verify_header_overflow_64k`,
  `verify_http_bind_and_contracts`, `verify_http_secret_ingest`,
  `verify_streaming_body_digest`, `verify_ufcs_injection_and_cache`,
  `verify_vulkan_h1_pipeline`
- `tests/lit/h2_h3/` (5): `lit_http2_and_hpack`, `lit_http3_and_qpack`,
  `verify_http2_edge_session`, `verify_http3_server_session`,
  `verify_live_encrypted_h3_client`
- `tests/lit/quic/` (8): `lit_quic_bughunt`, `lit_quic_transport`,
  `verify_quic_crypto_ooo_and_dst_purity`, `verify_quic_datagram`,
  `verify_quic_endpoint`, `verify_quic_multipath`, `verify_quic_qad_nat`,
  `verify_quic_server_endpoint`
- `tests/lit/net_dns/` (13): `lit_cs_net`, `lit_dns_and_sockets`,
  `verify_async_io_host`, `verify_dns_rebinding_resolve_connect`,
  `verify_dst_simulation`, `verify_goose_io_contract`, `verify_hsts_and_dot`,
  `verify_io_accelerators`, `verify_io_shim_fixes`,
  `verify_ipv6_listen_and_peer`, `verify_udp_dualstack_and_poller`,
  `verify_undici_transport_primitives`, `verify_virtual_transport`
- `tests/lit/client_server/` (19): `lit_client_pipeline`, `lit_cs_client`,
  `lit_server_and_security`, `lit_websocket_and_sse`,
  `verify_client_control_knobs`, `verify_client_server_tls_backend`,
  `verify_client_session_helpers`, `verify_dynamic_pso_pipeline`,
  `verify_edge_rate_limiter`, `verify_live_response_stream_abort`,
  `verify_live_ws_sse_and_aes_dec`, `verify_pipeline_gzip_simd`,
  `verify_reactor_memory_pool`, `verify_reactor_soa_soak`,
  `verify_server_app_dispatch`, `verify_server_control_knobs`,
  `verify_server_negotiate_pso_timing`, `verify_server_reply`,
  `verify_wing_cli`
- `tests/lit/proxy_grpc/` (9): `lit_cs_grpc_http`, `lit_grpc_and_proxy`,
  `lit_grpc_hpack_retire`, `verify_proxy_active_probes`,
  `verify_proxy_h2_upstream`, `verify_proxy_lb_lifecycle`,
  `verify_proxy_primitives`, `verify_proxy_streaming_and_tls`,
  `verify_proxy_tunnels`
- `tests/lit/wire_cross/` (12): `lit_wire_and_e2e`, `lit_wire_bughunt`,
  `verify_all_gate`, `verify_checkfree_ingress_budget`,
  `verify_code_scan_2026`, `verify_engine_api_facade`,
  `verify_prerelease_fixes`, `verify_security_audit_regressions_2026`,
  `verify_solid_composition`, `verify_spar_dst`,
  `verify_streaming_and_tls_backend`, `verify_wire_service_layers`

## Running suites

```bash
python tools/test_runner.py --check-only
python tools/test_runner.py -f
python scripts/test_lit.py
python scripts/run_flights.py -f
```
