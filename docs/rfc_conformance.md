# RFC conformance matrix

This matrix documents protocol specification conformance in `goose-wing` and
maps relevant RFC sections to verification test suites in
`tests/lit/<domain>/*.goose` (consolidated `lit_*.goose` suites and standalone
`verify_*.goose` files) and `tests/unit/<domain>/*.goose`.

Consolidated LIT suites execute wire verification, prefix slicing
(`wire_kit::verify_split_stream`), mutation fuzzing (`wire_kit::fuzz_payload`),
and complexity gate checks (`goose-lit gate <suite> 25`). Links below are
relative to `docs/`.

## Core HTTP specifications

| Specification | Title | Verified sections | Verification test suite |
| :--- | :--- | :--- | :--- |
| **RFC 9110** | HTTP Semantics | §5.6.2 (Tokens), §7.6 (Range header bounds), §7.6.1 (Hop-by-hop header removal, Connection tokens), §7.6.3 (Via header), §8.6 (Content-Length syntax), §12.5 (Content negotiation) | [lit_server_and_security.goose](../tests/lit/client_server/lit_server_and_security.goose) (`verify_server_pipeline_edge`, `verify_protocol_invariants`, `verify_historical_cves`), [lit_grpc_and_proxy.goose](../tests/lit/proxy_grpc/lit_grpc_and_proxy.goose) (`verify_reverse_proxy`, `verify_proxy_regressions`) |
| **RFC 9112** | HTTP/1.1 | §3.2 (Request target validation), §6.3 (TE.CL / CL.TE desync rejection), §7.1 (Chunk size parsing, hex overflow), §7.2 (Chunk extensions), §7.3 (Trailers) | [lit_http1_and_sfv.goose](../tests/lit/http/lit_http1_and_sfv.goose) (`verify_http1_chunked`, `verify_smuggling_desync`), [lit_client_pipeline.goose](../tests/lit/client_server/lit_client_pipeline.goose) (`cli_bug_hunter_regression`) |
| **RFC 9113** | HTTP/2 | §4.1 (Frame format), §4.2 (Frame size bounds), §5.1 (Stream state machine), §6.2 (CONTINUATION FSM lock), §6.5 (SETTINGS negotiation), §6.9 (Flow control window updates) | [lit_http2_and_hpack.goose](../tests/lit/h2_h3/lit_http2_and_hpack.goose) (`rfc_repro_framer_h2_minsize`, `verify_h2_continuation_fsm`, `verify_h2_control_frames`, `verify_h2_spec`, `verify_http2_audit_regressions`) |
| **RFC 7541** | HPACK | §5.1 (Integer representation, 7-bit / 5-bit prefixes), §5.2 (String literals), §6 (Dynamic table size management) | [lit_http2_and_hpack.goose](../tests/lit/h2_h3/lit_http2_and_hpack.goose) (`verify_hpack_edge`, `verify_hpack_qpack`) |
| **RFC 9114** | HTTP/3 | §4.1 (Frame layout), §6.2 (Unidirectional streams), §7.1 (SETTINGS parameter encoding), §10.5 (Header Accordion mitigations) | [lit_http3_and_qpack.goose](../tests/lit/h2_h3/lit_http3_and_qpack.goose) (`rfc_repro_semantic_h3_connect_pseudo`, `verify_http3_framing`) |
| **RFC 9204** | QPACK | §2.1.2 (Blocked streams state machine), §3.2 (Dynamic table insertion), §4.1 (Encoder stream instructions), §4.2 (Decoder stream instructions) | [lit_http3_and_qpack.goose](../tests/lit/h2_h3/lit_http3_and_qpack.goose) (`verify_qpack_blocked_streams`), [lit_http2_and_hpack.goose](../tests/lit/h2_h3/lit_http2_and_hpack.goose) (`verify_hpack_qpack`) |
| **RFC 9651** | Structured Field Values | §3.1 (Lists and inner lists), §3.2 (Dictionaries), §3.3 (Items, decimals, byte sequences, display strings) | [lit_http1_and_sfv.goose](../tests/lit/http/lit_http1_and_sfv.goose) (`verify_sfv_rfc9651`) |
| **RFC 9875** | HTTP Cache Groups | §2 (Cache-Groups Header Field), §3 (Cache-Group-Invalidation Header Field), §4 (Cache Invalidation processing) | [http_cache_test.goose](../tests/unit/http/http_cache_test.goose) |
| **RFC 9440** | Client-Cert Header | §2 (Client-Cert header), §3 (Client-Cert-Chain header), §4 (Proxy Sanitization and Forwarding) | [net_proxy_test.goose](../tests/unit/net/net_proxy_test.goose) |
| **RFC 9292** | Binary HTTP | §2 (Known-length request/response message format), §3 (Indeterminate-length framing) | [http_ohttp_test.goose](../tests/unit/http/http_ohttp_test.goose) |
| **RFC 9458** | Oblivious HTTP | §3 (OHTTP encapsulation over HPKE RFC 9180), §3.2 (Key configuration validation) | [http_ohttp_test.goose](../tests/unit/http/http_ohttp_test.goose) |

## Transport security and QUIC

| Specification | Title | Verified sections | Verification test suite |
| :--- | :--- | :--- | :--- |
| **RFC 8446** | TLS 1.3 | §4 (Handshake client state machine), §4.1.3 (HelloRetryRequest detection), §4.2.10 (0-RTT Early Data replay defense, strike register), §4.4.1 (Certificate verify), §4.6.1 (NewSessionTicket codec), §5.1 (Record layer length <= 16384 bytes, protocol version enforcement) | [lit_tls_and_ech.goose](../tests/lit/crypto_tls/lit_tls_and_ech.goose) (`verify_tls_handshake_wire`, `verify_tls_resumption_0rtt`, `rfc_repro_tls_bug_fixes`, `rfc_repro_tls_cross_rfc`), [lit_wire_and_e2e.goose](../tests/lit/wire_cross/lit_wire_and_e2e.goose) (`verify_wire_framing`) |
| **RFC 9849** | Encrypted Client Hello | §4 (ECH wire extension 0xFE0D, ECHConfig), §5 (HPKE key derivation) | [lit_tls_and_ech.goose](../tests/lit/crypto_tls/lit_tls_and_ech.goose) (`verify_tls_handshake_wire`), [tls_advanced_test.goose](../tests/unit/tls/tls_advanced_test.goose) |
| **RFC 5280** | X.509 PKI & DER | §4.1.2.2 (Serial number ASN.1 DER rules), §4.1.2.5 (Validity), §5.3.1 (Name constraints, embedded NUL rejection) | [lit_asn1_and_crypto.goose](../tests/lit/crypto_tls/lit_asn1_and_crypto.goose) (`verify_asn1_der`, `verify_asn1_der_edge`), [lit_server_and_security.goose](../tests/lit/client_server/lit_server_and_security.goose) (`verify_historical_cves`) |
| **RFC 8555** | ACME Certificate Management | §8.1 (Key Authorization), §8.3 (HTTP-01 Challenge Validation) | [auth_test.goose](../tests/unit/auth/auth_test.goose), [lit_auth_and_jwt.goose](../tests/lit/auth/lit_auth_and_jwt.goose) |
| **RFC 9000** | QUIC Transport | §5 (Connection state machine), §8.1 (Server anti-amplification 3x limit), §12.4 (Frames and packet numbers), §17.2 (Long packet headers), §19.3 (ACK frame intervals, ACK_ECN format), §19.8 (STREAM frame flag matrix) | [lit_quic_transport.goose](../tests/lit/quic/lit_quic_transport.goose) (`rfc_repro_framer_quic_invariants`, `verify_quic_ack_edge`, `verify_quic_ecn_and_amplification_regress`, `verify_quic_engine`, `verify_quic_frames_rfc9000`), [lit_http3_and_qpack.goose](../tests/lit/h2_h3/lit_http3_and_qpack.goose) (`verify_zstd_and_quic_edge`) |
| **RFC 9369** | QUIC Version 2 | §3.1 (Version 2 number 0x6b3343cf), §3.2 (Long header packet types), §3.3.1 (Initial Salt), §3.3.2 (HKDF label prefix quicv2), §4 (Version Negotiation) | [quic_test.goose](../tests/unit/net/quic_test.goose) |
| **RFC 9002** | QUIC Loss Detection | §5.3 (RTT estimators: smoothed_rtt, min_rtt, rttvar), §6.1.1 (kPacketThreshold loss), §6.1.2 (kTimeThreshold loss), §6.2.1 (Probe timeout backoff), §7.3.2 (ECN-CE handling), Optimistic ACK validation | [lit_quic_transport.goose](../tests/lit/quic/lit_quic_transport.goose) (`verify_quic_loss_recovery`, `verify_quic_ecn_and_amplification_regress`) |

## Realtime and WebSocket protocols

| Specification | Title | Verified sections | Verification test suite |
| :--- | :--- | :--- | :--- |
| **RFC 6455** | WebSocket Protocol | §5.1 (Client/server masking enforcement), §5.2 (Base framing header), §5.3 (Payload masking bitwise SWAR/SIMD), §5.4 (Fragmentation FSM), §5.5 (Control frames), §7.4 (Close status codes), Categories 1-7 Autobahn invariants | [lit_websocket_and_sse.goose](../tests/lit/client_server/lit_websocket_and_sse.goose) (`verify_ws_autobahn`, `verify_ws_autobahn_exhaustive`, `verify_ws_masking_simd`, `verify_ws_streaming_utf8`) |
| **RFC 8441** | WebSocket over HTTP/2 | §3 (Extended CONNECT method, :protocol pseudo-header negotiation, payload stream demuxing) | [lit_websocket_and_sse.goose](../tests/lit/client_server/lit_websocket_and_sse.goose) (`verify_ws_h2_rfc8441`) |
| **W3C SSE** | Server-Sent Events | Field parsing (`data:`, `event:`, `id:`, `retry:`), CRLF/CR/LF normalization, UTF-8 BOM stripping | [lit_websocket_and_sse.goose](../tests/lit/client_server/lit_websocket_and_sse.goose) (`verify_sse_wire`) |

## Modern extensions and security standards

| Specification | Title | Verified sections | Verification test suite |
| :--- | :--- | :--- | :--- |
| **RFC 9421** | HTTP Message Signatures | Component signature base serialization, `Signature-Input` formatting, Ed25519 / HMAC verification | [client_pipeline_test.goose](../tests/unit/app/client_pipeline_test.goose), [http_cache_test.goose](../tests/unit/http/http_cache_test.goose), [http_ohttp_test.goose](../tests/unit/http/http_ohttp_test.goose) |
| **RFC 9530** | Digest Fields | `Repr-Digest` and `Content-Digest` multi-algorithm parsing (sha-256, sha-512), colon-delimited byte sequences | [verify_streaming_body_digest.goose](../tests/lit/http/verify_streaming_body_digest.goose), [http_cache_test.goose](../tests/unit/http/http_cache_test.goose), [http_ohttp_test.goose](../tests/unit/http/http_ohttp_test.goose) |
| **RFC 9116** | security.txt | Directive parsing (`Contact:`, `Expires:`, `Encryption:`), RFC 3339 date validation, canonical formatter | [security_perimeter_test.goose](../tests/unit/security/security_perimeter_test.goose), [server_pipeline_test.goose](../tests/unit/app/server_pipeline_test.goose), [verify_code_scan_2026.goose](../tests/lit/wire_cross/verify_code_scan_2026.goose) |
| **RFC 7636** | PKCE | Code challenge derivation (`S256` SHA-256 base64url), code verifier entropy enforcement (43..128 chars) | [lit_server_and_security.goose](../tests/lit/client_server/lit_server_and_security.goose) (`verify_protocol_invariants`), [lit_auth_and_jwt.goose](../tests/lit/auth/lit_auth_and_jwt.goose) (`rfc_repro_auth_pkce_edge`) |
| **RFC 7616** | HTTP Digest Auth | Challenge parsing, `realm`, `nonce`, `qop`, `opaque` extraction, quoted parameter handling | [lit_auth_and_jwt.goose](../tests/lit/auth/lit_auth_and_jwt.goose) (`rfc_repro_auth_digest_edge`, `rfc_repro_auth_digest_vector`, `verify_auth_digest_edge`) |
| **RFC 9460** | SVCB and HTTPS RR | Service parameter key-value decoding, ALPN wire parsing, IPv4/IPv6 hint extraction | [lit_dns_and_sockets.goose](../tests/lit/net_dns/lit_dns_and_sockets.goose) (`verify_dns_https_svcb`) |
| **RFC 9298** | MASQUE UDP Proxying | Capsule protocol framing, Datagram capsule handling, stream context IDs | [lit_dns_and_sockets.goose](../tests/lit/net_dns/lit_dns_and_sockets.goose) (`verify_masque_dns_edge`) |

## Performance and zero-allocation budgets

| Focus | Targets | Target budget | Verification test suite |
| :--- | :--- | :--- | :--- |
| **Wire parsing** | AVX2/SWAR `fast_find_crlfcrlf`, TLS record header parser, gRPC LPM slice decoder, chunked FSM | Latency <= 500 ns/op, zero heap allocations | [lit_wire_and_e2e.goose](../tests/lit/wire_cross/lit_wire_and_e2e.goose) (`verify_wire_benchmarks`) |
| **Stream robustness** | Prefix fragmentation and mutation fuzzing across all framing decoders | 100% pass rate, zero crashes or memory corruption | [lit_http1_and_sfv.goose](../tests/lit/http/lit_http1_and_sfv.goose) (`verify_chaos_fuzzing`, `verify_chaos_slicer`) |
