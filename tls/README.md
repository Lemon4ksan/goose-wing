# `tls`

`tls` provides TLS 1.3 client and server handshakes (RFC 8446), encrypted socket
transport, pluggable native backends (OpenSSL, BoringSSL, Schannel, and
PureGoose), X.509 certificate chain verification (RFC 5280), PEM loading (RFC
7468), CRL and OCSP revocation checks (RFC 6960), Encrypted Client Hello (RFC
9849), and record-layer primitives shared with QUIC (RFC 9001).

Public types, configuration structs, and functions live in `namespace wing_tls;`
(alias locally with `namespace tls = wing_tls;` when not co-importing
`goose-crypto`'s `tls`). Internal wire codecs, PKI sub-parsers, post-quantum
NTT/ML-KEM routines, and backend state machines live in
`namespace tls_internal;` across the `*_internal.goose` modules.

## Quick start

Open a TCP socket, run a TLS 1.3 client handshake using system roots, exchange
application data, and close the session cleanly:

```goose
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing;

namespace net = wing_net;
namespace tls = wing_tls;

let fd = net::tcp_connect("example.com", 443, 5000);
if fd > 0 {
    var cfg = tls::ClientHandshakeConfig { .. };
    let _ = cfg.server_name.try_set("example.com");
    let _ = cfg.alpn.try_set("h2,http/1.1");

    let slot, ok = tls::client_handshake(fd, cfg);
    if ok {
        let req = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        let _ = tls::transport_send(fd, slot, req);

        var rx: u8[4096] = [0; 4096];
        let n = tls::transport_recv_slice(fd, slot, rx[..], 5000);
        if n > 0 {
            // Process rx[..n]
        }
        tls::transport_close(fd, slot);
    } else {
        net::tcp_close(fd);
    }
}
```

## Recipes

### TLS 1.3 client over an IP-pinned socket with explicit SNI

To prevent DNS rebinding between address validation and connection, connect to a
numeric IP literal with `net::tcp_connect_ip` (or `net::tcp_connect_resolved`)
and set the expected hostname in `cfg.server_name`. The TLS handshake sends that
hostname in the SNI extension and verifies it against the server certificate's
Subject Alternative Name (SAN) extension.

```goose
import wing;

let fd = net::tcp_connect_ip("93.184.216.34", 443, 5000, net::IpFamily.Ipv4Only);
if fd > 0 {
    var cfg = tls::ClientHandshakeConfig {
        handshake_timeout_ms: 5000,
        ..
    };
    let _ = cfg.server_name.try_set("example.com");
    let _ = cfg.alpn.try_set("http/1.1");

    let slot, ok = tls::client_handshake(fd, cfg);
    if ok {
        let negotiated = tls::session_alpn(slot);
        let _ = tls::transport_send(fd, slot, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        var buf: u8[4096] = [0; 4096];
        let n = tls::transport_recv_slice(fd, slot, buf[..], 5000);
        tls::transport_close(fd, slot);
    } else {
        net::tcp_close(fd);
    }
}
```

### TLS 1.3 server with PEM certificate and key

Load an X.509 certificate and its matching Ed25519 or ECDSA P-256 private key
from PEM into `ServerHandshakeConfig`, then accept TCP connections and run
`tls::server_handshake`.

```goose
import wing;

var srv_cfg = tls::ServerHandshakeConfig {
    handshake_timeout_ms: 5000,
    ..
};
let _ = srv_cfg.alpn.try_set("h2,http/1.1");
let ok_creds = tls::load_server_credentials_pem(cert_pem, key_pem, srv_cfg);

if ok_creds {
    let lst = net::tcp_listen("127.0.0.1", 8443);
    let cfd = net::tcp_accept(lst, 5000);
    if cfd > 0 {
        let slot, ok_hs = tls::server_handshake(cfd, srv_cfg);
        if ok_hs {
            var rx: u8[4096] = [0; 4096];
            let n = tls::transport_recv_slice(cfd, slot, rx[..], 5000);
            if n > 0 {
                let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                let _ = tls::transport_send(cfd, slot, reply);
            }
            tls::transport_close(cfd, slot);
        } else {
            net::tcp_close(cfd);
        }
    }
    net::tcp_close(lst);
}
```

For tests and local loopback harnesses without external PEM files, generate a
self-signed Ed25519 certificate DER in memory with
`tls::build_test_ed25519_cert_der`.

### Switching between PureGoose and OpenSSL or Schannel backends

`tls::TlsBackendConfig` selects between `SystemOnly` (fail-closed OS/system
TLS), `Auto` (system TLS with `PureGoose` fallback for ECH/PQ/virtual-clock
features), `SystemOpenSsl`, `SystemSchannel`, `SystemSecureTransport`, and
`PureGoose`. Native system backends also support TLS 1.2 opt-in via
`TlsMinVersion.Tls12`. See [`../SECURITY.md`](../SECURITY.md) for TLS backend
threat-model and audit notes.

```goose
import wing;

var bcfg = tls::TlsBackendConfig {
    kind:        tls::TlsBackendKind.SystemOnly,
    min_version: tls::TlsMinVersion.Tls13,
    ..
};
let _ = bcfg.server_name.try_set("example.com");
let _ = bcfg.alpn_wire.try_set("\x02h2\x08http/1.1");

let fd = net::tcp_connect("example.com", 443, 5000);
if fd > 0 {
    let slot_id, alpn, st = tls::endpoint_client_handshake_fd(fd, bcfg, 5000);
    if st == tls::TlsBackendStatus.Ok {
        let active, ok_ak = tls::endpoint_transport_active_kind(slot_id);
        let _ = tls::endpoint_transport_send(fd, slot_id, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        var rx: u8[4096] = [0; 4096];
        let n = tls::endpoint_transport_recv_slice(fd, slot_id, rx[..], 5000);
        tls::endpoint_transport_close(fd, slot_id);
    } else {
        net::tcp_close(fd);
    }
}
```

For event loops or custom transports, drive `tls::tls_endpoint_open` directly
with `tls_endpoint_feed_wire`, `tls_endpoint_step_handshake`, and
`tls_endpoint_drain_wire`, or wrap a non-blocking socket with
`tls::tls_stream_open`.

### Custom CA trust anchors, mTLS, CRL, and OCSP

Allocate a pooled `TrustStoreHandle` from PEM bundles or files and disable OS
roots when pinning to a private CA. On the client, attach a client certificate
and private key seed for mutual TLS (mTLS), attach a pooled `CrlHandle`, or
require OCSP stapling. On the server, set `require_client_cert: true` and supply
`client_trust_store`. Always release handles via
`defer tls::trust_store_release` and `defer tls::crl_release`.

```goose
import wing;

let store, ok_ts = tls::trust_store_alloc();
defer tls::trust_store_release(store);
let loaded, ok_ca = tls::trust_store_load_pem_file(store, "/etc/my-pki/root-ca.pem");
let crl_h, ok_crl = tls::crl_alloc(ca_crl_der[..]);
defer tls::crl_release(crl_h);

// Client with pinned CA, mTLS credentials, CRL, and strict OCSP stapling:
var cli_cfg = tls::ClientHandshakeConfig {
    trust_store:           store,
    crl:                   crl_h,
    use_system_roots:      false,
    require_ocsp_stapling: true,
    client_priv_seed:      client_key_seed,
    ..
};
let _ = cli_cfg.server_name.try_set("api.internal.example");
let _ = cli_cfg.client_cert_der.try_set(client_cert_der[..]);

// Server requiring client certificates signed by the same private CA:
var srv_cfg = tls::ServerHandshakeConfig {
    require_client_cert: true,
    client_trust_store:  store,
    ..
};
let _ = tls::load_server_credentials_pem(server_cert_pem, server_key_pem, srv_cfg);
```

To check revocation offline against a parsed CRL or DER OCSP response:

```goose
import wing;

var crl = tls::ParsedCrl { .. };
if tls::parse_x509_crl(raw_crl_der, crl) {
    let revoked = tls::crl_is_revoked(crl, cert_serial_u64);
}
let ocsp_alert = tls::validate_ocsp_stapling(raw_ocsp_der, leaf_cert, leaf_der, now_unix, issuer_der);
```

### X.509 certificate parsing and chain verification

Parse DER certificates into `ParsedCert` structs, add one or more trust anchors,
validate the full RFC 5280 chain, and check hostname matching against SAN
entries.

```goose
import wing;

var leaf = tls::ParsedCert { .. };
var inter = tls::ParsedCert { .. };
if tls::parse_x509_certificate(leaf_der, leaf) && tls::parse_x509_certificate(inter_der, inter) {
    var store = tls::TrustAnchorStore { .. };
    let _ = tls::add_trust_anchor_cert_der(store, root_ca_der);

    var chain: tls::ParsedCert[..8] = [];
    var raws:  const u8[:][..8]     = [];
    let _ = chain.try_push(leaf);
    let _ = chain.try_push(inter);
    let _ = raws.try_push(leaf_der);
    let _ = raws.try_push(inter_der);

    let alert = tls::verify_certificate_chain(
        chain, raws, store, now_unix, tls::CertValidationRole.Server,
    );
    let host_ok = tls::match_cert_san_host(leaf, leaf_der, "api.example.com");
    if alert == tls::Alert.CloseNotify && host_ok {
        // Certificate chain and hostname verified.
    }
}
```

## Public API reference

### Handshakes and live socket transport

Runs blocking TLS 1.3 handshakes on TCP descriptors, exchanges encrypted
application records, and manages active cipher slots and post-handshake control
messages (`tls/client_handshake.goose`, `tls/server_handshake.goose`,
`tls/session.goose`).

```goose
fn client_handshake(fd: i64, config: const ClientHandshakeConfig&) -> u16, bool
fn server_handshake(fd: i64, config: const ServerHandshakeConfig&) -> u16, bool
fn server_handshake_with_ch(fd: i64, ch_msg: const u8[:], config: const ServerHandshakeConfig&) -> u16, bool
recursive fn transport_send(fd: i64, slot_idx: u16, data: const u8[:]) -> i32
recursive fn transport_recv_slice(fd: i64, slot_idx: u16, dst: u8[:], timeout_ms: u32 = 5000) -> i32
recursive fn transport_close(fd: i64, slot_idx: u16)
fn session_alpn(slot_idx: u16) -> u8[..255]
inline fn session_is_resumed(slot_idx: u16) -> bool
fn session_export_keying_material(slot_idx: u16, label: const u8[:], context: const u8[:], length: u16, out: u8[..256]&) -> bool
recursive fn send_key_update(fd: i64, slot_idx: u16, request_update: u8) -> bool
fn send_new_session_ticket(fd: i64, slot_idx: u16, ticket_lifetime: u32, ticket_nonce: const u8[:], ticket: const u8[:], max_early_data_size: u32 = 0) -> bool
fn try_enable_ktls(slot_idx: u16, fd: i64) -> net_internal::SmartNicSession, bool
fn build_test_ed25519_cert_der(seed: const u8[32]&, common_name: const u8[:], dns_san: const u8[:], ip_san: const u8[:], out_der: u8[..2048]&) -> bool
```

### Pluggable backends and non-blocking streams

Provides a uniform sans-IO endpoint, blocking fd adapter, and non-blocking
reactor stream over PureGoose, OpenSSL/BoringSSL, Schannel, and SecureTransport
(`tls/backend.goose`, `tls/stream.goose`, `tls/types.goose`).

```goose
fn tls_backend_available(kind: TlsBackendKind) -> bool
fn tls_endpoint_open(cfg: const TlsBackendConfig&) -> TlsEndpoint, TlsBackendStatus
fn tls_endpoint_close(ep: TlsEndpoint&)
fn tls_endpoint_feed_wire(ep: TlsEndpoint&, ciphertext: const u8[:]) -> i64, TlsBackendStatus
fn tls_endpoint_drain_wire(ep: TlsEndpoint&, dst: u8[:]) -> i64, TlsBackendStatus
fn tls_endpoint_step_handshake(ep: TlsEndpoint&) -> TlsBackendStatus
fn tls_endpoint_write_app(ep: TlsEndpoint&, plaintext: const u8[:]) -> i64, TlsBackendStatus
fn tls_endpoint_read_app(ep: TlsEndpoint&, dst: u8[:]) -> i64, TlsBackendStatus
fn tls_endpoint_selected_alpn(ep: const TlsEndpoint&) -> u8[..255]
fn tls_endpoint_selected_group(ep: const TlsEndpoint&) -> u16
fn parse_tls_groups_csv(csv: const u8[:], out: u16[..8]&) -> bool
fn format_ossl_groups_list(groups: const u16[:], out: u8[..128]&) -> bool
fn tls_endpoint_is_established(ep: const TlsEndpoint&) -> bool
fn tls_endpoint_pending_wire(ep: const TlsEndpoint&) -> i64
fn tls_endpoint_shutdown(ep: TlsEndpoint&) -> TlsBackendStatus
fn tls_endpoint_reject_sni(ep: TlsEndpoint&) -> TlsBackendStatus
fn endpoint_client_handshake_fd(fd: i64, cfg: const TlsBackendConfig&, timeout_ms: u32 = 5000) -> i64, u8[..64], TlsBackendStatus
fn endpoint_server_handshake_fd(fd: i64, cfg: const TlsBackendConfig&, timeout_ms: u32 = 5000) -> i64, u8[..64], TlsBackendStatus
recursive fn endpoint_transport_send(fd: i64, slot_id: i64, data: const u8[:]) -> i32
recursive fn endpoint_transport_recv_slice(fd: i64, slot_id: i64, dst: u8[:], timeout_ms: u32 = 5000) -> i32
recursive fn endpoint_transport_close(fd: i64, slot_id: i64)
fn endpoint_transport_active_kind(slot_id: i64) -> TlsBackendKind, bool
fn tls_stream_open(fd: i64, cfg: const TlsBackendConfig&) -> TlsStream, TlsBackendStatus
fn tls_stream_step_handshake(s: TlsStream&) -> TlsBackendStatus
fn tls_stream_write(s: TlsStream&, plaintext: const u8[:]) -> i64, TlsBackendStatus
fn tls_stream_read(s: TlsStream&, dst: u8[:]) -> i64, TlsBackendStatus
fn tls_stream_flush_wire(s: TlsStream&) -> i64, TlsBackendStatus
fn tls_stream_poll_events(s: const TlsStream&) -> u32
fn tls_stream_shutdown(s: TlsStream&) -> TlsBackendStatus
fn tls_stream_close(s: TlsStream&)
```

### X.509 certificates, SAN matching, and PEM loading

Parses X.509 DER certificates and PEM bundles, loads OS or file-based trust
anchors, verifies certificate chains, and matches hostnames against SAN entries
(`tls/x509.goose`, `tls/x509_san.goose`, `tls/pem.goose`).

```goose
fn parse_x509_certificate(raw_cert: const u8[:], out: ParsedCert&) -> bool
fn add_trust_anchor(store: TrustAnchorStore&, subject_raw: const u8[:], spki_raw: const u8[:]) -> bool
fn add_trust_anchor_cert_der(store: TrustAnchorStore&, raw_cert_der: const u8[:]) -> bool
fn verify_certificate_chain(chain_certs: const ParsedCert[..8]&, raw_certs: const u8[:][..8]&, trust_store: const TrustAnchorStore&, now_unix: i64, role: CertValidationRole = CertValidationRole.Server) -> Alert
fn match_cert_san_host(cert: const ParsedCert&, raw_cert: const u8[:], host: const u8[:]) -> bool
fn match_dns_san(san_pattern: const u8[:], host: const u8[:]) -> bool
fn match_ip_san(san_ip: const u8[:], host: const u8[:]) -> bool
fn pem_next_block<B>(raw: const u8[:], idx: i64&, out_label: u8[..64]&, out_der: B&) -> bool
fn add_trust_anchors_pem(store: TrustAnchorStore&, pem_bundle: const u8[:]) -> i64, bool
fn load_trust_anchors_pem_file(store: TrustAnchorStore&, path: const u8[:]) -> i64, bool
fn parse_private_key_pem(pem: const u8[:], out_key: u8[32]&) -> PrivateKeyKind, bool
fn load_server_credentials_pem(cert_pem: const u8[:], key_pem: const u8[:], out_cfg: ServerHandshakeConfig&) -> bool
fn load_system_roots_for_issuer(store: TrustAnchorStore&, issuer_raw: const u8[:]) -> i64
```

### Revocation checking (CRL, OCSP) and Certificate Transparency (CT/SCT)

Parses X.509 CRLs and OCSP responses, checks serial revocation, verifies issuer
signatures and validity windows (`tls/crl.goose`, `tls/ocsp.goose`), and
enforces RFC 6962 Certificate Transparency quorum and operator-diversity policy
across TLS extension `0x0012` SCTs and embedded X.509 precertificate SCTs using
the built-in Chromium CT v3 log registry and caller `CtLogStore`
(`tls/sct.goose`).

```goose
fn parse_x509_crl(raw_crl: const u8[:], out: ParsedCrl&) -> bool
fn crl_is_revoked(crl: const ParsedCrl&, serial: u64) -> bool
fn check_crl_der_revocation(raw_crl: const u8[:], target_serial: u64, issuer_cert: const ParsedCert&, issuer_raw: const u8[:], now_unix: i64) -> Alert
fn x509_verify_crl_signature(crl: const ParsedCrl&, raw_crl: const u8[:], issuer_cert: const ParsedCert&, issuer_raw: const u8[:]) -> Alert
fn parse_ocsp_response(raw_ocsp: const u8[:], out: ParsedOcspResponse&) -> bool
fn validate_ocsp_stapling(raw_ocsp: const u8[:], leaf_cert: const ParsedCert&, leaf_raw: const u8[:], now_unix: i64, issuer_raw_der: const u8[:] = "") -> Alert
fn x509_verify_ocsp_signature(resp: const ParsedOcspResponse&, raw_ocsp: const u8[:], issuer_cert: const ParsedCert&, issuer_raw: const u8[:]) -> Alert
fn unwrap_ocsp_response(ext_data: const u8[:]) -> const u8[:], bool
fn default_ct_log_at(idx: i64, out_id: u8[32]&, out_spki: u8[..320]&) -> u16, bool
fn add_ct_log_spki(store: CtLogStore&, spki_der: const u8[:], operator_id: u16) -> bool
fn lookup_ct_log_spki(store: const CtLogStore&, use_default_logs: bool, log_id: const u8[32]&, out_spki: u8[..320]&) -> u16, bool
fn encode_sct_v1_entry<B>(log_id: const u8[32]&, timestamp_ms: u64, sig_alg: u8, signature: const u8[:], out: B&) -> bool
fn encode_sct_list<B>(entries: const (const u8[:])[:], out: B&) -> bool
fn build_precert_tbs_without_sct<B>(cert_der: const u8[:], out_tbs: B&) -> bool
fn verify_cert_ct_policy(leaf_cert: const ParsedCert&, leaf_der: const u8[:], tls_sct_list: const u8[:], issuer_key_hash: const u8[:], config: const ClientHandshakeConfig&, now_sec: i64) -> CtVerifyResult
```

### Encrypted Client Hello (ECH)

Parses ECHConfigList records from DNS HTTPS RRs, selects compatible HPKE cipher
suites, seals ClientHelloInner payloads, and validates retry configs
(`tls/ech.goose`).

```goose
fn parse_ech_config(raw: const u8[:], out: EchConfig&) -> bool
fn parse_ech_config_list(raw: const u8[:], out: EchConfigList&) -> bool
fn select_ech_config(list: const EchConfigList&, out_cfg: EchConfig&, out_cs: EchCipherSuite&) -> bool
fn seal_ech_inner<B>(config: const EchConfig&, cs: const EchCipherSuite&, outer_aad: const u8[:], inner_padded: const u8[:], ephemeral_sk: const u8[32]&, out_enc: u8[32]&, out_ct: B&) -> bool
fn parse_and_validate_ech_retry_configs(ext_data: const u8[:], out_config_list: EchConfigList&) -> bool
fn verify_ech_acceptance_confirmation(ext_data: const u8[:], expected_confirmation: const u8[8]&) -> bool
```

### Session tickets

Caches client resumption tickets per hostname and seals or opens stateless
server tickets with rotated STEKs (`tls/ticket.goose`).

```goose
fn store_session_ticket(server_name: const u8[:], ticket: const u8[:], psk: const u8[:], age_add: u32, lifetime: u32, cipher_suite: u16 = rfc::TLS_CIPHER_AES_128_GCM_SHA256, issued_at_ms: i64 = 0)
fn lookup_session_ticket<B>(server_name: const u8[:], out_ticket: B&, out_psk: u8[32]&, out_age_add: u32&, now_ms: i64 = 0) -> bool
fn lookup_session_ticket_full<B>(server_name: const u8[:], out_ticket: B&, out_psk: u8[..48]&, out_age_add: u32&, out_cipher_suite: u16&, now_ms: i64 = 0) -> bool
fn clear_session_tickets()
fn seal_stateless_ticket<B>(ring: const TicketKeyRing&, psk: const u8[..48]&, cipher_suite: u16, issued_at_ms: i64, nonce_iv: const u8[12]&, out_ticket: B&) -> bool
fn open_stateless_ticket(ring: const TicketKeyRing&, raw_ticket: const u8[:], now_ms: i64) -> CachedSessionTicket, bool
```

### Record layer and QUIC crypto streams

Seals and decrypts TLS 1.3 AEAD records, computes nonces, and ingests QUIC
CRYPTO frames for `quic/` and reactor callers (`tls/record.goose`,
`tls/session.goose`).

```goose
fn record_seal_into(cipher_suite: u16, key: const u8[:], iv: const u8[12]&, seq_num: u64, inner_type: u8, plaintext: const u8[:], out_ciphertext: u8[:]) -> i64, Alert, bool
fn record_decrypt_into(cipher_suite: u16, key: const u8[:], iv: const u8[12]&, seq_num: u64, record_header: const u8[:], record_payload: const u8[:], out_plaintext: u8[:]) -> i64, u8, Alert, bool
checkfree fn parse_record_header(hdr_bytes: const u8[:]) -> u8, u16, u16, Alert, bool
checkfree inline fn compute_record_nonce(iv: const u8[12]&, seq_num: u64) -> u8[12], bool
checkfree inline fn increment_record_seq_num(seq_num: u64&) -> bool
checkfree fn unpack_inner_plaintext(decrypted: const u8[:]) -> const u8[:], u8, Alert
checkfree fn provide_quic_data(conn: QuicCryptoConn&, level: QuicEncryptionLevel, data: const u8[:]) -> Alert
checkfree fn quic_crypto_stream_ingest(stream: QuicCryptoStream&, offset: u64, data: const u8[:]) -> i64, bool
checkfree inline fn quic_extract_hp_sample(pkt: const u8[:], pn_offset: u32) -> const u8[:], bool
fn cipher_slot_seal_app_data<B>(slot_idx: u16, plain_in: const u8[:], out_cipher: B&) -> bool
fn cipher_slot_unseal_records<B>(slot_idx: u16, cipher_in: const u8[:], out_plain: B&) -> i64, SliceUnsealStatus
fn cipher_slot_seal_close_notify<B>(slot_idx: u16, out_cipher: B&) -> bool
```

### Internal cross-file contracts

Cross-file helpers shared inside `tls/` across `wing_tls` and
`wing_tls_internal`:

| Function | File | Description |
| :--- | :--- | :--- |
| `get_any_asn1_element` | `tls/asn1.goose` | Reads one canonical DER TLV with any single-byte tag (X.690 §8.1.2.4) |
| `get_asn1_bit_string` | `tls/asn1.goose` | Reads a DER BIT STRING and checks unused trailing bit rules |
| `get_asn1_element` | `tls/asn1.goose` | Reads one DER TLV matching the expected single-byte tag |
| `get_asn1_integer` | `tls/asn1.goose` | Reads a canonical DER INTEGER into `out_val` (X.690 §8.3) |
| `parse_asn1_time` | `tls/asn1.goose` | Parses UTCTime or GeneralizedTime DER bytes to Unix epoch seconds |
| `parse_generalized_time` | `tls/asn1.goose` | Parses RFC 5280 §4.1.2.5 GeneralizedTime DER bytes to Unix seconds |
| `span_from_end` | `tls/asn1.goose` | Builds a `Span16` from container end offset, remaining bytes, and length |
| `span_slice` | `tls/asn1.goose` | Returns the sub-slice referenced by a validated `Span16` |
| `validate_asn1_bit_string` | `tls/asn1.goose` | Checks DER BIT STRING unused-bit count and zeroed padding bits |
| `validate_asn1_integer` | `tls/asn1.goose` | Checks canonical DER INTEGER encoding and positive serial rules |
| `tls_openssl_supports_mlkem` | `tls/backend.goose` | Reports whether loaded OpenSSL supports X25519MLKEM768 (>= 3.5.0) |
| `kind_to_native_i32` | `tls/backend_native_internal.goose` | Maps `TlsBackendKind` to its C-shim integer backend code |
| `min_version_to_native_i32` | `tls/backend_native_internal.goose` | Maps `TlsMinVersion` to its C-shim minimum TLS version code |
| `native_backend_rejects_cfg` | `tls/backend_native_internal.goose` | Checks whether native C-shim backends reject fields in `cfg` |
| `native_i32_to_kind` | `tls/backend_native_internal.goose` | Maps a C-shim backend integer code back to `TlsBackendKind` |
| `native_i32_to_status` | `tls/backend_native_internal.goose` | Maps a C-shim status integer code to `TlsBackendStatus` |
| `native_tls_backend_available` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_available`: queries backend availability |
| `native_tls_backend_client_sni` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_client_sni`: copies peer SNI into `dst` |
| `native_tls_backend_close` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_close`: frees a native endpoint handle |
| `native_tls_backend_drain_wire` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_drain_wire`: drains pending wire ciphertext |
| `native_tls_backend_feed_wire` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_feed_wire`: feeds inbound wire ciphertext |
| `native_tls_backend_has_peer_cert` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_has_peer_cert`: checks peer cert presence |
| `native_tls_backend_is_established` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_is_established`: checks handshake completion |
| `native_tls_backend_key_update` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_key_update`: triggers TLS 1.3 KeyUpdate |
| `native_tls_backend_open` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_open`: opens a native TLS endpoint handle |
| `native_tls_backend_peer_cert_chain_der` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_peer_cert_chain_der`: copies peer DER chain |
| `native_tls_backend_peer_cert_der` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_peer_cert_der`: copies peer leaf DER cert |
| `native_tls_backend_pending_wire` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_pending_wire`: returns queued wire bytes |
| `native_tls_backend_read_app` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_read_app`: reads decrypted app plaintext |
| `native_tls_backend_selected_alpn` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_selected_alpn`: copies negotiated ALPN |
| `native_tls_backend_selected_group` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_selected_group`: returns negotiated group ID |
| `native_tls_backend_session_reused` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_session_reused`: checks session resumption |
| `native_tls_backend_set_keylog` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_set_keylog`: sets SSLKEYLOGFILE path |
| `native_tls_backend_set_ocsp_response` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_set_ocsp_response`: attaches stapled OCSP |
| `native_tls_backend_shutdown` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_shutdown`: queues close_notify alert |
| `native_tls_backend_step_handshake` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_step_handshake`: advances native handshake |
| `native_tls_backend_write_app` | `tls/backend_native_internal.goose` | FFI `wing_tls_backend_write_app`: encrypts app plaintext |
| `native_quic_crypto_available` | `tls/backend_native_internal.goose` | FFI `wing_quic_crypto_available`: reports EVP QUIC crypto availability |
| `native_quic_crypto_fips_active` | `tls/backend_native_internal.goose` | FFI `wing_quic_crypto_fips_active`: reports FIPS mode status |
| `native_quic_crypto_hkdf_expand_label` | `tls/backend_native_internal.goose` | FFI `wing_quic_crypto_hkdf_expand_label`: derives labeled HKDF output |
| `native_quic_crypto_hkdf_extract` | `tls/backend_native_internal.goose` | FFI `wing_quic_crypto_hkdf_extract`: extracts HKDF/HMAC output |
| `native_quic_crypto_aead_open` | `tls/backend_native_internal.goose` | FFI `wing_quic_crypto_aead_open`: opens AES-GCM packet payloads |
| `native_quic_crypto_aead_seal` | `tls/backend_native_internal.goose` | FFI `wing_quic_crypto_aead_seal`: seals AES-GCM packet payloads |
| `native_quic_crypto_hp_mask` | `tls/backend_native_internal.goose` | FFI `wing_quic_crypto_hp_mask`: computes AES-ECB HP mask |
| `native_quic_crypto_hp_mask_batch` | `tls/backend_native_internal.goose` | FFI `wing_quic_crypto_hp_mask_batch`: computes batch HP masks |
| `native_quic_crypto_rand_bytes` | `tls/backend_native_internal.goose` | FFI `wing_quic_crypto_rand_bytes`: fills bytes from system RNG |
| `native_quic_tls_available` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_available`: reports QUIC TLS backend availability |
| `native_quic_tls_client_sni` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_client_sni`: copies offered/negotiated SNI |
| `native_quic_tls_close` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_close`: releases a native QUIC-TLS slot |
| `native_quic_tls_drain_crypto` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_drain_crypto`: drains outbound CRYPTO bytes |
| `native_quic_tls_last_alert` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_last_alert`: returns last fatal TLS alert |
| `native_quic_tls_negotiated_alpn` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_negotiated_alpn`: copies negotiated ALPN |
| `native_quic_tls_open_client` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_open_client`: opens native QUIC-TLS client |
| `native_quic_tls_open_server` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_open_server`: opens native QUIC-TLS server |
| `native_quic_tls_peer_tp` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_peer_tp`: copies peer transport parameters |
| `native_quic_tls_provide_crypto` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_provide_crypto`: feeds inbound CRYPTO bytes |
| `native_quic_tls_selected_group` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_selected_group`: returns negotiated group ID |
| `native_quic_tls_set_credentials_pem` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_set_credentials_pem`: installs deferred credentials |
| `native_quic_tls_start` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_start`: drives client QUIC-TLS handshake |
| `native_quic_tls_take_secret` | `tls/backend_native_internal.goose` | FFI `wing_quic_tls_take_secret`: pops next derived traffic secret |
| `native_tls_client_ctx_add_ca_pem` | `tls/backend_native_internal.goose` | FFI `wing_tls_client_ctx_add_ca_pem`: loads CA PEM into client ctx |
| `native_tls_client_ctx_close` | `tls/backend_native_internal.goose` | FFI `wing_tls_client_ctx_close`: releases a native client context |
| `native_tls_client_ctx_create` | `tls/backend_native_internal.goose` | FFI `wing_tls_client_ctx_create`: allocates a native client context |
| `native_tls_client_ctx_open_endpoint` | `tls/backend_native_internal.goose` | FFI `wing_tls_client_ctx_open_endpoint`: opens endpoint from ctx |
| `native_tls_client_ctx_retain` | `tls/backend_native_internal.goose` | FFI `wing_tls_client_ctx_retain`: keeps a native client context |
| `native_tls_client_ctx_set_client_cert_pem` | `tls/backend_native_internal.goose` | FFI `wing_tls_client_ctx_set_client_cert_pem`: sets mTLS PEM |
| `native_tls_client_ctx_set_groups` | `tls/backend_native_internal.goose` | FFI `wing_tls_client_ctx_set_groups`: sets client ctx groups |
| `native_tls_openssl_supports_mlkem` | `tls/backend_native_internal.goose` | FFI `wing_tls_openssl_supports_mlkem`: probes ML-KEM support |
| `native_tls_server_ctx_add_sni_cert_file` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_add_sni_cert_file`: loads SNI cert file |
| `native_tls_server_ctx_add_sni_cert_pem` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_add_sni_cert_pem`: loads SNI cert PEM |
| `native_tls_server_ctx_clear_acme_cert` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_clear_acme_cert`: clears ACME cert |
| `native_tls_server_ctx_close` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_close`: releases a native server context |
| `native_tls_server_ctx_create` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_create`: allocates a native server context |
| `native_tls_server_ctx_open_endpoint` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_open_endpoint`: opens endpoint from ctx |
| `native_tls_server_ctx_retain` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_retain`: keeps a native server context |
| `native_tls_server_ctx_set_acme_cert_pem` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_set_acme_cert_pem`: sets ACME cert PEM |
| `native_tls_server_ctx_set_default_cert_pem` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_set_default_cert_pem`: sets default PEM |
| `native_tls_server_ctx_set_default_ocsp_response` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_set_default_ocsp_response`: sets OCSP |
| `native_tls_server_ctx_set_groups` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_set_groups`: sets server ctx groups |
| `native_tls_server_ctx_set_sni_ocsp_response` | `tls/backend_native_internal.goose` | FFI `wing_tls_server_ctx_set_sni_ocsp_response`: sets SNI OCSP |
| `native_tls_set_process_ticket_keys` | `tls/backend_native_internal.goose` | FFI `wing_tls_set_process_ticket_keys`: installs STEK key bytes |
| `normalize_native_server_name` | `tls/backend_native_internal.goose` | Strips brackets around IPv6 literals and flags IP server names |
| `open_native_ossl_ep_with_groups` | `tls/backend_native_internal.goose` | Opens standalone OpenSSL endpoint with explicit `allowed_groups` |
| `pack_client_ctx_flags` | `tls/backend_native_internal.goose` | Packs `TlsClientCtxConfig` booleans into native C-shim flag bits |
| `pack_native_verify_flags` | `tls/backend_native_internal.goose` | Packs `TlsBackendConfig` verification options into flag bits |
| `pack_server_ctx_flags` | `tls/backend_native_internal.goose` | Packs `TlsServerCtxConfig` options into native C-shim flag bits |
| `resolve_native_open_kind` | `tls/backend_native_internal.goose` | Selects an available native backend kind for `cfg` and role |
| `should_route_to_pure_backend` | `tls/backend_native_internal.goose` | Decides whether `cfg` requires the PureGoose TLS 1.3 backend |
| `sync_endpoint_hs_status` | `tls/backend_native_internal.goose` | Syncs `established` and `peer_closed` flags after handshake step |
| `sync_endpoint_peer_close` | `tls/backend_native_internal.goose` | Syncs `peer_closed` on `Closed` or `UnexpectedEof` status |
| `extract_ch_sni_fast` | `tls/backend_pure_hs_internal.goose` | Zero-alloc ClientHello SNI scanner for deferred credential lookup |
| `open_endpoint_with_role` | `tls/backend_pure_hs_internal.goose` | Opens a PureGoose sans-IO `TlsEndpoint` for client or server role |
| `pure_build_finished_msg` | `tls/backend_pure_hs_internal.goose` | Formats a framed TLS 1.3 Finished handshake message |
| `pure_check_zero_rtt_replay` | `tls/backend_pure_hs_internal.goose` | Checks a 0-RTT ticket ID against the global strike register |
| `pure_flight_push_hs_msg` | `tls/backend_pure_hs_internal.goose` | Buffers server handshake messages into one 16 KiB TLS 1.3 record |
| `pure_step_handshake_loop` | `tls/backend_pure_hs_internal.goose` | Advances the PureGoose client or server handshake state machine |
| `alloc_pure_peer_cert_slot_mt` | `tls/backend_pure_internal.goose` | Allocates a peer certificate storage slot for a PureGoose endpoint |
| `alloc_pure_tls_slot` | `tls/backend_pure_internal.goose` | Allocates a generation-tagged `PureTlsSlot` from the Nest arena |
| `compact_and_zeroize_wire_in` | `tls/backend_pure_internal.goose` | Compacts `wire_in` after consuming bytes and wipes stale tail |
| `decode_alpn_wire_to_csv` | `tls/backend_pure_internal.goose` | Converts length-prefixed ALPN wire bytes to a CSV string |
| `ensure_pure_hs_ext` | `tls/backend_pure_internal.goose` | Lazily allocates `PureTlsHsExt` scratch state for a handshake |
| `ensure_pure_io_bufs_mt` | `tls/backend_pure_internal.goose` | Lazily allocates `PureTlsIoBufs` for a live `PureTlsSlot` |
| `is_live_pure_slot` | `tls/backend_pure_internal.goose` | Checks `NestSlot` liveness and generation match for `PureTlsSlot` |
| `pure_accept_ccs_record` | `tls/backend_pure_internal.goose` | Validates a middlebox-compatibility CCS record (RFC 8446 §5) |
| `pure_append_plaintext_hs` | `tls/backend_pure_internal.goose` | Appends plaintext handshake bytes into the PureGoose HS buffer |
| `pure_clear_pending_ch` | `tls/backend_pure_internal.goose` | Clears staged ClientHello bytes from inline scratch or `PureTlsHsExt` |
| `pure_commit_hs_plain_msg` | `tls/backend_pure_internal.goose` | Consumes a zero-copy encrypted handshake message span from `hs_plain` |
| `pure_derive_hs_traffic_keys` | `tls/backend_pure_internal.goose` | Derives PureGoose client and server handshake traffic keys |
| `pure_detach_cipher_slot` | `tls/backend_pure_internal.goose` | Detaches and returns the underlying `CipherSlot` index from `ep` |
| `pure_endpoint_client_authenticated` | `tls/backend_pure_internal.goose` | Reports whether mTLS client auth succeeded on `ep` |
| `pure_endpoint_drain_wire` | `tls/backend_pure_internal.goose` | Copies pending outbound TLS ciphertext from `ep` into `dst` |
| `pure_endpoint_early_data_accepted` | `tls/backend_pure_internal.goose` | Reports whether the server accepted 0-RTT early data |
| `pure_endpoint_ech_accepted` | `tls/backend_pure_internal.goose` | Reports whether ECH was accepted during the handshake |
| `pure_endpoint_ech_retry_configs` | `tls/backend_pure_internal.goose` | Returns ECH retry configs received from the server |
| `pure_endpoint_feed_wire` | `tls/backend_pure_internal.goose` | Ingests inbound wire ciphertext bytes into a PureGoose endpoint |
| `pure_endpoint_key_update` | `tls/backend_pure_internal.goose` | Queues a TLS 1.3 KeyUpdate record on a PureGoose endpoint |
| `pure_endpoint_last_alert` | `tls/backend_pure_internal.goose` | Returns the last TLS alert recorded on a PureGoose endpoint |
| `pure_endpoint_peer_cert_chain_der` | `tls/backend_pure_internal.goose` | Copies the peer DER certificate chain into `out` |
| `pure_endpoint_peer_cert_der` | `tls/backend_pure_internal.goose` | Returns the peer leaf certificate DER bytes from `ep` |
| `pure_endpoint_pending_wire` | `tls/backend_pure_internal.goose` | Returns the number of outbound ciphertext bytes queued on `ep` |
| `pure_endpoint_read_app` | `tls/backend_pure_internal.goose` | Decrypts pending TLS 1.3 application data into `dst` |
| `pure_endpoint_read_early_data` | `tls/backend_pure_internal.goose` | Decrypts buffered 0-RTT early data on a server endpoint |
| `pure_endpoint_session_reused` | `tls/backend_pure_internal.goose` | Reports whether PSK session resumption occurred on `ep` |
| `pure_endpoint_reject_sni` | `tls/backend_pure_internal.goose` | Rejects a deferred-SNI PureGoose endpoint with fatal `unrecognized_name` |
| `pure_endpoint_set_server_credentials_pem` | `tls/backend_pure_internal.goose` | Loads PEM server cert and key onto a PureGoose endpoint |
| `pure_endpoint_set_stapled_ocsp` | `tls/backend_pure_internal.goose` | Attaches a pooled OCSP staple handle to a PureGoose endpoint |
| `pure_endpoint_shutdown` | `tls/backend_pure_internal.goose` | Queues a `close_notify` alert on a PureGoose endpoint |
| `pure_endpoint_write_app` | `tls/backend_pure_internal.goose` | Seals application plaintext into outbound TLS 1.3 records |
| `pure_endpoint_write_early_data` | `tls/backend_pure_internal.goose` | Seals client 0-RTT early data before handshake completion |
| `pure_fail_with_alert` | `tls/backend_pure_internal.goose` | Records a fatal alert, queues it on the wire, and wipes secrets |
| `pure_install_app_keys` | `tls/backend_pure_internal.goose` | Installs 1-RTT application traffic keys onto a `PureTlsSlot` |
| `pure_next_encrypted_hs_msg_buf` | `tls/backend_pure_internal.goose` | Decrypts and extracts the next handshake message frame |
| `pure_next_encrypted_hs_msg_span` | `tls/backend_pure_internal.goose` | Decrypts and returns a zero-copy span inside `hs_plain` |
| `pure_peek_hs_msg_frame` | `tls/backend_pure_internal.goose` | Checks header length and returns one framed handshake message |
| `pure_pending_ch_slice` | `tls/backend_pure_internal.goose` | Returns the staged ClientHello slice from scratch or `PureTlsHsExt` |
| `pure_pop_plaintext_hs_msg_buf` | `tls/backend_pure_internal.goose` | Pops one complete plaintext handshake message from `wire_in` |
| `pure_pop_server_ch_msg` | `tls/backend_pure_internal.goose` | Reassembles a server ClientHello up to 16 KiB with lazy ext spill |
| `pure_queue_fatal_alert` | `tls/backend_pure_internal.goose` | Appends a plaintext or encrypted fatal alert record to `wire_out` |
| `pure_seal_hs_to_wire` | `tls/backend_pure_internal.goose` | Encrypts a handshake message and appends it to `wire_out` |
| `pure_set_pending_ch_locked` | `tls/backend_pure_internal.goose` | Stages a server ClientHello up to 16 KiB while slot lock is held |
| `pure_set_pending_ch_mt` | `tls/backend_pure_internal.goose` | Thread-safely stages a server ClientHello up to 16 KiB |
| `pure_store_client_ech_retry_configs` | `tls/backend_pure_internal.goose` | Persists client ECH retry configs in lazy `PurePeerCertSlot` |
| `pure_take_wire_in_leftover` | `tls/backend_pure_internal.goose` | Copies trailing unread `wire_in` bytes to `out_dst` and clears |
| `release_pure_hs_scratch_mt` | `tls/backend_pure_internal.goose` | Wipes and frees `PureTlsHsScratch` and ECH extension state |
| `release_pure_peer_cert_mt` | `tls/backend_pure_internal.goose` | Releases the peer certificate slot owned by `PureTlsSlot` |
| `release_pure_server_signing_creds_mt` | `tls/backend_pure_internal.goose` | Releases server signing key slots owned by `PureTlsSlot` |
| `reset_and_wipe_pure_slot_locked` | `tls/backend_pure_internal.goose` | Wipes secrets and resets a `PureTlsSlot` before release |
| `wipe_pure_hs_secrets` | `tls/backend_pure_internal.goose` | Zeroizes handshake traffic keys and key schedule on `PureTlsSlot` |
| `endpoint_run_handshake_fd` | `tls/backend_transport_internal.goose` | Drives a sans-IO `TlsEndpoint` handshake to completion over `fd` |
| `endpoint_try_read_buffered` | `tls/backend_transport_internal.goose` | Reads already-buffered plaintext from an endpoint slot |
| `get_backend_transport_ep` | `tls/backend_transport_internal.goose` | Fetches the `TlsEndpoint` and generation for a transport slot |
| `pure_open_blocking_client_endpoint` | `tls/backend_transport_internal.goose` | Opens a PureGoose client endpoint configured for blocking FD |
| `pure_open_blocking_server_endpoint` | `tls/backend_transport_internal.goose` | Opens a PureGoose server endpoint configured for blocking FD |
| `release_backend_transport_slot` | `tls/backend_transport_internal.goose` | Closes and frees a generation-checked transport endpoint slot |
| `set_backend_transport_ep` | `tls/backend_transport_internal.goose` | Writes updated `TlsEndpoint` state back to its transport slot |
| `decompress_certificate_payload` | `tls/cert_compression.goose` | Decompresses RFC 8879 certificate payload with bomb quotas |
| `encode_compressed_certificate` | `tls/cert_compression.goose` | Serializes an RFC 8879 §4 CompressedCertificate handshake body |
| `parse_compressed_certificate_msg` | `tls/cert_compression.goose` | Parses an RFC 8879 §4 CompressedCertificate handshake message |
| `crl_len` | `tls/crl.goose` | Returns the DER byte length stored in `CrlHandle`, or 0 if stale |
| `crl_release` | `tls/crl.goose` | Releases one reference to `CrlHandle`; idempotent if stale |
| `crl_retain` | `tls/crl.goose` | Increments the refcount of a live `CrlHandle` |
| `parse_asn1_serial_u64` | `tls/crl.goose` | Parses a positive ASN.1 DER serial integer up to 8 bytes into `u64` |
| `ech_fsm_on_encrypted_extensions` | `tls/ech.goose` | Handles EE ECH `retry_configs` and rejects unsolicited ECH exts |
| `alpn_offer_contains` | `tls/ech_internal.goose` | Checks whether `selected` appears inside an ALPN offer list |
| `append_ech_inner_sni_and_alpn` | `tls/ech_internal.goose` | Appends inner SNI and ALPN extensions to an ECH ClientHelloInner |
| `build_ech_inner_extension` | `tls/ech_internal.goose` | Encodes the empty type-0x01 ECH inner extension (RFC 9849 §5) |
| `build_ech_outer_extension` | `tls/ech_internal.goose` | Encodes the ECH outer extension carrying `enc` and payload |
| `build_encoded_client_hello_inner` | `tls/ech_internal.goose` | Builds padded EncodedClientHelloInner with outer_extensions |
| `compute_ech_confirm_from_transcript` | `tls/ech_internal.goose` | Computes the 8-byte ECH accept confirmation from transcript |
| `ech_config_allows_cipher` | `tls/ech_internal.goose` | Checks whether an `EchConfig` advertises the given HPKE suite |
| `ech_fsm_on_server_hello` | `tls/ech_internal.goose` | Advances the ECH client FSM on ServerHello or HRR confirmation |
| `find_hrr_ech_confirm_offset` | `tls/ech_internal.goose` | Finds the 8-byte ECH confirmation field inside an HRR body |
| `is_supported_ech_cipher` | `tls/ech_internal.goose` | Reports whether this build supports the given HPKE cipher suite |
| `parse_ech_config_entry` | `tls/ech_internal.goose` | Parses one ECHConfig entry into `Accepted`, `Skipped`, or `Invalid` |
| `parse_ech_config_list_syntax` | `tls/ech_internal.goose` | Validates ECHConfigList wire framing and parses entries |
| `zeroize_ech_client_state` | `tls/ech_internal.goose` | Wipes ECH mode, SNI, HPKE, and transcript fields before pool reuse |
| `cache_session_ticket` | `tls/handshake.goose` | Stores a `NewSessionTicketMsg` enforcing per-connection flood caps |
| `encode_certificate_request` | `tls/handshake.goose` | Encodes a TLS 1.3 CertificateRequest body (RFC 8446 §4.3.2) |
| `encode_client_certificate_verify` | `tls/handshake.goose` | Encodes client CertificateVerify rejecting legacy schemes |
| `find_extension` | `tls/handshake.goose` | Looks up an extension type in parsed `ExtensionEntry[..64]` |
| `is_hello_retry_request` | `tls/handshake.goose` | Checks whether `server_random` equals the RFC 8446 §4.1.3 HRR value |
| `parse_certificate_request` | `tls/handshake.goose` | Parses a TLS 1.3 CertificateRequest handshake payload |
| `parse_certificate_verify` | `tls/handshake.goose` | Parses scheme and signature bytes from CertificateVerify |
| `parse_extensions_block` | `tls/handshake.goose` | Parses a TLS extension vector rejecting duplicates |
| `parse_handshake_header` | `tls/handshake.goose` | Decodes the 4-byte TLS handshake type and 24-bit length header |
| `parse_key_update` | `tls/handshake.goose` | Parses the 1-byte KeyUpdate `request_update` field (RFC 8446 §4.6.3) |
| `parse_live_server_hello` | `tls/handshake.goose` | Parses ServerHello or HelloRetryRequest wire fields |
| `parse_new_session_ticket` | `tls/handshake.goose` | Parses a TLS 1.3 NewSessionTicket payload (RFC 8446 §4.6.1) |
| `parse_sni_extension` | `tls/handshake.goose` | Parses the SNI extension into a validated hostname buffer |
| `validate_server_random_downgrade` | `tls/handshake.goose` | Detects TLS 1.2/1.1 downgrade sentinels in `server_random` |
| `check_and_add_extension` | `tls/handshake_internal.goose` | Rejects duplicate extension types and appends to `entries` |
| `check_and_add_version` | `tls/handshake_internal.goose` | Rejects duplicate versions and records `ver` in `seen_versions` |
| `classify_nst_failure_alert` | `tls/handshake_internal.goose` | Maps a malformed NewSessionTicket body to its fatal TLS alert |
| `client_wait_cert_cr_transition` | `tls/handshake_internal.goose` | Client FSM step waiting for Certificate, CompressedCert, or CR |
| `client_wait_cert_or_cv_transition` | `tls/handshake_internal.goose` | Client FSM step waiting for Certificate or CertificateVerify |
| `client_wait_post_transition` | `tls/handshake_internal.goose` | Client post-handshake FSM step validating auth and KeyUpdate |
| `client_wait_pre_transition` | `tls/handshake_internal.goose` | Client pre-encryption FSM step for ServerHello and HRR |
| `encode_cert_req_ext_sig_algs` | `tls/handshake_internal.goose` | Encodes `signature_algorithms` extension inside CertificateRequest |
| `encode_key_share_client_extension` | `tls/handshake_internal.goose` | Encodes client `key_share` extension (type 51, RFC 8446 §4.2.8) |
| `encode_key_share_server_extension` | `tls/handshake_internal.goose` | Encodes server `key_share` extension (type 51, RFC 8446 §4.2.8) |
| `has_conflicting_ticket` | `tls/handshake_internal.goose` | Checks whether a ticket conflicts in nonce or payload with cache |
| `is_tls_grease_u16` | `tls/handshake_internal.goose` | Reports whether a 16-bit code point is a GREASE value (RFC 8701) |
| `match_alpn_protocol` | `tls/handshake_internal.goose` | Flags whether an ALPN name matches `h3`, `h2`, or `http/1.1` |
| `parse_compress_certificate_ext` | `tls/handshake_internal.goose` | Parses RFC 8879 `compress_certificate` algorithm IDs |
| `parse_key_share_server_extension` | `tls/handshake_internal.goose` | Parses server `key_share` group and key exchange slice |
| `read_cert_req_context` | `tls/handshake_internal.goose` | Reads `certificate_request_context` enforcing post-HS rules |
| `read_cert_req_sig_algs` | `tls/handshake_internal.goose` | Reads required `signature_algorithms` list in CertificateRequest |
| `read_sni_entry` | `tls/handshake_internal.goose` | Reads one ServerName entry and rejects duplicate `host_name` |
| `read_ticket_bytes` | `tls/handshake_internal.goose` | Reads the opaque ticket vector from a NewSessionTicket body |
| `read_ticket_extensions` | `tls/handshake_internal.goose` | Parses NewSessionTicket extensions including early_data and flags |
| `read_ticket_nonce` | `tls/handshake_internal.goose` | Reads the ticket nonce vector from a NewSessionTicket body |
| `select_alpn_result` | `tls/handshake_internal.goose` | Picks preferred `NegotiatedAlpn` from matched ALPN flags |
| `server_wait_cert_step` | `tls/handshake_internal.goose` | Server FSM step accepting client Certificate or CompressedCert |
| `server_wait_cv_step` | `tls/handshake_internal.goose` | Server FSM step requiring CertificateVerify for non-empty cert |
| `server_wait_done_transition` | `tls/handshake_internal.goose` | Server post-handshake FSM step handling KeyUpdate and Finished |
| `server_wait_initial_transition` | `tls/handshake_internal.goose` | Server FSM step validating initial ClientHello transition |
| `validate_client_key_share_entries` | `tls/handshake_internal.goose` | Validates client `key_share` entry framing and duplicates |
| `validate_sh_or_hrr_extensions` | `tls/handshake_internal.goose` | Checks permitted extensions in ServerHello or HRR messages |
| `validate_sni_host_bytes` | `tls/handshake_internal.goose` | Checks RFC 6066 SNI ASCII hostname syntax and max 253 bytes |
| `validate_ticket_tls_flags` | `tls/handshake_internal.goose` | Validates RFC 8446 ticket `tls_flags` extension encoding |
| `build_ech_grease_extension` | `tls/handshake_io_client_internal.goose` | Builds a 202-byte GREASE outer ECH extension payload |
| `build_ech_sealed_client_hello` | `tls/handshake_io_client_internal.goose` | Seals ClientHelloInner into ClientHelloOuter and wipes secrets |
| `classify_cert_failure_alert` | `tls/handshake_io_client_internal.goose` | Maps a server Certificate parse failure to its fatal alert |
| `classify_ee_failure_alert` | `tls/handshake_io_client_internal.goose` | Maps an EncryptedExtensions failure to its fatal alert |
| `classify_sh_failure_alert` | `tls/handshake_io_client_internal.goose` | Maps a ServerHello parse failure to its fatal TLS alert |
| `find_ch_outer_ech_payload_offset` | `tls/handshake_io_client_internal.goose` | Finds ECH payload offset inside a serialized ClientHelloOuter |
| `is_group_offered_in_client_hello` | `tls/handshake_io_client_internal.goose` | Checks whether `selected_group` was offered in ClientHello |
| `patch_client_hello_psk_binder` | `tls/handshake_io_client_internal.goose` | Recomputes and patches the PSK binder bytes inside ClientHello |
| `regenerate_client_hrr_keyshare` | `tls/handshake_io_client_internal.goose` | Generates a fresh client key share for the HRR-requested group |
| `tls_populate_cipher_slot_keys` | `tls/handshake_io_client_internal.goose` | Writes traffic keys, IVs, and suites into a `CipherSlot` |
| `tls_setup_client_cipher_slot` | `tls/handshake_io_client_internal.goose` | Configures a client `CipherSlot` after handshake completes |
| `verify_ech_server_hello_acceptance` | `tls/handshake_io_client_internal.goose` | Verifies ECH acceptance sentinel in ServerHello.random[24..32] |
| `verify_server_cert_and_signature` | `tls/handshake_io_client_internal.goose` | Verifies server cert chain, SAN, revocation, CT, and CV sig |
| `generate_server_handshake_keys_for_group` | `tls/handshake_io_server_internal.goose` | Generates server key share and ECDHE/PQ secret for `group` |
| `parse_server_client_hello` | `tls/handshake_io_server_internal.goose` | Parses and validates ClientHello extensions and PSK choice |
| `tls_setup_server_cipher_slot` | `tls/handshake_io_server_internal.goose` | Configures a server `CipherSlot` after handshake completes |
| `try_decrypt_ech_ch1_with_ctx` | `tls/handshake_io_server_internal.goose` | Attempts HPKE decryption of initial ClientHelloOuter ECH |
| `try_decrypt_ech_ch2_with_ctx` | `tls/handshake_io_server_internal.goose` | Attempts HPKE decryption of post-HRR ClientHelloOuter2 ECH |
| `verify_client_cert_and_signature` | `tls/handshake_io_server_internal.goose` | Verifies mTLS client cert chain and CertificateVerify signature |
| `zeroize_server_ch_choice` | `tls/handshake_io_server_internal.goose` | Wipes PSK and secret fields inside `ServerClientHelloChoice` |
| `apply_hrr_server_hello_exts` | `tls/handshake_wire_internal.goose` | Applies validated HelloRetryRequest extensions to client state |
| `apply_regular_server_hello_exts` | `tls/handshake_wire_internal.goose` | Applies validated ServerHello extensions to client state |
| `compress_hrr_transcript` | `tls/handshake_wire_internal.goose` | Compresses CH1 transcript into synthetic `message_hash` framing |
| `decompress_incoming_certificate` | `tls/handshake_wire_internal.goose` | Decompresses RFC 8879 certificate checking offered algorithms |
| `early_data_can_send_eoed` | `tls/handshake_wire_internal.goose` | Reports whether sending EndOfEarlyData is valid |
| `early_data_on_encrypted_extensions` | `tls/handshake_wire_internal.goose` | Updates 0-RTT state from EncryptedExtensions acceptance |
| `early_data_record_sent` | `tls/handshake_wire_internal.goose` | Tracks sent 0-RTT bytes against `max_early_data_size` |
| `encode_client_certificate_chain` | `tls/handshake_wire_internal.goose` | Encodes a TLS 1.3 client Certificate message (empty or leaf) |
| `encode_compress_certificate_extension` | `tls/handshake_wire_internal.goose` | Encodes the RFC 8879 §3 `compress_certificate` extension |
| `encode_handshake_header` | `tls/handshake_wire_internal.goose` | Encodes a 4-byte TLS handshake type and 24-bit length header |
| `encode_key_update` | `tls/handshake_wire_internal.goose` | Encodes a 1-byte TLS 1.3 KeyUpdate payload |
| `encode_new_session_ticket` | `tls/handshake_wire_internal.goose` | Encodes a TLS 1.3 NewSessionTicket payload (RFC 8446 §4.6.1) |
| `encode_post_handshake_auth_extension` | `tls/handshake_wire_internal.goose` | Encodes the zero-length `post_handshake_auth` extension |
| `encode_quic_tp_extension` | `tls/handshake_wire_internal.goose` | Encodes the QUIC transport parameters extension (0x0039) |
| `encode_supported_groups_extension` | `tls/handshake_wire_internal.goose` | Encodes `supported_groups` extension (type 10, RFC 8446 §4.2.7) |
| `has_downgrade_sentinel` | `tls/handshake_wire_internal.goose` | Checks `server_random[24..32]` for RFC 8446 downgrade tags |
| `on_key_update_app_data` | `tls/handshake_wire_internal.goose` | Resets consecutive KeyUpdate counter on application data |
| `parse_client_supported_versions` | `tls/handshake_wire_internal.goose` | Parses client `supported_versions` checking for TLS 1.3 |
| `parse_key_share_client_extension` | `tls/handshake_wire_internal.goose` | Parses client `key_share` entry vector slice |
| `parse_server_supported_versions` | `tls/handshake_wire_internal.goose` | Parses server `supported_versions` selecting one version |
| `read_cert_req_extensions` | `tls/handshake_wire_internal.goose` | Parses extensions inside a CertificateRequest message |
| `read_server_hello_preamble` | `tls/handshake_wire_internal.goose` | Reads version, random, session ID, suite, and compression fields |
| `serialize_cookie_extension` | `tls/handshake_wire_internal.goose` | Encodes a non-empty TLS 1.3 `cookie` extension |
| `track_received_key_update` | `tls/handshake_wire_internal.goose` | Enforces flood limits on consecutive empty KeyUpdate messages |
| `validate_hrr_cipher_suite` | `tls/handshake_wire_internal.goose` | Verifies ServerHello cipher suite matches HRR cipher suite |
| `validate_hrr_selected_group` | `tls/handshake_wire_internal.goose` | Verifies HRR selected group was offered and not already sent |
| `validate_server_early_data_cipher` | `tls/handshake_wire_internal.goose` | Verifies 0-RTT negotiated suite matches the PSK cipher suite |
| `validate_server_handshake_transition_auth` | `tls/handshake_wire_internal.goose` | Validates server FSM step with client auth policy |
| `verify_certificate_verify_sig` | `tls/handshake_wire_internal.goose` | Verifies a TLS 1.3 CertificateVerify signature (RFC 8446 §4.4.3) |
| `civil_to_epoch_seconds` | `tls/internal.goose` | Converts validated UTC calendar date and time to Unix seconds |
| `crl_find_serial_slot` | `tls/internal.goose` | Binary-searches sorted CRL serials returning slot or insert index |
| `is_aes_gcm_cipher_suite` | `tls/internal.goose` | Reports whether `cipher_suite` uses AES-128-GCM or AES-256-GCM |
| `is_stateless_ticket_within_lifetime` | `tls/internal.goose` | Checks stateless ticket age against lifetime bounds |
| `is_valid_p256_scalar` | `tls/internal.goose` | Checks a 32-byte P-256 private scalar is in `[1, n-1]` |
| `is_valid_rsa_pubkey_min_bits` | `tls/internal.goose` | Checks an RSA SPKI modulus meets minimum bit strength |
| `native_tls_state_lock` | `tls/internal.goose` | FFI `wing_tls_state_lock`: acquires a process-wide TLS mutex |
| `native_tls_state_unlock` | `tls/internal.goose` | FFI `wing_tls_state_unlock`: releases a process-wide TLS mutex |
| `u8_to_alert` | `tls/record.goose` | Maps a wire alert byte to `Alert` enum |
| `pack_sct_timestamp_ms` | `tls/internal.goose` | Combines high and low 32-bit halves into a 64-bit SCT timestamp |
| `parse_2digit` | `tls/internal.goose` | Parses two ASCII decimal digits at `buf[off..off+2]` |
| `pem_decode_body` | `tls/internal.goose` | Base64-decodes PEM armor body bytes into `out_der` |
| `pem_find_begin_line` | `tls/internal.goose` | Finds the next `-----BEGIN <label>-----` PEM boundary line |
| `pem_find_end_line` | `tls/internal.goose` | Finds the matching `-----END <label>-----` PEM boundary line |
| `pss_expected_salt_len` | `tls/internal.goose` | Returns expected RSA-PSS salt byte length for a hash ID |
| `hkdf_expand_label` | `tls/key_schedule.goose` | Computes TLS 1.3 `HKDF-Expand-Label` (RFC 8446 §7.1) |
| `is_all_zero_slice` | `tls/key_schedule.goose` | Reports whether every byte in `data` is zero |
| `ks_advance_to_handshake` | `tls/key_schedule.goose` | Advances `KeySchedule` from Early Secret to Handshake Secret |
| `ks_advance_to_master` | `tls/key_schedule.goose` | Advances `KeySchedule` from Handshake Secret to Master Secret |
| `ks_advance_to_resumption` | `tls/key_schedule.goose` | Derives `resumption_master_secret` from finished transcript |
| `ks_compute_finished_verify_data` | `tls/key_schedule.goose` | Computes Finished `verify_data` HMAC (RFC 8446 §4.4.4) |
| `ks_derive_early_traffic` | `tls/key_schedule.goose` | Derives client early traffic and exporter secrets from CH hash |
| `ks_derive_handshake_traffic` | `tls/key_schedule.goose` | Derives client and server handshake traffic secrets |
| `ks_derive_key_iv` | `tls/key_schedule.goose` | Derives AEAD key and 12-byte IV from a traffic secret |
| `ks_derive_resumption_psk` | `tls/key_schedule.goose` | Derives a session ticket PSK from `resumption_master_secret` |
| `ks_export_keying_material` | `tls/key_schedule.goose` | Exports TLS 1.3 keying material (RFC 8446 §7.5) |
| `ks_hkdf_extract_to_48` | `tls/key_schedule.goose` | Runs HKDF-Extract writing up to 48 bytes into `out` |
| `ks_init` | `tls/key_schedule.goose` | Initializes a `KeySchedule` for the negotiated cipher suite |
| `ks_init_early_secret` | `tls/key_schedule.goose` | Derives Early Secret from optional PSK or all-zero input |
| `ks_update_traffic_secret` | `tls/key_schedule.goose` | Ratchets a traffic secret with label `traffic upd` |
| `ks_zeroize` | `tls/key_schedule.goose` | Zeroizes all secret material stored in a `KeySchedule` |
| `strike_register_check_and_insert` | `tls/key_schedule.goose` | Rejects replayed 0-RTT ticket IDs and records fresh ones |
| `strike_register_init` | `tls/key_schedule.goose` | Initializes a bounded 0-RTT replay strike register |
| `truncate_client_hello_for_binder` | `tls/key_schedule.goose` | Slices ClientHello excluding trailing PSK binders |
| `validate_ticket_age` | `tls/key_schedule.goose` | Checks obfuscated ticket age against lifetime and clock skew |
| `verify_psk_binder` | `tls/key_schedule.goose` | Verifies a PSK binder tag over truncated ClientHello in CT |
| `verify_psk_binder_hash` | `tls/key_schedule.goose` | Verifies a PSK binder tag against a precomputed transcript hash |
| `tls_ocsp_staple_is_valid` | `tls/ocsp.goose` | Reports whether `OcspStapleHandle` points to a live slot |
| `tls_ocsp_staple_len` | `tls/ocsp.goose` | Returns stapled OCSP DER byte length, or 0 if empty or stale |
| `tls_ocsp_staple_read_into` | `tls/ocsp.goose` | Copies stapled OCSP DER bytes into `out` transactionally |
| `tls_ocsp_staple_release` | `tls/ocsp.goose` | Releases one reference to `OcspStapleHandle`; idempotent |
| `tls_ocsp_staple_retain` | `tls/ocsp.goose` | Increments the refcount of a live `OcspStapleHandle` |
| `bind_server_pem_key` | `tls/pem.goose` | Binds decoded server private key material onto config |
| `trust_store_add_pem` | `tls/pem.goose` | Appends PEM trust anchors to a pooled `TrustStoreHandle` |
| `trust_store_load_pem_file` | `tls/pem.goose` | Reads a PEM CA file outside locks and loads into trust store |
| `check_crl_der_revocation_with_material` | `tls/pki_crl_internal.goose` | Verifies CRL and checks serial using explicit issuer keys |
| `crl_check_der_revocation_core` | `tls/pki_crl_internal.goose` | Core streaming RFC 5280 §5 CRL signature and serial checker |
| `crl_peek_issuer_dn` | `tls/pki_crl_internal.goose` | Extracts the DER issuer Name inner slice from a raw CRL |
| `parse_crl_revoked_entries` | `tls/pki_crl_internal.goose` | Parses revoked CRL entries into sorted `out.serials` |
| `validate_crl_serial_length` | `tls/pki_crl_internal.goose` | Checks DER CRL serial byte length bounds (1..20 octets) |
| `x509_crl_read_optional_exts` | `tls/pki_crl_internal.goose` | Parses optional v2 CRL extensions checking critical flags |
| `x509_crl_read_optional_next_update` | `tls/pki_crl_internal.goose` | Reads optional CRL `nextUpdate` timestamp if present |
| `x509_crl_read_outer_sig` | `tls/pki_crl_internal.goose` | Reads and validates outer CRL signature algorithm and bits |
| `x509_verify_crl_signature_with_pubkey` | `tls/pki_crl_internal.goose` | Verifies CRL signature against raw issuer public key bytes |
| `check_cert_sans_against_nc` | `tls/pki_nc_san_internal.goose` | Checks cert DN/email and SANs against Name Constraints |
| `match_ip_san_text` | `tls/pki_nc_san_internal.goose` | Matches textual IP literal host against parsed IP SAN bytes |
| `parse_ipv4_literal` | `tls/pki_nc_san_internal.goose` | Parses a dotted-decimal IPv4 string into 4 octets |
| `validate_cert_san_extension` | `tls/pki_nc_san_internal.goose` | Validates certificate SAN extension syntax and rules |
| `x509_check_mask_byte` | `tls/pki_nc_san_internal.goose` | Checks one CIDR mask byte remains contiguous in bit order |
| `x509_dn_equal_canonical` | `tls/pki_nc_san_internal.goose` | Compares two DER Distinguished Names canonically |
| `x509_eval_single_nc` | `tls/pki_nc_san_internal.goose` | Evaluates one Name Constraints entry against a candidate name |
| `x509_has_valid_uri_scheme` | `tls/pki_nc_san_internal.goose` | Checks RFC 3986 URI scheme syntax on a SAN URI entry |
| `x509_match_dns_dotted_constraint` | `tls/pki_nc_san_internal.goose` | Matches DNS name against a leading-dot constraint |
| `x509_match_dns_subdomain` | `tls/pki_nc_san_internal.goose` | Matches DNS name against an exact or subdomain constraint |
| `x509_match_email_nc_3state` | `tls/pki_nc_san_internal.goose` | Matches RFC 822 email against Name Constraints (3-state) |
| `x509_match_uri_nc_3state` | `tls/pki_nc_san_internal.goose` | Matches URI authority against Name Constraints (3-state) |
| `x509_next_san_entry` | `tls/pki_nc_san_internal.goose` | Consumes and decodes the next `SanEntry` from a SAN sequence |
| `x509_open_san_sequence` | `tls/pki_nc_san_internal.goose` | Opens the outer DER SEQUENCE of a SAN extension value |
| `x509_parse_single_san` | `tls/pki_nc_san_internal.goose` | Parses one GeneralName entry from SAN sequence into `out_sans` |
| `x509_parse_subtrees_sequence` | `tls/pki_nc_san_internal.goose` | Parses permitted or excluded Name Constraints subtrees |
| `x509_validate_dns_candidate` | `tls/pki_nc_san_internal.goose` | Checks ASCII DNS candidate syntax before NC matching |
| `x509_validate_dns_label` | `tls/pki_nc_san_internal.goose` | Validates one DNS label length, alphabet, and hyphens |
| `encode_der_name_tlv` | `tls/pki_ocsp_internal.goose` | Wraps raw DN inner bytes in a canonical DER SEQUENCE TLV |
| `ocsp_responder_id_matches_cert` | `tls/pki_ocsp_internal.goose` | Checks OCSP ResponderID binding against responder cert |
| `parse_ocsp_response_for_serial` | `tls/pki_ocsp_internal.goose` | Parses DER OCSPResponse matching target serial number |
| `verify_delegated_ocsp_responder` | `tls/pki_ocsp_internal.goose` | Verifies delegated OCSP responder cert and signature |
| `verify_delegated_ocsp_responder_with_material` | `tls/pki_ocsp_internal.goose` | Verifies delegated OCSP responder using raw CA material |
| `x509_encode_ocsp_request_core` | `tls/pki_ocsp_internal.goose` | Encodes a DER RFC 6960 §4.1.1 OCSPRequest into `out` |
| `x509_validate_ocsp_cert_id_alg` | `tls/pki_ocsp_internal.goose` | Checks OCSP CertID hashAlgorithm OID and hash lengths |
| `x509_validate_ocsp_temporal` | `tls/pki_ocsp_internal.goose` | Checks OCSP `thisUpdate`, `nextUpdate`, and max age window |
| `x509_verify_ocsp_cert_id_material` | `tls/pki_ocsp_internal.goose` | Verifies CertID issuerNameHash and issuerKeyHash |
| `x509_verify_ocsp_cert_id_with_issuer` | `tls/pki_ocsp_internal.goose` | Verifies OCSP CertID hashes against issuer certificate |
| `x509_verify_ocsp_signature_with_pubkey` | `tls/pki_ocsp_internal.goose` | Verifies BasicOCSPResponse signature using raw pubkey |
| `extract_spki_pubkey_material` | `tls/pki_sig_internal.goose` | Extracts raw public key bytes from a DER SPKI element |
| `parse_pkcs8_private_key_der` | `tls/pki_sig_internal.goose` | Parses PKCS#8 Ed25519 or P-256 private key DER bytes |
| `parse_pkcs8_rsa_private_key_der` | `tls/pki_sig_internal.goose` | Extracts RSA `n`, `e`, `d` slices from PKCS#8 DER |
| `parse_rsa_pkcs1_private_key_der` | `tls/pki_sig_internal.goose` | Extracts RSA `n`, `e`, `d` slices from PKCS#1 DER |
| `parse_sec1_ec_private_key_der` | `tls/pki_sig_internal.goose` | Parses SEC 1 P-256 private scalar DER bytes |
| `validate_x509_sig_alg_params` | `tls/pki_sig_internal.goose` | Validates AlgorithmIdentifier parameters by signature OID |
| `validate_x509_spki_alg_params` | `tls/pki_sig_internal.goose` | Validates SPKI AlgorithmIdentifier rejecting CurveBall params |
| `x509_check_cert_spki_policy` | `tls/pki_sig_internal.goose` | Checks certificate SPKI algorithm and minimum key strength |
| `x509_verify_signature_by_oid` | `tls/pki_sig_internal.goose` | Dispatches X.509/CRL/OCSP signature verification by OID |
| `crl_alloc_slot_locked` | `tls/pki_slot_internal.goose` | Allocates a pooled CRL slot under `TLS_LOCK_PKI_SLOTS` |
| `crl_release_slot_locked` | `tls/pki_slot_internal.goose` | Decrements CRL slot refcount and clears at zero (locked) |
| `crl_slot_index_locked` | `tls/pki_slot_internal.goose` | Resolves a live `CrlHandle` index under `TLS_LOCK_PKI_SLOTS` |
| `ocsp_staple_alloc_slot_locked` | `tls/pki_slot_internal.goose` | Allocates a pooled OCSP staple slot (locked) |
| `ocsp_staple_release_slot_locked` | `tls/pki_slot_internal.goose` | Decrements OCSP staple refcount and clears (locked) |
| `ocsp_staple_slot_index_locked` | `tls/pki_slot_internal.goose` | Resolves a live `OcspStapleHandle` index (locked) |
| `pki_crl_release` | `tls/pki_slot_internal.goose` | Releases one reference on a pooled `CrlHandle` |
| `pki_crl_retain_index` | `tls/pki_slot_internal.goose` | Keeps a live `CrlHandle` and returns its pool index |
| `pki_trust_store_release` | `tls/pki_slot_internal.goose` | Releases one reference on a pooled `TrustStoreHandle` |
| `pki_trust_store_retain_index` | `tls/pki_slot_internal.goose` | Keeps a live `TrustStoreHandle` and returns its index |
| `sha256_update_trust_store` | `tls/pki_slot_internal.goose` | Feeds trust anchor entries into a SHA-256 hash context |
| `trust_store_alloc_slot_locked` | `tls/pki_slot_internal.goose` | Allocates a pooled `TrustStoreSlot` (locked) |
| `trust_store_policy_hash_locked` | `tls/pki_slot_internal.goose` | Returns cached trust-store policy hash (locked) |
| `trust_store_release_slot_locked` | `tls/pki_slot_internal.goose` | Decrements trust-store refcount and frees (locked) |
| `trust_store_slot_index_locked` | `tls/pki_slot_internal.goose` | Resolves a live `TrustStoreHandle` index (locked) |
| `x509_check_ext_critical` | `tls/pki_x509_ext_internal.goose` | Reads optional DER critical BOOLEAN on an X.509 extension |
| `x509_read_outer_sequence` | `tls/pki_x509_ext_internal.goose` | Opens the outer DER SEQUENCE of an X.509 Certificate |
| `x509_read_outer_signature` | `tls/pki_x509_ext_internal.goose` | Reads and checks outer X.509 signature alg and BIT STRING |
| `x509_read_tbs_components` | `tls/pki_x509_ext_internal.goose` | Parses X.509 TBSCertificate core fields into `ParsedCert` |
| `derive_x25519_mlkem768_shared_secret_checked` | `tls/pq_mlkem_internal.goose` | Combines PQ and X25519 secrets into 64-byte hybrid secret |
| `format_hybrid_key_share` | `tls/pq_mlkem_internal.goose` | Serializes hybrid client key share in group wire order |
| `mlkem768_decapsulate` | `tls/pq_mlkem_internal.goose` | Decapsulates an ML-KEM-768 ciphertext (FIPS 203 §7.3) |
| `mlkem768_encapsulate` | `tls/pq_mlkem_internal.goose` | Encapsulates an ML-KEM-768 shared secret (FIPS 203 §7.2) |
| `mlkem768_keygen_checked` | `tls/pq_mlkem_internal.goose` | Generates an ML-KEM-768 keypair verified with PCT |
| `parse_hybrid_server_key_share` | `tls/pq_mlkem_internal.goose` | Parses hybrid server `key_share` into PQ and classical parts |
| `verify_ek768_poly_modulus` | `tls/pq_mlkem_internal.goose` | Checks ML-KEM-768 encapsulation key coefficients `< 3329` |
| `sha3_256` | `tls/pq_ntt_internal.goose` | Computes a 32-byte FIPS 202 SHA3-256 digest via goose-crypto |
| `aead_exceeds_hard_limit` | `tls/record.goose` | Checks whether record sequence number hits AEAD hard cap |
| `aead_needs_key_update` | `tls/record.goose` | Checks whether record sequence number requires KeyUpdate |
| `alert_to_u8` | `tls/record.goose` | Maps `Alert` enum variant to its RFC 8446 §6 wire byte |
| `encode_ciphertext_header` | `tls/record.goose` | Encodes a 5-byte TLS record header checking max length |
| `parse_alert_message` | `tls/record.goose` | Decodes a 2-byte TLS Alert record into level and `Alert` |
| `validate_change_cipher_spec_record` | `tls/record.goose` | Checks CCS record payload is exactly one `0x01` byte |
| `quic_crypto_buf_append` | `tls/record_internal.goose` | Appends contiguous QUIC CRYPTO bytes into `buf` safely |
| `quic_crypto_drain_ooo` | `tls/record_internal.goose` | Drains contiguous staged OOO ranges into `stream.buf` |
| `quic_crypto_frame_end` | `tls/record_internal.goose` | Validates 62-bit QUIC CRYPTO offset and computes end offset |
| `quic_crypto_offset_delta` | `tls/record_internal.goose` | Computes a checked non-negative QUIC stream offset span |
| `quic_crypto_stage_ooo` | `tls/record_internal.goose` | Stages out-of-order QUIC CRYPTO bytes and merges intervals |
| `record_decrypt_prepared_inplace` | `tls/record_internal.goose` | Decrypts a TLS 1.3 record in place with prepared AES key |
| `record_decrypt_prepared_into` | `tls/record_internal.goose` | Decrypts a TLS 1.3 record using prepared `AesGcmKey` |
| `record_seal_prepared_into` | `tls/record_internal.goose` | Seals a TLS 1.3 record using prepared `AesGcmKey` |
| `tls_be_u16_head` | `tls/record_internal.goose` | Reads big-endian `u16` from the start of `s` |
| `tls_be_u24_head` | `tls/record_internal.goose` | Reads big-endian 24-bit integer from the start of `s` |
| `tls_be_u32_head` | `tls/record_internal.goose` | Reads big-endian `u32` from the start of `s` |
| `parse_sct_list` | `tls/sct.goose` | Parses an RFC 6962 SCT list into `ParsedSct[..8]` |
| `append_default_ct_log_spki` | `tls/sct_logs_internal.goose` | Appends DER SPKI bytes for built-in CT log index `idx` |
| `append_der_tlv` | `tls/sct_logs_internal.goose` | Appends a canonical DER TLV element to `out` transactionally |
| `lookup_default_ct_log` | `tls/sct_logs_internal.goose` | Looks up operator ID and SPKI for a built-in CT log ID |
| `alloc_cipher_slot` | `tls/session.goose` | Allocates a TLS `CipherSlot` index from the Nest arena |
| `alloc_cipher_slot_handle` | `tls/session.goose` | Allocates a generation-tagged `CipherSlotHandle` |
| `cipher_slot_generation` | `tls/session.goose` | Returns the live generation tag for `slot_idx`, or 0 |
| `cipher_slot_seal_app_data_locked` | `tls/session.goose` | Seals app data into TLS records while slot lock is held |
| `free_cipher_slot` | `tls/session.goose` | Wipes key material and releases a `CipherSlot` |
| `free_cipher_slot_handle` | `tls/session.goose` | Releases a `CipherSlot` only if generation matches handle |
| `free_cipher_slot_locked` | `tls/session.goose` | Releases a `CipherSlot` while `TLS_LOCK_CIPHER_SLOTS` held |
| `populate_slot_san_hosts_from_der` | `tls/session.goose` | Caches leaf cert DNS SANs inside cipher slot aux state |
| `alpn_csv_contains_proto` | `tls/session_codec_internal.goose` | Checks whether `target` is listed in comma-separated ALPNs |
| `ch_cipher_suites_slice` | `tls/session_codec_internal.goose` | Extracts the raw cipher suites vector from a ClientHello |
| `compute_tls13_psk_binder_for_hash` | `tls/session_codec_internal.goose` | Computes a PSK binder tag over truncated ClientHello hash |
| `decode_ch_legacy_preamble` | `tls/session_codec_internal.goose` | Reads ClientHello version, random, session ID, and suites |
| `decode_ch_server_envelope` | `tls/session_codec_internal.goose` | Parses server ClientHello envelope and extensions before suite pick |
| `decode_ch_server_preamble` | `tls/session_codec_internal.goose` | Parses server-side ClientHello preamble and picks suite |
| `detect_cert_sig_scheme` | `tls/session_codec_internal.goose` | Infers TLS 1.3 SignatureScheme from leaf cert SPKI OID |
| `detect_cert_sig_scheme_and_ed25519_pub` | `tls/session_codec_internal.goose` | Detects SignatureScheme and extracts Ed25519 public key |
| `emit_tls13_app_keylog` | `tls/session_codec_internal.goose` | Appends 1-RTT application traffic secrets to keylog file |
| `emit_tls13_hs_keylog` | `tls/session_codec_internal.goose` | Appends handshake traffic secrets to keylog file |
| `encode_alpn_extension_from_csv` | `tls/session_codec_internal.goose` | Encodes RFC 7301 ALPN extension from CSV protocol names |
| `encode_psk_client_extensions` | `tls/session_codec_internal.goose` | Encodes `psk_key_exchange_modes` and `pre_shared_key` exts |
| `eval_client_hello_psk_entry` | `tls/session_codec_internal.goose` | Evaluates one offered ClientHello PSK identity and binder |
| `extract_ch_client_random` | `tls/session_codec_internal.goose` | Copies `ClientHello.random` (32 bytes) into `out_random` |
| `extract_ch_mandatory_exts_alert` | `tls/session_codec_internal.goose` | Extracts mandatory CH exts enforcing `allowed_groups` and exact alerts |
| `frame_handshake_msg_4k` | `tls/session_codec_internal.goose` | Frames a 4-byte header and payload up to 4 KiB into `out` |
| `has_forbidden_extension` | `tls/session_codec_internal.goose` | Checks for forbidden TLS 1.3 extensions in `entries` |
| `parse_psk_extension_lists` | `tls/session_codec_internal.goose` | Splits `pre_shared_key` into identities and binders slices |
| `read_psk_identity_and_binder` | `tls/session_codec_internal.goose` | Reads one PSK identity, obfuscated age, and binder slice |
| `select_cipher_suite_from_list` | `tls/session_codec_internal.goose` | Selects a supported TLS 1.3 cipher suite from wire list |
| `select_rsa_pss_scheme_from_ext` | `tls/session_codec_internal.goose` | Picks best RSA-PSS scheme from raw `signature_algorithms` |
| `select_rsa_pss_scheme_from_list` | `tls/session_codec_internal.goose` | Picks best RSA-PSS scheme from a `u16` scheme slice |
| `select_server_cert_comp_algo_from_entries` | `tls/session_codec_internal.goose` | Selects RFC 8879 cert compression algo from CH entries |
| `select_server_preferred_cipher_suite` | `tls/session_codec_internal.goose` | Selects preferred TLS 1.3 cipher suite from offered list |
| `validate_ch_sig_algorithms` | `tls/session_codec_internal.goose` | Checks `signature_algorithms` syntax and required scheme |
| `validate_ee_solicited_extensions` | `tls/session_codec_internal.goose` | Rejects unsolicited extensions inside EncryptedExtensions |
| `validate_live_client_sh` | `tls/session_codec_internal.goose` | Validates ServerHello session ID echo, suite, and share |
| `validate_quic_client_sh` | `tls/session_codec_internal.goose` | Checks empty session ID echo in QUIC ServerHello (RFC 9001) |
| `build_pha_cert_flight_hs_bytes` | `tls/session_internal.goose` | Builds post-handshake auth Certificate, CV, and Finished |
| `cipher_slot_rx_plain_pending_locked` | `tls/session_internal.goose` | Reports whether decrypted app bytes wait in slot rx buf |
| `ensure_cipher_slot_aux_locked` | `tls/session_internal.goose` | Lazily allocates `CipherSlotAux` for a live slot (locked) |
| `peek_ciphertext_record_len` | `tls/session_internal.goose` | Reads header length of next TLS ciphertext record in `rem` |
| `random_bytes_32_checked` | `tls/session_internal.goose` | Fills 32 bytes from OS CSPRNG failing closed on error |
| `random_bytes_64_checked` | `tls/session_internal.goose` | Fills two 32-byte buffers from one OS CSPRNG call and lock |
| `select_tls_outbound_chunk_len` | `tls/session_internal.goose` | Chooses outbound TLS record chunk length for pacing |
| `tls_drain_rx_buf` | `tls/session_internal.goose` | Copies staged decrypted plaintext from slot aux to `dst` |
| `tls_stage_rx_buf_locked` | `tls/session_internal.goose` | Stages overflow decrypted plaintext in slot aux (locked) |
| `transcript_current_hash` | `tls/session_internal.goose` | Finalizes a copy of the active transcript hash into `out` |
| `transcript_replace_with_message_hash` | `tls/session_internal.goose` | Replaces transcript with synthetic HRR `message_hash` |
| `transcript_update` | `tls/session_internal.goose` | Feeds bytes into both SHA-256 and SHA-384 transcript hashes |
| `transcript_update_for_hash` | `tls/session_internal.goose` | Feeds bytes into only the negotiated transcript hash |
| `transcript_update_msg` | `tls/session_internal.goose` | Feeds a framed handshake message into both transcript hashes |
| `transcript_update_msg_for_hash` | `tls/session_internal.goose` | Feeds a framed message into the negotiated transcript hash |
| `verify_chain_ocsp_and_crl` | `tls/session_internal.goose` | Runs OCSP stapling and CRL revocation checks on a chain |
| `verify_crl_for_chain_with_store` | `tls/session_internal.goose` | Checks CRL freshness, signature, and serials across chain |
| `verify_cv_sig_with_min_rsa` | `tls/session_internal.goose` | Verifies CertificateVerify enforcing minimum RSA key bits |
| `wipe_and_reset_tls_cipher_slot` | `tls/session_internal.goose` | Zeroizes keys, aux state, and metadata on a `CipherSlot` |
| `read_plaintext_handshake_record` | `tls/session_net_internal.goose` | Reads one plaintext handshake record from blocking `fd` |
| `tls_recv_app_record` | `tls/session_net_internal.goose` | Reads and unseals one application record from blocking `fd` |
| `apply_unsealed_slot_handshake_control` | `tls/session_slot_internal.goose` | Handles post-HS KeyUpdate, NST, or alerts after unseal |
| `cipher_slot_ensure_gen_locked` | `tls/session_slot_internal.goose` | Returns or initializes non-zero generation tag (locked) |
| `prepare_cipher_aes_key` | `tls/session_slot_internal.goose` | Expands AES-GCM round keys into `AesGcmKey` for a slot |
| `ratchet_slot_rx_traffic_keys` | `tls/session_slot_internal.goose` | Ratchets slot receive traffic secret, key, and IV |
| `seal_key_update_record_direct` | `tls/session_slot_internal.goose` | Seals a TLS 1.3 KeyUpdate record and ratchets tx keys |
| `seal_sans_io_key_update_if_needed` | `tls/session_slot_internal.goose` | Emits an automatic KeyUpdate before hitting AEAD limits |
| `slot_matches_gen_locked` | `tls/session_slot_internal.goose` | Checks cipher slot liveness and expected generation tag |
| `slot_needs_sans_io_key_update` | `tls/session_slot_internal.goose` | Reports whether slot tx sequence hits KeyUpdate threshold |
| `store_slot_nst_global` | `tls/session_slot_internal.goose` | Caches a received NewSessionTicket with up to 48-byte PSK |
| `tls_seal_app_data_direct` | `tls/session_slot_internal.goose` | Seals app plaintext into TLS 1.3 records for a slot |
| `tls_unseal_records_direct` | `tls/session_slot_internal.goose` | Unseals one or more TLS 1.3 records into `out_plain` |
| `build_client_hello_payload` | `tls/session_wire_internal.goose` | Serializes a TLS 1.3 ClientHello with standard extensions |
| `build_hrr_payload` | `tls/session_wire_internal.goose` | Builds a HelloRetryRequest payload with selected group |
| `build_server_hello_payload_for_group` | `tls/session_wire_internal.goose` | Builds a ServerHello payload for the selected group |
| `encode_server_cert_chain_msg` | `tls/session_wire_internal.goose` | Encodes a framed server Certificate message with chain |
| `encode_server_cert_with_optional_compression` | `tls/session_wire_internal.goose` | Encodes server Certificate, compressed when negotiated |
| `extract_peer_cert_chain_der` | `tls/session_wire_internal.goose` | Extracts leaf and extra DER cert slices from Certificate |
| `generate_client_handshake_keys` | `tls/session_wire_internal.goose` | Generates client ECDHE or hybrid PQ handshake key shares |
| `has_complete_plaintext_handshake_msg` | `tls/session_wire_internal.goose` | Reports whether `raw_msg` holds a full handshake frame |
| `is_solicited_cert_entry_ext` | `tls/session_wire_internal.goose` | Checks whether a CertificateEntry extension was solicited |
| `parse_certificate_chain_and_ocsp` | `tls/session_wire_internal.goose` | Parses Certificate entries extracting leaf OCSP and SCT |
| `parse_certificate_chain_and_ocsp_multi` | `tls/session_wire_internal.goose` | Parses Certificate entries extracting per-cert OCSP |
| `parse_encrypted_extensions_alpn` | `tls/session_wire_internal.goose` | Parses EncryptedExtensions and extracts negotiated ALPN |
| `select_server_alpn_with_policy` | `tls/session_wire_internal.goose` | Selects server ALPN enforcing required-match policy |
| `sign_certificate_verify` | `tls/session_wire_internal.goose` | Signs CertificateVerify with Ed25519, P-256, or RSA-PSS |
| `sign_rsa_pss_with_slot` | `tls/session_wire_internal.goose` | Signs a digest with a pooled RSA private key using PSS |
| `compute_alpn_scope_hash` | `tls/ticket_internal.goose` | Hashes ALPN CSV bytes to bind session tickets to ALPN |
| `compute_client_policy_hash` | `tls/ticket_internal.goose` | Hashes client verification settings for ticket scoping |
| `install_pure_process_ticket_keys` | `tls/ticket_internal.goose` | Installs process-wide PureGoose STEK key ring bytes |
| `lookup_client_ticket_for_ch_with_early` | `tls/ticket_internal.goose` | Finds a cached client ticket matching SNI and 0-RTT |
| `lookup_client_ticket_scoped` | `tls/ticket_internal.goose` | Finds a cached client ticket matching SNI and policy |
| `lookup_server_ticket_open_meta` | `tls/ticket_internal.goose` | Opens a stateful server ticket returning metadata |
| `open_pure_server_stateless_ticket_meta` | `tls/ticket_internal.goose` | Opens a stateless PureGoose server ticket with metadata |
| `populate_cached_ticket_slot` | `tls/ticket_internal.goose` | Writes ticket fields, PSK, and metadata into a cache slot |
| `rotate_pure_server_stek` | `tls/ticket_internal.goose` | Rotates the active process-wide PureGoose STEK key |
| `seal_pure_server_stateless_ticket` | `tls/ticket_internal.goose` | Seals a stateless server ticket bound to SNI and policy |
| `select_lru_ticket_slot` | `tls/ticket_internal.goose` | Selects the least-recently-used slot in a ticket table |
| `select_matching_stek` | `tls/ticket_internal.goose` | Finds the STEK entry matching a 4-byte wire `key_name` |
| `store_server_session_ticket` | `tls/ticket_internal.goose` | Stores a server resumption ticket in the server table |
| `unpack_stateless_ticket_plaintext` | `tls/ticket_internal.goose` | Decodes an 88-byte stateless ticket plaintext layout |
| `wipe_pure_server_stek_ring_locked` | `tls/ticket_internal.goose` | Zeroizes the process-wide PureGoose STEK ring (locked) |
| `alloc_rsa_key_slot` | `tls/types.goose` | Stores RSA `n`, `e`, `d` in the Nest arena returning handle |
| `clone_rsa_key_slot` | `tls/types.goose` | Duplicates a live RSA key slot into a new handle |
| `effective_client_auth_mode` | `tls/types.goose` | Resolves client auth mode honoring `require_client_cert` |
| `release_rsa_key_slot` | `tls/types.goose` | Wipes and frees a generation-checked RSA key slot |
| `release_rsa_key_slot_locked` | `tls/types.goose` | Wipes and frees an RSA key slot while lock is held |
| `release_server_credentials` | `tls/types.goose` | Releases pooled RSA key and store handles on server cfg |
| `build_certificate_verify_message` | `tls/x509.goose` | Builds RFC 8446 §4.4.3 CertificateVerify signed input |
| `trust_store_alloc` | `tls/x509.goose` | Allocates an empty pooled `TrustStoreHandle` (refcount 1) |
| `trust_store_len` | `tls/x509.goose` | Returns anchor count in `TrustStoreHandle`, or 0 if stale |
| `trust_store_policy_hash` | `tls/x509.goose` | Returns cached 64-bit policy hash for `TrustStoreHandle` |
| `trust_store_release` | `tls/x509.goose` | Releases one reference to `TrustStoreHandle`; idempotent |
| `trust_store_retain` | `tls/x509.goose` | Increments the refcount of a live `TrustStoreHandle` |
| `verify_signature_scheme_curve_binding` | `tls/x509.goose` | Checks TLS 1.3 scheme matches key curve and bans PKCS#1 |
| `validate_self_signed_root_anchor` | `tls/x509_chain_internal.goose` | Validates self-signed Root CA AKI and EKU constraints |
| `x509_find_valid_reordered_path` | `tls/x509_chain_internal.goose` | Searches for a valid chain ordering via bounded DFS |
| `x509_validate_anchor_validity` | `tls/x509_chain_internal.goose` | Checks trust anchor `notBefore`/`notAfter` against clock |
| `x509_validate_ordered_path` | `tls/x509_chain_internal.goose` | Validates an ordered cert chain against a trust anchor |
| `check_name_constraints` | `tls/x509_san.goose` | Matches one SAN entry against parsed Name Constraints |
| `match_dns_name_constraint` | `tls/x509_san.goose` | Matches a DNS candidate against a DNS Name Constraint |
| `match_ip_name_constraint` | `tls/x509_san.goose` | Matches an IP address against an IP/mask Name Constraint |
| `matches_trust_anchor` | `tls/x509_san.goose` | Checks whether `cert` matches any entry in `store` |
| `parse_name_constraints` | `tls/x509_san.goose` | Parses permitted and excluded Name Constraints subtrees |
| `validate_cidr_mask` | `tls/x509_san.goose` | Checks a CIDR subnet mask has contiguous leading 1 bits |
| `validate_san_dns_name` | `tls/x509_san.goose` | Validates RFC 6125 DNS SAN syntax and label rules |
| `x509_strip_trailing_dot` | `tls/x509_san.goose` | Strips one optional trailing root dot from a DNS name |
| `endpoint_drain_to_fd` | `tls/backend_transport_internal.goose` | Drains pending TLS endpoint output bytes to `fd` |
| `endpoint_feed_slot_rx` | `tls/backend_transport_internal.goose` | Feeds received ciphertext bytes into a backend endpoint slot |
| `tls_drive_blocking_endpoint_handshake` | `tls/backend_transport_internal.goose` | Drives a blocking TLS endpoint handshake loop to completion |
| `send_encrypted_record` | `tls/session_net_internal.goose` | Encrypts and sends a TLS record on a session socket |
| `send_encrypted_record_raw` | `tls/session_net_internal.goose` | Encrypts and sends raw TLS record payload bytes on `fd` |
| `tls_fd_recv_deadline` | `tls/session_net_internal.goose` | Receives bytes from `fd` with a monotonic deadline bound |
| `tls_write_all` | `tls/session_net_internal.goose` | Writes all bytes in `data` to `fd` across partial sends |
