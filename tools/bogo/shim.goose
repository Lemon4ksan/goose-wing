// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// BoringSSL BoGo protocol test shim for goose-wing (`PureGoose` and `SystemOpenSsl`).
// Connects over TCP, writes the 8-byte little-endian `shim-id` header, completes TLS 1.3
// (including server mTLS, resumption, ECH, OCSP, SCT, early data, or opt-in TLS 1.2 on
// OpenSSL), preserves distinct TLS alerts, and runs the BoGo XOR-0xFF application echo loop.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import os;
import wing from "../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

const BOGO_EXIT_OK:            i32 = 0;
const BOGO_EXIT_FAIL:          i32 = 1;
const BOGO_EXIT_UNIMPLEMENTED: i32 = 89;
const BOGO_XOR_MASK:           u8  = 0xFF;
const BOGO_IO_TIMEOUT_MS:      u32 = 5000;
const TLS_VERSION_1_2_WIRE:    u16 = 0x0303;
const TLS_VERSION_1_3_WIRE:    u16 = 0x0304;

fn bogo_err(msg: const u8[:]) {
    write_stderr(msg);
}

struct BogoConfig {
    port:                     u16                 = 0,
    shim_id:                  u64                 = 0,
    is_server:                bool                = false,
    verify_peer:              bool                = false,
    require_any_client_cert:  bool                = false,
    fallback_scsv:            bool                = false,
    ipv6:                     bool                = false,
    key_update:               bool                = false,
    writes_first:             bool                = false,
    expect_no_session:        bool                = false,
    expect_session_miss:      bool                = false,
    enable_early_data:        bool                = false,
    expect_accept_early_data: bool                = false,
    expect_reject_early_data: bool                = false,
    ech_grease:               bool                = false,
    ech_is_retry_config:      bool                = false,
    expect_ech_accept:        bool                = false,
    expect_ech_retry_configs: bool                = false,
    enable_ocsp_stapling:     bool                = false,
    expect_ocsp_response:     bool                = false,
    enable_sct:               bool                = false,
    expect_sct:               bool                = false,
    has_ech_server_key:       bool                = false,
    resume_count:             u32                 = 0,
    min_version:              u16                 = 0,
    max_version:              u16                 = 0,
    expect_version:           u16                 = 0,
    backend:                  tls::TlsBackendKind = tls::TlsBackendKind.PureGoose,
    host_name:                u8[..256]           = [],
    cert_file:                u8[..256]           = [],
    key_file:                 u8[..256]           = [],
    trust_cert:               u8[..256]           = [],
    alpn_wire:                u8[..64]            = [],
    alpn_csv:                 u8[..64]            = [],
    expect_alpn:              u8[..64]            = [],
    ticket_key:               u8[..80]            = [],
    ech_config_list:          u8[..512]           = [],
    ech_server_config:        u8[..2048]          = [],
    ech_server_key:           u8[32]              = [0; 32],
    ocsp_response:            u8[..2048]          = [],
    expected_ocsp_response:   u8[..2048]          = [],
    stapled_sct_list:         u8[..1024]          = [],
    expected_sct_list:        u8[..1024]          = [],
}

// Parses a decimal or 0x-prefixed hexadecimal TLS protocol version into u16.
//
// Example:
//   raw = "772" -> returns: 0x0304, true
//   raw = "0x0303" -> returns: 0x0303, true
fn parse_tls_version_arg(raw: const u8[:]) -> u16, bool {
    guard raw.len > 0 else { return 0, false; }
    let hex_body, has_hex = raw.strip_prefix_fold("0x");
    if has_hex {
        let v, ok = hex_body.parse_u64_hex();
        guard ok && v <= 0xFFFF else { return 0, false; }
        return v as u16, true;
    }
    let v, ok = raw.parse_u64_dec();
    guard ok && v <= 0xFFFF else { return 0, false; }
    return v as u16, true;
}

// Parses a BoGo shim backend token (`pure` or `openssl`) into `tls::TlsBackendKind`.
//
// Example:
//   raw = "openssl"
//   returns: tls::TlsBackendKind.SystemOpenSsl, true
fn parse_backend_arg(raw: const u8[:]) -> tls::TlsBackendKind, bool {
    if raw == "pure" { return tls::TlsBackendKind.PureGoose, true; }
    if raw == "openssl" { return tls::TlsBackendKind.SystemOpenSsl, true; }
    return tls::TlsBackendKind.PureGoose, false;
}

// Decodes RFC 7301 length-prefixed ALPN wire bytes into `out_wire` and CSV `out_csv`.
// Clears both output buffers on failure so no partial state leaks.
//
// Example:
//   raw = "\x02h2\x08http/1.1"
//   returns: true, out_csv = "h2,http/1.1"
fn decode_alpn_wire_arg(
    raw:      const u8[:],
    out_wire: u8[..64]&,
    out_csv:  u8[..64]&,
) -> bool {
    var committed = false;
    defer if !committed {
        out_wire.clear();
        out_csv.clear();
    };
    out_wire.clear();
    out_csv.clear();
    guard raw.len >= 2 && raw.len <= out_wire.cap else { return false; }

    var cur = core::cursor_from(raw);
    while cur.buf.len > 0 {
        let proto, ok_p = cur.read_u8_prefixed();
        guard ok_p && proto.len > 0 && goose_core::is_pure_ascii(proto) else { return false; }
        if out_csv.len > 0 {
            guard out_csv.try_push(',') else { return false; }
        }
        guard out_csv.try_append(proto) else { return false; }
    }
    guard out_csv.len > 0 && out_wire.try_set(raw) else { return false; }
    committed = true;
    return true;
}

// Parses `-alpn-protos` accepting either RFC 7301 wire format or comma-separated ASCII CSV.
// Populates both `out_wire` and `out_csv`; clears both on malformed input.
//
// Example:
//   raw = "h2,http/1.1"
//   returns: true, out_wire = [2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1']
fn parse_alpn_protos_arg(
    raw:      const u8[:],
    out_wire: u8[..64]&,
    out_csv:  u8[..64]&,
) -> bool {
    if decode_alpn_wire_arg(raw, out_wire, out_csv) {
        return true;
    }
    var committed = false;
    defer if !committed {
        out_wire.clear();
        out_csv.clear();
    };
    out_wire.clear();
    out_csv.clear();
    guard raw.len > 0 else { return false; }

    var tok = goose_core::make_byte_tokenizer(raw, ',');
    loop {
        let item, more = goose_core::token_next(tok);
        guard more else { break; }
        let p = item.trim_lws();
        guard p.len > 0 && p.len <= 255 else { return false; }
        if out_csv.len > 0 {
            guard out_csv.try_push(',') else { return false; }
        }
        guard out_wire.try_push(p.len as u8) &&
            out_wire.try_append(p) &&
            out_csv.try_append(p) else {
            return false;
        }
    }
    guard out_wire.len > 0 else { return false; }
    committed = true;
    return true;
}

// Decodes a base64-encoded BoGo CLI blob argument into `out`, clearing `out` on failure.
//
// Example:
//   val = "AQI="
//   returns: true, out = [0x01, 0x02]
fn decode_bogo_b64_bytes<B>(val: const u8[:], out: B&) -> bool {
    out.clear();
    guard val.len > 0 && core::base64_decode(val, out) else {
        out.clear();
        return false;
    }
    return true;
}

// Parses a single boolean BoGo shim flag into `cfg`.
// Parses core TLS mode and peer-auth boolean BoGo flags into `cfg`.
//
// Example:
//   flag = "-is-server"
//   returns: true, cfg.is_server = true
fn parse_bogo_core_bool_flag(flag: const u8[:], cfg: BogoConfig&) -> bool {
    var matched = true;
    if flag == "-is-server" {
        cfg.is_server = true;
    } else if flag == "-verify-peer" {
        cfg.verify_peer = true;
    } else if flag == "-require-any-client-certificate" {
        cfg.require_any_client_cert = true;
    } else if flag == "-fallback-scsv" {
        cfg.fallback_scsv = true;
    } else if flag == "-ipv6" {
        cfg.ipv6 = true;
    } else if flag == "-key-update" {
        cfg.key_update = true;
    } else if flag == "-shim-writes-first" {
        cfg.writes_first = true;
    } else if flag == "-no-ssl3" || flag == "-no-tls1" || flag == "-no-tls11" || flag == "-no-tls12" {
        matched = true;
    } else {
        matched = false;
    }
    return matched;
}

// Parses session, ECH, OCSP, and SCT boolean BoGo flags into `cfg`.
//
// Example:
//   flag = "-enable-ech-grease"
//   returns: true, cfg.ech_grease = true
fn parse_bogo_ext_bool_flag(flag: const u8[:], cfg: BogoConfig&) -> bool {
    var matched = true;
    if flag == "-expect-no-session" {
        cfg.expect_no_session = true;
    } else if flag == "-expect-session-miss" {
        cfg.expect_session_miss = true;
    } else if flag == "-enable-early-data" {
        cfg.enable_early_data = true;
    } else if flag == "-expect-accept-early-data" {
        cfg.expect_accept_early_data = true;
    } else if flag == "-expect-reject-early-data" {
        cfg.expect_reject_early_data = true;
    } else if flag == "-enable-ech-grease" {
        cfg.ech_grease = true;
    } else if flag == "-ech-is-retry-config" {
        cfg.ech_is_retry_config = true;
    } else if flag == "-expect-ech-accept" {
        cfg.expect_ech_accept = true;
    } else if flag == "-expect-ech-retry-configs" {
        cfg.expect_ech_retry_configs = true;
    } else if flag == "-enable-ocsp-stapling" {
        cfg.enable_ocsp_stapling = true;
    } else if flag == "-enable-signed-cert-timestamps" {
        cfg.enable_sct = true;
    } else {
        matched = false;
    }
    return matched;
}

// Parses a boolean BoGo shim flag into `cfg`.
//
// Example:
//   flag = "-is-server"
//   returns: true, cfg.is_server = true
fn parse_bogo_bool_flag(flag: const u8[:], cfg: BogoConfig&) -> bool {
    return parse_bogo_core_bool_flag(flag, cfg) || parse_bogo_ext_bool_flag(flag, cfg);
}

// Parses a string/path BoGo shim flag and its argument into `cfg`.
// Returns 0 on match, 1 if unrecognized, or -1 on invalid value.
//
// Example:
//   flag = "-host-name", val = "localhost"
//   returns: 0, cfg.host_name = "localhost"
fn parse_bogo_path_flag(flag: const u8[:], val: const u8[:], cfg: BogoConfig&) -> i32 {
    var matched = true;
    var ok = false;
    if flag == "-host-name" {
        ok = cfg.host_name.try_set(val);
    } else if flag == "-cert-file" {
        ok = cfg.cert_file.try_set(val);
    } else if flag == "-key-file" {
        ok = cfg.key_file.try_set(val);
    } else if flag == "-trust-cert" {
        ok = cfg.trust_cert.try_set(val);
    } else if flag == "-expect-alpn" {
        ok = cfg.expect_alpn.try_set(val);
    } else if flag == "-alpn-protos" {
        ok = parse_alpn_protos_arg(val, cfg.alpn_wire, cfg.alpn_csv);
    } else {
        matched = false;
    }
    guard matched else { return 1; }
    return if ok { 0 } else { -1 };
}

fn set_bogo_ech_server_key(val: const u8[:], cfg: BogoConfig&) -> bool {
    var tmp: u8[..64] = [];
    defer core::secure_zeroize_slice(tmp[..]);
    guard decode_bogo_b64_bytes(val, tmp) && tmp.len == 32 else { return false; }
    for i in 32 { cfg.ech_server_key[i] = tmp[i]; }
    cfg.has_ech_server_key = true;
    return true;
}

// Parses a base64-encoded BoGo blob flag (`-ticket-key`, `-ech-*`, `-ocsp-response`, `-signed-cert-timestamps`).
// Returns 0 on match, 1 if unrecognized, or -1 on invalid value.
//
// Example:
//   flag = "-ech-config-list", val = "<base64>"
//   returns: 0
fn parse_bogo_blob_flag(flag: const u8[:], val: const u8[:], cfg: BogoConfig&) -> i32 {
    var matched = true;
    var ok = false;
    if flag == "-ticket-key" {
        ok = decode_bogo_b64_bytes(val, cfg.ticket_key);
    } else if flag == "-ech-config-list" {
        ok = decode_bogo_b64_bytes(val, cfg.ech_config_list);
    } else if flag == "-ech-server-config" {
        ok = decode_bogo_b64_bytes(val, cfg.ech_server_config);
    } else if flag == "-ech-server-key" {
        ok = set_bogo_ech_server_key(val, cfg);
    } else if flag == "-ocsp-response" {
        ok = decode_bogo_b64_bytes(val, cfg.ocsp_response);
    } else if flag == "-expect-ocsp-response" {
        cfg.expect_ocsp_response = true;
        if val.len == 0 {
            cfg.expected_ocsp_response.clear();
            ok = true;
        } else {
            ok = decode_bogo_b64_bytes(val, cfg.expected_ocsp_response);
        }
    } else if flag == "-signed-cert-timestamps" {
        ok = decode_bogo_b64_bytes(val, cfg.stapled_sct_list);
    } else if flag == "-expect-signed-cert-timestamps" {
        cfg.expect_sct = true;
        if val.len == 0 {
            cfg.expected_sct_list.clear();
            ok = true;
        } else {
            ok = decode_bogo_b64_bytes(val, cfg.expected_sct_list);
        }
    } else {
        matched = false;
    }
    guard matched else { return 1; }
    return if ok { 0 } else { -1 };
}

// Parses a decimal integer from `val` constrained to `[min_v, max_v]`.
//
// Example:
//   val = "4433", min_v = 1, max_v = 65535
//   returns: 4433, true
fn parse_bogo_u64_bound(val: const u8[:], min_v: u64, max_v: u64) -> u64, bool {
    let n, ok = val.parse_u64_dec();
    guard ok && n >= min_v && n <= max_v else { return 0, false; }
    return n, true;
}

// Parses a numeric or enum BoGo shim flag and its argument into `cfg`.
// Returns 0 on match, 1 if unrecognized, or -1 on invalid value.
//
// Example:
//   flag = "-port", val = "4433"
//   returns: 0, cfg.port = 4433
fn parse_bogo_num_flag(flag: const u8[:], val: const u8[:], cfg: BogoConfig&) -> i32 {
    var matched = true;
    var ok = false;
    if flag == "-port" {
        let p, p_ok = parse_bogo_u64_bound(val, 1, 65535);
        cfg.port = p as u16;
        ok = p_ok;
    } else if flag == "-shim-id" {
        let id, id_ok = val.parse_u64_dec();
        cfg.shim_id = id;
        ok = id_ok;
    } else if flag == "-resume-count" {
        let rc, rc_ok = parse_bogo_u64_bound(val, 0, 16);
        cfg.resume_count = rc as u32;
        ok = rc_ok;
    } else if flag == "-min-version" {
        let v, v_ok = parse_tls_version_arg(val);
        cfg.min_version = v;
        ok = v_ok;
    } else if flag == "-max-version" {
        let v, v_ok = parse_tls_version_arg(val);
        cfg.max_version = v;
        ok = v_ok;
    } else if flag == "-expect-version" {
        let v, v_ok = parse_tls_version_arg(val);
        cfg.expect_version = v;
        ok = v_ok;
    } else if flag == "-backend" {
        let bk, bk_ok = parse_backend_arg(val);
        cfg.backend = bk;
        ok = bk_ok;
    } else {
        matched = false;
    }
    guard matched else { return 1; }
    return if ok { 0 } else { -1 };
}

// Dispatches a flag-with-value pair across numeric, path, and blob parsers.
//
// Example:
//   flag = "-port", val = "4433"
//   returns: 0
fn parse_bogo_val_flag(flag: const u8[:], val: const u8[:], cfg: BogoConfig&) -> i32 {
    let num_rc = parse_bogo_num_flag(flag, val, cfg);
    if num_rc != 1 { return num_rc; }
    let path_rc = parse_bogo_path_flag(flag, val, cfg);
    if path_rc != 1 { return path_rc; }
    return parse_bogo_blob_flag(flag, val, cfg);
}

// Parses full CLI argument list into `cfg`, returning exit status (0, 1, or 89).
//
// Example:
//   a = ["bogo_shim", "-port", "4433", "-shim-id", "7"]
//   returns: 0, cfg.port = 4433, cfg.shim_id = 7
fn parse_bogo_cli_args(a: u8[:][>..]&, cfg: BogoConfig&) -> i32 {
    var i: i64 = 1;
    while i < a.len {
        let flag = a[i];
        if parse_bogo_bool_flag(flag, cfg) {
            i = goose_core::add_sat_i64(i, 1);
            continue;
        }
        let next_i = goose_core::add_sat_i64(i, 1);
        guard next_i < a.len else { return BOGO_EXIT_UNIMPLEMENTED; }
        let val_rc = parse_bogo_val_flag(flag, a[next_i], cfg);
        guard val_rc == 0 else {
            return if val_rc == 1 { BOGO_EXIT_UNIMPLEMENTED } else { BOGO_EXIT_FAIL };
        }
        i = goose_core::add_sat_i64(i, 2);
    }
    return BOGO_EXIT_OK;
}

fn check_bogo_policy_support(cfg: const BogoConfig&) -> i32 {
    if cfg.fallback_scsv {
        print("BOGO_UNIMPLEMENTED: fallback-scsv unsupported\n");
        return BOGO_EXIT_UNIMPLEMENTED;
    }
    if cfg.backend == tls::TlsBackendKind.PureGoose {
        let legacy_max = cfg.max_version != 0 && cfg.max_version < TLS_VERSION_1_3_WIRE;
        let legacy_min = cfg.min_version != 0 &&
            cfg.min_version < TLS_VERSION_1_3_WIRE &&
            cfg.max_version < TLS_VERSION_1_3_WIRE;
        let legacy_exp = cfg.expect_version != 0 && cfg.expect_version < TLS_VERSION_1_3_WIRE;
        if legacy_max || legacy_min || legacy_exp {
            print("BOGO_UNIMPLEMENTED: PureGoose requires TLS 1.3\n");
            return BOGO_EXIT_UNIMPLEMENTED;
        }
        if cfg.is_server && cfg.ocsp_response.len > 0 {
            print("BOGO_UNIMPLEMENTED: PureGoose server OCSP stapling unsupported\n");
            return BOGO_EXIT_UNIMPLEMENTED;
        }
        return BOGO_EXIT_OK;
    }
    let below_12 = (cfg.max_version != 0 && cfg.max_version < TLS_VERSION_1_2_WIRE) ||
        (cfg.expect_version != 0 && cfg.expect_version < TLS_VERSION_1_2_WIRE);
    if below_12 {
        print("BOGO_UNIMPLEMENTED: TLS <= 1.1 unsupported\n");
        return BOGO_EXIT_UNIMPLEMENTED;
    }
    return BOGO_EXIT_OK;
}

fn write_bogo_shim_header(fd: i64, shim_id: u64) -> bool {
    var hdr: u8[8] = [0; 8];
    goose_core::write_le_u64_at(hdr[..], 0, shim_id);
    return net::tcp_send(fd, hdr[..]) == 8;
}

fn xor_bogo_payload(buf: u8[:]) {
    for i in buf.len {
        buf[i] = buf[i] ^ BOGO_XOR_MASK;
    }
}

fn alert_to_bogo_token(alert: tls::Alert) -> const u8[:] {
    return match alert {
        UnexpectedMessage => "BOGO_ERR: ALERT_UNEXPECTED_MESSAGE\n",
        BadRecordMac => "BOGO_ERR: ALERT_BAD_RECORD_MAC\n",
        RecordOverflow => "BOGO_ERR: ALERT_RECORD_OVERFLOW\n",
        HandshakeFailure => "BOGO_ERR: ALERT_HANDSHAKE_FAILURE\n",
        BadCertificate => "BOGO_ERR: ALERT_BAD_CERTIFICATE\n",
        UnsupportedCertificate => "BOGO_ERR: ALERT_UNSUPPORTED_CERTIFICATE\n",
        CertificateRevoked => "BOGO_ERR: ALERT_CERTIFICATE_REVOKED\n",
        CertificateExpired => "BOGO_ERR: ALERT_CERTIFICATE_EXPIRED\n",
        CertificateUnknown => "BOGO_ERR: ALERT_CERTIFICATE_UNKNOWN\n",
        IllegalParameter => "BOGO_ERR: ALERT_ILLEGAL_PARAMETER\n",
        UnknownCa => "BOGO_ERR: ALERT_UNKNOWN_CA\n",
        AccessDenied => "BOGO_ERR: ALERT_ACCESS_DENIED\n",
        DecodeError => "BOGO_ERR: ALERT_DECODE_ERROR\n",
        DecryptError => "BOGO_ERR: ALERT_DECRYPT_ERROR\n",
        ProtocolVersion => "BOGO_ERR: ALERT_PROTOCOL_VERSION\n",
        InsufficientSecurity => "BOGO_ERR: ALERT_INSUFFICIENT_SECURITY\n",
        InternalError => "BOGO_ERR: ALERT_INTERNAL_ERROR\n",
        InappropriateFallback => "BOGO_ERR: ALERT_INAPPROPRIATE_FALLBACK\n",
        UserCanceled => "BOGO_ERR: ALERT_USER_CANCELED\n",
        MissingExtension => "BOGO_ERR: ALERT_MISSING_EXTENSION\n",
        UnsupportedExtension => "BOGO_ERR: ALERT_UNSUPPORTED_EXTENSION\n",
        UnrecognizedName => "BOGO_ERR: ALERT_UNRECOGNIZED_NAME\n",
        BadCertificateStatusResponse => "BOGO_ERR: ALERT_BAD_CERTIFICATE_STATUS_RESPONSE\n",
        UnknownPskIdentity => "BOGO_ERR: ALERT_UNKNOWN_PSK_IDENTITY\n",
        CertificateRequired => "BOGO_ERR: ALERT_CERTIFICATE_REQUIRED\n",
        NoApplicationProtocol => "BOGO_ERR: ALERT_NO_APPLICATION_PROTOCOL\n",
        EchRequired => "BOGO_ERR: ALERT_ECH_REQUIRED\n",
        _ => "BOGO_ERR: HANDSHAKE_FAILED\n",
    };
}

fn emit_ep_failure(ep: const tls::TlsEndpoint&, st: tls::TlsBackendStatus, fallback: const u8[:]) {
    let alert = tls::tls_endpoint_last_alert(ep);
    if alert != tls::Alert.CloseNotify {
        bogo_err(alert_to_bogo_token(alert));
        return;
    }
    if st == tls::TlsBackendStatus.VerifyError {
        bogo_err("BOGO_ERR: VERIFY_FAILED\n");
        return;
    }
    bogo_err(fallback);
}

fn check_expected_alpn(selected: const u8[:], expected: const u8[:]) -> bool {
    guard expected.len > 0 else { return true; }
    return selected == expected;
}

fn flush_ep_wire(fd: i64, ep: tls::TlsEndpoint&) -> bool {
    var wire: u8[16384] = [0; 16384];
    for _ in 16 {
        let n, st = tls::tls_endpoint_drain_wire(ep, wire[..]);
        guard st == tls::TlsBackendStatus.Ok else { return false; }
        if n <= 0 { return true; }
        guard net::tcp_send(fd, wire[..n]) == (n as i32) else { return false; }
    }
    return true;
}

fn feed_ep_wire_once(fd: i64, ep: tls::TlsEndpoint&, rx: u8[:]) -> tls::TlsBackendStatus {
    let recvd = net::tcp_recv_slice(fd, rx, BOGO_IO_TIMEOUT_MS);
    if recvd == -2 { return tls::TlsBackendStatus.WantRead; }
    guard recvd > 0 else { return tls::TlsBackendStatus.Closed; }
    let fed, st = tls::tls_endpoint_feed_wire(ep, rx[..recvd]);
    guard st == tls::TlsBackendStatus.Ok && fed == recvd else {
        return tls::TlsBackendStatus.Error;
    }
    return tls::TlsBackendStatus.Ok;
}

fn drive_ep_handshake(fd: i64, ep: tls::TlsEndpoint&) -> tls::TlsBackendStatus {
    var rx: u8[16384] = [0; 16384];
    // Defense(tls-1byte-frag-budget): 1-byte server record fragmentation requires >4096 reads.
    for _ in 32768 {
        let st = tls::tls_endpoint_step_handshake(ep);
        let _ = flush_ep_wire(fd, ep);
        if st == tls::TlsBackendStatus.Ok || tls::tls_endpoint_is_established(ep) {
            return tls::TlsBackendStatus.Ok;
        }
        if st != tls::TlsBackendStatus.WantRead && st != tls::TlsBackendStatus.WantWrite {
            return st;
        }
        let rst = feed_ep_wire_once(fd, ep, rx[..]);
        if rst == tls::TlsBackendStatus.Closed {
            let fst = tls::tls_endpoint_step_handshake(ep);
            return if fst == tls::TlsBackendStatus.WantRead {
                tls::TlsBackendStatus.HandshakeError
            } else {
                fst
            };
        }
        guard rst == tls::TlsBackendStatus.Ok || rst == tls::TlsBackendStatus.WantRead else {
            return rst;
        }
    }
    return tls::TlsBackendStatus.HandshakeError;
}

fn run_ep_bogo_write_first(fd: i64, ep: tls::TlsEndpoint&) -> i32 {
    let msg = "hello";
    let nw, sw = tls::tls_endpoint_write_app(ep, msg);
    guard sw == tls::TlsBackendStatus.Ok && nw == msg.len && flush_ep_wire(fd, ep) else {
        emit_ep_failure(ep, sw, "BOGO_ERR: WRITE_FAILED\n");
        return BOGO_EXIT_FAIL;
    }
    var rx:  u8[16384] = [0; 16384];
    var app: u8[64]    = [0; 64];
    for _ in 32 {
        let nr, st = tls::tls_endpoint_read_app(ep, app[..]);
        if nr > 0 && nr <= app.len {
            xor_bogo_payload(app[..nr]);
            guard app[..nr] == msg else {
                bogo_err("BOGO_ERR: ECHO_MISMATCH\n");
                return BOGO_EXIT_FAIL;
            }
            let _ = tls::tls_endpoint_shutdown(ep);
            let _ = flush_ep_wire(fd, ep);
            return BOGO_EXIT_OK;
        }
        guard st == tls::TlsBackendStatus.WantRead || st == tls::TlsBackendStatus.Ok else {
            emit_ep_failure(ep, st, "BOGO_ERR: RECORD_ERROR\n");
            return BOGO_EXIT_FAIL;
        }
        let rst = feed_ep_wire_once(fd, ep, rx[..]);
        guard rst == tls::TlsBackendStatus.Ok else {
            emit_ep_failure(ep, rst, "BOGO_ERR: RECORD_ERROR\n");
            return BOGO_EXIT_FAIL;
        }
    }
    bogo_err("BOGO_ERR: RECORD_ERROR\n");
    return BOGO_EXIT_FAIL;
}

fn run_ep_bogo_echo(fd: i64, ep: tls::TlsEndpoint&) -> i32 {
    var rx:  u8[16384] = [0; 16384];
    var app: u8[16384] = [0; 16384];
    for _ in 1024 {
        let nr, st = tls::tls_endpoint_read_app(ep, app[..]);
        if nr > 0 && nr <= app.len {
            xor_bogo_payload(app[..nr]);
            let nw, sw = tls::tls_endpoint_write_app(ep, app[..nr]);
            guard sw == tls::TlsBackendStatus.Ok && nw == nr && flush_ep_wire(fd, ep) else {
                emit_ep_failure(ep, sw, "BOGO_ERR: WRITE_FAILED\n");
                return BOGO_EXIT_FAIL;
            }
            continue;
        }
        if st == tls::TlsBackendStatus.Closed {
            let _ = tls::tls_endpoint_shutdown(ep);
            let _ = flush_ep_wire(fd, ep);
            return BOGO_EXIT_OK;
        }
        guard st == tls::TlsBackendStatus.WantRead || st == tls::TlsBackendStatus.Ok else {
            emit_ep_failure(ep, st, "BOGO_ERR: RECORD_ERROR\n");
            return BOGO_EXIT_FAIL;
        }
        let _ = flush_ep_wire(fd, ep);
        if st == tls::TlsBackendStatus.Ok { continue; }
        let rst = feed_ep_wire_once(fd, ep, rx[..]);
        // RFC 8446 Section 6.1: Closure Alerts - Require close_notify before TCP EOF.
        if rst == tls::TlsBackendStatus.Closed {
            emit_ep_failure(ep, rst, "BOGO_ERR: UNEXPECTED_EOF\n");
            return BOGO_EXIT_FAIL;
        }
        guard rst == tls::TlsBackendStatus.Ok else {
            emit_ep_failure(ep, rst, "BOGO_ERR: RECORD_ERROR\n");
            return BOGO_EXIT_FAIL;
        }
    }
    return BOGO_EXIT_OK;
}

fn zeroize_bogo_backend_config(bcfg: tls::TlsBackendConfig&) {
    core::secure_zeroize_32(bcfg.priv_seed);
    core::secure_zeroize_32(bcfg.ech_server_priv_key);
}

fn populate_pure_server_bogo_cfg(cfg: const BogoConfig&, out: tls::TlsBackendConfig&) -> bool {
    out = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        min_version:            tls::TlsMinVersion.Tls13,
        is_server:              true,
        use_system_roots:       cfg.trust_cert.len == 0,
        require_client_cert:    cfg.verify_peer || cfg.require_any_client_cert,
        enable_session_tickets: true,
        ech_server_priv_key:    cfg.ech_server_key,
        enable_early_data:      cfg.enable_early_data,
        max_early_data_size:    if cfg.enable_early_data { 16384 } else { 0 },
        ..
    };
    guard out.alpn_wire.try_set(cfg.alpn_wire[..]) &&
        out.ca_file.try_set(cfg.trust_cert[..]) &&
        out.stapled_sct_list.try_set(cfg.stapled_sct_list[..]) &&
        out.ech_server_config_der.try_set(cfg.ech_server_config[..]) else {
        return false;
    }
    if cfg.ech_is_retry_config && cfg.ech_server_config.len > 0 {
        out.ech_retry_configs.append_u16_be(cfg.ech_server_config.len as u16);
        guard out.ech_retry_configs.try_append(cfg.ech_server_config[..]) else { return false; }
    }
    if cfg.cert_file.len > 0 && cfg.key_file.len > 0 {
        return out.cert_pem_file.try_set(cfg.cert_file[..]) &&
            out.key_pem_file.try_set(cfg.key_file[..]);
    }
    let seed: u8[32] = [0x42; 32];
    var cert_der: u8[..2048] = [];
    guard tls::build_test_ed25519_cert_der(
        seed, "localhost", "localhost", "127.0.0.1", cert_der,
    ) && out.cert_der.try_set(cert_der[..]) else {
        return false;
    }
    out.priv_seed = seed;
    return true;
}

fn populate_pure_client_bogo_cfg(cfg: const BogoConfig&, out: tls::TlsBackendConfig&) -> bool {
    let want_ct = if cfg.expect_sct { tls::CtPolicy.LogValid } else { tls::CtPolicy.Disabled };
    out = tls::TlsBackendConfig {
        kind:                          tls::TlsBackendKind.PureGoose,
        min_version:                   tls::TlsMinVersion.Tls13,
        is_server:                     false,
        port:                          cfg.port,
        insecure_skip_verify:          !cfg.verify_peer,
        use_system_roots:              cfg.trust_cert.len == 0,
        enable_session_tickets:        true,
        require_ocsp_stapling:         cfg.enable_ocsp_stapling || cfg.expect_ocsp_response,
        ct_policy:                     want_ct,
        ct_min_valid_scts:             1,
        ct_require_operator_diversity: false,
        ech_grease:                    cfg.ech_grease,
        enable_early_data:             cfg.enable_early_data,
        ..
    };
    guard out.server_name.try_set(cfg.host_name[..]) &&
        out.alpn_wire.try_set(cfg.alpn_wire[..]) &&
        out.ca_file.try_set(cfg.trust_cert[..]) &&
        out.cert_pem_file.try_set(cfg.cert_file[..]) &&
        out.key_pem_file.try_set(cfg.key_file[..]) &&
        out.ech_config_list.try_set(cfg.ech_config_list[..]) else {
        return false;
    }
    return true;
}

fn build_openssl_bogo_config(cfg: const BogoConfig&, out: tls::TlsBackendConfig&) -> bool {
    let want_tls12 = (cfg.min_version > 0 && cfg.min_version <= TLS_VERSION_1_2_WIRE) ||
        (cfg.max_version > 0 && cfg.max_version <= TLS_VERSION_1_2_WIRE);
    out = tls::TlsBackendConfig {
        kind:                 tls::TlsBackendKind.SystemOpenSsl,
        min_version:          if want_tls12 { tls::TlsMinVersion.Tls12 } else { tls::TlsMinVersion.Tls13 },
        is_server:            cfg.is_server,
        insecure_skip_verify: !cfg.verify_peer,
        use_system_roots:     cfg.trust_cert.len == 0,
        ..
    };
    guard out.server_name.try_set(cfg.host_name[..]) &&
        out.alpn_wire.try_set(cfg.alpn_wire[..]) &&
        out.ca_file.try_set(cfg.trust_cert[..]) &&
        out.cert_pem_file.try_set(cfg.cert_file[..]) &&
        out.key_pem_file.try_set(cfg.key_file[..]) else {
        return false;
    }
    return true;
}

fn check_bogo_session_expectations(
    ep:       const tls::TlsEndpoint&,
    cfg:      const BogoConfig&,
    conn_idx: u32,
) -> bool {
    let reused = tls::tls_endpoint_session_reused(ep);
    let disallow = cfg.expect_no_session || cfg.expect_session_miss;
    if disallow && reused {
        bogo_err("BOGO_ERR: UNEXPECTED_SESSION_RESUMPTION\n");
        return false;
    }
    if conn_idx > 0 && !disallow && !reused {
        bogo_err("BOGO_ERR: SESSION_NOT_RESUMED\n");
        return false;
    }
    return true;
}

inline fn pure_early_data_state(ep: const tls::TlsEndpoint&) -> tls::EarlyDataState {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < tls_internal::g_pure_tls_slots.len else {
        return tls::EarlyDataState.None;
    }
    let slot .= tls_internal::g_pure_tls_slots[idx];
    guard tls_internal::is_live_pure_slot(slot, ep.pure_gen) else {
        return tls::EarlyDataState.None;
    }
    return slot.value.early_data.state;
}

fn check_bogo_ech_and_early_data(
    ep:       const tls::TlsEndpoint&,
    cfg:      const BogoConfig&,
    conn_idx: u32,
) -> bool {
    if cfg.expect_ech_accept && !tls::tls_endpoint_ech_accepted(ep) {
        bogo_err("BOGO_ERR: ECH_NOT_ACCEPTED\n");
        return false;
    }
    if cfg.expect_ech_retry_configs {
        let rc, ok_rc = tls::tls_endpoint_ech_retry_configs(ep);
        guard ok_rc && rc.len > 0 else {
            bogo_err("BOGO_ERR: ECH_RETRY_CONFIGS_MISSING\n");
            return false;
        }
    }
    let is_early_conn = cfg.resume_count == 0 || conn_idx == cfg.resume_count;
    if is_early_conn && cfg.expect_accept_early_data && !tls::tls_endpoint_early_data_accepted(ep) {
        bogo_err("BOGO_ERR: EARLY_DATA_NOT_ACCEPTED\n");
        return false;
    }
    if is_early_conn && cfg.expect_reject_early_data {
        if tls::tls_endpoint_early_data_accepted(ep) {
            bogo_err("BOGO_ERR: EARLY_DATA_UNEXPECTEDLY_ACCEPTED\n");
            return false;
        }
        guard pure_early_data_state(ep) == tls::EarlyDataState.Rejected else {
            bogo_err("BOGO_ERR: EARLY_DATA_NOT_OFFERED\n");
            return false;
        }
    }
    return true;
}

fn check_post_handshake_bogo_expectations(
    ep:       const tls::TlsEndpoint&,
    cfg:      const BogoConfig&,
    conn_idx: u32,
) -> bool {
    let sel_alpn = tls::tls_endpoint_selected_alpn(ep);
    guard check_expected_alpn(sel_alpn[..], cfg.expect_alpn[..]) else {
        bogo_err("BOGO_ERR: ALPN_MISMATCH\n");
        return false;
    }
    if cfg.backend != tls::TlsBackendKind.PureGoose { return true; }
    return check_bogo_session_expectations(ep, cfg, conn_idx)
        && check_bogo_ech_and_early_data(ep, cfg, conn_idx);
}

fn build_bogo_backend_cfg(cfg: const BogoConfig&, bcfg: tls::TlsBackendConfig&) -> bool {
    if cfg.backend == tls::TlsBackendKind.SystemOpenSsl {
        return build_openssl_bogo_config(cfg, bcfg);
    }
    if cfg.is_server {
        return populate_pure_server_bogo_cfg(cfg, bcfg);
    }
    return populate_pure_client_bogo_cfg(cfg, bcfg);
}

fn report_bogo_hs_failure(
    cfg:   const BogoConfig&,
    ep:    const tls::TlsEndpoint&,
    hs_st: tls::TlsBackendStatus,
) {
    if cfg.expect_ech_retry_configs && tls::tls_endpoint_last_alert(ep) == tls::Alert.EchRequired {
        let rc, ok_rc = tls::tls_endpoint_ech_retry_configs(ep);
        if !ok_rc || rc.len == 0 {
            bogo_err("BOGO_ERR: ECH_RETRY_CONFIGS_MISSING\n");
            return;
        }
    }
    emit_ep_failure(ep, hs_st, "BOGO_ERR: HANDSHAKE_FAILED\n");
}

fn run_bogo_endpoint_session(fd: i64, cfg: const BogoConfig&, conn_idx: u32) -> i32 {
    defer net::tcp_close(fd);
    var bcfg = tls::TlsBackendConfig { .. };
    defer zeroize_bogo_backend_config(bcfg);
    guard build_bogo_backend_cfg(cfg, bcfg) else {
        bogo_err("BOGO_ERR: OPEN_FAILED\n");
        return BOGO_EXIT_FAIL;
    }

    var ep, open_st = tls::tls_endpoint_open(bcfg);
    guard open_st == tls::TlsBackendStatus.Ok else {
        if open_st == tls::TlsBackendStatus.Unavailable {
            print("BOGO_UNIMPLEMENTED: SystemOpenSsl unavailable\n");
            return BOGO_EXIT_UNIMPLEMENTED;
        }
        emit_ep_failure(ep, open_st, "BOGO_ERR: OPEN_FAILED\n");
        return BOGO_EXIT_FAIL;
    }
    defer tls::tls_endpoint_close(ep);

    let hs_st = drive_ep_handshake(fd, ep);
    guard hs_st == tls::TlsBackendStatus.Ok else {
        report_bogo_hs_failure(cfg, ep, hs_st);
        return BOGO_EXIT_FAIL;
    }
    guard check_post_handshake_bogo_expectations(ep, cfg, conn_idx) else {
        return BOGO_EXIT_FAIL;
    }
    if cfg.expect_ocsp_response || cfg.expect_sct {
        print("BOGO_UNIMPLEMENTED: expected OCSP/SCT byte comparison unsupported\n");
        return BOGO_EXIT_UNIMPLEMENTED;
    }
    if cfg.key_update {
        let ku_st = tls::tls_endpoint_key_update(ep, true);
        guard ku_st == tls::TlsBackendStatus.Ok && flush_ep_wire(fd, ep) else {
            emit_ep_failure(ep, ku_st, "BOGO_ERR: KEY_UPDATE_FAILED\n");
            return BOGO_EXIT_FAIL;
        }
    }
    return if cfg.writes_first { run_ep_bogo_write_first(fd, ep) } else { run_ep_bogo_echo(fd, ep) };
}

fn main() {
    let a = args();
    for arg in a {
        if arg == "-is-handshaker-supported" {
            print("No\n");
            return;
        }
    }
    var cfg = BogoConfig { .. };
    defer core::secure_zeroize_slice(cfg.ticket_key[..]);
    defer core::secure_zeroize_32(cfg.ech_server_key);

    let cli_rc = parse_bogo_cli_args(a, cfg);
    if cli_rc != BOGO_EXIT_OK {
        exit(cli_rc);
    }
    let pol_rc = check_bogo_policy_support(cfg);
    if pol_rc != BOGO_EXIT_OK {
        exit(pol_rc);
    }
    guard cfg.port > 0 else {
        bogo_err("BOGO_ERR: MISSING_PORT\n");
        exit(BOGO_EXIT_FAIL);
    }
    if cfg.ticket_key.len > 0 {
        guard tls::tls_set_process_ticket_keys(cfg.ticket_key[..]) else {
            bogo_err("BOGO_ERR: INVALID_TICKET_KEY\n");
            exit(BOGO_EXIT_FAIL);
        }
    }

    let host = if cfg.ipv6 { "::1" } else { "127.0.0.1" };
    let total_conns = goose_core::add_sat_u32(cfg.resume_count, 1);
    for conn_idx in total_conns {
        let fd = net::tcp_connect(host, cfg.port, BOGO_IO_TIMEOUT_MS);
        guard fd > 0 else {
            bogo_err("BOGO_ERR: CONNECT_FAILED\n");
            exit(BOGO_EXIT_FAIL);
        }
        guard write_bogo_shim_header(fd, cfg.shim_id) else {
            net::tcp_close(fd);
            bogo_err("BOGO_ERR: HEADER_WRITE_FAILED\n");
            exit(BOGO_EXIT_FAIL);
        }
        let rc = run_bogo_endpoint_session(fd, cfg, conn_idx);
        if rc != BOGO_EXIT_OK {
            exit(rc);
        }
    }
}
