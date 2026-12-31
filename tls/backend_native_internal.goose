// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal native C-shim FFI bindings and flag/enum conversions for OpenSSL/Schannel backends.
// ============================================================================
// Native TLS C-Shim Bindings (tls/backend_native_internal.goose)
// ----------------------------------------------------------------------------
//   TlsBackendKind / TlsMinVersion -> kind/status/flag i32 codecs
//   resolve_native_open_kind -> OpenSSL / Schannel / SecureTransport FFI
//   wing_tls_backend_* / wing_tls_client_ctx_* / wing_tls_server_ctx_*
//
// Usage:
//   let code, ok = resolve_native_open_kind(cfg, false);
//   let avail = native_tls_backend_available(code);
// ============================================================================
namespace wing_tls_internal;

import std;
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .types;
import .x509;
import .crl;
import .ocsp;

namespace core = wing_core;
namespace tls = wing_tls;

const NATIVE_KIND_PURE: i32 = 0;

const NATIVE_KIND_OPENSSL: i32 = 1;

const NATIVE_KIND_SCHANNEL: i32 = 2;

const NATIVE_KIND_SECURE_TRANSPORT: i32 = 3;

const NATIVE_KIND_AUTO: i32 = 4;

const NATIVE_KIND_SYSTEM_ONLY: i32 = 5;

const NATIVE_MIN_TLS13: i32 = 0;

const NATIVE_MIN_TLS12: i32 = 1;

const NATIVE_FLAG_INSECURE_SKIP_VERIFY: i32 = 1;

const NATIVE_FLAG_NO_SYSTEM_ROOTS: i32 = 2;

const NATIVE_FLAG_NO_SESSION_TICKETS: i32 = 4;

const NATIVE_FLAG_REQUIRE_ALPN_MATCH: i32 = 8;

const NATIVE_FLAG_REQUIRE_CLIENT_CERT: i32 = 16;

const NATIVE_FLAG_SERVER_IS_IP_LITERAL: i32 = 32;

const NATIVE_FLAG_ENABLE_PQ_HYBRID: i32 = 64;

const NATIVE_FLAG_STRICT_SNI: i32 = 128;

const NATIVE_FLAG_NO_SESSION_CACHE: i32 = 256;

const NATIVE_FLAG_OPTIONAL_CLIENT_CERT: i32 = 512;

extern fn native_tls_backend_available(kind: i32) -> i32 = "wing_tls_backend_available";

extern fn native_tls_backend_open(
    kind:                 i32,
    is_server:            i32,
    insecure_skip_verify: i32,
    min_version:          i32,
    server_name:          const u8[:],
    alpn_wire:            const u8[:],
    ca_file:              const u8[:],
    cert_pem_file:        const u8[:],
    key_pem_file:         const u8[:],
    out_status:           i32&,
    out_active_kind:      i32&,
) -> i64 = "wing_tls_backend_open";

extern fn native_tls_backend_close(handle: i64) = "wing_tls_backend_close";

extern fn native_tls_backend_feed_wire(
    handle:     i64,
    ciphertext: const u8[:],
    out_status: i32&,
) -> i64 = "wing_tls_backend_feed_wire";

extern fn native_tls_backend_drain_wire(
    handle:     i64,
    dst:        u8[:],
    out_status: i32&,
) -> i64 = "wing_tls_backend_drain_wire";

extern fn native_tls_backend_step_handshake(handle: i64) -> i32 = "wing_tls_backend_step_handshake";

extern fn native_tls_backend_write_app(
    handle:     i64,
    plaintext:  const u8[:],
    out_status: i32&,
) -> i64 = "wing_tls_backend_write_app";

extern fn native_tls_backend_read_app(
    handle:     i64,
    dst:        u8[:],
    out_status: i32&,
) -> i64 = "wing_tls_backend_read_app";

extern fn native_tls_backend_selected_alpn(handle: i64, dst: u8[:]) -> i64 = "wing_tls_backend_selected_alpn";

extern fn native_tls_backend_selected_group(handle: i64) -> i32 = "wing_tls_backend_selected_group";

extern fn native_tls_backend_peer_cert_der(handle: i64, dst: u8[:]) -> i64 = "wing_tls_backend_peer_cert_der";

extern fn native_tls_backend_is_established(handle: i64) -> i32 = "wing_tls_backend_is_established";

extern fn native_tls_backend_pending_wire(handle: i64) -> i64 = "wing_tls_backend_pending_wire";

extern fn native_tls_backend_shutdown(handle: i64) -> i32 = "wing_tls_backend_shutdown";

extern fn native_tls_backend_key_update(handle: i64, request_peer: i32) -> i32 = "wing_tls_backend_key_update";

extern fn native_tls_backend_set_keylog(handle: i64, path: const u8[:]) -> i32 = "wing_tls_backend_set_keylog";

extern fn native_tls_backend_client_sni(handle: i64, dst: u8[:]) -> i64 = "wing_tls_backend_client_sni";

extern fn native_tls_backend_session_reused(handle: i64) -> i32 = "wing_tls_backend_session_reused";

extern fn native_tls_openssl_supports_mlkem() -> i32 = "wing_tls_openssl_supports_mlkem";

extern fn native_tls_set_process_ticket_keys(keys: const u8[:]) -> i32 = "wing_tls_set_process_ticket_keys";

extern fn native_tls_server_ctx_create(
    min_version:   i32,
    flags:         i32,
    alpn_wire:     const u8[:],
    ca_file:       const u8[:],
    cert_pem_file: const u8[:],
    key_pem_file:  const u8[:],
    keylog_file:   const u8[:],
    out_status:    i32&,
) -> i64 = "wing_tls_server_ctx_create";

extern fn native_tls_server_ctx_set_groups(
    ctx_handle: i64,
    groups:     const u8[:],
) -> i32 = "wing_tls_server_ctx_set_groups";

extern fn native_tls_server_ctx_set_default_cert_pem(
    ctx_handle: i64,
    cert_pem:   const u8[:],
    key_pem:    const u8[:],
) -> i32 = "wing_tls_server_ctx_set_default_cert_pem";

extern fn native_tls_server_ctx_add_sni_cert_pem(
    ctx_handle: i64,
    domain:     const u8[:],
    cert_pem:   const u8[:],
    key_pem:    const u8[:],
) -> i32 = "wing_tls_server_ctx_add_sni_cert_pem";

extern fn native_tls_server_ctx_add_sni_cert_file(
    ctx_handle: i64,
    domain:     const u8[:],
    cert_file:  const u8[:],
    key_file:   const u8[:],
) -> i32 = "wing_tls_server_ctx_add_sni_cert_file";

extern fn native_tls_server_ctx_set_acme_cert_pem(
    ctx_handle: i64,
    domain:     const u8[:],
    cert_pem:   const u8[:],
    key_pem:    const u8[:],
) -> i32 = "wing_tls_server_ctx_set_acme_cert_pem";

extern fn native_tls_server_ctx_clear_acme_cert(
    ctx_handle: i64,
    domain:     const u8[:],
) -> i32 = "wing_tls_server_ctx_clear_acme_cert";

extern fn native_tls_backend_has_peer_cert(handle: i64) -> i32 = "wing_tls_backend_has_peer_cert";

extern fn native_tls_backend_peer_cert_chain_der(
    handle: i64,
    dst:    u8[:],
) -> i64 = "wing_tls_backend_peer_cert_chain_der";

extern fn native_tls_backend_set_ocsp_response(
    handle:   i64,
    ocsp_der: const u8[:],
) -> i32 = "wing_tls_backend_set_ocsp_response";

extern fn native_tls_server_ctx_set_default_ocsp_response(
    ctx_handle: i64,
    ocsp_der:   const u8[:],
) -> i32 = "wing_tls_server_ctx_set_default_ocsp_response";

extern fn native_tls_server_ctx_set_sni_ocsp_response(
    ctx_handle: i64,
    domain:     const u8[:],
    ocsp_der:   const u8[:],
) -> i32 = "wing_tls_server_ctx_set_sni_ocsp_response";

extern fn native_tls_server_ctx_open_endpoint(
    ctx_handle: i64,
    out_status: i32&,
) -> i64 = "wing_tls_server_ctx_open_endpoint";

extern fn native_tls_server_ctx_retain(ctx_handle: i64) -> i64 = "wing_tls_server_ctx_retain";

extern fn native_tls_server_ctx_close(ctx_handle: i64) = "wing_tls_server_ctx_close";

extern fn native_tls_client_ctx_create(
    min_version:   i32,
    flags:         i32,
    alpn_wire:     const u8[:],
    ca_file:       const u8[:],
    cert_pem_file: const u8[:],
    key_pem_file:  const u8[:],
    keylog_file:   const u8[:],
    out_status:    i32&,
) -> i64 = "wing_tls_client_ctx_create";

extern fn native_tls_client_ctx_set_groups(
    ctx_handle: i64,
    groups:     const u8[:],
) -> i32 = "wing_tls_client_ctx_set_groups";

extern fn native_tls_client_ctx_add_ca_pem(
    ctx_handle: i64,
    ca_pem:     const u8[:],
) -> i32 = "wing_tls_client_ctx_add_ca_pem";

extern fn native_tls_client_ctx_set_client_cert_pem(
    ctx_handle: i64,
    cert_pem:   const u8[:],
    key_pem:    const u8[:],
) -> i32 = "wing_tls_client_ctx_set_client_cert_pem";

extern fn native_tls_client_ctx_open_endpoint(
    ctx_handle:    i64,
    server_name:   const u8[:],
    is_ip_literal: i32,
    alpn_wire:     const u8[:],
    out_status:    i32&,
) -> i64 = "wing_tls_client_ctx_open_endpoint";

extern fn native_tls_client_ctx_retain(ctx_handle: i64) -> i64 = "wing_tls_client_ctx_retain";

extern fn native_tls_client_ctx_close(ctx_handle: i64) = "wing_tls_client_ctx_close";

inline fn kind_to_native_i32(kind: tls::TlsBackendKind) -> i32 {
    return match kind {
        PureGoose => NATIVE_KIND_PURE,
        SystemOpenSsl => NATIVE_KIND_OPENSSL,
        SystemSchannel => NATIVE_KIND_SCHANNEL,
        SystemSecureTransport => NATIVE_KIND_SECURE_TRANSPORT,
        Auto => NATIVE_KIND_AUTO,
        SystemOnly => NATIVE_KIND_SYSTEM_ONLY,
    };
}

inline fn min_version_to_native_i32(min_ver: tls::TlsMinVersion) -> i32 {
    return match min_ver {
        Tls13 => NATIVE_MIN_TLS13,
        Tls12 => NATIVE_MIN_TLS12,
    };
}

inline fn native_i32_to_kind(code: i32) -> tls::TlsBackendKind {
    if code == NATIVE_KIND_OPENSSL { return tls::TlsBackendKind.SystemOpenSsl; }
    if code == NATIVE_KIND_SCHANNEL { return tls::TlsBackendKind.SystemSchannel; }
    if code == NATIVE_KIND_SECURE_TRANSPORT { return tls::TlsBackendKind.SystemSecureTransport; }
    return tls::TlsBackendKind.PureGoose;
}

inline fn native_i32_to_status(code: i32) -> tls::TlsBackendStatus {
    return match code {
        0 => tls::TlsBackendStatus.Ok,
        1 => tls::TlsBackendStatus.WantRead,
        2 => tls::TlsBackendStatus.WantWrite,
        3 => tls::TlsBackendStatus.Closed,
        4 => tls::TlsBackendStatus.Unavailable,
        5 => tls::TlsBackendStatus.HandshakeError,
        6 => tls::TlsBackendStatus.VerifyError,
        8 => tls::TlsBackendStatus.UnexpectedEof,
        _ => tls::TlsBackendStatus.Error,
    };
}

inline fn sync_endpoint_peer_close(ep: tls::TlsEndpoint&, st: tls::TlsBackendStatus) -> tls::TlsBackendStatus {
    if st == tls::TlsBackendStatus.Closed || st == tls::TlsBackendStatus.UnexpectedEof {
        ep.peer_closed = true;
    }
    return st;
}

inline fn sync_endpoint_hs_status(ep: tls::TlsEndpoint&, st: tls::TlsBackendStatus) -> tls::TlsBackendStatus {
    if st == tls::TlsBackendStatus.Ok {
        ep.established = true;
    } else if st == tls::TlsBackendStatus.Closed || st == tls::TlsBackendStatus.UnexpectedEof {
        ep.peer_closed = true;
    }
    return st;
}

fn server_cfg_requires_pure_backend(cfg: const tls::TlsBackendConfig&, is_auto: bool) -> bool {
    if cfg.defer_sni_credentials || cfg.stapled_sct_list.len > 0 { return true; }
    if cfg.cert_der.len > 0 && cfg.cert_pem_file.len == 0 { return true; }
    if cfg.enable_pq_hybrid && !tls::tls_openssl_supports_mlkem() { return true; }
    let has_openssl = tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl);
    if (cfg.require_alpn_match || cfg.allowed_groups.len > 0) && !has_openssl { return true; }
    if is_auto && tls::tls_ocsp_staple_len(cfg.stapled_ocsp) > 0 && !has_openssl { return true; }
    let eff_auth = tls::effective_client_auth_mode(cfg.client_auth_mode, cfg.require_client_cert);
    if eff_auth != tls::TlsClientAuthMode.None {
        return cfg.ca_file.len == 0 || (is_auto && !has_openssl);
    }
    return false;
}

fn client_cfg_requires_pure_backend(cfg: const tls::TlsBackendConfig&, is_auto: bool) -> bool {
    let has_openssl = tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl);
    if (cfg.enable_pq_hybrid && !tls::tls_openssl_supports_mlkem()) ||
        cfg.require_ocsp_stapling ||
        cfg.ct_policy != tls::CtPolicy.Disabled ||
        cfg.cert_der.len > 0 ||
        tls::crl_len(cfg.crl) > 0 ||
        cfg.ech_config_list.len > 0 ||
        cfg.ech_grease ||
        cfg.enable_early_data ||
        cfg.enable_cert_compression ||
        cfg.require_alpn_match ||
        (cfg.allowed_groups.len > 0 && !has_openssl) {
        return true;
    }
    guard !cfg.insecure_skip_verify else { return false; }
    return (tls::trust_store_len(cfg.trust_store) > 0 && cfg.ca_file.len == 0) ||
        (is_auto && cfg.ca_file.len > 0 && !has_openssl);
}

fn native_backend_rejects_cfg(cfg: const tls::TlsBackendConfig&, is_server: bool) -> bool {
    let non_ossl = match cfg.kind {
        SystemSchannel => true,
        SystemSecureTransport => true,
        _ => false,
    };
    if non_ossl && (cfg.allowed_groups.len > 0 || cfg.enable_pq_hybrid) { return true; }
    if is_server { return server_cfg_requires_pure_backend(cfg, false); }
    return client_cfg_requires_pure_backend(cfg, false);
}

fn should_route_to_pure_backend(cfg: const tls::TlsBackendConfig&, is_server: bool) -> bool {
    if cfg.kind == tls::TlsBackendKind.PureGoose { return true; }
    guard cfg.kind == tls::TlsBackendKind.Auto else { return false; }
    return if is_server {
        server_cfg_requires_pure_backend(cfg, true)
    } else {
        client_cfg_requires_pure_backend(cfg, true)
    };
}

// Resolves the native backend kind for `wing_tls_backend_open`, excluding `SystemSecureTransport`
// from `Auto` and `SystemOnly` modes (only explicit `SystemSecureTransport` may select it).
fn resolve_native_open_kind(cfg: const tls::TlsBackendConfig&, is_server: bool) -> i32, bool {
    if cfg.kind != tls::TlsBackendKind.Auto && cfg.kind != tls::TlsBackendKind.SystemOnly {
        return kind_to_native_i32(cfg.kind), true;
    }
    if native_tls_backend_available(NATIVE_KIND_OPENSSL) != 0 {
        return NATIVE_KIND_OPENSSL, true;
    }
    let has_pem_files = cfg.ca_file.len > 0 || cfg.cert_pem_file.len > 0 || cfg.key_pem_file.len > 0;
    if !is_server && !has_pem_files && native_tls_backend_available(NATIVE_KIND_SCHANNEL) != 0 {
        return NATIVE_KIND_SCHANNEL, true;
    }
    return NATIVE_KIND_PURE, false;
}

// Normalizes `server_name` (stripping `[...]` around IPv6 literals) and returns `(clean_name, is_ip_literal, ok)`.
fn normalize_native_server_name(raw_name: const u8[:]) -> const u8[:], bool, bool {
    guard raw_name.len > 0 else { return raw_name, false, true; }
    var name = raw_name;
    if name.len >= 2 && name[0] == '[' && name[name.len - 1] == ']' {
        name = name[1..^1];
        guard name.len > 0 else { return raw_name, false, false; }
    }
    return name, url::is_ip_address_literal(name), true;
}

inline fn pack_flag_bits(conds: const bool[:], masks: const i32[:]) -> i32 {
    let n = min(conds.len, masks.len);
    var flags: i32 = 0;
    for i in n {
        if conds[i] { flags |= masks[i]; }
    }
    return flags;
}

// Packs peer verification, OS root-store, session-ticket, ALPN-match, and PQ flags for `wing_tls_backend_open`.
//
// Example:
//   cfg.insecure_skip_verify = false, cfg.use_system_roots = false, cfg.enable_session_tickets = false
//   returns: 6 (NATIVE_FLAG_NO_SYSTEM_ROOTS | NATIVE_FLAG_NO_SESSION_TICKETS)
inline fn pack_native_verify_flags(cfg: const tls::TlsBackendConfig&, is_ip_literal: bool) -> i32 {
    let eff_auth = tls::effective_client_auth_mode(cfg.client_auth_mode, cfg.require_client_cert);
    let conds: bool[8] = [
        cfg.insecure_skip_verify, !cfg.use_system_roots, !cfg.enable_session_tickets,
        cfg.require_alpn_match, eff_auth == tls::TlsClientAuthMode.Required,
        eff_auth == tls::TlsClientAuthMode.Optional, is_ip_literal, cfg.enable_pq_hybrid,
    ];
    let masks: i32[8] = [
        NATIVE_FLAG_INSECURE_SKIP_VERIFY, NATIVE_FLAG_NO_SYSTEM_ROOTS, NATIVE_FLAG_NO_SESSION_TICKETS,
        NATIVE_FLAG_REQUIRE_ALPN_MATCH, NATIVE_FLAG_REQUIRE_CLIENT_CERT,
        NATIVE_FLAG_OPTIONAL_CLIENT_CERT, NATIVE_FLAG_SERVER_IS_IP_LITERAL, NATIVE_FLAG_ENABLE_PQ_HYBRID,
    ];
    return pack_flag_bits(conds[..], masks[..]);
}

// Packs shared server context option flags for `wing_tls_server_ctx_create`.
//
// Example:
//   cfg.enable_session_tickets = true, cfg.require_alpn_match = true, cfg.strict_sni = true
//   returns: 136 (NATIVE_FLAG_REQUIRE_ALPN_MATCH | NATIVE_FLAG_STRICT_SNI)
inline fn pack_server_ctx_flags(cfg: const tls::TlsServerCtxConfig&) -> i32 {
    let eff_auth = tls::effective_client_auth_mode(cfg.client_auth_mode, cfg.require_client_cert);
    let conds: bool[6] = [
        !cfg.enable_session_tickets, cfg.require_alpn_match, eff_auth == tls::TlsClientAuthMode.Required,
        eff_auth == tls::TlsClientAuthMode.Optional, cfg.enable_pq_hybrid, cfg.strict_sni,
    ];
    let masks: i32[6] = [
        NATIVE_FLAG_NO_SESSION_TICKETS, NATIVE_FLAG_REQUIRE_ALPN_MATCH, NATIVE_FLAG_REQUIRE_CLIENT_CERT,
        NATIVE_FLAG_OPTIONAL_CLIENT_CERT, NATIVE_FLAG_ENABLE_PQ_HYBRID, NATIVE_FLAG_STRICT_SNI,
    ];
    return pack_flag_bits(conds[..], masks[..]);
}

// Packs shared client context option flags for `wing_tls_client_ctx_create`.
//
// Example:
//   cfg.insecure_skip_verify = true, cfg.use_system_roots = false, cfg.enable_session_cache = true
//   returns: 3 (NATIVE_FLAG_INSECURE_SKIP_VERIFY | NATIVE_FLAG_NO_SYSTEM_ROOTS)
inline fn pack_client_ctx_flags(cfg: const tls::TlsClientCtxConfig&) -> i32 {
    let conds: bool[4] = [
        cfg.insecure_skip_verify, !cfg.use_system_roots, !cfg.enable_session_cache, cfg.enable_pq_hybrid,
    ];
    let masks: i32[4] = [
        NATIVE_FLAG_INSECURE_SKIP_VERIFY, NATIVE_FLAG_NO_SYSTEM_ROOTS,
        NATIVE_FLAG_NO_SESSION_CACHE, NATIVE_FLAG_ENABLE_PQ_HYBRID,
    ];
    return pack_flag_bits(conds[..], masks[..]);
}

// Opens a standalone OpenSSL endpoint with an explicit `allowed_groups` policy by configuring a
// temporary refcounted OpenSSL context (invoking `set_groups` before publish) and releasing the
// context handle once the endpoint retains its own reference.
fn open_native_ossl_ep_with_groups(
    cfg:       const tls::TlsBackendConfig&,
    is_server: bool,
    clean_sni: const u8[:],
    is_ip_sni: bool,
    groups:    const u8[:],
) -> i64, tls::TlsBackendStatus {
    var st_i32: i32 = 0;
    if is_server {
        let srv_mask = NATIVE_FLAG_NO_SESSION_TICKETS | NATIVE_FLAG_REQUIRE_ALPN_MATCH |
            NATIVE_FLAG_REQUIRE_CLIENT_CERT | NATIVE_FLAG_OPTIONAL_CLIENT_CERT |
            NATIVE_FLAG_ENABLE_PQ_HYBRID;
        let ctx_id = native_tls_server_ctx_create(
            min_version_to_native_i32(cfg.min_version),
            pack_native_verify_flags(cfg, false) & srv_mask,
            cfg.alpn_wire[..],
            cfg.ca_file[..],
            cfg.cert_pem_file[..],
            cfg.key_pem_file[..],
            cfg.keylog_file[..],
            st_i32,
        );
        guard ctx_id > 0 && st_i32 == 0 else { return -1, native_i32_to_status(st_i32); }
        defer native_tls_server_ctx_close(ctx_id);
        let grp_st = native_tls_server_ctx_set_groups(ctx_id, groups);
        guard grp_st == 0 else { return -1, native_i32_to_status(grp_st); }
        let nid = native_tls_server_ctx_open_endpoint(ctx_id, st_i32);
        guard nid > 0 && st_i32 == 0 else { return -1, native_i32_to_status(st_i32); }
        return nid, tls::TlsBackendStatus.Ok;
    }
    let cli_mask = NATIVE_FLAG_INSECURE_SKIP_VERIFY | NATIVE_FLAG_NO_SYSTEM_ROOTS |
        NATIVE_FLAG_ENABLE_PQ_HYBRID;
    var cli_flags = pack_native_verify_flags(cfg, false) & cli_mask;
    if !cfg.enable_session_tickets { cli_flags |= NATIVE_FLAG_NO_SESSION_CACHE; }
    let ctx_id = native_tls_client_ctx_create(
        min_version_to_native_i32(cfg.min_version),
        cli_flags,
        cfg.alpn_wire[..],
        cfg.ca_file[..],
        cfg.cert_pem_file[..],
        cfg.key_pem_file[..],
        cfg.keylog_file[..],
        st_i32,
    );
    guard ctx_id > 0 && st_i32 == 0 else { return -1, native_i32_to_status(st_i32); }
    defer native_tls_client_ctx_close(ctx_id);
    let grp_st = native_tls_client_ctx_set_groups(ctx_id, groups);
    guard grp_st == 0 else { return -1, native_i32_to_status(grp_st); }
    let ip_flag: i32 = if is_ip_sni { 1 } else { 0 };
    let nid = native_tls_client_ctx_open_endpoint(ctx_id, clean_sni, ip_flag, cfg.alpn_wire[..], st_i32);
    guard nid > 0 && st_i32 == 0 else { return -1, native_i32_to_status(st_i32); }
    return nid, tls::TlsBackendStatus.Ok;
}

const QUIC_TLS_ST_WANT_MORE: i32 = 0;

const QUIC_TLS_ST_NEED_SNI: i32 = 1;

const QUIC_TLS_ST_ESTABLISHED: i32 = 2;

const QUIC_TLS_ST_ERROR: i32 = -1;

extern fn native_quic_crypto_available() -> i32 = "wing_quic_crypto_available";

extern fn native_quic_tls_available() -> i32 = "wing_quic_tls_available";

extern fn native_quic_crypto_fips_active() -> i32 = "wing_quic_crypto_fips_active";

extern fn native_quic_crypto_rand_bytes(dst: u8[:]) -> i32 = "wing_quic_crypto_rand_bytes";

extern fn native_quic_crypto_hkdf_extract(
    hash_id: i32,
    salt:    const u8[:],
    ikm:     const u8[:],
    out:     u8[:],
) -> i64 = "wing_quic_crypto_hkdf_extract";

extern fn native_quic_crypto_hkdf_expand_label(
    hash_id: i32,
    secret:  const u8[:],
    label:   const u8[:],
    ctx:     const u8[:],
    out:     u8[:],
) -> i32 = "wing_quic_crypto_hkdf_expand_label";

extern fn native_quic_crypto_aead_seal(
    cipher_suite: u16,
    key:          const u8[:],
    nonce:        const u8[:],
    aad:          const u8[:],
    ct_inplace:   u8[:],
    out_tag16:    u8[:],
) -> i32 = "wing_quic_crypto_aead_seal";

extern fn native_quic_crypto_aead_open(
    cipher_suite: u16,
    key:          const u8[:],
    nonce:        const u8[:],
    aad:          const u8[:],
    ct:           const u8[:],
    tag16:        const u8[:],
    out_pt:       u8[:],
) -> i32 = "wing_quic_crypto_aead_open";

extern fn native_quic_crypto_hp_mask(
    cipher_suite: u16,
    hp_key:       const u8[:],
    sample16:     const u8[:],
    out_mask5:    u8[:],
) -> i32 = "wing_quic_crypto_hp_mask";

extern fn native_quic_crypto_hp_mask_batch(
    cipher_suite: u16,
    hp_key:       const u8[:],
    samples:      const u8[:],
    count:        i64,
    out_masks:    u8[:],
) -> i64 = "wing_quic_crypto_hp_mask_batch";

extern fn native_quic_tls_open_client(
    sni:                  const u8[:],
    alpn_wire:            const u8[:],
    local_tp:             const u8[:],
    trust_pem:            const u8[:],
    use_system_roots:     i32,
    insecure_skip_verify: i32,
    preferred_group:      u16,
) -> i64 = "wing_quic_tls_open_client";

extern fn native_quic_tls_open_server(
    alpn_wire:        const u8[:],
    local_tp:         const u8[:],
    defer_sni:        i32,
    cert_pem:         const u8[:],
    key_pem:          const u8[:],
    enable_pq_hybrid: i32,
) -> i64 = "wing_quic_tls_open_server";

extern fn native_quic_tls_close(handle: i64) = "wing_quic_tls_close";

extern fn native_quic_tls_set_credentials_pem(
    handle:   i64,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> i32 = "wing_quic_tls_set_credentials_pem";

extern fn native_quic_tls_start(handle: i64) -> i32 = "wing_quic_tls_start";

extern fn native_quic_tls_provide_crypto(
    handle: i64,
    level:  i32,
    data:   const u8[:],
) -> i32 = "wing_quic_tls_provide_crypto";

extern fn native_quic_tls_drain_crypto(
    handle: i64,
    level:  i32,
    dst:    u8[:],
) -> i64 = "wing_quic_tls_drain_crypto";

extern fn native_quic_tls_take_secret(
    handle:       i64,
    out_level:    i32&,
    out_is_write: i32&,
    out_cipher:   u16&,
    out_sec:      u8[:],
) -> i64 = "wing_quic_tls_take_secret";

extern fn native_quic_tls_peer_tp(handle: i64, dst: u8[:]) -> i64 = "wing_quic_tls_peer_tp";

extern fn native_quic_tls_negotiated_alpn(handle: i64, dst: u8[:]) -> i64 = "wing_quic_tls_negotiated_alpn";

extern fn native_quic_tls_client_sni(handle: i64, dst: u8[:]) -> i64 = "wing_quic_tls_client_sni";

extern fn native_quic_tls_selected_group(handle: i64) -> i32 = "wing_quic_tls_selected_group";

extern fn native_quic_tls_last_alert(handle: i64) -> i32 = "wing_quic_tls_last_alert";
