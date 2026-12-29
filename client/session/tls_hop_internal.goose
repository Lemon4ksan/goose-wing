// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal TLS handshake, ALPN wire encoding, mTLS/CRL loading, HSTS, ECH lookup, and config knob sync helpers.
// ============================================================================
// TLS Hop & Policy Internals (client/session/tls_hop_internal.goose)
// ----------------------------------------------------------------------------
//   Config: prepare_client_knob_init / sync_session_pool_knobs / build_pool
//   Creds: load_client_mtls_pem_files / load_crl_handle_from_file / encode_alpn
//   Handshake: prepare_pure_tls_client_config -> establish_https{,_proxy}_transport
//     -> stage_client_url_hsts / lookup_cached_ech_config
//
// Usage:
//   let ok = client_internal::encode_alpn_csv_to_wire("h2,http/1.1", out_wire);
// ============================================================================
namespace wing_client_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.dns;
import rfc.tls;
import dns.cache;
import http.response;
import http.hsts;
import net.pool;
import net.transport;
import tls.types;
import tls.asn1;
import tls.x509;
import tls.pem;
import tls.crl;
import tls.handshake;
import tls.session;
import tls.backend;
import fingerprint.types;
import fingerprint.profile;
import wire.pipeline;
import client.redirect;
import client.interceptor;
import client.client;

namespace client = wing_client;
namespace core = wing_core;
namespace dns = wing_dns;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

fn sync_session_pool_knobs(session: client::Session&) {
    let idle_ns: i64 = if session.pool_idle_timeout_ms > 0 {
        goose_core::mul_sat_i64(session.pool_idle_timeout_ms, 1000000)
    } else {
        -1
    };
    net::configure_stream_pool(
        session.pool,
        session.max_conns_per_host,
        session.disable_keepalive,
        idle_ns,
    );
}

struct ClientKnobInit {
    redirect_mode:    client::RedirectMode        = client::RedirectMode.Follow,
    follow_redirects: bool                        = true,
    pipe:             client::InterceptorPipeline = client::InterceptorPipeline { .. },
    tls_cert:         u8[..256]                   = [],
    tls_key:          u8[..256]                   = [],
    tls_alpn:         u8[..64]                    = [],
    tls_crl:          u8[..256]                   = [],
    tls_keylog:       u8[..256]                   = [],
    local_bind:       u8[..64]                    = [],
    sig_key_id:       u8[..64]                    = [],
    sig_private_key:  u8[..64]                    = [],
    sig_public_key:   u8[..64]                    = [],
    bad_tls:          bool                        = false,
    bad_sig:          bool                        = false,
}

fn prepare_client_knob_init(cfg: const client::Config&, bad_ca_cfg: bool) -> ClientKnobInit {
    let eff_mode = if cfg.redirect_mode != client::RedirectMode.Follow {
        cfg.redirect_mode
    } else if !cfg.follow_redirects {
        client::RedirectMode.Manual
    } else {
        client::RedirectMode.Follow
    };
    var init = ClientKnobInit {
        redirect_mode:    eff_mode,
        follow_redirects: eff_mode == client::RedirectMode.Follow,
        bad_tls:          bad_ca_cfg,
        ..
    };
    if cfg.max_retries > 0 {
        let _ = client::add_retry(init.pipe, cfg.max_retries, true);
    }
    if cfg.tls_client_cert_file.len > 0 && !init.tls_cert.try_set(cfg.tls_client_cert_file) {
        init.bad_tls = true;
    }
    if cfg.tls_client_key_file.len > 0 && !init.tls_key.try_set(cfg.tls_client_key_file) {
        init.bad_tls = true;
    }
    if cfg.tls_alpn.len > 0 && !init.tls_alpn.try_set(cfg.tls_alpn) {
        init.bad_tls = true;
    }
    if cfg.tls_crl_file.len > 0 && !init.tls_crl.try_set(cfg.tls_crl_file) {
        init.bad_tls = true;
    }
    if cfg.tls_keylog_file.len > 0 && !init.tls_keylog.try_set(cfg.tls_keylog_file) {
        init.bad_tls = true;
    }
    let _ = init.local_bind.try_set(cfg.local_bind_addr);
    let has_sig = cfg.sig_private_key.len > 0 || cfg.sig_public_key.len > 0;
    if has_sig {
        let ok_sig = cfg.sig_key_id.len <= init.sig_key_id.cap
            && (cfg.sig_private_key.len == 0 || cfg.sig_private_key.len == 32)
            && (cfg.sig_public_key.len == 0 || cfg.sig_public_key.len == 32)
            && init.sig_key_id.try_set(cfg.sig_key_id)
            && init.sig_private_key.try_set(cfg.sig_private_key)
            && init.sig_public_key.try_set(cfg.sig_public_key);
        if !ok_sig {
            init.bad_sig = true;
        }
    }
    return init;
}

fn build_configured_stream_pool(cfg: const client::Config&) -> net::StreamPool {
    let clamped = if cfg.max_conns_per_host > 0 { min(cfg.max_conns_per_host, 64) } else { 0 };
    let pool_idle_ms = max(cfg.pool_idle_timeout_ms, 0);
    if clamped > 0 {
        if pool_idle_ms > 0 {
            return net::StreamPool {
                max_sockets_per_group: clamped,
                max_conns_per_host:    clamped,
                idle_timeout_ns:       goose_core::mul_sat_i64(pool_idle_ms, 1000000),
                disable_keepalive:     cfg.disable_keepalive,
                ..
            };
        }
        return net::StreamPool {
            max_sockets_per_group: clamped,
            max_conns_per_host:    clamped,
            disable_keepalive:     cfg.disable_keepalive,
            ..
        };
    }
    if pool_idle_ms > 0 {
        return net::StreamPool {
            idle_timeout_ns:   goose_core::mul_sat_i64(pool_idle_ms, 1000000),
            disable_keepalive: cfg.disable_keepalive,
            ..
        };
    }
    return net::StreamPool { disable_keepalive: cfg.disable_keepalive, .. };
}

// RFC 7301 Section 3.1: The Application-Layer Protocol Negotiation Extension -
// Encodes a comma-separated ALPN protocol list into length-prefixed wire bytes.
//
// Example:
//   alpn_csv = "h2,http/1.1"
//   returns: ok = true, out_wire = [2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1']
fn encode_alpn_csv_to_wire(alpn_csv: const u8[:], out_wire: u8[..64]&) -> bool {
    var wire_buf: u8[..64] = [];
    var tokenizer = goose_core::make_byte_tokenizer(alpn_csv, ',');
    loop {
        let tok, has_tok = goose_core::token_next(tokenizer);
        guard has_tok else { break; }
        let proto = tok.trim_lws();
        guard proto.len > 0 else { continue; }
        guard proto.len <= 255 else { return false; }
        guard wire_buf.try_push(proto.len as u8) && wire_buf.try_append(proto) else {
            return false;
        }
    }
    guard wire_buf.len > 0 else { return false; }
    return out_wire.try_set(wire_buf[..]);
}

// Parses leaf and up to 3 intermediate `"CERTIFICATE"` PEM blocks for client mTLS.
//
// Example:
//   raw_pem = "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
//   returns: ok = true, leaf_der populated with leaf X.509 DER
fn parse_client_pem_cert_chain(
    raw_pem:     const u8[:],
    leaf_der:    u8[..4096]&,
    chain_ders:  u8[..4096][..3]&,
    parsed_leaf: tls::ParsedCert&,
) -> bool {
    var idx:       i64             = 0;
    var label:     u8[..64]        = [];
    var der:       u8[..4096]      = [];
    var tmp_leaf:  u8[..4096]      = [];
    var tmp_chain: u8[..4096][..3] = [];
    var tmp_parsed = tls::ParsedCert { .. };
    guard tls::pem_next_block(raw_pem, idx, label, der) && label[..] == "CERTIFICATE" else {
        return false;
    }
    guard tls::parse_x509_certificate(der[..], tmp_parsed) && tmp_leaf.try_set(der[..]) else {
        return false;
    }
    loop {
        guard idx >= 0 && idx < raw_pem.len else { break; }
        if goose_core::find(raw_pem[idx..], "-----BEGIN ") < 0 { break; }
        guard tls::pem_next_block(raw_pem, idx, label, der) else { return false; }
        guard label[..] == "CERTIFICATE" else { continue; }
        var chain_parsed = tls::ParsedCert { .. };
        guard tls::parse_x509_certificate(der[..], chain_parsed) else { return false; }
        guard tmp_chain.try_push(der) else { return false; }
    }
    guard leaf_der.try_set(tmp_leaf[..]) else { return false; }
    chain_ders = copy(tmp_chain);
    parsed_leaf = tmp_parsed;
    return true;
}

fn verify_client_leaf_key_match(
    leaf_der:    const u8[:],
    parsed_leaf: const tls::ParsedCert&,
    key_kind:    tls::PrivateKeyKind,
    priv_seed:   const u8[32]&,
) -> bool {
    let spki_oid = tls::span_slice(leaf_der, parsed_leaf.spki_alg_oid);
    var cert_pub = tls::span_slice(leaf_der, parsed_leaf.spki_pubkey);
    if cert_pub.len >= 2 && cert_pub[0] == 0 {
        cert_pub = cert_pub[1..];
    }
    if key_kind == tls::PrivateKeyKind.Ed25519 {
        let derived_ed = core::ed25519_public_key(priv_seed);
        return spki_oid == rfc::OID_ED25519[..] && core::ct_eq_bytes(derived_ed[..], cert_pub);
    }
    if key_kind == tls::PrivateKeyKind.EcdsaP256 {
        let derived_p256 = core::ecdsa_p256_public_key(priv_seed);
        return spki_oid == rfc::OID_SECP256R1[..] && core::ct_eq_bytes(derived_p256[..], cert_pub);
    }
    return false;
}

fn load_client_mtls_pem_files(
    cert_file: const u8[:],
    key_file:  const u8[:],
    cfg:       tls::ClientHandshakeConfig&,
) -> bool {
    guard cert_file.len > 0 && key_file.len > 0 else { return false; }
    var raw_cert: u8[>..] = [];
    var raw_key:  u8[>..] = [];
    defer core::secure_zeroize_slice(raw_cert[..]);
    defer core::secure_zeroize_slice(raw_key[..]);
    guard read_file(cert_file, raw_cert) && raw_cert.len > 0 && raw_cert.len <= 131072 else {
        return false;
    }
    guard read_file(key_file, raw_key) && raw_key.len > 0 && raw_key.len <= 65536 else {
        return false;
    }
    var leaf_der:   u8[..4096]      = [];
    var chain_ders: u8[..4096][..3] = [];
    var parsed_leaf = tls::ParsedCert { .. };
    guard parse_client_pem_cert_chain(raw_cert[..], leaf_der, chain_ders, parsed_leaf) else {
        return false;
    }
    var priv_seed: u8[32] = [0; 32];
    defer core::secure_zeroize_32(priv_seed);
    let key_kind, ok_key = tls::parse_private_key_pem(raw_key[..], priv_seed);
    guard ok_key && verify_client_leaf_key_match(leaf_der[..], parsed_leaf, key_kind, priv_seed) else {
        return false;
    }
    guard cfg.client_cert_der.try_set(leaf_der[..]) else { return false; }
    cfg.client_chain_der = copy(chain_ders);
    cfg.client_priv_seed = priv_seed;
    cfg.client_key_kind = key_kind;
    return true;
}

fn load_crl_handle_from_file(path: const u8[:]) -> tls::CrlHandle, bool {
    guard path.len > 0 && path.len <= 4096 else { return tls::CrlHandle { .. }, false; }
    var raw: u8[>..] = [];
    defer core::secure_zeroize_slice(raw[..]);
    guard read_file(path, raw) && raw.len > 0 && raw.len <= 131072 else {
        return tls::CrlHandle { .. }, false;
    }
    var der_buf: u8[..65536] = [];
    if goose_core::find(raw[..], "-----BEGIN ") >= 0 {
        var idx:   i64      = 0;
        var label: u8[..64] = [];
        guard tls::pem_next_block(raw[..], idx, label, der_buf) && label[..] == "X509 CRL" else {
            return tls::CrlHandle { .. }, false;
        }
    } else {
        guard der_buf.try_set(raw[..]) else { return tls::CrlHandle { .. }, false; }
    }
    var parsed = tls::ParsedCrl { .. };
    guard tls::parse_x509_crl(der_buf[..], parsed) else { return tls::CrlHandle { .. }, false; }
    return tls::crl_alloc(der_buf[..]);
}

// Releases any temporary CRL or file-loaded trust-store handles allocated inside `tls_cfg`
// without releasing the caller's `session_trust_store`.
fn release_pure_tls_client_config_handles(
    tls_cfg:             tls::ClientHandshakeConfig&,
    session_trust_store: tls::TrustStoreHandle,
) {
    let owned_temp_ts = tls::trust_store_is_valid(tls_cfg.trust_store) && (
        tls_cfg.trust_store.slot_idx != session_trust_store.slot_idx ||
        tls_cfg.trust_store.generation != session_trust_store.generation
    );
    if owned_temp_ts {
        tls::trust_store_release(tls_cfg.trust_store);
    }
    tls_cfg.trust_store = tls::TrustStoreHandle { .. };
    tls::crl_release(tls_cfg.crl);
    tls_cfg.crl = tls::CrlHandle { .. };
}

fn stage_client_url_hsts(
    current_url: url::Url&,
    hsts:        const http::HstsCache&,
    enable_hsts: bool,
    now_sec:     i64,
) -> wire::StageVerdict {
    guard enable_hsts && current_url.scheme() == "http" else {
        return wire::StageVerdict.Continue;
    }
    guard http::is_hsts_host(hsts, current_url.hostname(), now_sec) else {
        return wire::StageVerdict.Continue;
    }
    var upgraded_url: u8[..2048] = [];
    guard http::hsts_upgrade_url(hsts, current_url.href[..], now_sec, upgraded_url) else {
        return wire::StageVerdict.Abort { err_code: rfc::STATUS_BAD_REQUEST };
    }
    let parsed_upgraded, _ = url::parse(upgraded_url[..]);
    guard parsed_upgraded.valid && parsed_upgraded.is_secure_scheme() else {
        return wire::StageVerdict.Abort { err_code: rfc::STATUS_BAD_REQUEST };
    }
    current_url = parsed_upgraded;
    return wire::StageVerdict.Continue;
}

// Looks up a fresh cached ECHConfigList for `domain` in `dns_cache`, updating LRU order.
fn lookup_cached_ech_config(
    dns_cache: dns::Cache&,
    domain:    const u8[:],
    now_sec:   i64,
) -> u8[..512], bool {
    var ech: u8[..512] = [];
    let cached, cache_status = dns_cache.lookup_mut(domain, rfc::DNS_QTYPE_HTTPS, now_sec);
    if cached && cache_status == dns::CacheStatus.Fresh {
        for &rec in cached.https_records {
            if rec.has_ech && rec.ech_config_list.len > 0 {
                let ok_set = ech.try_set(rec.ech_config_list[..]);
                return ech, ok_set;
            }
        }
    }
    return ech, false;
}

// Checks whether `dns_cache` holds a fresh HTTPS SVCB record advertising ECH for `domain`.
fn has_fresh_cached_https_ech_flag(
    dns_cache: dns::Cache&,
    domain:    const u8[:],
    now_sec:   i64,
) -> bool {
    let cached, cache_status = dns_cache.lookup_mut(domain, rfc::DNS_QTYPE_HTTPS, now_sec);
    guard cached && cache_status == dns::CacheStatus.Fresh else { return false; }
    for &rec in cached.https_records {
        if rec.has_ech { return true; }
    }
    return false;
}

fn resolve_tls_backend_route(backend: tls::TlsBackendKind, pure_only_opts: bool) -> bool, http::Error {
    if backend == tls::TlsBackendKind.SystemOnly && pure_only_opts {
        return false,
            http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "SystemOnly TLS backend rejects PureGoose-only options");
    }
    let force_pure = backend == tls::TlsBackendKind.PureGoose ||
        (backend == tls::TlsBackendKind.Auto && pure_only_opts);
    return force_pure, http::Error { .. };
}

inline fn resolve_tls_tenant_hash(session: const client::Session&, tenant_hash: u64) -> u64 {
    if tenant_hash != 0 { return tenant_hash; }
    // Defense(tls-ticket-isolation): Scope TLS 1.3 session tickets per Session instance and
    // policy context when callers do not pass an explicit tenant_hash.
    var h = core::hash_combine_u64(1, session.h3_session_tag);
    h = core::hash_combine_u64(h, core::wyhash64(session.base_url[..], 1));
    h = core::hash_combine_u64(h, core::wyhash64(session.proxy_url[..], 2));
    if session.creds.has_credentials {
        h = core::hash_combine_u64(h, core::wyhash64(session.creds.username[..], 3));
        h = core::hash_combine_u64(h, core::wyhash64(session.creds.password[..], 4));
    }
    return h;
}

fn establish_https_proxy_transport(
    session:     const client::Session&,
    raw_sock:    i64,
    proxy_host:  const u8[:],
    eff_timeout: u32,
    now_sec:     i64,
    port:        u16 = 0,
    tenant_hash: u64 = 0,
) -> net::Transport, http::Error {
    guard !session.has_invalid_tls_config else {
        return net::Transport.Disconnected,
            http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "invalid TLS client configuration");
    }
    let host_is_hsts = session.enable_hsts && session.hsts.is_hsts_host(proxy_host, now_sec);
    let effective_insecure_skip = session.insecure_skip_verify && !host_is_hsts;
    let pure_only_opts = session.virtual_clock_us > 0 || session.tls_expired_leaf_grace_sec > 0;
    let force_pure, route_err = resolve_tls_backend_route(session.tls_backend, pure_only_opts);
    guard http::ok(route_err) else {
        return net::Transport.Disconnected, route_err;
    }
    if !force_pure {
        let ep_slot, _, tls_err = establish_backend_tls_connection(
            session, raw_sock, proxy_host, effective_insecure_skip, eff_timeout, "http/1.1",
            port, tenant_hash,
        );
        guard http::ok(tls_err) && ep_slot >= 0 else {
            return net::Transport.Disconnected, tls_err;
        }
        return net::Transport.TlsBackend { fd: raw_sock, endpoint_slot: ep_slot }, http::Error { .. };
    }

    var tls_cfg = tls::ClientHandshakeConfig { .. };
    defer core::secure_zeroize_32(tls_cfg.client_priv_seed);
    defer release_pure_tls_client_config_handles(tls_cfg, session.trust_store);
    let prep_err = prepare_pure_tls_client_config(
        session, proxy_host, "", effective_insecure_skip, eff_timeout, now_sec, tls_cfg, "http/1.1",
        port, tenant_hash,
    );
    guard http::ok(prep_err) else {
        return net::Transport.Disconnected, prep_err;
    }
    let slot_idx, ok_tls = tls::client_handshake(raw_sock, tls_cfg);
    guard ok_tls else {
        return net::Transport.Disconnected,
            http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "HTTPS proxy TLS 1.3 handshake failed");
    }
    return net::Transport.Tls {
        fd:            raw_sock,
        record_seq_rx: 0,
        record_seq_tx: 0,
        cipher_slot:   slot_idx,
        cipher_gen:    tls::cipher_slot_generation(slot_idx),
    },
        http::Error { .. };
}

fn establish_backend_tls_connection(
    session:                 const client::Session&,
    sock:                    i64,
    host_str:                const u8[:],
    effective_insecure_skip: bool,
    tls_timeout_ms:          u32,
    alpn_override:           const u8[:] = "",
    port:                    u16         = 0,
    tenant_hash:             u64         = 0,
) -> i64, u8[..64], http::Error {
    guard !session.has_invalid_tls_config else {
        return -1, [], http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "invalid TLS client configuration");
    }
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);
    let mimic_pure = session.profile != fingerprint::Profile.Wing &&
        session.profile != fingerprint::Profile.None;
    let apply_pure_shaping = session.tls_backend == tls::TlsBackendKind.PureGoose ||
        (session.tls_backend == tls::TlsBackendKind.Auto && mimic_pure);
    let profile_pq = shaping.tls.supported_groups.contains(rfc::GROUP_X25519_MLKEM768);
    let profile_cert_comp = apply_pure_shaping &&
        shaping.tls.extensions.contains(rfc::TLS_EXT_COMPRESS_CERTIFICATE);
    var bcfg = tls::TlsBackendConfig {
        kind:                    session.tls_backend,
        min_version:             session.tls_min_version,
        is_server:               false,
        port:                    port,
        tenant_hash:             resolve_tls_tenant_hash(session, tenant_hash),
        insecure_skip_verify:    effective_insecure_skip,
        use_system_roots:        session.tls_use_system_roots,
        trust_store:             session.trust_store,
        enable_pq_hybrid:        session.tls_enable_pq_hybrid || profile_pq,
        enable_session_tickets:  session.tls_enable_session_tickets,
        require_ocsp_stapling:   session.tls_require_ocsp_stapling,
        ech_grease:              apply_pure_shaping && shaping.tls.grease_enabled,
        enable_cert_compression: profile_cert_comp,
        enable_early_data:       session.enable_early_data,
        ..
    };
    defer tls::crl_release(bcfg.crl);
    guard bcfg.server_name.try_set(host_str) else {
        return -1, [], http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS server_name exceeds capacity");
    }
    if !session.tls_disable_alpn {
        let alpn_csv = if alpn_override.len > 0 {
            alpn_override
        } else if session.tls_alpn.len > 0 {
            session.tls_alpn[..]
        } else if session.http1_0 {
            "http/1.1"
        } else {
            "h2,http/1.1"
        };
        guard encode_alpn_csv_to_wire(alpn_csv, bcfg.alpn_wire) else {
            return -1, [], http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "invalid TLS ALPN configuration");
        }
    }
    if session.tls_ca_file.len > 0 {
        guard bcfg.ca_file.try_set(session.tls_ca_file[..]) else {
            return -1, [], http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS CA file path exceeds capacity");
        }
    }
    if session.tls_client_cert_file.len > 0 || session.tls_client_key_file.len > 0 {
        guard session.tls_client_cert_file.len > 0 && session.tls_client_key_file.len > 0 &&
            bcfg.cert_pem_file.try_set(session.tls_client_cert_file[..]) &&
            bcfg.key_pem_file.try_set(session.tls_client_key_file[..]) else {
            return -1, [], http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "incomplete client mTLS configuration");
        }
    }
    if session.tls_crl_file.len > 0 {
        let crl_h, ok_crl = load_crl_handle_from_file(session.tls_crl_file[..]);
        guard ok_crl else {
            return -1, [], http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS CRL file load failed");
        }
        bcfg.crl = crl_h;
    }
    if session.tls_keylog_file.len > 0 {
        guard bcfg.keylog_file.try_set(session.tls_keylog_file[..]) else {
            return -1, [], http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS keylog path exceeds capacity");
        }
    }
    let ep_slot, neg_alpn, st = tls::endpoint_client_handshake_fd(sock, bcfg, tls_timeout_ms);
    if st == tls::TlsBackendStatus.Ok && ep_slot >= 0 {
        return ep_slot, neg_alpn, http::Error { .. };
    }
    let msg = match st {
        VerifyError => "TLS certificate verification failed",
        Unavailable => "TLS backend unavailable",
        _ => "TLS handshake failed",
    };
    return -1, neg_alpn, http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", msg);
}

fn prepare_pure_tls_client_config(
    session:                 const client::Session&,
    host_str:                const u8[:],
    ech_list:                const u8[:],
    effective_insecure_skip: bool,
    tls_timeout_ms:          u32,
    now_sec:                 i64,
    tls_cfg:                 tls::ClientHandshakeConfig&,
    alpn_override:           const u8[:] = "",
    port:                    u16         = 0,
    tenant_hash:             u64         = 0,
) -> http::Error {
    guard !session.has_invalid_tls_config else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "invalid TLS client configuration");
    }
    let alpn_csv = if session.tls_disable_alpn {
        ""
    } else if alpn_override.len > 0 {
        alpn_override
    } else if session.tls_alpn.len > 0 {
        session.tls_alpn[..]
    } else if session.http1_0 {
        "http/1.1"
    } else {
        "h2,http/1.1"
    };
    guard tls_cfg.server_name.try_set(host_str) && tls_cfg.alpn.try_set(alpn_csv) else {
        return http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS server_name or ALPN exceeds capacity");
    }
    tls_cfg.port = port;
    tls_cfg.tenant_hash = resolve_tls_tenant_hash(session, tenant_hash);
    tls_cfg.trust_store = session.trust_store;
    if !effective_insecure_skip && tls::trust_store_len(tls_cfg.trust_store) == 0 && session.tls_ca_file.len > 0 {
        let ca_handle, ok_alloc = tls::trust_store_alloc();
        guard ok_alloc else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS trust store pool exhausted");
        }
        let _, ok_ca = tls::trust_store_load_pem_file(ca_handle, session.tls_ca_file[..]);
        guard ok_ca else {
            tls::trust_store_release(ca_handle);
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS CA bundle load failed");
        }
        tls_cfg.trust_store = ca_handle;
    }
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);
    tls_cfg.insecure_skip_verify = effective_insecure_skip;
    tls_cfg.expired_leaf_grace_sec = session.tls_expired_leaf_grace_sec;
    tls_cfg.use_system_roots = session.tls_use_system_roots;
    tls_cfg.virtual_clock_sec = if session.virtual_clock_us > 0 { now_sec } else { 0 };
    tls_cfg.enable_pq_hybrid = session.tls_enable_pq_hybrid ||
        shaping.tls.supported_groups.contains(rfc::GROUP_X25519_MLKEM768);
    tls_cfg.enable_session_tickets = session.tls_enable_session_tickets;
    tls_cfg.require_ocsp_stapling = session.tls_require_ocsp_stapling;
    tls_cfg.ech_grease = ech_list.len == 0 && shaping.tls.grease_enabled;
    tls_cfg.enable_cert_compression = shaping.tls.extensions.contains(rfc::TLS_EXT_COMPRESS_CERTIFICATE);
    tls_cfg.enable_early_data = session.enable_early_data;
    tls_cfg.handshake_timeout_ms = tls_timeout_ms;
    if session.tls_keylog_file.len > 0 {
        guard tls_cfg.keylog_file.try_set(session.tls_keylog_file[..]) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS keylog path exceeds capacity");
        }
    }
    if ech_list.len > 0 {
        guard tls_cfg.ech_config_list.try_set(ech_list) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS ECH config list exceeds capacity");
        }
    }
    if session.tls_client_cert_file.len > 0 || session.tls_client_key_file.len > 0 {
        guard load_client_mtls_pem_files(
            session.tls_client_cert_file[..], session.tls_client_key_file[..], tls_cfg,
        ) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "client mTLS credential load failed");
        }
    }
    if session.tls_crl_file.len > 0 {
        let crl_h, ok_crl = load_crl_handle_from_file(session.tls_crl_file[..]);
        guard ok_crl else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS CRL file load failed");
        }
        tls_cfg.crl = crl_h;
    }
    return http::Error { .. };
}

fn establish_https_transport(
    session:        const client::Session&,
    sock:           i64,
    host_str:       const u8[:],
    ech_list:       const u8[:],
    tls_timeout_ms: u32,
    now_sec:        i64,
    alpn_override:  const u8[:] = "",
    port:           u16         = 0,
    tenant_hash:    u64         = 0,
) -> net::Transport, net::NegotiatedProtocol, http::Error {
    if session.enable_ech && ech_list.len == 0 {
        return net::Transport.Disconnected,
            net::NegotiatedProtocol.Http11,
            http::make_error(
                rfc::STATUS_BAD_GATEWAY, "tls", "ECH required but no ECHConfigList available",
            );
    }
    if session.enable_early_data && session.tls_min_version == tls::TlsMinVersion.Tls12 {
        return net::Transport.Disconnected,
            net::NegotiatedProtocol.Http11,
            http::make_error(
                rfc::STATUS_BAD_GATEWAY, "tls", "TLS 1.3 early data cannot be combined with tls_min_version = Tls12",
            );
    }
    let host_is_hsts = session.enable_hsts && session.hsts.is_hsts_host(host_str, now_sec);
    let effective_insecure_skip = session.insecure_skip_verify && !host_is_hsts;
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);
    let mimic_pure = session.profile != fingerprint::Profile.Wing &&
        session.profile != fingerprint::Profile.None;
    let pure_only_opts = ech_list.len > 0 || session.virtual_clock_us > 0 ||
        session.tls_expired_leaf_grace_sec > 0 || session.enable_ktls_offload ||
        session.enable_early_data || (mimic_pure && (shaping.tls.grease_enabled ||
            shaping.tls.extensions.contains(rfc::TLS_EXT_COMPRESS_CERTIFICATE)));
    let force_pure, route_err = resolve_tls_backend_route(session.tls_backend, pure_only_opts);
    guard http::ok(route_err) else {
        return net::Transport.Disconnected, net::NegotiatedProtocol.Http11, route_err;
    }
    if !force_pure {
        let ep_slot, neg_alpn, tls_err = establish_backend_tls_connection(
            session, sock, host_str, effective_insecure_skip, tls_timeout_ms, alpn_override,
            port, tenant_hash,
        );
        guard http::ok(tls_err) else {
            return net::Transport.Disconnected, net::NegotiatedProtocol.Http11, tls_err;
        }
        let neg_proto = if neg_alpn[..] == "h2" {
            net::NegotiatedProtocol.Http2
        } else {
            net::NegotiatedProtocol.Http11
        };
        return net::Transport.TlsBackend { fd: sock, endpoint_slot: ep_slot }, neg_proto, http::Error { .. };
    }

    var tls_cfg = tls::ClientHandshakeConfig { .. };
    defer core::secure_zeroize_32(tls_cfg.client_priv_seed);
    defer release_pure_tls_client_config_handles(tls_cfg, session.trust_store);
    let prep_err = prepare_pure_tls_client_config(
        session, host_str, ech_list, effective_insecure_skip, tls_timeout_ms, now_sec, tls_cfg,
        alpn_override, port, tenant_hash,
    );
    guard http::ok(prep_err) else {
        return net::Transport.Disconnected, net::NegotiatedProtocol.Http11, prep_err;
    }

    let slot_idx, ok_tls = tls::client_handshake(sock, tls_cfg);
    guard ok_tls else {
        return net::Transport.Disconnected,
            net::NegotiatedProtocol.Http11,
            http::make_error(rfc::STATUS_BAD_GATEWAY, "tls", "TLS 1.3 handshake failed");
    }
    if session.enable_ktls_offload {
        let _, _ = tls::try_enable_ktls(slot_idx, sock);
    }
    let neg_alpn = tls::session_alpn(slot_idx);
    let neg_proto = if neg_alpn[..] == "h2" {
        net::NegotiatedProtocol.Http2
    } else {
        net::NegotiatedProtocol.Http11
    };
    let t = net::Transport.Tls {
        fd:            sock,
        record_seq_rx: 0,
        record_seq_tx: 0,
        cipher_slot:   slot_idx,
        cipher_gen:    tls::cipher_slot_generation(slot_idx),
    };
    return t, neg_proto, http::Error { .. };
}
