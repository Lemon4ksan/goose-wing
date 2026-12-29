// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal STEK selection, plaintext unpacking, and session ticket cache storage (RFC 8446 §4.6.1).
// ============================================================================
// Internal STEK Ring and Ticket Cache (tls/ticket_internal.goose, RFC 8446)
// ----------------------------------------------------------------------------
//   STEK   -> install_pure_process_ticket_keys / rotate / select / wipe
//   server -> seal_pure_server_stateless_ticket / open_pure_server_*
//   client -> lookup_client_ticket_scoped / lookup_client_ticket_for_ch_with_early
//
// Usage:
//   let stek, ok = select_matching_stek(ring, key_name);
//   let h = compute_alpn_scope_hash("h2,http/1.1");
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .internal;
import .types;
import .pki_slot_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

var g_tls13_client_tickets: tls::CachedSessionTicket[16] = [tls::CachedSessionTicket { .. }; 16];

var g_tls13_server_tickets: tls::CachedSessionTicket[16] = [tls::CachedSessionTicket { .. }; 16];

// Process-wide stateless STEK key ring for PureGoose server session ticket resumption (RFC 8446 §4.6.1).
// Layout (88B): 1B psk_len + 48B psk + 2B suite + 8B issued_ms + 4B lifetime
//   + 8B ca_hash + 1B flags + 4B age_add + 4B max_early + 8B alpn_hash
const PURE_STEK_PT_LEN:   i64 = 88;
const PURE_STEK_WIRE_LEN: i64 = 124; // 4B "WSTK" + 4B key_name + 12B iv + 88B ct + 16B tag

const PURE_STEK_ROTATE_SEC: i64 = 7200;

extern fn native_pure_stek_get_or_init(seed36: const u8[:], out36: u8[:]) -> i32 = "wing_pure_stek_get_or_init";

const PURE_STEK_LIFETIME_SEC: u32 = 7200;

extern fn native_pure_stek_rotate(key36: const u8[:]) -> i32 = "wing_pure_stek_rotate";

var g_pure_server_stek_ring:    tls::TicketKeyRing = tls::TicketKeyRing { .. };
var g_pure_server_stek_ready:   bool               = false;
var g_pure_server_stek_cleared: bool               = false;
var g_ticket_lru_seq = 0 as u64;

inline fn bump_ticket_lru(entry: tls::CachedSessionTicket&) {
    g_ticket_lru_seq = goose_core::add_sat_u64(g_ticket_lru_seq, 1);
    entry.lru_seq = g_ticket_lru_seq;
}

inline fn select_lru_ticket_slot(table: const tls::CachedSessionTicket[16]&) -> i64 {
    var best_idx: i64 = 0;
    var best_seq = table[0].lru_seq;
    for i in 16 {
        if i == 0 { continue; }
        if !table[i].in_use { return i; }
        if table[i].lru_seq < best_seq {
            best_seq = table[i].lru_seq;
            best_idx = i;
        }
    }
    return best_idx;
}

inline fn wipe_pure_stek_slot_locked(slot: tls::TicketStek&) {
    core::secure_zeroize_32(slot.aead_key);
    core::secure_zeroize_slice(slot.key_name[..]);
    slot = tls::TicketStek { .. };
}

fn wipe_pure_server_stek_ring_locked() {
    for i in 2 {
        wipe_pure_stek_slot_locked(g_pure_server_stek_ring.keys[i]);
    }
    g_pure_server_stek_ring.current_idx = 0;
    g_pure_server_stek_ready = false;
    g_pure_server_stek_cleared = true;
}

inline fn is_pure_stek_fresh_for_sealing(stek: const tls::TicketStek&, now_sec: i64) -> bool {
    guard stek.active &&
        stek.lifetime_sec > 0 &&
        stek.lifetime_sec <= rfc::MAX_TICKET_LIFETIME_SECS &&
        stek.created_sec >= 0 &&
        now_sec >= stek.created_sec else {
        return false;
    }
    return goose_core::sub_sat_i64(now_sec, stek.created_sec) < stek.lifetime_sec;
}

fn install_pure_stek_slot_locked(slot_idx: i64, key36: const u8[:], now_sec: i64) {
    guard slot_idx >= 0 && slot_idx < g_pure_server_stek_ring.keys.len && key36.len >= 36 else {
        return;
    }
    let stek .= g_pure_server_stek_ring.keys[slot_idx];
    wipe_pure_stek_slot_locked(stek);
    for i in 4 { stek.key_name[i] = key36[i]; }
    for i in 32 { stek.aead_key[i] = key36[4 + i]; }
    stek.created_sec = max(0, now_sec);
    stek.lifetime_sec = PURE_STEK_LIFETIME_SEC;
    stek.active = true;
    g_pure_server_stek_ring.current_idx = (slot_idx & 1) as u8;
    g_pure_server_stek_ready = true;
    g_pure_server_stek_cleared = false;
}

fn install_pure_stek_from_bytes(key36: const u8[:], now_sec: i64 = 0) {
    guard key36.len >= 36 else { return; }
    let stamp = if now_sec > 0 { now_sec } else { max(0, core::now().wall_sec) };
    let next_idx: i64 = if g_pure_server_stek_ready {
        ((g_pure_server_stek_ring.current_idx & 1) as i64) ^ 1
    } else {
        0
    };
    install_pure_stek_slot_locked(next_idx, key36, stamp);
}

fn retire_expired_prev_stek_locked(now_sec: i64) {
    guard g_pure_server_stek_ready else { return; }
    let prev_idx = ((g_pure_server_stek_ring.current_idx & 1) as i64) ^ 1;
    guard prev_idx >= 0 && prev_idx < g_pure_server_stek_ring.keys.len else { return; }
    let prev .= g_pure_server_stek_ring.keys[prev_idx];
    guard prev.active && prev.created_sec > 0 else { return; }
    let grace = goose_core::mul_sat_u64(max(1, prev.lifetime_sec as i64) as u64, 2) as i64;
    if goose_core::sub_sat_i64(now_sec, prev.created_sec) > grace {
        core::secure_zeroize_32(prev.aead_key);
        prev = tls::TicketStek { .. };
    }
}

fn rotate_pure_stek_locked(now_sec: i64) -> bool {
    var seed: u8[36] = [0; 36];
    defer core::secure_zeroize_slice(seed[..]);
    guard core::csprng_fill(seed[..]) else { return false; }
    guard native_pure_stek_rotate(seed[..]) != 0 else { return false; }
    install_pure_stek_from_bytes(seed[..], now_sec);
    return true;
}

fn rotate_pure_server_stek() -> bool {
    native_tls_state_lock(TLS_LOCK_TICKET_CACHE);
    defer native_tls_state_unlock(TLS_LOCK_TICKET_CACHE);
    let now_sec = core::now().wall_sec;
    let ok = rotate_pure_stek_locked(now_sec);
    retire_expired_prev_stek_locked(now_sec);
    return ok;
}

fn install_pure_process_ticket_keys(keys: const u8[:]) -> bool {
    guard keys.len == 48 || keys.len == 80 else { return false; }
    let key_off: i64 = if keys.len == 80 { 48 } else { 16 };
    let key_end = key_off + 32;
    guard keys.len >= 4 && key_off >= 0 && key_end >= key_off && key_end <= keys.len else { return false; }
    var key36: u8[36] = [0; 36];
    defer core::secure_zeroize_slice(key36[..]);
    core::ct_copy_bytes(key36[..4], keys[..4]);
    core::ct_copy_bytes(key36[4..36], keys[key_off..key_end]);
    native_tls_state_lock(TLS_LOCK_TICKET_CACHE);
    defer native_tls_state_unlock(TLS_LOCK_TICKET_CACHE);
    guard native_pure_stek_rotate(key36[..]) != 0 else { return false; }
    install_pure_stek_from_bytes(key36[..]);
    return true;
}

fn ensure_pure_server_stek_locked() -> bool {
    let now_sec = max(0, core::now().wall_sec);
    retire_expired_prev_stek_locked(now_sec);
    if g_pure_server_stek_ready {
        let cur_idx = (g_pure_server_stek_ring.current_idx & 1) as i64;
        if is_pure_stek_fresh_for_sealing(g_pure_server_stek_ring.keys[cur_idx], now_sec) {
            return true;
        }
        return rotate_pure_stek_locked(now_sec);
    }
    var shared: u8[36] = [0; 36];
    defer core::secure_zeroize_slice(shared[..]);
    if !g_pure_server_stek_cleared && native_pure_stek_get_or_init("", shared[..]) != 0 {
        install_pure_stek_slot_locked(0, shared[..], now_sec);
        return true;
    }
    var seed: u8[36] = [0; 36];
    defer core::secure_zeroize_slice(seed[..]);
    guard core::csprng_fill(seed[..]) else { return false; }
    if g_pure_server_stek_cleared {
        install_pure_stek_slot_locked(0, seed[..], now_sec);
        return true;
    }
    guard native_pure_stek_get_or_init(seed[..], shared[..]) != 0 else { return false; }
    install_pure_stek_slot_locked(0, shared[..], now_sec);
    return true;
}

fn sync_pure_server_stek_if_ready_locked() -> bool {
    let now_sec = max(0, core::now().wall_sec);
    if g_pure_server_stek_ready {
        retire_expired_prev_stek_locked(now_sec);
        return true;
    }
    guard !g_pure_server_stek_cleared else { return false; }
    var shared: u8[36] = [0; 36];
    defer core::secure_zeroize_slice(shared[..]);
    guard native_pure_stek_get_or_init("", shared[..]) != 0 else { return false; }
    install_pure_stek_slot_locked(0, shared[..], now_sec);
    return true;
}

fn build_pure_stek_aad(
    key_name:    const u8[4]&,
    iv:          const u8[12]&,
    server_name: const u8[:],
    out_aad:     u8[..280]&,
) -> bool {
    out_aad.clear();
    guard out_aad.try_append("WSTK") &&
        out_aad.try_append(key_name[..]) &&
        out_aad.try_append(iv[..]) else {
        return false;
    }
    var lower_sni: u8[..256] = [];
    if server_name.len > 0 {
        guard server_name.len <= 255 else { return false; }
        server_name.to_lower_ascii(lower_sni);
        guard out_aad.try_append(lower_sni[..]) else { return false; }
    }
    return true;
}

fn acquire_pure_stek_for_seal(
    now_ms:           i64,
    out_stek:         tls::TicketStek&,
    out_eff_lifetime: u32&,
) -> bool {
    native_tls_state_lock(TLS_LOCK_TICKET_CACHE);
    let ok_ring = ensure_pure_server_stek_locked();
    if ok_ring {
        out_stek = g_pure_server_stek_ring.keys[(g_pure_server_stek_ring.current_idx & 1) as i64];
    }
    native_tls_state_unlock(TLS_LOCK_TICKET_CACHE);
    guard ok_ring &&
        out_stek.active &&
        out_stek.lifetime_sec > 0 &&
        out_stek.lifetime_sec <= rfc::MAX_TICKET_LIFETIME_SECS else {
        return false;
    }
    let now_sec = now_ms / 1000;
    let elapsed_sec = max(0, goose_core::sub_sat_i64(now_sec, max(0, out_stek.created_sec)));
    let rem_sec_i64 = goose_core::sub_sat_i64(out_stek.lifetime_sec, elapsed_sec);
    guard rem_sec_i64 > 0 && rem_sec_i64 <= (rfc::MAX_TICKET_LIFETIME_SECS) else {
        return false;
    }
    out_eff_lifetime = (rem_sec_i64 & 0xFFFFFFFF) as u32;
    return true;
}

fn acquire_pure_stek_for_open(
    key_name: const u8[:],
    cur_ms:   i64,
    out_stek: tls::TicketStek&,
) -> bool {
    native_tls_state_lock(TLS_LOCK_TICKET_CACHE);
    let ready = sync_pure_server_stek_if_ready_locked();
    var found = false;
    if ready {
        out_stek, found = select_matching_stek(g_pure_server_stek_ring, key_name);
    }
    native_tls_state_unlock(TLS_LOCK_TICKET_CACHE);
    guard ready &&
        found &&
        out_stek.active &&
        out_stek.lifetime_sec > 0 &&
        out_stek.lifetime_sec <= rfc::MAX_TICKET_LIFETIME_SECS &&
        out_stek.created_sec >= 0 else {
        return false;
    }
    let cur_sec = cur_ms / 1000;
    return cur_sec >= out_stek.created_sec &&
        goose_core::sub_sat_i64(cur_sec, out_stek.created_sec) <= out_stek.lifetime_sec;
}

// Seals a stateless PureGoose server resumption ticket bound to SNI, cipher suite, mTLS state, and CA policy.
fn seal_pure_server_stateless_ticket<B>(
    psk:                  const u8[:],
    cipher_suite:         u16,
    server_name:          const u8[:],
    client_authenticated: bool,
    ca_policy_hash:       u64,
    age_add:              u32,
    out_ticket:           B&,
    out_lifetime:         u32&,
    max_early_data_size:  u32 = 0,
    alpn_hash:            u64 = 0,
) -> bool {
    var committed = false;
    defer if !committed { out_ticket.clear(); out_lifetime = 0; };
    guard rfc::is_supported_tls13_cipher_suite(cipher_suite) &&
        psk.len == rfc::tls13_cipher_suite_hash_len(cipher_suite) &&
        out_ticket.cap >= PURE_STEK_WIRE_LEN else {
        return false;
    }
    var iv: u8[12] = [0; 12];
    guard core::csprng_fill(iv[..]) else { return false; }

    let now_ms = max(1, core::unix_milli(core::now()));
    var stek = tls::TicketStek { .. };
    defer core::secure_zeroize_32(stek.aead_key);
    var eff_lifetime: u32 = 0;
    guard acquire_pure_stek_for_seal(now_ms, stek, eff_lifetime) else { return false; }

    var pt: u8[..88] = [];
    defer core::secure_zeroize_slice(pt[..]);
    guard psk.len <= 48 else { return false; }
    pt.resize(49, 0);
    pt[0] = (psk.len & 0xFF) as u8;
    core::ct_copy_bytes(pt[1..1 + psk.len], psk);
    pt.append_u16_be(cipher_suite);
    pt.append_u64_be((now_ms & 0x7FFFFFFFFFFFFFFF) as u64);
    pt.append_u32_be(eff_lifetime);
    pt.append_u64_be(ca_policy_hash);
    pt.push(if client_authenticated { 1 } else { 0 });
    pt.append_u32_be(age_add);
    pt.append_u32_be(max_early_data_size);
    pt.append_u64_be(alpn_hash);

    var aad: u8[..280] = [];
    guard build_pure_stek_aad(stek.key_name, iv, server_name, aad) else { return false; }
    var ct: u8[88] = [0; 88];
    let tag, _, ok_s = core::aes256_gcm_seal(stek.aead_key, iv, pt[..], aad[..], ct[..]);
    guard ok_s else { return false; }

    out_ticket.clear();
    guard out_ticket.try_append("WSTK") &&
        out_ticket.try_append(stek.key_name[..]) &&
        out_ticket.try_append(iv[..]) &&
        out_ticket.try_append(ct[..]) &&
        out_ticket.try_append(tag[..]) else {
        return false;
    }
    out_lifetime = eff_lifetime;
    committed = true;
    return true;
}

struct PureTicketOpenMeta {
    cipher_suite:         u16  = 0,
    age_add:              u32  = 0,
    issued_ms:            i64  = 0,
    max_early:            u32  = 0,
    alpn_hash:            u64  = 0,
    client_authenticated: bool = false,
}

fn open_pure_server_stateless_ticket_meta(
    ticket_id:           const u8[:],
    require_client_cert: bool,
    cur_ms:              i64,
    server_name:         const u8[:],
    ca_policy_hash:      u64,
    out_psk:             u8[..48]&,
    out_meta:            PureTicketOpenMeta&,
) -> bool {
    out_meta = PureTicketOpenMeta { .. };
    guard ticket_id.len == PURE_STEK_WIRE_LEN &&
        ticket_id[0] == 'W' && ticket_id[1] == 'S' && ticket_id[2] == 'T' && ticket_id[3] == 'K' else {
        return false;
    }
    var stek = tls::TicketStek { .. };
    defer core::secure_zeroize_32(stek.aead_key);
    guard acquire_pure_stek_for_open(ticket_id[4..8], cur_ms, stek) else { return false; }

    var iv:  u8[12] = [0; 12];
    var tag: u8[16] = [0; 16];
    core::ct_copy_bytes(iv[..], ticket_id[8..20]);
    core::ct_copy_bytes(tag[..], ticket_id[108..124]);
    var aad: u8[..280] = [];
    guard build_pure_stek_aad(stek.key_name, iv, server_name, aad) else { return false; }

    var pt: u8[88] = [0; 88];
    defer core::secure_zeroize_slice(pt[..]);
    let dec_n, ok_o = core::aes256_gcm_open_into(stek.aead_key, iv, ticket_id[20..108], aad[..], tag, pt[..]);
    guard ok_o && dec_n == PURE_STEK_PT_LEN else { return false; }

    let psk_len = pt[0] as i64;
    let cs = goose_core::read_be_u16(pt[..], 49);
    let issued_ms = (goose_core::read_be_u64(pt[..], 51) & 0x7FFFFFFFFFFFFFFF) as i64;
    let lifetime = goose_core::read_be_u32(pt[..], 59);
    let stored_ca = goose_core::read_be_u64(pt[..], 63);
    let cli_auth = (pt[71] & 1) != 0;
    let age_add = goose_core::read_be_u32(pt[..], 72);
    let max_early = goose_core::read_be_u32(pt[..], 76);
    let alpn_hash = goose_core::read_be_u64(pt[..], 80);
    guard rfc::is_supported_tls13_cipher_suite(cs) &&
        psk_len == rfc::tls13_cipher_suite_hash_len(cs) &&
        is_stateless_ticket_within_lifetime(issued_ms, cur_ms, lifetime) &&
        stored_ca == ca_policy_hash &&
        (!require_client_cert || cli_auth) else {
        return false;
    }
    let psk_slice = if psk_len == 32 { pt[1..33] } else { pt[1..49] };
    guard out_psk.try_set(psk_slice) else { return false; }
    out_meta = PureTicketOpenMeta {
        cipher_suite:         cs,
        age_add:              age_add,
        issued_ms:            issued_ms,
        max_early:            max_early,
        alpn_hash:            alpn_hash,
        client_authenticated: cli_auth,
    };
    return true;
}

fn open_pure_server_stateless_ticket_with_alpn(
    ticket_id:           const u8[:],
    require_client_cert: bool,
    cur_ms:              i64,
    server_name:         const u8[:],
    ca_policy_hash:      u64,
    out_psk:             u8[..48]&,
    out_cipher_suite:    u16&,
    out_age_add:         u32&,
    out_issued_ms:       i64&,
    out_max_early:       u32&,
    out_alpn_hash:       u64&,
) -> bool {
    var meta = PureTicketOpenMeta { .. };
    guard open_pure_server_stateless_ticket_meta(
        ticket_id, require_client_cert, cur_ms, server_name, ca_policy_hash, out_psk, meta,
    ) else {
        return false;
    }
    out_cipher_suite = meta.cipher_suite;
    out_age_add = meta.age_add;
    out_issued_ms = meta.issued_ms;
    out_max_early = meta.max_early;
    out_alpn_hash = meta.alpn_hash;
    return true;
}

fn open_pure_server_stateless_ticket_full(
    ticket_id:           const u8[:],
    require_client_cert: bool,
    cur_ms:              i64,
    server_name:         const u8[:],
    ca_policy_hash:      u64,
    out_psk:             u8[..48]&,
    out_cipher_suite:    u16&,
    out_age_add:         u32&,
    out_issued_ms:       i64&,
    out_max_early:       u32&,
) -> bool {
    var unused_alpn_hash = 0 as u64;
    return open_pure_server_stateless_ticket_with_alpn(
        ticket_id, require_client_cert, cur_ms, server_name, ca_policy_hash,
        out_psk, out_cipher_suite, out_age_add, out_issued_ms, out_max_early, unused_alpn_hash,
    );
}

fn select_matching_stek(ring: const tls::TicketKeyRing&, key_name: const u8[:]) -> tls::TicketStek, bool {
    var matched = tls::TicketStek { .. };
    var found = false;
    for i in 2 {
        let candidate .= ring.keys[i];
        if candidate.active && core::ct_eq_bytes(candidate.key_name[..], key_name) {
            matched = candidate;
            found = true;
        }
    }
    return matched, found;
}

fn unpack_stateless_ticket_plaintext(
    pt:         const u8[:],
    raw_ticket: const u8[:],
    now_ms:     i64,
    out:        tls::CachedSessionTicket&,
) -> bool {
    guard pt.len == tls::STEK_TICKET_PLAINTEXT_LEN else { return false; }
    let cs = goose_core::read_be_u16(pt, 49);
    let issued_u64 = goose_core::read_be_u64(pt, 51);
    let issued_ms = (issued_u64 & 0x7FFFFFFFFFFFFFFF) as i64;
    let lifetime = goose_core::read_be_u32(pt, 59);
    let psk_len = pt[0] as i64;
    guard rfc::is_supported_tls13_cipher_suite(cs) &&
        psk_len == rfc::tls13_cipher_suite_hash_len(cs) &&
        is_stateless_ticket_within_lifetime(issued_ms, now_ms, lifetime) else {
        return false;
    }
    let psk_slice = if psk_len == 32 { pt[1..33] } else { pt[1..49] };
    guard out.psk.try_set(psk_slice) && out.ticket.try_set(raw_ticket) else { return false; }
    out.in_use = true;
    out.cipher_suite = cs;
    out.issued_at_ms = issued_ms;
    out.lifetime = lifetime;
    return true;
}

inline fn is_cached_ticket_fresh(entry: const tls::CachedSessionTicket&, now_ms: i64) -> bool {
    guard entry.lifetime > 0 && entry.lifetime <= rfc::MAX_TICKET_LIFETIME_SECS else { return false; }
    guard entry.issued_at_ms > 0 && now_ms > 0 else { return false; }
    return is_stateless_ticket_within_lifetime(entry.issued_at_ms, now_ms, entry.lifetime);
}

inline fn compute_alpn_scope_hash(alpn_csv: const u8[:]) -> u64 {
    guard alpn_csv.len > 0 else { return 0; }
    return core::fnv1a_64(alpn_csv);
}

fn sha256_update_client_auth_ext(ctx: core::Sha256Ctx&, cfg: const tls::ClientHandshakeConfig&) {
    var ext_hdr: u8[16] = [0; 16];
    ext_hdr[0] = match cfg.server_cert_type {
        X509 => 0,
        RawPublicKey => 1,
    };
    ext_hdr[1] = match cfg.client_cert_type {
        X509 => 0,
        RawPublicKey => 1,
    };
    ext_hdr[2] = match cfg.verify_mode {
        VerifyTrustAndSan => 0,
        InsecureSkipVerify => 1,
        VerifyRawPublicKeyMatch => 2,
        VerifyRawPublicKeyAny => 3,
    };
    ext_hdr[3] = match cfg.sni_mode {
        SendIfValid => 0,
        Omit => 1,
    };
    goose_core::write_le_u32_at(ext_hdr[..], 4, cfg.client_chain_der.len as u32);
    goose_core::write_le_u32_at(ext_hdr[..], 8, cfg.expected_peer_spki.len as u32);
    goose_core::write_le_u32_at(ext_hdr[..], 12, cfg.ech_config_list.len as u32);
    core::sha256_update(ctx, ext_hdr[..]);

    let crl_i, has_crl = pki_crl_retain_index(cfg.crl);
    defer if has_crl { pki_crl_release(cfg.crl); };
    if has_crl {
        if crl_i >= 0 && crl_i < g_tls_crls.len {
            let cslot .= g_tls_crls[crl_i].value;
            if cslot.der.len > 0 { core::sha256_update(ctx, cslot.der[..]); }
        }
    }
    if cfg.client_cert_der.len > 0 { core::sha256_update(ctx, cfg.client_cert_der[..]); }
    for &chain_cert in cfg.client_chain_der {
        var clen_buf: u8[4] = [0; 4];
        goose_core::write_le_u32_at(clen_buf[..], 0, chain_cert.len as u32);
        core::sha256_update(ctx, clen_buf[..]);
        if chain_cert.len > 0 { core::sha256_update(ctx, chain_cert[..]); }
    }
    if cfg.expected_peer_spki.len > 0 { core::sha256_update(ctx, cfg.expected_peer_spki[..]); }
    if cfg.ech_config_list.len > 0 { core::sha256_update(ctx, cfg.ech_config_list[..]); }
    for &log in cfg.ct_log_store.logs {
        var meta: u8[3] = [if log.valid { 1 } else { 0 }, (log.operator_id >> 8) as u8, (log.operator_id & 0xFF) as u8];
        core::sha256_update(ctx, meta[..]);
        core::sha256_update(ctx, log.log_id[..]);
    }
}

fn compute_client_policy_hash(cfg: const tls::ClientHandshakeConfig&) -> u64 {
    let crl_i, has_crl = pki_crl_retain_index(cfg.crl);
    defer if has_crl { pki_crl_release(cfg.crl); };
    var crl_len: u32 = 0;
    if has_crl {
        if crl_i >= 0 && crl_i < g_tls_crls.len {
            crl_len = g_tls_crls[crl_i].value.der.len as u32;
        }
    }
    let ts_i, has_ts = pki_trust_store_retain_index(cfg.trust_store);
    defer if has_ts { pki_trust_store_release(cfg.trust_store); };
    var ts_len: u32 = 0;
    if has_ts {
        if ts_i >= 0 && ts_i < g_tls_trust_stores.len {
            ts_len = g_tls_trust_stores[ts_i].value.store.anchors.len as u32;
        }
    }

    var ctx = core::Sha256Ctx { .. };
    var hdr: u8[32] = [0; 32];
    hdr[0] = if cfg.insecure_skip_verify { 1 } else { 0 };
    hdr[1] = if cfg.use_system_roots { 1 } else { 0 };
    hdr[2] = if cfg.require_ocsp_stapling { 1 } else { 0 };
    hdr[3] = if cfg.enable_pq_hybrid { 1 } else { 0 };
    goose_core::write_le_u64_at(hdr[..], 4, cfg.expired_leaf_grace_sec as u64);
    goose_core::write_le_u32_at(hdr[..], 12, crl_len);
    goose_core::write_le_u32_at(hdr[..], 16, cfg.client_cert_der.len as u32);
    goose_core::write_le_u32_at(hdr[..], 20, ts_len);
    hdr[24] = match cfg.ct_policy {
        Disabled => 0,
        LogValid => 1,
        RequireQuorum => 2,
    };
    hdr[25] = cfg.ct_min_valid_scts;
    hdr[26] = if cfg.ct_require_operator_diversity { 1 } else { 0 };
    hdr[27] = if cfg.ct_use_default_logs { 1 } else { 0 };
    goose_core::write_le_u32_at(hdr[..], 28, cfg.ct_log_store.logs.len as u32);
    core::sha256_update(ctx, hdr[..]);

    sha256_update_client_auth_ext(ctx, cfg);
    if has_ts && ts_i >= 0 && ts_i < g_tls_trust_stores.len {
        sha256_update_trust_store(ctx, g_tls_trust_stores[ts_i].value.store);
    } else {
        let zero_cnt: u8[8] = [0; 8];
        core::sha256_update(ctx, zero_cnt[..]);
    }
    let dig = core::sha256_final(ctx);
    return goose_core::read_le_u64(dig[..], 0);
}

struct TicketSlotSpec {
    server_name:          const u8[:] = "",
    ticket:               const u8[:] = "",
    psk:                  const u8[:] = "",
    age_add:              u32         = 0,
    lifetime:             u32         = 0,
    cipher_suite:         u16         = 0,
    stamp_ms:             i64         = 0,
    client_authenticated: bool        = false,
    port:                 u16         = 0,
    tenant_hash:          u64         = 0,
    alpn_hash:            u64         = 0,
    policy_hash:          u64         = 0,
    ca_policy_hash:       u64         = 0,
    max_early_data_size:  u32         = 0,
}

inline fn populate_cached_ticket_slot(
    slot: tls::CachedSessionTicket&,
    spec: const TicketSlotSpec&,
) {
    core::secure_zeroize_slice(slot.psk[..]);
    slot.in_use = true;
    slot.client_authenticated = spec.client_authenticated;
    let _ = slot.server_name.try_set(spec.server_name);
    let _ = slot.ticket.try_set(spec.ticket);
    let _ = slot.psk.try_set(spec.psk);
    slot.age_add = spec.age_add;
    slot.lifetime = spec.lifetime;
    slot.cipher_suite = spec.cipher_suite;
    slot.issued_at_ms = spec.stamp_ms;
    slot.port = spec.port;
    slot.tenant_hash = spec.tenant_hash;
    slot.alpn_hash = spec.alpn_hash;
    slot.policy_hash = spec.policy_hash;
    slot.ca_policy_hash = spec.ca_policy_hash;
    slot.max_early_data_size = spec.max_early_data_size;
    bump_ticket_lru(slot);
}

// Stores a server-issued TLS 1.3 resumption ticket in the isolated server table with mTLS and CA policy binding.
fn store_server_session_ticket(
    server_name:          const u8[:],
    ticket:               const u8[:],
    psk:                  const u8[:],
    age_add:              u32,
    lifetime:             u32,
    cipher_suite:         u16  = rfc::TLS_CIPHER_AES_128_GCM_SHA256,
    client_authenticated: bool = false,
    issued_at_ms:         i64  = 0,
    ca_policy_hash:       u64  = 0,
    max_early_data_size:  u32  = 0,
    alpn_hash:            u64  = 0,
) {
    guard server_name.len > 0 && server_name.len <= 255 else { return; }
    guard ticket.len > 0 && ticket.len <= 1536 &&
        lifetime > 0 && lifetime <= rfc::MAX_TICKET_LIFETIME_SECS else {
        return;
    }
    guard rfc::is_supported_tls13_cipher_suite(cipher_suite) &&
        psk.len == rfc::tls13_cipher_suite_hash_len(cipher_suite) else {
        return;
    }
    let stamp_ms = if issued_at_ms > 0 { issued_at_ms } else { core::unix_milli(core::now()) };
    let spec = TicketSlotSpec {
        server_name:          server_name,
        ticket:               ticket,
        psk:                  psk,
        age_add:              age_add,
        lifetime:             lifetime,
        cipher_suite:         cipher_suite,
        stamp_ms:             stamp_ms,
        client_authenticated: client_authenticated,
        alpn_hash:            alpn_hash,
        ca_policy_hash:       ca_policy_hash,
        max_early_data_size:  max_early_data_size,
        ..
    };
    native_tls_state_lock(TLS_LOCK_TICKET_CACHE);
    defer native_tls_state_unlock(TLS_LOCK_TICKET_CACHE);
    for &entry in g_tls13_server_tickets {
        if entry.in_use && core::ct_eq_bytes(entry.ticket[..], ticket) {
            populate_cached_ticket_slot(entry, spec);
            return;
        }
    }
    for &entry in g_tls13_server_tickets {
        if !entry.in_use {
            populate_cached_ticket_slot(entry, spec);
            return;
        }
    }
    let evict_idx = select_lru_ticket_slot(g_tls13_server_tickets);
    guard evict_idx >= 0 && evict_idx < g_tls13_server_tickets.len else { return; }
    populate_cached_ticket_slot(g_tls13_server_tickets[evict_idx], spec);
}

fn lookup_server_ticket_open_meta(
    ticket_id:           const u8[:],
    require_client_cert: bool,
    out_psk:             u8[..48]&,
    out_meta:            PureTicketOpenMeta&,
    now_ms:              i64         = 0,
    server_name:         const u8[:] = "",
    ca_policy_hash:      u64         = 0,
) -> bool {
    var committed = false;
    defer if !committed {
        core::secure_zeroize_slice(out_psk[..]);
        out_psk.clear();
        out_meta = PureTicketOpenMeta { .. };
    };
    guard ticket_id.len > 0 else { return false; }
    let cur_ms = if now_ms > 0 { now_ms } else { core::unix_milli(core::now()) };
    if open_pure_server_stateless_ticket_meta(
        ticket_id, require_client_cert, cur_ms, server_name, ca_policy_hash, out_psk, out_meta,
    ) {
        committed = true;
        return true;
    }
    native_tls_state_lock(TLS_LOCK_TICKET_CACHE);
    defer native_tls_state_unlock(TLS_LOCK_TICKET_CACHE);
    for &entry in g_tls13_server_tickets {
        guard entry.in_use && core::ct_eq_bytes(entry.ticket[..], ticket_id) else { continue; }
        let expected_hlen = rfc::tls13_cipher_suite_hash_len(entry.cipher_suite) as i64;
        guard is_cached_ticket_fresh(entry, cur_ms) &&
            entry.server_name[..].eq_ascii_fold(server_name) &&
            entry.ca_policy_hash == ca_policy_hash &&
            (!require_client_cert || entry.client_authenticated) &&
            entry.psk.len == expected_hlen &&
            out_psk.try_set(entry.psk[..]) else {
            continue;
        }
        out_meta = PureTicketOpenMeta {
            cipher_suite:         entry.cipher_suite,
            age_add:              entry.age_add,
            issued_ms:            entry.issued_at_ms,
            max_early:            entry.max_early_data_size,
            alpn_hash:            entry.alpn_hash,
            client_authenticated: entry.client_authenticated,
        };
        bump_ticket_lru(entry);
        committed = true;
        return true;
    }
    return false;
}

fn lookup_server_ticket_with_alpn_meta(
    ticket_id:           const u8[:],
    require_client_cert: bool,
    out_psk:             u8[..48]&,
    out_cipher_suite:    u16&,
    out_age_add:         u32&,
    out_issued_ms:       i64&,
    out_max_early:       u32&,
    out_alpn_hash:       u64&,
    now_ms:              i64         = 0,
    server_name:         const u8[:] = "",
    ca_policy_hash:      u64         = 0,
) -> bool {
    var meta = PureTicketOpenMeta { .. };
    guard lookup_server_ticket_open_meta(
        ticket_id, require_client_cert, out_psk, meta, now_ms, server_name, ca_policy_hash,
    ) else {
        out_cipher_suite = 0;
        out_age_add = 0;
        out_issued_ms = 0;
        out_max_early = 0;
        out_alpn_hash = 0;
        return false;
    }
    out_cipher_suite = meta.cipher_suite;
    out_age_add = meta.age_add;
    out_issued_ms = meta.issued_ms;
    out_max_early = meta.max_early;
    out_alpn_hash = meta.alpn_hash;
    return true;
}

fn lookup_server_ticket_with_meta(
    ticket_id:           const u8[:],
    require_client_cert: bool,
    out_psk:             u8[..48]&,
    out_cipher_suite:    u16&,
    out_age_add:         u32&,
    out_issued_ms:       i64&,
    out_max_early:       u32&,
    now_ms:              i64         = 0,
    server_name:         const u8[:] = "",
    ca_policy_hash:      u64         = 0,
) -> bool {
    var alpn_hash = 0 as u64;
    return lookup_server_ticket_with_alpn_meta(
        ticket_id, require_client_cert, out_psk, out_cipher_suite,
        out_age_add, out_issued_ms, out_max_early, alpn_hash, now_ms, server_name, ca_policy_hash,
    );
}

// Looks up a server-issued TLS 1.3 session ticket by opaque ticket identity bytes.
// Enforces server-only table isolation, SNI binding, cipher-suite hash-length match, mTLS, and CA policy binding.
fn lookup_server_ticket_by_identity(
    ticket_id:           const u8[:],
    require_client_cert: bool,
    out_psk:             u8[..48]&,
    out_cipher_suite:    u16&,
    now_ms:              i64         = 0,
    server_name:         const u8[:] = "",
    ca_policy_hash:      u64         = 0,
) -> bool {
    var age_add:   u32 = 0;
    var issued_ms: i64 = 0;
    var max_early: u32 = 0;
    return lookup_server_ticket_with_meta(
        ticket_id, require_client_cert, out_psk, out_cipher_suite,
        age_add, issued_ms, max_early, now_ms, server_name, ca_policy_hash,
    );
}

// Computes RFC 8446 Section 4.2.11.1 obfuscated_ticket_age = ((now_ms - issued_at_ms) + age_add) mod 2^32.
inline fn compute_obfuscated_ticket_age(cur_ms: i64, issued_at_ms: i64, age_add: u32) -> u32 {
    let elapsed_ms = goose_core::sub_sat_i64(cur_ms, issued_at_ms);
    let elapsed_u64 = (if elapsed_ms > 0 { elapsed_ms } else { 0 }) as u64;
    let sum = goose_core::add_sat_u64(elapsed_u64 & 0xFFFFFFFF, age_add);
    return (sum & 0xFFFFFFFF) as u32;
}

fn lookup_client_ticket_scoped<B>(
    server_name:      const u8[:],
    out_ticket:       B&,
    out_psk:          u8[..48]&,
    out_age_val:      u32&,
    out_cipher_suite: u16&,
    obfuscate_age:    bool,
    now_ms:           i64 = 0,
    port:             u16 = 0,
    tenant_hash:      u64 = 0,
    alpn_hash:        u64 = 0,
    policy_hash:      u64 = 0,
) -> bool {
    var committed = false;
    defer if !committed {
        out_ticket.clear();
        core::secure_zeroize_slice(out_psk[..]);
        out_psk.clear();
        out_age_val = 0;
        out_cipher_suite = 0;
    };
    guard server_name.len > 0 else { return false; }
    let cur_ms = if now_ms > 0 { now_ms } else { core::unix_milli(core::now()) };
    native_tls_state_lock(TLS_LOCK_TICKET_CACHE);
    defer native_tls_state_unlock(TLS_LOCK_TICKET_CACHE);
    for &entry in g_tls13_client_tickets {
        guard entry.in_use &&
            entry.server_name[..] == server_name &&
            entry.port == port &&
            entry.tenant_hash == tenant_hash &&
            entry.alpn_hash == alpn_hash &&
            entry.policy_hash == policy_hash else {
            continue;
        }
        guard is_cached_ticket_fresh(entry, cur_ms) &&
            out_ticket.try_set(entry.ticket[..]) &&
            out_psk.try_set(entry.psk[..]) else {
            continue;
        }
        out_age_val = if obfuscate_age {
            compute_obfuscated_ticket_age(cur_ms, entry.issued_at_ms, entry.age_add)
        } else {
            entry.age_add
        };
        out_cipher_suite = entry.cipher_suite;
        bump_ticket_lru(entry);
        committed = true;
        return true;
    }
    return false;
}

fn lookup_client_ticket_for_ch_with_early<B>(
    server_name:        const u8[:],
    out_ticket:         B&,
    out_psk:            u8[..48]&,
    out_obfuscated_age: u32&,
    out_cipher_suite:   u16&,
    out_max_early:      u32&,
    now_ms:             i64 = 0,
    port:               u16 = 0,
    tenant_hash:        u64 = 0,
    alpn_hash:          u64 = 0,
    policy_hash:        u64 = 0,
) -> bool {
    out_max_early = 0;
    guard lookup_client_ticket_scoped(
        server_name, out_ticket, out_psk, out_obfuscated_age, out_cipher_suite,
        true, now_ms, port, tenant_hash, alpn_hash, policy_hash,
    ) else { return false; }
    native_tls_state_lock(TLS_LOCK_TICKET_CACHE);
    defer native_tls_state_unlock(TLS_LOCK_TICKET_CACHE);
    for &entry in g_tls13_client_tickets {
        if entry.in_use && entry.ticket[..] == out_ticket[..] {
            out_max_early = entry.max_early_data_size;
            break;
        }
    }
    return true;
}
