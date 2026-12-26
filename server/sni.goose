// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Dynamic Runtime SNI Multi-Certificate Registry & Wildcard Matcher (RFC 6066 Section 3, RFC 6125 Section 6.4.3).
// ============================================================================
// Dynamic Runtime SNI Multi-Cert Registry (server/sni.goose)
// ----------------------------------------------------------------------------
//   SniRegistry (nest arena + wildcard matcher, RFC 6066 / RFC 6125)
//     -> add_server_name / remove_server_name / resolve_sni_credentials
//     -> resolve_sni_mtls_policy / lookup_sni_ocsp_handle
//
// Usage:
//   let _ = server::add_server_name(srv, "*.example.com", cert_pem, key_pem);
//   let creds, ok = server::resolve_sni_credentials(srv, "api.example.com");
// ============================================================================
namespace wing_server;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import http.headers;
import tls.x509;
import tls.ocsp;
import tls.session;
import tls.pem;
import .internal;

namespace core = wing_core;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;

// RFC 6066 Section 3: Server Name Indication - DNS HostName up to 253 ASCII bytes
const MAX_SNI_HOSTNAME_LEN: i64 = 253;

const MAX_SNI_DOMAINS: i64 = 2048;

const MAX_SNI_CERT_PEM_LEN: i64 = 16384;

const MAX_SNI_KEY_PEM_LEN: i64 = 8192;

// Thread-local arena entry referencing PEM certificate and key byte spans in `g_sni_cert_arena` and `g_sni_key_arena`.
struct SniCertSlot {
    pattern:             u8[..255]              = [],
    cert_off:            i64                    = 0,
    cert_len:            i64                    = 0,
    cert_cap:            i64                    = 0,
    key_off:             i64                    = 0,
    key_len:             i64                    = 0,
    key_cap:             i64                    = 0,
    has_mtls_override:   bool                   = false,
    require_client_cert: bool                   = false,
    client_auth_mode:    tls::TlsClientAuthMode = tls::TlsClientAuthMode.None,
    client_trust_store:  tls::TrustStoreHandle  = tls::TrustStoreHandle { .. },
    ocsp_handle:         tls::OcspStapleHandle  = tls::OcspStapleHandle { .. },
    ca_policy_hash:      u64                    = 0,
    in_use:              bool                   = false,
}

struct SniMtlsPolicy {
    has_mtls_override:   bool                   = false,
    require_client_cert: bool                   = false,
    client_auth_mode:    tls::TlsClientAuthMode = tls::TlsClientAuthMode.None,
    client_trust_store:  tls::TrustStoreHandle  = tls::TrustStoreHandle { .. },
    ca_policy_hash:      u64                    = 0,
}

struct SniRegistryMeta {
    slots_off: i64 = 0,
    slots_cap: i64 = 0,
    count:     i32 = 0,
}

struct SniArenaFreeSpan {
    off: i64 = 0,
    cap: i64 = 0,
}

// Separate top-level resizable arrays avoid placing a `root struct` global on the worker thread-copy forbid list.
var g_sni_regs:       core::NestSlot<SniRegistryMeta>[>..] = [];
var g_sni_regs_fs:    core::NestFreeState                  = core::NestFreeState { .. };
var g_sni_slots:      SniCertSlot[>..]                     = [];
var g_sni_cert_arena: u8[>..]                              = [];
var g_sni_key_arena:  u8[>..]                              = [];
var g_sni_cert_free:  SniArenaFreeSpan[>..<]               = [];
var g_sni_key_free:   SniArenaFreeSpan[>..<]               = [];

// Fixed-size SNI registry handle referencing a lazily allocated, generation-tagged slot in `g_sni_regs`.
struct SniRegistry {
    count:       i32 = 0,
    arena_slot:  i64 = -1,
    generation:  u64 = 0,
    max_entries: i32 = 2048,
}

struct SniCredentials {
    cert_pem: const u8[:] = "",
    key_pem:  const u8[:] = "",
}

// Defense(sni-key-zeroize): Zeroizes key arena span before freeing or overwriting SNI entries;
// removing leaves stale private key PEM bytes in g_sni_key_arena.
inline fn sni_zeroize_slot_key(slot: SniCertSlot&) {
    let arena = g_sni_key_arena[..];
    let off = slot.key_off;
    let end = goose_core::add_sat_i64(off, slot.key_len);
    guard slot.key_len > 0 && off >= 0 && off <= end && end <= arena.len else { return; }
    core::secure_zeroize_slice(arena[off..end]);
}

inline fn sni_free_mtls_store(slot: SniCertSlot&) {
    if tls::trust_store_is_valid(slot.client_trust_store) {
        tls::trust_store_release(slot.client_trust_store);
        slot.client_trust_store = tls::TrustStoreHandle { .. };
    }
}

fn sni_store_mtls_policy(
    slot:        SniCertSlot&,
    mtls_policy: const SniMtlsPolicy&,
    eff_hash:    u64,
) {
    let old_h = slot.client_trust_store;
    let eff_mode = tls::effective_client_auth_mode(mtls_policy.client_auth_mode, mtls_policy.require_client_cert);
    slot.has_mtls_override = mtls_policy.has_mtls_override;
    slot.client_auth_mode = eff_mode;
    slot.require_client_cert = eff_mode == tls::TlsClientAuthMode.Required;
    slot.ca_policy_hash = eff_hash;
    if !mtls_policy.has_mtls_override {
        slot.client_trust_store = tls::TrustStoreHandle { .. };
        if tls::trust_store_is_valid(old_h) {
            tls::trust_store_release(old_h);
        }
        return;
    }
    let next_h = mtls_policy.client_trust_store;
    if tls::trust_store_is_valid(next_h) {
        let _ = tls::trust_store_retain(next_h);
    }
    slot.client_trust_store = next_h;
    if tls::trust_store_is_valid(old_h) {
        tls::trust_store_release(old_h);
    }
}

inline fn sni_free_list_swap_remove(free_list: SniArenaFreeSpan[>..<]&, idx: i64) {
    guard idx >= 0 && idx < free_list.len else { return; }
    let last = free_list.len - 1;
    if idx != last {
        free_list[idx] = free_list[last];
    }
    let _ = free_list.pop();
}

fn sni_trim_arena_tail(arena: u8[>..]&, free_list: SniArenaFreeSpan[>..<]&) {
    var trimmed = true;
    while trimmed && arena.len > 0 {
        trimmed = false;
        var i: i64 = 0;
        loop {
            guard i >= 0 && i < free_list.len else { break; }
            let sp = free_list[i];
            if sp.off >= 0 && sp.cap > 0 && sp.off <= arena.len && sp.cap == arena.len - sp.off {
                arena.resize(sp.off);
                sni_free_list_swap_remove(free_list, i);
                trimmed = true;
                break;
            }
            i += 1;
        }
    }
}

fn sni_arena_free_span(
    arena:     u8[>..]&,
    free_list: SniArenaFreeSpan[>..<]&,
    off:       i64&,
    cap:       i64&,
) {
    let f_off = off;
    let f_cap = cap;
    off = 0;
    cap = 0;
    guard f_cap > 0 && f_off >= 0 && goose_core::add_sat_i64(f_off, f_cap) <= arena.len else { return; }
    var merged_off = f_off;
    var merged_cap = f_cap;
    var i: i64 = 0;
    loop {
        guard i >= 0 && i < free_list.len else { break; }
        let sp = free_list[i];
        if sp.off >= 0 && sp.cap > 0 && sp.off <= merged_off && sp.cap == merged_off - sp.off {
            merged_off = sp.off;
            merged_cap = if merged_cap <= goose_core::I64_MAX - sp.cap {
                merged_cap + sp.cap
            } else {
                goose_core::I64_MAX
            };
            sni_free_list_swap_remove(free_list, i);
            continue;
        }
        if sp.off >= merged_off && sp.cap > 0 && merged_cap == sp.off - merged_off {
            merged_cap = if merged_cap <= goose_core::I64_MAX - sp.cap {
                merged_cap + sp.cap
            } else {
                goose_core::I64_MAX
            };
            sni_free_list_swap_remove(free_list, i);
            continue;
        }
        i += 1;
    }
    free_list.push(SniArenaFreeSpan { off: merged_off, cap: merged_cap });
    sni_trim_arena_tail(arena, free_list);
}

fn sni_arena_alloc_span(
    arena:     u8[>..]&,
    free_list: SniArenaFreeSpan[>..<]&,
    bytes:     const u8[:],
) -> i64, i64 {
    let need = bytes.len;
    guard need > 0 else { return 0, 0; }
    var best_idx: i64 = -1;
    var best_cap: i64 = 0;
    for i in free_list.len {
        let sp = free_list[i];
        if sp.cap >= need && (best_idx < 0 || sp.cap < best_cap) {
            best_idx = i;
            best_cap = sp.cap;
        }
    }
    if best_idx >= 0 && best_idx < free_list.len {
        let chosen = free_list[best_idx];
        sni_free_list_swap_remove(free_list, best_idx);
        let start_off = chosen.off;
        let end_off = goose_core::add_sat_i64(start_off, need);
        if start_off >= 0 && end_off >= start_off && end_off <= arena.len {
            core::ct_copy_bytes(arena[start_off..end_off], bytes);
            let rem = chosen.cap - need;
            if rem > 0 {
                free_list.push(SniArenaFreeSpan { off: end_off, cap: rem });
            }
            return start_off, need;
        }
    }
    let off = arena.len;
    arena.append(bytes);
    return off, need;
}

inline fn sni_clear_slot(slot: SniCertSlot&) {
    sni_zeroize_slot_key(slot);
    sni_free_mtls_store(slot);
    tls::tls_ocsp_staple_destroy(slot.ocsp_handle);
    var c_off = slot.cert_off;
    var c_cap = slot.cert_cap;
    var k_off = slot.key_off;
    var k_cap = slot.key_cap;
    sni_arena_free_span(g_sni_cert_arena, g_sni_cert_free, c_off, c_cap);
    sni_arena_free_span(g_sni_key_arena, g_sni_key_free, k_off, k_cap);
    slot = SniCertSlot { .. };
}

fn sni_clear_meta_slots(meta: const SniRegistryMeta&) {
    let start = max(meta.slots_off, 0);
    let end = min(goose_core::add_sat_i64(meta.slots_off, meta.slots_cap), g_sni_slots.len);
    guard start < end else { return; }
    for &slot in g_sni_slots[start..end] {
        sni_clear_slot(slot);
    }
}

inline fn sni_effective_cap(reg: const SniRegistry&) -> i64 {
    return if reg.max_entries > 0 { min(reg.max_entries as i64, MAX_SNI_DOMAINS) } else { MAX_SNI_DOMAINS };
}

inline fn sni_lookup_reg_slot(reg: const SniRegistry&) -> i64 {
    let h = core::NestHandle { slot_idx: reg.arena_slot, generation: reg.generation };
    return core::nest_lookup(g_sni_regs[..], h);
}

inline fn sni_is_live_handle(reg: const SniRegistry&) -> bool {
    return sni_lookup_reg_slot(reg) >= 0;
}

fn sni_find_fitting_free_reg(want_cap: i64) -> i64, i64 {
    let n = g_sni_regs.len;
    var prev:  i64 = -1;
    var cur:   i64 = g_sni_regs_fs.free_head;
    var steps: i64 = 0;
    while cur >= 0 && cur < n && steps < n {
        guard cur < g_sni_regs.len else { break; }
        let nxt = g_sni_regs[cur].next_idx;
        if g_sni_regs[cur].molt.phase == core::MoltPhase.Free &&
            g_sni_regs[cur].value.slots_cap >= want_cap {
            return prev, cur;
        }
        prev = cur;
        cur = nxt;
        steps += 1;
    }
    return -1, -1;
}

fn sni_pop_fitting_free_slot(want_cap: i64) -> core::NestHandle, bool {
    guard g_sni_regs_fs.live_count >= 0 && g_sni_regs_fs.live_count < core::NEST_MAX_SLOTS else {
        return core::NestHandle { .. }, false;
    }
    let prev, cur = sni_find_fitting_free_reg(want_cap);
    guard cur >= 0 && cur < g_sni_regs.len else {
        return core::NestHandle { .. }, false;
    }
    let _, ok = core::molt_arm(g_sni_regs[cur].molt);
    guard ok else { return core::NestHandle { .. }, false; }
    let gen = if g_sni_regs_fs.next_gen == 0 { 1 } else { g_sni_regs_fs.next_gen };
    g_sni_regs[cur].molt.generation = gen;
    g_sni_regs_fs.next_gen = core::molt_next_gen(gen);
    let nxt = g_sni_regs[cur].next_idx;
    g_sni_regs[cur].next_idx = core::NEST_INVALID_IDX;
    g_sni_regs[cur].value.count = 0;
    if prev >= 0 && prev < g_sni_regs.len {
        g_sni_regs[prev].next_idx = nxt;
    } else {
        g_sni_regs_fs.free_head = nxt;
    }
    sni_clear_meta_slots(g_sni_regs[cur].value);
    g_sni_regs_fs.live_count += 1;
    return core::NestHandle { slot_idx: cur, generation: gen }, true;
}

fn sni_push_new_reg_slot(want_cap: i64) -> core::NestHandle, bool {
    guard g_sni_regs_fs.live_count >= 0 && g_sni_regs_fs.live_count < core::NEST_MAX_SLOTS &&
        g_sni_regs.len < core::NEST_MAX_SLOTS &&
        g_sni_regs_fs.hw_mark == g_sni_regs.len else {
        return core::NestHandle { .. }, false;
    }
    let slots_off = g_sni_slots.len;
    for _ in want_cap {
        g_sni_slots.push(SniCertSlot { .. });
    }
    let meta = SniRegistryMeta {
        slots_off: slots_off,
        slots_cap: want_cap,
        count:     0,
    };
    let saved_free = g_sni_regs_fs.free_head;
    g_sni_regs_fs.free_head = core::NEST_INVALID_IDX;
    defer g_sni_regs_fs.free_head = saved_free;
    let h, ok = core::nest_arena_acquire(g_sni_regs, g_sni_regs_fs, 0, meta);
    guard ok else {
        g_sni_slots.resize(slots_off);
        return core::NestHandle { .. }, false;
    }
    return h, true;
}

fn sni_ensure_arena_slot(reg: SniRegistry&) -> bool {
    if reg.arena_slot >= 0 {
        return sni_is_live_handle(reg);
    }
    let want_cap = sni_effective_cap(reg);
    let fit_h, ok_fit = sni_pop_fitting_free_slot(want_cap);
    var h = fit_h;
    if !ok_fit {
        let new_h, ok_new = sni_push_new_reg_slot(want_cap);
        guard ok_new else { return false; }
        h = new_h;
    }
    reg.arena_slot = h.slot_idx;
    reg.generation = h.generation;
    reg.count = 0;
    return true;
}

fn sni_store_slot_pems(
    slot:     SniCertSlot&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) {
    sni_zeroize_slot_key(slot);
    let c_off = slot.cert_off;
    let c_end = goose_core::add_sat_i64(c_off, cert_pem.len);
    if cert_pem.len <= slot.cert_cap && c_off >= 0 && c_off <= c_end && c_end <= g_sni_cert_arena.len {
        core::ct_copy_bytes(g_sni_cert_arena[c_off..c_end], cert_pem);
        slot.cert_len = cert_pem.len;
    } else {
        sni_arena_free_span(g_sni_cert_arena, g_sni_cert_free, slot.cert_off, slot.cert_cap);
        let new_c_off, new_c_cap = sni_arena_alloc_span(g_sni_cert_arena, g_sni_cert_free, cert_pem);
        slot.cert_off = new_c_off;
        slot.cert_len = cert_pem.len;
        slot.cert_cap = new_c_cap;
    }
    let k_off = slot.key_off;
    let k_end = goose_core::add_sat_i64(k_off, key_pem.len);
    if key_pem.len <= slot.key_cap && k_off >= 0 && k_off <= k_end && k_end <= g_sni_key_arena.len {
        core::ct_copy_bytes(g_sni_key_arena[k_off..k_end], key_pem);
        slot.key_len = key_pem.len;
    } else {
        sni_arena_free_span(g_sni_key_arena, g_sni_key_free, slot.key_off, slot.key_cap);
        let new_k_off, new_k_cap = sni_arena_alloc_span(g_sni_key_arena, g_sni_key_free, key_pem);
        slot.key_off = new_k_off;
        slot.key_len = key_pem.len;
        slot.key_cap = new_k_cap;
    }
}

inline fn sni_slot_credentials(slot: const SniCertSlot&) -> SniCredentials {
    let cert_arena = g_sni_cert_arena[..];
    let key_arena = g_sni_key_arena[..];
    let c_off = slot.cert_off;
    let c_end = goose_core::add_sat_i64(c_off, slot.cert_len);
    let k_off = slot.key_off;
    let k_end = goose_core::add_sat_i64(k_off, slot.key_len);
    guard c_off >= 0 && slot.cert_len > 0 && c_off <= c_end && c_end <= cert_arena.len &&
        k_off >= 0 && slot.key_len > 0 && k_off <= k_end && k_end <= key_arena.len else {
        return SniCredentials { .. };
    }
    return SniCredentials {
        cert_pem: cert_arena[c_off..c_end],
        key_pem:  key_arena[k_off..k_end],
    };
}

fn sni_find_exact_slot(meta: const SniRegistryMeta&, norm_name: const u8[:]) -> i64 {
    let start = max(meta.slots_off, 0);
    let end = min(goose_core::add_sat_i64(meta.slots_off, meta.slots_cap), g_sni_slots.len);
    guard start < end else { return -1; }
    for &slot, off in g_sni_slots[start..end] {
        if slot.in_use && tls::x509_strip_trailing_dot(slot.pattern[..]).eq_ascii_fold(norm_name) {
            return start + off;
        }
    }
    return -1;
}

fn sni_find_wildcard_slot(meta: const SniRegistryMeta&, norm_host: const u8[:]) -> i64 {
    let start = max(meta.slots_off, 0);
    let end = min(goose_core::add_sat_i64(meta.slots_off, meta.slots_cap), g_sni_slots.len);
    guard start < end else { return -1; }
    for &slot, off in g_sni_slots[start..end] {
        if slot.in_use {
            let pat = tls::x509_strip_trailing_dot(slot.pattern[..]);
            if pat.len >= 3 && pat[0] == '*' && pat[1] == '.' && tls::match_dns_san(pat, norm_host) {
                return start + off;
            }
        }
    }
    return -1;
}

fn sni_find_free_slot(meta: const SniRegistryMeta&) -> i64 {
    let start = max(meta.slots_off, 0);
    let end = min(goose_core::add_sat_i64(meta.slots_off, meta.slots_cap), g_sni_slots.len);
    guard start < end else { return -1; }
    for &slot, off in g_sni_slots[start..end] {
        if !slot.in_use {
            return start + off;
        }
    }
    return -1;
}

// Matches a hostname against an SNI domain pattern (RFC 6125 Section 6.4.3 & uWebSockets pattern).
// Supports exact domains ("example.com") and wildcard patterns ("*.example.com").
// Case-insensitive.
fn sni_pattern_matches(pattern: const u8[:], hostname: const u8[:]) -> bool {
    let p_norm = tls::x509_strip_trailing_dot(pattern);
    let h_norm = tls::x509_strip_trailing_dot(hostname);
    guard server_internal::is_valid_sni_pattern(p_norm) &&
        server_internal::is_valid_sni_hostname(h_norm) else {
        return false;
    }
    if p_norm.eq_ascii_fold(h_norm) {
        return true;
    }
    if p_norm.len >= 3 && p_norm[0] == '*' && p_norm[1] == '.' {
        return tls::match_dns_san(p_norm, h_norm);
    }
    return false;
}

// Returns the authoritative count of registered SNI entries in `reg`, or 0 for unallocated/stale handles.
fn sni_registry_count(reg: const SniRegistry&) -> i32 {
    let slot_i = sni_lookup_reg_slot(reg);
    guard slot_i >= 0 && slot_i < g_sni_regs.len else { return 0; }
    return g_sni_regs[slot_i].value.count;
}

// Returns true if any active SNI entry in `reg` configures a per-SNI mTLS or custom-CA override.
fn sni_registry_has_mtls_override(reg: const SniRegistry&) -> bool {
    let slot_i = sni_lookup_reg_slot(reg);
    guard slot_i >= 0 && slot_i < g_sni_regs.len else { return false; }
    let meta = &g_sni_regs[slot_i].value;
    let start = max(meta.slots_off, 0);
    let end = min(goose_core::add_sat_i64(meta.slots_off, meta.slots_cap), g_sni_slots.len);
    guard start < end else { return false; }
    for &ent in g_sni_slots[start..end] {
        let has_mtls = ent.has_mtls_override ||
            ent.require_client_cert ||
            ent.client_auth_mode != tls::TlsClientAuthMode.None;
        if ent.in_use && has_mtls {
            return true;
        }
    }
    return false;
}

// Zeroizes every private key span belonging to `reg`, marks its arena slot inactive for reuse,
// and resets `reg` to an unallocated empty state. Ignores stale handles whose generation no longer matches.
fn clear_sni_registry(reg: SniRegistry&) {
    let h = core::NestHandle { slot_idx: reg.arena_slot, generation: reg.generation };
    let slot_i = core::nest_lookup(g_sni_regs[..], h);
    reg.count = 0;
    reg.arena_slot = -1;
    reg.generation = 0;
    guard slot_i >= 0 && slot_i < g_sni_regs.len else { return; }
    let meta = g_sni_regs[slot_i].value;
    guard core::nest_release(g_sni_regs[..], g_sni_regs_fs, h) else { return; }
    if slot_i < g_sni_regs.len {
        g_sni_regs[slot_i].value = SniRegistryMeta {
            slots_off: meta.slots_off,
            slots_cap: meta.slots_cap,
            count:     0,
        };
    }
    sni_clear_meta_slots(meta);
}

inline fn compute_sni_ca_policy_hash(
    require_client_cert: bool,
    trust_store:         tls::TrustStoreHandle,
    client_auth_mode:    tls::TlsClientAuthMode = tls::TlsClientAuthMode.None,
) -> u64 {
    let eff = tls::effective_client_auth_mode(client_auth_mode, require_client_cert);
    let seed: u64 = match eff {
        Required => 0x534E494D544C5301,
        Optional => 0x534E494D544C5302,
        None => 0x534E494D544C5300,
    };
    let h = core::hash_combine_u64(seed, tls::trust_store_len(trust_store) as u64);
    if tls::trust_store_is_valid(trust_store) {
        return core::hash_combine_u64(h, tls::trust_store_policy_hash(trust_store));
    }
    return h;
}

inline fn sni_slot_mtls_policy(slot: const SniCertSlot&) -> SniMtlsPolicy {
    let store = if slot.has_mtls_override {
        slot.client_trust_store
    } else {
        tls::TrustStoreHandle { .. }
    };
    let eff_mode = tls::effective_client_auth_mode(slot.client_auth_mode, slot.require_client_cert);
    return SniMtlsPolicy {
        has_mtls_override:   slot.has_mtls_override,
        require_client_cert: eff_mode == tls::TlsClientAuthMode.Required,
        client_auth_mode:    eff_mode,
        client_trust_store:  store,
        ca_policy_hash:      slot.ca_policy_hash,
    };
}

fn add_sni_registry_entry_with_policy(
    reg:         SniRegistry&,
    pattern:     const u8[:],
    cert_pem:    const u8[:],
    key_pem:     const u8[:],
    mtls_policy: const SniMtlsPolicy&,
) -> bool {
    let p_norm = tls::x509_strip_trailing_dot(pattern);
    guard server_internal::is_valid_sni_pattern(p_norm) else { return false; }
    guard cert_pem.len > 0 && cert_pem.len <= MAX_SNI_CERT_PEM_LEN &&
        key_pem.len > 0 && key_pem.len <= MAX_SNI_KEY_PEM_LEN else {
        return false;
    }
    guard sni_ensure_arena_slot(reg) else { return false; }
    let eff_hash = if mtls_policy.has_mtls_override && mtls_policy.ca_policy_hash == 0 {
        compute_sni_ca_policy_hash(
            mtls_policy.require_client_cert, mtls_policy.client_trust_store, mtls_policy.client_auth_mode,
        )
    } else {
        mtls_policy.ca_policy_hash
    };
    let reg_slot = reg.arena_slot;
    guard reg_slot >= 0 && reg_slot < g_sni_regs.len else { return false; }
    let meta .= g_sni_regs[reg_slot].value;
    let existing_idx = sni_find_exact_slot(meta, p_norm);
    let slots = g_sni_slots[..];
    if existing_idx >= 0 && existing_idx < slots.len {
        let ex_slot .= slots[existing_idx];
        let prev_creds = sni_slot_credentials(ex_slot);
        if prev_creds.cert_pem != cert_pem {
            tls::tls_ocsp_staple_destroy(ex_slot.ocsp_handle);
        }
        sni_store_slot_pems(ex_slot, cert_pem, key_pem);
        sni_store_mtls_policy(ex_slot, mtls_policy, eff_hash);
        reg.count = meta.count;
        return true;
    }
    let cap_limit = min(meta.slots_cap, sni_effective_cap(reg));
    guard meta.count < cap_limit else { return false; }
    let free_idx = sni_find_free_slot(meta);
    guard free_idx >= 0 && free_idx < slots.len else { return false; }
    let slot .= slots[free_idx];
    guard slot.pattern.try_set(p_norm) else { return false; }
    sni_store_slot_pems(slot, cert_pem, key_pem);
    sni_store_mtls_policy(slot, mtls_policy, eff_hash);
    slot.in_use = true;
    meta.count = goose_core::add_sat_i64(meta.count, 1) as i32;
    reg.count = meta.count;
    return true;
}

// Registers or updates an SNI domain pattern with PEM certificate chain (<= 16 KiB) and key (<= 8 KiB)
// directly on a `SniRegistry` handle.
fn add_sni_registry_entry(
    reg:      SniRegistry&,
    pattern:  const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    let default_policy = SniMtlsPolicy { .. };
    return add_sni_registry_entry_with_policy(reg, pattern, cert_pem, key_pem, default_policy);
}

// Registers or updates an SNI domain pattern with an explicit per-SNI mTLS client verification policy.
fn add_sni_registry_entry_mtls(
    reg:                 SniRegistry&,
    pattern:             const u8[:],
    cert_pem:            const u8[:],
    key_pem:             const u8[:],
    require_client_cert: bool,
    client_trust_store:  tls::TrustStoreHandle,
    ca_policy_hash:      u64 = 0,
) -> bool {
    let mode = if require_client_cert { tls::TlsClientAuthMode.Required } else { tls::TlsClientAuthMode.None };
    let policy = SniMtlsPolicy {
        has_mtls_override:   true,
        require_client_cert: require_client_cert,
        client_auth_mode:    mode,
        client_trust_store:  client_trust_store,
        ca_policy_hash:      ca_policy_hash,
    };
    return add_sni_registry_entry_with_policy(reg, pattern, cert_pem, key_pem, policy);
}

// Registers or updates an SNI domain pattern with a tri-state `TlsClientAuthMode` mTLS override.
fn add_sni_registry_entry_mtls_mode(
    reg:                SniRegistry&,
    pattern:            const u8[:],
    cert_pem:           const u8[:],
    key_pem:            const u8[:],
    client_auth_mode:   tls::TlsClientAuthMode,
    client_trust_store: tls::TrustStoreHandle,
    ca_policy_hash:     u64 = 0,
) -> bool {
    let policy = SniMtlsPolicy {
        has_mtls_override:   true,
        require_client_cert: client_auth_mode == tls::TlsClientAuthMode.Required,
        client_auth_mode:    client_auth_mode,
        client_trust_store:  client_trust_store,
        ca_policy_hash:      ca_policy_hash,
    };
    return add_sni_registry_entry_with_policy(reg, pattern, cert_pem, key_pem, policy);
}

// Sets or clears a stapled DER OCSPResponse for an existing SNI entry (updates live handle in-place).
fn set_sni_registry_ocsp_response(
    reg:      SniRegistry&,
    pattern:  const u8[:],
    ocsp_der: const u8[:],
) -> bool {
    let p_norm = tls::x509_strip_trailing_dot(pattern);
    let reg_slot = sni_lookup_reg_slot(reg);
    guard p_norm.len > 0 && reg_slot >= 0 && reg_slot < g_sni_regs.len else { return false; }
    let idx = sni_find_exact_slot(g_sni_regs[reg_slot].value, p_norm);
    guard idx >= 0 && idx < g_sni_slots.len else { return false; }
    let slot .= g_sni_slots[idx];
    if tls::tls_ocsp_staple_is_valid(slot.ocsp_handle) {
        return tls::tls_ocsp_staple_update(slot.ocsp_handle, ocsp_der);
    }
    if ocsp_der.len == 0 { return true; }
    let h, ok = tls::tls_ocsp_staple_create(ocsp_der);
    guard ok else { return false; }
    slot.ocsp_handle = h;
    return true;
}

// Looks up the `OcspStapleHandle` registered for `sni_hostname` (exact match first, then wildcard).
fn lookup_sni_ocsp_handle(
    reg:          const SniRegistry&,
    sni_hostname: const u8[:],
) -> tls::OcspStapleHandle, bool {
    let idx = sni_resolve_slot_index(reg, sni_hostname);
    guard idx >= 0 && idx < g_sni_slots.len else { return tls::OcspStapleHandle { .. }, false; }
    let h = g_sni_slots[idx].ocsp_handle;
    guard tls::tls_ocsp_staple_len(h) > 0 else { return tls::OcspStapleHandle { .. }, false; }
    return h, true;
}

// Removes a registered SNI domain pattern from `reg` and zeroizes its key span in `g_sni_key_arena`.
fn remove_sni_registry_entry(reg: SniRegistry&, pattern: const u8[:]) -> bool {
    let p_norm = tls::x509_strip_trailing_dot(pattern);
    let reg_slot = sni_lookup_reg_slot(reg);
    guard p_norm.len > 0 && reg_slot >= 0 && reg_slot < g_sni_regs.len else { return false; }
    let meta .= g_sni_regs[reg_slot].value;
    guard meta.count > 0 else { return false; }
    let idx = sni_find_exact_slot(meta, p_norm);
    let slots = g_sni_slots[..];
    guard idx >= 0 && idx < slots.len else { return false; }
    sni_clear_slot(slots[idx]);
    meta.count = goose_core::sub_sat_i64(meta.count, 1) as i32;
    reg.count = meta.count;
    return true;
}

inline fn sni_resolve_slot_index(reg: const SniRegistry&, sni_hostname: const u8[:]) -> i64 {
    let h_norm = tls::x509_strip_trailing_dot(sni_hostname);
    let reg_slot = sni_lookup_reg_slot(reg);
    guard reg_slot >= 0 && reg_slot < g_sni_regs.len &&
        server_internal::is_valid_sni_hostname(h_norm) else { return -1; }
    let meta = &g_sni_regs[reg_slot].value;
    guard meta.count > 0 else { return -1; }
    let exact_idx = sni_find_exact_slot(meta, h_norm);
    if exact_idx >= 0 { return exact_idx; }
    return sni_find_wildcard_slot(meta, h_norm);
}

// Resolves TLS credentials from `reg` using exact match first, then wildcard (RFC 6125 Section 6.4.3).
fn resolve_sni_registry(
    reg:          const SniRegistry&,
    sni_hostname: const u8[:],
) -> SniCredentials, bool {
    let idx = sni_resolve_slot_index(reg, sni_hostname);
    guard idx >= 0 && idx < g_sni_slots.len else { return SniCredentials { .. }, false; }
    return sni_slot_credentials(g_sni_slots[idx]), true;
}

// Registers or updates an SNI domain pattern with certificate and private key credentials.
// Supports exact domains and wildcard patterns (uWebSockets app.addServerName).
fn add_server_name<S>(
    server:   S&,
    pattern:  const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    return add_sni_registry_entry(server.sni_registry, pattern, cert_pem, key_pem);
}

// Removes a previously registered SNI domain pattern (uWebSockets app.removeServerName).
fn remove_server_name<S>(server: S&, pattern: const u8[:]) -> bool {
    return remove_sni_registry_entry(server.sni_registry, pattern);
}

// Resolves per-SNI mTLS policy override (exact match first, then wildcard).
fn resolve_sni_mtls_policy<S>(
    server:       const S&,
    sni_hostname: const u8[:],
) -> SniMtlsPolicy, bool {
    let idx = sni_resolve_slot_index(server.sni_registry, sni_hostname);
    guard idx >= 0 && idx < g_sni_slots.len else { return SniMtlsPolicy { .. }, false; }
    return sni_slot_mtls_policy(g_sni_slots[idx]), true;
}

// Resolves TLS credentials for an SNI hostname using exact match first, then wildcard (RFC 6125 Section 6.4.3).
// Returns (SniCredentials, ok).
fn resolve_sni_credentials<S>(
    server:       const S&,
    sni_hostname: const u8[:],
) -> SniCredentials, bool {
    return resolve_sni_registry(server.sni_registry, sni_hostname);
}

// Resolves TLS credentials for an SNI hostname with fallback handler for missing server names
// (uWebSockets app.missingServerName pattern).
fn resolve_sni_credentials_with_fallback<S, Fallback: fn(const u8[:]) -> SniCredentials>(
    server:       const S&,
    sni_hostname: const u8[:],
) -> SniCredentials, bool {
    let creds, ok = resolve_sni_credentials(server, sni_hostname);
    if ok { return creds, true; }
    let fb_creds = Fallback(sni_hostname);
    if fb_creds.cert_pem.len > 0 {
        return fb_creds, true;
    }
    return SniCredentials { .. }, false;
}

// Decodes PEM certificate and private key from resolved SNI credentials into a TLS server config.
fn sni_credentials_to_tls_config(
    creds:   const SniCredentials&,
    out_cfg: tls::ServerHandshakeConfig&,
) -> bool {
    return tls::load_server_credentials_pem(creds.cert_pem, creds.key_pem, out_cfg);
}
