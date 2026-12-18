// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Generational, refcounted data-stack pools for X.509 TrustAnchorStore and CRL DER blobs.
// Keeps handshake configs compact (<20 KiB) without copying 444 KiB trust stores or 64 KiB CRLs.
namespace wing_tls_internal;

import std;
import core;
import .internal;
import .types;

namespace core = wing_core;
namespace tls = wing_tls;

const MAX_TRUST_STORE_SLOTS: i64 = 1024;
const MAX_CRL_SLOTS:         i64 = 1024;
const MAX_CRL_SLOT_BYTES:    i64 = 65536;
const MAX_OCSP_STAPLE_SLOTS: i64 = 1024;
const MAX_OCSP_STAPLE_BYTES: i64 = 4096;
const MAX_PKI_REF_COUNT:     u32 = 0xFFFFFFFF;

struct TrustStoreSlot {
    store:             tls::TrustAnchorStore = tls::TrustAnchorStore { .. },
    in_use:            bool                  = false,
    ref_count:         u32                   = 0,
    generation:        u32                   = 0,
    policy_hash:       u64                   = 0,
    policy_hash_dirty: bool                  = true,
}

struct CrlSlot {
    der:        u8[..65536] = [],
    in_use:     bool        = false,
    ref_count:  u32         = 0,
    generation: u32         = 0,
}

struct OcspStapleSlot {
    der:        u8[..4096] = [],
    in_use:     bool       = false,
    ref_count:  u32        = 0,
    generation: u32        = 0,
}

var g_tls_trust_stores: TrustStoreSlot[>..] = [];
var g_tls_crls:         CrlSlot[>..]        = [];
var g_tls_ocsp_staples: OcspStapleSlot[>..] = [];

fn sha256_update_trust_store(ctx: core::Sha256Ctx&, store: const tls::TrustAnchorStore&) {
    var hdr: u8[8] = [0; 8];
    core::write_le_u64_at(hdr[..], 0, store.anchors.len as u64);
    core::sha256_update(ctx, hdr[..]);
    for &a in store.anchors {
        let valid_b: u8[1] = [if a.is_valid { 1 } else { 0 }];
        core::sha256_update(ctx, valid_b[..]);
        core::sha256_update(ctx, a.subject_dn_sha256[..]);
        core::sha256_update(ctx, a.spki_sha256[..]);
        core::sha256_update(ctx, a.cert_der_sha256[..]);
    }
}

fn compute_trust_store_policy_hash(store: const tls::TrustAnchorStore&) -> u64 {
    guard store.anchors.len > 0 else { return 0; }
    var ctx = core::Sha256Ctx { .. };
    sha256_update_trust_store(ctx, store);
    let dig = core::sha256_final(ctx);
    return core::read_le_u64(dig[..], 0);
}

inline fn pki_next_generation(cur: u32) -> u32 {
    if cur >= 0xFFFFFFFE { return 1; }
    return cur + 1;
}

// Validates a TrustStoreHandle against the live pool while caller holds `TLS_LOCK_PKI_SLOTS`.
fn trust_store_slot_index_locked(h: tls::TrustStoreHandle) -> i64, bool {
    let idx = h.slot_idx as i64;
    guard h.generation != 0 && idx >= 0 && idx < g_tls_trust_stores.len else { return -1, false; }
    let slot .= g_tls_trust_stores[idx];
    guard slot.in_use && slot.ref_count > 0 && slot.generation == h.generation else { return -1, false; }
    return idx, true;
}

// Allocates or reuses a TrustStoreSlot while caller holds `TLS_LOCK_PKI_SLOTS`.
fn trust_store_alloc_slot_locked() -> i64, u32, bool {
    for &slot, i in g_tls_trust_stores {
        if !slot.in_use && slot.ref_count == 0 {
            let gen = pki_next_generation(slot.generation);
            slot.store.anchors.clear();
            slot.in_use = true;
            slot.ref_count = 1;
            slot.generation = gen;
            slot.policy_hash = 0;
            slot.policy_hash_dirty = true;
            return i, gen, true;
        }
    }
    guard g_tls_trust_stores.len < MAX_TRUST_STORE_SLOTS else { return -1, 0, false; }
    let idx = g_tls_trust_stores.len;
    g_tls_trust_stores.push(TrustStoreSlot {
        in_use:            true,
        ref_count:         1,
        generation:        1,
        policy_hash:       0,
        policy_hash_dirty: true,
        ..
    });
    return idx, 1, true;
}

// Decrements refcount and frees the TrustStoreSlot when it reaches zero (`TLS_LOCK_PKI_SLOTS` held).
fn trust_store_release_slot_locked(h: tls::TrustStoreHandle) {
    let idx, ok = trust_store_slot_index_locked(h);
    guard ok && idx >= 0 && idx < g_tls_trust_stores.len else { return; }
    let slot .= g_tls_trust_stores[idx];
    slot.ref_count -= 1;
    if slot.ref_count == 0 {
        slot.store.anchors.clear();
        slot.policy_hash = 0;
        slot.policy_hash_dirty = true;
        slot.in_use = false;
        slot.generation = pki_next_generation(slot.generation);
    }
}

// Returns the cached trust-store policy hash, recomputing once when dirty (`TLS_LOCK_PKI_SLOTS` held).
fn trust_store_policy_hash_locked(idx: i64) -> u64 {
    guard idx >= 0 && idx < g_tls_trust_stores.len else { return 0; }
    let slot .= g_tls_trust_stores[idx];
    if slot.policy_hash_dirty {
        slot.policy_hash = compute_trust_store_policy_hash(slot.store);
        slot.policy_hash_dirty = false;
    }
    return slot.policy_hash;
}

// Validates a CrlHandle against the live pool while caller holds `TLS_LOCK_PKI_SLOTS`.
fn crl_slot_index_locked(h: tls::CrlHandle) -> i64, bool {
    let idx = h.slot_idx as i64;
    guard h.generation != 0 && idx >= 0 && idx < g_tls_crls.len else { return -1, false; }
    let slot .= g_tls_crls[idx];
    guard slot.in_use && slot.ref_count > 0 && slot.generation == h.generation else { return -1, false; }
    return idx, true;
}

// Allocates or reuses a CrlSlot populated with `der` while caller holds `TLS_LOCK_PKI_SLOTS`.
fn crl_alloc_slot_locked(der: const u8[:]) -> i64, u32, bool {
    guard der.len > 0 && der.len <= MAX_CRL_SLOT_BYTES else { return -1, 0, false; }
    for &slot, i in g_tls_crls {
        if !slot.in_use && slot.ref_count == 0 {
            guard slot.der.try_set(der) else { return -1, 0, false; }
            let gen = pki_next_generation(slot.generation);
            slot.in_use = true;
            slot.ref_count = 1;
            slot.generation = gen;
            return i, gen, true;
        }
    }
    guard g_tls_crls.len < MAX_CRL_SLOTS else { return -1, 0, false; }
    let idx = g_tls_crls.len;
    g_tls_crls.push(CrlSlot {
        in_use:     true,
        ref_count:  1,
        generation: 1,
        ..
    });
    guard idx >= 0 && idx < g_tls_crls.len else { return -1, 0, false; }
    let slot .= g_tls_crls[idx];
    guard slot.der.try_set(der) else {
        slot.in_use = false;
        slot.ref_count = 0;
        return -1, 0, false;
    }
    return idx, 1, true;
}

// Decrements refcount and clears the CrlSlot when it reaches zero (`TLS_LOCK_PKI_SLOTS` held).
fn crl_release_slot_locked(h: tls::CrlHandle) {
    let idx, ok = crl_slot_index_locked(h);
    guard ok && idx >= 0 && idx < g_tls_crls.len else { return; }
    let slot .= g_tls_crls[idx];
    slot.ref_count -= 1;
    if slot.ref_count == 0 {
        slot.der.clear();
        slot.in_use = false;
        slot.generation = pki_next_generation(slot.generation);
    }
}

// Retains a live TrustStoreHandle and returns its backing pool index for lock-free reads.
// Caller MUST pair a `true` result with `pki_trust_store_release(h)`.
fn pki_trust_store_retain_index(h: tls::TrustStoreHandle) -> i64, bool {
    native_tls_state_lock(TLS_LOCK_PKI_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_PKI_SLOTS);
    let idx, ok = trust_store_slot_index_locked(h);
    guard ok && idx >= 0 && idx < g_tls_trust_stores.len else { return -1, false; }
    let slot .= g_tls_trust_stores[idx];
    guard slot.ref_count < MAX_PKI_REF_COUNT else { return -1, false; }
    slot.ref_count += 1;
    return idx, true;
}

fn pki_trust_store_release(h: tls::TrustStoreHandle) {
    native_tls_state_lock(TLS_LOCK_PKI_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_PKI_SLOTS);
    trust_store_release_slot_locked(h);
}

// Retains a live CrlHandle and returns its backing pool index for lock-free reads.
// Caller MUST pair a `true` result with `pki_crl_release(h)`.
fn pki_crl_retain_index(h: tls::CrlHandle) -> i64, bool {
    native_tls_state_lock(TLS_LOCK_PKI_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_PKI_SLOTS);
    let idx, ok = crl_slot_index_locked(h);
    guard ok && idx >= 0 && idx < g_tls_crls.len else { return -1, false; }
    let slot .= g_tls_crls[idx];
    guard slot.ref_count < MAX_PKI_REF_COUNT else { return -1, false; }
    slot.ref_count += 1;
    return idx, true;
}

fn pki_crl_release(h: tls::CrlHandle) {
    native_tls_state_lock(TLS_LOCK_PKI_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_PKI_SLOTS);
    crl_release_slot_locked(h);
}

// Validates an OcspStapleHandle against `g_tls_ocsp_staples` while caller holds `TLS_LOCK_PKI_SLOTS`.
fn ocsp_staple_slot_index_locked(h: tls::OcspStapleHandle) -> i64, bool {
    let idx = h.slot_idx as i64;
    guard h.generation != 0 && idx >= 0 && idx < g_tls_ocsp_staples.len else { return -1, false; }
    let slot .= g_tls_ocsp_staples[idx];
    guard slot.in_use && slot.ref_count > 0 && slot.generation == h.generation else { return -1, false; }
    return idx, true;
}

// Allocates or reuses a pooled OCSP staple slot while caller holds `TLS_LOCK_PKI_SLOTS`.
fn ocsp_staple_alloc_slot_locked(der: const u8[:]) -> i64, u32, bool {
    guard der.len <= MAX_OCSP_STAPLE_BYTES else { return -1, 0, false; }
    for &slot, i in g_tls_ocsp_staples {
        if !slot.in_use && slot.ref_count == 0 {
            guard slot.der.try_set(der) else { return -1, 0, false; }
            let gen = pki_next_generation(slot.generation);
            slot.in_use = true;
            slot.ref_count = 1;
            slot.generation = gen;
            return i, gen, true;
        }
    }
    guard g_tls_ocsp_staples.len < MAX_OCSP_STAPLE_SLOTS else { return -1, 0, false; }
    let idx = g_tls_ocsp_staples.len;
    g_tls_ocsp_staples.push(OcspStapleSlot {
        in_use:     true,
        ref_count:  1,
        generation: 1,
        ..
    });
    guard idx >= 0 && idx < g_tls_ocsp_staples.len else { return -1, 0, false; }
    let slot .= g_tls_ocsp_staples[idx];
    guard slot.der.try_set(der) else {
        slot.in_use = false;
        slot.ref_count = 0;
        return -1, 0, false;
    }
    return idx, 1, true;
}

// Decrements refcount and clears the pooled OCSP staple slot when it reaches zero (`TLS_LOCK_PKI_SLOTS` held).
fn ocsp_staple_release_slot_locked(h: tls::OcspStapleHandle) {
    let idx, ok = ocsp_staple_slot_index_locked(h);
    guard ok && idx >= 0 && idx < g_tls_ocsp_staples.len else { return; }
    let slot .= g_tls_ocsp_staples[idx];
    slot.ref_count -= 1;
    if slot.ref_count == 0 {
        slot.der.clear();
        slot.in_use = false;
        slot.generation = pki_next_generation(slot.generation);
    }
}
