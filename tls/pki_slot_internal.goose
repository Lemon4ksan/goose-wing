// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Generational, refcounted data-stack pools for X.509 TrustAnchorStore and CRL DER blobs.
// Keeps handshake configs compact (<20 KiB) without copying 444 KiB trust stores or 64 KiB CRLs.
// ============================================================================
// Pooled PKI Handle Arenas (tls/pki_slot_internal.goose)
// ----------------------------------------------------------------------------
//   TrustAnchorStore -> trust_store_*_slot_locked / policy_hash_locked
//   CRL DER blobs    -> crl_*_slot_locked / pki_crl_retain_index / release
//   OCSP staples     -> ocsp_staple_*_slot_locked (generational refcounts)
//
// Usage:
//   let idx, ok = pki_trust_store_retain_index(h);
//   if ok { pki_trust_store_release(h); }
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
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
    ref_count:         u32                   = 0,
    policy_hash:       u64                   = 0,
    policy_hash_dirty: bool                  = true,
}

struct CrlSlot {
    der:       u8[..65536] = [],
    ref_count: u32         = 0,
}

struct OcspStapleSlot {
    der:       u8[..4096] = [],
    ref_count: u32        = 0,
}

var g_tls_trust_stores:    core::NestSlot<TrustStoreSlot>[>..] = [];
var g_tls_trust_stores_fs: core::NestFreeState                 = core::NestFreeState { .. };
var g_tls_crls:            core::NestSlot<CrlSlot>[>..]        = [];
var g_tls_crls_fs:         core::NestFreeState                 = core::NestFreeState { .. };
var g_tls_ocsp_staples:    core::NestSlot<OcspStapleSlot>[>..] = [];
var g_tls_ocsp_staples_fs: core::NestFreeState                 = core::NestFreeState { .. };

fn sha256_update_trust_store(ctx: core::Sha256Ctx&, store: const tls::TrustAnchorStore&) {
    var hdr: u8[8] = [0; 8];
    goose_core::write_le_u64_at(hdr[..], 0, store.anchors.len as u64);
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
    return goose_core::read_le_u64(dig[..], 0);
}

// Validates a TrustStoreHandle against the live pool while caller holds `TLS_LOCK_PKI_SLOTS`.
fn trust_store_slot_index_locked(h: tls::TrustStoreHandle) -> i64, bool {
    let idx = core::nest_lookup(
        g_tls_trust_stores[..],
        core::NestHandle { slot_idx: h.slot_idx, generation: h.generation },
    );
    guard idx >= 0 && idx < g_tls_trust_stores.len &&
        g_tls_trust_stores[idx].value.ref_count > 0 else {
        return -1, false;
    }
    return idx, true;
}

// Allocates or reuses a TrustStoreSlot while caller holds `TLS_LOCK_PKI_SLOTS`.
fn trust_store_alloc_slot_locked() -> i64, u32, bool {
    if g_tls_trust_stores_fs.next_gen == 0 || g_tls_trust_stores_fs.next_gen >= 0xFFFFFFFF {
        g_tls_trust_stores_fs.next_gen = 1;
    }
    let h, ok = core::nest_arena_acquire(
        g_tls_trust_stores,
        g_tls_trust_stores_fs,
        MAX_TRUST_STORE_SLOTS as! i32,
        TrustStoreSlot { ref_count: 1, policy_hash: 0, policy_hash_dirty: true, .. },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_tls_trust_stores.len else { return -1, 0, false; }
    return idx, h.generation as! u32, true;
}

// Decrements refcount and frees the TrustStoreSlot when it reaches zero (`TLS_LOCK_PKI_SLOTS` held).
fn trust_store_release_slot_locked(h: tls::TrustStoreHandle) {
    let idx, ok = trust_store_slot_index_locked(h);
    guard ok && idx >= 0 && idx < g_tls_trust_stores.len else { return; }
    let slot .= g_tls_trust_stores[idx].value;
    slot.ref_count -= 1;
    if slot.ref_count == 0 {
        let nh = core::NestHandle { slot_idx: idx, generation: h.generation };
        let _ = core::nest_release_with(g_tls_trust_stores[..], g_tls_trust_stores_fs, nh) { s =>
            s.store.anchors.clear();
            s.policy_hash = 0;
            s.policy_hash_dirty = true;
            s.ref_count = 0;
        };
        if g_tls_trust_stores_fs.live_count == 0 {
            let _ = core::nest_arena_trim(g_tls_trust_stores, g_tls_trust_stores_fs);
        }
    }
}

// Returns the cached trust-store policy hash, recomputing once when dirty (`TLS_LOCK_PKI_SLOTS` held).
fn trust_store_policy_hash_locked(idx: i64) -> u64 {
    guard idx >= 0 && idx < g_tls_trust_stores.len else { return 0; }
    let slot .= g_tls_trust_stores[idx].value;
    if slot.policy_hash_dirty {
        slot.policy_hash = compute_trust_store_policy_hash(slot.store);
        slot.policy_hash_dirty = false;
    }
    return slot.policy_hash;
}

// Validates a CrlHandle against the live pool while caller holds `TLS_LOCK_PKI_SLOTS`.
fn crl_slot_index_locked(h: tls::CrlHandle) -> i64, bool {
    let idx = core::nest_lookup(
        g_tls_crls[..],
        core::NestHandle { slot_idx: h.slot_idx, generation: h.generation },
    );
    guard idx >= 0 && idx < g_tls_crls.len && g_tls_crls[idx].value.ref_count > 0 else {
        return -1, false;
    }
    return idx, true;
}

// Allocates or reuses a CrlSlot populated with `der` while caller holds `TLS_LOCK_PKI_SLOTS`.
fn crl_alloc_slot_locked(der: const u8[:]) -> i64, u32, bool {
    guard der.len > 0 && der.len <= MAX_CRL_SLOT_BYTES else { return -1, 0, false; }
    if g_tls_crls_fs.next_gen == 0 || g_tls_crls_fs.next_gen >= 0xFFFFFFFF {
        g_tls_crls_fs.next_gen = 1;
    }
    let h, ok = core::nest_arena_acquire(
        g_tls_crls, g_tls_crls_fs, MAX_CRL_SLOTS as! i32, CrlSlot { ref_count: 1, .. },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_tls_crls.len else { return -1, 0, false; }
    guard g_tls_crls[idx].value.der.try_set(der) else {
        let _ = core::nest_release_with(g_tls_crls[..], g_tls_crls_fs, h) { s =>
            s.der.clear();
            s.ref_count = 0;
        };
        if g_tls_crls_fs.live_count == 0 {
            let _ = core::nest_arena_trim(g_tls_crls, g_tls_crls_fs);
        }
        return -1, 0, false;
    }
    return idx, h.generation as! u32, true;
}

// Decrements refcount and clears the CrlSlot when it reaches zero (`TLS_LOCK_PKI_SLOTS` held).
fn crl_release_slot_locked(h: tls::CrlHandle) {
    let idx, ok = crl_slot_index_locked(h);
    guard ok && idx >= 0 && idx < g_tls_crls.len else { return; }
    let slot .= g_tls_crls[idx].value;
    slot.ref_count -= 1;
    if slot.ref_count == 0 {
        let nh = core::NestHandle { slot_idx: idx, generation: h.generation };
        let _ = core::nest_release_with(g_tls_crls[..], g_tls_crls_fs, nh) { s =>
            s.der.clear();
            s.ref_count = 0;
        };
        if g_tls_crls_fs.live_count == 0 {
            let _ = core::nest_arena_trim(g_tls_crls, g_tls_crls_fs);
        }
    }
}

// Retains a live TrustStoreHandle and returns its backing pool index for lock-free reads.
// Caller MUST pair a `true` result with `pki_trust_store_release(h)`.
fn pki_trust_store_retain_index(h: tls::TrustStoreHandle) -> i64, bool {
    native_tls_state_lock(TLS_LOCK_PKI_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_PKI_SLOTS);
    let idx, ok = trust_store_slot_index_locked(h);
    guard ok && idx >= 0 && idx < g_tls_trust_stores.len else { return -1, false; }
    let slot .= g_tls_trust_stores[idx].value;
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
    let slot .= g_tls_crls[idx].value;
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
    let idx = core::nest_lookup(
        g_tls_ocsp_staples[..],
        core::NestHandle { slot_idx: h.slot_idx, generation: h.generation },
    );
    guard idx >= 0 && idx < g_tls_ocsp_staples.len &&
        g_tls_ocsp_staples[idx].value.ref_count > 0 else {
        return -1, false;
    }
    return idx, true;
}

// Allocates or reuses a pooled OCSP staple slot while caller holds `TLS_LOCK_PKI_SLOTS`.
fn ocsp_staple_alloc_slot_locked(der: const u8[:]) -> i64, u32, bool {
    guard der.len <= MAX_OCSP_STAPLE_BYTES else { return -1, 0, false; }
    if g_tls_ocsp_staples_fs.next_gen == 0 || g_tls_ocsp_staples_fs.next_gen >= 0xFFFFFFFF {
        g_tls_ocsp_staples_fs.next_gen = 1;
    }
    let h, ok = core::nest_arena_acquire(
        g_tls_ocsp_staples,
        g_tls_ocsp_staples_fs,
        MAX_OCSP_STAPLE_SLOTS as! i32,
        OcspStapleSlot { ref_count: 1, .. },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_tls_ocsp_staples.len else { return -1, 0, false; }
    guard g_tls_ocsp_staples[idx].value.der.try_set(der) else {
        let _ = core::nest_release_with(g_tls_ocsp_staples[..], g_tls_ocsp_staples_fs, h) { s =>
            s.der.clear();
            s.ref_count = 0;
        };
        if g_tls_ocsp_staples_fs.live_count == 0 {
            let _ = core::nest_arena_trim(g_tls_ocsp_staples, g_tls_ocsp_staples_fs);
        }
        return -1, 0, false;
    }
    return idx, h.generation as! u32, true;
}

// Decrements refcount and clears the pooled OCSP staple slot when it reaches zero (`TLS_LOCK_PKI_SLOTS` held).
fn ocsp_staple_release_slot_locked(h: tls::OcspStapleHandle) {
    let idx, ok = ocsp_staple_slot_index_locked(h);
    guard ok && idx >= 0 && idx < g_tls_ocsp_staples.len else { return; }
    let slot .= g_tls_ocsp_staples[idx].value;
    slot.ref_count -= 1;
    if slot.ref_count == 0 {
        let nh = core::NestHandle { slot_idx: idx, generation: h.generation };
        let _ = core::nest_release_with(g_tls_ocsp_staples[..], g_tls_ocsp_staples_fs, nh) { s =>
            s.der.clear();
            s.ref_count = 0;
        };
        if g_tls_ocsp_staples_fs.live_count == 0 {
            let _ = core::nest_arena_trim(g_tls_ocsp_staples, g_tls_ocsp_staples_fs);
        }
    }
}
