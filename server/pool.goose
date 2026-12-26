// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Server state, connection timers, and pooled buffers for request processing.
// ============================================================================
// Pooled Request State, Slabs & Timers (server/pool.goose)
// ----------------------------------------------------------------------------
//   HeaderMapPool | ExtensionsPool | SpillSlabPool (linked body slabs)
//   ReactorConnectionPool | ConnectionTimer | InlineHandlerFuture
//
// Usage:
//   let idx = server_internal::acquire_spill_slab(pool);
//   server_internal::release_spill_slab_chain(pool, idx);
// ============================================================================
namespace wing_server_internal;

import std;
import .router;

namespace auth = wing_auth;
namespace core = wing_core;
namespace http = wing_http;

// ---- extractor bitmasks ----------------------------------------------------

let ENTRY_NONE:     u32 = 0;
let ENTRY_CONN:     u32 = 1 << 0;
let ENTRY_PARAMS:   u32 = 1 << 1;
let ENTRY_COOKIES:  u32 = 1 << 2;
let ENTRY_SECURITY: u32 = 1 << 3;
let ENTRY_ALL:      u32 = 0x0F;

// ---- header map pool -------------------------------------------------------

struct PooledHeaderMap {
    headers: http::HeaderMap = http::HeaderMap { .. },
    in_use:  bool            = false,
}

// Thread-local tag distinguishing pool owners across copied worker structs.
var g_pool_thread_tag = 0 as u64;

fn current_pool_thread_tag() -> u64 {
    if g_pool_thread_tag != 0 {
        return g_pool_thread_tag;
    }
    let rnd, ok = core::csprng_u64();
    let tag = if ok && rnd != 0 { rnd } else { core::sim_entropy_u64() | 1 };
    g_pool_thread_tag = tag;
    return tag;
}

struct HeaderMapPool {
    owner_tag:   u64     = 0,
    in_use_mask: u16     = 0,
    pool_slots:  i32[16] = [-1; 16],
}

var g_pooled_header_maps: PooledHeaderMap[>..] = [];

// Resets a 16-slot pool handle if copied across threads so indices never alias.
inline fn sync_slot16_pool_owner(owner_tag: u64&, in_use_mask: u16&, slots: i32[16]&) {
    let cur_tag = current_pool_thread_tag();
    if owner_tag != cur_tag {
        owner_tag = cur_tag;
        in_use_mask = 0;
        slots = [-1; 16];
    }
}

fn acquire_header_map(pool: HeaderMapPool&) -> i32 {
    sync_slot16_pool_owner(pool.owner_tag, pool.in_use_mask, pool.pool_slots);
    for idx in 16 {
        let bit = (1 as u16) << (idx as u16);
        guard (pool.in_use_mask & bit) == 0 else { continue; }
        var g_idx = pool.pool_slots[idx] as i64;
        if g_idx < 0 || g_idx >= g_pooled_header_maps.len {
            g_idx = g_pooled_header_maps.len;
            g_pooled_header_maps.push(PooledHeaderMap { in_use: true, .. });
            pool.pool_slots[idx] = g_idx as i32;
        }
        guard g_idx >= 0 && g_idx < g_pooled_header_maps.len else { return -1; }
        let slot .= g_pooled_header_maps[g_idx];
        slot.in_use = true;
        if slot.headers.entries.len > 0 || slot.headers.raw_buf.len > 0 || !slot.headers.valid {
            slot.headers.clear();
        }
        pool.in_use_mask |= bit;
        return idx as i32;
    }
    return -1;
}

inline fn is_header_map_in_use(pool: const HeaderMapPool&, idx: i32) -> bool {
    guard pool.owner_tag != 0 && pool.owner_tag == current_pool_thread_tag() else { return false; }
    let i: i64 = idx;
    guard i >= 0 && i < 16 else { return false; }
    return (pool.in_use_mask & ((1 as u16) << (i as u16))) != 0;
}

fn release_header_map(pool: HeaderMapPool&, idx: i32) {
    guard pool.owner_tag != 0 && pool.owner_tag == current_pool_thread_tag() else { return; }
    let i: i64 = idx;
    guard i >= 0 && i < 16 else { return; }
    let bit = (1 as u16) << (i as u16);
    pool.in_use_mask &= ~bit;
    let g_idx = pool.pool_slots[i] as i64;
    guard g_idx >= 0 && g_idx < g_pooled_header_maps.len else { return; }
    let slot .= g_pooled_header_maps[g_idx];
    slot.in_use = false;
    if slot.headers.entries.len > 0 || slot.headers.raw_buf.len > 0 || !slot.headers.valid {
        slot.headers.clear();
    }
}

// ---- extensions pool -------------------------------------------------------

struct RequestExtensions {
    peer_ip:           u8[..48]              = [],
    matched_route:     u8[..64]              = [],
    conn_id:           u64                   = 0,
    request_seq:       u64                   = 0,
    params:            http::ZeroAllocParams = http::ZeroAllocParams { .. },
    session_data:      u8[..512]             = [],
    canon_url:         u8[..2048]            = [],
    cors_origin:       u8[..128]             = [],
    auth_subject:      u8[..64]              = [],
    auth_scopes:       u64                   = 0,
    jwt_claims:        auth::JwtClaims       = auth::JwtClaims { .. },
    start_time_ns:     u64                   = 0,
    effective_pso:     u64                   = 0,
    populated_entries: u32                   = 0,
    in_use:            bool                  = false,
}

struct ExtensionsPool {
    slots: RequestExtensions[..16] = [RequestExtensions { .. }; 16],
}

inline fn is_jwt_claims_dirty(slot: const RequestExtensions&) -> bool {
    return (slot.populated_entries & ENTRY_SECURITY) != 0
        || slot.jwt_claims.raw_payload.len > 0
        || slot.jwt_claims.sub.len > 0
        || slot.jwt_claims.iss.len > 0
        || slot.jwt_claims.exp != -1
        || slot.jwt_claims.custom_claims.len > 0;
}

fn clear_extension_slot_fields(slot: RequestExtensions&) {
    slot.peer_ip.clear();
    slot.matched_route.clear();
    slot.conn_id = 0;
    slot.request_seq = 0;
    slot.params.clear();
    if (slot.populated_entries & ENTRY_COOKIES) != 0 || slot.session_data.len > 0 {
        core::secure_zeroize_slice(slot.session_data[..]);
        slot.session_data.clear();
    }
    slot.canon_url.clear();
    slot.cors_origin.clear();
    slot.auth_subject.clear();
    slot.auth_scopes = 0;
    if is_jwt_claims_dirty(slot) {
        slot.jwt_claims = auth::JwtClaims { .. };
    }
    slot.start_time_ns = 0;
    slot.effective_pso = 0;
    slot.populated_entries = 0;
}

fn acquire_extensions(pool: ExtensionsPool&) -> i32 {
    for &slot, idx in pool.slots {
        if !slot.in_use {
            slot.in_use = true;
            clear_extension_slot_fields(slot);
            return idx as i32;
        }
    }
    return -1;
}

// Sanitizes and returns extension slot to pool, preventing state leak across requests
fn release_extensions(pool: ExtensionsPool&, idx: i32) {
    let i: i64 = idx;
    guard i >= 0 && i < pool.slots.len else { return; }
    pool.slots[i].in_use = false;
    clear_extension_slot_fields(pool.slots[i]);
}

// Acquires a `RequestExtensions` slot from `pool`, binds `conn_id` and `now_ns` under `ENTRY_CONN`,
// invokes `F(pool.slots[slot_idx])`, and guarantees `release_extensions(pool, slot_idx)` via `defer`.
inline fn with_connection_slot<F>(
    pool:    ExtensionsPool&,
    conn_id: u64,
    now_ns:  u64,
) -> bool {
    let slot_idx: i64 = acquire_extensions(pool);
    guard slot_idx >= 0 && slot_idx < pool.slots.len else { return false; }
    defer release_extensions(pool, slot_idx as i32);
    var slot .= pool.slots[slot_idx];
    slot.conn_id = conn_id;
    slot.start_time_ns = now_ns;
    slot.populated_entries |= ENTRY_CONN;
    F(slot);
    return true;
}

// ---- spill slab pool -------------------------------------------------------

const SPILL_SLAB_SIZE: u64 = 65536;
const MAX_SPILL_SLABS: u64 = 16;

struct SpillSlab {
    data:          u8[..65536] = [],
    in_use:        bool        = false,
    next_slab_idx: i32         = -1,
}

struct SpillSlabPool {
    owner_tag:   u64     = 0,
    in_use_mask: u16     = 0,
    slab_slots:  i32[16] = [-1; 16],
}

var g_spill_slabs: SpillSlab[>..] = [];

inline fn spill_slab_global_idx(pool: const SpillSlabPool&, idx: i32) -> i64 {
    guard pool.owner_tag != 0 && pool.owner_tag == current_pool_thread_tag() else { return -1; }
    let i: i64 = idx;
    guard i >= 0 && i < 16 else { return -1; }
    let g_idx = pool.slab_slots[i] as i64;
    guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return -1; }
    return g_idx;
}

inline fn count_active_spill_slabs(pool: const SpillSlabPool&) -> i64 {
    guard pool.owner_tag != 0 && pool.owner_tag == current_pool_thread_tag() else { return 0; }
    var count: i64 = 0;
    for idx in 16 {
        if (pool.in_use_mask & ((1 as u16) << (idx as u16))) != 0 {
            count += 1;
        }
    }
    return count;
}

inline fn spill_slab_data(pool: const SpillSlabPool&, idx: i32) -> const u8[:] {
    let g_idx = spill_slab_global_idx(pool, idx);
    guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return ""; }
    let slab .= g_spill_slabs[g_idx];
    return slab.data[..];
}

inline fn spill_slab_next(pool: const SpillSlabPool&, idx: i32) -> i32 {
    let g_idx = spill_slab_global_idx(pool, idx);
    guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return -1; }
    return g_spill_slabs[g_idx].next_slab_idx;
}

inline fn spill_slab_set_next(pool: SpillSlabPool&, idx: i32, next_idx: i32) {
    let g_idx = spill_slab_global_idx(pool, idx);
    guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return; }
    g_spill_slabs[g_idx].next_slab_idx = next_idx;
}

inline fn spill_slab_clear_data(pool: SpillSlabPool&, idx: i32) {
    let g_idx = spill_slab_global_idx(pool, idx);
    guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return; }
    g_spill_slabs[g_idx].data.clear();
}

inline fn spill_slab_try_set_data(pool: SpillSlabPool&, idx: i32, data: const u8[:]) -> bool {
    let g_idx = spill_slab_global_idx(pool, idx);
    guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return false; }
    return g_spill_slabs[g_idx].data.try_set(data);
}

// Appends up to the slab's remaining capacity from `src` and returns `(bytes_taken, ok)`.
//
// Example:
//   src = "hello" -> returns (5, true) when slab has >= 5 bytes free, or (0, true) when full
fn spill_slab_append_avail(pool: SpillSlabPool&, idx: i32, src: const u8[:]) -> i64, bool {
    let g_idx = spill_slab_global_idx(pool, idx);
    guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return 0, false; }
    let slab .= g_spill_slabs[g_idx];
    let avail = if slab.data.len < slab.data.cap { slab.data.cap - slab.data.len } else { 0 };
    if avail <= 0 {
        return 0, true;
    }
    let take = min(avail, src.len);
    guard take > 0 && take <= src.len && slab.data.try_append(src[..take]) else { return 0, false; }
    return take, true;
}

inline fn spill_slab_compact_data(pool: SpillSlabPool&, idx: i32, consumed: i64) {
    let g_idx = spill_slab_global_idx(pool, idx);
    guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return; }
    g_spill_slabs[g_idx].data.compact_wire_buffer(consumed);
}

// Leases an available 64 KiB slab lazily from the worker pool.
// Returns non-negative slab index on success, or -1 if the pool is saturated.
fn acquire_spill_slab(pool: SpillSlabPool&) -> i32 {
    sync_slot16_pool_owner(pool.owner_tag, pool.in_use_mask, pool.slab_slots);
    for idx in 16 {
        let bit = (1 as u16) << (idx as u16);
        guard (pool.in_use_mask & bit) == 0 else { continue; }
        var g_idx = pool.slab_slots[idx] as i64;
        if g_idx < 0 || g_idx >= g_spill_slabs.len {
            g_idx = g_spill_slabs.len;
            g_spill_slabs.push(SpillSlab { in_use: true, next_slab_idx: -1, .. });
            pool.slab_slots[idx] = g_idx as i32;
        }
        guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return -1; }
        let slab .= g_spill_slabs[g_idx];
        slab.in_use = true;
        slab.next_slab_idx = -1;
        slab.data.clear();
        pool.in_use_mask |= bit;
        return idx as i32;
    }
    return -1;
}

// Releases a leased slab back to the pool and resets its in_use status.
fn release_spill_slab(pool: SpillSlabPool&, idx: i32) {
    guard pool.owner_tag != 0 && pool.owner_tag == current_pool_thread_tag() else { return; }
    let i: i64 = idx;
    guard i >= 0 && i < 16 else { return; }
    pool.in_use_mask &= ~((1 as u16) << (i as u16));
    let g_idx = pool.slab_slots[i] as i64;
    guard g_idx >= 0 && g_idx < g_spill_slabs.len else { return; }
    g_spill_slabs[g_idx].in_use = false;
    g_spill_slabs[g_idx].next_slab_idx = -1;
    g_spill_slabs[g_idx].data.clear();
}

// Releases an entire linked chain of leased spill slabs back to the pool.
fn release_spill_slab_chain(pool: SpillSlabPool&, head_idx: i32) {
    var cur = head_idx;
    for _ in 16 {
        guard cur >= 0 && cur < 16 else { break; }
        let nxt = spill_slab_next(pool, cur);
        release_spill_slab(pool, cur);
        cur = nxt;
    }
}

// ---- head buffer release ---------------------------------------------------

struct SyncHeadRelease {
    head_buffer_released: bool = false,
    bytes_consumed:       i64  = 0,
}

fn new_sync_head_release() -> SyncHeadRelease {
    return SyncHeadRelease { head_buffer_released: false, bytes_consumed: 0 };
}

fn mark_head_released(shr: SyncHeadRelease&, consumed: i64) {
    shr.head_buffer_released = true;
    shr.bytes_consumed = consumed;
}

// ---- inline handler future -------------------------------------------------

struct InlineHandlerFuture {
    vtable_tag:   u16    = 0,
    state_len:    u8     = 0,
    completed:    bool   = false,
    inline_state: u8[48] = [0; 48],
}

fn new_inline_handler_future(tag: u16 = 1) -> InlineHandlerFuture {
    return InlineHandlerFuture { vtable_tag: tag, .. };
}

inline fn complete_inline_future(fut: InlineHandlerFuture&) {
    fut.completed = true;
}

// ---- connection timer ------------------------------------------------------

struct ConnectionTimer {
    active_req_seq:    u64  = 0,
    last_observed_seq: u64  = 0,
    in_flight_handler: bool = false,
    half_deadline_ns:  u64  = 15000000000, // 15 seconds (for 30s deadline)
    last_tick_mono_ns: u64  = 0,
    missed_ticks:      u8   = 0,
}

struct ReactorConnectionSlot {
    fd:              i64             = -1,
    connected_at_ns: i64             = 0,
    timer:           ConnectionTimer = ConnectionTimer { .. },
    next_free:       i32             = -1,
    in_use:          bool            = false,
}

struct ReactorConnectionPool {
    free_head: i32                        = -1,
    slots:     ReactorConnectionSlot[>..] = [],
}

// Resets all materialized slots in `pool` in place without allocating upfront capacity.
fn reset_connection_pool_inplace(pool: ReactorConnectionPool&) {
    pool.free_head = -1;
    for &slot, idx in pool.slots {
        slot = ReactorConnectionSlot { next_free: pool.free_head, .. };
        pool.free_head = idx as i32;
    }
}

// Allocates a connection slot from `pool` for `fd` at `now_ns`, growing lazily on demand.
fn alloc_connection_slot(pool: ReactorConnectionPool&, fd: i64, now_ns: i64) -> i32 {
    guard fd >= 0 else { return -1; }
    if pool.free_head >= 0 {
        let idx: i64 = pool.free_head;
        if idx >= 0 && idx < pool.slots.len {
            let slot .= pool.slots[idx];
            pool.free_head = slot.next_free;
            slot = ReactorConnectionSlot { fd: fd, connected_at_ns: now_ns, in_use: true, .. };
            return idx as i32;
        }
    }
    guard pool.slots.len < 1048576 else { return -1; }
    let idx = pool.slots.len;
    pool.slots.push(ReactorConnectionSlot { fd: fd, connected_at_ns: now_ns, in_use: true, .. });
    return idx as i32;
}

// Releases a leased connection slot back to `pool` and clears its descriptor state.
fn free_connection_slot(pool: ReactorConnectionPool&, slot_idx: i32) {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < pool.slots.len else { return; }
    let slot .= pool.slots[idx];
    guard slot.in_use else { return; }
    slot = ReactorConnectionSlot { next_free: pool.free_head, .. };
    pool.free_head = slot_idx;
}

// Acquires a connection slot from `pool`, invokes `F(pool.slots[slot_idx])`,
// and guarantees `free_connection_slot(pool, slot_idx)` via `defer` on all exit paths.
inline fn with_connection_slot<F>(
    pool:   ReactorConnectionPool&,
    fd:     i64,
    now_ns: i64,
) -> bool {
    let slot_idx = alloc_connection_slot(pool, fd, now_ns);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < pool.slots.len else { return false; }
    defer free_connection_slot(pool, slot_idx);
    F(pool.slots[idx]);
    return true;
}

fn new_connection_timer(deadline_ns: u64, now_ns: u64) -> ConnectionTimer {
    let half_ns = if deadline_ns == 0 { 15000000000 } else { deadline_ns >> 1 };
    return ConnectionTimer { half_deadline_ns: half_ns, last_tick_mono_ns: now_ns, .. };
}

fn notify_request_start(timer: ConnectionTimer&) {
    timer.active_req_seq += 1;
    timer.in_flight_handler = true;
    timer.missed_ticks = 0;
}

fn notify_request_end(timer: ConnectionTimer&) {
    timer.in_flight_handler = false;
}

inline fn is_connection_tick_due(timer: const ConnectionTimer&, now_ns: u64) -> bool {
    return (max(now_ns, timer.last_tick_mono_ns) - timer.last_tick_mono_ns) >= timer.half_deadline_ns;
}

inline fn advance_connection_tick(timer: ConnectionTimer&) -> bool {
    if timer.active_req_seq != timer.last_observed_seq {
        timer.last_observed_seq = timer.active_req_seq;
        timer.missed_ticks = 0;
        return true;
    }
    if timer.missed_ticks < 255 {
        timer.missed_ticks += 1;
    }
    return timer.missed_ticks < 2;
}

// Checks connection liveliness every half-deadline.
// Returns false if connection should be closed as Slowloris/timed out.
fn check_connection_tick(timer: ConnectionTimer&, now_ns: u64) -> bool {
    guard is_connection_tick_due(timer, now_ns) else {
        return true;
    }
    timer.last_tick_mono_ns = now_ns;
    guard !timer.in_flight_handler else {
        return true;
    }
    return advance_connection_tick(timer);
}
