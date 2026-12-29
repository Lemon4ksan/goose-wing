// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// OS completion and readiness accelerator runtime for share-nothing reactors.
// Encapsulates Linux io_uring, Windows RIO, macOS kqueue, and epoll/WSAPoll
// registration, lazy slab buffer ownership, and transmit/receive submission behind
// `ReactorAccelRuntime` so server engines stay independent of driver rings.
// ============================================================================
// Reactor Accelerator Runtime (net/accel.goose)
// ----------------------------------------------------------------------------
//   ReactorAccelMode (Auto -> IoUring | Rio | Kqueue | PollFallback)
//     -> listen_accelerated_tcp / reactor_init_accel / reactor_close_accel
//     -> slab TX pools + SQE staging + slot gen quarantine
//
// Usage:
//   var accel = net::ReactorAccelRuntime { .. };
//   let ok = net::reactor_init_accel(accel, net::ReactorAccelMode.Auto, fd);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import net.driver;
import .tcp;
import .internal;
import .poller_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;

// Backend selection mode for ReactorAccelRuntime (net/accel.goose).
// Auto picks the first supported native backend for the detected host OS in
// order: IoUring (Linux), Rio (Windows), Kqueue (Darwin), else PollFallback.
// Unlike TransportDriverKind (driver/types.goose), this enum only selects the
// share-nothing reactor accelerator backend.
// Default field value on ReactorAccelRuntime.mode is PollFallback until
// reactor_init_accel succeeds.
enum ReactorAccelMode {
    // Picks the platform's preferred backend (IoUring, Rio, or Kqueue) and
    // falls back to PollFallback (epoll/WSAPoll) if unavailable or open fails.
    Auto,
    // Linux io_uring multishot accept/recv and slab-backed async send. Falls
    // back to PollFallback if not on Linux or reactor_try_open_uring fails.
    IoUring,
    // Windows Registered I/O (RIO) completion queues and registered buffer
    // slab. Falls back to PollFallback if unavailable or open fails.
    Rio,
    // Darwin kqueue readiness loop with batched EV_ADD/EV_DELETE changes.
    // Falls back to PollFallback if not on Darwin or open fails.
    Kqueue,
    // Portable readiness fallback using epoll_create/epoll_add/epoll_wait_direct
    // (WSAPoll-backed on Windows). Used when native backends are skipped or fail.
    PollFallback,
}

const REACTOR_ACCEL_SLOTS:          i64 = 2048;
const REACTOR_RIO_SLOTS:            i64 = 256;
const REACTOR_ACCEL_BUF_SIZE:       i64 = 4096;
const REACTOR_RIO_TX_POOL_COUNT:    i64 = 256;
const REACTOR_RIO_TX_BASE:          i64 = 1048576;
const REACTOR_RIO_MAX_TX_INFLIGHT:  u8  = 16;
const REACTOR_URING_TX_BUF_SIZE:    i64 = 32768;
const REACTOR_URING_SMALL_TX_COUNT: i64 = 256;
const REACTOR_URING_SMALL_TX_SIZE:  i64 = 4096;
const REACTOR_URING_LARGE_TX_COUNT: i64 = 64;
const REACTOR_URING_LARGE_TX_SIZE:  i64 = 32768;
const REACTOR_URING_LARGE_TX_BASE:  i64 = 1048576;
const REACTOR_ACCEL_SLAB_BYTES:     i64 = 2097152;
const REACTOR_URING_SLAB_BYTES:     i64 = 3145728;
const REACTOR_TLS_CT_CAP:           i64 = 16648;

const REACTOR_REQ_RX_TAG:       u64 = 1;
const REACTOR_REQ_TX_TAG:       u64 = 2;
const REACTOR_REQ_TAG_MASK:     u64 = 0xFF;
const REACTOR_REQ_TX_BID_SHIFT: u32 = 8;

const REACTOR_URING_TAG_ACCEPT:    u64 = 0x100000000;
const REACTOR_URING_TAG_RECV:      u64 = 0x200000000;
const REACTOR_URING_TAG_SEND:      u64 = 0x300000000;
const REACTOR_URING_TAG_POLL:      u64 = 0x400000000;
const REACTOR_URING_TAG_EPOLL:     u64 = 0x500000000;
const REACTOR_URING_TAG_KIND_MASK: u64 = 0xF00000000;
const REACTOR_ACCEL_SLOT_MASK:     u64 = 0xFFFF;
const REACTOR_ACCEL_GEN_SHIFT:     u32 = 16;
const REACTOR_ACCEL_GEN_MASK:      u64 = 0xFFFF;
const REACTOR_EXT_UDATA_BIT:       u64 = 0x4000000000000000;
const REACTOR_EXT_SLOT_MASK:       u64 = 0xFFFFFFFF;
const REACTOR_EXT_GEN_SHIFT:       u32 = 32;
const REACTOR_EXT_GEN_SLOTS:       i64 = 65536;
const REACTOR_EXT_GEN_BUCKETS:     i64 = 1024;
const REACTOR_EXT_GEN_BUCKET_MASK: i64 = 1023;
const REACTOR_URING_PBUF_BGID:     u16 = 1;
const REACTOR_KQUEUE_EV_ERROR:     u16 = 0x4000;

struct ReactorAccelRuntime {
    mode:                  ReactorAccelMode              = ReactorAccelMode.PollFallback,
    epfd:                  i64                           = -1,
    kq_fd:                 i64                           = -1,
    kq_flush_err:          bool                          = false,
    rio_tx_close_overflow: bool                          = false,
    rio_tx_pool_starved:   bool                          = false,
    kq_changes:            net_internal::Kevent[..16]    = [],
    uring_fd:              i64                           = -1,
    uring_pbuf:            u64                           = 0,
    uring_epoll_armed:     bool                          = false,
    rio_cq:                u64                           = 0,
    rio_tx_cq:             u64                           = 0,
    rio_buf_id:            u64                           = 0,
    rio_listener_fd:       i64                           = -1,
    active_accel_slots:    i64                           = 0,
    quarantined_slots:     i32                           = 0,
    epfd_registered_count: i32                           = 0,
    slot_accel:            bool[2048]                    = [false; 2048],
    slot_ktls_rx:          bool[2048]                    = [false; 2048],
    slot_rio_rq:           u64[2048]                     = [0; 2048],
    slot_gen:              u16[2048]                     = [1; 2048],
    slot_rx_inflight:      bool[2048]                    = [false; 2048],
    slot_rx_armed:         bool[2048]                    = [false; 2048],
    slot_rx_canceling:     bool[2048]                    = [false; 2048],
    slot_tx_inflight:      bool[2048]                    = [false; 2048],
    slot_rio_tx_inflight:  u8[2048]                      = [0; 2048],
    slot_tx_notif_pending: bool[2048]                    = [false; 2048],
    slot_close_after_tx:   bool[2048]                    = [false; 2048],
    slot_quarantined:      bool[2048]                    = [false; 2048],
    slot_tx_buf_id:        i16[2048]                     = [-1; 2048],
    slot_uring_tx_rem_len: i64[2048]                     = [0; 2048],
    slot_uring_tx_gen:     u16[2048]                     = [0; 2048],
    slot_uring_tx_sqe_idx: i16[2048]                     = [-1; 2048],
    tx_small_free:         i16[256]                      = [0; 256],
    tx_small_free_len:     i32                           = 0,
    tx_large_free:         i16[64]                       = [0; 64],
    tx_large_free_len:     i32                           = 0,
    rio_tx_close_queue:    i64[..REACTOR_RIO_SLOTS]      = [],
    uring_sqe_batch:       net_internal::UringSqe[..512] = [],
    ext_gen_keys:          u32[1024]                     = [0; 1024],
    ext_gen_vals:          u16[1024]                     = [0; 1024],
    ext_gen_epoch:         u16                           = 1,
    ext_gen_counter:       u16                           = 1,
    slab:                  u8[>..]                       = [],
}

inline fn clear_sqe_tx_index(accel: ReactorAccelRuntime&, ud: u64) {
    if (ud & REACTOR_URING_TAG_KIND_MASK) == REACTOR_URING_TAG_SEND {
        let s = (ud & REACTOR_ACCEL_SLOT_MASK) as i64;
        if s >= 0 && s < REACTOR_ACCEL_SLOTS {
            accel.slot_uring_tx_sqe_idx[s] = -1;
        }
    }
}

inline fn set_sqe_tx_index(accel: ReactorAccelRuntime&, ud: u64, idx: i64) {
    if (ud & REACTOR_URING_TAG_KIND_MASK) == REACTOR_URING_TAG_SEND {
        let s = (ud & REACTOR_ACCEL_SLOT_MASK) as i64;
        if s >= 0 && s < REACTOR_ACCEL_SLOTS {
            accel.slot_uring_tx_sqe_idx[s] = idx as i16;
        }
    }
}

inline fn copy_bytes_to_slab(dst: u8[:], src: const u8[:]) {
    core::copy_bytes_fast(dst, 0, src);
}

inline fn compact_uring_sqe_prefix(accel: ReactorAccelRuntime&, submitted: i32) {
    guard submitted > 0 else { return; }
    let total = accel.uring_sqe_batch.len;
    let n = submitted as i64;
    if n >= total {
        for i in total {
            clear_sqe_tx_index(accel, accel.uring_sqe_batch[i].user_data);
        }
        accel.uring_sqe_batch.clear();
        return;
    }
    let rem = total - n;
    guard rem > 0 && n > 0 && n + rem <= accel.uring_sqe_batch.len else {
        for i in total {
            clear_sqe_tx_index(accel, accel.uring_sqe_batch[i].user_data);
        }
        accel.uring_sqe_batch.clear();
        return;
    }
    for i in n {
        if i >= 0 && i < accel.uring_sqe_batch.len {
            clear_sqe_tx_index(accel, accel.uring_sqe_batch[i].user_data);
        }
    }
    for i in rem {
        let src_idx = i + n;
        guard i >= 0 && i < accel.uring_sqe_batch.len &&
              src_idx >= 0 && src_idx < accel.uring_sqe_batch.len else {
            break;
        }
        accel.uring_sqe_batch[i] = accel.uring_sqe_batch[src_idx];
        set_sqe_tx_index(accel, accel.uring_sqe_batch[i].user_data, i);
    }
    accel.uring_sqe_batch.resize(rem);
}

// Stages queued io_uring SQEs into the SQ ring without calling io_uring_enter.
fn reactor_stage_uring_sqes(accel: ReactorAccelRuntime&) -> i32 {
    guard accel.uring_fd >= 0 && accel.uring_sqe_batch.len > 0 else { return 0; }
    let rc = net_internal::native_uring_stage_sqes(accel.uring_fd, accel.uring_sqe_batch[..]);
    compact_uring_sqe_prefix(accel, rc);
    return rc;
}

// Flushes queued io_uring SQEs in a single syscall. Returns submitted count or negative errno.
fn reactor_flush_uring_sqes(accel: ReactorAccelRuntime&) -> i32 {
    guard accel.uring_fd >= 0 && accel.uring_sqe_batch.len > 0 else { return 0; }
    let rc = net_internal::uring_submit_sqes(accel.uring_fd, accel.uring_sqe_batch[..]);
    compact_uring_sqe_prefix(accel, rc);
    return rc;
}

// Appends an io_uring SQE to the active batch, flushing first if the batch is full.
fn reactor_queue_uring_sqe(accel: ReactorAccelRuntime&, sqe: const net_internal::UringSqe&) -> bool {
    guard accel.uring_fd >= 0 else { return false; }
    if accel.uring_sqe_batch.len >= accel.uring_sqe_batch.cap {
        guard reactor_flush_uring_sqes(accel) > 0 else { return false; }
    }
    return accel.uring_sqe_batch.try_push(sqe);
}

const ZERO_4K: u8[4096] = [0; 4096];

fn grow_zero_slab(buf: u8[>..]&, target: i64) {
    while buf.len < target {
        let rem = target - buf.len;
        let step = if rem < ZERO_4K.len { rem } else { ZERO_4K.len };
        guard step > 0 && step <= ZERO_4K.len else { break; }
        buf.append(ZERO_4K[..step]);
    }
}

inline fn ensure_reactor_accel_slab(accel: ReactorAccelRuntime&) {
    if accel.slab.len < REACTOR_ACCEL_SLAB_BYTES {
        grow_zero_slab(accel.slab, REACTOR_ACCEL_SLAB_BYTES);
    }
}

inline fn ensure_uring_tx_slab_small(accel: ReactorAccelRuntime&) {
    if accel.slab.len < REACTOR_URING_LARGE_TX_BASE {
        grow_zero_slab(accel.slab, REACTOR_URING_LARGE_TX_BASE);
    }
}

inline fn ensure_uring_tx_slab(accel: ReactorAccelRuntime&) {
    if accel.slab.len < REACTOR_URING_SLAB_BYTES {
        grow_zero_slab(accel.slab, REACTOR_URING_SLAB_BYTES);
    }
}

fn init_rio_tx_pool(accel: ReactorAccelRuntime&) {
    ensure_reactor_accel_slab(accel);
    for i in REACTOR_RIO_TX_POOL_COUNT {
        accel.tx_small_free[i] = (REACTOR_RIO_TX_POOL_COUNT - 1 - i) as i16;
    }
    accel.tx_small_free_len = REACTOR_RIO_TX_POOL_COUNT as i32;
    accel.rio_tx_pool_starved = false;
}

fn alloc_rio_tx_buf(accel: ReactorAccelRuntime&) -> i16, u32 {
    guard accel.tx_small_free_len > 0 && accel.tx_small_free_len <= REACTOR_RIO_TX_POOL_COUNT else {
        return -1, 0;
    }
    let top = (accel.tx_small_free_len as i64) - 1;
    guard top >= 0 && top < accel.tx_small_free.len else { return -1, 0; }
    accel.tx_small_free_len = top as i32;
    let bid = accel.tx_small_free[top];
    guard bid >= 0 && bid < REACTOR_RIO_TX_POOL_COUNT else { return -1, 0; }
    let off = goose_core::add_sat_u64(REACTOR_RIO_TX_BASE as u64, goose_core::shl_sat_u64(bid as u64, 12)) as u32;
    return bid, off;
}

fn release_rio_tx_buf(accel: ReactorAccelRuntime&, bid: i16) {
    let bid_i = bid as i64;
    guard bid_i >= 0 && bid_i < REACTOR_RIO_TX_POOL_COUNT else { return; }
    let idx = accel.tx_small_free_len as i64;
    if idx >= 0 && idx < REACTOR_RIO_TX_POOL_COUNT && idx < accel.tx_small_free.len {
        accel.tx_small_free[idx] = bid;
        accel.tx_small_free_len = (idx + 1) as i32;
    }
}

fn init_uring_tx_pool(accel: ReactorAccelRuntime&) {
    // Defense(uring-rss): Defer resizing accel.slab until an async TX actually needs a slot buffer;
    // inline non-blocking send(2) avoids allocating 1-3 MiB per worker when sockets stay writable.
    for i in REACTOR_ACCEL_SLOTS {
        accel.slot_tx_buf_id[i] = -1;
        accel.slot_uring_tx_sqe_idx[i] = -1;
    }
    for i in REACTOR_URING_SMALL_TX_COUNT {
        accel.tx_small_free[i] = (REACTOR_URING_SMALL_TX_COUNT - 1 - i) as i16;
    }
    accel.tx_small_free_len = REACTOR_URING_SMALL_TX_COUNT as i32;
    for i in REACTOR_URING_LARGE_TX_COUNT {
        let rev = REACTOR_URING_LARGE_TX_COUNT - 1 - i;
        accel.tx_large_free[i] = (REACTOR_URING_SMALL_TX_COUNT + rev) as i16;
    }
    accel.tx_large_free_len = REACTOR_URING_LARGE_TX_COUNT as i32;
}

fn alloc_uring_tx_buf(accel: ReactorAccelRuntime&, need_len: i64) -> i16, i64 {
    if need_len <= REACTOR_URING_SMALL_TX_SIZE &&
        accel.tx_small_free_len > 0 &&
        accel.tx_small_free_len <= REACTOR_URING_SMALL_TX_COUNT {
        ensure_uring_tx_slab_small(accel);
        let top = (accel.tx_small_free_len as i64) - 1;
        guard top >= 0 && top < accel.tx_small_free.len else { return -1, 0; }
        accel.tx_small_free_len = top as i32;
        let bid = accel.tx_small_free[top];
        return bid, goose_core::shl_sat_u64(bid as u64, 12) as i64;
    }
    if need_len <= REACTOR_URING_LARGE_TX_SIZE &&
        accel.tx_large_free_len > 0 &&
        accel.tx_large_free_len <= REACTOR_URING_LARGE_TX_COUNT {
        ensure_uring_tx_slab(accel);
        let top = (accel.tx_large_free_len as i64) - 1;
        guard top >= 0 && top < accel.tx_large_free.len else { return -1, 0; }
        accel.tx_large_free_len = top as i32;
        let bid = accel.tx_large_free[top];
        let lidx = goose_core::sub_sat_i64(bid, REACTOR_URING_SMALL_TX_COUNT);
        return bid, goose_core::add_sat_i64(
            REACTOR_URING_LARGE_TX_BASE,
            goose_core::shl_sat_u64(lidx as u64, 15) as i64,
        );
    }
    return -1, 0;
}

fn release_uring_tx_buf(accel: ReactorAccelRuntime&, slot: i64) {
    guard slot >= 0 && slot < REACTOR_ACCEL_SLOTS else { return; }
    accel.slot_uring_tx_rem_len[slot] = 0;
    accel.slot_uring_tx_gen[slot] = 0;
    accel.slot_uring_tx_sqe_idx[slot] = -1;
    let bid = accel.slot_tx_buf_id[slot];
    guard bid >= 0 else { return; }
    accel.slot_tx_buf_id[slot] = -1;
    let bid_i = bid as i64;
    if bid_i < REACTOR_URING_SMALL_TX_COUNT {
        let idx = accel.tx_small_free_len as i64;
        if idx >= 0 && idx < REACTOR_URING_SMALL_TX_COUNT {
            accel.tx_small_free[idx] = bid;
            accel.tx_small_free_len = (idx + 1) as i32;
        }
        return;
    }
    let total_bufs = REACTOR_URING_SMALL_TX_COUNT + REACTOR_URING_LARGE_TX_COUNT;
    let lidx = accel.tx_large_free_len as i64;
    if bid_i < total_bufs && lidx >= 0 && lidx < REACTOR_URING_LARGE_TX_COUNT {
        accel.tx_large_free[lidx] = bid;
        accel.tx_large_free_len = (lidx + 1) as i32;
    }
}

inline fn reactor_accel_slot_token(accel: const ReactorAccelRuntime&, slot: i64) -> u64 {
    return goose_core::shl_sat_u64(accel.slot_gen[slot], REACTOR_ACCEL_GEN_SHIFT) | (slot as u64);
}

// Resolves a packed (gen << 16 | slot) token against both active and
// quarantined slots. Returns (slot, matched, is_quarantined). Use this when
// draining async completions (such as RIO TX CQEs) that may arrive after a
// slot was quarantined; use reactor_accel_match_token for live dispatch only.
fn reactor_accel_match_any_token(
    accel: const ReactorAccelRuntime&,
    token: u64,
) -> i64, bool, bool {
    let slot = (token & REACTOR_ACCEL_SLOT_MASK) as i64;
    guard slot >= 0 && slot < REACTOR_ACCEL_SLOTS else { return -1, false, false; }
    let is_active = accel.slot_accel[slot];
    let is_quarantined = accel.slot_quarantined[slot];
    guard is_active || is_quarantined else { return -1, false, false; }
    let gen = ((token >> REACTOR_ACCEL_GEN_SHIFT) & REACTOR_ACCEL_GEN_MASK) as u16;
    guard gen != 0 && gen == accel.slot_gen[slot] else { return -1, false, false; }
    return slot, true, is_quarantined;
}

// Resolves a packed (gen << 16 | slot) token only when slot_accel[slot] is
// true and generation matches. Quarantined or inactive slots return (-1, false).
// Call reactor_accel_match_any_token instead when draining completions for
// slots that may already be in quarantine.
fn reactor_accel_match_token(accel: const ReactorAccelRuntime&, token: u64) -> i64, bool {
    let slot = (token & REACTOR_ACCEL_SLOT_MASK) as i64;
    guard slot >= 0 && slot < REACTOR_ACCEL_SLOTS && accel.slot_accel[slot] else { return -1, false; }
    let gen = ((token >> REACTOR_ACCEL_GEN_SHIFT) & REACTOR_ACCEL_GEN_MASK) as u16;
    guard gen != 0 && gen == accel.slot_gen[slot] else { return -1, false; }
    return slot, true;
}

// Opens a listening TCP socket configured for OS completion accelerators when supported.
// Defense(reuseport-prebind): `wing_tcp_listen` (shim/tcp.c:837) already sets SO_REUSEPORT = 1
// before bind() on POSIX for multi-worker listeners; Windows sets SO_EXCLUSIVEADDRUSE = 1 in both
// `wing_tcp_listen` (shim/tcp.c:832) and `wing_rio_listen` (shim/rio.c:1224, CWE-200).
fn listen_accelerated_tcp(
    host:       const u8[:],
    port:       u16,
    accel_mode: ReactorAccelMode,
    backlog:    i32 = 128,
) -> i64 {
    let plat = net_internal::detect_target_platform();
    let want_rio = accel_mode == ReactorAccelMode.Auto || accel_mode == ReactorAccelMode.Rio;
    if plat == net_internal::TargetPlatform.Windows && want_rio && net_internal::native_rio_available() == 1 {
        let fd = net_internal::rio_listen(host, port, backlog);
        if fd > 0 {
            return fd;
        }
    }
    return tcp_listen(host, port, backlog);
}

inline fn next_reactor_slot_gen(cur: u16) -> u16 {
    if cur >= 65535 || cur == 0 {
        return 1;
    }
    return cur + 1;
}

inline fn ext_slot_gen_value(accel: const ReactorAccelRuntime&, ext_idx: i64) -> u16 {
    let key = (ext_idx + 1) as u32;
    let start = ext_idx & REACTOR_EXT_GEN_BUCKET_MASK;
    for step in REACTOR_EXT_GEN_BUCKETS {
        let pos = (start + step) & REACTOR_EXT_GEN_BUCKET_MASK;
        guard pos >= 0 && pos < accel.ext_gen_keys.len && pos < accel.ext_gen_vals.len else { break; }
        let cur_key = accel.ext_gen_keys[pos];
        if cur_key == key {
            return accel.ext_gen_vals[pos];
        }
        if cur_key == 0 {
            return accel.ext_gen_epoch;
        }
    }
    return accel.ext_gen_epoch;
}

inline fn reactor_readiness_udata(accel: const ReactorAccelRuntime&, slot: i64) -> u64 {
    if slot >= 0 && slot < REACTOR_ACCEL_SLOTS {
        return reactor_accel_slot_token(accel, slot);
    }
    guard slot >= REACTOR_ACCEL_SLOTS && slot <= 0xFFFFFFFF else { return 0; }
    let ext_idx = slot - REACTOR_ACCEL_SLOTS;
    guard ext_idx >= 0 && ext_idx < REACTOR_EXT_GEN_SLOTS else { return 0; }
    let gen = ext_slot_gen_value(accel, ext_idx);
    return REACTOR_EXT_UDATA_BIT | ((gen as u64) << REACTOR_EXT_GEN_SHIFT) | (slot as u64);
}

inline fn ext_gen_table_bump(accel: ReactorAccelRuntime&, ext_idx: i64) {
    let key = (ext_idx + 1) as u32;
    let start = ext_idx & REACTOR_EXT_GEN_BUCKET_MASK;
    for step in REACTOR_EXT_GEN_BUCKETS {
        let pos = (start + step) & REACTOR_EXT_GEN_BUCKET_MASK;
        guard pos >= 0 && pos < accel.ext_gen_keys.len && pos < accel.ext_gen_vals.len else { break; }
        let cur_key = accel.ext_gen_keys[pos];
        if cur_key == key {
            accel.ext_gen_counter = next_reactor_slot_gen(accel.ext_gen_counter);
            accel.ext_gen_vals[pos] = accel.ext_gen_counter;
            return;
        }
        if cur_key == 0 {
            accel.ext_gen_counter = next_reactor_slot_gen(accel.ext_gen_counter);
            accel.ext_gen_keys[pos] = key;
            accel.ext_gen_vals[pos] = accel.ext_gen_counter;
            return;
        }
    }
    for i in REACTOR_EXT_GEN_BUCKETS {
        accel.ext_gen_keys[i] = 0;
    }
    accel.ext_gen_counter = next_reactor_slot_gen(accel.ext_gen_counter);
    accel.ext_gen_epoch = accel.ext_gen_counter;
}

inline fn bump_ext_slot_gen(accel: ReactorAccelRuntime&, slot: i64) {
    guard slot >= REACTOR_ACCEL_SLOTS else { return; }
    let ext_idx = slot - REACTOR_ACCEL_SLOTS;
    guard ext_idx >= 0 && ext_idx < REACTOR_EXT_GEN_SLOTS else { return; }
    ext_gen_table_bump(accel, ext_idx);
}

inline fn try_purge_slot_sqe_tag(
    accel:  ReactorAccelRuntime&,
    slot:   i64,
    ud:     u64,
    rx_tag: u64,
    tx_tag: u64,
) -> bool {
    if ud == rx_tag {
        accel.slot_rx_armed[slot] = false;
        accel.slot_rx_canceling[slot] = false;
        return true;
    }
    if ud == tx_tag {
        accel.slot_tx_inflight[slot] = false;
        if !accel.slot_tx_notif_pending[slot] {
            release_uring_tx_buf(accel, slot);
        }
        return true;
    }
    return false;
}

inline fn purge_uring_sqes_for_slot(accel: ReactorAccelRuntime&, slot: i64) {
    guard accel.mode == ReactorAccelMode.IoUring && accel.uring_sqe_batch.len > 0 else { return; }
    let tok = reactor_accel_slot_token(accel, slot);
    let rx_tag = if accel.slot_ktls_rx[slot] {
        REACTOR_URING_TAG_POLL | tok
    } else {
        REACTOR_URING_TAG_RECV | tok
    };
    let tx_tag = REACTOR_URING_TAG_SEND | tok;
    var write_idx: i64 = 0;
    let total = accel.uring_sqe_batch.len;
    for i in total {
        if try_purge_slot_sqe_tag(accel, slot, accel.uring_sqe_batch[i].user_data, rx_tag, tx_tag) {
            clear_sqe_tx_index(accel, accel.uring_sqe_batch[i].user_data);
            continue;
        }
        if write_idx != i {
            accel.uring_sqe_batch[write_idx] = accel.uring_sqe_batch[i];
            set_sqe_tx_index(accel, accel.uring_sqe_batch[write_idx].user_data, write_idx);
        }
        write_idx += 1;
    }
    if write_idx < total {
        accel.uring_sqe_batch.resize(write_idx);
    }
}

fn reactor_queue_kq_change(accel: ReactorAccelRuntime&, fd: i64, flags: u16, udata: u64) {
    guard accel.kq_fd >= 0 && fd > 0 else { return; }
    let ev = net_internal::Kevent {
        ident:  fd as u64,
        filter: net_internal::EVFILT_READ,
        flags:  flags,
        fflags: 0,
        data:   0,
        udata:  udata,
    };
    if !accel.kq_changes.try_push(ev) {
        var ignored: net_internal::Kevent[1] = [net_internal::Kevent { .. }];
        let rc = net_internal::kqueue_poll_slice(accel.kq_fd, accel.kq_changes[..], ignored[..0], 0);
        accel.kq_changes.clear();
        if rc < 0 {
            accel.kq_flush_err = true;
            return;
        }
        accel.kq_flush_err = false;
        let _ = accel.kq_changes.try_push(ev);
    }
}

fn reactor_arm_uring_accept(accel: ReactorAccelRuntime&, listener_fd: i64) {
    guard accel.uring_fd >= 0 && listener_fd > 0 else { return; }
    var sqe = net_internal::UringSqe { .. };
    net_internal::uring_prep_accept_multishot(sqe, listener_fd as i32, REACTOR_URING_TAG_ACCEPT);
    let _ = reactor_queue_uring_sqe(accel, sqe);
}

fn reactor_arm_uring_epoll_poll(accel: ReactorAccelRuntime&) {
    guard accel.mode == ReactorAccelMode.IoUring && accel.uring_fd >= 0 &&
        accel.epfd >= 0 && accel.epfd_registered_count > 0 && !accel.uring_epoll_armed else {
        return;
    }
    var sqe = net_internal::UringSqe { .. };
    net_internal::uring_prep_poll_add(sqe, accel.epfd as i32, 1, REACTOR_URING_TAG_EPOLL);
    if reactor_queue_uring_sqe(accel, sqe) {
        accel.uring_epoll_armed = true;
    }
}

fn reactor_arm_uring_slot_rx(accel: ReactorAccelRuntime&, slot: i64, fd: i64) -> bool {
    guard accel.uring_fd >= 0 && slot >= 0 && slot < REACTOR_ACCEL_SLOTS && fd > 0 &&
        !accel.slot_quarantined[slot] && !accel.slot_rx_armed[slot] && !accel.slot_rx_canceling[slot] else {
        return false;
    }
    var sqe = net_internal::UringSqe { .. };
    let tok = reactor_accel_slot_token(accel, slot);
    if accel.slot_ktls_rx[slot] {
        net_internal::uring_prep_poll_add(sqe, fd as i32, 1, REACTOR_URING_TAG_POLL | tok);
    } else {
        net_internal::uring_prep_sqe_recv_multishot(
            sqe, fd as i32, REACTOR_URING_PBUF_BGID, REACTOR_URING_TAG_RECV | tok,
        );
    }
    if reactor_queue_uring_sqe(accel, sqe) {
        accel.slot_rx_armed[slot] = true;
        return true;
    }
    return false;
}

fn reactor_post_rio_slot_rx(accel: ReactorAccelRuntime&, slot: i64) -> bool {
    guard slot >= 0 && slot < REACTOR_RIO_SLOTS && accel.slot_rio_rq[slot] != 0 &&
        !accel.slot_quarantined[slot] && !accel.slot_rx_inflight[slot] else {
        return false;
    }
    let rx_shift: u32 = if accel.rio_tx_cq == 0 { 12 } else { 13 };
    let rx_off = goose_core::shl_sat_u64(slot as u64, rx_shift) as u32;
    let rc = net_internal::native_rio_post_recv(
        accel.slot_rio_rq[slot],
        accel.rio_buf_id,
        rx_off,
        REACTOR_ACCEL_BUF_SIZE as u32,
        REACTOR_REQ_RX_TAG,
    );
    guard rc == 0 else { return false; }
    accel.slot_rx_inflight[slot] = true;
    return true;
}

inline fn reactor_slot_inflight_any(accel: const ReactorAccelRuntime&, slot: i64) -> bool {
    return accel.slot_rx_inflight[slot] || accel.slot_rx_armed[slot] ||
        accel.slot_tx_inflight[slot] || accel.slot_tx_notif_pending[slot];
}

inline fn reactor_clear_accel_slot_fields(accel: ReactorAccelRuntime&, slot: i64) {
    release_uring_tx_buf(accel, slot);
    if accel.slot_accel[slot] {
        accel.active_accel_slots = max(goose_core::sub_sat_i64(accel.active_accel_slots, 1), 0);
    }
    accel.slot_accel[slot] = false;
    accel.slot_ktls_rx[slot] = false;
    accel.slot_rio_rq[slot] = 0;
    accel.slot_rx_inflight[slot] = false;
    accel.slot_rx_armed[slot] = false;
    accel.slot_rx_canceling[slot] = false;
    accel.slot_tx_inflight[slot] = false;
    accel.slot_rio_tx_inflight[slot] = 0;
    accel.slot_tx_notif_pending[slot] = false;
    accel.slot_close_after_tx[slot] = false;
    if accel.slot_quarantined[slot] && accel.quarantined_slots > 0 {
        accel.quarantined_slots -= 1;
    }
    accel.slot_quarantined[slot] = false;
    accel.slot_gen[slot] = next_reactor_slot_gen(accel.slot_gen[slot]);
}

// Clears a slot immediately when safe, or marks it quarantined and cancels
// pending io_uring ops when IoUring/Rio still have inflight RX/TX work.
// Returns true if the slot was cleared (or was an external slot >=
// REACTOR_ACCEL_SLOTS whose gen table was bumped), or false if quarantined.
fn reactor_quarantine_or_reset_slot(accel: ReactorAccelRuntime&, slot: i64) -> bool {
    if slot >= REACTOR_ACCEL_SLOTS {
        bump_ext_slot_gen(accel, slot);
        return true;
    }
    guard slot >= 0 else { return true; }
    purge_uring_sqes_for_slot(accel, slot);
    let slot_tracked = accel.slot_accel[slot] || accel.slot_quarantined[slot] || accel.slot_tx_buf_id[slot] >= 0;
    let has_async_backend = slot_tracked &&
        (accel.mode == ReactorAccelMode.IoUring || accel.mode == ReactorAccelMode.Rio);
    if has_async_backend && reactor_slot_inflight_any(accel, slot) {
        if !accel.slot_quarantined[slot] {
            accel.slot_quarantined[slot] = true;
            accel.quarantined_slots = goose_core::add_sat_i64(accel.quarantined_slots, 1) as i32;
        }
        if accel.mode == ReactorAccelMode.IoUring {
            net_internal::reactor_cancel_uring_slot(accel, slot);
            if accel.slot_rx_armed[slot] {
                accel.slot_rx_canceling[slot] = true;
            }
        }
        if accel.slot_accel[slot] {
            accel.active_accel_slots = max(goose_core::sub_sat_i64(accel.active_accel_slots, 1), 0);
            accel.slot_accel[slot] = false;
        }
        accel.slot_close_after_tx[slot] = false;
        return false;
    }
    reactor_clear_accel_slot_fields(accel, slot);
    return true;
}

fn reactor_reset_accel_slot(accel: ReactorAccelRuntime&, slot: i64) {
    if slot >= REACTOR_ACCEL_SLOTS {
        bump_ext_slot_gen(accel, slot);
        return;
    }
    guard slot >= 0 else { return; }
    // Defense(rio-slot-quarantine): Route both IoUring and Rio through quarantine
    // so live kernel RX/TX ops cannot write into a reset slot's slab or leak TX bids.
    if (accel.mode == ReactorAccelMode.IoUring && accel.uring_fd >= 0) ||
       accel.mode == ReactorAccelMode.Rio {
        let _ = reactor_quarantine_or_reset_slot(accel, slot);
        return;
    }
    reactor_clear_accel_slot_fields(accel, slot);
}

fn reactor_finalize_quarantined_slot(accel: ReactorAccelRuntime&, slot: i64) -> bool {
    guard slot >= 0 && slot < REACTOR_ACCEL_SLOTS && accel.slot_quarantined[slot] &&
        !reactor_slot_inflight_any(accel, slot) else {
        return false;
    }
    reactor_clear_accel_slot_fields(accel, slot);
    return true;
}

inline fn drain_rio_cq_before_close(cq_id: u64) {
    guard cq_id != 0 else { return; }
    var res: net_internal::RioResult[..64] = [];
    for _ in 64 {
        let n = net_internal::rio_drain_completions(cq_id, res);
        if n <= 0 {
            break;
        }
    }
}

fn reactor_close_accel(accel: ReactorAccelRuntime&) {
    if accel.rio_listener_fd > 0 {
        let _ = net_internal::native_rio_cancel_accept(accel.rio_listener_fd);
        accel.rio_listener_fd = -1;
    }
    drain_rio_cq_before_close(accel.rio_cq);
    drain_rio_cq_before_close(accel.rio_tx_cq);
    if accel.rio_buf_id != 0 {
        net_internal::native_rio_deregister_buffer(accel.rio_buf_id);
        accel.rio_buf_id = 0;
    }
    if accel.rio_cq != 0 {
        net_internal::native_rio_close_cq(accel.rio_cq);
        accel.rio_cq = 0;
    }
    if accel.rio_tx_cq != 0 {
        net_internal::native_rio_close_cq(accel.rio_tx_cq);
        accel.rio_tx_cq = 0;
    }
    accel.rio_tx_close_queue.clear();
    accel.rio_tx_close_overflow = false;
    accel.rio_tx_pool_starved = false;
    accel.kq_flush_err = false;
    if accel.uring_pbuf != 0 {
        net_internal::uring_free_pbuf_ring(accel.uring_pbuf);
        accel.uring_pbuf = 0;
    }
    if accel.uring_fd >= 0 {
        net_internal::native_uring_close(accel.uring_fd);
        accel.uring_fd = -1;
    }
    accel.uring_epoll_armed = false;
    if accel.kq_fd >= 0 {
        net_internal::native_kqueue_close(accel.kq_fd);
        accel.kq_fd = -1;
    }
    if accel.epfd >= 0 {
        epoll_close(accel.epfd);
        accel.epfd = -1;
    }
    accel.kq_changes.clear();
    accel.uring_sqe_batch.clear();
    accel.tx_small_free_len = 0;
    accel.tx_large_free_len = 0;
    for i in REACTOR_ACCEL_SLOTS {
        accel.slot_tx_buf_id[i] = -1;
        accel.slot_uring_tx_sqe_idx[i] = -1;
    }
    accel.active_accel_slots = 0;
    accel.quarantined_slots = 0;
    accel.epfd_registered_count = 0;
    accel.mode = ReactorAccelMode.PollFallback;
}

fn reactor_init_accel(accel: ReactorAccelRuntime&, requested: ReactorAccelMode, listener_fd: i64) -> bool {
    reactor_close_accel(accel);
    for s in REACTOR_ACCEL_SLOTS {
        reactor_reset_accel_slot(accel, s);
    }
    accel.epfd = epoll_create();
    let plat = net_internal::detect_target_platform();

    if plat == net_internal::TargetPlatform.Linux &&
        (requested == ReactorAccelMode.Auto || requested == ReactorAccelMode.IoUring) &&
        net_internal::reactor_try_open_uring(accel, listener_fd) {
        return true;
    }
    if plat == net_internal::TargetPlatform.Windows &&
        (requested == ReactorAccelMode.Auto || requested == ReactorAccelMode.Rio) &&
        net_internal::reactor_try_open_rio(accel, listener_fd) {
        return true;
    }
    if plat == net_internal::TargetPlatform.Darwin &&
        (requested == ReactorAccelMode.Auto || requested == ReactorAccelMode.Kqueue) &&
        net_internal::reactor_try_open_kqueue(accel, listener_fd) {
        return true;
    }

    guard accel.epfd >= 0 else {
        reactor_close_accel(accel);
        return false;
    }
    accel.mode = ReactorAccelMode.PollFallback;
    if listener_fd > 0 {
        tcp_set_nonblocking(listener_fd, true);
        let _ = tcp_set_nodelay(listener_fd, true);
        if epoll_add(accel.epfd, listener_fd, EPOLL_READ, EPOLL_LISTENER_TAG) {
            accel.epfd_registered_count = goose_core::add_sat_i64(accel.epfd_registered_count, 1) as i32;
        }
    }
    return true;
}

fn reactor_bind_slot_backend(accel: ReactorAccelRuntime&, slot: i64, client_fd: i64) -> bool {
    if accel.mode == ReactorAccelMode.Rio && slot >= 0 && slot < REACTOR_RIO_SLOTS && !accel.slot_ktls_rx[slot] {
        let tok = reactor_accel_slot_token(accel, slot);
        let tx_cq = if accel.rio_tx_cq != 0 { accel.rio_tx_cq } else { accel.rio_cq };
        let rq = net_internal::native_rio_create_rq_ctx(client_fd, 16, 16, accel.rio_cq, tx_cq, tok);
        if rq != 0 {
            accel.slot_rio_rq[slot] = rq;
            accel.slot_accel[slot] = true;
            if reactor_post_rio_slot_rx(accel, slot) {
                accel.active_accel_slots = goose_core::add_sat_i64(accel.active_accel_slots, 1);
                return true;
            }
            accel.slot_accel[slot] = false;
            accel.slot_rio_rq[slot] = 0;
            accel.slot_gen[slot] = next_reactor_slot_gen(accel.slot_gen[slot]);
            return false;
        }
    } else if accel.mode == ReactorAccelMode.IoUring && slot >= 0 && slot < REACTOR_ACCEL_SLOTS {
        if reactor_arm_uring_slot_rx(accel, slot, client_fd) {
            accel.slot_accel[slot] = true;
            accel.active_accel_slots = goose_core::add_sat_i64(accel.active_accel_slots, 1);
            return true;
        }
    } else if accel.mode == ReactorAccelMode.Kqueue && accel.kq_fd >= 0 {
        let kq_udata = reactor_readiness_udata(accel, slot);
        guard client_fd > 0 && kq_udata != 0 else { return false; }
        accel.kq_flush_err = false;
        reactor_queue_kq_change(accel, client_fd, net_internal::EV_ADD | net_internal::EV_ENABLE, kq_udata);
        return !accel.kq_flush_err;
    }
    guard accel.epfd >= 0 else { return false; }
    let ep_udata = reactor_readiness_udata(accel, slot);
    guard ep_udata != 0 && epoll_add(accel.epfd, client_fd, EPOLL_READ, ep_udata) else { return false; }
    accel.epfd_registered_count = goose_core::add_sat_i64(accel.epfd_registered_count, 1) as i32;
    reactor_arm_uring_epoll_poll(accel);
    return true;
}

// Flushes cork aggregation buffer to connection via bounded non-blocking send loop.
// Drains `wire` non-blockingly into `conn` without sleeping or busy-spinning.
// Sets `sent_out` to total bytes written before hitting EAGAIN or error.
// Returns 0 on complete write, -2 on EAGAIN, or -1 on fatal socket error.
inline fn reactor_drain_cork_wire_nb(conn: i64, wire: const u8[:], sent_out: i64&) -> i32 {
    var pos: i64 = 0;
    defer sent_out = pos;
    let wire_len = wire.len;
    while pos < wire_len {
        guard pos >= 0 && pos < wire.len else { break; }
        let sent = tcp_send(conn, wire[pos..]);
        if sent > 0 {
            pos += sent;
            continue;
        }
        if sent == -2 {
            return -2;
        }
        return -1;
    }
    return 0;
}

inline fn reactor_drain_cork_wire(conn: i64, wire: const u8[:]) -> bool {
    var pos:           i64 = 0;
    var stall_retries: i64 = 0;
    for _ in 64 {
        guard pos >= 0 && pos <= wire.len else { return false; }
        if pos == wire.len { return true; }
        var sent_out: i64 = 0;
        let rc = reactor_drain_cork_wire_nb(conn, wire[pos..], sent_out);
        if rc == 0 { return true; }
        if rc != -2 { return false; }
        if sent_out > 0 && sent_out <= wire.len - pos {
            pos += sent_out;
            stall_retries = 0;
        } else {
            stall_retries += 1;
            guard stall_retries <= 8 else { return false; }
        }
    }
    return pos == wire.len;
}

inline fn queue_rio_tx_close(accel: ReactorAccelRuntime&, s: i64) -> bool {
    for q in accel.rio_tx_close_queue {
        if q == s {
            return true;
        }
    }
    return accel.rio_tx_close_queue.try_push(s);
}

fn reactor_drain_rio_tx_cq_slots(accel: ReactorAccelRuntime&, out_done_slots: i64[..64]&) -> i32 {
    guard accel.rio_tx_cq != 0 else { return 0; }
    var tx_results: net_internal::RioResult[..64] = [];
    let n = net_internal::rio_drain_completions(accel.rio_tx_cq, tx_results);
    guard n >= 0 else { return -1; }
    var overflow = false;
    for i in tx_results.len {
        let s, ok_tok, _ = reactor_accel_match_any_token(accel, tx_results[i].socket_context);
        guard ok_tok && s >= 0 && s < REACTOR_ACCEL_SLOTS else { continue; }
        accel.slot_tx_inflight[s] = false;
        if tx_results[i].status != 0 {
            accel.slot_close_after_tx[s] = true;
        } else if !accel.slot_close_after_tx[s] {
            let _ = out_done_slots.try_push(s);
        }
        if accel.slot_close_after_tx[s] && !queue_rio_tx_close(accel, s) {
            overflow = true;
        }
    }
    if overflow {
        accel.rio_tx_close_overflow = true;
        return -1;
    }
    return n;
}

fn uring_tx_buf_span(bid: i16) -> i64, i64 {
    let bid_i = bid as i64;
    if bid_i >= 0 && bid_i < REACTOR_URING_SMALL_TX_COUNT {
        return goose_core::shl_sat_u64(bid_i as u64, 12) as i64, REACTOR_URING_SMALL_TX_SIZE;
    }
    let lidx = goose_core::sub_sat_i64(bid_i, REACTOR_URING_SMALL_TX_COUNT);
    if lidx >= 0 && lidx < REACTOR_URING_LARGE_TX_COUNT {
        let off = goose_core::shl_sat_u64(lidx as u64, 15) as i64;
        let base = goose_core::add_sat_i64(REACTOR_URING_LARGE_TX_BASE, off);
        return base, REACTOR_URING_LARGE_TX_SIZE;
    }
    return 0, 0;
}

inline fn try_coalesce_staged_uring_tx(accel: ReactorAccelRuntime&, slot: i64, wire: const u8[:]) -> bool {
    guard accel.slot_tx_inflight[slot] && !accel.slot_tx_notif_pending[slot] else { return false; }
    let bid = accel.slot_tx_buf_id[slot];
    guard bid >= 0 else { return false; }
    let base_off, buf_cap = uring_tx_buf_span(bid);
    guard buf_cap > 0 else { return false; }
    let want_udata = REACTOR_URING_TAG_SEND | reactor_accel_slot_token(accel, slot);
    let match_idx = accel.slot_uring_tx_sqe_idx[slot] as i64;
    guard match_idx >= 0 && match_idx < accel.uring_sqe_batch.len &&
        accel.uring_sqe_batch[match_idx].user_data == want_udata else { return false; }
    let cur_len: i64 = accel.uring_sqe_batch[match_idx].len;
    guard cur_len == accel.slot_uring_tx_rem_len[slot] else { return false; }
    let new_len = goose_core::add_sat_i64(cur_len, wire.len);
    let dst_off = goose_core::add_sat_i64(base_off, cur_len);
    let dst_end = goose_core::add_sat_i64(base_off, new_len);
    guard new_len <= buf_cap && dst_off >= 0 && dst_off <= dst_end && dst_end <= accel.slab.len else {
        return false;
    }
    copy_bytes_to_slab(accel.slab[dst_off..dst_end], wire);
    accel.uring_sqe_batch[match_idx].len = new_len as u32;
    accel.slot_uring_tx_rem_len[slot] = new_len;
    return true;
}

inline fn try_submit_uring_tx(accel: ReactorAccelRuntime&, slot: i64, conn: i64, wire: const u8[:]) -> bool {
    if try_coalesce_staged_uring_tx(accel, slot, wire) {
        return true;
    }
    guard wire.len <= REACTOR_URING_TX_BUF_SIZE &&
        !accel.slot_tx_inflight[slot] &&
        !accel.slot_tx_notif_pending[slot] else {
        return false;
    }
    let tx_bid, tx_off = alloc_uring_tx_buf(accel, wire.len);
    guard tx_bid >= 0 else { return false; }
    let tx_end = goose_core::add_sat_i64(tx_off, wire.len);
    if tx_off >= 0 && tx_off <= tx_end && tx_end <= accel.slab.len {
        copy_bytes_to_slab(accel.slab[tx_off..tx_end], wire);
        var sqe = net_internal::UringSqe { .. };
        let tok = reactor_accel_slot_token(accel, slot);
        net_internal::uring_prep_send_slice(
            sqe, conn as i32, accel.slab[tx_off..tx_end], REACTOR_URING_TAG_SEND | tok,
        );
        if reactor_queue_uring_sqe(accel, sqe) {
            accel.slot_uring_tx_sqe_idx[slot] = (accel.uring_sqe_batch.len - 1) as i16;
            accel.slot_tx_buf_id[slot] = tx_bid;
            accel.slot_tx_inflight[slot] = true;
            accel.slot_uring_tx_rem_len[slot] = wire.len;
            accel.slot_uring_tx_gen[slot] = accel.slot_gen[slot];
            return true;
        }
    }
    accel.slot_tx_buf_id[slot] = tx_bid;
    release_uring_tx_buf(accel, slot);
    return false;
}

// Attempts non-blocking async submission via RIO or io_uring without synchronous send fallback.
// Returns true only when `wire` was accepted asynchronously into the driver ring.
// Attempts non-blocking async submission via RIO or io_uring without
// synchronous send fallback. Returns true only when wire was accepted
// asynchronously into the driver ring; call reactor_submit_accel_tx if
// synchronous fallback is desired when no async TX is already inflight.
fn reactor_submit_accel_async_tx(accel: ReactorAccelRuntime&, slot: i64, conn: i64, wire: const u8[:]) -> bool {
    guard slot >= 0 && slot < REACTOR_ACCEL_SLOTS && !accel.slot_quarantined[slot] else { return false; }
    if accel.mode == ReactorAccelMode.Rio && accel.slot_rio_rq[slot] != 0 {
        return net_internal::reactor_submit_rio_tx(accel, slot, wire);
    }
    let can_uring = accel.mode == ReactorAccelMode.IoUring && accel.uring_fd >= 0;
    return can_uring && try_submit_uring_tx(accel, slot, conn, wire);
}

// Submits wire via RIO or io_uring when available, otherwise flushes staged
// io_uring SQEs and falls back to bounded non-blocking tcp_send. Returns false
// (without out-of-order send) if an io_uring SEND or notification is already
// inflight on slot.
fn reactor_submit_accel_tx(accel: ReactorAccelRuntime&, slot: i64, conn: i64, wire: const u8[:]) -> bool {
    guard slot >= 0 && slot < REACTOR_ACCEL_SLOTS && !accel.slot_quarantined[slot] else { return false; }
    if accel.mode == ReactorAccelMode.Rio && accel.slot_rio_rq[slot] != 0 {
        return net_internal::reactor_submit_rio_tx(accel, slot, wire);
    }
    let can_uring = accel.mode == ReactorAccelMode.IoUring && accel.uring_fd >= 0;
    if can_uring && try_submit_uring_tx(accel, slot, conn, wire) {
        return true;
    }
    if can_uring && (accel.slot_tx_inflight[slot] || accel.slot_tx_notif_pending[slot]) {
        // Never issue an out-of-order synchronous send while an async io_uring SEND is in flight.
        return false;
    }
    if can_uring && accel.uring_sqe_batch.len > 0 {
        let _ = reactor_flush_uring_sqes(accel);
    }
    return reactor_drain_cork_wire(conn, wire);
}

inline fn readiness_udata_slot(raw_udata: u64) -> i64 {
    if (raw_udata & REACTOR_EXT_UDATA_BIT) != 0 {
        return (raw_udata & REACTOR_EXT_SLOT_MASK) as i64;
    }
    return (raw_udata & REACTOR_ACCEL_SLOT_MASK) as i64;
}

fn filter_readiness_udata_gen(accel: const ReactorAccelRuntime&, raw_udata: u64) -> u64, bool {
    if raw_udata == EPOLL_LISTENER_TAG {
        return EPOLL_LISTENER_TAG, true;
    }
    if (raw_udata & REACTOR_EXT_UDATA_BIT) != 0 {
        let slot = (raw_udata & REACTOR_EXT_SLOT_MASK) as i64;
        let gen = ((raw_udata >> REACTOR_EXT_GEN_SHIFT) & REACTOR_ACCEL_GEN_MASK) as u16;
        guard slot >= REACTOR_ACCEL_SLOTS else { return 0, false; }
        let ext_idx = slot - REACTOR_ACCEL_SLOTS;
        guard ext_idx >= 0 && ext_idx < REACTOR_EXT_GEN_SLOTS else { return 0, false; }
        let cur_gen = ext_slot_gen_value(accel, ext_idx);
        guard gen != 0 && gen == cur_gen else {
            return 0, false;
        }
        return raw_udata, true;
    }
    let gen = ((raw_udata >> REACTOR_ACCEL_GEN_SHIFT) & REACTOR_ACCEL_GEN_MASK) as u16;
    guard gen != 0 else { return 0, false; }
    let slot = (raw_udata & REACTOR_ACCEL_SLOT_MASK) as i64;
    guard slot >= 0 && slot < REACTOR_ACCEL_SLOTS && !accel.slot_quarantined[slot] &&
        gen == accel.slot_gen[slot] else {
        return 0, false;
    }
    return raw_udata, true;
}

inline fn reactor_wait_kqueue_events(
    accel:       ReactorAccelRuntime&,
    ready_udata: u64[:],
    timeout_ms:  i32,
) -> i32 {
    var kev_out: net_internal::Kevent[128] = [net_internal::Kevent { .. }; 128];
    let kq_cap = min(ready_udata.len, 128);
    let timeout_ns = net_internal::timeout_ms_to_ns(timeout_ms);
    let n_kq = net_internal::kqueue_poll_slice(
        accel.kq_fd, accel.kq_changes[..], kev_out[..kq_cap], timeout_ns,
    );
    accel.kq_changes.clear();
    if n_kq < 0 {
        accel.kq_flush_err = true;
        return 0;
    }
    accel.kq_flush_err = false;
    guard n_kq > 0 && kq_cap > 0 else { return 0; }
    let limit = min(n_kq as i64, kq_cap);
    guard limit <= 128 else { return 0; }
    var out_idx: i64 = 0;
    for i in limit {
        guard (kev_out[i].flags & REACTOR_KQUEUE_EV_ERROR) == 0 else { continue; }
        let raw, ok = filter_readiness_udata_gen(accel, kev_out[i].udata);
        guard ok && out_idx < ready_udata.len else { continue; }
        ready_udata[out_idx] = raw;
        out_idx += 1;
    }
    return out_idx as i32;
}

inline fn reactor_wait_epoll_events(
    accel:       ReactorAccelRuntime&,
    ready_udata: u64[:],
    timeout_ms:  i32,
) -> i32 {
    guard accel.epfd >= 0 && ready_udata.len > 0 else { return 0; }
    let rio_has_work = accel.rio_cq != 0 && (accel.active_accel_slots > 0 || accel.rio_listener_fd > 0);
    let bypass_epfd = (accel.mode == ReactorAccelMode.Rio && rio_has_work) ||
        accel.mode == ReactorAccelMode.IoUring;
    guard !(accel.epfd_registered_count == 0 && bypass_epfd) else { return 0; }
    var empty_fds: i64[0] = [];
    let eff_timeout = if bypass_epfd { 0 } else { timeout_ms };
    var raw_udata: u64[512] = [0; 512];
    let raw_cap = min(ready_udata.len, 512);
    let n_ep = net_internal::epoll_wait_direct(accel.epfd, empty_fds[..], raw_udata[..raw_cap], eff_timeout);
    guard n_ep > 0 else { return 0; }
    let ep_lim = min(n_ep as i64, raw_cap);
    guard ep_lim <= 512 else { return 0; }
    var out_ep: i64 = 0;
    for i in ep_lim {
        let raw, ok = filter_readiness_udata_gen(accel, raw_udata[i]);
        if ok && out_ep < ready_udata.len {
            ready_udata[out_ep] = raw;
            out_ep += 1;
        }
    }
    return out_ep as i32;
}

fn reactor_wait_readiness_events(
    accel:       ReactorAccelRuntime&,
    ready_udata: u64[:],
    timeout_ms:  i32,
) -> i32 {
    if accel.mode == ReactorAccelMode.Kqueue && accel.kq_fd >= 0 {
        return reactor_wait_kqueue_events(accel, ready_udata, timeout_ms);
    }
    return reactor_wait_epoll_events(accel, ready_udata, timeout_ms);
}

fn reactor_detach_listener(accel: ReactorAccelRuntime&, listener_fd: i64) {
    guard listener_fd > 0 else { return; }
    if accel.rio_listener_fd == listener_fd {
        net_internal::native_rio_cancel_accept(listener_fd);
        accel.rio_listener_fd = -1;
    }
    if accel.kq_fd >= 0 {
        reactor_queue_kq_change(accel, listener_fd, net_internal::EV_DELETE, EPOLL_LISTENER_TAG);
    }
    if accel.uring_fd >= 0 {
        var sqe = net_internal::UringSqe { .. };
        net_internal::uring_prep_cancel(sqe, REACTOR_URING_TAG_ACCEPT);
        var batch: net_internal::UringSqe[1] = [sqe];
        let _ = net_internal::uring_submit_sqes(accel.uring_fd, batch[..]);
    }
    if accel.epfd >= 0 {
        if epoll_del(accel.epfd, listener_fd) {
            accel.epfd_registered_count = max(0, goose_core::sub_sat_i64(accel.epfd_registered_count, 1)) as i32;
        }
    }
}
