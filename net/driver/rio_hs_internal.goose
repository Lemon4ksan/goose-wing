// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Synchronous TLS-over-RIO handshake bridge and CQ completion deferral queue.
// Uses a thread-local page-locked 8 KB slab registered lazily on first handshake so
// tls::server_handshake can drive blocking TCP sends/recvs over an accepted RIO RQ.
// ============================================================================
// TLS-over-RIO Handshake Bridge (net/driver/rio_hs_internal.goose)
// ----------------------------------------------------------------------------
//   rio_hs_begin -> 8 KB registered slab -> rio_hs_send / rio_hs_recv
//     -> defer non-handshake CQEs into RioDeferredItem queue -> rio_hs_end
//
// Usage:
//   let n = net_internal::rio_hs_recv(sock_fd, dst[..], 5000);
//   let got = net_internal::rio_drain_completions(cq_id, out_results);
// ============================================================================
namespace wing_net_internal;

import std;
import os;
import core;
import net.driver.rio;

const RIO_HS_SLAB_BYTES: i64 = 8192;
const RIO_HS_BUF_SIZE:   u32 = 4096;
const RIO_HS_DEFER_CAP:  i64 = 256;
const RIO_CORRUPT_CQ_RC: i32 = -1;

struct RioDeferredItem {
    cq_id: u64       = 0,
    res:   RioResult = RioResult { .. },
}

struct RioHsCtx {
    active:               bool                   = false,
    fd:                   i64                    = -1,
    rq:                   u64                    = 0,
    rx_cq:                u64                    = 0,
    tx_cq:                u64                    = 0,
    hs_buf_id:            u64                    = 0,
    hs_slab:              u8[RIO_HS_SLAB_BYTES]  = [0; RIO_HS_SLAB_BYTES],
    sock_ctx:             u64                    = 0,
    rx_stash:             u8[4096]               = [0; 4096],
    rx_stash_pos:         i64                    = 0,
    rx_stash_len:         i64                    = 0,
    rx_inflight:          bool                   = false,
    tx_inflight:          bool                   = false,
    slab_quarantined:     bool                   = false,
    corrupt:              bool                   = false,
    quarantined_rx_cq:    u64                    = 0,
    quarantined_tx_cq:    u64                    = 0,
    quarantined_sock_ctx: u64                    = 0,
    def_rx:               RioDeferredItem[..256] = [],
    def_tx:               RioDeferredItem[..256] = [],
}

var g_rio_hs: RioHsCtx = RioHsCtx { .. };

inline fn rio_hs_is_active(fd: i64) -> bool {
    guard g_rio_hs.active && fd > 0 && fd == g_rio_hs.fd else { return false; }
    native_rio_hs_lock();
    defer native_rio_hs_unlock();
    return g_rio_hs.active && !g_rio_hs.slab_quarantined && !g_rio_hs.corrupt &&
        fd > 0 && fd == g_rio_hs.fd;
}

inline fn rio_hs_ensure_registered() -> bool {
    if g_rio_hs.hs_buf_id != 0 {
        return true;
    }
    let bid = native_rio_register_slice(g_rio_hs.hs_slab[..]);
    guard bid != 0 else { return false; }
    g_rio_hs.hs_buf_id = bid;
    return true;
}

inline fn rio_hs_defer_push_rx(cq: u64, res: const RioResult&) -> bool {
    guard cq != 0 else { return false; }
    return g_rio_hs.def_rx.try_push(RioDeferredItem { cq_id: cq, res: res });
}

inline fn rio_hs_defer_push_tx(cq: u64, res: const RioResult&) -> bool {
    guard cq != 0 else { return false; }
    return g_rio_hs.def_tx.try_push(RioDeferredItem { cq_id: cq, res: res });
}

inline fn rio_hs_check_retire_item(cq_id: u64, res: const RioResult&) -> bool {
    guard g_rio_hs.slab_quarantined && !g_rio_hs.corrupt else { return false; }
    guard res.socket_context == g_rio_hs.quarantined_sock_ctx else { return false; }
    if g_rio_hs.rx_inflight && cq_id == g_rio_hs.quarantined_rx_cq && res.request_context == 1 {
        g_rio_hs.rx_inflight = false;
        if !g_rio_hs.tx_inflight {
            g_rio_hs.slab_quarantined = false;
        }
        return true;
    }
    if g_rio_hs.tx_inflight && cq_id == g_rio_hs.quarantined_tx_cq && res.request_context == 2 {
        g_rio_hs.tx_inflight = false;
        if !g_rio_hs.rx_inflight {
            g_rio_hs.slab_quarantined = false;
        }
        return true;
    }
    return false;
}

fn rio_hs_try_retire_cq(cq_id: u64, is_tx: bool) {
    guard cq_id != 0 && !g_rio_hs.corrupt else { return; }
    let cur_len = if is_tx { g_rio_hs.def_tx.len } else { g_rio_hs.def_rx.len };
    let space = RIO_HS_DEFER_CAP - cur_len;
    guard space > 0 else { return; }
    let cap = min(space, 64);
    guard cap > 0 && cap <= 64 else { return; }
    var batch: RioResult[64] = [RioResult { .. }; 64];
    let n = native_rio_dequeue_slice(cq_id, batch[..cap]);
    if n == RIO_CORRUPT_CQ_RC {
        g_rio_hs.corrupt = true;
        g_rio_hs.slab_quarantined = true;
        return;
    }
    guard n > 0 else { return; }
    let count = min(n as i64, cap);
    guard count <= 64 else { return; }
    for i in count {
        if rio_hs_check_retire_item(cq_id, batch[i]) {
            continue;
        }
        if is_tx {
            let _ = rio_hs_defer_push_tx(cq_id, batch[i]);
        } else {
            let _ = rio_hs_defer_push_rx(cq_id, batch[i]);
        }
    }
}

inline fn rio_hs_try_retire_quarantine() {
    guard g_rio_hs.slab_quarantined && !g_rio_hs.corrupt else { return; }
    if g_rio_hs.rx_inflight {
        rio_hs_try_retire_cq(g_rio_hs.quarantined_rx_cq, false);
    }
    if g_rio_hs.tx_inflight && !g_rio_hs.corrupt {
        rio_hs_try_retire_cq(g_rio_hs.quarantined_tx_cq, true);
    }
    if !g_rio_hs.rx_inflight && !g_rio_hs.tx_inflight && !g_rio_hs.corrupt {
        g_rio_hs.slab_quarantined = false;
    }
}

// Begins TLS handshake I/O interception over an accepted Windows RIO request queue.
fn rio_hs_begin(sock_fd: i64, rq_id: u64, rx_cq: u64, tx_cq: u64, sock_ctx: u64) {
    native_rio_hs_lock();
    defer native_rio_hs_unlock();
    rio_hs_try_retire_quarantine();
    if g_rio_hs.slab_quarantined || g_rio_hs.rx_inflight || g_rio_hs.tx_inflight || g_rio_hs.corrupt {
        g_rio_hs.active = false;
        g_rio_hs.fd = -1;
        return;
    }
    let buf_ok = rio_hs_ensure_registered();
    g_rio_hs.active = buf_ok && sock_fd > 0 && rq_id != 0 && rx_cq != 0 && tx_cq != 0;
    g_rio_hs.fd = sock_fd;
    g_rio_hs.rq = rq_id;
    g_rio_hs.rx_cq = rx_cq;
    g_rio_hs.tx_cq = tx_cq;
    g_rio_hs.sock_ctx = sock_ctx;
    g_rio_hs.rx_stash_pos = 0;
    g_rio_hs.rx_stash_len = 0;
    g_rio_hs.rx_inflight = false;
    g_rio_hs.tx_inflight = false;
}

inline fn rio_hs_is_rx_inflight() -> bool {
    native_rio_hs_lock();
    defer native_rio_hs_unlock();
    return g_rio_hs.rx_inflight;
}

// Ends TLS handshake I/O interception and copies any unread stashed bytes into `out_leftover`.
// Returns number of leftover bytes copied.
fn rio_hs_end(out_leftover: u8[:]) -> i32 {
    native_rio_hs_lock();
    defer native_rio_hs_unlock();
    var rem: i64 = 0;
    if g_rio_hs.active && !g_rio_hs.slab_quarantined && g_rio_hs.rx_stash_pos < g_rio_hs.rx_stash_len {
        let avail = g_rio_hs.rx_stash_len - g_rio_hs.rx_stash_pos;
        let stash_pos = g_rio_hs.rx_stash_pos;
        if out_leftover.len > 0 && stash_pos >= 0 {
            rem = min(avail, out_leftover.len);
            let src_end = stash_pos + rem;
            if rem > 0 && rem <= out_leftover.len &&
               stash_pos <= src_end && src_end <= g_rio_hs.rx_stash.len {
                out_leftover[..rem].copy_from(g_rio_hs.rx_stash[stash_pos..src_end]);
            } else {
                rem = 0;
            }
        }
    }
    g_rio_hs.active = false;
    g_rio_hs.fd = -1;
    g_rio_hs.rx_stash_pos = 0;
    g_rio_hs.rx_stash_len = 0;
    if g_rio_hs.rx_inflight || g_rio_hs.tx_inflight || g_rio_hs.corrupt {
        g_rio_hs.slab_quarantined = true;
        g_rio_hs.quarantined_rx_cq = g_rio_hs.rx_cq;
        g_rio_hs.quarantined_tx_cq = g_rio_hs.tx_cq;
        g_rio_hs.quarantined_sock_ctx = g_rio_hs.sock_ctx;
        rio_hs_try_retire_quarantine();
    }
    return rem as i32;
}

inline fn rio_hs_copy_from_stash(dst: u8[:]) -> i32 {
    let stash_pos = g_rio_hs.rx_stash_pos;
    let avail = g_rio_hs.rx_stash_len - stash_pos;
    let take = min(dst.len, avail);
    let src_end = stash_pos + take;
    guard take > 0 && take <= dst.len &&
          stash_pos >= 0 && stash_pos <= src_end && src_end <= g_rio_hs.rx_stash.len else {
        return 0;
    }
    dst[..take].copy_from(g_rio_hs.rx_stash[stash_pos..src_end]);
    g_rio_hs.rx_stash_pos += take;
    return take as i32;
}

fn rio_hs_scan_rx_batch(batch: const RioResult[64]&, count: i64) -> RioResult, bool, bool {
    var matched = false;
    var defer_ok = true;
    var mres = RioResult { .. };
    let limit = min(max(count, 0), batch.len);
    for i in limit {
        if !matched && batch[i].socket_context == g_rio_hs.sock_ctx && batch[i].request_context == 1 {
            matched = true;
            mres = batch[i];
        } else if !rio_hs_defer_push_rx(g_rio_hs.rx_cq, batch[i]) {
            defer_ok = false;
        }
    }
    return mres, matched, defer_ok;
}

inline fn rio_hs_stash_rx_result(mres: const RioResult&, dst: u8[:]) -> i32 {
    g_rio_hs.rx_inflight = false;
    if g_rio_hs.slab_quarantined && !g_rio_hs.tx_inflight && !g_rio_hs.corrupt {
        g_rio_hs.slab_quarantined = false;
    }
    if mres.status != 0 || mres.bytes_transferred == 0 {
        return 0;
    }
    let got = min(mres.bytes_transferred as i64, RIO_HS_BUF_SIZE);
    if got > 0 && got <= 4096 {
        g_rio_hs.rx_stash[..got].copy_from(g_rio_hs.hs_slab[..got]);
    }
    g_rio_hs.rx_stash_pos = 0;
    g_rio_hs.rx_stash_len = got;
    return rio_hs_copy_from_stash(dst);
}

inline fn rio_hs_ensure_rx_posted() -> bool {
    guard g_rio_hs.hs_buf_id != 0 else { return false; }
    if !g_rio_hs.rx_inflight {
        let rc = native_rio_post_recv(g_rio_hs.rq, g_rio_hs.hs_buf_id, 0, RIO_HS_BUF_SIZE, 1);
        guard rc == 0 else { return false; }
        g_rio_hs.rx_inflight = true;
    }
    return true;
}

fn rio_hs_poll_rx_once(sock_fd: i64, batch: RioResult[64]&, dst: u8[:]) -> i32, bool {
    guard g_rio_hs.active && !g_rio_hs.slab_quarantined && !g_rio_hs.corrupt &&
        g_rio_hs.fd == sock_fd else {
        return -1, true;
    }
    let space = RIO_HS_DEFER_CAP - g_rio_hs.def_rx.len;
    guard space > 0 else { return -1, true; }
    let cap = min(space, 64);
    guard cap > 0 && cap <= batch.len else { return -1, true; }
    let n = native_rio_dequeue_slice(g_rio_hs.rx_cq, batch[..cap]);
    if n == RIO_CORRUPT_CQ_RC {
        g_rio_hs.corrupt = true;
        g_rio_hs.slab_quarantined = true;
        g_rio_hs.active = false;
        return -1, true;
    }
    guard n > 0 else { return 0, false; }
    let mres, matched, defer_ok = rio_hs_scan_rx_batch(batch, min(n as i64, cap));
    if matched {
        return rio_hs_stash_rx_result(mres, dst), true;
    }
    if !defer_ok {
        return -1, true;
    }
    return 1, false;
}

// Blocking receive over Windows RIO during TLS server handshake.
fn rio_hs_recv(sock_fd: i64, dst: u8[:], timeout_ms: u32) -> i32 {
    guard dst.len > 0 else { return -1; }
    var wait_cq = 0 as u64;
    native_rio_hs_lock();
    if !rio_hs_is_active(sock_fd) {
        native_rio_hs_unlock();
        return -1;
    }
    if g_rio_hs.rx_stash_pos < g_rio_hs.rx_stash_len {
        let n = rio_hs_copy_from_stash(dst);
        native_rio_hs_unlock();
        return n;
    }
    if !rio_hs_ensure_rx_posted() {
        native_rio_hs_unlock();
        return -1;
    }
    wait_cq = g_rio_hs.rx_cq;
    native_rio_hs_unlock();

    let eff_ms: u64 = if timeout_ms > 0 { timeout_ms } else { 5000 };
    let deadline_ns = (clock_ns() as u64) + eff_ms * 1000000;
    var batch: RioResult[64] = [RioResult { .. }; 64];

    loop {
        native_rio_hs_lock();
        let rc, done = rio_hs_poll_rx_once(sock_fd, batch, dst);
        wait_cq = g_rio_hs.rx_cq;
        native_rio_hs_unlock();
        if done { return rc; }
        if rc > 0 { continue; }
        let now_ns = clock_ns() as u64;
        if now_ns >= deadline_ns { return -2; }
        let rem_ms = max(min((deadline_ns - now_ns) / 1000000, 0x7FFFFFFF), 1) as i32;
        let _ = rio_wait_cq(wait_cq, rem_ms);
    }
    return -1;
}

inline fn rio_hs_scan_tx_batch(batch: const RioResult[64]&, count: i64) -> i32 {
    var state: i32 = 0;
    let limit = min(max(count, 0), batch.len);
    for i in limit {
        guard i >= 0 && i < batch.len else { break; }
        if state == 0 && batch[i].socket_context == g_rio_hs.sock_ctx && batch[i].request_context == 2 {
            g_rio_hs.tx_inflight = false;
            if g_rio_hs.slab_quarantined && !g_rio_hs.rx_inflight && !g_rio_hs.corrupt {
                g_rio_hs.slab_quarantined = false;
            }
            state = if batch[i].status != 0 { -1 } else { 1 };
        } else if !rio_hs_defer_push_tx(g_rio_hs.tx_cq, batch[i]) {
            if state == 0 {
                state = -1;
            }
        }
    }
    return state;
}

inline fn rio_hs_poll_tx_cq_locked(sock_fd: i64, batch: RioResult[64]&, tx_cq_out: u64&) -> i32 {
    guard g_rio_hs.active && !g_rio_hs.slab_quarantined && !g_rio_hs.corrupt &&
        g_rio_hs.fd == sock_fd else {
        return -1;
    }
    let space = RIO_HS_DEFER_CAP - g_rio_hs.def_tx.len;
    guard space > 0 else { return -1; }
    let cap = min(space, 64);
    guard cap <= 64 else { return -1; }
    tx_cq_out = g_rio_hs.tx_cq;
    let n = native_rio_dequeue_slice(tx_cq_out, batch[..cap]);
    if n == RIO_CORRUPT_CQ_RC {
        g_rio_hs.corrupt = true;
        g_rio_hs.slab_quarantined = true;
        g_rio_hs.active = false;
        return -1;
    }
    guard n > 0 else { return 0; }
    let st = rio_hs_scan_tx_batch(batch, min(n as i64, cap));
    return if st < 0 { -1 } else if st > 0 { 1 } else { 2 };
}

inline fn rio_hs_wait_tx_completion(sock_fd: i64, batch: RioResult[64]&) -> bool {
    let deadline_ns = (clock_ns() as u64) + 5000000000;
    loop {
        native_rio_hs_lock();
        var tx_cq = 0 as u64;
        let rc = rio_hs_poll_tx_cq_locked(sock_fd, batch, tx_cq);
        native_rio_hs_unlock();
        if rc == 1 { return true; }
        if rc < 0 { return false; }
        if rc == 2 { continue; }
        let now_ns = clock_ns() as u64;
        if now_ns >= deadline_ns { return false; }
        let rem_ms = max(min((deadline_ns - now_ns) / 1000000, 0x7FFFFFFF), 1) as i32;
        let _ = rio_wait_cq(tx_cq, rem_ms);
    }
    return false;
}

// Blocking send over Windows RIO during TLS server handshake.
fn rio_hs_send(sock_fd: i64, data: const u8[:]) -> i32 {
    guard data.len > 0 else { return -1; }
    let data_len = data.len;
    var off:   i64           = 0;
    var batch: RioResult[64] = [RioResult { .. }; 64];

    while off < data_len {
        let chunk = min(data_len - off, RIO_HS_BUF_SIZE);
        let slab_end = 4096 + chunk;
        let data_end = off + chunk;
        guard off >= 0 && chunk > 0 && chunk <= 4096 &&
              off <= data_end && data_end <= data.len &&
              slab_end >= 4096 && slab_end <= g_rio_hs.hs_slab.len else {
            return -1;
        }
        native_rio_hs_lock();
        if !g_rio_hs.active || g_rio_hs.slab_quarantined || g_rio_hs.corrupt ||
           g_rio_hs.tx_inflight || sock_fd != g_rio_hs.fd || g_rio_hs.hs_buf_id == 0 {
            native_rio_hs_unlock();
            return -1;
        }
        g_rio_hs.hs_slab[4096..slab_end].copy_from(data[off..data_end]);
        let rc = native_rio_post_send(g_rio_hs.rq, g_rio_hs.hs_buf_id, 4096, chunk as u32, 2);
        if rc != 0 {
            native_rio_hs_unlock();
            return -1;
        }
        g_rio_hs.tx_inflight = true;
        native_rio_hs_unlock();
        guard rio_hs_wait_tx_completion(sock_fd, batch) else { return -1; }
        off += chunk;
    }
    return off as i32;
}

inline fn drain_deferred_queue(
    cq_id:       u64,
    def_q:       RioDeferredItem[..256]&,
    out_results: RioResult[..64]&,
) {
    guard def_q.len > 0 else { return; }
    var write_idx: i64 = 0;
    let total = def_q.len;
    for i in total {
        guard i >= 0 && i < def_q.len else { break; }
        let item = def_q[i];
        if item.cq_id == cq_id && out_results.len < 64 {
            if !rio_hs_check_retire_item(cq_id, item.res) {
                let _ = out_results.try_push(item.res);
            }
            continue;
        }
        if write_idx != i {
            let w_idx = write_idx;
            guard w_idx >= 0 && w_idx < def_q.len else { break; }
            def_q[w_idx] = item;
        }
        write_idx += 1;
    }
    def_q.resize(write_idx);
}

// Drains completed Windows RIO operations into a bounded `RioResult[..64]` slice.
// Returns `-1` if the CQ latched `RIO_CORRUPT_CQ`.
fn rio_drain_completions(cq_id: u64, out_results: RioResult[..64]&) -> i32 {
    guard cq_id != 0 else { return 0; }
    out_results.clear();
    native_rio_hs_lock();
    defer native_rio_hs_unlock();
    drain_deferred_queue(cq_id, g_rio_hs.def_rx, out_results);
    drain_deferred_queue(cq_id, g_rio_hs.def_tx, out_results);
    let rem = 64 - out_results.len;
    guard rem > 0 && rem <= 64 else { return out_results.len as i32; }
    var raw: RioResult[64] = [RioResult { .. }; 64];
    let n = native_rio_dequeue_slice(cq_id, raw[..rem]);
    guard n >= 0 else {
        if g_rio_hs.slab_quarantined &&
           (cq_id == g_rio_hs.quarantined_rx_cq || cq_id == g_rio_hs.quarantined_tx_cq) {
            g_rio_hs.corrupt = true;
        }
        return -1;
    }
    guard n > 0 else { return out_results.len as i32; }
    let count = min(n as i64, rem);
    guard count <= 64 else { return out_results.len as i32; }
    for i in count {
        if rio_hs_check_retire_item(cq_id, raw[i]) {
            continue;
        }
        let _ = out_results.try_push(raw[i]);
    }
    return out_results.len as i32;
}

// Atomically drains completed Windows RIO entries or arms `RIONotify` + waits up to `timeout_ms`.
// Returns `-1` if the CQ latched `RIO_CORRUPT_CQ`.
fn rio_drain_or_wait_completions(
    cq_id:       u64,
    out_results: RioResult[..64]&,
    timeout_ms:  i32,
) -> i32 {
    guard cq_id != 0 else { return 0; }
    out_results.clear();
    // Defense(rio-hs-unlocked-read): Guard deferred-queue and slab_quarantined checks
    // with native_rio_hs_lock() (never held across native_rio_dequeue_or_wait) so
    // handshake completions cannot bypass rio_hs_check_retire_item.
    native_rio_hs_lock();
    drain_deferred_queue(cq_id, g_rio_hs.def_rx, out_results);
    drain_deferred_queue(cq_id, g_rio_hs.def_tx, out_results);
    native_rio_hs_unlock();
    if out_results.len > 0 {
        return out_results.len as i32;
    }
    var raw: RioResult[64] = [RioResult { .. }; 64];
    let n = native_rio_dequeue_or_wait(cq_id, raw[..], timeout_ms);
    if n < 0 {
        native_rio_hs_lock();
        if g_rio_hs.slab_quarantined &&
           (cq_id == g_rio_hs.quarantined_rx_cq || cq_id == g_rio_hs.quarantined_tx_cq) {
            g_rio_hs.corrupt = true;
        }
        native_rio_hs_unlock();
        return -1;
    }
    guard n > 0 else { return 0; }
    let count = min(n as i64, 64);
    guard count <= 64 else { return 0; }
    native_rio_hs_lock();
    defer native_rio_hs_unlock();
    for i in count {
        if rio_hs_check_retire_item(cq_id, raw[i]) {
            continue;
        }
        let _ = out_results.try_push(raw[i]);
    }
    return out_results.len as i32;
}
