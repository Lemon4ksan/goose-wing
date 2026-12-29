// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Lean OS Reactor Event Loop (epoll / io_uring / portable) ===
//
// Module map:
//   LoopConfig -> bind_loop_listener (SO_REUSEPORT, TCP_NODELAY, backlog=4096)
//              -> run_loop_on_listener<Ctx>
//                   -> H1LoopState (Goose-owned conn table, O(1) LRU, pooled RX/TX slabs, drain FSM)
//                   -> thin OS syscall poll (WSAPoll/poll | epoll_wait | io_uring PBUF_RING)
//                   -> ctx.on_conn_data(rx, tx, now_sec) (monomorphized Goose hook)
//                   -> inline send_nb or batched IORING_OP_SEND + RX-tail/TX-pending buffering
//
// Usage:
//   let cfg = wing_h1::LoopConfig { host: "0.0.0.0", port: 8080, .. };
//   let rc = wing_h1::serve_loop(cfg, worker_ctx);

// Zero-dependency single-worker reactor event loop for wing_h1.
// Connection tables, RX/TX pending slabs, LRU idle sweeping, and graceful drain live
// in 0-BCE Goose; C shims provide only thin OS syscall glue.
namespace wing_h1;

import std;

extern fn native_loop_install_signals() -> i32 = "wing_h1_loop_install_signals";
extern fn native_loop_request_stop() = "wing_h1_loop_request_stop";
extern fn native_loop_reset_stop() = "wing_h1_loop_reset_stop";
extern fn native_loop_stop_requested() -> i32 = "wing_h1_loop_stop_requested";
extern fn native_loop_pin_cpu(cpu_id: i32) -> i32 = "wing_h1_loop_pin_cpu";
extern fn native_loop_now(out_rt_sec: i64&, out_mono_ms: i64&) = "wing_h1_loop_now";
extern fn native_loop_bind_listener(
    host:       const u8[:],
    port:       u16,
    backlog:    i32,
    reuse_port: i32,
) -> i64 = "wing_h1_loop_bind_listener";
extern fn native_loop_listener_port(lis_fd: i64) -> u16 = "wing_h1_loop_listener_port";
extern fn native_loop_close_listener(fd: i64) = "wing_h1_loop_close_listener";
extern fn native_loop_backend_available(backend: i32) -> i32 = "wing_h1_loop_backend_available";
extern fn native_loop_accept_nb(lis_fd: i64, tcp_nodelay: i32) -> i64 = "wing_h1_loop_accept_nb";
extern fn native_loop_recv_nb(fd: i64, dst: u8[:]) -> i32 = "wing_h1_loop_recv_nb";
extern fn native_loop_send_nb(fd: i64, src: const u8[:], send_more: i32) -> i32 = "wing_h1_loop_send_nb";
extern fn native_loop_poll_fds(
    fds:        const i64[:],
    ev_io:      u8[:],
    nfds:       i32,
    timeout_ms: i32,
) -> i32 = "wing_h1_loop_poll_fds";
extern fn native_loop_ep_create(lis_fd: i64, tcp_nodelay: i32) -> i64 = "wing_h1_loop_ep_create";
extern fn native_loop_ep_ctl(
    epfd:    i64,
    op:      i32,
    fd:      i64,
    ev_mask: u8,
    slot:    i32,
) -> i32 = "wing_h1_loop_ep_ctl";
extern fn native_loop_ep_wait(
    epfd:       i64,
    out_slots:  i32[:],
    out_events: u8[:],
    timeout_ms: i32,
) -> i32 = "wing_h1_loop_ep_wait";
extern fn native_uring_create(
    lis_fd:          i64,
    max_conns:       i32,
    ring_entries:    u32,
    pbuf_entries:    u32,
    pbuf_size:       u32,
    tcp_nodelay:     i32,
    out_inline_send: i32&,
) -> u64 = "wing_h1_uring_create";
extern fn native_uring_destroy(handle: u64) = "wing_h1_uring_destroy";
extern fn native_uring_bind_slot(handle: u64, slot: i32, fd: i64) -> i32 = "wing_h1_uring_bind_slot";
extern fn native_uring_poll(
    handle:     u64,
    out_kinds:  u8[:],
    out_slots:  i32[:],
    out_aux:    i32[:],
    timeout_ms: i32,
) -> i32 = "wing_h1_uring_poll";
extern fn native_uring_take_rx(handle: u64, rx_idx: i32, dst: u8[:]) -> i32 = "wing_h1_uring_take_rx";
extern fn native_uring_submit_send(handle: u64, slot: i32, data: const u8[:]) -> i32 = "wing_h1_uring_submit_send";
extern fn native_uring_close_slot(handle: u64, slot: i32) -> i32 = "wing_h1_uring_close_slot";
extern fn native_uring_stop_accept(handle: u64) = "wing_h1_uring_stop_accept";

const LOOP_POLL_BATCH:      i64 = 256;
const LOOP_FAST_RX_CAP:     i64 = 16384;
const LOOP_FAST_TX_CAP:     i64 = 16384;
const LOOP_POLL_TIMEOUT_MS: i32 = 250;
const LOOP_COMMIT_CLOSE:    i32 = 1;
const LOOP_COMMIT_MORE:     i32 = 2;

const LOOP_EV_IN:    u8 = 1;
const LOOP_EV_OUT:   u8 = 2;
const LOOP_EV_ERR:   u8 = 4;
const LOOP_EV_HUP:   u8 = 8;
const LOOP_EV_RDHUP: u8 = 16;

const LOOP_EP_ADD: i32 = 1;
const LOOP_EP_MOD: i32 = 2;
const LOOP_EP_DEL: i32 = 3;

const LOOP_UEV_ACCEPT:    u8 = 1;
const LOOP_UEV_RECV:      u8 = 2;
const LOOP_UEV_EOF:       u8 = 3;
const LOOP_UEV_ERR:       u8 = 4;
const LOOP_UEV_SEND_DONE: u8 = 5;
const LOOP_UEV_CLOSED:    u8 = 6;

const CONN_F_IN_USE:           u8  = 1;
const CONN_F_WANT_OUT:         u8  = 2;
const CONN_F_NO_IN:            u8  = 4;
const CONN_F_CLOSE_AFTER_SEND: u8  = 8;
const CONN_F_SEND_ACTIVE:      u8  = 16;
const CONN_F_CLOSING:          u8  = 32;
const CONN_MAX_PENDING_TX:     i64 = 16777216;
const CONN_MAX_HARD_CAP:       i32 = 1048576;

// OS reactor backend selector for LoopConfig.
// LoopConfig defaults to Auto; H1LoopState defaults to Portable until init_loop_backend succeeds.
// Variant order matches native_loop_backend_available codes (0=Auto, 1=Epoll, 2=IoUring, 3=Portable).
enum LoopBackend {
    // Probe IoUring, then Epoll, then Portable, selecting the first backend available at runtime.
    Auto,
    // Require Linux epoll. Initialization returns false if epoll is unavailable.
    Epoll,
    // Require Linux io_uring with provided buffer rings. Initialization returns false if unavailable.
    IoUring,
    // Require portable poll/WSAPoll readiness loop.
    Portable,
}

// Configuration for one independent worker reactor loop.
struct LoopConfig {
    host:             const u8[:] = "0.0.0.0",
    port:             u16         = 8080,
    backlog:          i32         = 4096,
    workers:          i32         = 1,
    backend:          LoopBackend = LoopBackend.Auto,
    idle_timeout_ms:  u32         = 60000,
    drain_timeout_ms: u32         = 2000,
    max_conns:        i32         = 4096,
    max_rx_bytes:     i64         = 10493952,
    max_tx_bytes:     i64         = 16777216,
    ring_entries:     u32         = 512,
    pbuf_entries:     u32         = 64,
    pbuf_size:        u32         = 4096,
    pin_cpu:          i32         = -1,
    reuse_port:       bool        = true,
    tcp_nodelay:      bool        = true,
}

fn loop_backend_code(b: LoopBackend) -> i32 {
    return match b {
        Auto => 0,
        Epoll => 1,
        IoUring => 2,
        Portable => 3,
    };
}

// Returns true when `backend` is compiled in and permitted by the running kernel.
fn loop_backend_available(backend: LoopBackend) -> bool {
    return native_loop_backend_available(loop_backend_code(backend)) != 0;
}

// Installs SIGINT/SIGTERM stop flags and ignores SIGPIPE once per process.
fn install_loop_signals() {
    let _ = native_loop_install_signals();
}

// Requests graceful drain across all active worker loops.
fn request_loop_stop() {
    native_loop_request_stop();
}

// Clears the process stop flag before starting a new loop in tests.
fn reset_loop_stop() {
    native_loop_reset_stop();
}

// Returns true when a stop signal or `request_loop_stop()` has fired.
fn loop_stop_requested() -> bool {
    return native_loop_stop_requested() != 0;
}

// Pins the calling worker thread to `cpu_id` on Linux (no-op on other OSes).
fn loop_pin_cpu(cpu_id: i32) -> bool {
    return native_loop_pin_cpu(cpu_id) == 0;
}

// Binds a non-blocking TCP listener socket with optional SO_REUSEPORT and TCP_NODELAY.
// Returns a positive fd on success, or a negative errno code on failure.
fn bind_loop_listener(
    host:       const u8[:],
    port:       u16,
    backlog:    i32  = 4096,
    reuse_port: bool = true,
) -> i64 {
    let rp: i32 = if reuse_port { 1 } else { 0 };
    return native_loop_bind_listener(host, port, backlog, rp);
}

// Returns the bound local TCP port for `lis_fd`, or 0 on error.
fn loop_listener_port(lis_fd: i64) -> u16 {
    return native_loop_listener_port(lis_fd);
}

// Idempotently closes a listener fd returned by `bind_loop_listener` and resets it to `-1`.
fn close_loop_listener(lis_fd: i64&) {
    if lis_fd >= 0 {
        native_loop_close_listener(lis_fd);
        lis_fd = -1;
    }
}

// ---- Goose-Owned Connection Table, Pooled RX/TX Arena & LRU -----------------

struct H1BufSpan {
    off: i32 = 0,
    cap: i32 = 0,
}

struct H1LoopConn {
    fd:              i64 = -1,
    last_active_sec: i64 = 0,
    rx_off:          i32 = -1,
    rx_len:          i32 = 0,
    rx_cap:          i32 = 0,
    tx_off:          i32 = -1,
    tx_pos:          i32 = 0,
    tx_len:          i32 = 0,
    tx_cap:          i32 = 0,
    lru_prev:        i32 = -1,
    lru_next:        i32 = -1,
    free_next:       i32 = -1,
    flags:           u8  = 0,
}

root struct H1LoopState {
    backend:           LoopBackend     = LoopBackend.Portable,
    lis_fd:            i64             = -1,
    epfd:              i64             = -1,
    uring_handle:      u64             = 0,
    inline_send:       bool            = true,
    tcp_nodelay:       i32             = 1,
    max_conns:         i32             = 4096,
    max_rx_bytes:      i64             = 10493952,
    max_tx_bytes:      i64             = 16777216,
    idle_timeout_sec:  i64             = 60,
    drain_timeout_ms:  i64             = 2000,
    drain_deadline_ms: i64             = 0,
    now_rt_sec:        i64             = 0,
    now_mono_ms:       i64             = 0,
    now_mono_sec:      i64             = 0,
    last_sweep_sec:    i64             = 0,
    free_head:         i32             = -1,
    active_head:       i32             = -1,
    active_tail:       i32             = -1,
    active_count:      i32             = 0,
    stopping:          bool            = false,
    drain_started:     bool            = false,
    conns:             H1LoopConn[>..] = [],
    buf_mem:           u8[>..]         = [],
    buf_free:          H1BufSpan[>..<] = [],
    poll_fds:          i64[>..]        = [],
    poll_ev:           u8[>..]         = [],
    poll_slots:        i32[>..]        = [],
    rx_over:           u8[>..]         = [],
    tx_over:           u8[>..]         = [],
}

inline fn loop_refresh_clock(st: H1LoopState&) {
    var rt: i64 = 0;
    var mn: i64 = 0;
    native_loop_now(rt, mn);
    st.now_rt_sec = rt;
    st.now_mono_ms = mn;
    st.now_mono_sec = mn / 1000;
}

inline fn span_alloc_cap(need: i64) -> i64 {
    var cap: i64 = 4096;
    while cap < need && cap < 0x1FFFFFFF {
        cap *= 2;
    }
    return if cap < need { need } else { cap };
}

fn buf_free_span(st: H1LoopState&, off: i32&, cap: i32&) {
    if off >= 0 && cap > 0 && st.buf_free.len < 512 {
        st.buf_free.push(H1BufSpan { off: off, cap: cap });
    }
    off = -1;
    cap = 0;
}

fn buf_alloc_span(st: H1LoopState&, need: i64) -> i32, i32, bool {
    guard need > 0 && need <= 0x3FFFFFFF else { return -1, 0, false; }
    var best_i:   i64 = -1;
    var best_cap: i64 = 0x7FFFFFFF;
    for i in st.buf_free.len {
        let sc = st.buf_free[i].cap as i64;
        if sc >= need && sc < best_cap {
            best_cap = sc;
            best_i = i;
        }
    }
    if best_i >= 0 && best_i < st.buf_free.len {
        let sp = st.buf_free[best_i];
        let last = st.buf_free.len - 1;
        if best_i != last && last >= 0 && last < st.buf_free.len {
            st.buf_free[best_i] = st.buf_free[last];
        }
        let _ = st.buf_free.pop();
        return sp.off, sp.cap, true;
    }
    let cap = span_alloc_cap(need);
    let cur = st.buf_mem.len;
    guard cap > 0 && cur <= 0x7FFFFFFF - cap else { return -1, 0, false; }
    st.buf_mem.resize(cur + cap, 0);
    return cur as i32, cap as i32, true;
}

fn buf_reserve_span(
    st:      H1LoopState&,
    off:     i32&,
    cur_len: i32,
    cap:     i32&,
    need:    i64,
) -> bool {
    if off >= 0 && cap >= need {
        return true;
    }
    let noff, ncap, ok = buf_alloc_span(st, need);
    guard ok else { return false; }
    let n_off = noff as i64;
    let o_off = off as i64;
    let copy_n = cur_len as i64;
    if copy_n > 0 && o_off >= 0 && o_off + copy_n <= st.buf_mem.len &&
        n_off >= 0 && n_off + copy_n <= st.buf_mem.len {
        st.buf_mem[n_off..(n_off + copy_n)].copy_from(st.buf_mem[o_off..(o_off + copy_n)]);
    }
    buf_free_span(st, off, cap);
    off = noff;
    cap = ncap;
    return true;
}

inline fn conn_release_rx(st: H1LoopState&, slot: i64) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    var roff = st.conns[slot].rx_off;
    var rcap = st.conns[slot].rx_cap;
    st.conns[slot].rx_off = -1;
    st.conns[slot].rx_len = 0;
    st.conns[slot].rx_cap = 0;
    buf_free_span(st, roff, rcap);
}

inline fn conn_release_tx(st: H1LoopState&, slot: i64) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    var toff = st.conns[slot].tx_off;
    var tcap = st.conns[slot].tx_cap;
    st.conns[slot].tx_off = -1;
    st.conns[slot].tx_pos = 0;
    st.conns[slot].tx_len = 0;
    st.conns[slot].tx_cap = 0;
    buf_free_span(st, toff, tcap);
}

fn conn_store_rx_tail(st: H1LoopState&, slot: i64, tail: const u8[:]) -> bool {
    guard slot >= 0 && slot < st.conns.len else { return false; }
    if tail.len == 0 {
        conn_release_rx(st, slot);
        return true;
    }
    guard tail.len <= st.max_rx_bytes else { return false; }
    var roff = st.conns[slot].rx_off;
    var rcap = st.conns[slot].rx_cap;
    guard buf_reserve_span(st, roff, 0, rcap, tail.len) else { return false; }
    st.conns[slot].rx_off = roff;
    st.conns[slot].rx_cap = rcap;
    let dst_off = roff as i64;
    guard dst_off >= 0 && dst_off + tail.len <= st.buf_mem.len else { return false; }
    st.buf_mem[dst_off..(dst_off + tail.len)].copy_from(tail);
    st.conns[slot].rx_len = tail.len as i32;
    return true;
}

fn conn_append_tx(st: H1LoopState&, slot: i64, src: const u8[:]) -> bool {
    guard slot >= 0 && slot < st.conns.len else { return false; }
    if src.len == 0 { return true; }
    let tpos = st.conns[slot].tx_pos as i64;
    var tlen = st.conns[slot].tx_len as i64;
    var toff = st.conns[slot].tx_off;
    var tcap = st.conns[slot].tx_cap;
    if tpos > 0 && tlen > tpos && toff >= 0 {
        let rem = tlen - tpos;
        let base = toff as i64;
        if base + tpos + rem <= st.buf_mem.len {
            st.buf_mem[base..(base + rem)].copy_from(st.buf_mem[(base + tpos)..(base + tpos + rem)]);
        }
        st.conns[slot].tx_pos = 0;
        st.conns[slot].tx_len = rem as i32;
        tlen = rem;
    } else if tpos >= tlen {
        st.conns[slot].tx_pos = 0;
        st.conns[slot].tx_len = 0;
        tlen = 0;
    }
    guard tlen >= 0 && src.len <= CONN_MAX_PENDING_TX - tlen else { return false; }
    let need = tlen + src.len;
    guard buf_reserve_span(st, toff, tlen as i32, tcap, need) else { return false; }
    st.conns[slot].tx_off = toff;
    st.conns[slot].tx_cap = tcap;
    let dst_off: i64 = toff + tlen;
    guard dst_off >= 0 && dst_off + src.len <= st.buf_mem.len else { return false; }
    st.buf_mem[dst_off..(dst_off + src.len)].copy_from(src);
    st.conns[slot].tx_len = need as i32;
    return true;
}

fn lru_remove(st: H1LoopState&, slot: i64) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    let prev = st.conns[slot].lru_prev;
    let next = st.conns[slot].lru_next;
    let prev_i = prev as i64;
    let next_i = next as i64;
    if prev_i >= 0 && prev_i < st.conns.len {
        st.conns[prev_i].lru_next = next;
    } else if st.active_head == (slot as i32) {
        st.active_head = next;
    }
    if next_i >= 0 && next_i < st.conns.len {
        st.conns[next_i].lru_prev = prev;
    } else if st.active_tail == (slot as i32) {
        st.active_tail = prev;
    }
    st.conns[slot].lru_prev = -1;
    st.conns[slot].lru_next = -1;
}

fn lru_push_tail(st: H1LoopState&, slot: i64) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    let tail = st.active_tail;
    st.conns[slot].lru_prev = tail;
    st.conns[slot].lru_next = -1;
    let tail_i = tail as i64;
    if tail_i >= 0 && tail_i < st.conns.len {
        st.conns[tail_i].lru_next = slot as i32;
    } else {
        st.active_head = slot as i32;
    }
    st.active_tail = slot as i32;
}

inline fn lru_touch(st: H1LoopState&, slot: i64) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    if st.conns[slot].last_active_sec == st.now_mono_sec { return; }
    st.conns[slot].last_active_sec = st.now_mono_sec;
    if st.active_tail == (slot as i32) { return; }
    lru_remove(st, slot);
    lru_push_tail(st, slot);
}

fn alloc_conn_slot(st: H1LoopState&, fd: i64) -> i32 {
    var slot_i: i64 = -1;
    if st.free_head >= 0 && st.free_head < st.conns.len {
        slot_i = st.free_head;
        st.free_head = st.conns[slot_i].free_next;
    } else if st.conns.len < st.max_conns {
        slot_i = st.conns.len;
        st.conns.push(H1LoopConn { .. });
    }
    guard slot_i >= 0 && slot_i < st.conns.len else { return -1; }
    st.conns[slot_i] = H1LoopConn {
        fd:              fd,
        last_active_sec: st.now_mono_sec,
        flags:           CONN_F_IN_USE,
        ..
    };
    lru_push_tail(st, slot_i);
    st.active_count += 1;
    return slot_i as i32;
}

fn release_conn_slot_local(st: H1LoopState&, slot: i64, close_fd: bool) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    guard (st.conns[slot].flags & CONN_F_IN_USE) != 0 else { return; }
    lru_remove(st, slot);
    conn_release_rx(st, slot);
    conn_release_tx(st, slot);
    let fd = st.conns[slot].fd;
    if close_fd && fd >= 0 {
        native_loop_close_listener(fd);
    }
    st.conns[slot] = H1LoopConn { free_next: st.free_head, .. };
    st.free_head = slot as i32;
    if st.active_count > 0 { st.active_count -= 1; }
    if st.active_count == 0 && st.buf_mem.len > 65536 {
        st.buf_mem.clear();
        st.buf_free.clear();
    }
}

fn ep_sync_conn_mask(st: H1LoopState&, slot: i64, want_out: bool) {
    guard st.backend == LoopBackend.Epoll && slot >= 0 && slot < st.conns.len else { return; }
    let c .= st.conns[slot];
    guard (c.flags & CONN_F_IN_USE) != 0 && c.fd >= 0 else { return; }
    let want_no_in = (c.flags & CONN_F_CLOSE_AFTER_SEND) != 0;
    let cur_out = (c.flags & CONN_F_WANT_OUT) != 0;
    let cur_no_in = (c.flags & CONN_F_NO_IN) != 0;
    if cur_out == want_out && cur_no_in == want_no_in { return; }
    var mask: u8 = 0;
    if !want_no_in { mask |= LOOP_EV_IN; }
    if want_out { mask |= LOOP_EV_OUT; }
    if native_loop_ep_ctl(st.epfd, LOOP_EP_MOD, c.fd, mask, slot as i32) == 0 {
        if want_out { c.flags |= CONN_F_WANT_OUT; } else { c.flags &= ~CONN_F_WANT_OUT; }
        if want_no_in { c.flags |= CONN_F_NO_IN; } else { c.flags &= ~CONN_F_NO_IN; }
    }
}

fn close_conn_any(st: H1LoopState&, slot: i64) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    guard (st.conns[slot].flags & CONN_F_IN_USE) != 0 else { return; }
    if st.backend == LoopBackend.IoUring {
        st.conns[slot].flags |= CONN_F_CLOSING;
        conn_release_rx(st, slot);
        conn_release_tx(st, slot);
        if native_uring_close_slot(st.uring_handle, slot as i32) != 0 {
            release_conn_slot_local(st, slot, false);
        }
        return;
    }
    if st.backend == LoopBackend.Epoll && st.conns[slot].fd >= 0 {
        let _ = native_loop_ep_ctl(st.epfd, LOOP_EP_DEL, st.conns[slot].fd, 0, slot as i32);
    }
    release_conn_slot_local(st, slot, true);
}

inline fn conn_has_pending_tx(c: const H1LoopConn&) -> bool {
    return c.tx_len > c.tx_pos || (c.flags & CONN_F_SEND_ACTIVE) != 0;
}

fn close_when_tx_drained(st: H1LoopState&, slot: i64) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    guard (st.conns[slot].flags & CONN_F_IN_USE) != 0 else { return; }
    if conn_has_pending_tx(st.conns[slot]) {
        st.conns[slot].flags |= CONN_F_CLOSE_AFTER_SEND;
        ep_sync_conn_mask(st, slot, true);
        return;
    }
    close_conn_any(st, slot);
}

fn sweep_idle_conns(st: H1LoopState&) {
    guard st.idle_timeout_sec > 0 && st.now_mono_sec != st.last_sweep_sec else { return; }
    st.last_sweep_sec = st.now_mono_sec;
    var slot_i = st.active_head as i64;
    for _ in st.conns.len {
        guard slot_i >= 0 && slot_i < st.conns.len else { break; }
        let next_i = st.conns[slot_i].lru_next as i64;
        if st.now_mono_sec - st.conns[slot_i].last_active_sec < st.idle_timeout_sec {
            break;
        }
        if (st.conns[slot_i].flags & CONN_F_CLOSING) == 0 {
            close_conn_any(st, slot_i);
        }
        slot_i = next_i;
    }
}

fn begin_graceful_drain(st: H1LoopState&) {
    guard !st.drain_started else { return; }
    st.drain_started = true;
    st.stopping = true;
    st.drain_deadline_ms = st.now_mono_ms + st.drain_timeout_ms;
    if st.backend == LoopBackend.Epoll && st.epfd >= 0 && st.lis_fd >= 0 {
        let _ = native_loop_ep_ctl(st.epfd, LOOP_EP_DEL, st.lis_fd, 0, -1);
    } else if st.backend == LoopBackend.IoUring && st.uring_handle != 0 {
        native_uring_stop_accept(st.uring_handle);
    }
    var slot_i = st.active_head as i64;
    for _ in st.conns.len {
        guard slot_i >= 0 && slot_i < st.conns.len else { break; }
        let next_i = st.conns[slot_i].lru_next as i64;
        if !conn_has_pending_tx(st.conns[slot_i]) {
            close_conn_any(st, slot_i);
        } else {
            st.conns[slot_i].flags |= CONN_F_CLOSE_AFTER_SEND;
            ep_sync_conn_mask(st, slot_i, true);
        }
        slot_i = next_i;
    }
}

fn check_stop_and_drain_done(st: H1LoopState&) -> bool {
    if native_loop_stop_requested() != 0 && !st.drain_started {
        loop_refresh_clock(st);
        begin_graceful_drain(st);
    }
    return st.drain_started && (st.active_count == 0 || st.now_mono_ms >= st.drain_deadline_ms);
}

// ---- TX Flush & Commit Logic (Shared Across Portable / Epoll / io_uring) ----

fn flush_readiness_tx(st: H1LoopState&, slot: i64, allow_close: bool) -> i32 {
    guard slot >= 0 && slot < st.conns.len else { return -1; }
    let fd = st.conns[slot].fd;
    let base = st.conns[slot].tx_off as i64;
    var pos = st.conns[slot].tx_pos as i64;
    let tlen = st.conns[slot].tx_len as i64;
    guard base >= 0 && pos >= 0 && tlen >= pos && base + tlen <= st.buf_mem.len else {
        close_conn_any(st, slot);
        return -1;
    }
    while pos < tlen {
        let n = native_loop_send_nb(fd, st.buf_mem[(base + pos)..(base + tlen)], 0);
        if n > 0 {
            pos += n;
            continue;
        }
        st.conns[slot].tx_pos = pos as i32;
        if n == -2 {
            ep_sync_conn_mask(st, slot, true);
            return 0;
        }
        close_conn_any(st, slot);
        return -1;
    }
    conn_release_tx(st, slot);
    ep_sync_conn_mask(st, slot, false);
    if allow_close && (st.conns[slot].flags & CONN_F_CLOSE_AFTER_SEND) != 0 {
        close_conn_any(st, slot);
        return 1;
    }
    return 0;
}

fn uring_pump_pending_tx(st: H1LoopState&, slot: i64) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    let c .= st.conns[slot];
    guard (c.flags & CONN_F_IN_USE) != 0 && (c.flags & CONN_F_CLOSING) == 0 else { return; }
    if c.tx_len > c.tx_pos {
        let base = c.tx_off as i64;
        let pos = c.tx_pos as i64;
        let tlen = c.tx_len as i64;
        guard base >= 0 && pos >= 0 && tlen > pos && base + tlen <= st.buf_mem.len else {
            close_conn_any(st, slot);
            return;
        }
        let rc = native_uring_submit_send(st.uring_handle, slot as i32, st.buf_mem[(base + pos)..(base + tlen)]);
        conn_release_tx(st, slot);
        if rc != 0 {
            close_conn_any(st, slot);
            return;
        }
        st.conns[slot].flags |= CONN_F_SEND_ACTIVE;
        return;
    }
    if (c.flags & CONN_F_CLOSE_AFTER_SEND) != 0 {
        close_conn_any(st, slot);
    }
}

// Sends as much of `tx_data` inline as possible without blocking.
// Returns (bytes_sent, status): 0 = complete, -2 = would block at `off`, -1 = fatal error.
fn send_nb_inline(fd: i64, tx_data: const u8[:], send_more: i32) -> i64, i32 {
    let total = tx_data.len;
    var off: i64 = 0;
    while off < total {
        let n = native_loop_send_nb(fd, tx_data[off..total], send_more);
        if n > 0 {
            off += n;
            continue;
        }
        return off, if n == -2 { -2 } else { -1 };
    }
    return off, 0;
}

fn send_inline_or_queue_readiness(
    st:           H1LoopState&,
    slot:         i64,
    tx_data:      const u8[:],
    send_more:    i32,
    should_close: bool,
) -> i32 {
    guard slot >= 0 && slot < st.conns.len else { return -1; }
    if st.conns[slot].tx_len > st.conns[slot].tx_pos {
        guard conn_append_tx(st, slot, tx_data) else {
            close_conn_any(st, slot);
            return -1;
        }
        if should_close { st.conns[slot].flags |= CONN_F_CLOSE_AFTER_SEND; }
        return flush_readiness_tx(st, slot, send_more == 0);
    }
    let off, status = send_nb_inline(st.conns[slot].fd, tx_data, send_more);
    if status == 0 { return 0; }
    if status == -2 && off >= 0 && off <= tx_data.len && conn_append_tx(st, slot, tx_data[off..]) {
        if should_close { st.conns[slot].flags |= CONN_F_CLOSE_AFTER_SEND; }
        ep_sync_conn_mask(st, slot, true);
        return 0;
    }
    close_conn_any(st, slot);
    return -1;
}

fn send_inline_or_queue_uring(
    st:        H1LoopState&,
    slot:      i64,
    tx_data:   const u8[:],
    send_more: i32,
) -> i32 {
    guard slot >= 0 && slot < st.conns.len else { return -1; }
    if conn_has_pending_tx(st.conns[slot]) {
        guard conn_append_tx(st, slot, tx_data) else {
            close_conn_any(st, slot);
            return -1;
        }
        return 0;
    }
    var rem = tx_data;
    if st.inline_send {
        let off, status = send_nb_inline(st.conns[slot].fd, tx_data, send_more);
        if status == 0 { return 0; }
        guard status == -2 && off >= 0 && off <= tx_data.len else {
            close_conn_any(st, slot);
            return -1;
        }
        rem = tx_data[off..];
    }
    guard native_uring_submit_send(st.uring_handle, slot as i32, rem) == 0 else {
        close_conn_any(st, slot);
        return -1;
    }
    st.conns[slot].flags |= CONN_F_SEND_ACTIVE;
    return 0;
}

fn dispatch_conn_tx(
    st:           H1LoopState&,
    slot:         i64,
    tx_data:      const u8[:],
    send_more:    i32,
    should_close: bool,
) -> i32 {
    guard tx_data.len > 0 else { return 0; }
    if st.backend == LoopBackend.IoUring {
        return send_inline_or_queue_uring(st, slot, tx_data, send_more);
    }
    return send_inline_or_queue_readiness(st, slot, tx_data, send_more, should_close);
}

fn commit_conn_turn(
    st:           H1LoopState&,
    slot:         i64,
    rx_tail:      const u8[:],
    tx_data:      const u8[:],
    commit_flags: i32,
) -> i32 {
    guard slot >= 0 && slot < st.conns.len && (st.conns[slot].flags & CONN_F_IN_USE) != 0 else {
        return 0;
    }
    let close_req = (commit_flags & LOOP_COMMIT_CLOSE) != 0;
    let send_more = !close_req && (commit_flags & LOOP_COMMIT_MORE) != 0;
    let should_close = close_req || (!send_more && (st.conns[slot].flags & CONN_F_CLOSE_AFTER_SEND) != 0);
    if should_close {
        conn_release_rx(st, slot);
    } else if !conn_store_rx_tail(st, slot, rx_tail) {
        close_conn_any(st, slot);
        return -1;
    }
    let sm_i: i32 = if send_more { 1 } else { 0 };
    let rc = dispatch_conn_tx(st, slot, tx_data, sm_i, should_close);
    if rc != 0 { return rc; }
    if should_close {
        close_when_tx_drained(st, slot);
    }
    return 0;
}

// ---- Turn Dispatch & Overflow Scratch ---------------------------------------

inline fn grow_tx_scratch(tx_over: u8[>..]&, max_tx_bytes: i64) -> bool {
    let cur = tx_over.len;
    guard cur < max_tx_bytes else { return false; }
    let target = if cur < 65536 {
        min(65536, max_tx_bytes)
    } else if cur <= max_tx_bytes / 2 {
        cur * 2
    } else {
        max_tx_bytes
    };
    guard target > cur else { return false; }
    tx_over.resize(target, 0);
    return true;
}

// Control outcome returned by run_conn_turn to drive the dispatch_conn_rx loop.
enum ConnTurnResult {
    // Turn finished: connection closed, RX tail saved for later reads, or all RX bytes consumed.
    Done,
    // Part of rx_cur was consumed and flushed with LOOP_COMMIT_MORE; advance rx_off and keep parsing.
    Continue,
    // Handler requested a larger TX buffer; retry with st.tx_over (growing up to st.max_tx_bytes).
    NeedMoreTx,
}

fn run_conn_turn<Ctx>(
    st:      H1LoopState&,
    slot:    i64,
    rx_cur:  const u8[:],
    tx_cur:  u8[:],
    now_sec: i64,
    ctx:     Ctx&,
) -> i64, ConnTurnResult {
    let consumed, tx_len, should_close, need_more_tx = ctx.on_conn_data(rx_cur, tx_cur, now_sec);
    if need_more_tx {
        return 0, ConnTurnResult.NeedMoreTx;
    }
    let safe_tx = if tx_len > 0 && tx_len <= tx_cur.len { tx_cur[..tx_len] } else { "" };
    if should_close {
        let _ = commit_conn_turn(st, slot, "", safe_tx, LOOP_COMMIT_CLOSE);
        return 0, ConnTurnResult.Done;
    }
    if consumed <= 0 || consumed > rx_cur.len {
        let _ = commit_conn_turn(st, slot, rx_cur, safe_tx, 0);
        return 0, ConnTurnResult.Done;
    }
    if consumed >= rx_cur.len {
        let _ = commit_conn_turn(st, slot, "", safe_tx, 0);
        return consumed, ConnTurnResult.Done;
    }
    if safe_tx.len > 0 {
        let rc = commit_conn_turn(st, slot, "", safe_tx, LOOP_COMMIT_MORE);
        guard rc == 0 else { return 0, ConnTurnResult.Done; }
    }
    return consumed, ConnTurnResult.Continue;
}

// Invokes `ctx.on_conn_data(rx, tx, now_sec)` with automatic TX overflow retry and
// partial pipelined batch flushing. Ignores `consumed` when `should_close` is true.
fn dispatch_conn_rx<Ctx>(
    st:      H1LoopState&,
    slot:    i64,
    rx_all:  const u8[:],
    tx_fast: u8[:],
    now_sec: i64,
    ctx:     Ctx&,
) {
    var rx_off: i64 = 0;
    let total = rx_all.len;
    var use_over = false;
    var tried_over = false;
    defer ctx.on_conn_done();

    loop {
        guard rx_off >= 0 && rx_off < total else { return; }
        let rx_cur = rx_all[rx_off..total];
        var consumed: i64 = 0;
        var turn = ConnTurnResult.Done;
        if use_over {
            consumed, turn = run_conn_turn(st, slot, rx_cur, st.tx_over[..], now_sec, ctx);
        } else {
            consumed, turn = run_conn_turn(st, slot, rx_cur, tx_fast, now_sec, ctx);
        }
        if turn == ConnTurnResult.NeedMoreTx {
            if !tried_over && st.tx_over.len > 0 {
                use_over = true;
                tried_over = true;
                continue;
            }
            guard grow_tx_scratch(st.tx_over, st.max_tx_bytes) else {
                let _ = commit_conn_turn(st, slot, "", "", LOOP_COMMIT_CLOSE);
                return;
            }
            use_over = true;
            tried_over = true;
            continue;
        }
        if turn == ConnTurnResult.Done {
            return;
        }
        rx_off += consumed;
        use_over = false;
        tried_over = false;
    }
}

// ---- Readiness Backend (Portable WSAPoll/poll + Linux epoll) ----------------

fn accept_all_readiness(st: H1LoopState&) {
    guard !st.stopping else { return; }
    loop {
        let cfd = native_loop_accept_nb(st.lis_fd, st.tcp_nodelay);
        if cfd < 0 { break; }
        let slot = alloc_conn_slot(st, cfd);
        if slot < 0 {
            native_loop_close_listener(cfd);
            break;
        }
        if st.backend == LoopBackend.Epoll {
            if native_loop_ep_ctl(st.epfd, LOOP_EP_ADD, cfd, LOOP_EV_IN, slot) != 0 {
                release_conn_slot_local(st, slot, true);
            }
        }
    }
}

fn read_and_dispatch_overflow_rx<Ctx>(
    st:      H1LoopState&,
    slot:    i64,
    tx_fast: u8[:],
    ctx:     Ctx&,
) {
    guard slot >= 0 && slot < st.conns.len else { return; }
    let prev = st.conns[slot].rx_len as i64;
    let room = st.max_rx_bytes - prev;
    guard room > 0 else {
        close_conn_any(st, slot);
        return;
    }
    let chunk = min(room, 65536);
    var roff = st.conns[slot].rx_off;
    var rcap = st.conns[slot].rx_cap;
    guard buf_reserve_span(st, roff, prev as i32, rcap, prev + chunk) else {
        close_conn_any(st, slot);
        return;
    }
    st.conns[slot].rx_off = roff;
    st.conns[slot].rx_cap = rcap;
    let dst_s = (roff as i64) + prev;
    let dst_e = dst_s + chunk;
    guard dst_s >= 0 && dst_e <= st.buf_mem.len else {
        close_conn_any(st, slot);
        return;
    }
    let rn = native_loop_recv_nb(st.conns[slot].fd, st.buf_mem[dst_s..dst_e]);
    if rn == 0 {
        st.conns[slot].flags |= CONN_F_CLOSE_AFTER_SEND;
        ep_sync_conn_mask(st, slot, conn_has_pending_tx(st.conns[slot]));
    } else if rn == -1 {
        close_conn_any(st, slot);
        return;
    } else if rn > 0 {
        st.conns[slot].rx_len = (prev + (rn as i64)) as i32;
    }
    let total = st.conns[slot].rx_len as i64;
    let base = st.conns[slot].rx_off as i64;
    guard total > 0 && base >= 0 && base + total <= st.buf_mem.len else { return; }
    st.rx_over.resize(total, 0);
    st.rx_over[..total].copy_from(st.buf_mem[base..(base + total)]);
    conn_release_rx(st, slot);
    dispatch_conn_rx(st, slot, st.rx_over[..total], tx_fast, st.now_rt_sec, ctx);
}

fn read_and_dispatch_readiness_rx<Ctx>(
    st:      H1LoopState&,
    slot:    i64,
    rx_fast: u8[:],
    tx_fast: u8[:],
    ctx:     Ctx&,
) {
    guard slot >= 0 && slot < st.conns.len && (st.conns[slot].flags & CONN_F_IN_USE) != 0 else { return; }
    let prev = st.conns[slot].rx_len as i64;
    if prev >= rx_fast.len {
        read_and_dispatch_overflow_rx(st, slot, tx_fast, ctx);
        return;
    }
    if prev > 0 {
        let base = st.conns[slot].rx_off as i64;
        guard base >= 0 && base + prev <= st.buf_mem.len else {
            close_conn_any(st, slot);
            return;
        }
        rx_fast[..prev].copy_from(st.buf_mem[base..(base + prev)]);
    }
    let n = native_loop_recv_nb(st.conns[slot].fd, rx_fast[prev..]);
    if n == 0 {
        if prev > 0 {
            conn_release_rx(st, slot);
            st.conns[slot].flags |= CONN_F_CLOSE_AFTER_SEND;
            ep_sync_conn_mask(st, slot, conn_has_pending_tx(st.conns[slot]));
            dispatch_conn_rx(st, slot, rx_fast[..prev], tx_fast, st.now_rt_sec, ctx);
            return;
        }
        close_when_tx_drained(st, slot);
        return;
    }
    if n == -2 {
        guard prev > 0 else { return; }
        conn_release_rx(st, slot);
        dispatch_conn_rx(st, slot, rx_fast[..prev], tx_fast, st.now_rt_sec, ctx);
        return;
    }
    if n < 0 {
        close_conn_any(st, slot);
        return;
    }
    let total = prev + (n as i64);
    guard total > 0 && total <= rx_fast.len else { return; }
    if prev > 0 { conn_release_rx(st, slot); }
    dispatch_conn_rx(st, slot, rx_fast[..total], tx_fast, st.now_rt_sec, ctx);
}

fn handle_readiness_event<Ctx>(
    st:      H1LoopState&,
    slot:    i64,
    ev:      u8,
    rx_fast: u8[:],
    tx_fast: u8[:],
    ctx:     Ctx&,
) {
    if slot < 0 {
        accept_all_readiness(st);
        return;
    }
    guard slot < st.conns.len && (st.conns[slot].flags & CONN_F_IN_USE) != 0 else { return; }
    if (ev & LOOP_EV_OUT) != 0 && st.conns[slot].tx_len > st.conns[slot].tx_pos {
        if flush_readiness_tx(st, slot, true) != 0 { return; }
    }
    guard (st.conns[slot].flags & CONN_F_IN_USE) != 0 else { return; }
    let has_rx = st.conns[slot].rx_len > 0;
    let can_rx = (st.conns[slot].flags & CONN_F_CLOSE_AFTER_SEND) == 0;
    if can_rx && ((ev & LOOP_EV_IN) != 0 || ((ev & (LOOP_EV_HUP | LOOP_EV_RDHUP)) != 0 && has_rx)) {
        lru_touch(st, slot);
        read_and_dispatch_readiness_rx(st, slot, rx_fast, tx_fast, ctx);
        return;
    }
    if (ev & LOOP_EV_ERR) != 0 {
        close_conn_any(st, slot);
    } else if (ev & (LOOP_EV_HUP | LOOP_EV_RDHUP)) != 0 {
        close_when_tx_drained(st, slot);
    }
}

fn build_portable_poll_list(st: H1LoopState&) -> i32 {
    st.poll_fds.clear();
    st.poll_ev.clear();
    st.poll_slots.clear();
    if !st.stopping {
        st.poll_fds.push(st.lis_fd);
        st.poll_ev.push(LOOP_EV_IN);
        st.poll_slots.push(-1);
    }
    var slot_i = st.active_head as i64;
    for _ in st.conns.len {
        guard slot_i >= 0 && slot_i < st.conns.len else { break; }
        let c .= st.conns[slot_i];
        let next_i = c.lru_next as i64;
        if (c.flags & CONN_F_IN_USE) != 0 {
            var ev: u8 = 0;
            if (c.flags & CONN_F_CLOSE_AFTER_SEND) == 0 { ev |= LOOP_EV_IN; }
            if c.tx_len > c.tx_pos { ev |= LOOP_EV_OUT; }
            st.poll_fds.push(c.fd);
            st.poll_ev.push(ev);
            st.poll_slots.push(slot_i as i32);
        }
        slot_i = next_i;
    }
    return st.poll_fds.len as i32;
}

fn run_portable_loop<Ctx>(st: H1LoopState&, rx_fast: u8[:], tx_fast: u8[:], ctx: Ctx&) -> i32 {
    loop {
        if check_stop_and_drain_done(st) { return 0; }
        let nfds = build_portable_poll_list(st);
        guard nfds > 0 else {
            loop_refresh_clock(st);
            continue;
        }
        let pr = native_loop_poll_fds(st.poll_fds[..], st.poll_ev[..], nfds, LOOP_POLL_TIMEOUT_MS);
        loop_refresh_clock(st);
        let n_scan = if pr > 0 { min(nfds as i64, min(st.poll_ev.len, st.poll_slots.len)) } else { 0 };
        for i in n_scan {
            if st.poll_ev[i] != 0 {
                handle_readiness_event(st, st.poll_slots[i] as i64, st.poll_ev[i], rx_fast, tx_fast, ctx);
            }
        }
        sweep_idle_conns(st);
    }
    return 0;
}

fn run_epoll_loop<Ctx>(st: H1LoopState&, rx_fast: u8[:], tx_fast: u8[:], ctx: Ctx&) -> i32 {
    var ev_slots: i32[256] = [0; 256];
    var ev_masks: u8[256]  = [0; 256];
    loop {
        if check_stop_and_drain_done(st) { return 0; }
        let n = native_loop_ep_wait(st.epfd, ev_slots[..], ev_masks[..], LOOP_POLL_TIMEOUT_MS);
        loop_refresh_clock(st);
        if n < 0 { return -1; }
        let n_ready = min(n as i64, LOOP_POLL_BATCH);
        for i in n_ready {
            handle_readiness_event(st, ev_slots[i] as i64, ev_masks[i], rx_fast, tx_fast, ctx);
        }
        sweep_idle_conns(st);
    }
    return 0;
}

// ---- Linux io_uring Backend Driver ------------------------------------------

// Copies any prior RX tail and drains the ready io_uring PBUF into `dst`.
// Returns total staged bytes (>0), 0 if nothing arrived, or -1 on invalid bounds.
fn uring_stage_rx_into(
    uring_handle: u64,
    buf_mem:      const u8[:],
    base:         i64,
    prev:         i64,
    rx_idx:       i32,
    dst:          u8[:],
) -> i64 {
    var empty_dst: u8[0] = [];
    if prev > 0 {
        guard base >= 0 && base + prev <= buf_mem.len && prev <= dst.len else {
            let _ = native_uring_take_rx(uring_handle, rx_idx, empty_dst[..]);
            return -1;
        }
        dst[..prev].copy_from(buf_mem[base..(base + prev)]);
    }
    guard prev >= 0 && prev <= dst.len else {
        let _ = native_uring_take_rx(uring_handle, rx_idx, empty_dst[..]);
        return -1;
    }
    let got = native_uring_take_rx(uring_handle, rx_idx, dst[prev..]);
    guard got > 0 else { return 0; }
    let total = prev + got;
    return if total <= dst.len { total } else { -1 };
}

fn handle_uring_recv<Ctx>(
    st:      H1LoopState&,
    slot:    i64,
    aux:     i32,
    rx_fast: u8[:],
    tx_fast: u8[:],
    ctx:     Ctx&,
) {
    let rx_idx = aux >> 20;
    let ev_len = (aux & 0xFFFFF) as i64;
    var empty_dst: u8[0] = [];
    guard slot >= 0 && slot < st.conns.len && (st.conns[slot].flags & CONN_F_IN_USE) != 0 &&
        (st.conns[slot].flags & (CONN_F_CLOSING | CONN_F_CLOSE_AFTER_SEND)) == 0 else {
        let _ = native_uring_take_rx(st.uring_handle, rx_idx, empty_dst[..]);
        return;
    }
    lru_touch(st, slot);
    let prev = st.conns[slot].rx_len as i64;
    let base = st.conns[slot].rx_off as i64;
    let total = prev + ev_len;
    guard total > 0 && total <= st.max_rx_bytes else {
        let _ = native_uring_take_rx(st.uring_handle, rx_idx, empty_dst[..]);
        close_conn_any(st, slot);
        return;
    }
    let use_fast = total <= rx_fast.len;
    var staged: i64 = 0;
    if use_fast {
        staged = uring_stage_rx_into(st.uring_handle, st.buf_mem[..], base, prev, rx_idx, rx_fast);
    } else {
        st.rx_over.resize(total, 0);
        staged = uring_stage_rx_into(st.uring_handle, st.buf_mem[..], base, prev, rx_idx, st.rx_over[..total]);
    }
    if prev > 0 { conn_release_rx(st, slot); }
    guard staged >= 0 else {
        close_conn_any(st, slot);
        return;
    }
    guard staged > 0 else { return; }
    if use_fast && staged <= rx_fast.len {
        dispatch_conn_rx(st, slot, rx_fast[..staged], tx_fast, st.now_rt_sec, ctx);
    } else if !use_fast && staged <= st.rx_over.len {
        dispatch_conn_rx(st, slot, st.rx_over[..staged], tx_fast, st.now_rt_sec, ctx);
    }
}

fn accept_uring_conn(st: H1LoopState&, cfd: i64) {
    if st.stopping || cfd < 0 {
        if cfd >= 0 { native_loop_close_listener(cfd); }
        return;
    }
    let slot = alloc_conn_slot(st, cfd);
    guard slot >= 0 else {
        native_loop_close_listener(cfd);
        return;
    }
    if native_uring_bind_slot(st.uring_handle, slot, cfd) != 0 {
        release_conn_slot_local(st, slot, true);
    }
}

fn handle_uring_event<Ctx>(
    st:      H1LoopState&,
    kind:    u8,
    slot_i:  i32,
    aux:     i32,
    rx_fast: u8[:],
    tx_fast: u8[:],
    ctx:     Ctx&,
) {
    if kind == LOOP_UEV_ACCEPT { accept_uring_conn(st, slot_i as i64); return; }
    let slot = slot_i as i64;
    if kind == LOOP_UEV_RECV { handle_uring_recv(st, slot, aux, rx_fast, tx_fast, ctx); return; }
    if kind == LOOP_UEV_SEND_DONE {
        guard slot >= 0 && slot < st.conns.len else { return; }
        st.conns[slot].flags &= ~CONN_F_SEND_ACTIVE;
        uring_pump_pending_tx(st, slot);
        return;
    }
    if kind == LOOP_UEV_CLOSED { release_conn_slot_local(st, slot, false); return; }
    if kind == LOOP_UEV_EOF { close_when_tx_drained(st, slot); return; }
    if kind == LOOP_UEV_ERR { close_conn_any(st, slot); }
}

fn run_uring_loop<Ctx>(st: H1LoopState&, rx_fast: u8[:], tx_fast: u8[:], ctx: Ctx&) -> i32 {
    var kinds: u8[256]  = [0; 256];
    var slots: i32[256] = [0; 256];
    var auxs:  i32[256] = [0; 256];
    loop {
        if check_stop_and_drain_done(st) { return 0; }
        let n = native_uring_poll(st.uring_handle, kinds[..], slots[..], auxs[..], LOOP_POLL_TIMEOUT_MS);
        loop_refresh_clock(st);
        if n < 0 { return -1; }
        let n_ready = min(n as i64, LOOP_POLL_BATCH);
        for i in n_ready {
            handle_uring_event(st, kinds[i], slots[i], auxs[i], rx_fast, tx_fast, ctx);
        }
        sweep_idle_conns(st);
    }
    return 0;
}

// ---- Loop Entrypoints -------------------------------------------------------

fn try_init_uring_backend(st: H1LoopState&, cfg: const LoopConfig&, lis_fd: i64) -> bool {
    guard native_loop_backend_available(2) != 0 else { return false; }
    var inline_i: i32 = 1;
    let h = native_uring_create(
        lis_fd, st.max_conns, cfg.ring_entries, cfg.pbuf_entries, cfg.pbuf_size,
        st.tcp_nodelay, inline_i,
    );
    guard h != 0 else { return false; }
    st.backend = LoopBackend.IoUring;
    st.uring_handle = h;
    st.inline_send = inline_i != 0;
    return true;
}

fn try_init_epoll_backend(st: H1LoopState&, lis_fd: i64) -> bool {
    guard native_loop_backend_available(1) != 0 else { return false; }
    let epfd = native_loop_ep_create(lis_fd, st.tcp_nodelay);
    guard epfd >= 0 else { return false; }
    st.backend = LoopBackend.Epoll;
    st.epfd = epfd;
    return true;
}

fn init_loop_backend(st: H1LoopState&, cfg: const LoopConfig&, lis_fd: i64) -> bool {
    let _ = native_loop_install_signals();
    st.lis_fd = lis_fd;
    st.tcp_nodelay = if cfg.tcp_nodelay { 1 } else { 0 };
    st.max_conns = min(max(cfg.max_conns, 1), CONN_MAX_HARD_CAP);
    st.max_rx_bytes = min(max(cfg.max_rx_bytes, 4096), 0x3FFFFFFF);
    st.max_tx_bytes = max(cfg.max_tx_bytes, 4096);
    st.idle_timeout_sec = ((cfg.idle_timeout_ms as i64) + 999) / 1000;
    st.drain_timeout_ms = cfg.drain_timeout_ms;
    loop_refresh_clock(st);
    st.last_sweep_sec = st.now_mono_sec;

    if (cfg.backend == LoopBackend.Auto || cfg.backend == LoopBackend.IoUring) &&
        try_init_uring_backend(st, cfg, lis_fd) {
        return true;
    }
    if cfg.backend == LoopBackend.IoUring { return false; }
    if (cfg.backend == LoopBackend.Auto || cfg.backend == LoopBackend.Epoll) &&
        try_init_epoll_backend(st, lis_fd) {
        return true;
    }
    if cfg.backend == LoopBackend.Epoll { return false; }
    if native_loop_backend_available(3) != 0 &&
        (cfg.backend == LoopBackend.Auto || cfg.backend == LoopBackend.Portable) {
        st.backend = LoopBackend.Portable;
        return true;
    }
    return false;
}

fn cleanup_loop_state(st: H1LoopState&) {
    if st.backend == LoopBackend.IoUring {
        if st.uring_handle != 0 {
            native_uring_destroy(st.uring_handle);
            st.uring_handle = 0;
        }
        return;
    }
    for i in st.conns.len {
        if (st.conns[i].flags & CONN_F_IN_USE) != 0 && st.conns[i].fd >= 0 {
            native_loop_close_listener(st.conns[i].fd);
            st.conns[i].fd = -1;
            st.conns[i].flags = 0;
        }
    }
    if st.epfd >= 0 {
        native_loop_close_listener(st.epfd);
        st.epfd = -1;
    }
}

// Runs one independent reactor worker loop on an already-bound `lis_fd`.
// Calls `ctx.on_conn_data(rx, tx, now_sec)` directly without C function-pointer trampolines.
// Returns 0 on graceful stop, or -1 if loop creation failed.
fn run_loop_on_listener<Ctx>(cfg: const LoopConfig&, lis_fd: i64, ctx: Ctx&) -> i32 {
    guard lis_fd >= 0 else { return -1; }
    if cfg.pin_cpu >= 0 {
        let _ = native_loop_pin_cpu(cfg.pin_cpu);
    }
    var st = H1LoopState { .. };
    guard init_loop_backend(st, cfg, lis_fd) else { return -1; }
    defer cleanup_loop_state(st);

    var rx_fast: u8[16384] = [0; 16384];
    var tx_fast: u8[16384] = [0; 16384];
    if st.backend == LoopBackend.IoUring {
        return run_uring_loop(st, rx_fast[..], tx_fast[..], ctx);
    }
    if st.backend == LoopBackend.Epoll {
        return run_epoll_loop(st, rx_fast[..], tx_fast[..], ctx);
    }
    return run_portable_loop(st, rx_fast[..], tx_fast[..], ctx);
}

// Binds a listener per `cfg` and runs the reactor worker loop until stop signal/drain.
fn serve_loop<Ctx>(cfg: const LoopConfig&, ctx: Ctx&) -> i32 {
    var lis_fd = bind_loop_listener(cfg.host, cfg.port, cfg.backlog, cfg.reuse_port);
    guard lis_fd >= 0 else { return -1; }
    defer close_loop_listener(lis_fd);
    return run_loop_on_listener(cfg, lis_fd, ctx);
}
