// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Lean OS Reactor Event Loop (epoll / io_uring / portable) ===
//
// Module map:
//   LoopConfig -> bind_loop_listener (SO_REUSEPORT, TCP_NODELAY, backlog=4096)
//              -> run_loop_on_listener<Ctx>
//                   -> wing_h1_loop_poll (batch ready fds / io_uring CQEs)
//                   -> wing_h1_loop_read_rx (zero-alloc shared RX buffer)
//                   -> ctx.on_conn_data(rx, tx, now_sec) (monomorphized Goose hook)
//                   -> wing_h1_loop_commit (inline send or batched IORING_OP_SEND)
//
// Usage:
//   let cfg = wing_h1::LoopConfig { host: "0.0.0.0", port: 8080, .. };
//   let rc = wing_h1::serve_loop(cfg, worker_ctx);

// Zero-dependency single-worker reactor event loop for wing_h1.
// Calls `ctx.on_conn_data(rx, tx, now_sec)` directly in Goose with no C trampolines.
namespace wing_h1;

import std;

extern fn native_loop_install_signals() -> i32 = "wing_h1_loop_install_signals";
extern fn native_loop_request_stop() = "wing_h1_loop_request_stop";
extern fn native_loop_reset_stop() = "wing_h1_loop_reset_stop";
extern fn native_loop_stop_requested() -> i32 = "wing_h1_loop_stop_requested";
extern fn native_loop_pin_cpu(cpu_id: i32) -> i32 = "wing_h1_loop_pin_cpu";
extern fn native_loop_bind_listener(
    host:       const u8[:],
    port:       u16,
    backlog:    i32,
    reuse_port: i32,
) -> i64 = "wing_h1_loop_bind_listener";
extern fn native_loop_listener_port(lis_fd: i64) -> u16 = "wing_h1_loop_listener_port";
extern fn native_loop_close_listener(lis_fd: i64) = "wing_h1_loop_close_listener";
extern fn native_loop_backend_available(backend: i32) -> i32 = "wing_h1_loop_backend_available";
extern fn native_loop_create(
    lis_fd:           i64,
    backend:          i32,
    max_conns:        i32,
    idle_timeout_ms:  u32,
    drain_timeout_ms: u32,
    max_rx_bytes:     i64,
    ring_entries:     u32,
    pbuf_entries:     u32,
    pbuf_size:        u32,
    tcp_nodelay:      i32,
    out_backend:      i32&,
) -> u64 = "wing_h1_loop_create";
extern fn native_loop_destroy(handle: u64) = "wing_h1_loop_destroy";
extern fn native_loop_poll(
    handle:      u64,
    out_slots:   i32[:],
    timeout_ms:  i32,
    out_now_sec: i64&,
) -> i32 = "wing_h1_loop_poll";
extern fn native_loop_read_rx(
    handle:      u64,
    idx_or_slot: i32,
    dst:         u8[:],
    out_slot:    i32&,
) -> i32 = "wing_h1_loop_read_rx";
extern fn native_loop_get_pending_rx(
    handle: u64,
    slot:   i32,
    dst:    u8[:],
) -> i32 = "wing_h1_loop_get_pending_rx";
extern fn native_loop_commit(
    handle:       u64,
    slot:         i32,
    rx_tail:      const u8[:],
    tx_data:      const u8[:],
    commit_flags: i32,
) -> i32 = "wing_h1_loop_commit";

const LOOP_POLL_BATCH:      i64 = 256;
const LOOP_FAST_RX_CAP:     i64 = 16384;
const LOOP_FAST_TX_CAP:     i64 = 16384;
const LOOP_POLL_TIMEOUT_MS: i32 = 250;
const LOOP_COMMIT_CLOSE:    i32 = 1;
const LOOP_COMMIT_MORE:     i32 = 2;

enum LoopBackend {
    Auto,
    Epoll,
    IoUring,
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
    tx_over.resize(target);
    return true;
}

enum ConnTurnResult {
    Done,
    Continue,
    NeedMoreTx,
}

inline fn run_conn_turn<Ctx>(
    handle:  u64,
    slot:    i32,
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
        let _ = native_loop_commit(handle, slot, "", safe_tx, LOOP_COMMIT_CLOSE);
        return 0, ConnTurnResult.Done;
    }
    if consumed <= 0 || consumed > rx_cur.len {
        let _ = native_loop_commit(handle, slot, rx_cur, safe_tx, 0);
        return 0, ConnTurnResult.Done;
    }
    if consumed >= rx_cur.len {
        let _ = native_loop_commit(handle, slot, "", safe_tx, 0);
        return consumed, ConnTurnResult.Done;
    }
    if safe_tx.len > 0 {
        let rc = native_loop_commit(handle, slot, "", safe_tx, LOOP_COMMIT_MORE);
        guard rc == 0 else { return 0, ConnTurnResult.Done; }
    }
    return consumed, ConnTurnResult.Continue;
}

// Invokes `ctx.on_conn_data(rx, tx, now_sec)` with automatic TX overflow retry and
// partial pipelined batch flushing. Ignores `consumed` when `should_close` is true.
fn dispatch_conn_rx<Ctx>(
    handle:       u64,
    slot:         i32,
    rx_all:       const u8[:],
    tx_fast:      u8[:],
    tx_over:      u8[>..]&,
    now_sec:      i64,
    max_tx_bytes: i64,
    ctx:          Ctx&,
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
            consumed, turn = run_conn_turn(handle, slot, rx_cur, tx_over[..], now_sec, ctx);
        } else {
            consumed, turn = run_conn_turn(handle, slot, rx_cur, tx_fast, now_sec, ctx);
        }
        if turn == ConnTurnResult.NeedMoreTx {
            if !tried_over && tx_over.len > 0 {
                use_over = true;
                tried_over = true;
                continue;
            }
            guard grow_tx_scratch(tx_over, max_tx_bytes) else {
                let _ = native_loop_commit(handle, slot, "", "", LOOP_COMMIT_CLOSE);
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

// Processes one ready slot from `wing_h1_loop_poll`, growing `rx_over` only for payloads
// larger than `LOOP_FAST_RX_CAP`.
fn process_ready_slot<Ctx>(
    handle:       u64,
    idx_or_slot:  i32,
    rx_fast:      u8[:],
    tx_fast:      u8[:],
    rx_over:      u8[>..]&,
    tx_over:      u8[>..]&,
    now_sec:      i64,
    max_rx_bytes: i64,
    max_tx_bytes: i64,
    ctx:          Ctx&,
) {
    var slot: i32 = -1;
    let n = native_loop_read_rx(handle, idx_or_slot, rx_fast, slot);
    if n == 0 || slot < 0 {
        return;
    }
    if n > 0 {
        guard n <= rx_fast.len else { return; }
        dispatch_conn_rx(
            handle, slot, rx_fast[..n], tx_fast, tx_over, now_sec, max_tx_bytes, ctx,
        );
        return;
    }
    let need = -(n as i64);
    guard need > 0 && need <= max_rx_bytes else {
        let _ = native_loop_commit(handle, slot, "", "", LOOP_COMMIT_CLOSE);
        return;
    }
    rx_over.resize(need);
    let got = native_loop_get_pending_rx(handle, slot, rx_over[..]);
    guard got > 0 && got <= rx_over.len else { return; }
    dispatch_conn_rx(
        handle, slot, rx_over[..got], tx_fast, tx_over, now_sec, max_tx_bytes, ctx,
    );
}

// Runs one independent reactor worker loop on an already-bound `lis_fd`.
// Calls `ctx.on_conn_data(rx, tx, now_sec)` directly without C function-pointer trampolines.
// Returns 0 on graceful stop, or -1 if loop creation failed.
fn run_loop_on_listener<Ctx>(cfg: const LoopConfig&, lis_fd: i64, ctx: Ctx&) -> i32 {
    guard lis_fd >= 0 else { return -1; }
    if cfg.pin_cpu >= 0 {
        let _ = native_loop_pin_cpu(cfg.pin_cpu);
    }
    var resolved: i32 = 0;
    let nd: i32 = if cfg.tcp_nodelay { 1 } else { 0 };
    let handle = native_loop_create(
        lis_fd,
        loop_backend_code(cfg.backend),
        cfg.max_conns,
        cfg.idle_timeout_ms,
        cfg.drain_timeout_ms,
        cfg.max_rx_bytes,
        cfg.ring_entries,
        cfg.pbuf_entries,
        cfg.pbuf_size,
        nd,
        resolved,
    );
    guard handle != 0 else { return -1; }
    defer native_loop_destroy(handle);

    var slots:   i32[256]  = [0; 256];
    var rx_fast: u8[16384] = [0; 16384];
    var tx_fast: u8[16384] = [0; 16384];
    var rx_over: u8[>..]   = [];
    var tx_over: u8[>..]   = [];
    var now_sec: i64       = 0;

    loop {
        let ready = native_loop_poll(handle, slots[..], LOOP_POLL_TIMEOUT_MS, now_sec);
        if ready == -2 {
            return 0;
        }
        if ready < 0 {
            return -1;
        }
        let n_ready = min(ready as i64, slots.len);
        for i in n_ready {
            process_ready_slot(
                handle,
                slots[i],
                rx_fast[..],
                tx_fast[..],
                rx_over,
                tx_over,
                now_sec,
                cfg.max_rx_bytes,
                cfg.max_tx_bytes,
                ctx,
            );
        }
    }
    return 0;
}

// Binds a listener per `cfg` and runs the reactor worker loop until stop signal/drain.
fn serve_loop<Ctx>(cfg: const LoopConfig&, ctx: Ctx&) -> i32 {
    var lis_fd = bind_loop_listener(cfg.host, cfg.port, cfg.backlog, cfg.reuse_port);
    guard lis_fd >= 0 else { return -1; }
    defer close_loop_listener(lis_fd);
    return run_loop_on_listener(cfg, lis_fd, ctx);
}
