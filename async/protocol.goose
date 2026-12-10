// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Stackless coroutine scheduling protocol and linear buffer/connection pools for `wing_async`.
namespace wing_async;

import std;
import slot_pool;
import wing from "..";

namespace core = wing_core;

const ASYNC_BUF_CAP:        i64 = 16384;
const COOP_YIELD_BUDGET:    i64 = 4;
const HTTP_STATUS_OK:       u16 = 200;
const HTTP_STATUS_BAD_REQ:  u16 = 400;
const HTTP_STATUS_TOO_BIG:  u16 = 431;
const HTTP_STATUS_BODY_BIG: u16 = 413;

// Fixed-capacity wire buffer owned linearly inside `g_async_bufs`.
struct ConnBuf {
    data: u8[..16384] = [],
}

var g_async_bufs: slot_pool<ConnBuf> = slot_pool<ConnBuf> { .. };

// Per-connection I/O state parked outside coroutine frames via relative pool links.
struct AsyncConn {
    link:            core::IoLink                                = core::IoLink { .. },
    rx:              linear ConnBuf&<u32 in g_async_bufs.items>? = null,
    tx:              linear ConnBuf&<u32 in g_async_bufs.items>? = null,
    tx_sent:         i64                                         = 0,
    requests_served: i64                                         = 0,
    connected:       bool                                        = false,
    eof:             bool                                        = false,
    closed:          bool                                        = false,
}

var g_async_conns: slot_pool<AsyncConn> = slot_pool<AsyncConn> { .. };

// Flat suspension values yielded from coroutines to the `CoroRuntime` scheduler.
enum Wait {
    Connect,
    Recv,
    Flush,
    Timer { delay_ms: u64 },
    YieldNow,
}

// Flat resume outcomes delivered from `CoroRuntime` back into suspended coroutines.
enum Event {
    Ready,
    Timeout,
    Eof,
    Closed,
    Cancel,
}

// Allocates a linearly owned `AsyncConn` paired with two linear `ConnBuf` buffers.
fn open_async_conn(
    link:      core::IoLink,
    connected: bool,
) -> linear AsyncConn& {
    let rx_buf = g_async_bufs.take(ConnBuf { .. });
    let tx_buf = g_async_bufs.take(ConnBuf { .. });
    return g_async_conns.take(AsyncConn {
        link:      link,
        rx:        rx_buf,
        tx:        tx_buf,
        connected: connected,
        ..
    });
}

// Releases a linear `AsyncConn` along with any linear `rx`/`tx` buffers parked inside it.
fn close_async_conn(c: linear AsyncConn&<u32 in g_async_conns.items>) {
    g_async_conns.release(c) {
        let rx_b = take(it.rx);
        if rx_b {
            g_async_bufs.release(rx_b);
        }
        let tx_b = take(it.tx);
        if tx_b {
            g_async_bufs.release(tx_b);
        }
    }
}

// Returns currently leased `(conns, bufs)` counts across global async pools.
fn async_conn_pool_leased() -> i64, i64 {
    let used_conns = g_async_conns.items.len - g_async_conns.free_slots.len;
    let used_bufs = g_async_bufs.items.len - g_async_bufs.free_slots.len;
    return used_conns, used_bufs;
}

// Suspends until outbound connection finishes TCP handshake or fails.
coro fn wait_connected(c: AsyncConn&<u32 in g_async_conns.items>) -> bool yield Wait resume Event {
    if c.connected {
        return !c.closed;
    }
    guard !c.closed else { return false; }
    let ev = yield Wait.Connect as (Ready, Eof, Closed, Cancel);
    return ev == Event.Ready;
}

// Suspends until new bytes arrive on `c`, or returns `false` on EOF/close/cancel.
coro fn wait_rx(c: AsyncConn&<u32 in g_async_conns.items>) -> bool yield Wait resume Event {
    guard !c.eof && !c.closed else { return false; }
    let ev = yield Wait.Recv as (Ready, Eof, Closed, Cancel);
    return ev == Event.Ready;
}

// Suspends until all buffered bytes in `c.tx` are handed to the transport host.
coro fn flush_tx(c: AsyncConn&<u32 in g_async_conns.items>) -> bool yield Wait resume Event {
    guard !c.closed else { return false; }
    c.tx_sent = 0;
    let ev = yield Wait.Flush as (Ready, Eof, Closed, Cancel);
    return ev == Event.Ready;
}

// Suspends for `delay_ms` milliseconds; returns `true` on expiration or `false` on cancellation.
coro fn sleep_ms(delay_ms: u64) -> bool yield Wait resume Event {
    let ev = yield Wait.Timer { delay_ms: delay_ms } as (Timeout, Cancel);
    return ev == Event.Timeout;
}

// Yields one scheduler turn cleanly to preserve cooperative fairness.
coro fn yield_now() -> bool yield Wait resume Event {
    let ev = yield Wait.YieldNow as (Ready, Cancel);
    return ev == Event.Ready;
}
