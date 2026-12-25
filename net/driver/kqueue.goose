// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// macOS / Darwin kqueue event multiplexing driver.
// ============================================================================
// Darwin kqueue Driver (net/driver/kqueue.goose)
// ----------------------------------------------------------------------------
//   Kevent prep (EVFILT_READ / EVFILT_WRITE / EVFILT_TIMER)
//     -> kqueue_poll_slice -> native_kqueue_kevent_slice
//
// Usage:
//   var ev = net_internal::Kevent { .. };
//   net_internal::kevent_prep_read(ev, fd, tag, false);
//   let n = net_internal::kqueue_poll_slice(kq, changes, out, timeout_ns);
// ============================================================================
namespace wing_net_internal;

import std;

// Native macOS kqueue C shims (sys/event.h)
extern fn native_kqueue_probe() -> i32 = "wing_kqueue_probe";
extern fn native_kqueue_create() -> i64 = "wing_kqueue_create";
extern fn native_kqueue_close(kq: i64) = "wing_kqueue_close";
extern fn native_kqueue_kevent_slice(
    kq:         i64,
    changes:    const Kevent[:],
    events:     Kevent[:],
    timeout_ns: i64,
) -> i32 = "wing_kqueue_kevent_slice";

// kqueue filter constants
const EVFILT_READ:  i16 = -1;
const EVFILT_WRITE: i16 = -2;
const EVFILT_TIMER: i16 = -7;

// kqueue action and event flags
const EV_ADD:     u16 = 0x0001;
const EV_DELETE:  u16 = 0x0002;
const EV_ENABLE:  u16 = 0x0004;
const EV_DISABLE: u16 = 0x0008;
const EV_ONESHOT: u16 = 0x0010;
const EV_CLEAR:   u16 = 0x0020;  // Edge-triggered notification
const EV_EOF:     u16 = 0x8000;  // Connection disconnected / EOF

struct Kevent {
    ident:  u64 = 0,
    filter: i16 = 0,
    flags:  u16 = 0,
    fflags: u32 = 0,
    data:   i64 = 0,
    udata:  u64 = 0,
}

// Prepares a kqueue event for socket read notification
fn kevent_prep_read(ev: Kevent&, fd: i32, tag: u64, edge_triggered: bool) {
    ev.ident = fd as u64;
    ev.filter = EVFILT_READ;
    ev.flags = EV_ADD | EV_ENABLE | (if edge_triggered { EV_CLEAR } else { 0 });
    ev.fflags = 0;
    ev.data = 0;
    ev.udata = tag;
}

// Prepares a kqueue event for socket write notification
fn kevent_prep_write(ev: Kevent&, fd: i32, tag: u64, edge_triggered: bool) {
    ev.ident = fd as u64;
    ev.filter = EVFILT_WRITE;
    ev.flags = EV_ADD | EV_ENABLE | (if edge_triggered { EV_CLEAR } else { 0 });
    ev.fflags = 0;
    ev.data = 0;
    ev.udata = tag;
}

// Prepares a high-resolution timer event without extra file descriptors
fn kevent_prep_timer(ev: Kevent&, timer_id: u64, ms: i64, tag: u64) {
    ev.ident = timer_id;
    ev.filter = EVFILT_TIMER;
    ev.flags = EV_ADD | EV_ENABLE | EV_ONESHOT;
    ev.fflags = 0;
    ev.data = ms;
    ev.udata = tag;
}

// Returns the exact number of bytes waiting in the kernel socket receive buffer
fn kevent_bytes_available(ev: const Kevent&) -> i64 {
    return if ev.filter == EVFILT_READ && ev.data > 0 { ev.data } else { 0 };
}

// Checks if the peer closed or half-closed the connection
fn kevent_is_eof(ev: const Kevent&) -> bool {
    return (ev.flags & EV_EOF) != 0;
}

// Submits `changes` and polls up to `out_events.len` kernel events from `kq_fd`.
fn kqueue_poll_slice(
    kq_fd:      i64,
    changes:    const Kevent[:],
    out_events: Kevent[:],
    timeout_ns: i64,
) -> i32 {
    guard kq_fd >= 0 && kq_fd <= 0x7FFFFFFF else { return -1; }
    return native_kqueue_kevent_slice(kq_fd, changes, out_events, timeout_ns);
}
