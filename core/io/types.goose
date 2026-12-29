// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// I/O types, error models, and stream status codes.
// Conforms to Goose Core zero-heap systems semantics.
namespace wing_core;

import std;

extern fn ct_barrier_u32(val: u32) -> u32 = "wing_ct_barrier_u32";
extern fn ct_barrier_u64(val: u64) -> u64 = "wing_ct_barrier_u64";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";

// Transport-level error codes shared by sync and async I/O interfaces.
// Defaults to `None` in `LinkEvent.err`. Distinct from protocol errors (`ProtoError`, `WsError`).
enum IoError {
    // Operation completed without an I/O error.
    None,
    // Non-blocking operation cannot make immediate progress (EAGAIN / EWOULDBLOCK).
    // Callers should wait for readiness (`PollInterest`) and retry.
    WouldBlock,
    // Natural end of stream reached on read or peer shutdown.
    Eof,
    // Stream truncated before completing a fixed-width or exact-length read.
    UnexpectedEof,
    // Destination buffer is full and cannot accept additional bytes.
    BufferFull,
    // Configured bounded-stream limit reached (DoS protection).
    LimitExceeded,
    // Write accepted fewer bytes than provided; callers must retry or buffer the remainder.
    ShortWrite,
    // Descriptor, channel, or stream is already closed.
    Closed,
    // Parameter was out of range (for example, negative length or invalid slice).
    InvalidArgument,
}

// Readiness bitmask flags shared across cross-framework async I/O reactors.
const POLL_NONE:   u32 = 0;
const POLL_READ:   u32 = 1 << 0;
const POLL_WRITE:  u32 = 1 << 1;
const POLL_ERROR:  u32 = 1 << 2;
const POLL_HANGUP: u32 = 1 << 3;
const POLL_TIMER:  u32 = 1 << 4;
const POLL_WAKE:   u32 = 1 << 5;

// Requested readiness events registered with an async I/O reactor (`interest_to_poll_flags`).
// Distinct from the raw `POLL_*` bitmask constants, which also carry error/hangup/timer bits.
enum PollInterest {
    // Disarm read and write readiness notifications (`POLL_NONE`).
    None,
    // Watch for incoming bytes or accept readiness (`POLL_READ`).
    Read,
    // Watch for send-buffer space or non-blocking connect completion (`POLL_WRITE`).
    Write,
    // Watch for both read and write readiness (`POLL_READ | POLL_WRITE`).
    ReadWrite,
}

fn interest_to_poll_flags(_: PollInterest.None) -> u32 { return POLL_NONE; }
fn interest_to_poll_flags(_: PollInterest.Read) -> u32 { return POLL_READ; }
fn interest_to_poll_flags(_: PollInterest.Write) -> u32 { return POLL_WRITE; }
fn interest_to_poll_flags(_: PollInterest.ReadWrite) -> u32 { return POLL_READ | POLL_WRITE; }

// Delivery semantics for readiness notifications on an async reactor registration.
enum PollTrigger {
    // Re-notify on every poll while the descriptor remains ready (default POSIX poll/select style).
    Level,
    // Notify only on state transitions from not-ready to ready; callers must drain until
    // `IoError.WouldBlock` before waiting again.
    Edge,
}

struct PollReadyEvent {
    tag:             u64  = 0,
    fd:              i32  = -1,
    events:          u32  = POLL_NONE,
    bytes_available: i64  = 0,
    is_eof:          bool = false,
    is_timer:        bool = false,
}

struct DialTarget {
    host:         const u8[:] = "",
    port:         u16         = 0,
    timeout_ms:   u32         = 5000,
    non_blocking: bool        = true,
    unix_path:    const u8[:] = "",
}

const IO_OWNER_HTTP_SERVER: u16 = 1;
const IO_OWNER_USER_START:  u16 = 16;

// Transport-independent endpoint address for TCP or Unix domain sockets.
// Use `is_valid_connect_addr` for outbound dials (rejects TCP port 0) and `is_valid_listen_addr`
// for binds (permits TCP port 0 so the OS assigns an ephemeral port).
enum ConnectAddr {
    // TCP endpoint identified by non-empty host/IP string and port.
    Tcp { host: const u8[:], port: u16 },
    // Unix domain socket path; validators enforce `0 < path.len < 108` (`sockaddr_un` limit).
    Unix { path: const u8[:] },
}

inline fn is_valid_connect_addr(addr: ConnectAddr) -> bool {
    return match addr {
        Tcp t => t.host.len > 0 && t.port != 0,
        Unix u => u.path.len > 0 && u.path.len < 108,
    };
}

inline fn is_valid_listen_addr(addr: ConnectAddr) -> bool {
    return match addr {
        Tcp t => t.host.len > 0,
        Unix u => u.path.len > 0 && u.path.len < 108,
    };
}

// Outcome of initiating an outbound socket connection.
// Distinct from `IoError`: distinguishes synchronous completion from async connect in flight.
enum ConnectStatus {
    // Connection established immediately; socket is ready for I/O.
    Connected,
    // Non-blocking connect started (EINPROGRESS / WSAEWOULDBLOCK); wait for writability or
    // `LinkEventKind.Connected` before sending data.
    InProgress,
    // Address or option failed validation before dialing.
    InvalidArgument,
    // Connect syscall or address resolution failed.
    Failed,
}

// Opaque generation-checked connection handle shared across readiness,
// completion (io_uring/RIO), and virtual pipe hosts.
// Bit layout in `raw`: bits 0..31 = slot, bits 32..47 = gen (non-zero), bits 48..63 = owner.
struct IoLink {
    raw: u64 = 0,
}

inline fn make_io_link(owner: u16, gen: u16, slot: u32) -> IoLink {
    let packed = goose_core::shl_sat_u64(owner, 48) | goose_core::shl_sat_u64(gen, 32) | slot;
    return IoLink { raw: packed };
}

inline fn io_link_is_valid(link: IoLink) -> bool {
    return link.raw != 0 && ((link.raw >> 32) & 0xFFFF) != 0;
}

inline fn io_link_slot(link: IoLink) -> i64 {
    return (link.raw & 0xFFFFFFFF) as i64;
}

inline fn io_link_gen(link: IoLink) -> u16 {
    return ((link.raw >> 32) & 0xFFFF) as u16;
}

inline fn io_link_owner(link: IoLink) -> u16 {
    return ((link.raw >> 48) & 0xFFFF) as u16;
}

// Opaque generation-checked wakeup token handed to external async drivers (e.g. DB pools)
// to resume a parked HTTP request or stream task on the host event loop.
struct WakeToken {
    owner:     u16 = 0,
    gen:       u16 = 0,
    slot:      u32 = 0,
    stream_id: u32 = 0,
    req_seq:   u32 = 0,
}

inline fn wake_token_is_valid(tok: WakeToken) -> bool {
    return tok.owner != 0 && tok.gen != 0;
}

// Discriminator for `LinkEvent`, describing push notifications from an event-loop host into
// a protocol driver. Defaults to `Data` in `LinkEvent { .. }`.
enum LinkEventKind {
    // New inbound connection accepted; `listener` identifies the listening socket and `link`
    // identifies the accepted client socket.
    Accepted,
    // Outbound non-blocking connect completed (or failed if `err != IoError.None`).
    Connected,
    // Incoming bytes arrived in `LinkEvent.data` (zero-copy view valid for the callback).
    Data,
    // Send buffer has capacity again; driver may flush queued outbound bytes.
    Writable,
    // Peer sent orderly EOF (half-close); no further `Data` bytes are expected.
    Eof,
    // Link is closed and torn down; drivers should release per-link state.
    Closed,
    // Scheduled timer fired; `LinkEvent.timer_id` identifies the timer.
    Timer,
    // External async driver resumed a parked task identified by `LinkEvent.token`.
    Wake,
    // Cooperative housekeeping tick inviting the driver to pump pending work.
    Pump,
}

// Zero-copy push event delivered from an event-loop host into a protocol driver.
struct LinkEvent {
    kind:     LinkEventKind = LinkEventKind.Data,
    link:     IoLink        = IoLink { .. },
    listener: IoLink        = IoLink { .. },
    tag:      u64           = 0,
    data:     const u8[:]   = "",
    err:      IoError       = IoError.None,
    timer_id: u64           = 0,
    token:    WakeToken     = WakeToken { .. },
}

// Protocol-agnostic compile-time middleware verdict shared across decoupled L7 layers.
enum LayerVerdict {
    // Pass the request or event onward to the next middleware or handler.
    Continue,
    // Stop further layer processing and reply immediately with the given HTTP status code.
    ShortCircuit { status_code: u16 },
    // Stop processing and abort the exchange/connection with a layer-defined error code.
    Abort { err_code: i32 },
}
