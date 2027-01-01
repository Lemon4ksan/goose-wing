// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-allocation `goose-io` v0.1 contract adapter over `net::Host`.
// Enables standalone `goose-io` protocol libraries (HTTP servers, database wire
// clients, RPC engines) to compose side-by-side on a single `goose-wing` event loop.
// ============================================================================
// goose-io v0.1 Adapter over net::Host (net/goose_io.goose)
// ----------------------------------------------------------------------------
//   Link / Listener / Address / Event / parse_address
//     -> Host loop adapter, pool spans, pause/resume RX, half-close, abort
//
// Usage:
//   let ep, ok = goose_io::parse_address("127.0.0.1:8080");
// ============================================================================
namespace wing_io;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import os;
import core;
import net.driver;
import .io_host;

namespace core = wing_core;
namespace goose_io = wing_io;
namespace net = wing_net;
namespace net_internal = wing_net_internal;

const HOST_LOOP_MAX_SEND:       i64 = 65536;
const HOST_LOOP_MAX_PAUSED_RX:  i64 = 1048576;
const HOST_LOOP_MIN_POOL_ALLOC: i64 = 1024;
const HOST_LOOP_TICK_PERIOD_MS: i64 = 100;
const HOST_LOOP_OWNER_ID:       u16 = 600;
const HOST_LOOP_TIMER_ID:       u64 = 900001;
const HOST_LOOP_BACKLOG:        i32 = 128;
const MAX_PORT_NUMBER:          u32 = 65535;
const MIN_UNPRIVILEGED_PORT:    u16 = 1024;
const MAX_GEN_VALUE:            u32 = 0xFFFFFFFF;

// ---- goose-io v0.1 Contract Types & Predicates -----------------------------

struct Link {
    slot: u32 = 0,
    gen:  u32 = 0,
}

inline fn is_valid(l: Link) -> bool {
    return l.gen != 0;
}

inline fn same(a: Link, b: Link) -> bool {
    return a.gen != 0 && a.slot == b.slot && a.gen == b.gen;
}

struct Listener {
    id: u32 = 0,
}

inline fn is_listener(l: Listener) -> bool {
    return l.id != 0;
}

inline fn same(a: Listener, b: Listener) -> bool {
    return a.id != 0 && a.id == b.id;
}

struct Address {
    text: u8[..56] = [],
}

inline fn is_empty(a: Address) -> bool {
    return a.text.len == 0;
}

// Result of HostLoop.send and HostLoop.send2 calls in the goose-io v0.1 contract.
enum SendStatus {
    // Bytes were written immediately or queued in the slot's TX pool span
    // (also returned for empty writes where total_len <= 0).
    Sent,
    // Remaining send_room was smaller than total_len (records a writable
    // episode so Event.Writable fires once room reaches max_refused), or TX
    // pool allocation failed (returns Full without calling record_refused_send).
    Full,
    // Combined write length exceeded HOST_LOOP_MAX_SEND (65536 bytes).
    TooLarge,
    // Slot is still in Connecting or PendingConnectFail; wait for Event.Opened
    // (or Event.Closed) before sending.
    NotOpen,
    // Invalid/closed handle, delivering_closed, Closing state, local write
    // shutdown already called, or the underlying send failed with Closed/
    // InvalidArgument (triggers teardown to Closing).
    Closed,
}

// Categorized outbound dial failure carried in CloseReason.ConnectFailed.
// connect_failure_from_errno maps hardcoded Linux errno values (111, 110, 101,
// 13, 12, 22); any other errno maps to Other for IPv6 or Refused for IPv4.
enum ConnectFailure {
    // Connection refused (errno 111, or default fallback for non-IPv6 errors).
    Refused,
    // Dial deadline elapsed (connect_ms timer) or errno 110.
    TimedOut,
    // Network unreachable (errno 101).
    Unreachable,
    // Permission denied (errno 13).
    Denied,
    // Out of kernel/socket resources (errno 12).
    NoResources,
    // Address failed parse_numeric_endpoint or link_connect returned
    // InvalidArgument (or errno 22).
    BadAddress,
    // Draining/closed loop, other IPv6 errno, or unmapped dial failure.
    Other,
}

// Terminal cause reported in Event.Closed.why.
// Defined by the goose-io v0.1 contract; note that IdleTimeout and
// HalfCloseTimeout are never emitted by HostLoop in net/goose_io.goose.
enum CloseReason {
    // Clean peer EOF teardown (after keep_open_on_eof is false or write_shut_sent).
    PeerClosed,
    // Abrupt close without prior PeerEof (including ECONNRESET 104 / EPIPE 32
    // or broken pipe during TX flush).
    PeerReset,
    // Outbound dial failed before opening; inspect kind for details.
    ConnectFailed { kind: ConnectFailure },
    // Part of the goose-io v0.1 contract for idle timeouts; not emitted by
    // HostLoop in this file.
    IdleTimeout,
    // Part of the goose-io v0.1 contract for half-close timeouts; not emitted
    // by HostLoop in this file.
    HalfCloseTimeout,
    // Closed or reset locally via close(io, link) or reset(io, link).
    Local,
    // Aborted because stop(io, grace_ms) grace deadline expired.
    Shutdown,
    // Closed because paused RX overflowed HOST_LOOP_MAX_PAUSED_RX (1 MiB) or
    // paused RX buffer allocation failed.
    Error,
    // Non-portable OS error code (emitted by record_raw_host_close for
    // non-zero last_errno values other than 104 and 32).
    LoopSpecific { code: i32 },
}

inline fn is_connect_failed(r: CloseReason) -> bool {
    return match r {
        ConnectFailed _ => true,
        _ => false,
    };
}

inline fn is_portable(r: CloseReason) -> bool {
    return match r {
        LoopSpecific _ => false,
        _ => true,
    };
}

// Failure classification stored in ListenError.kind returned by listen.
// Package-local enum; Denied is part of the goose-io v0.1 contract but is not
// currently returned by classify_listen_failure or listen in this file.
enum ListenErrorKind {
    // Listener bound and registered successfully.
    None,
    // Port conflict detected by has_conflicting_listener_port, or heuristic
    // match in classify_listen_failure (IPv4 127.0.0.1/0.0.0.0, port >= 1024).
    AddressInUse,
    // Address failed parse_numeric_endpoint or link_listen returned
    // InvalidArgument.
    BadAddress,
    // Part of the goose-io v0.1 contract for permission errors; not emitted
    // by HostLoop in this file.
    Denied,
    // link_listen returned BufferFull or LimitExceeded.
    NoResources,
    // Loop draining/closed or any other bind failure.
    Other,
}

struct ListenError {
    kind: ListenErrorKind = ListenErrorKind.None,
    code: i32             = 0,
}

inline fn failed(e: ListenError) -> bool {
    return e.kind != ListenErrorKind.None;
}

// Event delivered to the serve callback on each HostLoop pass.
// Link events carry (link, tag, user); Tick and PassEnd are loop-level events
// (is_link_event returns false, and tag_of/user_of/link_of return zero values).
enum Event {
    // New inbound accepted socket (listener is valid) or completed outbound
    // dial / virtual pair endpoint (listener is zero).
    Opened { link: Link, tag: u16, user: u32, listener: Listener },
    // Inbound payload slice valid only until the next poll pass; copy it if
    // needed past the callback.
    Data { link: Link, tag: u16, user: u32, bytes: const u8[:] },
    // Previously refused send (SendStatus.Full) now has enough send_room for
    // the largest refused write in the episode.
    Writable { link: Link, tag: u16, user: u32 },
    // Peer closed its write side. After this callback, HostLoop closes the
    // slot unless keep_open_on_eof is true and write_shut_sent is false.
    PeerEof { link: Link, tag: u16, user: u32 },
    // Final event for link. After this callback, the slot is finalized and
    // recycled with an incremented generation.
    Closed { link: Link, tag: u16, user: u32, why: CloseReason },
    // Loop timer event fired when a periodic (100 ms) or tick_by deadline is
    // due. Suppressed once Draining with zero active slots.
    Tick { now_ms: i64 },
    // Emitted once at the end of a pass if at least one link event was
    // delivered during that pass.
    PassEnd,
}

inline fn is_link_event(ev: Event) -> bool {
    return match ev {
        Tick _ => false,
        PassEnd => false,
        _ => true,
    };
}

inline fn tag_of(ev: Event) -> u16 {
    return match ev {
        Opened x => x.tag,
        Data x => x.tag,
        Writable x => x.tag,
        PeerEof x => x.tag,
        Closed x => x.tag,
        _ => 0,
    };
}

inline fn user_of(ev: Event) -> u32 {
    return match ev {
        Opened x => x.user,
        Data x => x.user,
        Writable x => x.user,
        PeerEof x => x.user,
        Closed x => x.user,
        _ => 0,
    };
}

inline fn link_of(ev: Event) -> Link {
    return match ev {
        Opened x => x.link,
        Data x => x.link,
        Writable x => x.link,
        PeerEof x => x.link,
        Closed x => x.link,
        _ => Link { .. },
    };
}

// ---- Compile-Time Contract Verifiers ---------------------------------------

fn require_core<Io>(io: Io&) {
    if false {
        let zero_u16:   u16 = 0;
        let zero_u32:   u32 = 0;
        let zero_i64:   i64 = 0;
        let timeout_ms: i64 = 1000;
        let lst, lerr = io.listen("127.0.0.1:0", zero_u16);
        let _lp:   Listener    = lst;
        let _le:   ListenError = lerr;
        let _port: u16         = io.listener_port(lst);
        let lnk:   Link        = io.dial("127.0.0.1:1", zero_u16, timeout_ms);
        var sample: u8[1] = [0];
        let _st: SendStatus = io.send(lnk, sample[..]);
        let _ms: i64        = io.max_send();
        io.pause_reading(lnk, true);
        io.close(lnk);
        io.set_user(lnk, zero_u32);
        let _now: i64 = io.now_ms();
        io.tick_by(zero_i64);
        io.serve() { loop_ref, ev =>
            let _ev_chk: Event = ev;
            loop_ref.stop(zero_i64);
        };
        io.stop(zero_i64);
        let _dr: bool = io.draining();
    }
}

fn require_half_close<Io>(io: Io&) {
    if false {
        let lnk = Link { .. };
        io.set_keep_open_on_eof(lnk, true);
        io.shutdown_write(lnk);
    }
}

fn require_sizing<Io>(io: Io&) {
    if false {
        let lnk = Link { .. };
        var head: u8[1] = [0];
        var tail: u8[1] = [0];
        let _room: i64        = io.send_room(lnk);
        let _st:   SendStatus = io.send2(lnk, head[..], tail[..]);
    }
}

fn require_abort<Io>(io: Io&) {
    if false {
        let lnk = Link { .. };
        io.reset(lnk);
    }
}

fn require_inspection<Io>(io: Io&) {
    if false {
        let lnk = Link { .. };
        let _peer: Address = io.peer_address(lnk);
        let _usr:  u32     = io.user(lnk);
        io.stop_listening(Listener { .. });
    }
}

// ---- Strict Numeric Endpoint Parser ----------------------------------------

// Controls whether parse_endpoint_port, parse_bracketed_ipv6_endpoint, and
// parse_numeric_endpoint accept port 0 (ephemeral bind) or require 1..65535.
enum EndpointPortRule {
    // Require port in 1..65535 (used by dial).
    NonZeroOnly,
    // Permit port 0 in addition to 1..65535 (used by listen and parse_address).
    AllowZero,
}

// Parses a strict decimal TCP port (0..65535) rejecting leading zeros and signs.
//
// Example:
//   port_str = "5432", rule = EndpointPortRule.NonZeroOnly
//   returns: 5432, ok = true
fn parse_endpoint_port(port_str: const u8[:], rule: EndpointPortRule) -> u16, bool {
    guard port_str.len >= 1 && port_str.len <= 5 else { return 0, false; }
    guard port_str.len == 1 || port_str[0] != '0' else { return 0, false; }
    let val, ok = port_str.parse_u32_dec();
    guard ok && val <= MAX_PORT_NUMBER else { return 0, false; }
    guard val != 0 || rule == EndpointPortRule.AllowZero else { return 0, false; }
    return val as u16, true;
}

// Parses a strict 4-octet decimal IPv4 literal rejecting hostnames and leading zeros.
//
// Example:
//   ip_str = "127.0.0.1"
//   returns: true
fn parse_strict_ipv4(ip_str: const u8[:]) -> bool {
    guard ip_str.len >= 7 && ip_str.len <= 15 else { return false; }
    var rest = ip_str;
    for _ in 3 {
        let head, tail, has_dot = rest.split_once_byte('.');
        guard has_dot && head.len > 0 else { return false; }
        let _, ok = url::parse_ipv4_decimal_octet(head);
        guard ok else { return false; }
        rest = tail;
    }
    let _, ok_last = url::parse_ipv4_decimal_octet(rest);
    return ok_last;
}

struct ParsedEndpoint {
    canonical: Address  = Address { .. },
    host:      u8[..46] = [],
    port:      u16      = 0,
    is_ipv6:   bool     = false,
}

fn finish_endpoint(
    out:     ParsedEndpoint&,
    host:    const u8[:],
    port:    u16,
    bracket: bool,
) -> ParsedEndpoint, bool {
    if bracket { guard out.canonical.text.try_push('[') else { return out, false; } }
    guard out.canonical.text.try_append(host) else { return out, false; }
    if bracket { guard out.canonical.text.try_push(']') else { return out, false; } }
    guard out.canonical.text.try_push(':') else { return out, false; }
    goose_core::format_u32_dec(port, out.canonical.text);
    out.port = port;
    return out, true;
}

// Parses a bracketed numeric IPv6 endpoint `[ip]:port` rejecting `%zone` identifiers.
//
// Example:
//   raw = "[::1]:8080", rule = EndpointPortRule.NonZeroOnly
//   returns: ParsedEndpoint { canonical: "[::1]:8080", host: "::1", port: 8080, is_ipv6: true }, ok = true
fn parse_bracketed_ipv6_endpoint(raw: const u8[:], rule: EndpointPortRule) -> ParsedEndpoint, bool {
    var out = ParsedEndpoint { is_ipv6: true, .. };
    guard raw.len >= 5 else { return out, false; }
    let close_idx = raw.index_of_byte(']');
    guard close_idx > 1 && close_idx <= raw.len - 3 else { return out, false; }
    guard raw[close_idx + 1] == ':' else { return out, false; }
    let ip_part = raw[1..close_idx];
    let port_part = raw[close_idx + 2..];
    guard !ip_part.contains_byte('%') && !ip_part.contains_byte('[') else { return out, false; }
    let port, ok_port = parse_endpoint_port(port_part, rule);
    guard ok_port else { return out, false; }
    let _, ok_oct = url::parse_ipv6_octets(ip_part);
    guard ok_oct else { return out, false; }
    guard url::parse_and_compress_ipv6(ip_part, out.host) else { return out, false; }
    return finish_endpoint(out, out.host[..], port, true);
}

// Parses a strict numeric `"ip:port"` (IPv4) or `"[ip]:port"` (IPv6) endpoint.
// Rejects DNS hostnames, unbracketed IPv6 literals, and `%zone` scope suffixes.
//
// Example:
//   raw = "127.0.0.1:8080", rule = EndpointPortRule.NonZeroOnly
//   returns: ParsedEndpoint { canonical: "127.0.0.1:8080", host: "127.0.0.1", port: 8080 }, ok = true
fn parse_numeric_endpoint(raw: const u8[:], rule: EndpointPortRule) -> ParsedEndpoint, bool {
    var out = ParsedEndpoint { .. };
    guard raw.len >= 3 && raw.len <= 56 && !raw.contains_byte('%') else { return out, false; }
    if raw[0] == '[' {
        return parse_bracketed_ipv6_endpoint(raw, rule);
    }
    let host_part, port_part, has_colon = raw.split_once_byte(':');
    guard has_colon && !port_part.contains_byte(':') else { return out, false; }
    guard parse_strict_ipv4(host_part) else { return out, false; }
    let port, ok_port = parse_endpoint_port(port_part, rule);
    guard ok_port else { return out, false; }
    guard out.host.try_set(host_part) else { return out, false; }
    return finish_endpoint(out, host_part, port, false);
}

// Parses a strict numeric socket address into a canonical `Address` value.
//
// Example:
//   raw = "127.0.0.1:443"
//   returns: Address { text: "127.0.0.1:443" }, ok = true
fn parse_address(raw: const u8[:]) -> Address, bool {
    let ep, ok = parse_numeric_endpoint(raw, EndpointPortRule.AllowZero);
    guard ok else { return Address { .. }, false; }
    return ep.canonical, true;
}

// ---- HostLoop Internal Slot, Coalescing Byte Pool & Staging State ----------

// Run state of HostLoop in the goose-io adapter.
// Distinct from LoopState (Created/Running/Stopped) in net/event_loop.goose:
// HostLoop uses Draining for graceful shutdown until active_slot_count hits 0
// or grace_deadline_ms expires, and resets back to Idle in reset_loop_session.
enum LoopRunState {
    // Initial state before serve starts, or after reset_loop_session completes.
    Idle,
    // Set when serve begins if previously Idle; accepts new listeners and dials.
    Running,
    // Set by stop(io, grace_ms); stops listeners, rejects new dials/virtual
    // pairs, and exits serve once active_slot_count == 0 or grace expires.
    Draining,
}

// Internal lifecycle state of an AdapterSlot in HostLoop.
// Distinct from LinkSlotState (in io_host_internal.goose): AdapterSlot has
// PendingConnectFail for deferred dial errors and no Listening state (listeners
// live in HostLoop.listeners). Default is Free.
enum AdapterSlotState {
    // Unallocated slot sitting on free_slots.
    Free,
    // Dial failed synchronously; deferred until sweep_pass_deadlines moves it
    // to Closing so Event.Closed fires on the next pass.
    PendingConnectFail,
    // Outbound connect or deferred virtual/sync-open handshake awaiting Opened.
    Connecting,
    // Active connection permitted to exchange data, pause RX, and half-close.
    Open,
    // Slot draining TX or waiting to emit Event.Closed before recycling.
    Closing,
}

struct FreeByteRun {
    off: u32 = 0,
    cap: u32 = 0,
}

struct ListenerEntry {
    host_link: core::IoLink = core::IoLink { .. },
    host_text: u8[..46]     = [],
    id:        u32          = 0,
    port:      u16          = 0,
    tag:       u16          = 0,
    active:    bool         = false,
}

struct PoolSpan {
    head:   i64  = 0,
    len:    i64  = 0,
    off:    u32  = 0,
    cap:    u32  = 0,
    active: bool = false,
}

// Selects which PoolSpan field (tx or rx) release_slot_span clears and
// returns to the HostLoop coalescing byte pool.
enum SpanKind {
    // Outbound queued write buffer (AdapterSlot.tx).
    Tx,
    // Stashed inbound bytes buffered while user_rx_paused is true
    // (AdapterSlot.rx).
    Rx,
}

struct AdapterSlot {
    host_link:           core::IoLink     = core::IoLink { .. },
    peer_addr:           Address          = Address { .. },
    tx:                  PoolSpan         = PoolSpan { .. },
    rx:                  PoolSpan         = PoolSpan { .. },
    max_refused:         i64              = 0,
    connect_deadline_ms: i64              = 0,
    ready_pass:          u64              = 0,
    writable_pass:       u64              = 0,
    unpause_pass:        u64              = 0,
    gen:                 u32              = 1,
    user:                u32              = 0,
    listener:            Listener         = Listener { .. },
    tag:                 u16              = 0,
    state:               AdapterSlotState = AdapterSlotState.Free,
    close_why:           CloseReason      = CloseReason.Local,
    in_use:              bool             = false,
    has_connect_tmo:     bool             = false,
    pending_opened:      bool             = false,
    rx_held_for_open:    bool             = false,
    user_rx_paused:      bool             = false,
    paused_eof_pending:  bool             = false,
    peer_eof_seen:       bool             = false,
    keep_open_on_eof:    bool             = false,
    local_write_shut:    bool             = false,
    write_shut_sent:     bool             = false,
    writable_episode:    bool             = false,
    pending_writable:    bool             = false,
    ready_to_close:      bool             = false,
    delivering_closed:   bool             = false,
}

struct RawHostEvent {
    kind:     core::LinkEventKind = core::LinkEventKind.Data,
    link:     core::IoLink        = core::IoLink { .. },
    listener: core::IoLink        = core::IoLink { .. },
    tag:      u64                 = 0,
    data_off: u32                 = 0,
    data_len: u32                 = 0,
}

root struct PollBatch {
    events: RawHostEvent[>..] = [],
    bytes:  u8[>..]           = [],
}

fn wing_core::on_link_event(batch: goose_io::PollBatch&, _host: net::Host&, ev: const core::LinkEvent&) {
    if ev.kind == core::LinkEventKind.Timer || ev.kind == core::LinkEventKind.Wake ||
       ev.kind == core::LinkEventKind.Pump {
        return;
    }
    var item = goose_io::RawHostEvent {
        kind:     ev.kind,
        link:     ev.link,
        listener: ev.listener,
        tag:      ev.tag,
        ..
    };
    if ev.kind == core::LinkEventKind.Data && ev.data.len > 0 {
        let start = batch.bytes.len;
        if start <= 0xFFFFFFFF && goose_core::add_sat_i64(start, ev.data.len) <= 0xFFFFFFFF {
            batch.bytes.append(ev.data);
            item.data_off = start as u32;
            item.data_len = ev.data.len as u32;
        }
    }
    batch.events.push(item);
}

const DEFAULT_HOST_LOOP_DRIVER_CFG: net_internal::TransportDriverConfig = net_internal::TransportDriverConfig {
    active_kind: net_internal::TransportDriverKind.Auto,
    is_probed:   false,
    ..
};

root struct HostLoop {
    host:                  net::Host          = net::new_host(DEFAULT_HOST_LOOP_DRIVER_CFG),
    out_bytes:             u8[>..]            = [],
    out_free_runs:         FreeByteRun[>..<]  = [],
    slots:                 AdapterSlot[>..]   = [],
    free_slots:            u32[>..<]          = [],
    host_to_adapter:       i32[>..]           = [],
    listeners:             ListenerEntry[>..] = [],
    last_now_ns:           u64                = 0,
    last_now_ms:           i64                = 0,
    next_periodic_tick_ms: i64                = 0,
    user_tick_ms:          i64                = 0,
    grace_deadline_ms:     i64                = 0,
    pass_seq:              u64                = 0,
    active_slot_count:     i64                = 0,
    last_os_error:         i32                = 0,
    next_listener_id:      u32                = 1,
    run_state:             LoopRunState       = LoopRunState.Idle,
    has_user_tick:         bool               = false,
    has_grace_deadline:    bool               = false,
}

// ---- Coalescing Outbound Byte Pool Helpers ---------------------------------

fn pool_alloc_run(io: HostLoop&, min_cap: i64) -> u32, u32 {
    guard min_cap > 0 && min_cap <= 0x7FFFFFFF else { return 0, 0; }
    let cap = max(next_pow2(min_cap), HOST_LOOP_MIN_POOL_ALLOC);
    guard cap > 0 && cap <= 0x7FFFFFFF else { return 0, 0; }
    var match_k: i64 = -1;
    for &run, k in io.out_free_runs {
        if run.cap >= cap {
            match_k = k;
            break;
        }
    }
    if match_k >= 0 && match_k < io.out_free_runs.len {
        let alloc_off = io.out_free_runs[match_k].off;
        let full_cap = io.out_free_runs[match_k].cap;
        let rem_cap = full_cap - cap;
        if rem_cap >= HOST_LOOP_MIN_POOL_ALLOC {
            io.out_free_runs[match_k].off = goose_core::add_sat_u64(alloc_off, cap as u64) as u32;
            io.out_free_runs[match_k].cap = rem_cap as u32;
            return alloc_off, cap as u32;
        }
        let _ = swap_remove(io.out_free_runs, match_k);
        return alloc_off, full_cap;
    }
    guard io.out_bytes.len <= 0xFFFFFFFF && goose_core::add_sat_i64(io.out_bytes.len, cap) <= 0xFFFFFFFF else {
        return 0, 0;
    }
    let off = io.out_bytes.len as u32;
    let zero: u8 = 0;
    push_n(io.out_bytes, zero, cap);
    return off, cap as u32;
}

fn find_adjacent_free_runs(runs: const FreeByteRun[:], off: u32, end_u64: u64) -> i64, i64 {
    var left_idx:  i64 = -1;
    var right_idx: i64 = -1;
    for &run, k in runs {
        let r_off: u64 = run.off;
        let r_cap: u64 = run.cap;
        if left_idx < 0 && (r_off + r_cap) == off {
            left_idx = k;
        } else if right_idx < 0 && end_u64 == r_off {
            right_idx = k;
        }
    }
    return left_idx, right_idx;
}

inline fn maybe_reclaim_empty_pool(io: HostLoop&) {
    if io.out_free_runs.len == 1 && io.out_free_runs[0].off == 0 &&
       io.out_free_runs[0].cap >= io.out_bytes.len {
        io.out_free_runs.clear();
        io.out_bytes.clear();
    }
}

fn pool_free_run(io: HostLoop&, off: u32, cap: u32) {
    guard cap > 0 else { return; }
    let left_idx, right_idx = find_adjacent_free_runs(
        io.out_free_runs[..], off, goose_core::add_sat_u64(off, cap),
    );
    let n_runs = io.out_free_runs.len;
    if left_idx >= 0 && left_idx < n_runs {
        let right_extra: u64 = if right_idx >= 0 && right_idx < n_runs {
            io.out_free_runs[right_idx].cap
        } else {
            0
        };
        let extra = goose_core::add_sat_u64(cap, right_extra);
        let merged = goose_core::add_sat_u64(io.out_free_runs[left_idx].cap, extra);
        io.out_free_runs[left_idx].cap = min(merged, 0xFFFFFFFF) as u32;
        if right_idx >= 0 && right_idx < n_runs {
            let _ = swap_remove(io.out_free_runs, right_idx);
        }
        maybe_reclaim_empty_pool(io);
        return;
    }
    if right_idx >= 0 && right_idx < n_runs {
        let merged = goose_core::add_sat_u64(io.out_free_runs[right_idx].cap, cap);
        io.out_free_runs[right_idx].off = off;
        io.out_free_runs[right_idx].cap = min(merged, 0xFFFFFFFF) as u32;
        maybe_reclaim_empty_pool(io);
        return;
    }
    io.out_free_runs.push(FreeByteRun { off: off, cap: cap });
    maybe_reclaim_empty_pool(io);
}

fn move_pool_bytes(out_bytes: u8[>..]&, dst: i64, src: i64, len: i64) {
    let blen = out_bytes.len;
    guard dst >= 0 && src >= 0 && len > 0 && len <= blen && src <= blen && dst <= blen else {
        return;
    }
    let src_e = src + len;
    let dst_e = dst + len;
    if src <= src_e && dst <= dst_e && src_e <= blen && dst_e <= blen {
        out_bytes[dst..dst_e].move_from(out_bytes[src..src_e]);
    }
}

fn pool_realloc_run(
    io:          HostLoop&,
    old_off:     u32,
    old_cap:     u32,
    used_len:    i64,
    min_new_cap: i64,
) -> u32, u32 {
    let new_off, new_cap = pool_alloc_run(io, min_new_cap);
    guard new_cap > 0 else { return old_off, old_cap; }
    move_pool_bytes(io.out_bytes, new_off, old_off, used_len);
    pool_free_run(io, old_off, old_cap);
    return new_off, new_cap;
}

// ---- Clock, Lifecycle & Handle Lookup Helpers ------------------------------

fn now_ms(io: HostLoop&) -> i64 {
    let inst = core::monotonic_now();
    io.last_now_ns = max(io.last_now_ns, inst.nanos);
    let ms = core::as_millis(
        core::duration_since(
            core::MonotonicInstant { nanos: io.last_now_ns },
            core::MonotonicInstant { nanos: 0 },
        ),
    );
    io.last_now_ms = max(io.last_now_ms, ms);
    return io.last_now_ms;
}

inline fn next_slot_gen(cur: u32) -> u32 {
    return if cur >= MAX_GEN_VALUE { 1 } else { goose_core::add_sat_u64(cur, 1) as u32 };
}

fn slot_link_handle(io: const HostLoop&, idx: i64) -> Link {
    guard idx >= 0 && idx < io.slots.len else { return Link { .. }; }
    return Link { slot: idx as u32, gen: io.slots[idx].gen };
}

fn match_live_slot(io: const HostLoop&, link: Link) -> i64 {
    guard link.gen != 0 else { return -1; }
    let idx = link.slot as i64;
    guard idx >= 0 && idx < io.slots.len && io.slots[idx].in_use && io.slots[idx].gen == link.gen else {
        return -1;
    }
    return idx;
}

fn bind_host_link(io: HostLoop&, slot_idx: i64, h_link: core::IoLink) {
    guard slot_idx >= 0 && slot_idx < io.slots.len else { return; }
    io.slots[slot_idx].host_link = h_link;
    guard core::io_link_is_valid(h_link) else { return; }
    let h_slot = core::io_link_slot(h_link);
    guard h_slot >= 0 else { return; }
    if h_slot >= io.host_to_adapter.len {
        let empty_slot: i32 = -1;
        push_n(io.host_to_adapter, empty_slot, (h_slot - io.host_to_adapter.len) + 1);
    }
    guard h_slot < io.host_to_adapter.len else { return; }
    io.host_to_adapter[h_slot] = slot_idx as i32;
}

fn unbind_host_link(io: HostLoop&, slot_idx: i64) {
    guard slot_idx >= 0 && slot_idx < io.slots.len else { return; }
    let h_link = io.slots[slot_idx].host_link;
    if core::io_link_is_valid(h_link) {
        let h_slot = core::io_link_slot(h_link);
        if h_slot >= 0 && h_slot < io.host_to_adapter.len &&
           io.host_to_adapter[h_slot] == (slot_idx as i32) {
            io.host_to_adapter[h_slot] = -1;
        }
    }
    io.slots[slot_idx].host_link = core::IoLink { .. };
}

fn match_host_link_slot(io: const HostLoop&, h_link: core::IoLink) -> i64 {
    guard core::io_link_is_valid(h_link) else { return -1; }
    let h_slot = core::io_link_slot(h_link);
    guard h_slot >= 0 && h_slot < io.host_to_adapter.len else { return -1; }
    let idx: i64 = io.host_to_adapter[h_slot];
    guard idx >= 0 && idx < io.slots.len else { return -1; }
    guard io.slots[idx].in_use && io.slots[idx].host_link.raw == h_link.raw else { return -1; }
    return idx;
}

fn alloc_adapter_slot(io: HostLoop&, tag: u16, state: AdapterSlotState) -> i64 {
    var idx: i64 = -1;
    var gen: u32 = 1;
    if io.free_slots.len > 0 {
        let top = io.free_slots.len - 1;
        idx = io.free_slots[top];
        io.free_slots.resize(top);
        guard idx >= 0 && idx < io.slots.len else { return -1; }
        gen = max(1, io.slots[idx].gen);
    } else {
        idx = io.slots.len;
        io.slots.push(AdapterSlot { .. });
    }
    guard idx >= 0 && idx < io.slots.len else { return -1; }
    io.slots[idx] = AdapterSlot { gen: gen, tag: tag, state: state, in_use: true, .. };
    io.active_slot_count = goose_core::add_sat_i64(io.active_slot_count, 1);
    return idx;
}

fn release_slot_span(io: HostLoop&, idx: i64, kind: SpanKind) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    let span = if kind == SpanKind.Tx { io.slots[idx].tx } else { io.slots[idx].rx };
    if kind == SpanKind.Tx {
        io.slots[idx].tx = PoolSpan { .. };
    } else {
        io.slots[idx].rx = PoolSpan { .. };
    }
    pool_free_run(io, span.off, span.cap);
}

fn free_slot_buffers(io: HostLoop&, idx: i64) {
    release_slot_span(io, idx, SpanKind.Tx);
    release_slot_span(io, idx, SpanKind.Rx);
}

fn finalize_closed_slot(io: HostLoop&, idx: i64) {
    guard idx >= 0 && idx < io.slots.len && io.slots[idx].in_use else { return; }
    let h_link = io.slots[idx].host_link;
    let next_g = next_slot_gen(io.slots[idx].gen);
    if core::io_link_is_valid(h_link) {
        let _ = net::link_close(io.host, h_link);
    }
    unbind_host_link(io, idx);
    free_slot_buffers(io, idx);
    guard idx < io.slots.len else { return; }
    io.slots[idx] = AdapterSlot { gen: next_g, .. };
    io.free_slots.push(idx as u32);
    if io.active_slot_count > 0 {
        io.active_slot_count = goose_core::sub_sat_i64(io.active_slot_count, 1);
    }
}

fn reset_loop_session(io: HostLoop&) {
    for i in io.slots.len {
        guard i < io.slots.len else { break; }
        if io.slots[i].in_use {
            finalize_closed_slot(io, i);
        }
    }
    stop_all_active_listeners(io);
    let _ = net::link_cancel_timer(io.host, HOST_LOOP_TIMER_ID);
    io.out_bytes.clear();
    io.out_free_runs.clear();
    io.active_slot_count = 0;
    io.has_user_tick = false;
    io.has_grace_deadline = false;
    io.run_state = LoopRunState.Idle;
}

// Releases all links, listeners, and OS descriptors owned by `io`.
fn close_host_loop(io: HostLoop&) {
    reset_loop_session(io);
    if io.host.is_open {
        net::close_host(io.host);
    }
}

// ---- Outbound Queue & Episode-Based Writable Tracking ----------------------

inline fn slot_queued_bytes(slot: const AdapterSlot&) -> i64 {
    guard slot.tx.active && slot.tx.len > slot.tx.head else { return 0; }
    return goose_core::sub_sat_i64(slot.tx.len, slot.tx.head);
}

inline fn calc_slot_send_room(slot: const AdapterSlot&) -> i64 {
    guard slot.in_use && slot.state == AdapterSlotState.Open && !slot.local_write_shut else {
        return 0;
    }
    return goose_core::sub_sat_i64(HOST_LOOP_MAX_SEND, slot_queued_bytes(slot));
}

fn record_refused_send(slot: AdapterSlot&, attempted_len: i64) {
    slot.pending_writable = false;
    slot.max_refused = if !slot.writable_episode { attempted_len } else { max(slot.max_refused, attempted_len) };
    slot.writable_episode = true;
}

fn check_writable_episode(io: HostLoop&, idx: i64) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    let slot .= io.slots[idx];
    let room = calc_slot_send_room(slot);
    guard slot.writable_episode && room >= slot.max_refused else { return; }
    slot.writable_episode = false;
    slot.max_refused = 0;
    slot.pending_writable = true;
    slot.writable_pass = goose_core::add_sat_u64(io.pass_seq, 1);
}

fn write_pool_bytes(out_bytes: u8[>..]&, off: u32, cur_len: i64, data: const u8[:]) -> i64, bool {
    let blen = out_bytes.len;
    guard cur_len >= 0 && cur_len <= blen && data.len <= blen else { return cur_len, false; }
    let dst_s = off + cur_len;
    let dst_e = dst_s + data.len;
    guard dst_s >= 0 && dst_e >= dst_s && dst_e <= blen else { return cur_len, false; }
    out_bytes[dst_s..dst_e].copy_from(data);
    return cur_len + data.len, true;
}

fn ensure_span_cap(io: HostLoop&, span: PoolSpan, target_cap: i64) -> PoolSpan {
    var out = span;
    if !out.active {
        let off, cap = pool_alloc_run(io, target_cap);
        guard cap > 0 else { return PoolSpan { .. }; }
        out = PoolSpan { off: off, cap: cap, active: true, .. };
    } else if target_cap > out.cap {
        let new_off, new_cap = pool_realloc_run(io, out.off, out.cap, out.len, target_cap);
        out.off = new_off;
        out.cap = new_cap;
    }
    return out;
}

fn compact_slot_tx_in_place(io: HostLoop&, idx: i64) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    let tx = io.slots[idx].tx;
    guard tx.head > 0 else { return; }
    let unread = if tx.len > tx.head { tx.len - tx.head } else { 0 };
    if unread > 0 {
        move_pool_bytes(io.out_bytes, tx.off, tx.off + tx.head, unread);
    }
    guard idx < io.slots.len else { return; }
    io.slots[idx].tx.head = 0;
    io.slots[idx].tx.len = unread;
}

fn enqueue_slot_tx(io: HostLoop&, idx: i64, data: const u8[:]) -> bool {
    guard idx >= 0 && idx < io.slots.len && data.len > 0 else { return data.len == 0; }
    if io.slots[idx].tx.active && goose_core::add_sat_i64(io.slots[idx].tx.len, data.len) > io.slots[idx].tx.cap {
        compact_slot_tx_in_place(io, idx);
    }
    guard idx < io.slots.len else { return false; }
    var tx = io.slots[idx].tx;
    let needed = goose_core::add_sat_i64(tx.len, data.len);
    if !tx.active || needed > tx.cap {
        let target_cap = min(max(next_pow2(needed), HOST_LOOP_MIN_POOL_ALLOC), HOST_LOOP_MAX_SEND);
        tx = ensure_span_cap(io, tx, target_cap);
    }
    guard tx.active && goose_core::add_sat_i64(tx.len, data.len) <= tx.cap else { return false; }
    let next_len, ok_w = write_pool_bytes(io.out_bytes, tx.off, tx.len, data);
    guard ok_w else { return false; }
    tx.len = next_len;
    guard idx < io.slots.len else { return false; }
    io.slots[idx].tx = tx;
    return true;
}

fn teardown_slot_to_closing(io: HostLoop&, idx: i64, why: CloseReason, pass_target: u64) {
    unbind_host_link(io, idx);
    free_slot_buffers(io, idx);
    guard idx >= 0 && idx < io.slots.len else { return; }
    let slot .= io.slots[idx];
    slot.pending_opened = false;
    slot.pending_writable = false;
    slot.writable_episode = false;
    slot.state = AdapterSlotState.Closing;
    slot.close_why = why;
    slot.ready_to_close = true;
    slot.ready_pass = pass_target;
}

fn mark_broken_pipe_close(io: HostLoop&, idx: i64) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    let h_link = io.slots[idx].host_link;
    let why = if io.slots[idx].state != AdapterSlotState.Closing {
        CloseReason.PeerReset
    } else {
        io.slots[idx].close_why
    };
    if core::io_link_is_valid(h_link) {
        let _ = net::link_close(io.host, h_link);
    }
    teardown_slot_to_closing(io, idx, why, goose_core::add_sat_u64(io.pass_seq, 1));
}

fn flush_slot_tx_step(io: HostLoop&, idx: i64) -> i32 {
    guard idx >= 0 && idx < io.slots.len else { return -1; }
    let tx = io.slots[idx].tx;
    guard tx.active && tx.head < tx.len else { return 0; }
    let h_link = io.slots[idx].host_link;
    guard core::io_link_is_valid(h_link) && tx.head >= 0 && tx.len <= io.out_bytes.len else {
        free_slot_buffers(io, idx);
        return -1;
    }
    let abs_head = tx.off + tx.head;
    let abs_end = tx.off + tx.len;
    guard abs_head >= 0 && abs_head < abs_end && abs_end <= io.out_bytes.len else {
        free_slot_buffers(io, idx);
        return -1;
    }
    let sent, err = net::link_send(io.host, h_link, io.out_bytes[abs_head..abs_end]);
    if sent > 0 && idx < io.slots.len {
        io.slots[idx].tx.head = min(tx.len, goose_core::add_sat_i64(tx.head, sent));
    }
    if err == core::IoError.Closed || err == core::IoError.InvalidArgument {
        mark_broken_pipe_close(io, idx);
        return -1;
    }
    return if err == core::IoError.None { 1 } else { 0 };
}

fn flush_slot_tx(io: HostLoop&, idx: i64) -> bool {
    loop {
        let step_rc = flush_slot_tx_step(io, idx);
        if step_rc < 0 { return false; }
        if step_rc == 0 { break; }
    }
    if idx >= 0 && idx < io.slots.len && io.slots[idx].tx.active &&
       io.slots[idx].tx.head >= io.slots[idx].tx.len {
        release_slot_span(io, idx, SpanKind.Tx);
    }
    return idx >= 0 && idx < io.slots.len && !io.slots[idx].tx.active;
}

fn send_immediate_or_queue(io: HostLoop&, idx: i64, chunk: const u8[:]) -> SendStatus {
    guard idx >= 0 && idx < io.slots.len && chunk.len > 0 else { return SendStatus.Sent; }
    if slot_queued_bytes(io.slots[idx]) > 0 {
        return if enqueue_slot_tx(io, idx, chunk) { SendStatus.Sent } else { SendStatus.Full };
    }
    let sent, err = net::link_send(io.host, io.slots[idx].host_link, chunk);
    if err == core::IoError.Closed || err == core::IoError.InvalidArgument {
        io.last_os_error = io.host.last_errno;
        mark_broken_pipe_close(io, idx);
        return SendStatus.Closed;
    }
    let written = max(0, sent as i64);
    if written < chunk.len {
        return if enqueue_slot_tx(io, idx, chunk[written..]) { SendStatus.Sent } else { SendStatus.Full };
    }
    return SendStatus.Sent;
}

fn send2_immediate_or_queue(io: HostLoop&, idx: i64, head: const u8[:], tail: const u8[:]) -> SendStatus {
    if head.len == 0 {
        return send_immediate_or_queue(io, idx, tail);
    }
    if tail.len == 0 {
        return send_immediate_or_queue(io, idx, head);
    }
    guard idx >= 0 && idx < io.slots.len else { return SendStatus.Sent; }
    if slot_queued_bytes(io.slots[idx]) > 0 {
        guard enqueue_slot_tx(io, idx, head) else { return SendStatus.Full; }
        return if enqueue_slot_tx(io, idx, tail) { SendStatus.Sent } else { SendStatus.Full };
    }
    let sent, err = net::link_send2(io.host, io.slots[idx].host_link, head, tail);
    if err == core::IoError.Closed || err == core::IoError.InvalidArgument {
        io.last_os_error = io.host.last_errno;
        mark_broken_pipe_close(io, idx);
        return SendStatus.Closed;
    }
    let written = max(0, sent as i64);
    if written < head.len {
        guard enqueue_slot_tx(io, idx, head[written..]) else { return SendStatus.Full; }
        return if enqueue_slot_tx(io, idx, tail) { SendStatus.Sent } else { SendStatus.Full };
    }
    let tail_off = goose_core::sub_sat_i64(written, head.len);
    if tail_off < tail.len {
        guard tail_off >= 0 && tail_off <= tail.len else { return SendStatus.Full; }
        return if enqueue_slot_tx(io, idx, tail[tail_off..]) { SendStatus.Sent } else { SendStatus.Full };
    }
    return SendStatus.Sent;
}

fn stash_paused_rx(io: HostLoop&, idx: i64, data: const u8[:]) -> bool {
    guard idx >= 0 && idx < io.slots.len && data.len > 0 else { return true; }
    let cur_len = io.slots[idx].rx.len;
    let room = goose_core::sub_sat_i64(HOST_LOOP_MAX_PAUSED_RX, cur_len);
    guard data.len <= room else { return false; }
    let needed = goose_core::add_sat_i64(cur_len, data.len);
    let target_cap = min(max(next_pow2(needed), HOST_LOOP_MIN_POOL_ALLOC), HOST_LOOP_MAX_PAUSED_RX);
    var rx = ensure_span_cap(io, io.slots[idx].rx, target_cap);
    guard rx.active && goose_core::add_sat_i64(rx.len, data.len) <= rx.cap else { return false; }
    let next_len, ok_w = write_pool_bytes(io.out_bytes, rx.off, rx.len, data);
    guard ok_w else { return false; }
    rx.len = next_len;
    guard idx < io.slots.len else { return false; }
    io.slots[idx].rx = rx;
    return true;
}

// ---- Core & Optional Operations on `HostLoop` ------------------------------

fn has_conflicting_listener_port(io: const HostLoop&, host_text: const u8[:], port: u16) -> bool {
    guard port != 0 else { return false; }
    for &lst in io.listeners {
        if lst.active && lst.port == port {
            let existing = lst.host_text[..];
            if existing == host_text || existing == "0.0.0.0" || host_text == "0.0.0.0" {
                return true;
            }
        }
    }
    return false;
}

fn deactivate_listener(io: HostLoop&, idx: i64) {
    guard idx >= 0 && idx < io.listeners.len else { return; }
    let lst .= io.listeners[idx];
    if core::io_link_is_valid(lst.host_link) {
        let _ = net::link_close(io.host, lst.host_link);
    }
    lst.active = false;
    lst.host_link = core::IoLink { .. };
}

fn classify_listen_failure(ep: const ParsedEndpoint&, err: core::IoError) -> ListenError {
    if err == core::IoError.BufferFull || err == core::IoError.LimitExceeded {
        return ListenError { kind: ListenErrorKind.NoResources, code: 0 };
    }
    if err == core::IoError.InvalidArgument {
        return ListenError { kind: ListenErrorKind.BadAddress, code: 0 };
    }
    if !ep.is_ipv6 && ep.port >= MIN_UNPRIVILEGED_PORT &&
       (ep.host[..] == "127.0.0.1" || ep.host[..] == "0.0.0.0") {
        return ListenError { kind: ListenErrorKind.AddressInUse, code: 0 };
    }
    return ListenError { kind: ListenErrorKind.Other, code: 0 };
}

fn listen(io: HostLoop&, address: const u8[:], tag: u16) -> Listener, ListenError {
    let ep, ok = parse_numeric_endpoint(address, EndpointPortRule.AllowZero);
    guard ok else {
        return Listener { .. }, ListenError { kind: ListenErrorKind.BadAddress, code: 0 };
    }
    guard io.run_state != LoopRunState.Draining && io.host.is_open else {
        return Listener { .. }, ListenError { kind: ListenErrorKind.Other, code: 0 };
    }
    let _ = now_ms(io);
    if has_conflicting_listener_port(io, ep.host[..], ep.port) {
        return Listener { .. }, ListenError { kind: ListenErrorKind.AddressInUse, code: 0 };
    }
    let id: u32 = if io.next_listener_id == 0 { 1 } else { io.next_listener_id };
    let h_link, err = net::link_listen(
        io.host,
        core::ConnectAddr.Tcp { host: ep.host[..], port: ep.port },
        HOST_LOOP_OWNER_ID,
        id,
        HOST_LOOP_BACKLOG,
    );
    guard err == core::IoError.None && core::io_link_is_valid(h_link) else {
        return Listener { .. }, classify_listen_failure(ep, err);
    }
    io.next_listener_id = goose_core::add_sat_u64(id, 1) as u32;
    let bound_port = net::link_local_port(io.host, h_link);
    let final_port = if bound_port != 0 { bound_port } else { ep.port };
    var entry = ListenerEntry {
        host_link: h_link,
        id:        id,
        port:      final_port,
        tag:       tag,
        active:    true,
        ..
    };
    let _ = entry.host_text.try_set(ep.host[..]);
    io.listeners.push(entry);
    return Listener { id: id }, ListenError { kind: ListenErrorKind.None, code: 0 };
}

fn listener_port(io: const HostLoop&, listener: Listener) -> u16 {
    guard is_listener(listener) else { return 0; }
    for &lst in io.listeners {
        if lst.id == listener.id {
            guard lst.active else { return 0; }
            return lst.port;
        }
    }
    return 0;
}

fn stop_listening(io: HostLoop&, listener: Listener) {
    guard is_listener(listener) else { return; }
    var target: i64 = -1;
    for &lst, i in io.listeners {
        if lst.id == listener.id && lst.active {
            target = i;
            break;
        }
    }
    deactivate_listener(io, target);
}

fn queue_deferred_connect_fail(io: HostLoop&, idx: i64, kind: ConnectFailure) -> Link {
    guard idx >= 0 && idx < io.slots.len else { return Link { .. }; }
    let slot .= io.slots[idx];
    slot.state = AdapterSlotState.PendingConnectFail;
    slot.close_why = CloseReason.ConnectFailed { kind: kind };
    slot.ready_pass = goose_core::add_sat_u64(io.pass_seq, 1);
    return slot_link_handle(io, idx);
}

fn arm_deferred_slot_open(io: HostLoop&, idx: i64, h_link: core::IoLink, pass_target: u64) -> Link {
    let _ = net::link_set_rx_paused(io.host, h_link, true);
    guard idx >= 0 && idx < io.slots.len else { return Link { .. }; }
    let slot .= io.slots[idx];
    slot.rx_held_for_open = true;
    slot.pending_opened = true;
    slot.ready_pass = pass_target;
    return Link { slot: idx as u32, gen: slot.gen };
}

inline fn connect_failure_from_errno(os_err: i32, is_ipv6: bool) -> ConnectFailure {
    if os_err == 111 { return ConnectFailure.Refused; }
    if os_err == 110 { return ConnectFailure.TimedOut; }
    if os_err == 101 { return ConnectFailure.Unreachable; }
    if os_err == 13 { return ConnectFailure.Denied; }
    if os_err == 12 { return ConnectFailure.NoResources; }
    if os_err == 22 { return ConnectFailure.BadAddress; }
    return if is_ipv6 { ConnectFailure.Other } else { ConnectFailure.Refused };
}

fn dial(io: HostLoop&, address: const u8[:], tag: u16, connect_ms: i64) -> Link {
    let _ = now_ms(io);
    let ep, ok = parse_numeric_endpoint(address, EndpointPortRule.NonZeroOnly);
    let idx = alloc_adapter_slot(io, tag, AdapterSlotState.Connecting);
    guard idx >= 0 && idx < io.slots.len else { return Link { .. }; }
    io.slots[idx].peer_addr = ep.canonical;
    if !ok {
        return queue_deferred_connect_fail(io, idx, ConnectFailure.BadAddress);
    }
    if io.run_state == LoopRunState.Draining || !io.host.is_open {
        return queue_deferred_connect_fail(io, idx, ConnectFailure.Other);
    }
    let h_link, st = net::link_connect(
        io.host,
        core::ConnectAddr.Tcp { host: ep.host[..], port: ep.port },
        HOST_LOOP_OWNER_ID,
        idx as u64,
    );
    if st == core::ConnectStatus.InvalidArgument {
        return queue_deferred_connect_fail(io, idx, ConnectFailure.BadAddress);
    }
    if st == core::ConnectStatus.Failed || !core::io_link_is_valid(h_link) {
        let os_err = net_internal::native_tcp_last_error();
        io.last_os_error = os_err;
        return queue_deferred_connect_fail(io, idx, connect_failure_from_errno(os_err, ep.is_ipv6));
    }
    bind_host_link(io, idx, h_link);
    if st == core::ConnectStatus.Connected {
        return arm_deferred_slot_open(io, idx, h_link, goose_core::add_sat_u64(io.pass_seq, 1));
    }
    if connect_ms > 0 && idx < io.slots.len {
        io.slots[idx].has_connect_tmo = true;
        io.slots[idx].connect_deadline_ms = goose_core::add_sat_i64(io.last_now_ms, connect_ms);
    }
    return slot_link_handle(io, idx);
}

// Opens an in-memory bidirectional virtual link pair scheduled via deferred `Opened` events.
fn open_virtual_pair(io: HostLoop&, tag_a: u16, tag_b: u16) -> Link, Link, bool {
    guard io.run_state != LoopRunState.Draining && io.host.is_open else {
        return Link { .. }, Link { .. }, false;
    }
    let _ = now_ms(io);
    let ha, hb, ok = net::open_virtual_pair(
        io.host, HOST_LOOP_OWNER_ID, HOST_LOOP_OWNER_ID, 0, 0,
    );
    guard ok else { return Link { .. }, Link { .. }, false; }
    let idx_a = alloc_adapter_slot(io, tag_a, AdapterSlotState.Connecting);
    let idx_b = alloc_adapter_slot(io, tag_b, AdapterSlotState.Connecting);
    bind_host_link(io, idx_a, ha);
    bind_host_link(io, idx_b, hb);
    let next_p = goose_core::add_sat_u64(io.pass_seq, 1);
    return arm_deferred_slot_open(io, idx_a, ha, next_p), arm_deferred_slot_open(io, idx_b, hb, next_p), true;
}

inline fn max_send(_io: const HostLoop&) -> i64 {
    return HOST_LOOP_MAX_SEND;
}

fn send_room(io: const HostLoop&, link: Link) -> i64 {
    let idx = match_live_slot(io, link);
    guard idx >= 0 && idx < io.slots.len && !io.slots[idx].delivering_closed else { return 0; }
    return calc_slot_send_room(io.slots[idx]);
}

fn precheck_send(io: HostLoop&, link: Link, total_len: i64) -> i64, SendStatus, bool {
    let idx = match_live_slot(io, link);
    guard idx >= 0 && idx < io.slots.len && !io.slots[idx].delivering_closed else {
        return -1, SendStatus.Closed, false;
    }
    let slot .= io.slots[idx];
    let st = slot.state;
    if st == AdapterSlotState.Closing || slot.local_write_shut {
        return -1, SendStatus.Closed, false;
    }
    if st == AdapterSlotState.Connecting || st == AdapterSlotState.PendingConnectFail {
        return -1, SendStatus.NotOpen, false;
    }
    if total_len <= 0 {
        return idx, SendStatus.Sent, false;
    }
    if total_len > HOST_LOOP_MAX_SEND {
        return -1, SendStatus.TooLarge, false;
    }
    let room = calc_slot_send_room(slot);
    if total_len > room {
        record_refused_send(slot, total_len);
        return -1, SendStatus.Full, false;
    }
    return idx, SendStatus.Sent, true;
}

fn finish_queued_tx(io: HostLoop&, idx: i64) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    if slot_queued_bytes(io.slots[idx]) > 0 {
        let _ = flush_slot_tx(io, idx);
        check_writable_episode(io, idx);
    }
}

fn send(io: HostLoop&, link: Link, bytes: const u8[:]) -> SendStatus {
    let idx, status, proceed = precheck_send(io, link, bytes.len);
    guard proceed else { return status; }
    let tx_st = send_immediate_or_queue(io, idx, bytes);
    if tx_st == SendStatus.Sent {
        finish_queued_tx(io, idx);
    }
    return tx_st;
}

fn send2(io: HostLoop&, link: Link, head: const u8[:], tail: const u8[:]) -> SendStatus {
    let total = goose_core::add_sat_i64(head.len, tail.len);
    let idx, status, proceed = precheck_send(io, link, total);
    guard proceed else { return status; }
    let tx_st = send2_immediate_or_queue(io, idx, head, tail);
    if tx_st == SendStatus.Sent {
        finish_queued_tx(io, idx);
    }
    return tx_st;
}

fn pause_reading(io: HostLoop&, link: Link, paused: bool) {
    let idx = match_live_slot(io, link);
    guard idx >= 0 && idx < io.slots.len && !io.slots[idx].delivering_closed else { return; }
    let slot .= io.slots[idx];
    let st = slot.state;
    guard (st == AdapterSlotState.Connecting || st == AdapterSlotState.Open) && slot.user_rx_paused != paused else {
        return;
    }
    slot.user_rx_paused = paused;
    let resume_now = st == AdapterSlotState.Open && !slot.rx_held_for_open && !slot.paused_eof_pending;
    if core::io_link_is_valid(slot.host_link) && (paused || resume_now) {
        let _ = net::link_set_rx_paused(io.host, slot.host_link, paused);
    }
    if !paused && (slot.rx.active || slot.paused_eof_pending) {
        slot.unpause_pass = goose_core::add_sat_u64(io.pass_seq, 1);
    }
}

fn set_keep_open_on_eof(io: HostLoop&, link: Link, keep_open: bool) {
    let idx = match_live_slot(io, link);
    guard idx >= 0 && idx < io.slots.len && !io.slots[idx].delivering_closed else { return; }
    let st = io.slots[idx].state;
    if st == AdapterSlotState.Connecting || st == AdapterSlotState.Open {
        io.slots[idx].keep_open_on_eof = keep_open;
    }
}

fn close_slot_link_and_arm(io: HostLoop&, idx: i64, pass_target: u64) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    let h_link = io.slots[idx].host_link;
    if core::io_link_is_valid(h_link) {
        let _ = net::link_close(io.host, h_link);
    }
    unbind_host_link(io, idx);
    guard idx < io.slots.len else { return; }
    io.slots[idx].state = AdapterSlotState.Closing;
    io.slots[idx].ready_to_close = true;
    io.slots[idx].ready_pass = pass_target;
}

fn complete_write_shutdown(io: HostLoop&, idx: i64, pass_target: u64) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    let h_link = io.slots[idx].host_link;
    if core::io_link_is_valid(h_link) && !io.slots[idx].write_shut_sent {
        let _ = net::link_shutdown_write(io.host, h_link);
        guard idx < io.slots.len else { return; }
        io.slots[idx].write_shut_sent = true;
    }
    if io.slots[idx].peer_eof_seen && io.slots[idx].state == AdapterSlotState.Open {
        io.slots[idx].close_why = CloseReason.PeerClosed;
        close_slot_link_and_arm(io, idx, pass_target);
    }
}

fn shutdown_write(io: HostLoop&, link: Link) {
    let idx = match_live_slot(io, link);
    guard idx >= 0 && idx < io.slots.len && !io.slots[idx].delivering_closed else { return; }
    guard io.slots[idx].state == AdapterSlotState.Open && !io.slots[idx].local_write_shut else {
        return;
    }
    io.slots[idx].local_write_shut = true;
    io.slots[idx].pending_writable = false;
    io.slots[idx].writable_episode = false;
    guard flush_slot_tx(io, idx) else { return; }
    guard idx < io.slots.len && io.slots[idx].state == AdapterSlotState.Open else { return; }
    complete_write_shutdown(io, idx, goose_core::add_sat_u64(io.pass_seq, 1));
}

fn begin_graceful_slot_close(io: HostLoop&, idx: i64, why: CloseReason, pass_target: u64) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    io.slots[idx].pending_opened = false;
    io.slots[idx].pending_writable = false;
    io.slots[idx].writable_episode = false;
    io.slots[idx].paused_eof_pending = false;
    release_slot_span(io, idx, SpanKind.Rx);
    guard idx < io.slots.len else { return; }
    let prev_state = io.slots[idx].state;
    io.slots[idx].state = AdapterSlotState.Closing;
    io.slots[idx].close_why = why;
    let h_link = io.slots[idx].host_link;
    if prev_state != AdapterSlotState.Open {
        close_slot_link_and_arm(io, idx, pass_target);
        return;
    }
    if core::io_link_is_valid(h_link) {
        let _ = net::link_set_rx_paused(io.host, h_link, true);
    }
    if flush_slot_tx(io, idx) {
        close_slot_link_and_arm(io, idx, pass_target);
    }
}

fn abort_slot_to_closing(io: HostLoop&, idx: i64, why: CloseReason, pass_target: u64) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    let h_link = io.slots[idx].host_link;
    io.slots[idx].paused_eof_pending = false;
    if core::io_link_is_valid(h_link) {
        let _ = net::link_abort(io.host, h_link);
    }
    teardown_slot_to_closing(io, idx, why, pass_target);
}

fn close(io: HostLoop&, link: Link) {
    let idx = match_live_slot(io, link);
    guard idx >= 0 && idx < io.slots.len && !io.slots[idx].delivering_closed else { return; }
    if io.slots[idx].state != AdapterSlotState.Closing {
        begin_graceful_slot_close(io, idx, CloseReason.Local, goose_core::add_sat_u64(io.pass_seq, 1));
    }
}

fn reset(io: HostLoop&, link: Link) {
    let idx = match_live_slot(io, link);
    guard idx >= 0 && idx < io.slots.len && !io.slots[idx].delivering_closed else { return; }
    if io.slots[idx].state == AdapterSlotState.Closing && io.slots[idx].ready_to_close {
        return;
    }
    abort_slot_to_closing(io, idx, CloseReason.Local, goose_core::add_sat_u64(io.pass_seq, 1));
}

fn set_user(io: HostLoop&, link: Link, user_val: u32) {
    let idx = match_live_slot(io, link);
    if idx >= 0 && idx < io.slots.len {
        io.slots[idx].user = user_val;
    }
}

fn user(io: const HostLoop&, link: Link) -> u32 {
    let idx = match_live_slot(io, link);
    return if idx >= 0 && idx < io.slots.len { io.slots[idx].user } else { 0 };
}

fn peer_address(io: const HostLoop&, link: Link) -> Address {
    let idx = match_live_slot(io, link);
    return if idx >= 0 && idx < io.slots.len { io.slots[idx].peer_addr } else { Address { .. } };
}

fn tick_by(io: HostLoop&, at_ms: i64) {
    let _ = now_ms(io);
    if !io.has_user_tick || at_ms < io.user_tick_ms {
        io.has_user_tick = true;
        io.user_tick_ms = at_ms;
    }
}

fn stop_all_active_listeners(io: HostLoop&) {
    for i in io.listeners.len {
        guard i < io.listeners.len else { break; }
        if io.listeners[i].active {
            deactivate_listener(io, i);
        }
    }
}

fn stop(io: HostLoop&, grace_ms: i64) {
    let cur_ms = now_ms(io);
    let clamped_grace = max(0, grace_ms);
    let deadline = goose_core::add_sat_i64(cur_ms, clamped_grace);
    if io.run_state == LoopRunState.Draining && io.has_grace_deadline {
        io.grace_deadline_ms = min(io.grace_deadline_ms, deadline);
    } else {
        io.run_state = LoopRunState.Draining;
        io.has_grace_deadline = true;
        io.grace_deadline_ms = deadline;
    }
    stop_all_active_listeners(io);
}

inline fn draining(io: const HostLoop&) -> bool {
    return io.run_state == LoopRunState.Draining;
}

// ---- Pass Scheduling, Timeout Calculation & Event Delivery -----------------

fn slot_has_ready_work(slot: const AdapterSlot&, next_pass: u64) -> bool {
    guard slot.in_use else { return false; }
    if (slot.state == AdapterSlotState.PendingConnectFail || slot.pending_opened ||
        (slot.state == AdapterSlotState.Closing && slot.ready_to_close)) &&
       slot.ready_pass <= next_pass {
        return true;
    }
    if slot.pending_writable && slot.writable_pass <= next_pass {
        return true;
    }
    return slot.state == AdapterSlotState.Open && !slot.user_rx_paused &&
           (slot.rx.active || slot.paused_eof_pending) && slot.unpause_pass <= next_pass;
}

fn compute_next_deadline_ms(io: const HostLoop&, cur_ms: i64) -> i64 {
    var earliest = io.next_periodic_tick_ms;
    if earliest <= cur_ms {
        return cur_ms;
    }
    if io.has_user_tick {
        earliest = min(earliest, io.user_tick_ms);
    }
    if io.run_state == LoopRunState.Draining && io.has_grace_deadline {
        earliest = min(earliest, io.grace_deadline_ms);
    }
    for &slot in io.slots {
        if slot.in_use && slot.state == AdapterSlotState.Connecting && slot.has_connect_tmo {
            earliest = min(earliest, slot.connect_deadline_ms);
        }
    }
    return max(cur_ms, earliest);
}

fn compute_pass_timeout_ms(io: HostLoop&, cur_ms: i64, next_pass: u64) -> i64 {
    for &slot in io.slots {
        if slot_has_ready_work(slot, next_pass) {
            let _ = net::link_cancel_timer(io.host, HOST_LOOP_TIMER_ID);
            return 0;
        }
    }
    let deadline = compute_next_deadline_ms(io, cur_ms);
    let wait_ms = min(HOST_LOOP_TICK_PERIOD_MS, max(0, goose_core::sub_sat_i64(deadline, cur_ms)));
    if wait_ms > 0 {
        let _ = net::link_add_timer(
            io.host, HOST_LOOP_TIMER_ID, wait_ms as u64, HOST_LOOP_OWNER_ID, 0, false, io.last_now_ns,
        );
    } else {
        let _ = net::link_cancel_timer(io.host, HOST_LOOP_TIMER_ID);
    }
    return wait_ms;
}

fn abort_all_for_grace_expiry(io: HostLoop&) {
    for i in io.slots.len {
        guard i < io.slots.len else { break; }
        guard io.slots[i].in_use && !io.slots[i].delivering_closed else { continue; }
        if io.slots[i].state == AdapterSlotState.Closing && io.slots[i].ready_to_close {
            io.slots[i].ready_pass = io.pass_seq;
            continue;
        }
        abort_slot_to_closing(io, i, CloseReason.Shutdown, io.pass_seq);
    }
}

fn sweep_pass_deadlines(io: HostLoop&, cur_ms: i64) {
    if io.run_state == LoopRunState.Draining && io.has_grace_deadline && cur_ms >= io.grace_deadline_ms {
        abort_all_for_grace_expiry(io);
        return;
    }
    for i in io.slots.len {
        guard i < io.slots.len else { break; }
        guard io.slots[i].in_use else { continue; }
        if io.slots[i].state == AdapterSlotState.PendingConnectFail && io.slots[i].ready_pass <= io.pass_seq {
            io.slots[i].state = AdapterSlotState.Closing;
            io.slots[i].ready_to_close = true;
        } else if io.slots[i].state == AdapterSlotState.Connecting &&
                  io.slots[i].has_connect_tmo &&
                  cur_ms >= io.slots[i].connect_deadline_ms {
            io.slots[i].pending_opened = false;
            io.slots[i].close_why = CloseReason.ConnectFailed { kind: ConnectFailure.TimedOut };
            close_slot_link_and_arm(io, i, io.pass_seq);
        }
    }
}

// Internal state machine phase walked by step_pass_phase_once inside a single
// HostLoop serve pass. Default on a fresh PassCursor is DeferredSlots.
enum PassPhase {
    // Emit deferred Opened, unpaused RX Data, paused PeerEof, and Writable
    // events scheduled on adapter slots.
    DeferredSlots,
    // Drain raw events harvested from net::link_poll_dispatch into PollBatch.
    RawEvents,
    // Emit Event.Closed for Closing slots whose ready_to_close flag is set.
    ReadyCloses,
    // Emit Event.PassEnd if any link event was delivered during this pass.
    PassEndPhase,
    // Emit Event.Tick when a user tick_by or periodic 100 ms deadline is due.
    TickPhase,
    // End-of-pass sentinel terminating the next_pass_event loop.
    Done,
}

// Deferred slot mutation executed by after_pass_event immediately after the
// serve callback returns from an Event.
enum PostEventHook {
    // No post-callback action required.
    None,
    // After Event.PeerEof: start graceful close unless keep_open_on_eof is true
    // and write_shut_sent is still false.
    AfterPeerEof,
    // After Event.Closed: call finalize_closed_slot to release buffers and
    // recycle the slot with an incremented generation.
    AfterClosed,
}

struct PassCursor {
    phase:          PassPhase     = PassPhase.DeferredSlots,
    post_hook:      PostEventHook = PostEventHook.None,
    hook_slot:      i64           = -1,
    hook_gen:       u32           = 0,
    slot_cursor:    i64           = 0,
    raw_cursor:     i64           = 0,
    link_delivered: i64           = 0,
    sub_step:       i64           = 0,
}

fn find_active_listener_by_host(io: const HostLoop&, l_host: core::IoLink) -> i64 {
    for &lst, i in io.listeners {
        if lst.active && lst.host_link.raw == l_host.raw {
            return i;
        }
    }
    return -1;
}

fn step_deferred_slot_open(io: HostLoop&, idx: i64, cur: PassCursor&) -> Event, bool {
    guard idx >= 0 && idx < io.slots.len else { return Event.PassEnd, false; }
    guard io.slots[idx].in_use && io.slots[idx].state == AdapterSlotState.Connecting else {
        return Event.PassEnd, false;
    }
    guard io.slots[idx].pending_opened && io.slots[idx].ready_pass <= io.pass_seq else {
        return Event.PassEnd, false;
    }
    let s .= io.slots[idx];
    s.pending_opened = false;
    s.state = AdapterSlotState.Open;
    let unpause_rx = s.rx_held_for_open && !s.user_rx_paused && core::io_link_is_valid(s.host_link);
    let h_link = s.host_link;
    s.rx_held_for_open = false;
    if unpause_rx {
        let _ = net::link_set_rx_paused(io.host, h_link, false);
    }
    cur.link_delivered += 1;
    guard idx < io.slots.len else { return Event.PassEnd, false; }
    let slot .= io.slots[idx];
    return Event.Opened {
        link: Link { slot: idx as u32, gen: slot.gen }, tag: slot.tag, user: slot.user, listener: slot.listener,
    }, true;
}

fn step_deferred_slot_unpaused_data(
    io:    HostLoop&,
    idx:   i64,
    batch: PollBatch&,
    cur:   PassCursor&,
) -> Event, bool {
    guard idx >= 0 && idx < io.slots.len else { return Event.PassEnd, false; }
    let rx = io.slots[idx].rx;
    guard rx.active && rx.len > 0 else { return Event.PassEnd, false; }
    let start = batch.bytes.len;
    let base = rx.off as i64;
    let end = base + rx.len;
    if rx.len > io.out_bytes.len || base < 0 || end < base || end > io.out_bytes.len {
        release_slot_span(io, idx, SpanKind.Rx);
        return Event.PassEnd, false;
    }
    batch.bytes.append(io.out_bytes[base..end]);
    let link = slot_link_handle(io, idx);
    let tag = io.slots[idx].tag;
    let usr = io.slots[idx].user;
    release_slot_span(io, idx, SpanKind.Rx);
    let bend = start + rx.len;
    guard start >= 0 && bend >= start && bend <= batch.bytes.len else { return Event.PassEnd, false; }
    cur.link_delivered += 1;
    return Event.Data { link: link, tag: tag, user: usr, bytes: batch.bytes[start..bend] }, true;
}

fn prepare_slot_eof_event(io: HostLoop&, idx: i64, cur: PassCursor&) -> Event, bool {
    guard idx >= 0 && idx < io.slots.len && !io.slots[idx].peer_eof_seen else {
        return Event.PassEnd, false;
    }
    let slot .= io.slots[idx];
    slot.peer_eof_seen = true;
    cur.post_hook = PostEventHook.AfterPeerEof;
    cur.hook_slot = idx;
    cur.hook_gen = slot.gen;
    cur.link_delivered += 1;
    return Event.PeerEof { link: Link { slot: idx as u32, gen: slot.gen }, tag: slot.tag, user: slot.user }, true;
}

fn step_deferred_slot_item(
    io:    HostLoop&,
    idx:   i64,
    step:  i64,
    batch: PollBatch&,
    cur:   PassCursor&,
) -> Event, bool {
    if step == 0 {
        return step_deferred_slot_open(io, idx, cur);
    }
    guard idx >= 0 && idx < io.slots.len && io.slots[idx].in_use &&
          io.slots[idx].state == AdapterSlotState.Open else {
        return Event.PassEnd, false;
    }
    if step == 1 || step == 2 {
        guard !io.slots[idx].user_rx_paused && io.slots[idx].unpause_pass <= io.pass_seq else {
            return Event.PassEnd, false;
        }
        if step == 1 {
            return step_deferred_slot_unpaused_data(io, idx, batch, cur);
        }
        guard io.slots[idx].paused_eof_pending else { return Event.PassEnd, false; }
        io.slots[idx].paused_eof_pending = false;
        return prepare_slot_eof_event(io, idx, cur);
    }
    let s .= io.slots[idx];
    guard s.pending_writable && s.writable_pass <= io.pass_seq else { return Event.PassEnd, false; }
    s.pending_writable = false;
    cur.link_delivered += 1;
    return Event.Writable { link: Link { slot: idx as u32, gen: s.gen }, tag: s.tag, user: s.user }, true;
}

fn next_deferred_slot_event(io: HostLoop&, batch: PollBatch&, cur: PassCursor&) -> Event, bool {
    loop {
        let idx = cur.slot_cursor;
        guard idx >= 0 && idx < io.slots.len else { break; }
        if !io.slots[idx].in_use {
            cur.slot_cursor = idx + 1;
            cur.sub_step = 0;
            continue;
        }
        let step = cur.sub_step;
        if step >= 3 {
            cur.slot_cursor = idx + 1;
            cur.sub_step = 0;
        } else {
            cur.sub_step = max(0, step) + 1;
        }
        let ev, ok = step_deferred_slot_item(io, idx, step, batch, cur);
        if ok {
            return ev, true;
        }
    }
    cur.phase = PassPhase.RawEvents;
    cur.raw_cursor = 0;
    return Event.PassEnd, false;
}

fn format_host_peer_addr(host: const net::Host&, link: core::IoLink) -> Address {
    var ip_buf: u8[..64] = [];
    let port, ok = net::link_peer_ip_port(host, link, ip_buf);
    guard ok && ip_buf.len > 0 else { return Address { .. }; }
    var addr = Address { .. };
    let ip = ip_buf[..];
    if ip.contains_byte(':') {
        guard addr.text.try_push('[') && addr.text.try_append(ip) && addr.text.try_push(']') else {
            return Address { .. };
        }
    } else {
        guard addr.text.try_append(ip) else { return Address { .. }; }
    }
    if port != 0 {
        var port_buf: u8[..8] = [];
        port.format_u32_dec(port_buf);
        guard addr.text.try_push(':') && addr.text.try_append(port_buf[..]) else {
            return Address { .. };
        }
    }
    return addr;
}

fn step_raw_accepted(io: HostLoop&, raw: const RawHostEvent&, cur: PassCursor&) -> Event, bool {
    if io.run_state == LoopRunState.Draining {
        let _ = net::link_close(io.host, raw.link);
        return Event.PassEnd, false;
    }
    let l_idx = find_active_listener_by_host(io, raw.listener);
    guard l_idx >= 0 && l_idx < io.listeners.len else {
        let _ = net::link_close(io.host, raw.link);
        return Event.PassEnd, false;
    }
    let tag = io.listeners[l_idx].tag;
    let lst = Listener { id: io.listeners[l_idx].id };
    let idx = alloc_adapter_slot(io, tag, AdapterSlotState.Open);
    guard idx >= 0 && idx < io.slots.len else {
        let _ = net::link_close(io.host, raw.link);
        return Event.PassEnd, false;
    }
    io.slots[idx].listener = lst;
    io.slots[idx].peer_addr = format_host_peer_addr(io.host, raw.link);
    bind_host_link(io, idx, raw.link);
    cur.link_delivered += 1;
    return Event.Opened { link: slot_link_handle(io, idx), tag: tag, user: 0, listener: lst }, true;
}

fn step_raw_writable(io: HostLoop&, idx: i64, cur: PassCursor&) -> Event, bool {
    guard idx >= 0 && idx < io.slots.len else { return Event.PassEnd, false; }
    let st = io.slots[idx].state;
    guard st == AdapterSlotState.Open || st == AdapterSlotState.Closing else {
        return Event.PassEnd, false;
    }
    let empty = flush_slot_tx(io, idx);
    guard idx < io.slots.len && io.slots[idx].in_use else { return Event.PassEnd, false; }
    if io.slots[idx].state == AdapterSlotState.Closing {
        if empty && !io.slots[idx].ready_to_close {
            close_slot_link_and_arm(io, idx, io.pass_seq);
        }
        return Event.PassEnd, false;
    }
    if io.slots[idx].local_write_shut && empty {
        complete_write_shutdown(io, idx, io.pass_seq);
        return Event.PassEnd, false;
    }
    check_writable_episode(io, idx);
    guard idx < io.slots.len && io.slots[idx].pending_writable else { return Event.PassEnd, false; }
    let s .= io.slots[idx];
    s.pending_writable = false;
    cur.link_delivered += 1;
    return Event.Writable { link: Link { slot: idx as u32, gen: s.gen }, tag: s.tag, user: s.user }, true;
}

fn record_raw_host_close(io: HostLoop&, idx: i64) {
    guard idx >= 0 && idx < io.slots.len else { return; }
    let os_err = io.host.last_errno;
    if os_err != 0 {
        io.last_os_error = os_err;
    }
    let s .= io.slots[idx];
    let why: CloseReason = if s.state == AdapterSlotState.Connecting {
        CloseReason.ConnectFailed { kind: connect_failure_from_errno(os_err, s.peer_addr.text.contains_byte(':')) }
    } else if s.state == AdapterSlotState.Closing {
        s.close_why
    } else if s.peer_eof_seen {
        CloseReason.PeerClosed
    } else if os_err != 0 && os_err != 104 && os_err != 32 {
        CloseReason.LoopSpecific { code: os_err }
    } else {
        CloseReason.PeerReset
    };
    teardown_slot_to_closing(io, idx, why, io.pass_seq);
}

fn step_raw_data(
    io:    HostLoop&,
    batch: const PollBatch&,
    idx:   i64,
    raw:   const RawHostEvent&,
    cur:   PassCursor&,
) -> Event, bool {
    guard idx >= 0 && idx < io.slots.len else { return Event.PassEnd, false; }
    guard io.slots[idx].state == AdapterSlotState.Open && !io.slots[idx].peer_eof_seen else {
        return Event.PassEnd, false;
    }
    let start = raw.data_off as i64;
    let end = start + raw.data_len;
    guard start >= 0 && end >= start && end <= batch.bytes.len else { return Event.PassEnd, false; }
    let slice = batch.bytes[start..end];
    if io.slots[idx].user_rx_paused {
        if !stash_paused_rx(io, idx, slice) {
            guard idx >= 0 && idx < io.slots.len else { return Event.PassEnd, false; }
            let h_link = io.slots[idx].host_link;
            if core::io_link_is_valid(h_link) {
                let _ = net::link_close(io.host, h_link);
            }
            teardown_slot_to_closing(io, idx, CloseReason.Error, io.pass_seq);
        }
        return Event.PassEnd, false;
    }
    cur.link_delivered += 1;
    let s .= io.slots[idx];
    return Event.Data { link: Link { slot: idx as u32, gen: s.gen }, tag: s.tag, user: s.user, bytes: slice }, true;
}

fn step_raw_eof(io: HostLoop&, idx: i64, cur: PassCursor&) -> Event, bool {
    guard idx >= 0 && idx < io.slots.len else { return Event.PassEnd, false; }
    guard io.slots[idx].state == AdapterSlotState.Open && !io.slots[idx].peer_eof_seen else {
        return Event.PassEnd, false;
    }
    if io.slots[idx].user_rx_paused {
        io.slots[idx].paused_eof_pending = true;
        return Event.PassEnd, false;
    }
    return prepare_slot_eof_event(io, idx, cur);
}

fn step_single_raw_event(
    io:    HostLoop&,
    batch: const PollBatch&,
    raw:   const RawHostEvent&,
    cur:   PassCursor&,
) -> Event, bool {
    if raw.kind == core::LinkEventKind.Accepted {
        return step_raw_accepted(io, raw, cur);
    }
    let idx = match_host_link_slot(io, raw.link);
    guard idx >= 0 && idx < io.slots.len else { return Event.PassEnd, false; }
    match raw.kind {
        Connected => {
            guard io.slots[idx].state == AdapterSlotState.Connecting else { return Event.PassEnd, false; }
            let s .= io.slots[idx];
            s.pending_opened = false;
            s.has_connect_tmo = false;
            s.state = AdapterSlotState.Open;
            cur.link_delivered += 1;
            return Event.Opened {
                link: Link { slot: idx as u32, gen: s.gen }, tag: s.tag, user: s.user, listener: s.listener,
            }, true;
        },
        Writable => { return step_raw_writable(io, idx, cur); },
        Data => { return step_raw_data(io, batch, idx, raw, cur); },
        Eof => { return step_raw_eof(io, idx, cur); },
        Closed => { record_raw_host_close(io, idx); return Event.PassEnd, false; },
        _ => { return Event.PassEnd, false; },
    };
}

fn next_raw_batch_event(io: HostLoop&, batch: const PollBatch&, cur: PassCursor&) -> Event, bool {
    loop {
        let k = cur.raw_cursor;
        guard k >= 0 && k < batch.events.len else { break; }
        cur.raw_cursor = k + 1;
        let ev, ok = step_single_raw_event(io, batch, batch.events[k], cur);
        if ok {
            return ev, true;
        }
    }
    cur.phase = PassPhase.ReadyCloses;
    cur.slot_cursor = 0;
    return Event.PassEnd, false;
}

fn next_ready_close_event(io: HostLoop&, cur: PassCursor&) -> Event, bool {
    loop {
        let i = cur.slot_cursor;
        guard i >= 0 && i < io.slots.len else { break; }
        cur.slot_cursor = i + 1;
        let slot .= io.slots[i];
        guard slot.in_use &&
            slot.state == AdapterSlotState.Closing &&
            slot.ready_to_close &&
            slot.ready_pass <= io.pass_seq else {
            continue;
        }
        slot.ready_to_close = false;
        slot.delivering_closed = true;
        cur.post_hook = PostEventHook.AfterClosed;
        cur.hook_slot = i;
        cur.hook_gen = slot.gen;
        cur.link_delivered += 1;
        return Event.Closed {
            link: Link { slot: i as u32, gen: slot.gen }, tag: slot.tag, user: slot.user, why: slot.close_why,
        }, true;
    }
    cur.phase = PassPhase.PassEndPhase;
    return Event.PassEnd, false;
}

fn step_due_tick_event(io: HostLoop&) -> Event, bool {
    guard !(io.run_state == LoopRunState.Draining && io.active_slot_count == 0) else {
        return Event.PassEnd, false;
    }
    let cur_ms = now_ms(io);
    let user_due = io.has_user_tick && cur_ms >= io.user_tick_ms;
    let periodic_due = cur_ms >= io.next_periodic_tick_ms;
    guard user_due || periodic_due else { return Event.PassEnd, false; }
    if user_due {
        io.has_user_tick = false;
    }
    io.next_periodic_tick_ms = goose_core::add_sat_i64(cur_ms, HOST_LOOP_TICK_PERIOD_MS);
    return Event.Tick { now_ms: cur_ms }, true;
}

fn step_pass_phase_once(io: HostLoop&, batch: PollBatch&, cur: PassCursor&) -> Event, bool {
    match cur.phase {
        DeferredSlots => { return next_deferred_slot_event(io, batch, cur); },
        RawEvents => { return next_raw_batch_event(io, batch, cur); },
        ReadyCloses => { return next_ready_close_event(io, cur); },
        PassEndPhase => {
            cur.phase = PassPhase.TickPhase;
            return Event.PassEnd, cur.link_delivered > 0;
        },
        TickPhase => { cur.phase = PassPhase.Done; return step_due_tick_event(io); },
        Done => { return Event.PassEnd, false; },
    };
}

fn next_pass_event(io: HostLoop&, batch: PollBatch&, cur: PassCursor&) -> Event, bool {
    cur.post_hook = PostEventHook.None;
    while cur.phase != PassPhase.Done {
        let ev, ok = step_pass_phase_once(io, batch, cur);
        if ok {
            return ev, true;
        }
    }
    return Event.PassEnd, false;
}

fn after_pass_event(io: HostLoop&, cur: PassCursor&) {
    let hook = cur.post_hook;
    cur.post_hook = PostEventHook.None;
    if hook == PostEventHook.AfterClosed {
        finalize_closed_slot(io, cur.hook_slot);
        return;
    }
    if hook == PostEventHook.AfterPeerEof {
        let idx = cur.hook_slot;
        guard idx >= 0 && idx < io.slots.len else { return; }
        guard io.slots[idx].in_use && io.slots[idx].gen == cur.hook_gen else { return; }
        if io.slots[idx].state == AdapterSlotState.Open &&
           (!io.slots[idx].keep_open_on_eof || io.slots[idx].write_shut_sent) {
            begin_graceful_slot_close(io, idx, CloseReason.PeerClosed, io.pass_seq);
        }
    }
}

fn begin_pass(io: HostLoop&, batch: PollBatch&, cur: PassCursor&) {
    let pre_ms = now_ms(io);
    let next_pass = goose_core::add_sat_u64(io.pass_seq, 1);
    let timeout_ms = compute_pass_timeout_ms(io, pre_ms, next_pass);
    batch.events.clear();
    batch.bytes.clear();
    let _ = net::link_poll_dispatch(io.host, batch, timeout_ms, io.last_now_ns);
    io.pass_seq = next_pass;
    let cur_ms = now_ms(io);
    sweep_pass_deadlines(io, cur_ms);
    cur = PassCursor { phase: PassPhase.DeferredSlots, .. };
}

fn serve<F>(io: HostLoop&) {
    if io.run_state == LoopRunState.Idle {
        io.run_state = LoopRunState.Running;
    }
    defer reset_loop_session(io);
    let start_ms = now_ms(io);
    io.next_periodic_tick_ms = goose_core::add_sat_i64(start_ms, HOST_LOOP_TICK_PERIOD_MS);
    var batch = PollBatch { .. };
    var cur = PassCursor { .. };
    while !(io.run_state == LoopRunState.Draining && io.active_slot_count == 0) {
        begin_pass(io, batch, cur);
        loop {
            let ev, has_ev = next_pass_event(io, batch, cur);
            if !has_ev {
                break;
            }
            F(io, ev);
            after_pass_event(io, cur);
        }
    }
}
