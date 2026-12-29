// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-allocation polymorphic transport representation and case functions.
// Provides closed polymorphism over live L4 TCP sockets, Unix domain sockets,
// TLS record channels, and synthetic mock exchanges without vtable indirection.
// ============================================================================
// Unified Transport & Virtual Pipes (net/transport.goose)
// ----------------------------------------------------------------------------
//   Transport (Tcp | Unix | Tls | TlsBackend | Udp | Mock | Virtual)
//     -> send / recv_slice / close / open_virtual_pipe_pair / alloc_tunnel_fd
//
// Usage:
//   var a, b, ok = net::open_virtual_pipe_pair();
//   defer a.close();
//   defer b.close();
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .tcp;
import .internal;
import .tunnel_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;
namespace tls = wing_tls;

const VIRTUAL_FD_TAG:       i64 = 0x40000000;
const VIRTUAL_FD_B_END_BIT: i64 = 0x20000000;
const VIRTUAL_FD_GEN_SHIFT: u32 = 16;
const VIRTUAL_FD_GEN_MASK:  i64 = 0xFFF;
const TUNNEL_FD_TAG:        i64 = 0x10000000;
const MAX_VIRTUAL_PIPES:    i64 = 32;
const MAX_TUNNEL_SLOTS:     i64 = 32;

// Outer transport kind stored inside a TunnelTransportSlot allocated by
// alloc_tunnel_fd for layered tunnels (such as TLS-in-TLS through an HTTPS
// proxy). Package-local tag; default value on an unused slot is None.
enum TunnelOuterKind {
    // Empty or closed slot; send/recv return -1 and close is a no-op.
    None,
    // Pure-Goose TLS session backed by tls::transport_send/recv_slice/close.
    PureTls,
    // Backend-managed TLS endpoint backed by tls::endpoint_transport_* calls.
    BackendTls,
    // In-memory duplex virtual pipe identified by (pipe_slot, pipe_gen, is_b_end).
    Virtual,
}

struct TunnelTransportSlot {
    kind:       TunnelOuterKind = TunnelOuterKind.None,
    raw_fd:     i64             = -1,
    tls_slot:   i64             = -1,
    cipher_gen: u64             = 0,
    pipe_slot:  u16             = 0,
    pipe_gen:   u32             = 0,
    generation: u32             = 1,
    is_b_end:   bool            = false,
    in_use:     bool            = false,
}

var g_tunnel_slots: TunnelTransportSlot[>..] = [];

struct VirtualPipeSlot {
    a_to_b:     core::RingBuffer = core::RingBuffer { .. },
    b_to_a:     core::RingBuffer = core::RingBuffer { .. },
    generation: u32              = 1,
    closed_a:   bool             = false,
    closed_b:   bool             = false,
    rst_a:      bool             = false,
    rst_b:      bool             = false,
    in_use:     bool             = false,
}

var g_virtual_pipes: VirtualPipeSlot[>..] = [];

// Binds a UDP socket on `host:port` after initializing the platform socket subsystem.
// If `port` is 0, the OS allocates an ephemeral UDP port (retrieve with `tcp_getsockname_port`).
fn udp_bind(host: const u8[:], port: u16 = 0) -> i64 {
    tcp_init();
    return net_internal::native_udp_bind(host, port);
}

// Receives a UDP datagram into `buf` with `timeout_ms` timeout, populating `peer_ip4` and `peer_port`.
fn udp_recvfrom(
    sock_fd:    i64,
    buf:        u8[:],
    timeout_ms: u32,
    peer_ip4:   u32&,
    peer_port:  u16&,
) -> i32 {
    guard sock_fd > 0 && buf.len > 0 else { return -1; }
    return net_internal::native_udp_recvfrom(sock_fd, buf, timeout_ms, peer_ip4, peer_port);
}

// Closed tagged union representing a single L4 or TLS channel for polymorphic
// dispatch via send, recv_slice, and close (no vtable indirection).
// Distinct from TunnelOuterKind (which only tags slots inside g_tunnel_slots)
// and ProxyScheme (which names proxy protocols). Unconnected/closed value is
// Disconnected; close(t) resets any variant back to Disconnected.
enum Transport {
    // No active channel. send and recv_slice return 0; close is a no-op.
    Disconnected,
    // OS TCP socket, virtual pipe fd, or tagged tunnel fd routed through
    // fd_send/fd_recv/fd_close (not just raw tcp_send/recv).
    Tcp { fd: i64 },
    // Unix domain socket (AF_UNIX) routed directly through tcp_send/recv/close.
    Unix { fd: i64 },
    // Pure-Goose TLS record channel keyed by (fd, cipher_slot) with sequence
    // counters and generation cipher_gen for safe close.
    Tls { fd: i64, record_seq_rx: u64, record_seq_tx: u64, cipher_slot: u16, cipher_gen: u64 },
    // External TLS backend endpoint keyed by (fd, endpoint_slot >= 0).
    TlsBackend { fd: i64, endpoint_slot: i64 },
    // UDP socket with optional peer filter (peer_ip4/peer_port == 0 matches any
    // peer on recv_slice). send always targets (peer_ip4, peer_port).
    Udp { fd: i64, peer_ip4: u32, peer_port: u16 },
    // Synthetic mock transport. send reports data.len without I/O; recv_slice
    // always returns 0; close is a no-op.
    Mock { route_idx: u16, cursor: u32 },
    // In-memory duplex pipe endpoint guarded by generation gen. Operations
    // fail with -1 after the slot generation changes (closed/reused).
    Virtual { pipe_slot: u16, gen: u32, is_b_end: bool },
}

// ---- In-Memory Duplex Virtual Pipe Lifecycle & Descriptors -----------------

inline fn next_virtual_pipe_gen(cur: u32) -> u32 {
    if cur >= 4095 || cur == 0 {
        return 1;
    }
    return cur + 1;
}

fn alloc_virtual_pipe_slot() -> u16, bool {
    for i in g_virtual_pipes.len {
        let slot .= g_virtual_pipes[i];
        if !slot.in_use {
            core::clear(slot.a_to_b);
            core::clear(slot.b_to_a);
            slot.closed_a = false;
            slot.closed_b = false;
            slot.rst_a = false;
            slot.rst_b = false;
            slot.generation = next_virtual_pipe_gen(slot.generation);
            slot.in_use = true;
            return (i & 0xFFFF) as u16, true;
        }
    }
    guard g_virtual_pipes.len < MAX_VIRTUAL_PIPES else {
        return 0xFFFF, false;
    }
    let new_idx = g_virtual_pipes.len;
    g_virtual_pipes.push(VirtualPipeSlot { generation: 1, in_use: true, .. });
    return (new_idx & 0xFFFF) as u16, true;
}

fn free_virtual_pipe_slot(pipe_slot: u16) {
    let idx = pipe_slot as i64;
    guard idx >= 0 && idx < g_virtual_pipes.len else { return; }
    let slot .= g_virtual_pipes[idx];
    core::secure_zeroize_slice(slot.a_to_b.storage[..]);
    core::secure_zeroize_slice(slot.b_to_a.storage[..]);
    core::clear(slot.a_to_b);
    core::clear(slot.b_to_a);
    slot.closed_a = true;
    slot.closed_b = true;
    slot.rst_a = false;
    slot.rst_b = false;
    slot.generation = next_virtual_pipe_gen(slot.generation);
    slot.in_use = false;
}

fn open_virtual_pipe_pair() -> Transport, Transport, bool {
    let slot_idx, ok = alloc_virtual_pipe_slot();
    let slot_i: i64 = slot_idx;
    guard ok && slot_i >= 0 && slot_i < g_virtual_pipes.len else {
        return Transport.Disconnected, Transport.Disconnected, false;
    }
    let gen = g_virtual_pipes[slot_i].generation;
    let end_a = Transport.Virtual { pipe_slot: slot_idx, gen: gen, is_b_end: false };
    let end_b = Transport.Virtual { pipe_slot: slot_idx, gen: gen, is_b_end: true };
    return end_a, end_b, true;
}

fn with_virtual_pipe_pair<F>() -> bool {
    let slot_idx, ok = alloc_virtual_pipe_slot();
    let slot_i: i64 = slot_idx;
    guard ok && slot_i >= 0 && slot_i < g_virtual_pipes.len else { return false; }
    defer free_virtual_pipe_slot(slot_idx);
    let gen = g_virtual_pipes[slot_i].generation;
    var end_a: Transport = Transport.Virtual { pipe_slot: slot_idx, gen: gen, is_b_end: false };
    var end_b: Transport = Transport.Virtual { pipe_slot: slot_idx, gen: gen, is_b_end: true };
    F(end_a, end_b);
    return true;
}

inline fn virtual_pipe_gen_matches(pipe_slot: u16, gen: u32) -> bool {
    let idx = pipe_slot as i64;
    return gen != 0 && idx >= 0 && idx < g_virtual_pipes.len &&
        g_virtual_pipes[idx].in_use && g_virtual_pipes[idx].generation == gen;
}

inline fn virtual_pipe_to_fd(pipe_slot: u16, is_b_end: bool) -> i64 {
    let idx = pipe_slot as i64;
    let gen: u32 = if idx >= 0 && idx < g_virtual_pipes.len && g_virtual_pipes[idx].in_use {
        g_virtual_pipes[idx].generation
    } else {
        0
    };
    let slot_i64 = idx & 0xFFFF;
    let gen_i64: i64 = gen;
    let gen_bits = (gen_i64 & VIRTUAL_FD_GEN_MASK) << VIRTUAL_FD_GEN_SHIFT;
    let end_bit = if is_b_end { VIRTUAL_FD_B_END_BIT } else { 0 };
    return VIRTUAL_FD_TAG | end_bit | gen_bits | slot_i64;
}

inline fn is_virtual_pipe_fd(fd: i64) -> bool {
    return fd > 0 && (fd & VIRTUAL_FD_TAG) != 0;
}

// Decodes an allocated virtual pipe descriptor into `(pipe_slot, is_b_end, ok)`.
//
// Example:
//   fd = 0x60010000 (when slot 0 is in use with generation 1)
//   returns: 0, true, true
fn decode_virtual_pipe_fd(fd: i64) -> u16, bool, bool {
    guard is_virtual_pipe_fd(fd) else { return 0xFFFF, false, false; }
    let slot_i64 = fd & 0xFFFF;
    let gen = ((fd >> VIRTUAL_FD_GEN_SHIFT) & VIRTUAL_FD_GEN_MASK) as u32;
    guard slot_i64 >= 0 && slot_i64 < g_virtual_pipes.len &&
          g_virtual_pipes[slot_i64].in_use &&
          gen != 0 &&
          g_virtual_pipes[slot_i64].generation == gen else {
        return 0xFFFF, false, false;
    }
    let is_b_end = (fd & VIRTUAL_FD_B_END_BIT) != 0;
    return (slot_i64 & 0xFFFF) as u16, is_b_end, true;
}

fn virtual_pipe_send(pipe_slot: u16, is_b_end: bool, data: const u8[:]) -> i32 {
    guard data.len > 0 else { return 0; }
    let idx = pipe_slot as i64;
    guard idx >= 0 && idx < g_virtual_pipes.len else { return -1; }
    let slot .= g_virtual_pipes[idx];
    guard slot.in_use && !slot.closed_a && !slot.closed_b && !slot.rst_a && !slot.rst_b else { return -1; }
    var rb .= slot.a_to_b;
    if is_b_end {
        rb .= slot.b_to_a;
    }
    guard core::available(rb) > 0 else { return -2; }
    let span1, _ = core::write_slices(rb);
    if span1.len > 0 && data.len <= span1.len {
        span1[..data.len].copy_from(data);
        guard core::commit_written(rb, data.len) == core::IoError.None else { return -1; }
        return (data.len & 0x7FFFFFFF) as i32;
    }
    let written, _ = core::write(rb, data);
    guard written > 0 else { return -2; }
    return (written & 0x7FFFFFFF) as i32;
}

fn virtual_pipe_recv(pipe_slot: u16, is_b_end: bool, dst: u8[:]) -> i32 {
    guard dst.len > 0 else { return 0; }
    let idx = pipe_slot as i64;
    guard idx >= 0 && idx < g_virtual_pipes.len else { return -1; }
    let slot .= g_virtual_pipes[idx];
    guard slot.in_use else { return -1; }
    var rb .= slot.b_to_a;
    if is_b_end {
        guard !slot.closed_b else { return 0; }
        rb .= slot.a_to_b;
    } else {
        guard !slot.closed_a else { return 0; }
    }
    let readable = core::contiguous_readable_slice(rb);
    if readable.len == 0 {
        let peer_rst = if is_b_end { slot.rst_a } else { slot.rst_b };
        if peer_rst {
            return -1;
        }
        let peer_closed = if is_b_end { slot.closed_a } else { slot.closed_b };
        if peer_closed {
            return 0;
        }
        return -2;
    }
    if dst.len <= readable.len {
        dst.copy_from(readable[..dst.len]);
        let consumed = core::discard(rb, dst.len);
        return (consumed & 0x7FFFFFFF) as i32;
    }
    let n_read, _ = core::read(rb, dst);
    return (n_read & 0x7FFFFFFF) as i32;
}

fn virtual_pipe_close(pipe_slot: u16, is_b_end: bool) {
    let idx = pipe_slot as i64;
    guard idx >= 0 && idx < g_virtual_pipes.len else { return; }
    let slot .= g_virtual_pipes[idx];
    guard slot.in_use else { return; }
    if is_b_end {
        slot.closed_b = true;
    } else {
        slot.closed_a = true;
    }
    if slot.closed_a && slot.closed_b {
        free_virtual_pipe_slot(pipe_slot);
    }
}

// Marks a virtual pipe endpoint as abruptly reset (simulates TCP RST for peer reads/writes).
fn virtual_pipe_inject_rst(pipe_slot: u16, is_b_end: bool) -> bool {
    let idx = pipe_slot as i64;
    guard idx >= 0 && idx < g_virtual_pipes.len else { return false; }
    let slot .= g_virtual_pipes[idx];
    guard slot.in_use else { return false; }
    if is_b_end {
        slot.rst_b = true;
    } else {
        slot.rst_a = true;
    }
    return true;
}

fn virtual_fd_send(fd: i64, data: const u8[:]) -> i32 {
    let pipe_slot, is_b_end, ok = decode_virtual_pipe_fd(fd);
    guard ok else { return -1; }
    return virtual_pipe_send(pipe_slot, is_b_end, data);
}

fn virtual_fd_recv(fd: i64, dst: u8[:]) -> i32 {
    let pipe_slot, is_b_end, ok = decode_virtual_pipe_fd(fd);
    guard ok else { return -1; }
    return virtual_pipe_recv(pipe_slot, is_b_end, dst);
}

fn virtual_fd_close(fd: i64) {
    let pipe_slot, is_b_end, ok = decode_virtual_pipe_fd(fd);
    guard ok else { return; }
    virtual_pipe_close(pipe_slot, is_b_end);
}

// ---- Layered TLS-in-TLS Tunnel Descriptors ---------------------------------

inline fn is_tunnel_fd(fd: i64) -> bool {
    return fd > 0 && (fd & TUNNEL_FD_TAG) != 0;
}

// Decodes a packed tunnel fd into its slot index while validating its generation.
//
// Example:
//   fd = (0x10000000 | (1 << 16) | 0) -> returns: 0, true (when slot 0 has gen 1)
fn decode_tunnel_slot_fd(fd: i64) -> i64, bool {
    guard is_tunnel_fd(fd) else { return -1, false; }
    let idx = fd & 0xFFFF;
    let gen = ((fd >> VIRTUAL_FD_GEN_SHIFT) & VIRTUAL_FD_GEN_MASK) as u32;
    guard idx >= 0 && idx < g_tunnel_slots.len && g_tunnel_slots[idx].in_use &&
          gen != 0 && g_tunnel_slots[idx].generation == gen else {
        return -1, false;
    }
    return idx, true;
}

// Returns true when fd is a valid live virtual pipe descriptor or a tunnel
// descriptor backed by a virtual pipe (directly or via PureTls/BackendTls).
// Unlike is_virtual_pipe_fd (which only checks the VIRTUAL_FD_TAG bit without
// verifying slot liveness or unwrapping tunnels), this validates generation.
fn is_virtual_fd(fd: i64) -> bool {
    if is_virtual_pipe_fd(fd) {
        let _, _, ok_vp = decode_virtual_pipe_fd(fd);
        return ok_vp;
    }
    let idx, ok_tun = decode_tunnel_slot_fd(fd);
    guard ok_tun && idx >= 0 && idx < g_tunnel_slots.len else { return false; }
    let s = g_tunnel_slots[idx];
    return match s.kind {
        Virtual => true,
        PureTls => is_virtual_pipe_fd(s.raw_fd),
        BackendTls => is_virtual_pipe_fd(s.raw_fd),
        None => false,
    };
}

// Registers an outer transport (e.g. TLS to an HTTPS forward proxy) as a tagged descriptor
// and transitions `outer` to `Transport.Disconnected` to transfer ownership safely.
fn alloc_tunnel_fd(outer: Transport&) -> i64, bool {
    var rec = TunnelTransportSlot { in_use: true, .. };
    let can_wrap = match outer {
        Tls t => {
            rec.kind = TunnelOuterKind.PureTls;
            rec.raw_fd = t.fd;
            rec.tls_slot = t.cipher_slot;
            rec.cipher_gen = t.cipher_gen;
            t.fd > 0 && t.cipher_slot < (tls::MAX_CIPHER_SLOTS as u16) && !is_tunnel_fd(t.fd)
        },
        TlsBackend tb => {
            rec.kind = TunnelOuterKind.BackendTls;
            rec.raw_fd = tb.fd;
            rec.tls_slot = tb.endpoint_slot;
            tb.fd > 0 && tb.endpoint_slot >= 0 && !is_tunnel_fd(tb.fd)
        },
        Virtual v => {
            rec.kind = TunnelOuterKind.Virtual;
            rec.pipe_slot = v.pipe_slot;
            rec.pipe_gen = v.gen;
            rec.is_b_end = v.is_b_end;
            virtual_pipe_gen_matches(v.pipe_slot, v.gen)
        },
        _ => false,
    };
    guard can_wrap else { return -1, false; }
    for i in g_tunnel_slots.len {
        let slot .= g_tunnel_slots[i];
        if !slot.in_use {
            rec.generation = next_virtual_pipe_gen(slot.generation);
            slot = rec;
            outer = Transport.Disconnected;
            return net_internal::tunnel_slot_to_fd(i, rec.generation), true;
        }
    }
    guard g_tunnel_slots.len < MAX_TUNNEL_SLOTS else { return -1, false; }
    let idx = g_tunnel_slots.len;
    rec.generation = 1;
    g_tunnel_slots.push(rec);
    outer = Transport.Disconnected;
    return net_internal::tunnel_slot_to_fd(idx, rec.generation), true;
}

recursive fn tunnel_fd_send(fd: i64, data: const u8[:]) -> i32 {
    let idx, ok_tun = decode_tunnel_slot_fd(fd);
    guard ok_tun && idx >= 0 && idx < g_tunnel_slots.len else { return -1; }
    let s = g_tunnel_slots[idx];
    return match s.kind {
        PureTls => tls::transport_send(s.raw_fd, (s.tls_slot & 0xFFFF) as u16, data),
        BackendTls => tls::endpoint_transport_send(s.raw_fd, s.tls_slot, data),
        Virtual => if virtual_pipe_gen_matches(s.pipe_slot, s.pipe_gen) {
            virtual_pipe_send(s.pipe_slot, s.is_b_end, data)
        } else {
            -1
        },
        None => -1,
    };
}

recursive fn tunnel_fd_recv(fd: i64, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    let idx, ok_tun = decode_tunnel_slot_fd(fd);
    guard ok_tun && idx >= 0 && idx < g_tunnel_slots.len else { return -1; }
    let s = g_tunnel_slots[idx];
    return match s.kind {
        PureTls => tls::transport_recv_slice(s.raw_fd, (s.tls_slot & 0xFFFF) as u16, dst, timeout_ms),
        BackendTls => tls::endpoint_transport_recv_slice(s.raw_fd, s.tls_slot, dst, timeout_ms),
        Virtual => if virtual_pipe_gen_matches(s.pipe_slot, s.pipe_gen) {
            virtual_pipe_recv(s.pipe_slot, s.is_b_end, dst)
        } else {
            -1
        },
        None => -1,
    };
}

recursive fn tunnel_fd_close(fd: i64) {
    let idx, ok_tun = decode_tunnel_slot_fd(fd);
    guard ok_tun && idx >= 0 && idx < g_tunnel_slots.len else { return; }
    let s = g_tunnel_slots[idx];
    let next_gen = next_virtual_pipe_gen(s.generation);
    g_tunnel_slots[idx] = TunnelTransportSlot { generation: next_gen, .. };
    match s.kind {
        PureTls => { tls::transport_close(s.raw_fd, (s.tls_slot & 0xFFFF) as u16, s.cipher_gen); },
        BackendTls => { tls::endpoint_transport_close(s.raw_fd, s.tls_slot); },
        Virtual => {
            if virtual_pipe_gen_matches(s.pipe_slot, s.pipe_gen) {
                virtual_pipe_close(s.pipe_slot, s.is_b_end);
            }
        },
        None => {},
    };
}

// Unified descriptor send/recv/close across OS TCP, virtual pipes, and TLS tunnel fds.
recursive fn fd_send(fd: i64, data: const u8[:]) -> i32 {
    if is_virtual_pipe_fd(fd) {
        return virtual_fd_send(fd, data);
    }
    if is_tunnel_fd(fd) {
        return tunnel_fd_send(fd, data);
    }
    return tcp_send(fd, data);
}

recursive fn fd_recv(fd: i64, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    if is_virtual_pipe_fd(fd) {
        return virtual_fd_recv(fd, dst);
    }
    if is_tunnel_fd(fd) {
        return tunnel_fd_recv(fd, dst, timeout_ms);
    }
    if timeout_ms == 0 {
        return tcp_recv_nonblocking_slice(fd, dst);
    }
    return tcp_recv_slice(fd, dst, timeout_ms);
}

recursive fn fd_close(fd: i64) {
    guard fd > 0 else { return; }
    if is_virtual_pipe_fd(fd) {
        virtual_fd_close(fd);
    } else if is_tunnel_fd(fd) {
        tunnel_fd_close(fd);
    } else {
        tcp_close(fd);
    }
}

inline fn transport_send_all_connect(t: Transport, raw: const u8[:], deadline_ns: i64, timeout_ms: u32) -> bool {
    var sent_off: i64 = 0;
    for _ in 128 {
        guard sent_off >= 0 && sent_off < raw.len else { break; }
        if timeout_ms > 0 && clock_ns() >= deadline_ns {
            return false;
        }
        let n = t.send(raw[sent_off..]);
        if n > 0 {
            let step = min(n as i64, raw.len - sent_off);
            sent_off += step;
            continue;
        }
        guard n == -2 else { return false; }
    }
    return sent_off == raw.len;
}

// Executes an HTTP CONNECT tunnel handshake over any connected `Transport` (TCP, TLS, or Virtual).
//
// Example:
//   t = Transport.Tls { .. }, target_host = "api.telegram.org", target_port = 443
//   returns: ConnectTunnelError.None when proxy answers 200 Connection Established
inline fn transport_recv_connect_response(
    t:           Transport,
    deadline_ns: i64,
    timeout_ms:  u32,
) -> ConnectTunnelError {
    var resp_buf: u8[..4096] = [];
    var chunk:    u8[1024]   = [0; 1024];
    for _ in 128 {
        let rem_ms, has_time = net_internal::remaining_connect_timeout_ms(deadline_ns, timeout_ms);
        guard has_time else { break; }
        let n = t.recv_slice(chunk[..], rem_ms);
        if n == -2 { continue; }
        guard n > 0 && n <= chunk.len else { break; }
        guard resp_buf.try_append(chunk[..n]) else { return ConnectTunnelError.TunnelBufferedTooManyBytes; }
        if net_internal::has_final_connect_header_terminator(resp_buf[..]) {
            break;
        }
    }
    return verify_connect_tunnel_response(resp_buf[..], 0);
}

fn http_connect_transport_handshake(
    t:           Transport,
    target_host: const u8[:],
    target_port: u16,
    proxy_auth:  const u8[:],
    user_agent:  const u8[:],
    timeout_ms:  u32 = 5000,
) -> ConnectTunnelError {
    guard is_connected(t) else { return ConnectTunnelError.ConnectFailed; }
    var req_buf: u8[..2048] = [];
    defer core::secure_zeroize_slice(req_buf[..]);
    guard build_http_connect_request(target_host, target_port, proxy_auth, user_agent, req_buf) else {
        return ConnectTunnelError.ConnectFailed;
    }
    let deadline_ns = goose_core::add_sat_i64(clock_ns(), goose_core::mul_sat_i64(timeout_ms, 1000000));
    guard req_buf.len > 0 && transport_send_all_connect(t, req_buf[..], deadline_ns, timeout_ms) else {
        return ConnectTunnelError.ConnectFailed;
    }
    return transport_recv_connect_response(t, deadline_ns, timeout_ms);
}

// ---- Transport Status & Predicates -----------------------------------------

fn is_connected(t: Transport) -> bool {
    return match t {
        Disconnected => false,
        _ => true,
    };
}

// ---- Case Functions: send --------------------------------------------------

fn send(t: Transport.Disconnected, data: const u8[:]) -> i32 {
    return 0;
}

fn send(t: Transport.Tcp, data: const u8[:]) -> i32 {
    guard t.fd > 0 else { return 0; }
    return fd_send(t.fd, data);
}

fn send(t: Transport.Unix, data: const u8[:]) -> i32 {
    guard t.fd > 0 else { return 0; }
    return tcp_send(t.fd, data);
}

fn send(t: Transport.Tls, data: const u8[:]) -> i32 {
    guard t.fd > 0 else { return 0; }
    return tls::transport_send(t.fd, t.cipher_slot, data);
}

fn send(t: Transport.TlsBackend, data: const u8[:]) -> i32 {
    guard t.fd > 0 && t.endpoint_slot >= 0 else { return 0; }
    return tls::endpoint_transport_send(t.fd, t.endpoint_slot, data);
}

fn send(t: Transport.Udp, data: const u8[:]) -> i32 {
    guard t.fd > 0 else { return 0; }
    return net_internal::native_udp_sendto_ip4(t.fd, data, t.peer_ip4, t.peer_port);
}

fn send(t: Transport.Mock, data: const u8[:]) -> i32 {
    return data.len as i32;
}

fn send(t: Transport.Virtual, data: const u8[:]) -> i32 {
    guard virtual_pipe_gen_matches(t.pipe_slot, t.gen) else { return -1; }
    return virtual_pipe_send(t.pipe_slot, t.is_b_end, data);
}

// Polymorphic dispatch via CPU branch prediction without vtable
fn send(t: Transport, data: const u8[:]) -> i32 {
    return match t {
        Disconnected => 0,
        Tcp tcp => tcp.send(data),
        Unix u => u.send(data),
        Tls tls => tls.send(data),
        TlsBackend tb => tb.send(data),
        Udp udp => udp.send(data),
        Mock m => m.send(data),
        Virtual v => v.send(data),
    };
}

// ---- Case Functions: recv_slice --------------------------------------------

fn recv_slice(t: Transport.Disconnected, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    return 0;
}

fn recv_slice(t: Transport.Tcp, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard dst.len > 0 else { return 0; }
    guard t.fd > 0 else { return -1; }
    return fd_recv(t.fd, dst, timeout_ms);
}

fn recv_slice(t: Transport.Unix, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard dst.len > 0 else { return 0; }
    guard t.fd > 0 else { return -1; }
    if timeout_ms == 0 {
        return tcp_recv_nonblocking_slice(t.fd, dst);
    }
    return tcp_recv_slice(t.fd, dst, timeout_ms);
}

fn recv_slice(t: Transport.Tls, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard dst.len > 0 else { return 0; }
    guard t.fd > 0 else { return -1; }
    return tls::transport_recv_slice(t.fd, t.cipher_slot, dst, timeout_ms);
}

fn recv_slice(t: Transport.TlsBackend, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard dst.len > 0 else { return 0; }
    guard t.fd > 0 && t.endpoint_slot >= 0 else { return -1; }
    return tls::endpoint_transport_recv_slice(t.fd, t.endpoint_slot, dst, timeout_ms);
}

fn udp_filter_rem_ms(deadline_ns: u64, timeout_ms: u32) -> u32, bool {
    if timeout_ms == 0 { return 0, true; }
    let now_ns = max(clock_ns(), 0) as u64;
    guard now_ns < deadline_ns else { return 0, false; }
    return max((goose_core::sub_sat_u64(deadline_ns, now_ns) + 999999) / 1000000, 1) as u32, true;
}

fn recv_slice(t: Transport.Udp, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard dst.len > 0 else { return 0; }
    guard t.fd > 0 else { return -1; }
    if t.peer_ip4 == 0 && t.peer_port == 0 {
        var any_ip4:  u32 = 0;
        var any_port: u16 = 0;
        return udp_recvfrom(t.fd, dst, timeout_ms, any_ip4, any_port);
    }
    let deadline_ns = goose_core::add_sat_u64(max(clock_ns(), 0) as u64, goose_core::mul_sat_u64(timeout_ms, 1000000));
    for _ in 64 {
        let rem_ms, has_time = udp_filter_rem_ms(deadline_ns, timeout_ms);
        guard has_time else { return -2; }
        var peer_ip4:  u32 = 0;
        var peer_port: u16 = 0;
        let rc = udp_recvfrom(t.fd, dst, rem_ms, peer_ip4, peer_port);
        if rc <= 0 { return rc; }
        if (t.peer_ip4 == 0 || peer_ip4 == t.peer_ip4) && (t.peer_port == 0 || peer_port == t.peer_port) {
            return rc;
        }
        if timeout_ms == 0 { return -2; }
    }
    return -2;
}

fn recv_slice(t: Transport.Mock, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    return 0;
}

fn recv_slice(t: Transport.Virtual, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard virtual_pipe_gen_matches(t.pipe_slot, t.gen) else { return -1; }
    return virtual_pipe_recv(t.pipe_slot, t.is_b_end, dst);
}

// Polymorphic dispatch via CPU branch prediction without vtable
fn recv_slice(t: Transport, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    return match t {
        Disconnected => 0,
        Tcp tcp => tcp.recv_slice(dst, timeout_ms),
        Unix u => u.recv_slice(dst, timeout_ms),
        Tls tls => tls.recv_slice(dst, timeout_ms),
        TlsBackend tb => tb.recv_slice(dst, timeout_ms),
        Udp udp => udp.recv_slice(dst, timeout_ms),
        Mock m => m.recv_slice(dst, timeout_ms),
        Virtual v => v.recv_slice(dst, timeout_ms),
    };
}

// ---- Case Functions: close -------------------------------------------------

fn close(t: Transport.Disconnected) {
}

fn close(t: Transport.Tcp) {
    if t.fd > 0 {
        fd_close(t.fd);
    }
}

fn close(t: Transport.Unix) {
    if t.fd > 0 {
        tcp_close(t.fd);
    }
}

fn close(t: Transport.Tls) {
    tls::transport_close(t.fd, t.cipher_slot, t.cipher_gen);
}

fn close(t: Transport.TlsBackend) {
    tls::endpoint_transport_close(t.fd, t.endpoint_slot);
}

fn close(t: Transport.Udp) {
    if t.fd > 0 {
        tcp_close(t.fd);
    }
}

fn close(t: Transport.Mock) {
}

fn close(t: Transport.Virtual) {
    guard virtual_pipe_gen_matches(t.pipe_slot, t.gen) else { return; }
    virtual_pipe_close(t.pipe_slot, t.is_b_end);
}

// Polymorphic close and state reset
fn close(t: Transport&) {
    match t {
        Disconnected => {},
        Tcp tcp => tcp.close(),
        Unix u => u.close(),
        Tls tls => tls.close(),
        TlsBackend tb => tb.close(),
        Udp udp => udp.close(),
        Mock m => m.close(),
        Virtual v => v.close(),
    };
    t = Transport.Disconnected;
}

// ---- Zero-Shim TCP Dialer (<D>) Adapter ------------------------------------

struct TcpDialer {
    default_timeout_ms: u32 = 5000,
}

fn dial_endpoint(d: const TcpDialer&, target: core::DialTarget) -> i64 {
    if target.unix_path.len > 0 {
        let ufd = tcp_connect_unix(target.unix_path);
        guard ufd > 0 else { return -1; }
        if target.non_blocking {
            let _ = tcp_set_nonblocking(ufd, true);
        }
        return ufd;
    }
    let timeout_ms: u32 = if target.timeout_ms > 0 { target.timeout_ms } else { d.default_timeout_ms };
    let fd = tcp_connect(target.host, target.port, timeout_ms);
    guard fd > 0 else { return -1; }
    if target.non_blocking {
        let _ = tcp_set_nonblocking(fd, true);
    }
    return fd;
}
