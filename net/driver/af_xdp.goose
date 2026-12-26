// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Linux AF_XDP (XSK) Zero-Copy Kernel-Bypass Driver.
// Routes Ethernet frames directly between NIC hardware queues and userspace UMEM rings.
// ============================================================================
// AF_XDP Zero-Copy Driver (net/driver/af_xdp.goose)
// ----------------------------------------------------------------------------
//   UMEM chunk runs -> fill ring -> NIC RX ring -> tx submit / complete pop
//   native shim/af_xdp.c bindings + in-memory XskLoopbackTable fallback
//
// Usage:
//   let code = net_internal::native_af_xdp_probe();
//   let sock = net_internal::new_af_xdp_socket();
// ============================================================================
namespace wing_net_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import net.driver.types;

namespace core = wing_core;

// Native C bindings from shim/af_xdp.c
extern fn native_af_xdp_probe() -> i32 = "wing_af_xdp_probe";
extern fn native_af_xdp_create_socket() -> i64 = "wing_af_xdp_create_socket";
extern fn native_af_xdp_register_umem(
    xsk_fd:     i64,
    addr:       u64,
    len:        u64,
    chunk_size: u32,
    headroom:   u32,
) -> i32 = "wing_af_xdp_register_umem";
extern fn native_af_xdp_set_ring_size(xsk_fd: i64, ring_opt: i32, entries: u32) -> i32 = "wing_af_xdp_set_ring_size";
extern fn native_af_xdp_bind(xsk_fd: i64, ifindex: u32, queue_id: u32, flags: u32) -> i32 = "wing_af_xdp_bind";
extern fn native_af_xdp_mmap_rings(xsk_fd: i64, entries: u32) -> i32 = "wing_af_xdp_mmap_rings";
extern fn native_af_xdp_fill_push(xsk_fd: i64, umem_offset: u64) -> i32 = "wing_af_xdp_fill_push";
extern fn native_af_xdp_fill_push_batch(
    xsk_fd: i64,
    addrs:  const u64&,
    count:  u32,
) -> i32 = "wing_af_xdp_fill_push_batch";
extern fn native_af_xdp_tx_submit(xsk_fd: i64, addr: u64, len: u32, options: u32) -> i32 = "wing_af_xdp_tx_submit";
extern fn native_af_xdp_tx_submit_batch(
    xsk_fd: i64,
    descs:  const XdpDesc&,
    count:  u32,
) -> i32 = "wing_af_xdp_tx_submit_batch";
extern fn native_af_xdp_rx_poll(
    xsk_fd:      i64,
    addr_out:    u64&,
    len_out:     u32&,
    options_out: u32&,
) -> i32 = "wing_af_xdp_rx_poll";
extern fn native_af_xdp_rx_poll_batch(
    xsk_fd:    i64,
    descs_out: XdpDesc&,
    max_count: u32,
) -> i32 = "wing_af_xdp_rx_poll_batch";
extern fn native_af_xdp_complete_pop(xsk_fd: i64, addr_out: u64&) -> i32 = "wing_af_xdp_complete_pop";
extern fn native_af_xdp_complete_pop_batch(
    xsk_fd:    i64,
    addrs_out: u64&,
    max_count: u32,
) -> i32 = "wing_af_xdp_complete_pop_batch";
extern fn native_af_xdp_umem_write(xsk_fd: i64, addr: u64, src: const u8[:]) -> i32 = "wing_af_xdp_umem_write";
extern fn native_af_xdp_umem_read(
    xsk_fd:    i64,
    addr:      u64,
    frame_len: u32,
    dst:       u8[:],
) -> i32 = "wing_af_xdp_umem_read";
extern fn native_af_xdp_close(xsk_fd: i64) = "wing_af_xdp_close";

const XSK_LOOPBACK_MAX_SOCKETS: i64 = 16;
const XSK_LOOPBACK_RING_CAP:    u64 = 64;
const XSK_LOOPBACK_FD_BASE:     i64 = 0x40000000;
const XSK_LOOPBACK_SLOT_MASK:   i64 = 0xFF;
const XSK_LOOPBACK_GEN_SHIFT:   u32 = 8;
const XSK_LOOPBACK_GEN_MASK:    i64 = 0xFFFFF;
const XSK_NATIVE_MAX_SOCKETS:   i64 = 64;
const XSK_NATIVE_SLOT_MASK:     u32 = 0x3F;
const XSK_NATIVE_GEN_SHIFT:     u32 = 6;
const XSK_NATIVE_GEN_MASK:      u64 = 0x3FFFFFF;
const XSK_NULL_ADDR:            u64 = 0;

struct XskUmemRun {
    off: u64 = 0,
    cap: u64 = 0,
}

struct XskLoopbackSlot {
    umem_off:   u64         = 0,
    umem_len:   u64         = 0,
    chunk_size: u32         = 0,
    fill_ring:  u64[64]     = [0; 64],
    fill_head:  u64         = 0,
    fill_tail:  u64         = 0,
    comp_ring:  u64[64]     = [0; 64],
    comp_head:  u64         = 0,
    comp_tail:  u64         = 0,
    rx_ring:    XdpDesc[64] = [XdpDesc { .. }; 64],
    rx_head:    u64         = 0,
    rx_tail:    u64         = 0,
    tx_ring:    XdpDesc[64] = [XdpDesc { .. }; 64],
    tx_head:    u64         = 0,
    tx_tail:    u64         = 0,
}

root struct XskLoopbackTable {
    slots:     core::NestSlot<XskLoopbackSlot>[16] = [core::NestSlot<XskLoopbackSlot> { .. }; 16],
    free:      core::NestFreeState                 = core::NestFreeState { .. },
    free_runs: XskUmemRun[..32]                    = [],
    umem:      u8[>..<]                            = [],
}

var g_xsk_lb:        XskLoopbackTable        = XskLoopbackTable { .. };
var g_xsk_native:    core::NestSlot<i64>[64] = [core::NestSlot<i64> { .. }; 64];
var g_xsk_native_fs: core::NestFreeState     = core::NestFreeState { .. };

inline fn xsk_native_decode_handle(token: u32) -> core::NestHandle {
    return core::NestHandle {
        slot_idx:   token & XSK_NATIVE_SLOT_MASK,
        generation: token >> XSK_NATIVE_GEN_SHIFT,
    };
}

inline fn xsk_is_loopback_fd(xsk_fd: i64) -> bool {
    return xsk_fd >= XSK_LOOPBACK_FD_BASE;
}

fn xsk_lb_find_idx(xsk_fd: i64) -> i64 {
    guard xsk_is_loopback_fd(xsk_fd) else { return -1; }
    let rel = xsk_fd - XSK_LOOPBACK_FD_BASE;
    let h = core::NestHandle {
        slot_idx:   rel & XSK_LOOPBACK_SLOT_MASK,
        generation: ((rel >> XSK_LOOPBACK_GEN_SHIFT) & XSK_LOOPBACK_GEN_MASK) as u64,
    };
    let idx = core::nest_lookup(g_xsk_lb.slots[..], h);
    guard idx >= 0 && idx < XSK_LOOPBACK_MAX_SOCKETS else { return -1; }
    return idx;
}

fn xsk_native_register(fd: i64) -> u32, bool {
    if g_xsk_native_fs.next_gen == 0 || g_xsk_native_fs.next_gen > XSK_NATIVE_GEN_MASK {
        g_xsk_native_fs.next_gen = 1;
    }
    let h, ok = core::nest_acquire(g_xsk_native[..], g_xsk_native_fs, fd);
    guard ok && h.slot_idx >= 0 && h.slot_idx < XSK_NATIVE_MAX_SOCKETS &&
          h.generation != 0 && h.generation <= XSK_NATIVE_GEN_MASK else {
        if ok { let _ = core::nest_release(g_xsk_native[..], g_xsk_native_fs, h); }
        return 0, false;
    }
    let token = ((h.generation as u32) << XSK_NATIVE_GEN_SHIFT) | (h.slot_idx as u32);
    return token, true;
}

fn xsk_native_is_valid(fd: i64, gen: u32) -> bool {
    guard fd >= 0 && !xsk_is_loopback_fd(fd) else { return false; }
    if gen == 0 {
        return true;
    }
    let idx = core::nest_lookup(g_xsk_native[..], xsk_native_decode_handle(gen));
    guard idx >= 0 && idx < XSK_NATIVE_MAX_SOCKETS else { return false; }
    return g_xsk_native[idx].value == fd;
}

fn xsk_native_release(fd: i64, gen: u32) -> bool {
    guard fd >= 0 && !xsk_is_loopback_fd(fd) else { return false; }
    if gen == 0 {
        return true;
    }
    let h = xsk_native_decode_handle(gen);
    let idx = core::nest_lookup(g_xsk_native[..], h);
    guard idx >= 0 && idx < XSK_NATIVE_MAX_SOCKETS && g_xsk_native[idx].value == fd else {
        return false;
    }
    return core::nest_release(g_xsk_native[..], g_xsk_native_fs, h);
}

inline fn xsk_remove_free_run(idx: i64) {
    let last = g_xsk_lb.free_runs.len - 1;
    guard idx >= 0 && idx <= last else { return; }
    if idx != last {
        g_xsk_lb.free_runs[idx] = g_xsk_lb.free_runs[last];
    }
    g_xsk_lb.free_runs.resize(last);
}

inline fn xsk_trim_umem_tail() {
    var trimmed = true;
    while trimmed {
        trimmed = false;
        let cur_len = g_xsk_lb.umem.len as u64;
        for k in g_xsk_lb.free_runs.len {
            guard k >= 0 && k < g_xsk_lb.free_runs.len else { break; }
            let r = g_xsk_lb.free_runs[k];
            if r.off <= cur_len && r.cap == (cur_len - r.off) {
                g_xsk_lb.umem.resize(r.off as i64);
                xsk_remove_free_run(k);
                trimmed = true;
                break;
            }
        }
    }
}

fn xsk_lb_free_umem(off: u64, cap: u64) {
    guard cap > 0 else { return; }
    let end = goose_core::add_sat_u64(off, cap);
    var left_idx:  i64 = -1;
    var right_idx: i64 = -1;
    for k in g_xsk_lb.free_runs.len {
        let r = g_xsk_lb.free_runs[k];
        if left_idx < 0 && r.off <= off && r.cap == (off - r.off) {
            left_idx = k;
        } else if right_idx < 0 && end == r.off {
            right_idx = k;
        }
    }
    let l = left_idx;
    let r = right_idx;
    if l >= 0 && r >= 0 {
        guard l >= 0 && l < g_xsk_lb.free_runs.len && r >= 0 && r < g_xsk_lb.free_runs.len else { return; }
        let r_cap = g_xsk_lb.free_runs[r].cap;
        g_xsk_lb.free_runs[l].cap = goose_core::add_sat_u64(
            goose_core::add_sat_u64(g_xsk_lb.free_runs[l].cap, cap),
            r_cap,
        );
        xsk_remove_free_run(r);
    } else if l >= 0 {
        guard l >= 0 && l < g_xsk_lb.free_runs.len else { return; }
        g_xsk_lb.free_runs[l].cap = goose_core::add_sat_u64(g_xsk_lb.free_runs[l].cap, cap);
    } else if r >= 0 {
        guard r >= 0 && r < g_xsk_lb.free_runs.len else { return; }
        g_xsk_lb.free_runs[r].off = off;
        g_xsk_lb.free_runs[r].cap = goose_core::add_sat_u64(g_xsk_lb.free_runs[r].cap, cap);
    } else {
        let _ = g_xsk_lb.free_runs.try_push(XskUmemRun { off: off, cap: cap });
    }
    xsk_trim_umem_tail();
}

fn xsk_lb_alloc_umem(need: i64) -> u64 {
    let need_u64 = need as u64;
    for k in g_xsk_lb.free_runs.len {
        guard k >= 0 && k < g_xsk_lb.free_runs.len else { break; }
        guard g_xsk_lb.free_runs[k].cap >= need_u64 else { continue; }
        let base_off = g_xsk_lb.free_runs[k].off;
        if g_xsk_lb.free_runs[k].cap > need_u64 {
            g_xsk_lb.free_runs[k].off = base_off + need_u64;
            g_xsk_lb.free_runs[k].cap = g_xsk_lb.free_runs[k].cap - need_u64;
        } else {
            xsk_remove_free_run(k);
        }
        let base_i = base_off as i64;
        if base_i >= 0 && need > 0 && base_i + need <= g_xsk_lb.umem.len {
            for i in need {
                let u_idx = base_i + i;
                guard u_idx >= 0 && u_idx < g_xsk_lb.umem.len else { break; }
                g_xsk_lb.umem[u_idx] = 0;
            }
        }
        return base_off;
    }
    let base_off = g_xsk_lb.umem.len as u64;
    g_xsk_lb.umem.resize(goose_core::add_sat_i64(g_xsk_lb.umem.len, need), 0);
    return base_off;
}

fn xsk_validate_umem_span(umem_len: u64, chunk_size: u32, addr: u64, span_len: u64) -> bool {
    guard umem_len > 0 else { return false; }
    let csz = chunk_size as u64;
    let max_frame = if csz > 0 && csz < 2048 { csz } else { 2048 };
    guard span_len <= max_frame && addr <= umem_len && span_len <= (umem_len - addr) else {
        return false;
    }
    if csz > 0 {
        let off_in_chunk = addr % csz;
        guard span_len <= (csz - off_in_chunk) else { return false; }
    }
    return true;
}

fn xsk_validate_fill_offset(umem_len: u64, chunk_size: u32, offset: u64) -> bool {
    guard xsk_validate_umem_span(umem_len, chunk_size, offset, 0) else { return false; }
    let csz = chunk_size as u64;
    if csz > 0 {
        guard (offset % csz) == 0 && csz <= umem_len && offset <= (umem_len - csz) else {
            return false;
        }
    }
    return true;
}

// AF_XDP packet descriptor (matches Linux struct xdp_desc)
struct XdpDesc {
    addr:    u64 = 0,
    len:     u32 = 0,
    options: u32 = 0,
}

// Userspace Memory (UMEM) registration configuration
struct AfXdpUmem {
    addr:          u64  = 0,
    len:           u64  = 0,
    chunk_size:    u32  = 2048,
    headroom:      u32  = 0,
    is_registered: bool = false,
}

// AF_XDP Zero-Copy Socket
struct AfXdpSocket {
    fd:             i64       = -1,
    ifindex:        u32       = 0,
    queue_id:       u32       = 0,
    umem:           AfXdpUmem = AfXdpUmem { .. },
    is_bound:       bool      = false,
    rings_mapped:   bool      = false,
    zero_copy_mode: bool      = true,
    gen:            u32       = 0,
}

const XSK_RING_RX:         i32 = 2;
const XSK_RING_TX:         i32 = 3;
const XSK_RING_FILL:       i32 = 5;
const XSK_RING_COMPLETION: i32 = 6;

const XDP_FLAGS_ZEROCOPY:        u32 = 1 << 2;
const XDP_FLAGS_COPY:            u32 = 1 << 1;
const XDP_FLAGS_USE_NEED_WAKEUP: u32 = 1 << 3;
const XDP_ERR_EINVAL:            i32 = -22;

fn new_af_xdp_socket() -> AfXdpSocket {
    return AfXdpSocket {
        fd:             -1,
        ifindex:        0,
        queue_id:       0,
        umem:           AfXdpUmem { .. },
        is_bound:       false,
        rings_mapped:   false,
        zero_copy_mode: true,
        gen:            0,
    };
}

// Creates and registers an AF_XDP kernel-bypass socket with UMEM memory pool and mmap rings.
fn af_xdp_open_socket(
    ifindex:    u32,
    queue_id:   u32,
    umem_addr:  u64,
    umem_len:   u64,
    chunk_size: u32  = 2048,
    zero_copy:  bool = true,
) -> AfXdpSocket, i32 {
    let fd = native_af_xdp_create_socket();
    if fd < 0 {
        return new_af_xdp_socket(), fd as i32;
    }
    var committed = false;
    defer if !committed { native_af_xdp_close(fd); };

    var umem = AfXdpUmem {
        addr:          umem_addr,
        len:           umem_len,
        chunk_size:    chunk_size,
        headroom:      0,
        is_registered: false,
    };

    let reg_err = native_af_xdp_register_umem(fd, umem_addr, umem_len, chunk_size, 0);
    if reg_err != 0 {
        return new_af_xdp_socket(), reg_err;
    }
    umem.is_registered = true;

    // Configure standard ring depths (2048 descriptors) and map Fill/Completion/RX/TX rings
    let fill_err = native_af_xdp_set_ring_size(fd, XSK_RING_FILL, 2048);
    guard fill_err == 0 else { return new_af_xdp_socket(), fill_err; }
    let comp_err = native_af_xdp_set_ring_size(fd, XSK_RING_COMPLETION, 2048);
    guard comp_err == 0 else { return new_af_xdp_socket(), comp_err; }
    let rx_err = native_af_xdp_set_ring_size(fd, XSK_RING_RX, 2048);
    guard rx_err == 0 else { return new_af_xdp_socket(), rx_err; }
    let tx_err = native_af_xdp_set_ring_size(fd, XSK_RING_TX, 2048);
    guard tx_err == 0 else { return new_af_xdp_socket(), tx_err; }

    let mmap_err = native_af_xdp_mmap_rings(fd, 2048);
    guard mmap_err == 0 else { return new_af_xdp_socket(), mmap_err; }

    let base_flags = if zero_copy { XDP_FLAGS_ZEROCOPY } else { XDP_FLAGS_COPY };
    var bind_err = native_af_xdp_bind(fd, ifindex, queue_id, base_flags | XDP_FLAGS_USE_NEED_WAKEUP);
    if bind_err == XDP_ERR_EINVAL {
        bind_err = native_af_xdp_bind(fd, ifindex, queue_id, base_flags);
    }
    if bind_err != 0 {
        return new_af_xdp_socket(), bind_err;
    }

    let ngen, ok_reg = xsk_native_register(fd);
    guard ok_reg else { return new_af_xdp_socket(), -12; }

    committed = true;
    return AfXdpSocket {
        fd:             fd,
        ifindex:        ifindex,
        queue_id:       queue_id,
        umem:           umem,
        is_bound:       true,
        rings_mapped:   true,
        zero_copy_mode: zero_copy,
        gen:            ngen,
    }, 0;
}

// Publishes a UMEM frame offset into the AF_XDP Fill Ring for kernel RX reception.
fn af_xdp_fill_push(sock: const AfXdpSocket&, umem_offset: u64) -> bool {
    guard sock.fd >= 0 && sock.is_bound && sock.rings_mapped else { return false; }
    if xsk_is_loopback_fd(sock.fd) {
        let lb_idx = xsk_lb_find_idx(sock.fd);
        guard lb_idx >= 0 && lb_idx < XSK_LOOPBACK_MAX_SOCKETS else { return false; }
        let s .= g_xsk_lb.slots[lb_idx].value;
        guard xsk_validate_fill_offset(s.umem_len, s.chunk_size, umem_offset) else { return false; }
        guard (s.fill_tail - s.fill_head) < XSK_LOOPBACK_RING_CAP else { return false; }
        s.fill_ring[(s.fill_tail % XSK_LOOPBACK_RING_CAP) as i64] = umem_offset;
        s.fill_tail += 1;
        return true;
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else { return false; }
    return native_af_xdp_fill_push(sock.fd, umem_offset) == 0;
}

// Submits a packet descriptor to the AF_XDP TX Ring and kicks the kernel.
fn af_xdp_tx_submit(sock: const AfXdpSocket&, desc: const XdpDesc&) -> bool {
    guard sock.fd >= 0 && sock.is_bound && sock.rings_mapped && desc.len > 0 else { return false; }
    if xsk_is_loopback_fd(sock.fd) {
        let lb_idx = xsk_lb_find_idx(sock.fd);
        guard lb_idx >= 0 && lb_idx < XSK_LOOPBACK_MAX_SOCKETS else { return false; }
        let s .= g_xsk_lb.slots[lb_idx].value;
        guard xsk_validate_umem_span(s.umem_len, s.chunk_size, desc.addr, desc.len) else {
            return false;
        }
        guard (s.tx_tail - s.tx_head) < XSK_LOOPBACK_RING_CAP &&
              (s.comp_tail - s.comp_head) < XSK_LOOPBACK_RING_CAP else {
            return false;
        }
        let idx = (s.tx_tail % XSK_LOOPBACK_RING_CAP) as i64;
        s.tx_ring[idx] = desc;
        s.tx_tail += 1;
        s.tx_head += 1;
        s.comp_ring[(s.comp_tail % XSK_LOOPBACK_RING_CAP) as i64] = desc.addr;
        s.comp_tail += 1;
        return true;
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else { return false; }
    return native_af_xdp_tx_submit(sock.fd, desc.addr, desc.len, desc.options) == 0;
}

// Polls a received packet descriptor from the AF_XDP RX Ring.
fn af_xdp_rx_poll(sock: const AfXdpSocket&) -> XdpDesc, bool {
    guard sock.fd >= 0 && sock.is_bound && sock.rings_mapped else {
        return XdpDesc { .. }, false;
    }
    if xsk_is_loopback_fd(sock.fd) {
        let lb_idx = xsk_lb_find_idx(sock.fd);
        guard lb_idx >= 0 && lb_idx < XSK_LOOPBACK_MAX_SOCKETS else { return XdpDesc { .. }, false; }
        let s .= g_xsk_lb.slots[lb_idx].value;
        guard s.rx_head != s.rx_tail else { return XdpDesc { .. }, false; }
        let idx = (s.rx_head % XSK_LOOPBACK_RING_CAP) as i64;
        let d = s.rx_ring[idx];
        s.rx_head += 1;
        return d, true;
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else {
        return XdpDesc { .. }, false;
    }
    var addr = XSK_NULL_ADDR;
    var len:  u32 = 0;
    var opts: u32 = 0;
    let got = native_af_xdp_rx_poll(sock.fd, addr, len, opts);
    guard got != 0 else {
        return XdpDesc { .. }, false;
    }
    return XdpDesc { addr: addr, len: len, options: opts }, true;
}

// Pushes a batch of UMEM frame offsets into the AF_XDP Fill Ring in one call.
fn af_xdp_fill_push_batch(sock: const AfXdpSocket&, addrs: const u64[:]) -> i32 {
    guard sock.fd >= 0 && sock.is_bound && sock.rings_mapped else { return -9; }
    guard addrs.len > 0 else { return 0; }
    if xsk_is_loopback_fd(sock.fd) {
        var pushed: i32 = 0;
        for addr in addrs {
            guard af_xdp_fill_push(sock, addr) else { break; }
            pushed += 1;
        }
        return pushed;
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else { return -9; }
    let count = min(addrs.len, 0x7FFFFFFF) as u32;
    return native_af_xdp_fill_push_batch(sock.fd, addrs[0], count);
}

// Submits a batch of packet descriptors to the AF_XDP TX Ring and wakes the kernel once.
fn af_xdp_tx_submit_batch(sock: const AfXdpSocket&, descs: const XdpDesc[:]) -> i32 {
    guard sock.fd >= 0 && sock.is_bound && sock.rings_mapped else { return -9; }
    guard descs.len > 0 else { return 0; }
    if xsk_is_loopback_fd(sock.fd) {
        var pushed: i32 = 0;
        for d in descs {
            guard af_xdp_tx_submit(sock, d) else { break; }
            pushed += 1;
        }
        return pushed;
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else { return -9; }
    let count = min(descs.len, 0x7FFFFFFF) as u32;
    return native_af_xdp_tx_submit_batch(sock.fd, descs[0], count);
}

// Polls up to `out_descs.cap` descriptors from the AF_XDP RX Ring into `out_descs`.
fn af_xdp_rx_poll_batch(sock: const AfXdpSocket&, out_descs: XdpDesc[..64]&) -> u32 {
    out_descs.clear();
    guard sock.fd >= 0 && sock.is_bound && sock.rings_mapped else { return 0; }
    if xsk_is_loopback_fd(sock.fd) {
        var count: u32 = 0;
        for _ in 64 {
            let d, ok = af_xdp_rx_poll(sock);
            guard ok else { break; }
            guard out_descs.try_push(d) else { break; }
            count += 1;
        }
        return count;
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else { return 0; }
    var tmp: XdpDesc[64] = [XdpDesc { .. }; 64];
    let n = native_af_xdp_rx_poll_batch(sock.fd, tmp[0], 64);
    guard n > 0 else { return 0; }
    let safe_n = min(n as i64, 64);
    for i in safe_n {
        let _ = out_descs.try_push(tmp[i]);
    }
    return safe_n as u32;
}

// Pops up to 64 completed TX offsets from the AF_XDP Completion Ring into `out_addrs`.
fn af_xdp_complete_pop_batch(sock: const AfXdpSocket&, out_addrs: u64[..64]&) -> u32 {
    out_addrs.clear();
    guard sock.fd >= 0 && sock.is_bound && sock.rings_mapped else { return 0; }
    if xsk_is_loopback_fd(sock.fd) {
        var count: u32 = 0;
        for _ in 64 {
            let addr, ok = af_xdp_complete_pop(sock);
            guard ok else { break; }
            guard out_addrs.try_push(addr) else { break; }
            count += 1;
        }
        return count;
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else { return 0; }
    var tmp: u64[64] = [0; 64];
    let n = native_af_xdp_complete_pop_batch(sock.fd, tmp[0], 64);
    guard n > 0 else { return 0; }
    let safe_n = min(n as i64, 64);
    for i in safe_n {
        let _ = out_addrs.try_push(tmp[i]);
    }
    return safe_n as u32;
}

// Pops a completed TX frame offset from the AF_XDP Completion Ring.
fn af_xdp_complete_pop(sock: const AfXdpSocket&) -> u64, bool {
    guard sock.fd >= 0 && sock.is_bound && sock.rings_mapped else { return 0, false; }
    if xsk_is_loopback_fd(sock.fd) {
        let lb_idx = xsk_lb_find_idx(sock.fd);
        guard lb_idx >= 0 && lb_idx < XSK_LOOPBACK_MAX_SOCKETS else { return 0, false; }
        let s .= g_xsk_lb.slots[lb_idx].value;
        guard s.comp_head != s.comp_tail else { return 0, false; }
        let addr = s.comp_ring[(s.comp_head % XSK_LOOPBACK_RING_CAP) as i64];
        s.comp_head += 1;
        return addr, true;
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else { return 0, false; }
    var addr = XSK_NULL_ADDR;
    let got = native_af_xdp_complete_pop(sock.fd, addr);
    return addr, got != 0;
}

inline fn xsk_lb_close_slot(lb_idx: i64, gen: u32) {
    guard lb_idx >= 0 && lb_idx < g_xsk_lb.slots.len else { return; }
    let old_off = g_xsk_lb.slots[lb_idx].value.umem_off;
    let old_len = g_xsk_lb.slots[lb_idx].value.umem_len;
    let h = core::NestHandle { slot_idx: lb_idx, generation: gen };
    guard core::nest_release(g_xsk_lb.slots[..], g_xsk_lb.free, h) else { return; }
    if g_xsk_lb.free.live_count == 0 {
        g_xsk_lb.umem.clear();
        g_xsk_lb.free_runs.clear();
    } else {
        xsk_lb_free_umem(old_off, old_len);
    }
}

// Closes AF_XDP socket, unmaps rings, and unbinds from NIC queue.
fn af_xdp_close(sock: AfXdpSocket&) {
    guard sock.fd >= 0 else { return; }
    if xsk_is_loopback_fd(sock.fd) {
        let lb_idx = xsk_lb_find_idx(sock.fd);
        if lb_idx >= 0 {
            xsk_lb_close_slot(lb_idx, sock.gen);
        }
    } else if xsk_native_release(sock.fd, sock.gen) {
        native_af_xdp_close(sock.fd);
    }
    sock.fd = -1;
    sock.gen = 0;
    sock.is_bound = false;
    sock.rings_mapped = false;
    sock.umem.is_registered = false;
}

// Opens an in-memory UMEM loopback AF_XDP socket usable without CAP_NET_RAW on all platforms.
fn af_xdp_open_loopback(num_frames: u32 = 64, frame_size: u32 = 2048) -> AfXdpSocket, bool {
    guard num_frames > 0 && num_frames <= 4096 && frame_size > 0 && frame_size <= 4096 else {
        return new_af_xdp_socket(), false;
    }
    guard g_xsk_lb.free.live_count >= 0 && g_xsk_lb.free.live_count < XSK_LOOPBACK_MAX_SOCKETS else {
        return new_af_xdp_socket(), false;
    }
    let total_bytes = (num_frames as i64) * frame_size;
    let base_off = xsk_lb_alloc_umem(total_bytes);
    if g_xsk_lb.free.next_gen == 0 || g_xsk_lb.free.next_gen > (XSK_LOOPBACK_GEN_MASK as u64) {
        g_xsk_lb.free.next_gen = 1;
    }
    let init_slot = XskLoopbackSlot {
        umem_off:   base_off,
        umem_len:   total_bytes as u64,
        chunk_size: frame_size,
        ..
    };
    let h, ok_acq = core::nest_acquire(g_xsk_lb.slots[..], g_xsk_lb.free, init_slot);
    guard ok_acq && h.slot_idx >= 0 && h.slot_idx < XSK_LOOPBACK_MAX_SOCKETS &&
          h.generation != 0 && h.generation <= (XSK_LOOPBACK_GEN_MASK as u64) else {
        if ok_acq { let _ = core::nest_release(g_xsk_lb.slots[..], g_xsk_lb.free, h); }
        xsk_lb_free_umem(base_off, total_bytes as u64);
        return new_af_xdp_socket(), false;
    }
    let gen = h.generation as u32;
    let encoded_fd = XSK_LOOPBACK_FD_BASE | ((gen as i64) << XSK_LOOPBACK_GEN_SHIFT) | h.slot_idx;
    return AfXdpSocket {
        fd:       encoded_fd,
        ifindex:  0,
        queue_id: 0,
        umem: AfXdpUmem {
            addr:          0,
            len:           total_bytes as u64,
            chunk_size:    frame_size,
            headroom:      0,
            is_registered: true,
        },
        is_bound:       true,
        rings_mapped:   true,
        zero_copy_mode: true,
        gen:            gen,
    }, true;
}

// Copies `data` into the registered UMEM region at `addr` after bounds and chunk-size validation.
fn af_xdp_umem_write(sock: const AfXdpSocket&, addr: u64, data: const u8[:]) -> bool {
    guard sock.fd >= 0 && sock.umem.is_registered && data.len <= 2048 else {
        return false;
    }
    if xsk_is_loopback_fd(sock.fd) {
        let lb_idx = xsk_lb_find_idx(sock.fd);
        guard lb_idx >= 0 && lb_idx < XSK_LOOPBACK_MAX_SOCKETS else { return false; }
        let s .= g_xsk_lb.slots[lb_idx].value;
        guard xsk_validate_umem_span(s.umem_len, s.chunk_size, addr, data.len as u64) else {
            return false;
        }
        let start = goose_core::add_sat_u64(s.umem_off, addr) as i64;
        let end = start + data.len;
        guard start >= 0 && end >= start && end <= g_xsk_lb.umem.len else { return false; }
        if data.len > 0 {
            g_xsk_lb.umem[start..end].copy_from(data);
        }
        return true;
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else { return false; }
    return native_af_xdp_umem_write(sock.fd, addr, data) == 0;
}

// Reads `frame_len` bytes from the registered UMEM region at `addr` into `out_frame`.
fn af_xdp_umem_read(
    sock:      const AfXdpSocket&,
    addr:      u64,
    frame_len: u32,
    out_frame: u8[..2048]&,
) -> bool {
    out_frame.clear();
    guard sock.fd >= 0 && sock.umem.is_registered && frame_len <= 2048 else {
        return false;
    }
    if xsk_is_loopback_fd(sock.fd) {
        let lb_idx = xsk_lb_find_idx(sock.fd);
        guard lb_idx >= 0 && lb_idx < XSK_LOOPBACK_MAX_SOCKETS else { return false; }
        let s .= g_xsk_lb.slots[lb_idx].value;
        guard xsk_validate_umem_span(s.umem_len, s.chunk_size, addr, frame_len) else {
            return false;
        }
        let start = goose_core::add_sat_u64(s.umem_off, addr) as i64;
        let end = goose_core::add_sat_i64(start, frame_len);
        guard start >= 0 && start <= end && end <= g_xsk_lb.umem.len else { return false; }
        return out_frame.try_append(g_xsk_lb.umem[start..end]);
    }
    guard xsk_native_is_valid(sock.fd, sock.gen) else { return false; }
    out_frame.resize(frame_len as i64, 0);
    let n = native_af_xdp_umem_read(sock.fd, addr, frame_len, out_frame[..]);
    guard n >= 0 && n == (frame_len as i32) else {
        out_frame.clear();
        return false;
    }
    return true;
}

// Enqueues a synthetic RX descriptor into a loopback AF_XDP socket's RX ring.
fn af_xdp_inject_loopback_rx(sock: AfXdpSocket&, addr: u64, frame_len: u32) -> bool {
    guard sock.fd >= 0 && sock.is_bound && sock.rings_mapped && frame_len > 0 && frame_len <= 2048 else {
        return false;
    }
    let lb_idx = xsk_lb_find_idx(sock.fd);
    guard lb_idx >= 0 && lb_idx < XSK_LOOPBACK_MAX_SOCKETS else { return false; }
    let s .= g_xsk_lb.slots[lb_idx].value;
    guard xsk_validate_umem_span(s.umem_len, s.chunk_size, addr, frame_len) else {
        return false;
    }
    guard (s.rx_tail - s.rx_head) < XSK_LOOPBACK_RING_CAP else { return false; }
    let idx = (s.rx_tail % XSK_LOOPBACK_RING_CAP) as i64;
    s.rx_ring[idx] = XdpDesc { addr: addr, len: frame_len, options: 0 };
    s.rx_tail += 1;
    return true;
}

// AF_XDP Fill/Completion ring state with wrap-split burst enqueueing (`rte_ring_elem_pvt.h` pattern).
struct XskRingState {
    entries:   u64[64] = [0; 64],
    prod_head: u32     = 0,
    cons_head: u32     = 0,
    mask:      u32     = 63,
    capacity:  u32     = 64,
    _pad:      u64[4]  = [0; 4],
}

// Enqueues a burst of UMEM frame addresses into `ring` with 32-bit wrapping cursor delta.
fn xsk_fill_ring_enqueue_burst(ring: XskRingState&, addrs: const u64[:]) -> u32 {
    guard addrs.len > 0 else { return 0; }
    let eff_mask: u32 = ring.mask & 63;
    let cap:      i64 = (eff_mask as i64) + 1;
    var used: i64 = ring.prod_head - ring.cons_head;
    var prod = ring.prod_head;
    var staged: i64 = 0;
    for addr in addrs {
        guard used < cap else { break; }
        let slot_idx = ((prod & eff_mask) & 63) as i64;
        ring.entries[slot_idx] = addr;
        prod = prod + 1;
        used += 1;
        staged += 1;
    }
    ring.prod_head = prod;
    return staged as u32;
}
