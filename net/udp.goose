// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Batched UDP Datagram & GSO Engine (RFC 9000 Section 14, sendmmsg / recvmmsg).
// Zero-allocation batching up to 32 packets per syscall transition.
// ============================================================================
// Batched UDP & GSO Engine (net/udp.goose, RFC 9000 Section 14)
// ----------------------------------------------------------------------------
//   UdpDatagram[..32] + 47104 B arena -> batch_send_messages / batch_recv_messages
//     -> sendmmsg / recvmmsg with pure-Goose fallback + ECN/GSO/GRO options
//
// Usage:
//   let dgram, ok = net::build_udp_datagram("ping", 0x7F000001, 9000);
//   let _, _ = net::enqueue_udp_datagram(queue, fd as i32, dgram);
// ============================================================================
namespace wing_net;

import std;
import core;
import .internal;
import .driver.types;

namespace net_internal = wing_net_internal;

// Maximum IPv4/IPv6 UDP payload size for QUIC Ethernet frames without IP fragmentation (RFC 9000 Section 14).
const UDP_MAX_PAYLOAD_LEN: i64 = 1472;

// Maximum number of UDP datagrams batched in a single sendmmsg / recvmmsg transition.
const UDP_BATCH_CAPACITY: i32 = 32;

// Flat contiguous arena size for 32 x 1472-byte UDP payloads (47,104 bytes).
const UDP_BATCH_ARENA_BYTES: i64 = 47104;

// Single bounded UDP datagram descriptor with Generic Segmentation Offload (UDP_SEGMENT / GSO) metadata.
struct UdpDatagram {
    payload:   u8[..1472] = [],
    peer_ip4:  u32        = 0,
    peer_port: u16        = 0,
    gso_size:  u16        = 0,
}

// Builds a bounded UDP datagram descriptor, rejecting oversize payloads (Invariant 13).
fn build_udp_datagram(
    data:      const u8[:],
    peer_ip4:  u32,
    peer_port: u16,
    gso_size:  u16 = 0,
) -> UdpDatagram, bool {
    guard data.len <= UDP_MAX_PAYLOAD_LEN else {
        return UdpDatagram { .. }, false;
    }
    var dgram = UdpDatagram {
        peer_ip4:  peer_ip4,
        peer_port: peer_port,
        gso_size:  gso_size,
        ..
    };
    guard dgram.payload.try_append(data) else {
        return UdpDatagram { .. }, false;
    }
    return dgram, true;
}

// Stack-allocated UDP batch queue holding up to 32 datagrams for a single syscall transition.
struct UdpBatchQueue {
    msgs:            UdpDatagram[..32] = [],
    count:           i32               = 0,
    flushed_batches: u64               = 0,
    total_sent:      u64               = 0,
    total_recvd:     u64               = 0,
}

inline fn udp_fallback_send_batch(queue: const UdpBatchQueue&, fd: i64) -> i32 {
    guard fd >= 0 else { return -1; }
    if fd == 0 { return queue.msgs.len as i32; }
    var sent: i32 = 0;
    for i in queue.msgs.len {
        guard i >= 0 && i < queue.msgs.len else { break; }
        let msg .= queue.msgs[i];
        let r = net_internal::native_udp_sendto_ip4(
            fd, msg.payload[..], msg.peer_ip4, msg.peer_port,
        );
        if r < 0 {
            return if sent == 0 { -1 } else { sent };
        }
        sent += 1;
    }
    return sent;
}

fn udp_fallback_recv_batch(queue: UdpBatchQueue&, fd: i64) -> i32, bool {
    guard fd >= 0 else { return 0, false; }
    if fd == 0 { return 0, true; }
    var recvd:   i32      = 0;
    var scratch: u8[1472] = [0; 1472];
    for i in UDP_BATCH_CAPACITY {
        let tmo: u32 = if i == 0 { 10 } else { 1 };
        var ip4:  u32 = 0;
        var port: u16 = 0;
        let r = net_internal::native_udp_recvfrom(fd, scratch[..], tmo, ip4, port);
        if r == -2 { break; }
        if r < 0 {
            return if recvd == 0 { -1 } else { recvd }, recvd > 0;
        }
        let r_len: i64 = r;
        guard r_len >= 0 && r_len <= scratch.len else {
            queue.msgs.clear();
            return 0, false;
        }
        let dgram, ok_d = build_udp_datagram(scratch[..r_len], ip4, port);
        guard ok_d && queue.msgs.try_push(dgram) else {
            queue.msgs.clear();
            return 0, false;
        }
        recvd += 1;
    }
    return recvd, true;
}

var g_udp_batch_arena:   u8[47104]         = [0; 47104];
var g_udp_batch_lengths: i32[32]           = [0; 32];
var g_udp_batch_ips:     u32[32]           = [0; 32];
var g_udp_batch_ports:   u16[32]           = [0; 32];
var g_udp_batch_staged:  UdpDatagram[..32] = [];

// Flushes all queued datagrams in `queue` via a single batched sendmmsg syscall transition.
// Resets queue count to 0 on successful flush.
fn batch_send_messages(queue: UdpBatchQueue&, fd: i64) -> i32, bool {
    let actual_count = queue.msgs.len as i32;
    guard fd >= 0 && actual_count >= 0 && actual_count <= UDP_BATCH_CAPACITY else {
        return 0, false;
    }
    if actual_count == 0 {
        queue.count = 0;
        return 0, true;
    }

    for i in queue.msgs.len {
        net_internal::copy_datagram_to_arena(
            queue.msgs[i], i, g_udp_batch_arena, g_udp_batch_lengths, g_udp_batch_ips, g_udp_batch_ports,
        );
    }

    var sent = net_internal::native_udp_sendmmsg(
        fd,
        g_udp_batch_arena[..],
        g_udp_batch_lengths[..],
        g_udp_batch_ips[..],
        g_udp_batch_ports[..],
        actual_count,
    );
    if sent == net_internal::ERR_ENOSYS {
        sent = udp_fallback_send_batch(queue, fd);
    }
    guard sent >= 0 else {
        return 0, false;
    }
    net_internal::record_batch_sent_stats(queue, sent);
    return sent, true;
}

// Receives up to 32 datagrams in a single batched recvmmsg transition into `queue`.
fn batch_recv_messages(queue: UdpBatchQueue&, fd: i64) -> i32, bool {
    guard fd >= 0 else {
        return 0, false;
    }
    queue.msgs.clear();
    queue.count = 0;

    let recvd = net_internal::native_udp_recvmmsg(
        fd,
        g_udp_batch_arena[..],
        g_udp_batch_lengths[..],
        g_udp_batch_ips[..],
        g_udp_batch_ports[..],
        UDP_BATCH_CAPACITY,
        10,
    );
    if recvd == net_internal::ERR_ENOSYS {
        let fb_recvd, fb_ok = udp_fallback_recv_batch(queue, fd);
        guard fb_ok else { return 0, false; }
        net_internal::record_batch_recv_stats(queue, fb_recvd);
        return fb_recvd, true;
    }
    guard recvd >= 0 && recvd <= UDP_BATCH_CAPACITY else {
        return 0, false;
    }

    g_udp_batch_staged.clear();
    let count_i64: i64 = recvd;
    guard count_i64 >= 0 && count_i64 <= 32 else {
        return 0, false;
    }
    for i in count_i64 {
        let dgram, ok = net_internal::unpack_arena_to_datagram(
            i, g_udp_batch_arena[..], g_udp_batch_lengths[i], g_udp_batch_ips[i], g_udp_batch_ports[i],
        );
        guard ok && g_udp_batch_staged.try_push(dgram) else {
            return 0, false;
        }
    }
    for i in g_udp_batch_staged.len {
        guard i >= 0 && i < g_udp_batch_staged.len else { break; }
        guard queue.msgs.try_push(copy(g_udp_batch_staged[i])) else {
            queue.msgs.clear();
            return 0, false;
        }
    }
    net_internal::record_batch_recv_stats(queue, recvd);
    return recvd, true;
}

// Enqueues a datagram into `queue`, automatically flushing when capacity (32) is reached
// before buffering packet 33 (enforcing Invariant 13: zero silent buffer drops).
fn enqueue_udp_datagram(queue: UdpBatchQueue&, fd: i64, dgram: const UdpDatagram&) -> i32, bool {
    guard fd >= 0 && dgram.payload.len <= UDP_MAX_PAYLOAD_LEN else {
        return 0, false;
    }
    var flushed: i32 = 0;
    if queue.msgs.len >= 32 {
        let sent, ok = queue.batch_send_messages(fd);
        guard ok else {
            return 0, false;
        }
        flushed = sent;
    }
    guard queue.msgs.try_push(copy(dgram)) else {
        return flushed, false;
    }
    queue.count = queue.msgs.len as i32;
    return flushed, true;
}

// Enables ECN IP_RECVTOS / IPV6_RECVTCLASS ancillary metadata reception on UDP socket.
fn udp_set_ecn(fd: i64, enable: bool = true) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_udp_set_ecn(fd, if enable { 1 } else { 0 }) == 0;
}

// Enables IP_PKTINFO / IPV6_RECVPKTINFO local destination address metadata on UDP socket.
fn udp_set_pktinfo(fd: i64, enable: bool = true) -> bool {
    guard fd > 0 else { return false; }
    return net_internal::native_udp_set_pktinfo(fd, if enable { 1 } else { 0 }) == 0;
}

// Configures UDP Generic Segmentation Offload segment size (Linux UDP_SEGMENT).
fn udp_set_gso(fd: i64, segment_size: u16) -> i32 {
    guard fd > 0 else { return -22; }
    return net_internal::native_udp_set_gso(fd, segment_size);
}

// Enables UDP Generic Receive Offload (Linux UDP_GRO).
// Rejects `enable == true` because `udp_recvfrom_meta` does not expose `UDP_GRO` segment sizes.
fn udp_set_gro(fd: i64, enable: bool = true) -> i32 {
    guard fd > 0 else { return -22; }
    guard !enable else { return -95; }
    return net_internal::native_udp_set_gro(fd, 0);
}

// Receives a UDP datagram together with peer address, ECN codepoint, and PKTINFO local IP.
//
// Example:
//   n = udp_recvfrom_meta(fd, buf, pip, pip_len, pport, ecn, lip, lip_len)
//   returns: n > 0 bytes read, pip_len > 0, ecn in 0..3
fn udp_recvfrom_meta(
    fd:               i64,
    out_buf:          u8[:],
    out_peer_ip:      u8[:],
    out_peer_ip_len:  i32&,
    out_peer_port:    u16&,
    out_ecn:          i32&,
    out_local_ip:     u8[:],
    out_local_ip_len: i32&,
) -> i32 {
    out_peer_ip_len = 0;
    out_peer_port = 0;
    out_ecn = 0;
    out_local_ip_len = 0;
    guard fd > 0 && out_buf.len > 0 else { return -1; }
    return net_internal::native_udp_recvfrom_meta(
        fd, out_buf, out_peer_ip, out_peer_ip_len, out_peer_port, out_ecn, out_local_ip, out_local_ip_len,
    );
}
