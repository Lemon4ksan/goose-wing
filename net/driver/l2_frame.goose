// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-allocation Layer 2/3/4 Ethernet II + IPv4/IPv6 + UDP packet codec
// for AF_XDP UMEM and DPDK mbuf kernel-bypass datapaths.
// ============================================================================
// L2/L3/L4 Ethernet Packet Codec (net/driver/l2_frame.goose)
// ----------------------------------------------------------------------------
//   [Eth II / optional 802.1Q VLAN][IPv4 or IPv6][UDP or ICMP] | [ARP]
//     -> decode_l2_{udp,arp,icmp}_frame / encode_l2_{udp,udp_vlan,arp,icmp}_frame
//
// Usage:
//   let parsed, ok = net_internal::decode_l2_udp_frame(frame_bytes);
// ============================================================================
namespace wing_net_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;

namespace core = wing_core;

const ETH_HDR_LEN:            i64 = 14;
const VLAN_TAG_LEN:           i64 = 4;
const ETH_TYPE_IPV4:          u16 = 0x0800;
const ETH_TYPE_ARP:           u16 = 0x0806;
const ETH_TYPE_VLAN:          u16 = 0x8100;
const ETH_TYPE_IPV6:          u16 = 0x86DD;
const IP_PROTO_ICMP:          u8  = 1;
const IP_PROTO_UDP:           u8  = 17;
const IP_PROTO_ICMPV6:        u8  = 58;
const IPV4_MIN_HDR_LEN:       i64 = 20;
const IPV6_HDR_LEN:           i64 = 40;
const UDP_HDR_LEN:            i64 = 8;
const ICMP_HDR_LEN:           i64 = 8;
const ARP_HTYPE_ETHERNET:     u16 = 1;
const ARP_HLEN_ETHERNET:      u8  = 6;
const ARP_PLEN_IPV4:          u8  = 4;
const ARP_OP_REQUEST:         u16 = 1;
const ARP_OP_REPLY:           u16 = 2;
const ARP_PACKET_LEN:         i64 = 28;
const IPV4_DF_FLAG:           u16 = 0x4000;
const IPV4_FRAG_MASK:         u16 = 0x3FFF;
const IPV4_DEFAULT_TTL:       u8  = 64;
const IPV6_DEFAULT_HOP_LIMIT: u8  = 64;
const L2_MAX_FRAME_BYTES:     i64 = 2048;

struct L2UdpEndpoint {
    mac:     u8[6]  = [0; 6],
    ip:      u8[16] = [0; 16],
    is_ipv6: bool   = false,
    port:    u16    = 0,
}

struct L2ParsedUdpFrame {
    src:            L2UdpEndpoint = L2UdpEndpoint { .. },
    dst:            L2UdpEndpoint = L2UdpEndpoint { .. },
    payload_offset: i64           = 0,
    payload_len:    i64           = 0,
    has_vlan:       bool          = false,
    vlan_id:        u16           = 0,
    vlan_pcp:       u8            = 0,
    vlan_dei:       bool          = false,
}

struct L2ArpPacket {
    op:         u16   = 1,
    sender_mac: u8[6] = [0; 6],
    sender_ip:  u8[4] = [0; 4],
    target_mac: u8[6] = [0; 6],
    target_ip:  u8[4] = [0; 4],
}

struct L2IcmpPacket {
    is_ipv6:        bool          = false,
    icmp_type:      u8            = 0,
    icmp_code:      u8            = 0,
    identifier:     u16           = 0,
    sequence:       u16           = 0,
    src:            L2UdpEndpoint = L2UdpEndpoint { .. },
    dst:            L2UdpEndpoint = L2UdpEndpoint { .. },
    payload_offset: i64           = 0,
    payload_len:    i64           = 0,
    has_vlan:       bool          = false,
    vlan_id:        u16           = 0,
}

fn sum_be16_slice(acc_in: u64, data: const u8[:]) -> u64 {
    var acc = acc_in;
    let pairs = data.len >> 1;
    for pair in pairs {
        let idx = pair << 1;
        let next = idx | 1;
        guard idx >= 0 && next >= 0 && idx < data.len && next < data.len else { break; }
        let hi: u64 = (data[idx] as u64) << 8;
        let lo: u64 = data[next];
        acc += hi | lo;
    }
    let tail_idx = pairs << 1;
    if tail_idx >= 0 && tail_idx < data.len {
        acc += (data[tail_idx] as u64) << 8;
    }
    return acc;
}

inline fn fold_internet_checksum(acc: u64) -> u16 {
    let f1 = goose_core::add_sat_u64(acc & 0xFFFF, acc >> 16);
    let f2 = goose_core::add_sat_u64(f1 & 0xFFFF, f1 >> 16);
    return ((f2 ^ 0xFFFF) & 0xFFFF) as u16;
}

fn calc_udp_pseudo_acc(
    src:     const L2UdpEndpoint&,
    dst:     const L2UdpEndpoint&,
    udp_len: u16,
) -> u64 {
    if src.is_ipv6 {
        let s1 = sum_be16_slice(0, src.ip[..16]);
        let s2 = sum_be16_slice(s1, dst.ip[..16]);
        let s3 = goose_core::add_sat_u64(s2, udp_len);
        return goose_core::add_sat_u64(s3, IP_PROTO_UDP);
    }
    let s1 = sum_be16_slice(0, src.ip[..4]);
    let s2 = sum_be16_slice(s1, dst.ip[..4]);
    let s3 = goose_core::add_sat_u64(s2, IP_PROTO_UDP);
    return goose_core::add_sat_u64(s3, udp_len);
}

fn verify_udp_segment_checksum(
    src:             const L2UdpEndpoint&,
    dst:             const L2UdpEndpoint&,
    udp_seg:         const u8[:],
    udp_csum:        u16,
    require_nonzero: bool,
) -> bool {
    if udp_csum == 0 {
        return !require_nonzero;
    }
    let pseudo = calc_udp_pseudo_acc(src, dst, udp_seg.len as u16);
    let total = sum_be16_slice(pseudo, udp_seg);
    return fold_internet_checksum(total) == 0;
}

// Decodes and checksum-verifies the 8-byte UDP header and payload slice bounds.
//
// Example:
//   frame = [14B Eth | 20B IPv4 | 8B UDP | "PING"], l4_off = 34, ip_end = 46, is_ipv6 = false
//   returns: true, out_pkt.payload_offset = 42, out_pkt.payload_len = 4
fn decode_udp_transport_tail(
    frame:   const u8[:],
    l4_off:  i64,
    ip_end:  i64,
    is_ipv6: bool,
    out_pkt: L2ParsedUdpFrame&,
) -> bool {
    guard l4_off >= 0 && l4_off <= ip_end &&
          goose_core::add_sat_i64(l4_off, UDP_HDR_LEN) <= ip_end &&
          ip_end <= frame.len else {
        return false;
    }
    var cur = core::cursor_from(frame[l4_off..ip_end]);
    let sport, ok_sp = core::read_u16(cur);
    let dport, ok_dp = core::read_u16(cur);
    let udp_len, ok_ul = core::read_u16(cur);
    let udp_csum, ok_uc = core::read_u16(cur);
    guard ok_sp && ok_dp && ok_ul && ok_uc && udp_len >= UDP_HDR_LEN else {
        return false;
    }
    let udp_end = goose_core::add_sat_i64(l4_off, udp_len);
    guard l4_off >= 0 && l4_off <= udp_end && udp_end <= ip_end && udp_end <= frame.len else { return false; }
    out_pkt.src.is_ipv6 = is_ipv6;
    out_pkt.dst.is_ipv6 = is_ipv6;
    out_pkt.src.port = sport;
    out_pkt.dst.port = dport;
    guard verify_udp_segment_checksum(out_pkt.src, out_pkt.dst, frame[l4_off..udp_end], udp_csum, is_ipv6) else {
        return false;
    }
    out_pkt.payload_offset = goose_core::add_sat_i64(l4_off, UDP_HDR_LEN);
    out_pkt.payload_len = goose_core::sub_sat_i64(udp_len, UDP_HDR_LEN);
    return true;
}

// Decodes an IPv4 + UDP header/payload starting at `l3_off` after Ethernet II/VLAN headers.
//
// Example:
//   frame = [14B Eth | 20B IPv4 (proto=17, DF) | 8B UDP | "PING"], l3_off = 14
//   returns: ok = true, out_pkt.payload_offset = 42, out_pkt.payload_len = 4
fn decode_ipv4_udp_body_at(
    frame:   const u8[:],
    l3_off:  i64,
    out_pkt: L2ParsedUdpFrame&,
) -> bool {
    guard l3_off >= ETH_HDR_LEN && frame.len >= IPV4_MIN_HDR_LEN && l3_off <= frame.len - IPV4_MIN_HDR_LEN else {
        return false;
    }
    var cur = core::cursor_from(frame[l3_off..]);
    let ver_ihl, ok_vi = core::read_u8(cur);
    let _, ok_tos = core::read_u8(cur);
    let total_len, ok_tl = core::read_u16(cur);
    let _, ok_id = core::read_u16(cur);
    let flags_frag, ok_ff = core::read_u16(cur);
    let _, ok_ttl = core::read_u8(cur);
    let proto, ok_pr = core::read_u8(cur);
    let _, ok_hc = core::read_u16(cur);
    let src_ip, ok_si = core::read_bytes(cur, 4);
    let dst_ip, ok_di = core::read_bytes(cur, 4);
    guard ok_vi && ok_tos && ok_tl && ok_id && ok_ff && ok_ttl && ok_pr && ok_hc && ok_si && ok_di else {
        return false;
    }
    let ihl_words = (ver_ihl & 0x0F) as u64;
    let ihl_bytes = (goose_core::shl_sat_u64(ihl_words, 2) as i32) as i64;
    guard (ver_ihl >> 4) == 4 && ihl_bytes >= IPV4_MIN_HDR_LEN && proto == IP_PROTO_UDP else {
        return false;
    }
    guard (flags_frag & IPV4_FRAG_MASK) == 0 else { return false; }
    let ip_end = goose_core::add_sat_i64(l3_off, total_len);
    let l4_off = goose_core::add_sat_i64(l3_off, ihl_bytes);
    guard l3_off <= l4_off && l4_off <= ip_end && ip_end <= frame.len && l4_off <= frame.len else {
        return false;
    }
    guard fold_internet_checksum(sum_be16_slice(0, frame[l3_off..l4_off])) == 0 else {
        return false;
    }
    guard src_ip.len >= 4 && dst_ip.len >= 4 else { return false; }
    out_pkt.src.ip[..4].copy_from(src_ip[..4]);
    out_pkt.dst.ip[..4].copy_from(dst_ip[..4]);
    return decode_udp_transport_tail(frame, l4_off, ip_end, false, out_pkt);
}

// Decodes an IPv6 + UDP header/payload starting at `l3_off` after Ethernet II/VLAN headers.
//
// Example:
//   frame = [14B Eth | 40B IPv6 (nh=17) | 8B UDP | "H3"], l3_off = 14
//   returns: ok = true, out_pkt.payload_offset = 62, out_pkt.payload_len = 2
fn decode_ipv6_udp_body_at(
    frame:   const u8[:],
    l3_off:  i64,
    out_pkt: L2ParsedUdpFrame&,
) -> bool {
    guard l3_off >= ETH_HDR_LEN && frame.len >= IPV6_HDR_LEN && l3_off <= frame.len - IPV6_HDR_LEN else {
        return false;
    }
    var cur = core::cursor_from(frame[l3_off..]);
    let vtf, ok_vtf = core::read_u32(cur);
    let plen, ok_pl = core::read_u16(cur);
    let nh, ok_nh = core::read_u8(cur);
    let _, ok_hl = core::read_u8(cur);
    let src_ip, ok_si = core::read_bytes(cur, 16);
    let dst_ip, ok_di = core::read_bytes(cur, 16);
    guard ok_vtf && ok_pl && ok_nh && ok_hl && ok_si && ok_di else { return false; }
    guard (vtf >> 28) == 6 && nh == IP_PROTO_UDP && plen >= UDP_HDR_LEN else {
        return false;
    }
    let l4_off = goose_core::add_sat_i64(l3_off, IPV6_HDR_LEN);
    let ip_end = goose_core::add_sat_i64(l4_off, plen);
    guard ip_end <= frame.len else { return false; }
    guard src_ip.len >= 16 && dst_ip.len >= 16 else { return false; }
    out_pkt.src.ip[..16].copy_from(src_ip[..16]);
    out_pkt.dst.ip[..16].copy_from(dst_ip[..16]);
    return decode_udp_transport_tail(frame, l4_off, ip_end, true, out_pkt);
}

// Decodes an Ethernet II header plus an optional 802.1Q VLAN tag and outputs L3 offset.
//
// Example:
//   frame = [6B dmac | 6B smac | 0x8100 | TCI(vid=100) | 0x0800 | ...]
//   returns: true, has_vlan = true, vlan_id = 100, ethertype = 0x0800, l3_off = 18
fn decode_eth_header(
    frame:     const u8[:],
    dst_mac:   u8[6]&,
    src_mac:   u8[6]&,
    has_vlan:  bool&,
    vlan_id:   u16&,
    vlan_pcp:  u8&,
    vlan_dei:  bool&,
    ethertype: u16&,
    l3_off:    i64&,
) -> bool {
    guard frame.len >= ETH_HDR_LEN else { return false; }
    var cur = core::cursor_from(frame[..ETH_HDR_LEN]);
    let dmac, ok_dm = core::read_bytes(cur, 6);
    let smac, ok_sm = core::read_bytes(cur, 6);
    let et0, ok_et = core::read_u16(cur);
    guard ok_dm && ok_sm && ok_et && dmac.len >= 6 && smac.len >= 6 else { return false; }
    dst_mac[..6].copy_from(dmac[..6]);
    src_mac[..6].copy_from(smac[..6]);
    if et0 != ETH_TYPE_VLAN {
        has_vlan = false;
        vlan_id = 0;
        vlan_pcp = 0;
        vlan_dei = false;
        ethertype = et0;
        l3_off = ETH_HDR_LEN;
        return true;
    }
    guard frame.len >= ETH_HDR_LEN + VLAN_TAG_LEN else { return false; }
    var vcur = core::cursor_from(frame[ETH_HDR_LEN..ETH_HDR_LEN + VLAN_TAG_LEN]);
    let tci, ok_tci = core::read_u16(vcur);
    let et1, ok_et1 = core::read_u16(vcur);
    guard ok_tci && ok_et1 else { return false; }
    has_vlan = true;
    vlan_pcp = ((tci >> 13) & 0x07) as u8;
    vlan_dei = ((tci >> 12) & 0x01) != 0;
    vlan_id = tci & 0x0FFF;
    ethertype = et1;
    l3_off = ETH_HDR_LEN + VLAN_TAG_LEN;
    return true;
}

// Decodes an Ethernet II (with optional 802.1Q VLAN tag) + IPv4/IPv6 + UDP frame without allocation.
// Rejects non-UDP frames, IPv4 fragments, bad checksums, and truncated lengths.
//
// Example:
//   frame = [6B dst_mac | 6B src_mac | 0x0800 | 20B IPv4 | 8B UDP | "QUIC_PING"]
//   returns: parsed (payload_offset = 42, payload_len = 9), ok = true
fn decode_l2_udp_frame(frame: const u8[:]) -> L2ParsedUdpFrame, bool {
    var out_pkt = L2ParsedUdpFrame { .. };
    var etype:  u16 = 0;
    var l3_off: i64 = 0;
    guard decode_eth_header(
        frame,
        out_pkt.dst.mac,
        out_pkt.src.mac,
        out_pkt.has_vlan,
        out_pkt.vlan_id,
        out_pkt.vlan_pcp,
        out_pkt.vlan_dei,
        etype,
        l3_off,
    ) else {
        return L2ParsedUdpFrame { .. }, false;
    }
    if etype == ETH_TYPE_IPV4 {
        guard decode_ipv4_udp_body_at(frame, l3_off, out_pkt) else {
            return L2ParsedUdpFrame { .. }, false;
        }
        return out_pkt, true;
    }
    if etype == ETH_TYPE_IPV6 {
        guard decode_ipv6_udp_body_at(frame, l3_off, out_pkt) else {
            return L2ParsedUdpFrame { .. }, false;
        }
        return out_pkt, true;
    }
    return L2ParsedUdpFrame { .. }, false;
}

fn append_l3_ip_header_proto(
    src:         const L2UdpEndpoint&,
    dst:         const L2UdpEndpoint&,
    payload_len: u16,
    proto:       u8,
    ip_id:       u16,
    out_frame:   u8[..2048]&,
) -> bool {
    let mark = out_frame.len;
    var ok = false;
    defer if !ok { out_frame.resize(mark); };
    if src.is_ipv6 {
        out_frame.append_u32_be(0x60000000);
        out_frame.append_u16_be(payload_len);
        guard out_frame.try_push(proto) else { return false; }
        guard out_frame.try_push(IPV6_DEFAULT_HOP_LIMIT) else { return false; }
        guard out_frame.try_append(src.ip[..16]) else { return false; }
        guard out_frame.try_append(dst.ip[..16]) else { return false; }
        ok = true;
        return true;
    }
    let ipv4_total = goose_core::add_sat_i64(IPV4_MIN_HDR_LEN, payload_len) as u16;
    var ip4: u8[20] = [
        0x45,
        0x00,
        (ipv4_total >> 8) as u8,
        (ipv4_total & 0xFF) as u8,
        (ip_id >> 8) as u8,
        (ip_id & 0xFF) as u8,
        (IPV4_DF_FLAG >> 8) as u8,
        (IPV4_DF_FLAG & 0xFF) as u8,
        IPV4_DEFAULT_TTL,
        proto,
        0,
        0,
        src.ip[0], src.ip[1], src.ip[2], src.ip[3],
        dst.ip[0], dst.ip[1], dst.ip[2], dst.ip[3],
    ];
    let hdr_csum = fold_internet_checksum(sum_be16_slice(0, ip4[..]));
    ip4[10] = (hdr_csum >> 8) as u8;
    ip4[11] = (hdr_csum & 0xFF) as u8;
    guard out_frame.try_append(ip4[..]) else { return false; }
    ok = true;
    return true;
}

fn append_udp_header_and_payload(
    src:       const L2UdpEndpoint&,
    dst:       const L2UdpEndpoint&,
    payload:   const u8[:],
    out_frame: u8[..2048]&,
) -> bool {
    let mark = out_frame.len;
    var ok = false;
    defer if !ok { out_frame.resize(mark); };
    let udp_len_i64 = goose_core::add_sat_i64(UDP_HDR_LEN, payload.len);
    guard udp_len_i64 <= 65535 else { return false; }
    let udp_len = udp_len_i64 as u16;
    var udp_hdr_zero: u8[8] = [
        (src.port >> 8) as u8,
        (src.port & 0xFF) as u8,
        (dst.port >> 8) as u8,
        (dst.port & 0xFF) as u8,
        (udp_len >> 8) as u8,
        (udp_len & 0xFF) as u8,
        0,
        0,
    ];
    var acc = calc_udp_pseudo_acc(src, dst, udp_len);
    acc = sum_be16_slice(acc, udp_hdr_zero[..]);
    acc = sum_be16_slice(acc, payload);
    let raw_csum = fold_internet_checksum(acc);
    let wire_csum: u16 = if raw_csum == 0 { 0xFFFF } else { raw_csum };
    udp_hdr_zero[6] = (wire_csum >> 8) as u8;
    udp_hdr_zero[7] = (wire_csum & 0xFF) as u8;
    guard out_frame.try_append(udp_hdr_zero[..]) else { return false; }
    guard out_frame.try_append(payload) else { return false; }
    ok = true;
    return true;
}

// Encodes an Ethernet II + IPv4/IPv6 + UDP frame into `out_frame` with checksums.
// Clears `out_frame` on failure so partial frames are never exposed.
//
// Example:
//   src = 10.0.0.1:54321, dst = 10.0.0.2:443, payload = "QUIC_PING"
//   returns: true, out_frame.len = 51 (14B Eth + 20B IPv4 + 8B UDP + 9B payload)
fn encode_l2_udp_frame(
    src:       const L2UdpEndpoint&,
    dst:       const L2UdpEndpoint&,
    payload:   const u8[:],
    ip_id:     u16,
    out_frame: u8[..2048]&,
) -> bool {
    out_frame.clear();
    guard src.is_ipv6 == dst.is_ipv6 else { return false; }
    let l3_len = if src.is_ipv6 { IPV6_HDR_LEN } else { IPV4_MIN_HDR_LEN };
    let udp_total = goose_core::add_sat_i64(UDP_HDR_LEN, payload.len);
    let total_frame = goose_core::add_sat_i64(ETH_HDR_LEN, goose_core::add_sat_i64(l3_len, udp_total));
    guard total_frame <= L2_MAX_FRAME_BYTES else { return false; }

    var committed = false;
    defer if !committed { out_frame.clear(); };

    guard out_frame.try_append(dst.mac[..]) else { return false; }
    guard out_frame.try_append(src.mac[..]) else { return false; }
    let ethertype: u16 = if src.is_ipv6 { ETH_TYPE_IPV6 } else { ETH_TYPE_IPV4 };
    out_frame.append_u16_be(ethertype);

    let udp_len = udp_total as u16;
    guard append_l3_ip_header_proto(src, dst, udp_len, IP_PROTO_UDP, ip_id, out_frame) else { return false; }
    guard append_udp_header_and_payload(src, dst, payload, out_frame) else { return false; }
    committed = true;
    return true;
}

// Encodes an Ethernet II + 802.1Q VLAN + IPv4/IPv6 + UDP frame into `out_frame`.
// Clears `out_frame` on failure so partial frames are never exposed.
//
// Example:
//   vlan_id = 100, src = 10.0.0.1:54321, dst = 10.0.0.2:443, payload = "H3"
//   returns: true, out_frame.len = 48 (14B Eth + 4B 802.1Q + 20B IPv4 + 8B UDP + 2B payload)
fn encode_l2_udp_vlan_frame(
    src:       const L2UdpEndpoint&,
    dst:       const L2UdpEndpoint&,
    vlan_id:   u16,
    vlan_pcp:  u8,
    payload:   const u8[:],
    ip_id:     u16,
    out_frame: u8[..2048]&,
) -> bool {
    out_frame.clear();
    guard src.is_ipv6 == dst.is_ipv6 && vlan_id <= 4095 && vlan_pcp <= 7 else { return false; }
    let l3_len = if src.is_ipv6 { IPV6_HDR_LEN } else { IPV4_MIN_HDR_LEN };
    let udp_total = goose_core::add_sat_i64(UDP_HDR_LEN, payload.len);
    let total_frame = goose_core::add_sat_i64(ETH_HDR_LEN + VLAN_TAG_LEN, goose_core::add_sat_i64(l3_len, udp_total));
    guard total_frame <= L2_MAX_FRAME_BYTES else { return false; }

    var committed = false;
    defer if !committed { out_frame.clear(); };

    guard out_frame.try_append(dst.mac[..]) else { return false; }
    guard out_frame.try_append(src.mac[..]) else { return false; }
    out_frame.append_u16_be(ETH_TYPE_VLAN);
    let tci: u16 = (((vlan_pcp as u16) & 0x07) << 13) | (vlan_id & 0x0FFF);
    out_frame.append_u16_be(tci);
    let inner_et: u16 = if src.is_ipv6 { ETH_TYPE_IPV6 } else { ETH_TYPE_IPV4 };
    out_frame.append_u16_be(inner_et);

    let udp_len = udp_total as u16;
    guard append_l3_ip_header_proto(src, dst, udp_len, IP_PROTO_UDP, ip_id, out_frame) else { return false; }
    guard append_udp_header_and_payload(src, dst, payload, out_frame) else { return false; }
    committed = true;
    return true;
}

// Encodes an Ethernet II + ARP (RFC 826) request or reply frame into `out_frame`.
//
// Example:
//   arp = L2ArpPacket { op: 1, sender_ip: [10,0,0,1], target_ip: [10,0,0,2], .. }
//   returns: true, out_frame.len = 42 (14B Eth + 28B ARP)
fn encode_l2_arp_frame(
    dst_mac:   const u8[:],
    src_mac:   const u8[:],
    arp:       const L2ArpPacket&,
    out_frame: u8[..2048]&,
) -> bool {
    out_frame.clear();
    guard dst_mac.len == 6 && src_mac.len == 6 else { return false; }
    guard arp.op == ARP_OP_REQUEST || arp.op == ARP_OP_REPLY else { return false; }
    var committed = false;
    defer if !committed { out_frame.clear(); };
    guard out_frame.try_append(dst_mac) else { return false; }
    guard out_frame.try_append(src_mac) else { return false; }
    out_frame.append_u16_be(ETH_TYPE_ARP);
    out_frame.append_u16_be(ARP_HTYPE_ETHERNET);
    out_frame.append_u16_be(ETH_TYPE_IPV4);
    guard out_frame.try_push(ARP_HLEN_ETHERNET) else { return false; }
    guard out_frame.try_push(ARP_PLEN_IPV4) else { return false; }
    out_frame.append_u16_be(arp.op);
    guard out_frame.try_append(arp.sender_mac[..6]) else { return false; }
    guard out_frame.try_append(arp.sender_ip[..4]) else { return false; }
    guard out_frame.try_append(arp.target_mac[..6]) else { return false; }
    guard out_frame.try_append(arp.target_ip[..4]) else { return false; }
    committed = true;
    return true;
}

// Decodes an Ethernet II (with optional 802.1Q VLAN tag) + ARP (RFC 826) frame.
//
// Example:
//   frame = [14B Eth (0x0806) | 28B ARP IPv4]
//   returns: L2ArpPacket { op: 1, .. }, ok = true
fn decode_l2_arp_frame(frame: const u8[:]) -> L2ArpPacket, bool {
    var dmac: u8[6] = [0; 6];
    var smac: u8[6] = [0; 6];
    var has_vlan = false;
    var vid:  u16 = 0;
    var vpcp: u8  = 0;
    var vdei = false;
    var etype:  u16 = 0;
    var l3_off: i64 = 0;
    guard decode_eth_header(frame, dmac, smac, has_vlan, vid, vpcp, vdei, etype, l3_off) else {
        return L2ArpPacket { .. }, false;
    }
    guard etype == ETH_TYPE_ARP && l3_off >= 0 && frame.len >= ARP_PACKET_LEN &&
          l3_off <= frame.len - ARP_PACKET_LEN else {
        return L2ArpPacket { .. }, false;
    }
    var cur = core::cursor_from(frame[l3_off..l3_off + ARP_PACKET_LEN]);
    let htype, ok_ht = core::read_u16(cur);
    let ptype, ok_pt = core::read_u16(cur);
    let hlen, ok_hl = core::read_u8(cur);
    let plen, ok_pl = core::read_u8(cur);
    let op, ok_op = core::read_u16(cur);
    let sha, ok_sha = core::read_bytes(cur, 6);
    let spa, ok_spa = core::read_bytes(cur, 4);
    let tha, ok_tha = core::read_bytes(cur, 6);
    let tpa, ok_tpa = core::read_bytes(cur, 4);
    guard ok_ht && ok_pt && ok_hl && ok_pl && ok_op &&
          ok_sha && ok_spa && ok_tha && ok_tpa &&
          sha.len >= 6 && spa.len >= 4 && tha.len >= 6 && tpa.len >= 4 else {
        return L2ArpPacket { .. }, false;
    }
    guard htype == ARP_HTYPE_ETHERNET && ptype == ETH_TYPE_IPV4 &&
          hlen == ARP_HLEN_ETHERNET && plen == ARP_PLEN_IPV4 else {
        return L2ArpPacket { .. }, false;
    }
    guard op == ARP_OP_REQUEST || op == ARP_OP_REPLY else { return L2ArpPacket { .. }, false; }
    var pkt = L2ArpPacket { op: op, .. };
    pkt.sender_mac[..6].copy_from(sha[..6]);
    pkt.sender_ip[..4].copy_from(spa[..4]);
    pkt.target_mac[..6].copy_from(tha[..6]);
    pkt.target_ip[..4].copy_from(tpa[..4]);
    return pkt, true;
}

// Encodes an Ethernet II + IPv4/IPv6 + ICMPv4/ICMPv6 packet into `out_frame` with checksums.
//
// Example:
//   src = 10.0.0.1, dst = 10.0.0.2, pkt = { icmp_type: 8, .. }, payload = "abcd"
//   returns: true, out_frame.len = 46 (14B Eth + 20B IPv4 + 8B ICMP + 4B payload)
inline fn compute_l2_icmp_checksum(
    src:        const L2UdpEndpoint&,
    dst:        const L2UdpEndpoint&,
    hdr:        const u8[8]&,
    payload:    const u8[:],
    icmp_total: i64,
) -> u16 {
    var acc = 0 as u64;
    if src.is_ipv6 {
        let s1 = sum_be16_slice(0, src.ip[..16]);
        let s2 = sum_be16_slice(s1, dst.ip[..16]);
        let s3 = goose_core::add_sat_u64(s2, icmp_total as u64);
        acc = goose_core::add_sat_u64(s3, IP_PROTO_ICMPV6);
    }
    acc = sum_be16_slice(acc, hdr[..]);
    acc = sum_be16_slice(acc, payload);
    return fold_internet_checksum(acc);
}

fn encode_l2_icmp_frame(
    src:       const L2UdpEndpoint&,
    dst:       const L2UdpEndpoint&,
    pkt:       const L2IcmpPacket&,
    payload:   const u8[:],
    ip_id:     u16,
    out_frame: u8[..2048]&,
) -> bool {
    out_frame.clear();
    guard src.is_ipv6 == dst.is_ipv6 else { return false; }
    let l3_len = if src.is_ipv6 { IPV6_HDR_LEN } else { IPV4_MIN_HDR_LEN };
    let icmp_total = goose_core::add_sat_i64(ICMP_HDR_LEN, payload.len);
    let total_frame = goose_core::add_sat_i64(ETH_HDR_LEN, goose_core::add_sat_i64(l3_len, icmp_total));
    guard total_frame <= L2_MAX_FRAME_BYTES && icmp_total <= 65535 else { return false; }
    var committed = false;
    defer if !committed { out_frame.clear(); };
    guard out_frame.try_append(dst.mac[..]) && out_frame.try_append(src.mac[..]) else { return false; }
    let etype: u16 = if src.is_ipv6 { ETH_TYPE_IPV6 } else { ETH_TYPE_IPV4 };
    let proto: u8  = if src.is_ipv6 { IP_PROTO_ICMPV6 } else { IP_PROTO_ICMP };
    out_frame.append_u16_be(etype);
    guard append_l3_ip_header_proto(src, dst, icmp_total as u16, proto, ip_id, out_frame) else { return false; }
    var hdr: u8[8] = [
        pkt.icmp_type,
        pkt.icmp_code,
        0,
        0,
        (pkt.identifier >> 8) as u8,
        (pkt.identifier & 0xFF) as u8,
        (pkt.sequence >> 8) as u8,
        (pkt.sequence & 0xFF) as u8,
    ];
    let csum = compute_l2_icmp_checksum(src, dst, hdr, payload, icmp_total);
    hdr[2] = (csum >> 8) as u8;
    hdr[3] = (csum & 0xFF) as u8;
    guard out_frame.try_append(hdr[..]) && out_frame.try_append(payload) else { return false; }
    committed = true;
    return true;
}

// Validates ICMPv4/ICMPv6 checksum and copies the payload beyond the 4-byte ICMP header.
//
// Example:
//   frame = eth+ip+icmp, l4_off = 34, ip_end = 42, is_ipv6 = false
//   returns: true (populates pkt.icmp_type, pkt.code, pkt.id, pkt.seq, pkt.payload)
inline fn decode_icmp_tail(
    frame:   const u8[:],
    l4_off:  i64,
    ip_end:  i64,
    is_ipv6: bool,
    pkt:     L2IcmpPacket&,
) -> bool {
    guard l4_off >= ETH_HDR_LEN && ip_end <= frame.len && ip_end >= ICMP_HDR_LEN &&
          l4_off <= ip_end - ICMP_HDR_LEN && l4_off <= frame.len - ICMP_HDR_LEN else {
        return false;
    }
    var acc = 0 as u64;
    if is_ipv6 {
        let s1 = sum_be16_slice(0, pkt.src.ip[..16]);
        let s2 = sum_be16_slice(s1, pkt.dst.ip[..16]);
        let s3 = goose_core::add_sat_u64(s2, (ip_end - l4_off) as u64);
        acc = goose_core::add_sat_u64(s3, IP_PROTO_ICMPV6);
    }
    guard fold_internet_checksum(sum_be16_slice(acc, frame[l4_off..ip_end])) == 0 else { return false; }
    pkt.icmp_type = frame[l4_off];
    pkt.icmp_code = frame[l4_off + 1];
    pkt.identifier = ((frame[l4_off + 4] as u16) << 8) | frame[l4_off + 5];
    pkt.sequence = ((frame[l4_off + 6] as u16) << 8) | frame[l4_off + 7];
    pkt.payload_offset = goose_core::add_sat_i64(l4_off, ICMP_HDR_LEN);
    pkt.payload_len = goose_core::sub_sat_i64(ip_end, pkt.payload_offset);
    return true;
}

// Decodes and verifies an Ethernet II (optional 802.1Q VLAN) + IPv4/IPv6 + ICMP packet.
//
// Example:
//   frame = [14B Eth | 20B IPv4 (proto=1) | 8B ICMP Echo | "abcd"]
//   returns: L2IcmpPacket { icmp_type: 8, payload_offset: 42, payload_len: 4, .. }, ok = true
fn decode_l2_icmp_frame(frame: const u8[:]) -> L2IcmpPacket, bool {
    var pkt = L2IcmpPacket { .. };
    var vpcp: u8 = 0;
    var vdei = false;
    var etype:  u16 = 0;
    var l3_off: i64 = 0;
    guard decode_eth_header(
        frame, pkt.dst.mac, pkt.src.mac, pkt.has_vlan, pkt.vlan_id, vpcp, vdei, etype, l3_off,
    ) else {
        return L2IcmpPacket { .. }, false;
    }
    if etype == ETH_TYPE_IPV4 {
        guard l3_off >= 0 && frame.len >= IPV4_MIN_HDR_LEN && l3_off <= frame.len - IPV4_MIN_HDR_LEN else {
            return L2IcmpPacket { .. }, false;
        }
        let ihl = ((frame[l3_off] & 0x0F) as i64) * 4;
        let tot = ((frame[l3_off + 2] as i64) << 8) | frame[l3_off + 3];
        let flags_frag = ((frame[l3_off + 6] as u16) << 8) | frame[l3_off + 7];
        let l4_off = goose_core::add_sat_i64(l3_off, ihl);
        let ip_end = goose_core::add_sat_i64(l3_off, tot);
        // Defense(ipv4-fragment-bypass): Reject MF=1 or nonzero fragment offset,
        // matching decode_ipv4_udp_body_at, so partial ICMP fragments are not parsed.
        guard (frame[l3_off] >> 4) == 4 && ihl >= IPV4_MIN_HDR_LEN &&
              (flags_frag & IPV4_FRAG_MASK) == 0 && frame[l3_off + 9] == IP_PROTO_ICMP else {
            return L2IcmpPacket { .. }, false;
        }
        guard l3_off <= l4_off && l4_off <= ip_end && ip_end <= frame.len &&
              fold_internet_checksum(sum_be16_slice(0, frame[l3_off..l4_off])) == 0 else {
            return L2IcmpPacket { .. }, false;
        }
        pkt.src.ip[..4].copy_from(frame[l3_off + 12..l3_off + 16]);
        pkt.dst.ip[..4].copy_from(frame[l3_off + 16..l3_off + 20]);
        guard decode_icmp_tail(frame, l4_off, ip_end, false, pkt) else { return L2IcmpPacket { .. }, false; }
        return pkt, true;
    }
    if etype == ETH_TYPE_IPV6 {
        guard l3_off >= 0 && frame.len >= IPV6_HDR_LEN && l3_off <= frame.len - IPV6_HDR_LEN else {
            return L2IcmpPacket { .. }, false;
        }
        let plen = ((frame[l3_off + 4] as i64) << 8) | frame[l3_off + 5];
        guard (frame[l3_off] >> 4) == 6 && frame[l3_off + 6] == IP_PROTO_ICMPV6 else {
            return L2IcmpPacket { .. }, false;
        }
        pkt.is_ipv6 = true;
        pkt.src.is_ipv6 = true;
        pkt.dst.is_ipv6 = true;
        let l4_off = goose_core::add_sat_i64(l3_off, IPV6_HDR_LEN);
        let ip_end = goose_core::add_sat_i64(l4_off, plen);
        pkt.src.ip[..16].copy_from(frame[l3_off + 8..l3_off + 24]);
        pkt.dst.ip[..16].copy_from(frame[l3_off + 24..l3_off + 40]);
        guard decode_icmp_tail(frame, l4_off, ip_end, true, pkt) else { return L2IcmpPacket { .. }, false; }
        return pkt, true;
    }
    return L2IcmpPacket { .. }, false;
}
