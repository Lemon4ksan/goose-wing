// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// QUIC Address Discovery (draft-ietf-quic-address-discovery-00) and
// n0 NAT traversal (ADD_ADDRESS, REACH_OUT, REMOVE_ADDRESS) wire codecs.
// ============================================================================
// Address Discovery & NAT Codecs (quic/nat_discovery.goose)
// ----------------------------------------------------------------------------
//   encode_observed_address_frame (0x9f81a6 / 0x9f81a7, IPv4/IPv6 + port)
//   encode_add_address_frame (0x3d7f90 / 0x3d7f91)
//   encode_reach_out_frame (0x3d7f92 / 0x3d7f93)
//   encode_remove_address_frame (0x3d7f94, sequence id)
//
// Usage:
//   let ok = quic::encode_remove_address_frame(seq, out);
// ============================================================================
namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.h3_quic;
import .frames;

namespace core = wing_core;
namespace rfc = wing_rfc;

// QuicAddressDiscoveryMode names roles for the `address_discovery` (0x9f81a176) transport
// parameter (draft-ietf-quic-address-discovery-00).
// Note: this enum is not currently referenced anywhere in the repo. Wire encoding and decoding
// (transport_params_internal.goose, endpoint.goose) use raw u64 values 0..=2 where
// 0 = provide only, 1 = receive only, 2 = both; Disabled has no wire value and 3 is rejected.
enum QuicAddressDiscoveryMode {
    // Local role disables address discovery; not representable in the wire transport parameter.
    Disabled,
    // Endpoint only sends OBSERVED_ADDRESS frames (wire value 0 in endpoint.goose).
    ProvideOnly,
    // Endpoint only receives OBSERVED_ADDRESS frames (wire value 1 in endpoint.goose).
    ReceiveOnly,
    // Endpoint both sends and receives OBSERVED_ADDRESS frames (wire value 2 in endpoint.goose).
    Both,
}

fn encode_nat_addr_port_frame<B>(
    type_v4:  u64,
    type_v6:  u64,
    seq_val:  u64,
    ip_bytes: const u8[:],
    port:     u16,
    out:      B&,
) -> bool {
    guard (ip_bytes.len == 4 || ip_bytes.len == 16) && port != 0 else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    let ftype = if ip_bytes.len == 16 { type_v6 } else { type_v4 };
    var p2: u8[2] = [0; 2];
    goose_core::write_be_u16_at(p2[..], 0, port);
    guard rfc::encode_varint(ftype, out)
        && rfc::encode_varint(seq_val, out)
        && out.try_append(ip_bytes)
        && out.try_append(p2[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes QAD `OBSERVED_ADDRESS` (0x9f81a6 / 0x9f81a7) frame for IPv4 or IPv6 bytes + port.
// Shares wire layout (type, seq, ip, port) with encode_add_address_frame and encode_reach_out_frame.
// Fails without modifying `out` if ip_bytes.len is not 4 or 16, port is 0, or `out` lacks space.
fn encode_observed_address_frame<B>(
    seq:      u64,
    ip_bytes: const u8[:],
    port:     u16,
    out:      B&,
) -> bool {
    return encode_nat_addr_port_frame(
        rfc::QUIC_FRAME_OBSERVED_ADDRESS_V4,
        rfc::QUIC_FRAME_OBSERVED_ADDRESS_V6,
        seq,
        ip_bytes,
        port,
        out,
    );
}

// Encodes n0 `ADD_ADDRESS` (0x3d7f90 / 0x3d7f91) frame for IPv4 or IPv6 bytes + port.
// Same wire layout as encode_observed_address_frame; selects n0 ADD_ADDRESS frame type IDs.
fn encode_add_address_frame<B>(
    seq:      u64,
    ip_bytes: const u8[:],
    port:     u16,
    out:      B&,
) -> bool {
    return encode_nat_addr_port_frame(
        rfc::QUIC_FRAME_ADD_ADDRESS_V4,
        rfc::QUIC_FRAME_ADD_ADDRESS_V6,
        seq,
        ip_bytes,
        port,
        out,
    );
}

// Encodes n0 `REACH_OUT` (0x3d7f92 / 0x3d7f93) hole-punch frame for IPv4 or IPv6 bytes + port.
// Same wire layout as encode_observed_address_frame; `round` occupies the sequence field.
fn encode_reach_out_frame<B>(
    round:    u64,
    ip_bytes: const u8[:],
    port:     u16,
    out:      B&,
) -> bool {
    return encode_nat_addr_port_frame(
        rfc::QUIC_FRAME_REACH_OUT_V4,
        rfc::QUIC_FRAME_REACH_OUT_V6,
        round,
        ip_bytes,
        port,
        out,
    );
}

// Encodes n0 `REMOVE_ADDRESS` (0x3d7f94) frame withdrawing advertised address sequence `seq`.
fn encode_remove_address_frame<B>(seq: u64, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard rfc::encode_varint(rfc::QUIC_FRAME_REMOVE_ADDRESS, out)
        && rfc::encode_varint(seq, out) else {
        return false;
    }
    committed = true;
    return true;
}
