// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// QUIC Connection Migration and Path Validation FSM (RFC 9000 Section 9 & Section 8.2).
// Implements zero-allocation path validation state machine, unpredictable challenge token generation,
// constant-time response verification, anti-amplification limits, and address migration.
// ============================================================================
// Connection Migration & Path Probe (quic/migration.goose, RFC 9000 §8.2, §9)
// ----------------------------------------------------------------------------
//   Initiated -> start_probing (PATH_CHALLENGE) -> Validating
//     -> on_path_response (CT verify) -> Validated -> complete()
//     -> fail_probing / retry_probe (bounded anti-amplification path state)
//   Preferred address: decode_preferred_address -> probe_preferred_address
//
// Usage:
//   let addr = quic::new_endpoint_addr("203.0.113.10", 443);
//   var mgr = quic::new_migration_manager(addr);
// ============================================================================
namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .internal;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
// ---- Path Validation States & Endpoint Representation -------------------

// PathValidationState tracks validation of a single remote network path (RFC 9000 Section 8.2).
// QuicPath defaults to Initiated; QuicMigrationManager.active_path defaults to Validated.
// Distinct from QuicMpPathLifecycle (multipath.goose), which tracks CID/drain lifecycle too.
// RFC 9000 Section 8.2: Path Validation - States of path validation
enum PathValidationState {
    // Initial default state before any PATH_CHALLENGE has been started by start_probing.
    Initiated,
    // PATH_CHALLENGE is active; anti-amplification limits apply until a matching PATH_RESPONSE.
    Validating,
    // Path challenge succeeded (or initial active path); anti-amplification limits are lifted.
    Validated,
    // Validation aborted by fail_probing or retry_probe hitting max_retries.
    Failed,
}

// RFC 9000 Section 9: Connection Migration - Endpoint network address representation
struct QuicEndpointAddr {
    ip:   u8[..64] = [],
    port: u16      = 0,
}

// Binary IPv4/IPv6 transport address for zero-string endpoint APIs.
struct QuicWireAddr {
    bytes: u8[16] = [0; 16],
    len:   u8     = 0,
    port:  u16    = 0,
}

// Extracts IPv4 octets from a 4-byte IPv4 address or an IPv4-mapped IPv6 address.
inline fn wire_addr_v4_bytes(addr: const QuicWireAddr&) -> u8[4], bool {
    var out: u8[4] = [0; 4];
    if addr.len == 4 {
        for i in 4 { out[i] = addr.bytes[i]; }
        return out, true;
    }
    guard addr.len == 16 else { return out, false; }
    for i in 10 {
        if addr.bytes[i] != 0 { return out, false; }
    }
    guard addr.bytes[10] == 0xFF && addr.bytes[11] == 0xFF else { return out, false; }
    for i in 4 { out[i] = addr.bytes[12 + i]; }
    return out, true;
}

// Constructs a binary address from 4 (IPv4) or 16 (IPv6) network-order octets.
// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) normalizes to the 4-byte IPv4 form.
fn new_wire_addr(ip_bytes: const u8[:], port: u16) -> QuicWireAddr, bool {
    guard (ip_bytes.len == 4 || ip_bytes.len == 16) && port > 0 else {
        return QuicWireAddr { .. }, false;
    }
    var addr = QuicWireAddr { len: ip_bytes.len as u8, port: port, .. };
    for i in ip_bytes.len {
        addr.bytes[i] = ip_bytes[i];
    }
    if ip_bytes.len == 16 {
        var parsed = QuicWireAddr { bytes: addr.bytes, len: 16, port: port };
        let v4, mapped = wire_addr_v4_bytes(parsed);
        if mapped {
            var norm = QuicWireAddr { len: 4, port: port, .. };
            for i in 4 { norm.bytes[i] = v4[i]; }
            return norm, true;
        }
    }
    return addr, true;
}

// Parses an ASCII IP literal and port into a binary address.
fn wire_addr_from_text(ip_text: const u8[:], port: u16) -> QuicWireAddr, bool {
    let parsed, ok = url::parse_ip_addr(ip_text);
    guard ok && port > 0 else { return QuicWireAddr { .. }, false; }
    if parsed.family == url::IpFamily.V4 {
        return new_wire_addr(parsed.bytes[..4], port);
    }
    if parsed.family == url::IpFamily.V6 {
        return new_wire_addr(parsed.bytes[..16], port);
    }
    return QuicWireAddr { .. }, false;
}

// Formats a binary address back to its canonical ASCII IP literal.
fn wire_addr_to_text(addr: const QuicWireAddr&, out: u8[..64]&) -> bool {
    out.clear();
    let v4, is_v4 = wire_addr_v4_bytes(addr);
    if is_v4 {
        var parsed = url::IpAddr { .. };
        parsed.family = url::IpFamily.V4;
        for i in 4 { parsed.bytes[i] = v4[i]; }
        return url::format_ip_addr(parsed, out);
    }
    if addr.len == 16 {
        var parsed = url::IpAddr { .. };
        parsed.family = url::IpFamily.V6;
        for i in 16 { parsed.bytes[i] = addr.bytes[i]; }
        return url::format_ip_addr(parsed, out);
    }
    return false;
}

fn wire_addr_eq(a: const QuicWireAddr&, b: const QuicWireAddr&) -> bool {
    if a.port != b.port { return false; }
    let a4, a_is4 = wire_addr_v4_bytes(a);
    let b4, b_is4 = wire_addr_v4_bytes(b);
    if a_is4 || b_is4 {
        guard a_is4 && b_is4 else { return false; }
        for i in 4 {
            if a4[i] != b4[i] { return false; }
        }
        return true;
    }
    guard a.len == 16 && b.len == 16 else { return false; }
    for i in 16 {
        if a.bytes[i] != b.bytes[i] { return false; }
    }
    return true;
}

// Compares two textual peer addresses, treating IPv4 and IPv4-mapped IPv6 as equal.
fn wire_addr_text_eq(a_ip: const u8[:], a_port: u16, b_ip: const u8[:], b_port: u16) -> bool {
    if a_port != b_port { return false; }
    if core::ct_eq_bytes(a_ip, b_ip) { return true; }
    let parse_port = if a_port > 0 { a_port } else { 1 };
    let a, ok_a = wire_addr_from_text(a_ip, parse_port);
    let b, ok_b = wire_addr_from_text(b_ip, parse_port);
    return ok_a && ok_b && wire_addr_eq(a, b);
}

// RFC 9000 Section 9: Connection Migration - Constructs an endpoint address from IP slice and port
fn new_endpoint_addr(ip: const u8[:], port: u16) -> QuicEndpointAddr {
    var addr = QuicEndpointAddr { port: port, .. };
    let n = min(ip.len, addr.ip.cap);
    if n > 0 && n <= ip.len {
        let _ = addr.ip.try_set(ip[..n]);
    }
    return addr;
}

// RFC 9000 Section 9: Connection Migration - Compares two endpoint addresses for equality
fn addr_eq(a: const QuicEndpointAddr&, b: const QuicEndpointAddr&) -> bool {
    return wire_addr_text_eq(a.ip[..], a.port, b.ip[..], b.port);
}

// ---- Path State Model ----------------------------------------------------

// RFC 9000 Section 9: Connection Migration - Single network path tracking structure
struct QuicPath {
    remote_addr:    QuicEndpointAddr    = QuicEndpointAddr { .. },
    state:          PathValidationState = PathValidationState.Initiated,
    challenge_data: u8[8]               = [0; 8],
    bytes_received: u64                 = 0,
    bytes_sent:     u64                 = 0,
    retry_count:    u32                 = 0,
    max_retries:    u32                 = 3,
}

// RFC 9000 Section 9: Connection Migration - Connection migration state machine manager
struct QuicMigrationManager {
    active_path:        QuicPath = QuicPath { state: PathValidationState.Validated, .. },
    probing_path:       QuicPath = QuicPath { .. },
    has_probing_path:   bool     = false,
    migration_disabled: bool     = false,
}

// RFC 9000 Section 9.6 & Section 18.2: Server's Preferred Address transport parameter (0x0d)
struct QuicPreferredAddress {
    ipv4:                  u8[4]    = [0; 4],
    ipv4_port:             u16      = 0,
    ipv6:                  u8[16]   = [0; 16],
    ipv6_port:             u16      = 0,
    cid:                   u8[..20] = [],
    stateless_reset_token: u8[16]   = [0; 16],
}

// Decodes RFC 9000 §18.2 `preferred_address` (0x0d) transport parameter payload.
// Wire layout: ipv4 (4B) || ipv4_port (2B BE) || ipv6 (16B) || ipv6_port (2B BE)
//              || cid_len (1B, 1..20) || cid (cid_len B) || stateless_reset_token (16B).
//
// Example:
//   src = [192, 0, 2, 1, 0x01, 0xBB, ...16B ipv6..., 0x00, 0x00, 4, 1, 2, 3, 4, ...16B token...]
//   returns: QuicPreferredAddress { ipv4: [192, 0, 2, 1], ipv4_port: 443, cid: [1, 2, 3, 4] }, ok = true
//
// crap:trusted-bounds
fn decode_preferred_address(src: const u8[:]) -> QuicPreferredAddress, bool {
    var cur = core::cursor_from(src);
    let v4_slice, ok_v4 = cur.read_bytes(4);
    let v4_port, ok_p4 = cur.read_u16();
    let v6_slice, ok_v6 = cur.read_bytes(16);
    let v6_port, ok_p6 = cur.read_u16();
    guard ok_v4 && ok_p4 && ok_v6 && ok_p6 && v4_slice.len == 4 && v6_slice.len == 16 else {
        return QuicPreferredAddress { .. }, false;
    }

    let has_v4 = (v4_slice[0] | v4_slice[1] | v4_slice[2] | v4_slice[3]) != 0;
    var v6_bits: u8 = 0;
    for i in 16 { v6_bits = v6_bits | v6_slice[i]; }
    let has_v6 = v6_bits != 0;

    // Both cannot have port != 0 while IP is 0, or IP != 0 while port is 0 (RFC 9000 §18.2)
    guard (has_v4 == (v4_port != 0)) && (has_v6 == (v6_port != 0)) else {
        return QuicPreferredAddress { .. }, false;
    }
    // Must contain at least one valid address
    guard has_v4 || has_v6 else { return QuicPreferredAddress { .. }, false; }

    let cid_slice, ok_cid = cur.read_u8_prefixed();
    guard ok_cid && cid_slice.len >= 1 && cid_slice.len <= 20 else {
        return QuicPreferredAddress { .. }, false;
    }
    let tok_slice, ok_tok = cur.read_bytes(16);
    guard ok_tok && cur.buf.len == 0 && tok_slice.len == 16 else { return QuicPreferredAddress { .. }, false; }

    var parsed = QuicPreferredAddress {
        ipv4_port: v4_port,
        ipv6_port: v6_port,
        ..
    };
    parsed.ipv4[..].copy_from(v4_slice);
    parsed.ipv6[..].copy_from(v6_slice);
    parsed.stateless_reset_token[..].copy_from(tok_slice);
    parsed.cid.append(cid_slice);
    return parsed, true;
}

// RFC 9000 Section 9: Connection Migration - Creates a new migration manager with initial active path
fn new_migration_manager(initial_addr: const QuicEndpointAddr&) -> QuicMigrationManager {
    return QuicMigrationManager {
        active_path: QuicPath {
            remote_addr: initial_addr,
            state:       PathValidationState.Validated,
            ..
        },
        probing_path:     QuicPath { .. },
        has_probing_path: false,
    };
}

// ---- Anti-Amplification Budget (RFC 9000 Section 8.1 & Section 9.3) -----

// RFC 9000 Section 9.3: Responding to Connection Migration - Anti-amplification limit enforcement
// Returns true immediately when path.state == Validated; otherwise enforces the 3x limit on
// bytes_received. Distinct from Pacer.can_send (bbr.goose) and QuicConnection.can_send.
fn can_send(path: const QuicPath&, bytes_to_send: u64) -> bool {
    guard path.state != PathValidationState.Validated else {
        return true;
    }
    guard 0xFFFFFFFFFFFFFFFF - path.bytes_sent >= bytes_to_send else {
        return false;
    }
    let limit = quic_internal::path_amplification_limit(path.bytes_received);
    return (path.bytes_sent + bytes_to_send) <= limit;
}

// ---- Token Generation & Constant-Time Verification ----------------------

// RFC 9000 Section 8.2.1: Initiating Path Validation - Generation of 8-byte unpredictable CSPRNG challenge token.
fn generate_path_challenge_token() -> u8[8], bool {
    var token: u8[8] = [0; 8];
    guard core::csprng_fill(token[..]) else {
        core::secure_zeroize_slice(token[..]);
        return [0; 8], false;
    }
    return token, true;
}

// RFC 9000 Section 8.2.2: Path Validation Responses - Constant-time PATH_RESPONSE verification
// Invariant(hiss-pure-kernel): Single-word 64-bit XOR has no loop or byte-by-byte short-circuit
// and keeps `WingProofs.Gen.QuicMigration` free of extern FFI barriers for hiss v0.7.0.
fn verify_path_response_token(expected: const u8[8]&, received: const u8[:]) -> bool {
    guard received.len == 8 else { return false; }
    let d = goose_core::read_le_u64(expected[..], 0) ^ goose_core::read_le_u64(received, 0);
    return ((d | (0 - d)) >> 63) == 0;
}

// ---- Migration State Machine Transitions (RFC 9000 Section 9) -----------

// RFC 9000 Section 9.1: Probing a New Path - Initiates path validation toward candidate address
fn start_probing(
    mgr:      QuicMigrationManager&,
    new_addr: const QuicEndpointAddr&,
    token:    const u8[8]&,
) {
    guard !mgr.migration_disabled else { return; }
    if mgr.has_probing_path {
        core::secure_zeroize_slice(mgr.probing_path.challenge_data[..]);
    }
    mgr.probing_path = QuicPath {
        remote_addr:    new_addr,
        state:          PathValidationState.Validating,
        challenge_data: token,
        bytes_received: 0,
        bytes_sent:     0,
        retry_count:    0,
        max_retries:    3,
    };
    mgr.has_probing_path = true;
}

fn format_pref_ipv4_str<B>(ip: const u8[4]&, out: B&) {
    out.clear();
    for i in 4 {
        if i > 0 {
            guard out.try_push('.') else { return; }
        }
        (ip[i] as u64).format_u64_dec(out);
    }
}

fn format_pref_ipv6_str<B>(ip: const u8[16]&, out: B&) {
    out.clear();
    for i in 8 {
        if i > 0 {
            guard out.try_push(':') else { return; }
        }
        let hi = (ip[i * 2] as u64) << 8;
        let lo = ip[i * 2 + 1] as u64;
        (hi | lo).format_u64_hex(out, false);
    }
}

// RFC 9000 Section 9.6: Server's Preferred Address - Initiates client probing toward server preferred address
fn probe_preferred_address(
    mgr:         QuicMigrationManager&,
    pref:        const QuicPreferredAddress&,
    prefer_ipv6: bool,
    token:       const u8[8]&,
) -> bool {
    guard !mgr.migration_disabled && pref.cid.len >= 1 else { return false; }

    let has_v6 = pref.ipv6_port != 0;
    let has_v4 = pref.ipv4_port != 0;
    guard has_v6 || has_v4 else { return false; }

    // RFC 9000 Section 9.6 / Section 21.5: Reject private, loopback, link-local, or reserved preferred addresses.
    var v4_str: u8[..24] = [];
    if has_v4 {
        format_pref_ipv4_str(pref.ipv4, v4_str);
        guard !url::is_private_or_reserved_ip(v4_str[..]) else { return false; }
    }
    var v6_str: u8[..64] = [];
    if has_v6 {
        format_pref_ipv6_str(pref.ipv6, v6_str);
        guard !url::is_private_or_reserved_ip(v6_str[..]) else { return false; }
    }

    let use_v6 = if prefer_ipv6 && has_v6 { true } else { !has_v4 };
    let target = if use_v6 {
        new_endpoint_addr(v6_str[..], pref.ipv6_port)
    } else {
        new_endpoint_addr(v4_str[..], pref.ipv4_port)
    };
    start_probing(mgr, target, token);
    return true;
}

// RFC 9000 Section 8.2.2: Path Validation Responses - Handles received PATH_RESPONSE frame
// Transitions probing_path from Validating to Validated and zeroizes challenge_data, but does
// not promote probing_path to active_path. Call complete(mgr) to switch active_path.
fn on_path_response(
    mgr:           QuicMigrationManager&,
    response_data: const u8[:],
) -> bool {
    guard mgr.has_probing_path && mgr.probing_path.state == PathValidationState.Validating else {
        return false;
    }
    let matched = verify_path_response_token(mgr.probing_path.challenge_data, response_data);
    guard matched else {
        return false;
    }
    core::secure_zeroize_slice(mgr.probing_path.challenge_data[..]);
    mgr.probing_path.state = PathValidationState.Validated;
    return true;
}

// RFC 9000 Section 9.2: Initiating Connection Migration - Completes migration to validated path
fn complete(mgr: QuicMigrationManager&) -> bool {
    guard !mgr.migration_disabled
        && mgr.has_probing_path
        && mgr.probing_path.state == PathValidationState.Validated else {
        return false;
    }
    core::secure_zeroize_slice(mgr.probing_path.challenge_data[..]);
    mgr.active_path = mgr.probing_path;
    mgr.has_probing_path = false;
    return true;
}

// RFC 9000 Section 8.2.4: Failed Path Handling - Aborts candidate path on validation failure
fn fail_probing(mgr: QuicMigrationManager&) {
    if mgr.has_probing_path {
        core::secure_zeroize_slice(mgr.probing_path.challenge_data[..]);
        mgr.probing_path.state = PathValidationState.Failed;
        mgr.has_probing_path = false;
    }
}

// RFC 9000 Section 8.2.4: Failed Path Handling - Retransmits challenge or transitions to Failed
// Returns true if the caller should retransmit PATH_CHALLENGE; returns false either when no
// probe is Validating or when retry_count reaches max_retries (marking the path Failed).
fn retry_probe(mgr: QuicMigrationManager&) -> bool {
    guard mgr.has_probing_path && mgr.probing_path.state == PathValidationState.Validating else {
        return false;
    }
    if mgr.probing_path.retry_count < 0xFFFFFFFF {
        mgr.probing_path.retry_count += 1;
    }
    if mgr.probing_path.retry_count >= mgr.probing_path.max_retries {
        core::secure_zeroize_slice(mgr.probing_path.challenge_data[..]);
        mgr.probing_path.state = PathValidationState.Failed;
        mgr.has_probing_path = false;
        return false;
    }
    return true;
}
