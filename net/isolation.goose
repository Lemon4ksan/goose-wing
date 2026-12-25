// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Network Isolation Keys (NIK) and State Partitioning Engine.
// Implements Chromium / W3C Client State Partitioning across:
// - Connection Pools (preventing cross-site socket reuse and timing attacks)
// - DNS Cache partitioning (preventing DNS cache side-channel sniffing)
// - Cookie Jar partitioning (RFC 6265bis Partitioned / CHIPS cookies)
// ============================================================================
// Network Isolation & Anonymization Keys (net/isolation.goose)
// ----------------------------------------------------------------------------
//   (top_frame_site, cross_site, nonce, partition, worker_id) -> NAK
//   (top_level, frame) -> NIK -> nik_to_anonymization_key / format_partitioned_key
//
// Usage:
//   let nak = net::new_network_anonymization_key("https://example.com");
//   let same = net::network_anonymization_key_equals(nak, nak);
// ============================================================================
namespace wing_net;

import std;
import core;

// ---- Network Anonymization Key (NAK) Model --------------------------------

// Network Anonymization Key (Chromium NAK / NIK parity) for cross-site partition isolation.
// All 4 components (top_frame_site, is_cross_site, nonce, network_isolation_partition)
// and optional worker_session_id must be compared to prevent cross-site side-channel leaks.
struct NetworkAnonymizationKey {
    top_frame_site:              u8[..256] = [],
    is_cross_site:               bool      = false,
    nonce:                       u64       = 0,
    network_isolation_partition: u32       = 0,
    worker_session_id:           u32       = 0,
    overflowed:                  bool      = false,
}

fn new_network_anonymization_key(
    top_site:     const u8[:],
    cross_site:   bool = false,
    nonce_val:    u64  = 0,
    partition_id: u32  = 0,
    worker_id:    u32  = 0,
) -> NetworkAnonymizationKey {
    var nak = NetworkAnonymizationKey {
        is_cross_site:               cross_site,
        nonce:                       nonce_val,
        network_isolation_partition: partition_id,
        worker_session_id:           worker_id,
        ..
    };
    if nak.top_frame_site.try_set(top_site) {
        to_lower(nak.top_frame_site[..]);
    } else {
        nak.overflowed = true;
    }
    return nak;
}

fn network_anonymization_key_equals(a: const NetworkAnonymizationKey&, b: const NetworkAnonymizationKey&) -> bool {
    guard !a.overflowed && !b.overflowed else { return false; }
    if a.nonce != b.nonce { return false; }
    if a.is_cross_site != b.is_cross_site { return false; }
    if a.network_isolation_partition != b.network_isolation_partition { return false; }
    if a.worker_session_id != b.worker_session_id { return false; }
    return a.top_frame_site[..].eq_ascii_fold(b.top_frame_site[..]);
}

// ---- Network Isolation Key (NIK) Model -----------------------------------

struct NetworkIsolationKey {
    top_level_site: u8[..256] = [], // e.g. "https://site-a.com"
    frame_site:     u8[..256] = [], // e.g. "https://site-b.com"
    is_cross_site:  bool      = false,
    is_empty:       bool      = true,
    overflowed:     bool      = false,
}

inline fn has_invalid_partition_key_byte(s: const u8[:]) -> bool {
    for b in s {
        if b < 0x20 || b == 0x7F || b == '{' || b == ',' || b == '}' {
            return true;
        }
    }
    return false;
}

// Constructs a clean NetworkIsolationKey, marking `overflowed = true` (fail-closed)
// when either site exceeds 256 bytes or contains partition delimiters / control bytes.
// Defense(partition-key-cap): Uses try_set/try_append and fail-closed overflowed state; raw
// appends abort or truncate keys and collapse distinct origins into one partition.
fn new_network_isolation_key(top_level: const u8[:], frame: const u8[:]) -> NetworkIsolationKey {
    guard top_level.len > 0 || frame.len > 0 else {
        return empty_network_isolation_key();
    }
    var nik = NetworkIsolationKey { is_empty: false, .. };
    if has_invalid_partition_key_byte(top_level) ||
       has_invalid_partition_key_byte(frame) ||
       !nik.top_level_site.try_set(top_level) ||
       !nik.frame_site.try_set(frame) {
        nik.top_level_site.clear();
        nik.frame_site.clear();
        nik.is_cross_site = true;
        nik.overflowed = true;
        return nik;
    }
    to_lower(nik.top_level_site[..]);
    to_lower(nik.frame_site[..]);
    nik.is_cross_site = nik.top_level_site[..] != nik.frame_site[..];
    return nik;
}

fn network_isolation_key_equals(a: const NetworkIsolationKey&, b: const NetworkIsolationKey&) -> bool {
    guard !a.overflowed && !b.overflowed else { return false; }
    if a.is_empty != b.is_empty { return false; }
    if a.is_empty { return true; }
    if a.is_cross_site != b.is_cross_site { return false; }
    return a.top_level_site[..].eq_ascii_fold(b.top_level_site[..]) &&
           a.frame_site[..].eq_ascii_fold(b.frame_site[..]);
}

// Constructs an empty / unpartitioned key (for standard top-level requests)
fn empty_network_isolation_key() -> NetworkIsolationKey {
    return NetworkIsolationKey { is_empty: true, .. };
}

// Generates a partition-aware cache or connection key:
// If NIK is empty, writes `base_key`.
// If NIK is active, writes `base_key{top_level_site,frame_site}`.
// Returns false and rolls back `out` on overflowed NIK, invalid delimiters/controls, or capacity overflow.
//
// Example:
//   nik = new_network_isolation_key("https://site-a.com", "https://site-b.com"), base_key = "example.com:443"
//   returns: true, out = "example.com:443{https://site-a.com,https://site-b.com}"
// Defense(partition-key-cap): Rolls back out via defer on !committed so overflowed isolation keys
// never emit partial prefixes into shared partition maps.
fn format_partitioned_key<B>(nik: const NetworkIsolationKey&, base_key: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard !nik.overflowed && !has_invalid_partition_key_byte(base_key) else { return false; }
    guard out.try_append(base_key) else { return false; }
    if !nik.is_empty {
        guard !has_invalid_partition_key_byte(nik.top_level_site[..]) &&
              !has_invalid_partition_key_byte(nik.frame_site[..]) else {
            return false;
        }
        guard out.try_append("{") &&
              out.try_append(nik.top_level_site[..]) &&
              out.try_append(",") &&
              out.try_append(nik.frame_site[..]) &&
              out.try_append("}") else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Converts a `NetworkIsolationKey` into a `NetworkAnonymizationKey` for connection pool and cache partitioning.
fn nik_to_anonymization_key(
    nik:                const NetworkIsolationKey&,
    had_cross_site_hop: bool = false,
) -> NetworkAnonymizationKey {
    if nik.overflowed {
        return NetworkAnonymizationKey {
            is_cross_site: true,
            overflowed:    true,
            ..
        };
    }
    if nik.is_empty {
        return new_network_anonymization_key("", had_cross_site_hop);
    }
    return new_network_anonymization_key(nik.top_level_site[..], nik.is_cross_site || had_cross_site_hop);
}
