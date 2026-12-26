// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// IPv4 and IPv6 literal parsing, RFC 5952 zero-run canonical compression,
// RFC 6874 ZoneID validation, and binary IP formatting.
namespace wing_core;

import std;

fn is_valid_ipv4_format(host: const u8[:]) -> bool {
    var dot_count:    i64 = 0;
    var octet_val:    i64 = 0;
    var octet_digits: i64 = 0;

    for char_byte in host {
        if char_byte == '.' {
            guard octet_digits > 0 && octet_val <= 255 && dot_count < 3 else { return false; }
            dot_count += 1;
            octet_val = 0;
            octet_digits = 0;
        } else if char_byte >= '0' && char_byte <= '9' {
            guard !(octet_digits == 1 && octet_val == 0) else { return false; }
            octet_digits += 1;
            guard octet_digits <= 3 else { return false; }
            octet_val = octet_val * 10 + (char_byte - '0');
        } else {
            return false;
        }
    }

    return dot_count == 3 && octet_digits > 0 && octet_val <= 255;
}

// Parses a WHATWG IPv4 number component in decimal, octal, or 0x hex (WHATWG URL §3.5).
//
// Example:
//   part = "0x7f"
//   returns: 127, true
fn parse_whatwg_ipv4_number(part: const u8[:]) -> u64, bool {
    guard part.len > 0 else { return 0, false; }
    var base:  i64 = 10;
    var start: i64 = 0;
    if starts_with_fold(part, "0x") {
        base = 16;
        start = 2;
        if part.len == 2 { return 0, true; }
    } else if part.len > 1 && part[0] == '0' {
        base = 8;
        start = 1;
    }
    var val: i64 = 0;
    for i in start..part.len {
        let d = hex_digit_to_val(part[i]);
        guard d >= 0 && d < base else { return 0, false; }
        val = val * base + d;
        guard val <= 0xFFFFFFFF else { return 0, false; }
    }
    return val as u64, true;
}

// Parses a trimmed WHATWG IPv4 host (1..4 decimal/octal/hex parts) into a host-order u32 (WHATWG URL §3.5).
//
// Example:
//   trimmed = "0x7f.1"
//   returns: 0x7F000001, true
fn parse_whatwg_ipv4_u32(trimmed: const u8[:]) -> u32, bool {
    guard trimmed.len > 0 else { return 0, false; }
    var parts: i64[..4] = [];
    var tok = make_byte_tokenizer(trimmed, '.');
    loop {
        let part, ok = token_next(tok);
        guard ok else { break; }
        let num, ok_n = parse_whatwg_ipv4_number(part);
        guard ok_n && parts.len < parts.cap else { return 0, false; }
        parts.push(num as i64);
    }
    let count = parts.len;
    guard count >= 1 else { return 0, false; }
    let max_last: i64 = 1 << (8 * (5 - count));
    guard parts[count - 1] < max_last else { return 0, false; }

    var ipv4 = parts[count - 1];
    for idx in 0..(count - 1) {
        let part_val = parts[idx];
        guard part_val <= 255 else { return 0, false; }
        ipv4 += part_val << (8 * (3 - idx));
    }
    return ipv4 as u32, true;
}

fn is_whatwg_ipv4_literal(host: const u8[:]) -> bool {
    guard host.len > 0 && host[0] != '[' else { return false; }
    let trimmed, _ = strip_suffix(host, ".");
    let _, ok = parse_whatwg_ipv4_u32(trimmed);
    return ok;
}

inline fn strip_ipv6_brackets(s: const u8[:]) -> const u8[:] {
    if s.len >= 2 && s[0] == '[' && s[s.len - 1] == ']' {
        return s[1..s.len - 1];
    }
    return s;
}

fn is_ip_address_literal(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    if is_valid_ipv4_format(host) || is_whatwg_ipv4_literal(host) { return true; }
    let inner = strip_ipv6_brackets(host);
    guard contains_byte(inner, ':') else { return false; }
    let addr, _, _ = split_once_byte(inner, '%');
    var comp_buf: u8[..64] = [];
    return parse_and_compress_ipv6(addr, comp_buf);
}

// Strips IPv6 ZoneID (%25... or raw %...) from host strings (RFC 6874 Section 4).
// Rolls back `out` cleanly on capacity overflow.
//
// Example:
//   host_str = "[fe80::1%25eth0]"
//   returns: out = "[fe80::1]"
// Defense(zone-id-bracket-guard): Searches for '%' only when host_str starts with '[' and
// requires a closing ']' so non-bracketed hostnames containing %25 are not truncated (RFC 6874
// Section 4).
fn strip_ipv6_zone_id<B>(host_str: const u8[:], out: B&) {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    let pct_idx = if starts_with(host_str, "[") { index_of_byte(host_str, '%') } else { -1 };
    let close_b = if pct_idx >= 0 && pct_idx < host_str.len {
        index_of_byte(host_str[pct_idx..], ']')
    } else {
        -1
    };
    if close_b < 0 {
        guard host_str.len <= sub_sat_i64(out.cap, out.len) else { return; }
        out.append(host_str);
        committed = true;
        return;
    }
    let resume_idx = pct_idx + close_b;
    guard pct_idx >= 0 && resume_idx >= pct_idx && resume_idx <= host_str.len else {
        return;
    }
    let prefix = host_str[..pct_idx];
    let suffix = host_str[resume_idx..];
    guard add_sat_i64(prefix.len, suffix.len) <= sub_sat_i64(out.cap, out.len) else { return; }
    out.append(prefix);
    out.append(suffix);
    committed = true;
}

// RFC 6874 Section 2 & RFC 4007 Section 5: A ZoneID MUST NOT be attached to an address with global scope.
// Permitted scoped IPv6 addresses include link-local unicast (fe80::/10), site-local unicast (fec0::/10),
// and non-global scoped multicast addresses (ff01..ff05, ff08, etc.).
fn is_scoped_ipv6_for_zone_id(comp_ipv6: const u8[:]) -> bool {
    guard comp_ipv6.len >= 5 && comp_ipv6[0] == 'f' else { return false; }
    guard comp_ipv6[4] == ':' else { return false; }
    if comp_ipv6[1] == 'e' {
        let c = comp_ipv6[2];
        return c == '8' || c == '9' || (c >= 'a' && c <= 'f');
    }
    if comp_ipv6[1] == 'f' {
        let s = comp_ipv6[3];
        return s == '1' || s == '2' || s == '3' || s == '4' || s == '5' || s == '8';
    }
    return false;
}

fn validate_zone_id(zone_id: const u8[:]) -> bool {
    let total = zone_id.len;
    guard total > 0 && total <= 64 else { return false; }
    var idx: i64 = 0;
    while idx < total {
        let b = zone_id[idx];
        if is_uri_unreserved(b) {
            idx += 1;
        } else if b == '%' {
            guard idx + 2 < total else { return false; }
            let hi = hex_digit_to_val(zone_id[idx + 1]);
            let lo = hex_digit_to_val(zone_id[idx + 2]);
            guard hi >= 2 && lo >= 0 && !(hi == 7 && lo == 15) else { return false; }
            idx += 3;
        } else {
            return false;
        }
    }
    return true;
}

// Parses a single decimal IPv4 octet (0..255) rejecting leading zeros (RFC 3986 §3.2.2).
//
// Example:
//   octet_str = "192"
//   returns: 192, ok = true
fn parse_ipv4_decimal_octet(octet_str: const u8[:]) -> u16, bool {
    guard octet_str.len > 0 && octet_str.len <= 3 else { return 0, false; }
    guard octet_str.len == 1 || octet_str[0] != '0' else { return 0, false; }
    var val: i64 = 0;
    for char_byte in octet_str {
        guard char_byte >= '0' && char_byte <= '9' else { return 0, false; }
        val = val * 10 + (char_byte - '0');
    }
    guard val <= 255 else { return 0, false; }
    return val as u16, true;
}

// Parses a dotted-quad IPv4 suffix e.g. ::ffff:192.0.2.1 into 2 x 16-bit pieces.
//
// Example:
//   rem_slice = "192.0.2.1", pieces = [0..], piece_count = 6
//   returns: true, piece_count = 8
fn parse_ipv4_mapped_pieces(
    rem_slice:   const u8[:],
    pieces:      u16[8]&,
    piece_count: i64&,
) -> bool {
    let p_idx = piece_count;
    guard p_idx >= 0 && p_idx + 1 < 8 else { return false; }
    let octs, ok = parse_ipv4_octets(rem_slice);
    let p1 = p_idx + 1;
    guard ok && p_idx >= 0 && p_idx < 8 && p1 >= 0 && p1 < 8 else { return false; }
    pieces[p_idx] = ((octs[0] as u16) << 8) | octs[1];
    pieces[p1] = ((octs[2] as u16) << 8) | octs[3];
    piece_count = p_idx + 2;
    return true;
}

// Finds the longest continuous run of zero pieces for RFC 5952 canonical compression.
fn find_longest_zero_run(pieces: const u16[8]&) -> i64, i64 {
    var best_start: i64 = -1;
    var best_len:   i64 = 0;
    var cur_start:  i64 = -1;
    var cur_len:    i64 = 0;

    for piece_idx in 8 {
        if pieces[piece_idx] == 0 {
            if cur_start < 0 { cur_start = piece_idx; }
            cur_len += 1;
        } else {
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
            cur_start = -1;
            cur_len = 0;
        }
    }
    if cur_len > best_len {
        best_start = cur_start;
        best_len = cur_len;
    }
    if best_len < 2 { return -1, 0; }
    return best_start, best_len;
}

fn expand_ipv6_double_colon(pieces: u16[8]&, piece_count: i64&, double_colon_pos: i64) -> bool {
    guard piece_count >= 0 && piece_count < 8 && double_colon_pos >= 0 && double_colon_pos <= piece_count else {
        return false;
    }
    let missing = 8 - piece_count;
    let tail_count = piece_count - double_colon_pos;
    for rev_idx in tail_count {
        let src = piece_count - 1 - rev_idx;
        let dst = src + missing;
        guard src >= 0 && src < 8 && dst >= 0 && dst < 8 else { return false; }
        pieces[dst] = pieces[src];
    }
    let zero_end = min(double_colon_pos + missing, 8);
    for zero_idx in double_colon_pos..zero_end {
        pieces[zero_idx] = 0;
    }
    piece_count = 8;
    return true;
}

const IPV6_HEX_LOWER: const u8[16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

checkfree inline fn append_ipv6_hextet<B>(val: u16, out: B&) {
    guard out.len >= 0 && out.len <= out.cap - 4 else { return; }
    if val >= 0x1000 { out.push(IPV6_HEX_LOWER[(val >> 12) & 0xF]); }
    if val >= 0x100 { out.push(IPV6_HEX_LOWER[(val >> 8) & 0xF]); }
    if val >= 0x10 { out.push(IPV6_HEX_LOWER[(val >> 4) & 0xF]); }
    out.push(IPV6_HEX_LOWER[val & 0xF]);
}

fn format_compressed_ipv6<B>(pieces: const u16[8]&, out: B&) {
    let best_start, best_len = find_longest_zero_run(pieces);
    let best_end = best_start + best_len;
    var format_idx: i64 = 0;
    while format_idx >= 0 && format_idx < 8 {
        if format_idx == best_start {
            guard out.len >= 0 && out.len <= out.cap - 2 else { return; }
            out.append("::");
            format_idx += best_len;
            continue;
        }
        if format_idx > 0 && format_idx != best_end {
            guard out.len >= 0 && out.len < out.cap else { return; }
            out.push(':');
        }
        append_ipv6_hextet(pieces[format_idx], out);
        format_idx += 1;
    }
}

// Scans one IPv6 hextet (or IPv4-mapped tail) at `raw_ipv6[pos..]`.
// Returns 1 if hex piece consumed, 2 if IPv4 tail consumed (pos = n), 0 on error.
//
// Example:
//   raw_ipv6 = "2001:db8::1", pos = 0 -> returns 1, pos = 4, pieces[0] = 0x2001
fn scan_ipv6_piece_at(
    raw_ipv6:    const u8[:],
    pos:         i64&,
    pieces:      u16[8]&,
    piece_count: i64&,
) -> i32 {
    let n = raw_ipv6.len;
    var p = pos;
    var val:    u32 = 0;
    var digits: i64 = 0;
    while p >= 0 && p < n {
        let b = raw_ipv6[p];
        if b == ':' { break; }
        if b == '.' {
            let start = pos;
            guard start >= 0 && start <= n &&
                  parse_ipv4_mapped_pieces(raw_ipv6[start..], pieces, piece_count) else {
                return 0;
            }
            pos = n;
            return 2;
        }
        let d = hex_digit_to_val(b);
        guard d >= 0 && digits < 4 else { return 0; }
        val = (val << 4) | (d as u32);
        digits += 1;
        p += 1;
    }
    let idx = piece_count;
    guard digits > 0 && idx >= 0 && idx < 8 else { return 0; }
    pieces[idx] = val as u16;
    piece_count = idx + 1;
    pos = p;
    return 1;
}

// Consumes `:` or `::` at `raw_ipv6[pos..]`, advancing `pos` past the delimiter.
//
// Example:
//   raw_ipv6 = "2001::1", pos = 4 -> returns true, pos = 6, double_colon_pos = piece_count
inline fn step_ipv6_colon_sep(
    raw_ipv6:         const u8[:],
    pos:              i64&,
    piece_count:      i64,
    double_colon_pos: i64&,
) -> bool {
    let next = pos + 1;
    guard next > 0 && next < raw_ipv6.len else { return false; }
    if raw_ipv6[next] == ':' {
        guard double_colon_pos < 0 else { return false; }
        double_colon_pos = piece_count;
        pos = next + 1;
        return true;
    }
    pos = next;
    return true;
}

// Parses IPv6 text into 8 host-order 16-bit hextets (RFC 4291 / RFC 5952).
//
// Example:
//   raw_ipv6 = "2001:db8::1", pieces = [0; 8]
//   returns: true, pieces = [0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]
fn parse_ipv6_pieces(raw_ipv6: const u8[:], pieces: u16[8]&) -> bool {
    let n = raw_ipv6.len;
    guard n >= 2 && n <= 45 else { return false; }
    var pos:              i64 = 0;
    var piece_count:      i64 = 0;
    var double_colon_pos: i64 = -1;
    if raw_ipv6[0] == ':' {
        guard raw_ipv6[1] == ':' else { return false; }
        double_colon_pos = 0;
        pos = 2;
    }

    while pos >= 0 && pos < n && piece_count < 8 {
        let kind = scan_ipv6_piece_at(raw_ipv6, pos, pieces, piece_count);
        guard kind > 0 else { return false; }
        if kind == 2 || pos >= n { break; }
        guard step_ipv6_colon_sep(raw_ipv6, pos, piece_count, double_colon_pos) else {
            return false;
        }
    }
    guard pos == n else { return false; }
    if double_colon_pos >= 0 {
        guard expand_ipv6_double_colon(pieces, piece_count, double_colon_pos) else { return false; }
    }
    return piece_count == 8;
}

// RFC 5952 / WHATWG IPv6 Parser and Zero-Run Canonical Compression.
//
// Example:
//   raw_ipv6 = "2001:0db8:0000:0000:0000:ff00:0042:8329"
//   out = "2001:db8::ff00:42:8329", returns: true
fn parse_and_compress_ipv6<B>(raw_ipv6: const u8[:], out: B&) -> bool {
    out.clear();
    var pieces: u16[8] = [0; 8];
    guard parse_ipv6_pieces(raw_ipv6, pieces) else { return false; }
    if out.cap >= 39 {
        format_compressed_ipv6(pieces, out);
        return true;
    }
    // RFC 5952 Section 4: A Recommendation for IPv6 Text Representation - Canonical IPv6 text is at most 39 bytes.
    var formatted: u8[..40] = [];
    format_compressed_ipv6(pieces, formatted);
    let f = formatted[..];
    guard f.len <= out.cap else { return false; }
    out.append(f);
    return true;
}

// Parses a text IPv6 literal into 16 big-endian octets (RFC 4291 Section 2.2).
//
// Example:
//   raw_ipv6 = "2001:db8::1"
//   returns: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], ok = true
fn parse_ipv6_octets(raw_ipv6: const u8[:]) -> u8[16], bool {
    var out: u8[16] = [0; 16];
    guard raw_ipv6.len >= 2 && contains_byte(raw_ipv6, ':') && !contains_byte(raw_ipv6, '%') else {
        return out, false;
    }
    var pieces: u16[8] = [0; 8];
    guard parse_ipv6_pieces(raw_ipv6, pieces) else { return out, false; }
    for g in 8 {
        let base = g * 2;
        let next = base + 1;
        guard base >= 0 && base < out.len && next >= 0 && next < out.len else { return out, false; }
        let p = pieces[g];
        out[base] = ((p >> 8) & 0xFF) as u8;
        out[next] = (p & 0xFF) as u8;
    }
    return out, true;
}

const IPV4_OCTET_SHIFTS: u32[4] = [24, 16, 8, 0];

fn format_ipv4_u32(ip4: u32, out: u8[..64]&) {
    out.clear();
    for i in 4 {
        if i > 0 { out.push('.'); }
        format_u64_dec((ip4 >> IPV4_OCTET_SHIFTS[i]) & 0xFF, out);
    }
}

fn format_ipv6_bytes(ip6: const u8[16]&, out: u8[..64]&) {
    out.clear();
    for g in 8 {
        if g > 0 { out.push(':'); }
        let base = g * 2;
        format_u8_hex(ip6[base], out, false);
        format_u8_hex(ip6[base + 1], out, false);
    }
}

// ---- Unified IPv4/IPv6/CIDR model and matchers ------------------------------

enum IpFamily {
    Unknown,
    V4,
    V6,
}

struct IpAddr {
    family: IpFamily = IpFamily.Unknown,
    bytes:  u8[16]   = [0; 16],
}

struct IpCidr {
    addr:       IpAddr = IpAddr { .. },
    prefix_len: u8     = 0,
}

// Parses a canonical dotted-quad IPv4 literal into 4 network-order octets.
// Rejects leading zeros, whitespace, ports, and out-of-range octets.
//
// Example:
//   raw = "185.10.40.7"
//   returns: [185, 10, 40, 7], true
fn parse_ipv4_octets(raw: const u8[:]) -> u8[4], bool {
    var out: u8[4] = [0; 4];
    guard raw.len >= 7 && raw.len <= 15 else { return out, false; }
    var rest = raw;
    for i in 4 {
        let part, rem, has_dot = split_once_byte(rest, '.');
        guard (i < 3) == has_dot else { return out, false; }
        let val, ok_v = parse_ipv4_decimal_octet(part);
        guard ok_v else { return out, false; }
        out[i] = val as u8;
        rest = rem;
    }
    return out, true;
}

// Parses a canonical dotted-quad IPv4 literal into a big-endian u32.
//
// Example:
//   raw = "127.0.0.1"
//   returns: 0x7F000001, true
fn parse_ipv4_u32(raw: const u8[:]) -> u32, bool {
    let octs, ok = parse_ipv4_octets(raw);
    guard ok else { return 0, false; }
    return read_be_u32(octs[..], 0), true;
}

// Parses a dotted-quad IPv4 literal into an IpAddr value.
//
// Example:
//   raw = "185.10.40.7"
//   returns: IpAddr { family: IpFamily.V4, .. }, true
fn parse_ipv4_addr(raw: const u8[:]) -> IpAddr, bool {
    var out = IpAddr { .. };
    let octs, ok = parse_ipv4_octets(raw);
    guard ok else { return out, false; }
    out.family = IpFamily.V4;
    for i in 4 {
        out.bytes[i] = octs[i];
    }
    return out, true;
}

// Parses an IPv6 literal (without brackets or zone ID) into an IpAddr value.
//
// Example:
//   raw = "2001:db8::1"
//   returns: IpAddr { family: IpFamily.V6, .. }, true
fn parse_ipv6_addr(raw: const u8[:]) -> IpAddr, bool {
    let octs, ok = parse_ipv6_octets(raw);
    guard ok else { return IpAddr { .. }, false; }
    return IpAddr { family: IpFamily.V6, bytes: octs }, true;
}

// Parses a literal IPv4 or IPv6 address (strips optional brackets on IPv6).
//
// Example:
//   raw = "[2001:db8::1]"
//   returns: IpAddr { family: IpFamily.V6, .. }, true
fn parse_ip_addr(raw: const u8[:]) -> IpAddr, bool {
    guard raw.len > 0 else { return IpAddr { .. }, false; }
    if contains_byte(raw, ':') {
        return parse_ipv6_addr(strip_ipv6_brackets(raw));
    }
    return parse_ipv4_addr(raw);
}

// Parses an IPv4 or IPv6 CIDR ("10.0.0.0/8", "2001:db8::/64").
//
// Example:
//   raw = "185.10.40.0/24"
//   returns: IpCidr { addr: 185.10.40.0, prefix_len: 24 }, true
fn parse_cidr(raw: const u8[:]) -> IpCidr, bool {
    let ip_part, len_part, has_slash = split_once_byte(raw, '/');
    guard has_slash && ip_part.len > 0 && len_part.len > 0 else { return IpCidr { .. }, false; }
    let addr, ok_ip = parse_ip_addr(ip_part);
    guard ok_ip else { return IpCidr { .. }, false; }
    let pfx, ok_pfx = parse_u32_dec(len_part);
    let max_pfx: u32 = if addr.family == IpFamily.V4 { 32 } else { 128 };
    guard ok_pfx && pfx <= max_pfx else { return IpCidr { .. }, false; }
    return IpCidr { addr: addr, prefix_len: pfx as u8 }, true;
}

// Returns true if `ip` is an IPv4-mapped IPv6 address (::ffff:0:0/96).
fn is_ipv4_mapped_v6(ip: const IpAddr&) -> bool {
    guard ip.family == IpFamily.V6 else { return false; }
    for i in 10 {
        if ip.bytes[i] != 0 { return false; }
    }
    return ip.bytes[10] == 0xFF && ip.bytes[11] == 0xFF;
}

// Normalizes IPv4-mapped IPv6 addresses (::ffff:0:0/96) to IpFamily.V4 for equality and CIDR checks.
fn normalize_ip_for_match(ip: const IpAddr&) -> IpAddr {
    guard is_ipv4_mapped_v6(ip) else { return ip; }
    var mapped = IpAddr { family: IpFamily.V4, .. };
    for j in 4 {
        mapped.bytes[j] = ip.bytes[12 + j];
    }
    return mapped;
}

fn normalize_cidr_for_match(cidr: const IpCidr&) -> IpCidr {
    guard cidr.addr.family == IpFamily.V6 && cidr.prefix_len >= 96 else { return cidr; }
    let norm_addr = normalize_ip_for_match(cidr.addr);
    guard norm_addr.family == IpFamily.V4 else { return cidr; }
    return IpCidr { addr: norm_addr, prefix_len: cidr.prefix_len - 96 };
}

fn ip_addr_equals(a: const IpAddr&, b: const IpAddr&) -> bool {
    let na = normalize_ip_for_match(a);
    let nb = normalize_ip_for_match(b);
    guard na.family == nb.family && na.family != IpFamily.Unknown else { return false; }
    let byte_cnt = if na.family == IpFamily.V4 { 4 } else { 16 };
    for i in byte_cnt {
        if na.bytes[i] != nb.bytes[i] { return false; }
    }
    return true;
}

const CIDR_REM_MASKS: u8[8] = [0x00, 0x80, 0xC0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE];

fn match_cidr_prefix_bits(cidr: const IpCidr&, ip: const IpAddr&) -> bool {
    guard cidr.addr.family == ip.family && ip.family != IpFamily.Unknown else { return false; }
    let max_bits: i64 = if ip.family == IpFamily.V4 { 32 } else { 128 };
    let pfx = cidr.prefix_len as i64;
    guard pfx >= 0 && pfx <= max_bits else { return false; }
    let full_bytes = ((pfx as u64) >> 3) as i64;
    guard full_bytes >= 0 && full_bytes <= 16 else { return false; }
    for i in full_bytes {
        if cidr.addr.bytes[i] != ip.bytes[i] { return false; }
    }
    let rem_bits = ((pfx as u64) & 7) as i64;
    if rem_bits > 0 && rem_bits < 8 && full_bytes < 16 {
        let mask = CIDR_REM_MASKS[rem_bits];
        if (cidr.addr.bytes[full_bytes] & mask) != (ip.bytes[full_bytes] & mask) {
            return false;
        }
    }
    return true;
}

fn cidr_contains_ip(cidr: const IpCidr&, ip: const IpAddr&) -> bool {
    let nc = normalize_cidr_for_match(cidr);
    let nip = if nc.addr.family == IpFamily.V4 { normalize_ip_for_match(ip) } else { ip };
    return match_cidr_prefix_bits(nc, nip);
}

fn cidr_contains_cidr(outer: const IpCidr&, inner: const IpCidr&) -> bool {
    let no = normalize_cidr_for_match(outer);
    let ni = if no.addr.family == IpFamily.V4 { normalize_cidr_for_match(inner) } else { inner };
    guard no.addr.family == ni.addr.family && no.addr.family != IpFamily.Unknown else {
        return false;
    }
    guard no.prefix_len <= ni.prefix_len else { return false; }
    return cidr_contains_ip(no, ni.addr);
}

inline fn set_ip_out<B>(src: const u8[:], out: B&) -> bool {
    guard src.len >= 0 && src.len <= out.cap else {
        out.clear();
        return false;
    }
    out.clear();
    out.append(src);
    return true;
}

fn format_ipv4_octets<B>(octs: const u8[4]&, out: B&) -> bool {
    let packed = read_be_u32(octs[..], 0);
    var tmp: u8[..64] = [];
    format_ipv4_u32(packed, tmp);
    return set_ip_out(tmp[..], out);
}

fn format_ipv6_compressed<B>(octs: const u8[16]&, out: B&) -> bool {
    var pieces: u16[8] = [0; 8];
    for g in 8 {
        pieces[g] = read_be_u16(octs[..], g * 2);
    }
    var tmp: u8[..64] = [];
    format_compressed_ipv6(pieces, tmp);
    return set_ip_out(tmp[..], out);
}

fn format_ip_addr<B>(ip: const IpAddr&, out: B&) -> bool {
    if ip.family == IpFamily.V4 {
        let octs: u8[4] = [ip.bytes[0], ip.bytes[1], ip.bytes[2], ip.bytes[3]];
        return format_ipv4_octets(octs, out);
    }
    if ip.family == IpFamily.V6 {
        return format_ipv6_compressed(ip.bytes, out);
    }
    out.clear();
    return false;
}

// Host reg-name lookup table: 0=invalid, 1=valid reg-name byte, 2=':', 4='%'.
const HTTP_HOST_REGNAME_CLASS: u8[256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 0, 0, 1, 4, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 0, 1, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

checkfree inline fn validate_http_host_port(port_slice: const u8[:]) -> bool {
    if port_slice.len == 0 {
        return true;
    }
    guard port_slice.len <= 5 else { return false; }
    var acc: i64 = 0;
    for i in port_slice.len {
        let pb = port_slice[i];
        guard pb >= '0' && pb <= '9' else { return false; }
        acc = (acc * 10) + (pb - '0');
    }
    return acc >= 1 && acc <= 65535;
}

checkfree fn is_valid_http_host_regname(host_val: const u8[:]) -> bool {
    let n = host_val.len;
    var i: i64 = 0;
    while i >= 0 && i <= n - 4 {
        let w = host_val[i..];
        let m = HTTP_HOST_REGNAME_CLASS[w[0]] & HTTP_HOST_REGNAME_CLASS[w[1]] &
            HTTP_HOST_REGNAME_CLASS[w[2]] & HTTP_HOST_REGNAME_CLASS[w[3]];
        if m != 1 { break; }
        i += 4;
    }
    while i >= 0 && i < n {
        let cls = HTTP_HOST_REGNAME_CLASS[host_val[i]];
        guard cls != 0 else { return false; }
        if cls == 4 {
            let p1 = i + 1;
            let p2 = i + 2;
            guard p1 > 0 && p2 > 0 && p2 < n && p1 < n &&
                  is_ascii_hexdigit(host_val[p1]) &&
                  is_ascii_hexdigit(host_val[p2]) else {
                return false;
            }
        } else if cls == 2 {
            let next = i + 1;
            guard i > 0 && next > 0 && next <= n else { return false; }
            return validate_http_host_port(host_val[next..]);
        }
        i += 1;
    }
    return true;
}

// RFC 9112 Section 3.2 & RFC 3986 Section 3.2.2: Validates an HTTP `Host` field value (`uri-host [ ":" port ]`).
fn is_valid_http_host_header(host_val: const u8[:]) -> bool {
    guard host_val.len > 0 else { return false; }
    if host_val[0] == '[' {
        let close_idx = index_of_byte(host_val, ']');
        guard close_idx > 1 && close_idx < host_val.len else { return false; }
        let _, ok_v6 = parse_ipv6_octets(host_val[1..close_idx]);
        guard ok_v6 else { return false; }
        let after = close_idx + 1;
        if after >= host_val.len {
            return true;
        }
        guard after > 0 && host_val[after] == ':' else { return false; }
        let pstart = after + 1;
        guard pstart > 0 && pstart <= host_val.len else { return false; }
        return validate_http_host_port(host_val[pstart..]);
    }
    return is_valid_http_host_regname(host_val);
}
