// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for `http` (http/headers/internal.goose).
// === Header Storage Internal Helpers (http/headers/internal.goose) ===
//
//   Shared helpers for http/headers.goose (namespace wing_http_internal):
//     SipHash Bloom hash, status/header line parsing, chain rebuild,
//     in-place overwrite, 304 merge checks, and header byte sanitization
//
// Usage:
//   let h = http_internal::bloom_hash("host");
// ===
namespace wing_http_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.ufcs_base;
import core.time.sim;
import core.crypto.csprng;
import http.headers.lexical;
import http.headers.perfect_hash;
import http.headers;
import http.headers.wire_internal;

namespace core = wing_core;
namespace http = wing_http;

// ---- http/headers.goose internal helpers ----

struct BloomKeyState {
    init: bool = false,
    k0:   u64  = 0,
    k1:   u64  = 0,
}

var g_bloom_key: BloomKeyState = BloomKeyState { .. };

fn init_bloom_key() {
    let r0, ok0 = core::csprng_u64();
    let r1, ok1 = core::csprng_u64();
    let fallback = clock_ns() as! u64;
    g_bloom_key.k0 = if ok0 { r0 } else { fallback };
    g_bloom_key.k1 = if ok1 { r1 } else { goose_core::rotl64(fallback, 29) };
    g_bloom_key.init = true;
}

struct SipHashState {
    v0:   u64 = 0,
    v1:   u64 = 0,
    v2:   u64 = 0,
    v3:   u64 = 0,
    tail: u64 = 0,
}

inline fn siphash_round(s: SipHashState&) {
    s.v0 += s.v1;
    s.v1 = goose_core::rotl64(s.v1, 13);
    s.v1 ^= s.v0;
    s.v0 = goose_core::rotl64(s.v0, 32);
    s.v2 += s.v3;
    s.v3 = goose_core::rotl64(s.v3, 16);
    s.v3 ^= s.v2;
    s.v0 += s.v3;
    s.v3 = goose_core::rotl64(s.v3, 21);
    s.v3 ^= s.v0;
    s.v2 += s.v1;
    s.v1 = goose_core::rotl64(s.v1, 17);
    s.v1 ^= s.v2;
    s.v2 = goose_core::rotl64(s.v2, 32);
}

checkfree inline fn read_le_u64_lower(key: const u8[:], off: i64) -> u64 {
    return goose_core::swar_to_lower_64(goose_core::read_le_u64(key, off));
}

checkfree inline fn read_short_lower_u64(key: const u8[:]) -> u64 {
    let n = key.len;
    if n >= 4 {
        let w0 = goose_core::swar_to_lower_64(goose_core::read_le_u32(key, 0));
        let w1 = goose_core::swar_to_lower_64(goose_core::read_le_u32(key, n - 4));
        return w0 | (w1 << (((n - 4) << 3) as u32));
    }
    let b0: u64 = if n > 0 { goose_core::ascii_to_lower(key[0]) } else { 0 };
    let b1: u64 = if n > 1 { (goose_core::ascii_to_lower(key[1]) as u64) << 8 } else { 0 };
    let b2: u64 = if n > 2 { (goose_core::ascii_to_lower(key[2]) as u64) << 16 } else { 0 };
    return b0 | b1 | b2;
}

// Keyed SipHash-1-3 over ASCII-lowercased header names (DoS collision defense).
fn bloom_hash(key: const u8[:]) -> u64 {
    let sim = core::sim_rng_is_active();
    if !sim && !g_bloom_key.init { init_bloom_key(); }
    let k0: u64 = if sim { 0x0706050403020100 } else { g_bloom_key.k0 };
    let k1: u64 = if sim { 0x0f0e0d0c0b0a0908 } else { g_bloom_key.k1 };
    let n = key.len;
    var s = SipHashState {
        v0:   k0 ^ 0x736f6d6570736575,
        v1:   k1 ^ 0x646f72616e646f6d,
        v2:   k0 ^ 0x6c7967656e657261,
        v3:   k1 ^ 0x7465646279746573,
        tail: ((n & 0xFF) as u64) << 56,
    };

    let full_blocks = n >> 3;
    for blk in full_blocks {
        let m = read_le_u64_lower(key, blk << 3);
        s.v3 ^= m;
        siphash_round(s);
        s.v0 ^= m;
    }

    let rem = n & 7;
    if rem > 0 {
        if n >= 8 {
            let w = goose_core::swar_to_lower_64(goose_core::read_le_u64(key, n - 8));
            s.tail |= w >> (((8 - rem) << 3) as u32);
        } else {
            s.tail |= read_short_lower_u64(key);
        }
    }
    s.v3 ^= s.tail;
    siphash_round(s);
    s.v0 ^= s.tail;

    s.v2 ^= 0xFF;
    siphash_round(s);
    siphash_round(s);
    siphash_round(s);
    return s.v0 ^ s.v1 ^ s.v2 ^ s.v3;
}

// Defense(cl-comma-canonicalize): Replaces a validated identical comma-separated
// Content-Length list with its first decimal value so forwarding never emits the
// invalid list form (RFC 9110 §8.6).
inline fn canonical_content_length_value(
    wk_id:       http::WellKnownHeader,
    val_trimmed: const u8[:],
) -> const u8[:] {
    if wk_id != http::WellKnownHeader.ContentLength {
        return val_trimmed;
    }
    let comma = val_trimmed.index_of_byte(',');
    if comma < 0 || comma > val_trimmed.len {
        return val_trimmed;
    }
    return val_trimmed[..comma].trim_lws();
}

// Skips optional ClientCompat whitespace between header name and ':'.
//
// Example:
//   line = "icy-name : stream", name_len = 8, mode = ClientCompat -> returns 9
checkfree fn skip_compat_name_ws_to_colon(
    line:     const u8[:],
    name_len: i64,
    mode:     http::H1ResponseParseMode,
) -> i64 {
    guard mode == http::H1ResponseParseMode.ClientCompat else { return -1; }
    var col = name_len;
    let n = line.len;
    while col >= 0 && col < n && (line[col] == ' ' || line[col] == '\t') { col += 1; }
    guard col >= 0 && col < n && line[col] == ':' else { return -1; }
    return col;
}

fn link_header_entry_by_slot(
    map:       http::HeaderMap&,
    slot:      i64,
    raw_name:  const u8[:],
    hname:     u32,
    new_idx:   u8,
    spill_raw: const u8[:] = "",
) {
    if slot >= 0 && slot < 63 {
        let existing = map.inline_slots[slot & 63];
        if existing == 0xFF {
            map.inline_slots[slot & 63] = new_idx;
        } else {
            append_to_entry_chain(map, existing, new_idx);
        }
        return;
    }
    for prev_i in map.entries.len {
        let pe .= map.entries[prev_i];
        guard pe.name_hash == hname else { continue; }
        let prev_name = http::resolve_entry_name_buf(map.raw_buf[..], spill_raw, pe);
        guard prev_name.eq_ascii_fold(raw_name) else { continue; }
        append_to_entry_chain(map, prev_i as u8, new_idx);
        break;
    }
}

inline fn check_slot_framing_conflict(
    map:         http::HeaderMap&,
    slot:        i64,
    val_trimmed: const u8[:],
    is_dup_cl:   bool&,
) -> http::HeaderParseError {
    is_dup_cl = false;
    guard slot == http::SLOT_HOST || slot == http::SLOT_CONTENT_LENGTH ||
          slot == http::SLOT_TRANSFER_ENCODING else {
        return http::HeaderParseError.None;
    }
    let wk_id = http::slot_to_well_known(slot);
    return http::validate_header_framing_conflicts(map, wk_id, val_trimmed, is_dup_cl);
}

inline fn build_wire_header_entry(
    slot:           i64,
    raw_name:       const u8[:],
    name_begin_off: u16,
    name_end_off:   u16,
    val_start_off:  u16,
    val_end_off:    u16,
    final_comma:    bool,
    src_type:       u8,
) -> http::HeaderEntry {
    let is_wk = slot >= 0 && slot < 63;
    let flags = if is_wk {
        WELL_KNOWN_HEADER_FLAGS_LUT[slot & 63]
    } else {
        well_known_header_flags(http::WellKnownHeader.Unknown, raw_name)
    };
    let hname = if is_wk { WELL_KNOWN_HEADER_HASH_LUT[slot & 63] } else { http::hash_header_name(raw_name) };
    let entry_flags = if final_comma { flags | http::HEADER_FLAG_CONTAINS_COMMA } else { flags };
    return http::HeaderEntry {
        name_begin:    name_begin_off,
        name_end:      name_end_off,
        values_begin:  val_start_off,
        values_end:    val_end_off,
        next_idx:      0xFF,
        flags:         entry_flags,
        well_known_id: if is_wk { slot as u8 } else { 0xFF },
        reserved:      src_type,
        name_hash:     hname,
    };
}

// Parses a single wire header line (name: value) into HeaderMap.
//
// Example:
//   line = "Host: example.com", cursor = 0, map = HeaderMap { .. }, is_dup_cl = false
//   returns: HeaderParseError.None
fn parse_single_header_line(
    line:      const u8[:],
    cursor:    i64,
    map:       http::HeaderMap&,
    is_dup_cl: bool&,
    mode:      http::H1ResponseParseMode = http::H1ResponseParseMode.Strict,
) -> http::HeaderParseError {
    let name_len = http::scan_tchar_prefix_len(line);
    guard name_len > 0 && name_len < line.len else {
        map.valid = false;
        return http::HeaderParseError.InvalidHeaderName;
    }
    var colon_pos = name_len;
    if line[colon_pos] != ':' {
        colon_pos = skip_compat_name_ws_to_colon(line, name_len, mode);
        guard colon_pos > 0 && colon_pos < line.len else {
            map.valid = false;
            return http::HeaderParseError.InvalidHeaderName;
        }
    }
    let raw_name = line[..name_len];

    let after_colon = goose_core::add_sat_i64(colon_pos, 1);
    guard after_colon >= 0 && after_colon <= line.len else {
        map.valid = false;
        return http::HeaderParseError.InvalidHeaderValue;
    }
    let raw_val = line[after_colon..];
    let trimmed_start = raw_val.trim_lws_start();
    let lws_lead = raw_val.len - trimmed_start.len;
    let val_trimmed = trimmed_start.trim_lws_end();
    var contains_comma = false;
    guard http::scan_hdr_val_and_comma(val_trimmed, contains_comma) else {
        map.valid = false;
        return http::HeaderParseError.InvalidHeaderValue;
    }
    guard map.entries.len < 128 else {
        map.valid = false;
        return http::HeaderParseError.CapacityExceeded;
    }

    let slot = http::classify_well_known_slot(raw_name);
    let conflict_err = check_slot_framing_conflict(map, slot, val_trimmed, is_dup_cl);
    guard http::is_ok(conflict_err) else { return conflict_err; }
    guard !is_dup_cl else { return http::HeaderParseError.None; }

    let stored_val = if slot == http::SLOT_CONTENT_LENGTH {
        canonical_content_length_value(http::WellKnownHeader.ContentLength, val_trimmed)
    } else {
        val_trimmed
    };
    let final_comma = contains_comma && slot != http::SLOT_CONTENT_LENGTH;
    let val_start_off = (cursor + colon_pos + 1 + lws_lead) as u16;
    let new_entry = build_wire_header_entry(
        slot, raw_name, cursor as u16, (cursor + raw_name.len) as u16,
        val_start_off, (val_start_off + stored_val.len) as u16, final_comma, 0,
    );

    let new_idx = map.entries.len as u8;
    link_header_entry_by_slot(map, slot, raw_name, new_entry.name_hash, new_idx);
    map.entries.push(new_entry);
    map.header_contains_comma.push(final_comma);
    if slot >= 63 {
        map.bloom.add_header(raw_name);
    }
    return http::HeaderParseError.None;
}

fn append_overflow_spill_entry(
    map:         http::HeaderMap&,
    arena:       http::OverflowArena&,
    raw_name:    const u8[:],
    val_trimmed: const u8[:],
    entry:       http::HeaderEntry,
) -> http::HeaderParseError {
    guard arena.spill_entries.len < http::MAX_OVERFLOW_SPILL_ENTRIES else {
        map.valid = false;
        return http::HeaderParseError.CapacityExceeded;
    }
    var spill_entry = entry;
    if spill_entry.reserved != http::HEADER_SRC_ARENA {
        let needed = goose_core::add_sat_i64(raw_name.len, val_trimmed.len);
        guard goose_core::add_sat_i64(arena.spill_raw.len, needed) <= http::MAX_OVERFLOW_RAW_BYTES else {
            map.valid = false;
            return http::HeaderParseError.CapacityExceeded;
        }
        let nb = arena.spill_raw.len as u16;
        arena.spill_raw.append(raw_name);
        let ne = arena.spill_raw.len as u16;
        arena.spill_raw.append(val_trimmed);
        let ve = arena.spill_raw.len as u16;
        spill_entry.name_begin = nb;
        spill_entry.name_end = ne;
        spill_entry.values_begin = ne;
        spill_entry.values_end = ve;
        spill_entry.reserved = http::HEADER_SRC_ARENA;
    }
    arena.spill_entries.push(spill_entry);
    return http::HeaderParseError.None;
}

// Parses a single wire header line into HeaderMap or OverflowArena.
//
// Example:
//   line = "Host: example.com", cursor = 0, src_type = HEADER_SRC_STACK
//   returns: HeaderParseError.None
fn parse_single_overflow_header_line(
    line:      const u8[:],
    cursor:    i64,
    map:       http::HeaderMap&,
    arena:     http::OverflowArena&,
    src_type:  u8,
    is_dup_cl: i32&,
) -> http::HeaderParseError {
    is_dup_cl = 0;
    let name_len = http::scan_tchar_prefix_len(line);
    guard name_len > 0 && name_len < line.len && line[name_len] == ':' else {
        map.valid = false;
        return http::HeaderParseError.InvalidHeaderName;
    }
    let colon_pos = name_len;
    let raw_name = line[..name_len];

    let val_start = colon_pos + 1;
    guard val_start >= 0 && val_start <= line.len else {
        map.valid = false;
        return http::HeaderParseError.InvalidHeaderValue;
    }
    let raw_val = line[val_start..];
    let trimmed_start = raw_val.trim_lws_start();
    let lws_lead = raw_val.len - trimmed_start.len;
    let val_trimmed = trimmed_start.trim_lws_end();
    var contains_comma = false;
    guard http::scan_hdr_val_and_comma(val_trimmed, contains_comma) else {
        map.valid = false;
        return http::HeaderParseError.InvalidHeaderValue;
    }

    let wk_id = http::classify_well_known_header(raw_name);
    var dup_cl_bool = false;
    let conflict_err = http::validate_header_framing_conflicts_spill(map, wk_id, val_trimmed, dup_cl_bool, arena);
    guard http::is_ok(conflict_err) else { return conflict_err; }

    if dup_cl_bool {
        is_dup_cl = 1;
        return http::HeaderParseError.None;
    }

    let stored_val = canonical_content_length_value(wk_id, val_trimmed);
    let final_comma = if wk_id == http::WellKnownHeader.ContentLength {
        false
    } else {
        contains_comma
    };
    let name_begin_off = cursor as u16;
    let name_end_off = (cursor + colon_pos) as u16;

    let val_start_off = (cursor + colon_pos + 1 + lws_lead) as u16;
    let val_end_off = (val_start_off + stored_val.len) as u16;

    let flags = well_known_header_flags(wk_id, raw_name);
    let hname = well_known_header_hash(wk_id, raw_name);
    let entry_flags = if final_comma { flags | http::HEADER_FLAG_CONTAINS_COMMA } else { flags };

    let new_entry = http::HeaderEntry {
        name_begin:   name_begin_off,
        name_end:     name_end_off,
        values_begin: val_start_off,
        values_end:   val_end_off,
        next_idx:     0xFF,
        flags:        entry_flags,
        well_known_id: if wk_id != http::WellKnownHeader.Unknown {
            http::well_known_to_slot(wk_id) as u8
        } else {
            0xFF
        },
        reserved:  src_type,
        name_hash: hname,
    };

    if map.entries.len < 128 && arena.spill_entries.len == 0 {
        let new_idx = map.entries.len as u8;
        link_header_entry(map, wk_id, raw_name, hname, new_idx, arena.spill_raw[..]);
        map.entries.push(new_entry);
        map.header_contains_comma.push(final_comma);
        if wk_id == http::WellKnownHeader.Unknown {
            map.bloom.add_header(raw_name);
        }
        return http::HeaderParseError.None;
    }
    let spill_err = append_overflow_spill_entry(map, arena, raw_name, stored_val, new_entry);
    if spill_err == http::HeaderParseError.None {
        map.bloom.add_header(raw_name);
    }
    return spill_err;
}

fn process_header_line(
    raw_buf:         const u8[:],
    cursor:          i64,
    line_end:        i64,
    allow_obs_fold:  bool,
    map:             http::HeaderMap&,
    is_first_header: bool&,
    prev_was_dup_cl: bool&,
    mode:            http::H1ResponseParseMode = http::H1ResponseParseMode.Strict,
) -> http::HeaderParseError {
    guard cursor >= 0 && cursor <= line_end && line_end <= raw_buf.len else {
        map.valid = false;
        return http::HeaderParseError.MalformedStatusLine;
    }
    let line = raw_buf[cursor..line_end];
    let is_lead_ws = line.len == 0 || line[0] == ' ' || line[0] == '\t';
    if is_lead_ws {
        if is_line_whitespace_only(line) {
            map.valid = false;
            return http::HeaderParseError.WhitespaceOnlyLine;
        }
        if prev_was_dup_cl {
            map.valid = false;
            return http::HeaderParseError.ObsFoldForbidden;
        }
        let policy = http::ObsFoldPolicy { is_first_header: is_first_header, allow_obs_fold: allow_obs_fold };
        let fold_err = handle_obs_fold(line, policy, map);
        guard http::is_ok(fold_err) else { return fold_err; }
    } else {
        var is_dup_cl = false;
        let line_err = parse_single_header_line(line, cursor, map, is_dup_cl, mode);
        guard http::is_ok(line_err) else { return line_err; }
        if is_dup_cl {
            prev_was_dup_cl = true;
        } else {
            prev_was_dup_cl = false;
            is_first_header = false;
        }
    }
    return http::HeaderParseError.None;
}

// Iterates and parses headers from active_buf into map or arena.
//
// Example:
//   active_buf = "Host: api\r\n\r\n", src_type = HEADER_SRC_STACK
//   returns: HeaderParseError.None
fn parse_overflow_headers_loop(
    active_buf:     const u8[:],
    src_type:       u8,
    map:            http::HeaderMap&,
    arena:          http::OverflowArena&,
    allow_obs_fold: bool,
) -> http::HeaderParseError {
    var cursor: i64 = 0;
    let buf_len = active_buf.len;
    var is_first_header = true;
    var prev_was_dup_cl = false;
    var finished = false;
    defer if !finished { map.valid = false; };

    while cursor < buf_len {
        let pos = cursor;
        guard pos >= 0 && pos < active_buf.len else { break; }
        let b0 = active_buf[pos];
        if b0 == '\r' || b0 == '\n' {
            let next_pos = pos + 1;
            if b0 == '\r' && next_pos >= 0 && next_pos < active_buf.len && active_buf[next_pos] == '\n' {
                cursor += 2;
                break;
            }
            return http::HeaderParseError.InvalidHeaderValue;
        }
        let line_end = http::find_line_end_idx(active_buf, pos);
        guard line_end >= pos && line_end <= active_buf.len else { return http::HeaderParseError.InvalidHeaderValue; }
        let line = active_buf[pos..line_end];
        let is_lead_ws = line.len == 0 || b0 == ' ' || b0 == '\t';
        if is_lead_ws {
            if is_line_whitespace_only(line) { return http::HeaderParseError.WhitespaceOnlyLine; }
            if prev_was_dup_cl { return http::HeaderParseError.ObsFoldForbidden; }
            let policy = http::ObsFoldPolicy { is_first_header: is_first_header, allow_obs_fold: allow_obs_fold };
            let fold_err = handle_obs_fold(line, policy, map, arena);
            guard http::is_ok(fold_err) else { return fold_err; }
        } else {
            var is_dup_cl: i32 = 0;
            let line_err = parse_single_overflow_header_line(line, cursor, map, arena, src_type, is_dup_cl);
            guard http::is_ok(line_err) else { return line_err; }
            if is_dup_cl != 0 {
                prev_was_dup_cl = true;
            } else {
                prev_was_dup_cl = false;
                is_first_header = false;
            }
        }
        guard http::advance_crlf(active_buf, cursor, line_end, false) else {
            return http::HeaderParseError.InvalidHeaderValue;
        }
    }

    guard cursor == buf_len else { return http::HeaderParseError.InvalidHeaderValue; }
    finished = true;
    map.valid = true;
    return http::HeaderParseError.None;
}

// Parses an HTTP status line into major/minor versions and status code.
//
// RFC 9112 Section 4: Status Line - reason-phrase = 1*( HTAB / SP / VCHAR / obs-text )
checkfree inline fn is_valid_reason_phrase(s: const u8[:]) -> bool {
    for b in s {
        guard http::is_valid_header_value_byte(b) else { return false; }
    }
    return true;
}

// Parses an ICY Shoutcast compatibility status line (`ICY 200 OK`) into HTTP/1.0 status fields.
//
// Example:
//   status_line = "ICY 200 OK"
//   returns: HeaderParseError.None, major = 1, minor = 0, code = 200
fn parse_icy_status_line(
    status_line: const u8[:],
    major:       i32&,
    minor:       i32&,
    code:        i32&,
) -> http::HeaderParseError {
    guard status_line.len >= 4 else { return http::HeaderParseError.MalformedStatusLine; }
    let sc_slice = status_line[4..].trim_lws_start();
    guard sc_slice.len >= 3 && (sc_slice.len == 3 || sc_slice[3] == ' ') else {
        return http::HeaderParseError.MalformedStatusLine;
    }
    let sc_val, ok_sc = sc_slice[..3].parse_i32_dec();
    let reason_off = min<i64>(4, sc_slice.len);
    guard ok_sc && sc_val >= 100 && sc_val <= 599 &&
          is_valid_reason_phrase(sc_slice[reason_off..]) else {
        return http::HeaderParseError.MalformedStatusLine;
    }
    major = 1;
    minor = 0;
    code = sc_val;
    return http::HeaderParseError.None;
}

// Example:
//   status_line = "HTTP/1.1 200 OK"
//   returns: HeaderParseError.None, major = 1, minor = 1, code = 200
fn parse_http_status_line(
    status_line: const u8[:],
    major:       i32&,
    minor:       i32&,
    code:        i32&,
    mode:        http::H1ResponseParseMode = http::H1ResponseParseMode.Strict,
) -> http::HeaderParseError {
    if mode == http::H1ResponseParseMode.ClientCompat &&
       status_line.len >= 7 &&
       status_line[..4].eq_ascii_fold("ICY ") {
        return parse_icy_status_line(status_line, major, minor, code);
    }

    let min_len: i64 = if mode == http::H1ResponseParseMode.ClientCompat { 12 } else { 13 };
    guard status_line.len >= min_len && status_line[..5] == "HTTP/" else {
        return http::HeaderParseError.MalformedStatusLine;
    }

    let maj_v, ok_maj = status_line[5..6].parse_i32_dec();
    let min_v, ok_min = status_line[7..8].parse_i32_dec();
    guard status_line[6] == '.' && ok_maj && ok_min && status_line[8] == ' ' else {
        return http::HeaderParseError.MalformedStatusLine;
    }

    var sp_idx: i64 = 9;
    if mode != http::H1ResponseParseMode.ClientCompat {
        guard status_line.len >= 13 && status_line[12] == ' ' else {
            return http::HeaderParseError.MalformedStatusLine;
        }
    } else {
        let slen = status_line.len;
        while sp_idx < slen && status_line[sp_idx] == ' ' {
            sp_idx += 1;
        }
        let sc_end_chk = sp_idx + 3;
        guard sc_end_chk <= slen && (sc_end_chk == slen || status_line[sc_end_chk] == ' ') else {
            return http::HeaderParseError.MalformedStatusLine;
        }
    }

    let sc_end = sp_idx + 3;
    guard sp_idx >= 0 && sc_end <= status_line.len else {
        return http::HeaderParseError.MalformedStatusLine;
    }
    let sc_val, ok_sc = status_line[sp_idx..sc_end].parse_i32_dec();
    let reason_off = min<i64>(goose_core::add_sat_i64(sp_idx, 4), status_line.len);
    guard reason_off >= 0 && reason_off <= status_line.len &&
          ok_sc && sc_val >= 100 && sc_val <= 599 &&
          is_valid_reason_phrase(status_line[reason_off..]) else {
        return http::HeaderParseError.MalformedStatusLine;
    }

    major = maj_v;
    minor = min_v;
    code = sc_val;
    return http::HeaderParseError.None;
}

checkfree inline fn skip_single_preamble_empty_line(raw: const u8[:]) -> i64 {
    if raw.len >= 2 && raw[0] == '\r' && raw[1] == '\n' {
        return 2;
    }
    if raw.len >= 1 && raw[0] == '\n' {
        return 1;
    }
    return 0;
}

fn connection_val_has_token(val: const u8[:], target_name: const u8[:]) -> bool {
    var tok = goose_core::make_byte_tokenizer(val, ',');
    loop {
        let raw_tok, ok = goose_core::token_next(tok);
        guard ok else { break; }
        let token = raw_tok.trim_lws();
        if token.len > 0 && token.eq_ascii_fold(target_name) {
            return true;
        }
    }
    return false;
}

fn find_entry_in_entries(
    entries:   const http::HeaderEntry[:],
    stack_raw: const u8[:],
    spill_raw: const u8[:],
    name:      const u8[:],
    hname:     u32,
) -> const u8[:], bool {
    for &entry in entries {
        if entry.name_hash == hname {
            let entry_name = http::resolve_entry_name_buf(stack_raw, spill_raw, entry);
            if entry_name.eq_ascii_fold(name) {
                return http::resolve_entry_value_buf(stack_raw, spill_raw, entry), true;
            }
        }
    }
    return "", false;
}

fn calc_entry_match_bytes(raw: const u8[:], e: const http::HeaderEntry&, name: const u8[:]) -> i64 {
    let nb: i64 = e.name_begin;
    let ne: i64 = e.name_end;
    let vb: i64 = e.values_begin;
    let ve: i64 = e.values_end;
    guard e.reserved == http::HEADER_SRC_STACK && nb >= 0 && nb <= ne && ne <= raw.len &&
          vb >= 0 && vb <= ve else {
        return -1;
    }
    let ename = raw[nb..ne];
    guard ename.eq_ascii_fold(name) else { return -1; }
    return (ne - nb) + (ve - vb);
}

fn can_insert_header(map: const http::HeaderMap&, name: const u8[:], value: const u8[:]) -> bool {
    let trimmed = value.trim_lws();
    let needed = name.len + trimmed.len;
    let hname = http::hash_header_name(name);
    var matching = 0;
    var reclaimed: i64 = 0;
    for &e in map.entries {
        if e.name_hash == hname {
            let b = calc_entry_match_bytes(map.raw_buf[..], e, name);
            if b >= 0 {
                matching += 1;
                reclaimed += b;
            }
        }
    }
    guard (map.entries.len - matching + 1) <= 128 else { return false; }
    return (map.raw_buf.len - reclaimed + needed) <= 8192;
}

fn try_overwrite_single_header_in_place(
    map:          http::HeaderMap&,
    name:         const u8[:],
    trimmed:      const u8[:],
    is_sensitive: bool,
) -> bool {
    let idx = find_first_header_index(map, "", name);
    guard idx >= 0 && idx < map.entries.len else { return false; }
    let e = map.entries[idx];
    guard e.next_idx == 0xFF && e.reserved == http::HEADER_SRC_STACK else { return false; }
    let old_val_begin = e.values_begin;
    let old_val_end = e.values_end;
    let vb = old_val_begin as i64;
    let ve = old_val_end as i64;
    guard vb >= 0 && vb <= ve && ve <= map.raw_buf.len && idx < map.header_contains_comma.len else {
        return false;
    }
    let old_len = ve - vb;
    let new_end = goose_core::add_sat_i64(vb, trimmed.len);
    guard trimmed.len <= old_len && new_end >= vb && new_end <= map.raw_buf.len else { return false; }

    map.raw_buf[vb..new_end].copy_from(trimmed);
    let new_val_end = old_val_begin + (trimmed.len as u16);
    map.entries[idx].values_end = new_val_end;

    let contains_comma = trimmed.contains_byte(',');
    map.header_contains_comma[idx] = contains_comma;
    if contains_comma {
        map.entries[idx].flags |= http::HEADER_FLAG_CONTAINS_COMMA;
    } else {
        map.entries[idx].flags &= ~http::HEADER_FLAG_CONTAINS_COMMA;
    }
    if is_sensitive || http::is_heuristic_sensitive_header(name) {
        map.entries[idx].flags |= http::HEADER_FLAG_SENSITIVE;
    }

    let shrink_delta = old_val_end - new_val_end;
    if shrink_delta > 0 {
        http::shift_raw_buf_left(map, old_val_end, shrink_delta);
    }
    return true;
}

checkfree inline fn needs_header_byte_sanitization(s: const u8[:]) -> bool {
    let n = s.len;
    var i: i64 = 0;
    while i >= 0 && i <= n - 8 {
        if goose_core::swar_has_ctl_or_del(goose_core::read_le_u64(s, i)) { break; }
        i += 8;
    }
    while i >= 0 && i < n {
        let b = s[i];
        if b == '\r' || b == '\n' || b == 0 { return true; }
        i += 1;
    }
    return false;
}

fn append_header_chain_tail(map: http::HeaderMap&, start_idx: i64, idx_u8: u8) {
    let entry_count = map.entries.len;
    var cur = start_idx;
    while cur >= 0 && cur < entry_count && map.entries[cur].next_idx != 0xFF {
        cur = map.entries[cur].next_idx;
    }
    if cur >= 0 && cur < entry_count {
        map.entries[cur].next_idx = idx_u8;
    }
}

fn prev_matches_custom_entry(
    map:              const http::HeaderMap&,
    prev_i:           i64,
    hname:            u32,
    name_i:           const u8[:],
    unresolved_arena: bool,
    spill_raw:        const u8[:],
) -> bool {
    guard prev_i >= 0 && prev_i < map.entries.len else { return false; }
    guard map.entries[prev_i].name_hash == hname else { return false; }
    if unresolved_arena {
        return map.entries[prev_i].reserved == http::HEADER_SRC_ARENA;
    }
    let name_p = http::resolve_entry_name_buf(map.raw_buf[..], spill_raw, map.entries[prev_i]);
    return name_p.len > 0 && name_p.eq_ascii_fold(name_i);
}

fn link_custom_header_chain_entry(
    map:       http::HeaderMap&,
    i:         i64,
    spill_raw: const u8[:],
) {
    guard i >= 0 && i < map.entries.len else { return; }
    let idx_u8 = i as u8;
    let hname = map.entries[i].name_hash;
    let name_i = http::resolve_entry_name_buf(map.raw_buf[..], spill_raw, map.entries[i]);
    let unresolved_arena = name_i.len == 0 && map.entries[i].reserved == http::HEADER_SRC_ARENA;
    guard name_i.len > 0 || unresolved_arena else { return; }
    for prev_i in i {
        if prev_matches_custom_entry(map, prev_i, hname, name_i, unresolved_arena, spill_raw) {
            append_header_chain_tail(map, prev_i, idx_u8);
            break;
        }
    }
}

fn rebuild_inline_slots_and_chains(
    map:       http::HeaderMap&,
    spill_raw: const u8[:] = "",
) {
    map.inline_slots = [0xFF; 64];
    for i in map.entries.len {
        map.entries[i].next_idx = 0xFF;
    }
    for i in map.entries.len {
        let idx_u8 = i as u8;
        let wk = map.entries[i].well_known_id;
        if wk != 0xFF && (wk as i64) < 64 {
            let slot = (wk as i64) & 63;
            let first = map.inline_slots[slot];
            if first == 0xFF {
                map.inline_slots[slot] = idx_u8;
                continue;
            }
            append_header_chain_tail(map, first, idx_u8);
            continue;
        }
        link_custom_header_chain_entry(map, i, spill_raw);
    }
}

// Resolves the entry index of the first header matching name.
fn find_first_header_index(
    map:  const http::HeaderMap&,
    raw:  const u8[:],
    name: const u8[:],
) -> i64 {
    let slot = http::classify_well_known_slot(name);
    if slot < 63 {
        let first = map.inline_slots[slot & 63];
        if first != 0xFF && first < map.entries.len {
            return first;
        }
        return -1;
    }

    guard !map.bloom.is_empty() && map.bloom.might_have_header(name) else { return -1; }
    let hname = http::hash_header_name(name);
    for i in map.entries.len {
        let e .= map.entries[i];
        guard e.name_hash == hname else { continue; }
        let ename = http::resolve_entry_name_buf(map.raw_buf[..], raw, e);
        if ename.len > 0 && ename.eq_ascii_fold(name) {
            return i;
        }
    }
    return -1;
}

fn append_folded_header_values(
    map:       const http::HeaderMap&,
    start_idx: i64,
    entry:     const http::HeaderEntry&,
    name:      const u8[:],
    visited:   bool[128]&,
    out:       u8[>..]&,
) {
    var first = true;
    // RFC 6265 Section 5.4: The Cookie Header - Join multiple Cookie fields with "; "
    let sep: const u8[:] = if name.eq_ascii_fold("cookie") { "; " } else { ", " };
    for j in start_idx..map.entries.len {
        let other .= map.entries[j];
        guard other.name_hash == entry.name_hash else { continue; }
        let other_name = http::entry_name(map, other);
        guard other_name.len > 0 && other_name.eq_ascii_fold(name) else { continue; }
        if !first {
            out.append(sep);
        }
        first = false;
        let val = http::entry_value(map, other);
        out.append(val);
        visited[j] = true;
    }
}

fn should_update_header_304(entry_flags: u8, name: const u8[:]) -> bool {
    // RFC 9110 Section 15.4.5, RFC 9111 Section 3.2 & Chromium HttpResponseHeaders::ShouldUpdateHeader
    // Never update cookies, auth challenges, security state, or hop-by-hop headers
    let blocked_flags = http::HEADER_FLAG_COOKIE_STATE | http::HEADER_FLAG_CHALLENGE |
        http::HEADER_FLAG_SECURITY_STATE | http::HEADER_FLAG_NON_CACHEABLE;
    if (entry_flags & blocked_flags) != 0 {
        return false;
    }
    if name.eq_ascii_fold("content-range") ||
       name.eq_ascii_fold("content-length") ||
       name.eq_ascii_fold("content-encoding") ||
       name.eq_ascii_fold("content-type") ||
       name.eq_ascii_fold("content-md5") ||
       name.eq_ascii_fold("content-language") ||
       name.eq_ascii_fold("content-location") {
        return false;
    }
    return true;
}

// Checks whether `buf[cursor]` starts an empty CRLF/LF header-block terminator.
// Returns 1 if terminated (advancing `cursor`), 0 if regular header line, -1 on bare CR.
//
// Example:
//   buf = "\r\n", cursor = 0
//   returns: 1, cursor = 2
inline fn consume_empty_header_terminator(buf: const u8[:], cursor: i64&) -> i32 {
    let cur = cursor;
    guard cur >= 0 && cur < buf.len else { return 0; }
    let b = buf[cur];
    if b == '\r' {
        let next_idx = cur + 1;
        if next_idx >= 0 && next_idx < buf.len && buf[next_idx] == '\n' {
            cursor = cur + 2;
            return 1;
        }
        return -1;
    }
    if b == '\n' {
        return -1;
    }
    return 0;
}

// Parses a pre-validated (NUL-free) HTTP/1.x header block into an already-reset `HeaderMap`.
//
// Example:
//   raw_input = "Host: example.com\r\nContent-Length: 0\r\n\r\n", map = HeaderMap { .. }
//   returns: HeaderParseError.None, populates map.entries
fn parse_headers_body_validated(
    raw_input:      const u8[:],
    map:            http::HeaderMap&,
    allow_obs_fold: bool,
    mode:           http::H1ResponseParseMode,
) -> http::HeaderParseError {
    defer if !map.valid {
        http::reset_for_keep_alive(map);
        map.valid = false;
    };
    guard raw_input.len > 0 else { return http::HeaderParseError.EmptyInput; }
    guard map.raw_buf.try_append(raw_input) else { return http::HeaderParseError.CapacityExceeded; }

    var cursor: i64 = 0;
    let buf_len = map.raw_buf.len;
    var is_first_header = true;
    var prev_was_dup_cl = false;

    while cursor < buf_len {
        let term = consume_empty_header_terminator(map.raw_buf[..], cursor);
        if term != 0 {
            if term < 0 { return http::HeaderParseError.InvalidHeaderValue; }
            break;
        }

        let line_end = http::find_line_end_idx(map.raw_buf[..], cursor);
        let line_err = process_header_line(
            map.raw_buf[..], cursor, line_end, allow_obs_fold, map, is_first_header, prev_was_dup_cl, mode,
        );
        guard http::is_ok(line_err) else { return line_err; }
        guard http::advance_crlf(
            map.raw_buf[..], cursor, line_end, mode != http::H1ResponseParseMode.Strict,
        ) else {
            return http::HeaderParseError.InvalidHeaderValue;
        }
    }

    guard cursor == buf_len else { return http::HeaderParseError.InvalidHeaderValue; }
    map.valid = true;
    return http::HeaderParseError.None;
}

// Defense(header-crlf-strip): Strips CR, LF, and NUL from header names and values before
// insertion to prevent response/request splitting (RFC 9110 Section 5.5).
fn set_header_sanitized(map: http::HeaderMap&, name: const u8[:], value: const u8[:], is_sensitive: bool) {
    var clean_name: u8[..128]  = [];
    var clean_val:  u8[..4096] = [];
    http::sanitize_header_bytes(name, clean_name);
    http::sanitize_header_bytes(value, clean_val);
    guard clean_name.len > 0 else { return; }
    let _ = http::set_or_replace(map, clean_name[..], clean_val[..], is_sensitive);
}
