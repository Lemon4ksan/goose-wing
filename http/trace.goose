// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// W3C Trace Context (RFC 9239 / W3C Recommendation 23 November 2021).
// Provides zero-heap parsing, validation, and generation of `traceparent`
// and `tracestate` distributed tracing headers.
// === W3C Trace Context Codec (http/trace.goose) ===
//
//   traceparent <-> parse_traceparent / format_traceparent / new_traceparent
//   tracestate <-> parse_tracestate / format_tracestate / tracestate_{get,set}
//
// Usage:
//   let tp, ok = http::parse_traceparent(raw_tp);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import http.meta_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;

// ---- traceparent model & invariants -------------------------------------

struct Traceparent {
    version:     u8     = 0,
    trace_id:    u8[16] = [0; 16],
    parent_id:   u8[8]  = [0; 8],
    trace_flags: u8     = 1,
    valid:       bool   = false,
}

// Bitmask flags for trace_flags (Section 3.2.2)
const TRACE_FLAG_NONE:    u8 = 0x00;
const TRACE_FLAG_SAMPLED: u8 = 0x01; // Bit 0: parent recorded / sampled

// Parses 2 hex characters into a u8.
//
// Example:
//   src = "002a", offset = 2
//   returns: 42, ok = true
fn parse_hex_u8(src: const u8[:], offset: i64) -> u8, bool {
    guard offset >= 0 && offset <= src.len - 2 else { return 0, false; }
    let next_off = offset + 1;
    guard next_off >= 0 && next_off < src.len else { return 0, false; }
    let h0 = http_internal::hex_val(src[offset]);
    let h1 = http_internal::hex_val(src[next_off]);
    guard h0 >= 0 && h1 >= 0 else { return 0, false; }
    return ((h0 << 4) | h1) as u8, true;
}

// Parses raw `traceparent` header string conforming to W3C Section 3.2:
// format: version(2)-traceid(32)-parentid(16)-traceflags(2)
// Example: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 (55 chars)
fn parse_traceparent(raw: const u8[:]) -> Traceparent, bool {
    var tp = Traceparent { .. };
    guard raw.len >= 55 else { return tp, false; }

    // 1. Version (2 hex chars)
    let ver, ok_ver = parse_hex_u8(raw, 0);
    guard ok_ver else { return tp, false; }
    guard ver != 0xFF else { return tp, false; } // 0xFF is explicitly forbidden by W3C Section 3.2.1

    // If version is 0x00, length MUST be exactly 55 characters
    if ver == 0 {
        guard raw.len == 55 else { return tp, false; }
    }

    // Delimiter 1
    guard raw[2] == '-' else { return tp, false; }

    // 2. Trace ID (32 hex chars -> 16 bytes)
    var all_zero_trace = true;
    for i in 16 {
        let b, ok_b = parse_hex_u8(raw, 3 + i * 2);
        guard ok_b else { return tp, false; }
        if b != 0 { all_zero_trace = false; }
        tp.trace_id[i] = b;
    }
    // Trace ID all zeros is strictly invalid per W3C Section 3.2.2
    guard !all_zero_trace else { return tp, false; }

    // Delimiter 2
    guard raw[35] == '-' else { return tp, false; }

    // 3. Parent ID (16 hex chars -> 8 bytes)
    var all_zero_parent = true;
    for i in 8 {
        let b, ok_b = parse_hex_u8(raw, 36 + i * 2);
        guard ok_b else { return tp, false; }
        if b != 0 { all_zero_parent = false; }
        tp.parent_id[i] = b;
    }
    // Parent ID all zeros is strictly invalid per W3C Section 3.2.3
    guard !all_zero_parent else { return tp, false; }

    // Delimiter 3
    guard raw[52] == '-' else { return tp, false; }

    // 4. Trace Flags (2 hex chars -> 1 byte)
    let flags, ok_flags = parse_hex_u8(raw, 53);
    guard ok_flags else { return tp, false; }

    // Forward compatibility for future versions (ver > 0)
    if raw.len > 55 {
        guard ver > 0 else { return tp, false; }
        guard raw[55] == '-' else { return tp, false; }
    }

    tp.version = ver;
    tp.trace_flags = flags;
    tp.valid = true;
    return tp, true;
}

// Formats a Traceparent struct into the standard 55-byte wire string.
// Returns `false` without mutating `out` if `out` cannot hold all 55 bytes.
fn format_traceparent<B>(tp: const Traceparent&, out: B&) -> bool {
    var tmp: u8[..64] = [];
    goose_core::format_u8_hex(tp.version, tmp);
    guard tmp.try_push('-') else { return false; }
    for b in tp.trace_id {
        goose_core::format_u8_hex(b, tmp);
    }
    guard tmp.try_push('-') else { return false; }
    for b in tp.parent_id {
        goose_core::format_u8_hex(b, tmp);
    }
    guard tmp.try_push('-') else { return false; }
    goose_core::format_u8_hex(tp.trace_flags, tmp);
    return out.try_append(tmp[..]);
}

// Constructs a new valid Traceparent
fn new_traceparent(trace_id: const u8[16]&, parent_id: const u8[8]&, sampled: bool = true) -> Traceparent {
    return Traceparent {
        version:     0,
        trace_id:    trace_id,
        parent_id:   parent_id,
        trace_flags: if sampled { TRACE_FLAG_SAMPLED } else { TRACE_FLAG_NONE },
        valid:       true,
    };
}

inline fn traceparent_is_sampled(tp: const Traceparent&) -> bool {
    return (tp.trace_flags & TRACE_FLAG_SAMPLED) != 0;
}

// ---- tracestate model & parsing -----------------------------------------

struct TracestateMember {
    key: u8[..256] = [],
    val: u8[..256] = [],
}

struct Tracestate {
    members: TracestateMember[..32] = [],
    valid:   bool                   = false,
}

// Value validation conforming to W3C Section 3.3.1.2:
// 0..255 nblk-chr / chr followed by 1 nblk-chr (0x21..0x7E excluding ',' and '=')
fn is_valid_tracestate_val(val: const u8[:]) -> bool {
    guard val.len >= 1 && val.len <= 256 else { return false; }
    guard val[val.len - 1] != ' ' else { return false; }
    for b in val {
        guard b >= 0x20 && b <= 0x7E && b != ',' && b != '=' else { return false; }
    }
    return true;
}

// Parses W3C `tracestate` header: comma-separated list of key=val pairs.
//
// Example:
//   raw = "rojo=1,congo=2"
//   returns: ts with 2 members, ok = true
fn parse_tracestate(raw: const u8[:]) -> Tracestate, bool {
    var ts = Tracestate { .. };
    var cursor: i64 = 0;
    let limit = raw.len;

    while cursor < limit {
        let rem_pos = cursor;
        guard rem_pos >= 0 && rem_pos < raw.len else { break; }
        let rem = raw[rem_pos..];
        let trimmed_lead = rem.trim_lws_start();
        cursor += rem.len - trimmed_lead.len;
        let tok_pos = cursor;
        guard tok_pos >= 0 && tok_pos < raw.len else { break; }
        if raw[tok_pos] == ',' {
            cursor++;
            continue;
        }

        var eq_pos:    i64 = -1;
        var comma_pos: i64 = -1;
        http_internal::find_tracestate_entry_bounds(raw, tok_pos, eq_pos, comma_pos);

        let entry_end = if comma_pos >= 0 { comma_pos } else { limit };
        let val_start = eq_pos + 1;
        guard eq_pos > tok_pos &&
              eq_pos <= entry_end &&
              val_start >= 0 &&
              val_start <= entry_end &&
              entry_end <= raw.len else {
            return ts, false;
        }

        let k_raw = raw[tok_pos..eq_pos];
        let v_raw = raw[val_start..entry_end].trim_lws_end();

        guard http_internal::is_valid_tracestate_key(k_raw) else { return ts, false; }
        guard is_valid_tracestate_val(v_raw) else { return ts, false; }

        for &m in ts.members {
            guard m.key[..] != k_raw else { return ts, false; }
        }

        var member = TracestateMember { .. };
        guard member.key.try_append(k_raw) &&
              member.val.try_append(v_raw) &&
              ts.members.try_push(member) else {
            return ts, false;
        }

        cursor = if comma_pos >= 0 { comma_pos + 1 } else { limit };
    }

    ts.valid = true;
    return ts, true;
}

// Formats a Tracestate into a comma-separated wire string.
// Rolls back `out` to its entry length if capacity is exceeded.
fn format_tracestate<B>(ts: const Tracestate&, out: B&) {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    for &m, i in ts.members {
        if i > 0 {
            guard out.try_push(',') else { return; }
        }
        guard out.try_append(m.key[..]) &&
              out.try_push('=') &&
              out.try_append(m.val[..]) else {
            return;
        }
    }
    committed = true;
}

// Looks up a value in Tracestate by key
fn tracestate_get(ts: const Tracestate&, key: const u8[:]) -> const u8[:] {
    for &m in ts.members {
        if m.key[..] == key {
            return m.val[..];
        }
    }
    return "";
}

// Updates or prepends a key-value pair per W3C Section 3.3 (most recent at the front)
fn tracestate_set(ts: Tracestate&, key: const u8[:], val: const u8[:]) -> bool {
    guard http_internal::is_valid_tracestate_key(key) && is_valid_tracestate_val(val) else { return false; }

    // Find and remove existing key if present
    var existing_idx: i64 = -1;
    for &m, i in ts.members {
        if m.key[..] == key {
            existing_idx = i;
            break;
        }
    }

    var new_members: TracestateMember[..32] = [];
    var new_item = TracestateMember { .. };
    guard new_item.key.try_append(key) && new_item.val.try_append(val) else { return false; }
    new_members.push(new_item);

    for &m, i in ts.members {
        if i != existing_idx && new_members.len < 32 {
            new_members.push(m);
        }
    }

    ts.members = new_members;
    ts.valid = true;
    return true;
}
