// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Network Telemetry, Microsecond Waterfall Timings, and HAR 1.2 Log Engine.
// Provides zero-allocation metrics collection across request lifecycle stages:
// Blocked -> DNS -> Connect -> SSL -> Send -> Wait (TTFB) -> Receive
// ============================================================================
// Waterfall Timings & HAR 1.2 Telemetry (client/telemetry.goose)
// ----------------------------------------------------------------------------
//   RequestTimings -> compute_total_timing_us
//   HarEntry -> try_serialize_har_entry_json / serialize_har_entry_json
//
// Usage:
//   let total_us = client::compute_total_timing_us(timings);
//   client::serialize_har_entry_json(entry, out);
// ============================================================================
namespace wing_client;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.http;
import .internal;

namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace rfc = wing_rfc;

// ---- Waterfall Timing Model ---------------------------------------------

struct RequestTimings {
    blocked_us: i64 = 0, // Queue wait time
    dns_us:     i64 = 0, // DNS lookup duration
    connect_us: i64 = 0, // TCP / UDP socket connect duration
    ssl_us:     i64 = 0, // TLS 1.3 handshake duration
    send_us:    i64 = 0, // Wire transmission duration
    wait_us:    i64 = 0, // TTFB (Time to First Byte)
    receive_us: i64 = 0, // Body download duration
}

// Computes total roundtrip duration in microseconds.
fn compute_total_timing_us(t: const RequestTimings&) -> i64 {
    var total: i64 = 0;
    const for <N, A> in fields<RequestTimings> {
        total = goose_core::add_sat_i64(total, max(t.A, 0));
    }
    return total;
}

// ---- HAR 1.2 Entry Serialization ----------------------------------------

struct HarEntry {
    started_iso8601: u8[..32]       = [],
    method:          u8[..16]       = [],
    url:             u8[..2048]     = [],
    http_version:    u8[..16]       = [],
    status:          u16            = rfc::STATUS_OK as! u16,
    status_text:     u8[..32]       = [],
    request_bytes:   i64            = 0,
    response_bytes:  i64            = 0,
    timings:         RequestTimings = RequestTimings { .. },
}

// Fallibly serializes a single HAR 1.2 entry object into `out`, leaving `out` unchanged on capacity overflow.
fn try_serialize_har_entry_json<B>(entry: const HarEntry&, out: B&) -> bool {
    var tmp: u8[..16384] = [];
    tmp.append("{\"startedDateTime\":");
    goose_core::format_json_string(tmp, entry.started_iso8601[..]);
    tmp.append(",\"time\":");
    let total_us = compute_total_timing_us(entry.timings);
    client_internal::format_us_as_ms(total_us, tmp);

    tmp.append(",\"request\":{\"method\":");
    goose_core::format_json_string(tmp, entry.method[..]);
    tmp.append(",\"url\":");
    goose_core::format_json_string(tmp, entry.url[..]);
    tmp.append(",\"httpVersion\":");
    goose_core::format_json_string(tmp, entry.http_version[..]);
    tmp.append(",\"bodySize\":");
    entry.request_bytes.format_i64_dec(tmp);
    tmp.append("}");

    tmp.append(",\"response\":{\"status\":");
    entry.status.format_i64_dec(tmp);
    tmp.append(",\"statusText\":");
    goose_core::format_json_string(tmp, entry.status_text[..]);
    tmp.append(",\"httpVersion\":");
    goose_core::format_json_string(tmp, entry.http_version[..]);
    tmp.append(",\"bodySize\":");
    entry.response_bytes.format_i64_dec(tmp);
    tmp.append("}");

    tmp.append(",\"timings\":{");
    var first = true;
    const for <N, A> in fields<RequestTimings> {
        if !first { tmp.push(','); }
        first = false;
        let key, _ = N.strip_suffix("_us");
        goose_core::format_json_key(tmp, key);
        client_internal::format_us_as_ms(entry.timings.A, tmp);
    }
    tmp.append("}}");
    return out.try_append(tmp[..]);
}

// Serializes a single entry object conforming to HTTP Archive (HAR 1.2) specification.
// Falls back to a truncated URL if `out` has insufficient capacity for the full escaped URL.
fn serialize_har_entry_json<B>(entry: const HarEntry&, out: B&) {
    if try_serialize_har_entry_json(entry, out) {
        return;
    }
    var short_entry = entry;
    let url_cap = min(short_entry.url.len, 256);
    short_entry.url.resize(url_cap);
    let _ = try_serialize_har_entry_json(short_entry, out);
}
