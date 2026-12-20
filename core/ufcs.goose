// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Universal Function Call Syntax (UFCS) method bridges for built-in slice, buffer, and integer types.
// Struct and enum types in `namespace core` (`Url`, `Time`, `Duration`, `RingBuffer`, `PipeBuffer`,
// `CorkBuffer`, `ByteCursor`, `ByteBuilder`, `WyRand`, etc.)
// resolve UFCS dot-calls directly in `namespace core` via Goose's receiver-namespace lookup (`2e2bedef`).
namespace wing_core;

import std;
import core.math;
import core.time;
import core.url;
import core.bytes;
import core.crypto;
import .ufcs_base;

namespace core = wing_core;

// ---- io stream ufcs bridges (generic buffer <B>) ---------------------------

fn ::append_u16_be<B>(out: B&, v: u16) { core::append_u16_be(out, v); }
fn ::append_u24_be<B>(out: B&, v: u32) { core::append_u24_be(out, v); }
fn ::append_u32_be<B>(out: B&, v: u32) { core::append_u32_be(out, v); }
fn ::append_u64_be<B>(out: B&, v: u64) { core::append_u64_be(out, v); }

// ---- fast query lookup bridges (const u8[:]) -------------------------------

fn ::get_query_param_fast<B>(raw_query: const u8[:], key: const u8[:], out: B&) -> core::QueryParamMatch {
    return core::get_query_param_fast(raw_query, key, out);
}

fn ::has_query_param_fast(raw_query: const u8[:], key: const u8[:]) -> bool {
    return core::has_query_param_fast(raw_query, key);
}

// ---- base64 validation bridges (const u8[:]) -------------------------------

fn ::is_valid_base64(s: const u8[:]) -> bool { return core::is_valid_base64(s); }
fn ::is_valid_base64url(s: const u8[:]) -> bool { return core::is_valid_base64url(s); }
