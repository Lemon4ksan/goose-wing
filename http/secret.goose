// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP JSON/query redaction, decoding, and struct zeroization hooks for `core::Secret<B>`.
// === Secret Redaction & Zeroization Hooks (http/secret.goose) ===
//
//   core::Secret<B> overloads for http/json_codec.goose:
//     zeroize_if_secret / encode_json_field_unredacted / decode / query hooks
//
// Usage:
//   http::zeroize_if_secret(secret_field);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import json;
import .json_codec;

namespace core = wing_core;
namespace http = wing_http;

// Fallback no-op for non-secret scalars, byte buffers, and enums.
// Quirk(goose-v2026.5-reflection): Goose v2026.5 has no type_is_struct guard (`fields<T>` errors on
// u8[..N], u8[>..], and enums) and ranks `E[..N]&` equal to `T&` (ambiguous overload). Nested
// structs containing Secret fields must define:
//   fn zeroize_if_secret(s: MyStruct&) { http::zeroize_struct_secrets(s); }
fn zeroize_if_secret<T>(_v: T&) {}

// Recursively sweeps every element of array/slice `arr` via `zeroize_field_val`.
recursive fn zeroize_array_secrets<B>(arr: B&) {
    for &x in arr {
        zeroize_field_val(x);
    }
}

// Concrete overloads beat `<T>(_v: T&)` without colliding with generic element dispatch.
recursive fn zeroize_if_secret(xs: core::Secret<u8[..16]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..24]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..32]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..48]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..64]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..96]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..128]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..256]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..512]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..1024]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..2048]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..4096]>[>..]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..16]>[..4]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..24]>[..4]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..32]>[..4]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..48]>[..4]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..64]>[..4]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..128]>[..4]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..256]>[..4]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..16]>[..8]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..32]>[..8]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..64]>[..8]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..128]>[..8]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..256]>[..8]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..32]>[..16]&) { zeroize_array_secrets(xs); }
recursive fn zeroize_if_secret(xs: core::Secret<u8[..64]>[..16]&) { zeroize_array_secrets(xs); }

// Dispatches field zeroization via receiver-namespace UFCS (`core::Secret`, `core::Opt`, `dto::*`, nested structs).
recursive fn zeroize_field_val<T>(v: T&) {
    v.zeroize_if_secret();
}

// Zeroizes a `core::Secret<B>` field in place when sweeping a DTO struct.
fn wing_core::zeroize_if_secret<B>(v: core::Secret<B>&) {
    core::zeroize(v);
}

// Recursively sweeps optional DTO values for nested secrets.
fn wing_core::zeroize_if_secret<T>(v: core::Opt<T>&) {
    http::zeroize_field_val(v.value);
}

// Sweeps every field of struct `obj` via `const for`, wiping all `Secret<B>` members recursively.
recursive fn zeroize_struct_secrets<T>(obj: T&) {
    const for <Name, Acc> in fields<T> {
        let _ = Name;
        zeroize_field_val(obj.Acc);
    }
}

// Marks `core::Secret<B>` as non-omitted in JSON/query struct serialization (serialized as `"******"`).
fn wing_core::is_omitted_json_field<B>(_v: const core::Secret<B>&) -> bool {
    return false;
}

fn wing_core::is_omitted_query_field<B>(_v: const core::Secret<B>&) -> bool {
    return false;
}

// Serializes `core::Secret<B>` as literal `"******"` so responses, logs, and diagnostics never leak secrets.
fn wing_core::json_encode<B>(_s: const core::Secret<B>&, out: u8[>..]&) {
    out.append("\"******\"");
}

// Fallback unredacted field encoder delegating to normal JSON encoding for primitives, byte buffers, and enums.
fn encode_json_field_unredacted<T>(v: const T&, out: u8[>..]&) {
    v.json_encode(out);
}

// Dispatches unredacted JSON field encoding via receiver-namespace UFCS.
fn encode_field_unredacted_val<T>(v: const T&, out: u8[>..]&) {
    v.encode_json_field_unredacted(out);
}

// Encodes raw `core::Secret<B>` bytes into outbound JSON for explicit `json_secret` client bodies.
fn wing_core::encode_json_field_unredacted<B>(v: const core::Secret<B>&, out: u8[>..]&) {
    json::format_string(out, v.val[..]);
}

// Encodes optional DTO fields cleanly inside unredacted secret request bodies.
fn wing_core::encode_json_field_unredacted<T>(v: const core::Opt<T>&, out: u8[>..]&) {
    if !v.present {
        out.append("null");
        return;
    }
    http::encode_field_unredacted_val(v.value, out);
}

// Serializes struct `obj` into outbound JSON while preserving `core::Secret<B>` values on `json_secret` requests.
//
// Example:
//   obj = LoginReq { password: core::Secret { val: "s3cr3t" } }
//   out = {"password":"s3cr3t"}
recursive fn encode_json_struct_unredacted<T>(obj: const T&, out: u8[>..]&) {
    out.push('{');
    var first = true;
    const for <Name, Acc> in fields<T> {
        if !obj.Acc.is_omitted_json_field() {
            if !first { out.push(','); }
            first = false;
            json::format_key(out, Name);
            encode_field_unredacted_val(obj.Acc, out);
        }
    }
    out.push('}');
}

// Redacts `core::Secret<S>` in URL query serialization so credentials never appear unmasked in URLs.
fn wing_core::query_format<S, B>(_s: const core::Secret<S>&, out: B&) -> bool {
    return out.try_append("******");
}

// Decodes a JSON string directly into `dst.val`, wiping any partial secret bytes on parse or capacity error.
//
// Example:
//   r positioned at `"topsecret"`, dst = core::Secret<u8[..32]> -> dst.val = "topsecret"
fn wing_core::json_decode<B>(dst: core::Secret<B>&, r: json::Reader&) {
    core::zeroize(dst);
    let ok = goose_core::read_json_string_into(r, dst.val);
    if !ok || r.error.len > 0 {
        dst.val.resize(dst.val.cap, 0);
        core::zeroize(dst);
        if r.error.len == 0 {
            json::fail(r, "secret exceeds capacity");
        }
    }
}

// Copies a raw header, path, or query token into `dst.val`, wiping on capacity overflow.
//
// Example:
//   raw = "tok123", dst = core::Secret<u8[..64]> -> returns true, dst.val = "tok123"
fn wing_core::query_parse<B>(dst: core::Secret<B>&, raw: const u8[:]) -> bool {
    core::zeroize(dst);
    guard dst.val.try_set(raw) else {
        dst.val.resize(dst.val.cap, 0);
        core::zeroize(dst);
        return false;
    }
    return true;
}
