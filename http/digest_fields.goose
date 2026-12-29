// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9530 Digest Fields for HTTP (obsoleting RFC 3230 and RFC 5843).
// Defines Content-Digest and Repr-Digest headers using RFC 8941 Structured Fields
// Dictionary syntax with byte sequences (:base64:) for sha-256 and sha-512.
// === HTTP Digest Fields (http/digest_fields.goose, RFC 9530) ===
//
//   Request/Response body -> set_{content,repr}_digest / format_digest_field_value
//   Wire headers -> verify_{request,response}_{content,repr}_digest
//   Chunked stream -> begin/update/finish_streaming_digest & HashingSink
//
// Usage:
//   let ok = http::set_content_digest(req, "sha-256");
//   let valid = http::verify_request_content_digest(req);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .request;
import .response;
import .headers;
import http.headers.chunked_fsm;
import .sfv;
import http.codec_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- RFC 9530 Constants --------------------------------------------------

// Formats an RFC 9530 Structured Field dictionary value: e.g. "sha-256=:X48E9...=:"
//
// Example:
//   alg = "sha-256", data = "hello world"
//   returns: true, out = "sha-256=:uU0nuZ...=:"
fn format_digest_field_value<B>(alg: const u8[:], data: const u8[:], out: B&) -> bool {
    let hash_bytes, ok_hash = http_internal::compute_digest_bytes(data, alg);
    guard ok_hash else { return false; }

    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };

    let prefix = if alg.eq_ascii_fold(rfc::DIGEST_ALG_SHA512) { "sha-512=:" } else { "sha-256=:" };
    guard out.try_append(prefix) else { return false; }
    let b64_len = ((hash_bytes.len + 2) / 3) * 4;
    guard out.len + b64_len + 1 <= out.cap else { return false; }
    core::base64_encode(hash_bytes[..], out);
    guard out.try_push(':' as u8) else { return false; }
    committed = true;
    return true;
}

// ---- Content-Digest & Repr-Digest Generators -----------------------------

// Computes and attaches RFC 9530 Content-Digest header to Request.
fn set_content_digest(req: Request&, alg: const u8[:] = "sha-256") -> bool {
    var field_val: u8[..128] = [];
    guard format_digest_field_value(alg, req.body[..], field_val) else { return false; }
    set_header(req, rfc::HEADER_CONTENT_DIGEST, field_val[..]);
    return true;
}

// Computes and attaches RFC 9530 Repr-Digest header to Request.
fn set_repr_digest(req: Request&, alg: const u8[:] = "sha-256") -> bool {
    var field_val: u8[..128] = [];
    guard format_digest_field_value(alg, req.body[..], field_val) else { return false; }
    set_header(req, rfc::HEADER_REPR_DIGEST, field_val[..]);
    return true;
}

// Attaches RFC 9530 Want-Content-Digest header to Request.
fn set_want_content_digest(req: Request&, want_algorithms: const u8[:] = "sha-256=10") {
    set_header(req, rfc::HEADER_WANT_CONTENT_DIGEST, want_algorithms);
}

// Attaches RFC 9530 Want-Repr-Digest header to Request.
fn set_want_repr_digest(req: Request&, want_algorithms: const u8[:] = "sha-256=10") {
    set_header(req, rfc::HEADER_WANT_REPR_DIGEST, want_algorithms);
}

// Computes and attaches RFC 9530 Content-Digest header to Response.
fn set_response_content_digest(res: Response&, alg: const u8[:] = "sha-256") -> bool {
    var field_val: u8[..128] = [];
    guard format_digest_field_value(alg, res.body[..], field_val) else { return false; }
    res.set_header(rfc::HEADER_CONTENT_DIGEST, field_val[..]);
    return true;
}

// Computes and attaches RFC 9530 Repr-Digest header to Response from the full selected
// representation. Use this overload for 206 Partial Content where `res.body` holds only a slice.
fn set_response_repr_digest_for(
    res:       Response&,
    full_repr: const u8[:],
    alg:       const u8[:] = "sha-256",
) -> bool {
    var field_val: u8[..128] = [];
    guard format_digest_field_value(alg, full_repr, field_val) else { return false; }
    res.set_header(rfc::HEADER_REPR_DIGEST, field_val[..]);
    return true;
}

// Computes and attaches RFC 9530 Repr-Digest header to Response.
// Rejects 206 Partial Content where `res.body` is only a range (use `set_response_repr_digest_for`).
fn set_response_repr_digest(res: Response&, alg: const u8[:] = "sha-256") -> bool {
    guard res.status_code != 206 else { return false; }
    return set_response_repr_digest_for(res, res.body[..], alg);
}

// ---- Verification Logic --------------------------------------------------

// Verifies a raw RFC 9530 Content-Digest or Repr-Digest header value against message data.
// Returns true if at least one supported digest matches.
fn verify_digest_field(header_val: const u8[:], data: const u8[:]) -> bool {
    guard header_val.len > 0 else { return false; }

    var entries: SfDictEntry[..16] = [];
    guard parse_sf_dict(header_val, entries) else { return false; }

    var matched_any = false;
    for &entry in entries {
        guard !entry.is_inner_list && entry.item.kind == SfType.Binary else { return false; }
        let is_sha256 = entry.key[..].eq_ascii_fold(rfc::DIGEST_ALG_SHA256);
        let is_sha512 = entry.key[..].eq_ascii_fold(rfc::DIGEST_ALG_SHA512);
        if is_sha256 || is_sha512 {
            guard http_internal::verify_single_digest_entry(entry, data) else { return false; }
            matched_any = true;
        }
    }
    return matched_any;
}

// Verifies Request Content-Digest header against req.body.
// Defense(digest-combined-and-cap): Combines all Digest field lines up to 4096 B before
// verification and routes Want-*-Digest through a capacity-guarded 4096 B buffer.
fn verify_request_content_digest(req: const Request&) -> bool {
    var combined: u8[..4096] = [];
    guard req.headers.get_combined(rfc::HEADER_CONTENT_DIGEST, combined, 4096) else { return false; }
    return verify_digest_field(combined[..], req.body[..]);
}

// Verifies Request Repr-Digest header against req.body.
fn verify_request_repr_digest(req: const Request&) -> bool {
    var combined: u8[..4096] = [];
    guard req.headers.get_combined(rfc::HEADER_REPR_DIGEST, combined, 4096) else { return false; }
    return verify_digest_field(combined[..], req.body[..]);
}

// Verifies Response Content-Digest header against res.body.
fn verify_response_content_digest(res: const Response&) -> bool {
    var combined: u8[..4096] = [];
    guard res.headers.get_combined(rfc::HEADER_CONTENT_DIGEST, combined, 4096) else { return false; }
    return verify_digest_field(combined[..], res.body[..]);
}

// Verifies Response Repr-Digest header against res.body.
fn verify_response_repr_digest(res: const Response&) -> bool {
    var combined: u8[..4096] = [];
    guard res.headers.get_combined(rfc::HEADER_REPR_DIGEST, combined, 4096) else { return false; }
    return verify_digest_field(combined[..], res.body[..]);
}

// Verifies Response Content-Digest header (including OverflowArena entries) against res.body.
fn verify_response_content_digest_spill(res: const Response&, arena: const OverflowArena&) -> bool {
    var combined: u8[..4096] = [];
    guard res.headers.get_combined_spill(arena, rfc::HEADER_CONTENT_DIGEST, combined, 4096) else {
        return false;
    }
    return verify_digest_field(combined[..], res.body[..]);
}

// Verifies Response Repr-Digest header (including OverflowArena entries) against res.body.
fn verify_response_repr_digest_spill(res: const Response&, arena: const OverflowArena&) -> bool {
    var combined: u8[..4096] = [];
    guard res.headers.get_combined_spill(arena, rfc::HEADER_REPR_DIGEST, combined, 4096) else {
        return false;
    }
    return verify_digest_field(combined[..], res.body[..]);
}

fn select_wanted_digest_alg(
    want_hdr:    const u8[:],
    default_alg: const u8[:],
) -> const u8[:], bool {
    var w_256: i64 = -1;
    var w_512: i64 = -1;
    guard http_internal::accumulate_want_digest_weights(want_hdr, w_256, w_512) else {
        return "", false;
    }
    if w_512 == 0 && w_256 == 0 {
        return "", true;
    }
    if w_512 > 0 && w_512 >= w_256 {
        return rfc::DIGEST_ALG_SHA512, true;
    }
    if w_256 > 0 {
        return rfc::DIGEST_ALG_SHA256, true;
    }
    if w_256 == 0 || w_512 == 0 {
        return "", true;
    }
    return default_alg, true;
}

// Verifies request Repr-Digest if present and attaches Content-Digest / Repr-Digest per Want-*-Digest.
fn apply_response_digest_if_wanted(
    req:         const Request&,
    res:         Response&,
    default_alg: const u8[:],
) -> bool {
    if req.has_header(rfc::HEADER_REPR_DIGEST) {
        guard verify_request_repr_digest(req) else { return false; }
    }
    if req.has_header(rfc::HEADER_WANT_CONTENT_DIGEST) {
        var comb_cd: u8[..1024] = [];
        if req.headers.get_combined(rfc::HEADER_WANT_CONTENT_DIGEST, comb_cd, 1024) {
            let alg, ok = select_wanted_digest_alg(comb_cd[..], default_alg);
            if ok && alg.len > 0 {
                guard set_response_content_digest(res, alg) else { return false; }
            }
        }
    }
    if req.has_header(rfc::HEADER_WANT_REPR_DIGEST) && res.status_code != 206 {
        var comb_rd: u8[..1024] = [];
        if req.headers.get_combined(rfc::HEADER_WANT_REPR_DIGEST, comb_rd, 1024) {
            let alg, ok = select_wanted_digest_alg(comb_rd[..], default_alg);
            if ok && alg.len > 0 {
                guard set_response_repr_digest(res, alg) else { return false; }
            }
        }
    }
    return true;
}

// Convenience overload supplying `sha-256` as `default_alg`. Does not allow omitted weights in
// `Want-*-Digest`: `accumulate_want_digest_weights` still requires integer weights 0..10.
fn apply_response_digest_if_wanted(req: const Request&, res: Response&) -> bool {
    return apply_response_digest_if_wanted(req, res, rfc::DIGEST_ALG_SHA256);
}

// ---- Incremental Streaming Digest Verification (RFC 9530) ----------------

// Records the primary algorithm selected for a `StreamingDigestVerifier` (RFC 9530).
// When a header supplies both `sha-256` and `sha-512`, `apply_streaming_digest_entry` prefers
// `Sha512` in `v.algo`, while `has_sha256` and `has_sha512` track both active contexts so
// `finish_streaming_digest` still verifies every supported digest present. Defaults to `None`.
enum StreamingDigestAlgo {
    // Verifier is uninitialized or has not yet accepted a supported digest algorithm.
    None,
    // SHA-256 digest entry is registered (`expected_sha256` / `sha256_ctx`).
    Sha256,
    // SHA-512 digest entry is registered (`expected_sha512` / `sha512_ctx`).
    Sha512,
}

struct StreamingDigestVerifier {
    algo:            StreamingDigestAlgo = StreamingDigestAlgo.None,
    has_sha256:      bool                = false,
    has_sha512:      bool                = false,
    sha256_ctx:      core::Sha256Ctx     = core::Sha256Ctx { .. },
    sha512_ctx:      core::Sha512Ctx     = core::Sha512Ctx { .. },
    expected_sha256: u8[32]              = [0; 32],
    expected_sha512: u8[64]              = [0; 64],
    expected_hash:   u8[..64]            = [],
    bytes_fed:       u64                 = 0,
    is_valid_init:   bool                = false,
}

// Parses an RFC 9530 Content-Digest or Repr-Digest dictionary field and initializes
// an incremental SHA-256 and/or SHA-512 streaming verifier checking ALL present supported algorithms.
fn begin_streaming_digest(header_val: const u8[:]) -> StreamingDigestVerifier, bool {
    var v = StreamingDigestVerifier { .. };
    guard header_val.len > 0 else { return v, false; }

    var entries: SfDictEntry[..16] = [];
    guard parse_sf_dict(header_val, entries) else { return v, false; }

    for &entry in entries {
        guard http_internal::apply_streaming_digest_entry(v, entry) else { return v, false; }
    }
    guard v.is_valid_init else { return v, false; }
    return v, true;
}

// Feeds a payload chunk into every active incremental RFC 9530 hash context.
fn update_streaming_digest(v: StreamingDigestVerifier&, chunk: const u8[:]) -> bool {
    guard v.is_valid_init && (v.has_sha256 || v.has_sha512) else { return false; }
    if v.has_sha256 {
        core::sha256_update(v.sha256_ctx, chunk);
    }
    if v.has_sha512 {
        core::sha512_update(v.sha512_ctx, chunk);
    }
    v.bytes_fed = goose_core::add_sat_u64(v.bytes_fed, chunk.len as u64);
    return true;
}

// Finalizes all active incremental digests and verifies every one in constant time (AUTH-22).
fn finish_streaming_digest(v: StreamingDigestVerifier&) -> bool {
    guard v.is_valid_init && (v.has_sha256 || v.has_sha512) else { return false; }
    v.is_valid_init = false;
    var ok = true;
    if v.has_sha256 {
        let computed256 = core::sha256_final(v.sha256_ctx);
        if !core::ct_eq_tag32(computed256, v.expected_sha256) {
            ok = false;
        }
    }
    if v.has_sha512 {
        let computed512 = core::sha512_final(v.sha512_ctx);
        if !core::ct_eq_bytes(computed512[..], v.expected_sha512[..]) {
            ok = false;
        }
    }
    return ok;
}

// Initializes an incremental RFC 9530 streaming digest verifier from a Request's Content-Digest or Repr-Digest header.
fn begin_request_streaming_digest(req: const Request&) -> StreamingDigestVerifier, bool {
    var combined: u8[..4096] = [];
    if req.has_header(rfc::HEADER_CONTENT_DIGEST) {
        guard req.headers.get_combined(rfc::HEADER_CONTENT_DIGEST, combined, 4096) else {
            return StreamingDigestVerifier { .. }, false;
        }
        return begin_streaming_digest(combined[..]);
    }
    guard req.headers.get_combined(rfc::HEADER_REPR_DIGEST, combined, 4096) else {
        return StreamingDigestVerifier { .. }, false;
    }
    return begin_streaming_digest(combined[..]);
}

// ---- Push-Streaming Sinks & Monomorphized Decorators ---------------------

// Zero-allocation push sink appending directly into caller-owned byte buffer.
struct ArenaSink {
    max_bytes: i64 = 16777216,
}

inline fn emit<B>(sink: ArenaSink, chunk: const u8[:], out: B&) -> bool {
    guard goose_core::add_sat_i64(out.len, chunk.len) <= sink.max_bytes else { return false; }
    return out.try_append(chunk);
}

// Composable push-streaming sink decorator that computes an incremental SHA-256 digest
// across all emitted chunks while forwarding payload slices to the inner sink.
struct HashingSink<Inner> {
    inner:      Inner,
    sha256_ctx: core::Sha256Ctx = core::Sha256Ctx { .. },
    total_len:  u64             = 0,
}

fn new_hashing_sink<Inner>(inner: Inner) -> HashingSink<Inner> {
    return HashingSink<Inner> {
        inner:      inner,
        sha256_ctx: core::Sha256Ctx { .. },
        total_len:  0,
    };
}

inline fn emit<Inner, B>(sink: HashingSink<Inner>&, chunk: const u8[:], out: B&) -> bool {
    guard sink.inner.emit(chunk, out) else { return false; }
    core::sha256_update(sink.sha256_ctx, chunk);
    sink.total_len = goose_core::add_sat_u64(sink.total_len, chunk.len as u64);
    return true;
}

fn finish_hashing_sink<Inner>(sink: HashingSink<Inner>&) -> u8[32] {
    return core::sha256_final(sink.sha256_ctx);
}

// Feeds incoming wire slice through 64-bit ChunkFsmDecoder and emits clean slices into sink.
fn pump_chunk_fsm<Sink, B>(
    dec:  http_internal::ChunkFsmDecoder&,
    wire: const u8[:],
    sink: Sink&,
    out:  B&,
) -> http_internal::ChunkFsmStatus, i64 {
    var total_consumed: i64 = 0;
    var cursor:         i64 = 0;
    let wire_len = wire.len;
    while cursor < wire_len {
        let st, consumed, chunk = http_internal::chunk_fsm_feed(dec, wire[cursor..]);
        guard consumed >= 0 && consumed <= wire.len - cursor else {
            return http_internal::ChunkFsmStatus.Error, total_consumed;
        }
        cursor += consumed;
        total_consumed += consumed;
        if chunk.len > 0 {
            guard sink.emit(chunk, out) else {
                return http_internal::ChunkFsmStatus.Error, total_consumed;
            }
        }
        if st == http_internal::ChunkFsmStatus.Complete || st == http_internal::ChunkFsmStatus.Error {
            return st, total_consumed;
        }
    }
    return http_internal::ChunkFsmStatus.NeedMore, total_consumed;
}

// Feeds incoming wire slice through 64-bit ChunkFsmDecoder and invokes callback F(chunk)
// on each zero-copy decoded slice in constant stack RAM without growing an output buffer.
fn pump_chunk_fsm_streaming<F>(
    dec:  http_internal::ChunkFsmDecoder&,
    wire: const u8[:],
) -> http_internal::ChunkFsmStatus, i64 {
    var total_consumed: i64 = 0;
    var cursor:         i64 = 0;
    let wire_len = wire.len;
    while cursor < wire_len {
        let st, consumed, chunk = http_internal::chunk_fsm_feed(dec, wire[cursor..]);
        guard consumed >= 0 && consumed <= wire.len - cursor else {
            return http_internal::ChunkFsmStatus.Error, total_consumed;
        }
        cursor += consumed;
        total_consumed += consumed;
        if chunk.len > 0 {
            F(chunk);
        }
        if st == http_internal::ChunkFsmStatus.Complete || st == http_internal::ChunkFsmStatus.Error {
            return st, total_consumed;
        }
    }
    return http_internal::ChunkFsmStatus.NeedMore, total_consumed;
}
