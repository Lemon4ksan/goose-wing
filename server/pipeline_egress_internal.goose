// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal server pipeline egress stages: cache, ETag, compression, security headers, and metrics.
// ============================================================================
// Internal Pipeline Egress Stages (server/pipeline_egress_internal.goose)
// ----------------------------------------------------------------------------
//   route cache lookup/store -> ETag + Content-Digest -> body stream decompress
//     -> compression + Vary + security headers -> dispatch_egress_pipeline
//
// Usage:
//   let key, ok = server_internal::build_route_cache_key(req, hid, out);
//   let st = server_internal::dispatch_egress_pipeline(cfg, req, ctx, res, now);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import http.headers;
import http.request;
import http.response;
import http.cache.cache_control;
import http.negotiate;
import http.digest_fields;
import http.server_timing;
import http.problem;
import http.compression_dict;
import security.gcra;
import security.csrf;
import security.cors;
import security.crypto_jar;
import auth.jwt;
import auth.jwks;
import auth.dpop;
import wire.pipeline;
import .router;
import .router_internal;
import .router_l0_internal;
import .pool;
import .edge_filter;
import .cache;
import .prof_hooks;
import .pipeline;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_prof = wing_server_prof;
namespace wire = wing_wire;

// PipelineHeaderWriteMode controls the fallback action inside `set_known_pipeline_header`
// when `append_known_pipeline_header` returns false. Default is `Append`.
enum PipelineHeaderWriteMode {
    // Append a new header entry via `http::append_header`.
    Append,
    // Replace any existing entry with the same name via `http::set_or_replace`.
    Replace,
}

inline fn set_known_pipeline_header(
    headers:   http::HeaderMap&,
    name:      const u8[:],
    val:       const u8[:],
    slot:      u8,
    flags:     u8,
    name_hash: u32,
    has_comma: bool,
    mode:      PipelineHeaderWriteMode = PipelineHeaderWriteMode.Append,
) {
    if !headers.append_known_pipeline_header(name, val, slot, flags, name_hash, has_comma) {
        if mode == PipelineHeaderWriteMode.Replace {
            let _ = http::set_or_replace(headers, name, val, false);
        } else {
            let _ = http::append_header(headers, name, val);
        }
    }
}

inline fn build_body_etag(body: const u8[:]) -> u8[..32] {
    var etag_buf: u8[..32] = [];
    etag_buf.push('"');
    core::xxh64(body, 0).format_u64_hex(etag_buf);
    etag_buf.push('"');
    return etag_buf;
}

fn populate_cached_response(cache: const server::HttpRouteCache&, res: http::Response&) -> wire::StageVerdict {
    res.status_code = rfc::STATUS_OK;
    let _ = res.body.try_set(cache.wire[..]);
    if cache.content_type.len > 0 {
        set_known_pipeline_header(
            res.headers, rfc::HEADER_CONTENT_TYPE, cache.content_type[..],
            http::SLOT_CONTENT_TYPE, 0, HASH_HDR_CONTENT_TYPE, false,
        );
        res.presence_mask |= http::RES_PRESENCE_CONTENT_TYPE;
    }
    if cache.etag.len > 0 {
        set_known_pipeline_header(
            res.headers, rfc::HEADER_ETAG, cache.etag[..], http::SLOT_ETAG, 0, http::HASH_HDR_ETAG, false,
        );
    }
    return wire::StageVerdict.ShortCircuit { status_code: rfc::STATUS_OK as u16 };
}

fn populate_missing_response_etag(res: http::Response&, memo: server::ServerCompressAndEtagMemo&) {
    if res.body.len <= 512 && memo.etag_src.len > 0 && res.body[..] == memo.etag_src[..] {
        set_known_pipeline_header(
            res.headers, rfc::HEADER_ETAG, memo.etag_val[..], http::SLOT_ETAG, 0, http::HASH_HDR_ETAG, false,
        );
        return;
    }
    let etag_hdr = build_body_etag(res.body[..]);
    if res.body.len <= 512 {
        let _ = memo.etag_src.try_set(res.body[..]);
        let _ = memo.etag_val.try_set(etag_hdr[..]);
    }
    set_known_pipeline_header(
        res.headers, rfc::HEADER_ETAG, etag_hdr[..], http::SLOT_ETAG, 0, http::HASH_HDR_ETAG, false,
    );
}

fn has_vary_token(headers: const http::HeaderMap&, token: const u8[:]) -> bool {
    var idx = headers.inline_slots[http::SLOT_VARY as i64] as i64;
    for _ in 128 {
        guard idx >= 0 && idx < headers.entries.len else { break; }
        let e .= headers.entries[idx];
        var tok_it = goose_core::make_byte_tokenizer(http::entry_value(headers, e), ',');
        loop {
            let tok, ok_t = goose_core::token_next(tok_it);
            guard ok_t else { break; }
            if tok.trim_lws().eq_ascii_fold(token) {
                return true;
            }
        }
        idx = if e.next_idx == 0xFF { -1 } else { e.next_idx };
    }
    return false;
}

fn coalesce_vary_with_accept_encoding(headers: http::HeaderMap&) -> bool {
    var joined: u8[..4096] = [];
    guard headers.get_combined(rfc::HEADER_VARY, joined, 4096) else { return false; }
    guard joined.try_append(", Accept-Encoding") else { return false; }
    return http::set_or_replace(headers, rfc::HEADER_VARY, joined[..], false);
}

fn append_vary_accept_encoding(res: http::Response&) -> bool {
    let cur = http::get_inline(res.headers, http::WellKnownHeader.Vary);
    if cur.len == 0 {
        if res.headers.append_known_pipeline_header(
            rfc::HEADER_VARY, rfc::HEADER_ACCEPT_ENCODING,
            http::SLOT_VARY, 0, rfc::HASH_HDR_VARY, false,
        ) {
            return true;
        }
        return http::append_header(res.headers, rfc::HEADER_VARY, rfc::HEADER_ACCEPT_ENCODING);
    }
    // Defense(vary-token-exact): Matches Vary tokens on comma boundaries across all linked entries,
    // coalesces on full header tables, and fails closed if Accept-Encoding cannot be recorded.
    if has_vary_token(res.headers, rfc::HEADER_ACCEPT_ENCODING) {
        return true;
    }
    if cur == rfc::FETCH_METADATA_VARY_VALUE {
        let combined = "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site, Origin, Accept-Encoding";
        if res.headers.update_single_vary_value(combined) { return true; }
    } else {
        var vbuf: u8[..256] = [];
        if vbuf.try_set(cur) && vbuf.try_append(", Accept-Encoding") &&
            res.headers.update_single_vary_value(vbuf[..]) {
            return true;
        }
    }
    if http::append_header(res.headers, rfc::HEADER_VARY, rfc::HEADER_ACCEPT_ENCODING) {
        return true;
    }
    return coalesce_vary_with_accept_encoding(res.headers);
}

// Defense(compress-hdr-atomic): Records Vary, Content-Encoding, Content-Length removal, and ETag
// suffix before mutating res.body; rolls back all header edits if any step fails so a compressed
// body is never emitted without Content-Encoding or Vary: Accept-Encoding.
fn try_commit_compressed_response(
    res:      http::Response&,
    body:     const u8[:],
    encoding: const u8[:],
    suffix:   const u8[:],
) -> bool {
    let saved_headers = res.headers;
    var committed = false;
    defer if !committed { res.headers = saved_headers; };
    guard append_vary_accept_encoding(res) else { return false; }
    let ok_ce = if http::has_inline_slot(res.headers, http::SLOT_CONTENT_ENCODING) {
        http::set_or_replace(res.headers, rfc::HEADER_CONTENT_ENCODING, encoding, false)
    } else {
        res.headers.append_known_pipeline_header(
            rfc::HEADER_CONTENT_ENCODING, encoding,
            http::SLOT_CONTENT_ENCODING, 0, http::HASH_HDR_CONTENT_ENCODING, false,
        ) || http::set_or_replace(res.headers, rfc::HEADER_CONTENT_ENCODING, encoding, false)
    };
    guard ok_ce else { return false; }
    if http::get_inline(res.headers, http::WellKnownHeader.ContentLength).len > 0 {
        http::remove_header(res, rfc::HEADER_CONTENT_LENGTH);
    }
    let etag = http::get_inline(res.headers, http::WellKnownHeader.ETag);
    let body_etag, has_quote = etag.strip_suffix("\"");
    if etag.len >= 2 && has_quote && goose_core::add_sat_i64(etag.len, suffix.len) <= 64 {
        var new_etag: u8[..64] = [];
        new_etag.append(body_etag);
        new_etag.append(suffix);
        new_etag.push('"');
        guard http::set_or_replace(res.headers, rfc::HEADER_ETAG, new_etag[..], false) else {
            return false;
        }
    }
    guard res.body.try_set(body) else { return false; }
    committed = true;
    return true;
}

const COMPRESS_INLINE_BODY_MAX: i64 = 7680;

// EgressCompressAlgo selects the content-encoding compressor invoked by
// `run_compress_algo` and `apply_compressed_encoding`.
enum EgressCompressAlgo {
    // Zstandard compression (`core::zstd_compress`).
    Zstd,
    // Brotli compression at fixed quality 1 (`core::brotli_compress`).
    Brotli,
    // Gzip compression at caller-supplied `level` (`core::gzip_compress`); also memoized
    // for bodies and outputs <= 512 bytes.
    Gzip,
}

inline fn run_compress_algo<B>(src: const u8[:], dst: B&, algo: EgressCompressAlgo, level: i32) -> bool {
    return match algo {
        Zstd => core::zstd_compress(src, dst),
        Brotli => core::brotli_compress(src, dst, 1),
        Gzip => core::gzip_compress(src, dst, level),
    };
}

fn maybe_store_gzip_memo(
    src:        const u8[:],
    compressed: const u8[:],
    gz_level:   i32,
    memo:       server::ServerCompressAndEtagMemo&,
) {
    if src.len <= 512 && compressed.len <= 512 {
        let _ = memo.gzip_src.try_set(src);
        let _ = memo.gzip_dst.try_set(compressed);
        memo.gzip_level = gz_level;
    }
}

fn apply_compressed_encoding(
    res:      http::Response&,
    memo:     server::ServerCompressAndEtagMemo&,
    algo:     EgressCompressAlgo,
    encoding: const u8[:],
    suffix:   const u8[:],
    level:    i32 = 1,
) -> bool {
    if res.body.len <= COMPRESS_INLINE_BODY_MAX {
        memo.compress_scratch.clear();
        if run_compress_algo(res.body[..], memo.compress_scratch, algo, level) {
            var orig_gzip: u8[..512] = [];
            if algo == EgressCompressAlgo.Gzip && res.body.len <= 512 {
                let _ = orig_gzip.try_set(res.body[..]);
            }
            guard try_commit_compressed_response(res, memo.compress_scratch[..], encoding, suffix) else {
                return false;
            }
            if orig_gzip.len > 0 {
                maybe_store_gzip_memo(orig_gzip[..], memo.compress_scratch[..], level, memo);
            }
            return true;
        }
    }
    var large_scratch: u8[>..] = [];
    guard run_compress_algo(res.body[..], large_scratch, algo, level) else { return false; }
    return try_commit_compressed_response(res, large_scratch[..], encoding, suffix);
}

fn try_apply_gzip_memo(
    res:      http::Response&,
    memo:     const server::ServerCompressAndEtagMemo&,
    gz_level: i32,
) -> bool {
    guard res.body.len <= 512 && memo.gzip_src.len > 0 && memo.gzip_level == gz_level else {
        return false;
    }
    guard res.body[..] == memo.gzip_src[..] else {
        return false;
    }
    return try_commit_compressed_response(res, memo.gzip_dst[..], "gzip", "-gzip");
}

fn has_custom_header_hash(map: const http::HeaderMap&, name: const u8[:], hname: u32) -> bool {
    for &e in map.entries {
        if e.name_hash == hname && http::entry_name(map, e).eq_ascii_fold(name) {
            return true;
        }
    }
    return false;
}

fn is_clean_header_bytes(src: const u8[:]) -> bool {
    for b in src {
        if b == '\r' || b == '\n' || b == 0 {
            return false;
        }
    }
    return true;
}

fn append_matched_route_log_header(map: http::HeaderMap&, route_slice: const u8[:]) {
    if is_clean_header_bytes(route_slice) {
        let has_comma = route_slice.contains_byte(',');
        let flags = if has_comma { http::HEADER_FLAG_CONTAINS_COMMA } else { 0 };
        set_known_pipeline_header(
            map, "X-Matched-Route", route_slice, 0xFF, flags, http::HASH_HDR_X_MATCHED_ROUTE, has_comma,
        );
        return;
    }
    var clean_route: u8[..256] = [];
    http::sanitize_header_bytes(route_slice, clean_route);
    if clean_route.len > 0 {
        let _ = http::append_header(map, "X-Matched-Route", clean_route[..]);
    }
}

// Extracts and decodes the 32-byte SHA-256 digest from an RFC 9530 Content-Digest header.
//
// Example:
//   hdr = "sha-256=:uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=:"
//   returns: [185, 77, 39, 185, ...], true
fn extract_sha256_content_digest(hdr: const u8[:]) -> u8[..32], bool {
    var out_sha256: u8[..32]                = [];
    var entries:    http::SfDictEntry[..16] = [];
    guard http::parse_sf_dict(hdr, entries) else { return out_sha256, false; }
    for &e in entries {
        guard e.key[..].eq_ascii_fold(rfc::DIGEST_ALG_SHA256) else { continue; }
        guard e.item.kind == http::SfType.Binary else { return out_sha256, false; }
        guard core::base64_decode(e.item.str_val[..], out_sha256) && out_sha256.len == 32 else {
            out_sha256.clear();
            return out_sha256, false;
        }
        return out_sha256, true;
    }
    return out_sha256, false;
}

fn decompress_buffered_server_stream(state: server::ServerBodyStreamState&, decoded: u8[..16384]&) -> bool {
    if state.compressed_buf.len == 0 {
        return true;
    }
    let ok = if state.decompress_zstd {
        let ok_z, _ = core::zstd_decompress_with_limit(state.compressed_buf[..], decoded, 16384);
        ok_z
    } else {
        let ok_g, _ = core::gzip_decompress_with_limit(state.compressed_buf[..], decoded, 16384);
        ok_g
    };
    state.compressed_buf.clear();
    return ok;
}

// Processes a streaming body chunk through decompression and SHA-256 digest verification with `wire::NoOpStage`.
fn feed_server_body_chunk(
    cfg:     server::ServerPipelineConfig&,
    state:   server::ServerBodyStreamState&,
    req:     const http::Request&,
    sctx:    server::ServerStageCtx&,
    chunk:   const u8[:],
    is_last: bool,
    res:     http::Response&,
) -> wire::StageVerdict {
    var noop = wire::NoOpStage {};
    return server::feed_server_body_chunk_with_stage(cfg, state, req, sctx, chunk, is_last, res, noop);
}

inline fn is_bad_route_cache_target(url: const u8[:]) -> bool {
    if url.contains_byte(';') { return true; }
    for b, i in url {
        if b <= 0x1F || b == 0x7F { return true; }
        if b == '%' && i < url.len - 2 {
            let hi = url[i + 1];
            let lo = url[i + 2];
            if hi == '0' && (lo == '0' || lo == '9' || lo == 'a' || lo == 'A' || lo == 'd' || lo == 'D') {
                return true;
            }
        }
    }
    return false;
}

inline fn has_route_cache_blocking_request_headers(req: const http::Request&) -> bool {
    let has_auth = (req.presence_mask & http::HDR_PRESENCE_AUTHORIZATION) != 0
        || http::has_header(req.headers, rfc::HEADER_AUTHORIZATION)
        || http::has_header(req.headers, "Proxy-Authorization");
    let has_cookie = (req.presence_mask & http::HDR_PRESENCE_COOKIE) != 0
        || http::has_header(req.headers, rfc::HEADER_COOKIE);
    return has_auth || has_cookie || req.body.len > 0;
}

inline fn cache_key_query_part(raw_url: const u8[:]) -> const u8[:] {
    let q_idx = raw_url.index_of_byte('?');
    guard q_idx >= 0 && q_idx < raw_url.len else { return raw_url[..0]; }
    let q_slice = raw_url[q_idx..];
    let hash_idx = q_slice.index_of_byte('#');
    return if hash_idx >= 0 && hash_idx <= q_slice.len { q_slice[..hash_idx] } else { q_slice };
}

fn build_route_cache_key(
    req:       const http::Request&,
    out:       u8[..256]&,
    canon_url: const u8[:] = "",
) -> bool {
    out.clear();
    let raw_url = req.url[..];
    guard !is_bad_route_cache_target(raw_url) else { return false; }

    var canon_buf: u8[..256] = [];
    let eff_path = if canon_url.len > 0 {
        canon_url
    } else if server::canonicalize_route_path(raw_url, canon_buf) {
        canon_buf[..]
    } else {
        return false;
    };
    guard !is_bad_route_cache_target(eff_path) else { return false; }

    let query_part = cache_key_query_part(raw_url);
    if query_part.len > 0 {
        guard !is_bad_route_cache_target(query_part) else { return false; }
    }

    let raw_host = http::header(req, rfc::HEADER_HOST).trim_lws();
    var host_lower: u8[..256] = [];
    guard raw_host.len <= host_lower.cap else { return false; }
    raw_host.to_lower_ascii(host_lower);
    let ok = out.try_append(host_lower[..])
        && out.try_push(0)
        && out.try_append(eff_path)
        && (query_part.len == 0 || out.try_append(query_part));
    if !ok {
        out.clear();
        return false;
    }
    return true;
}

// Stage 10 (Server Ingress): Coalescing route cache lookup via UFCS `cache.cache_lookup(now_ms)`.
// Defense(route-cache-isolation): Keys entries on handler_id and url_key, restores
// Content-Type/ETag on hit, and gates HitStaleNeedsUpdate with is_updating; removing allows
// cross-route poisoning or SWR lockup.
fn stage_server_cache_lookup(
    cache:      server::HttpRouteCache&,
    req:        const http::Request&,
    now_ms:     u64,
    res:        http::Response&,
    handler_id: i32         = -1,
    canon_url:  const u8[:] = "",
) -> wire::StageVerdict {
    // RFC 9111 Section 3.5: Bypass shared route cache on Authorization, Cookie, body, or no-store/no-cache.
    guard !has_route_cache_blocking_request_headers(req)
        && (req.method[..] == "GET" || req.method[..] == "HEAD") else {
        return wire::StageVerdict.Continue;
    }
    if http::get_inline(req.headers, http::WellKnownHeader.CacheControl).len > 0 {
        let req_cc = http::parse_cache_control_headers(
            req.headers,
            http::CacheControlParseOptions { is_request: true, ignore_cargo_cult: true },
        );
        guard !req_cc.is_no_store() && !req_cc.is_no_cache() else {
            return wire::StageVerdict.Continue;
        }
    }
    var cache_key: u8[..256] = [];
    guard build_route_cache_key(req, cache_key, canon_url) else {
        return wire::StageVerdict.Continue;
    }
    let _prof = server_prof::lit_prof_enter("stage.cache_lookup");
    defer server_prof::lit_prof_leave(_prof);
    let lookup = cache.cache_lookup(now_ms, handler_id, cache_key[..]);
    return match lookup {
        HitFresh => populate_cached_response(cache, res),
        HitStaleNeedsUpdate => {
            if !cache.is_updating {
                cache.is_updating = true;
                wire::StageVerdict.Continue
            } else {
                populate_cached_response(cache, res)
            }
        },
        Miss => wire::StageVerdict.Continue,
    };
}

// Stage 0 (Server Egress): RFC 9110 §8.8.3 ETag generation & §13.1.2 `If-None-Match` 304 evaluation.
fn stage_server_etag(
    req:  const http::Request&,
    res:  http::Response&,
    memo: server::ServerCompressAndEtagMemo& = server::ServerCompressAndEtagMemo { .. },
) -> wire::StageVerdict {
    guard res.status_code == 200 else { return wire::StageVerdict.Continue; }
    let _prof = server_prof::lit_prof_enter("stage.etag");
    defer server_prof::lit_prof_leave(_prof);
    if http::get_inline(res.headers, http::WellKnownHeader.ETag).len == 0 && res.body.len > 0 {
        populate_missing_response_etag(res, memo);
    }
    let etag_slice = http::get_inline(res.headers, http::WellKnownHeader.ETag);
    guard etag_slice.len > 0 else { return wire::StageVerdict.Continue; }
    let inm = http::get_inline(req.headers, http::WellKnownHeader.IfNoneMatch);
    if inm.len > 0 && (req.method[..] == "GET" || req.method[..] == "HEAD") {
        let parsed = http::parse_etag(etag_slice);
        if http::match_if_none_match(inm, parsed) {
            res.status_code = rfc::STATUS_NOT_MODIFIED;
            res.body.clear();
            return wire::StageVerdict.ShortCircuit { status_code: rfc::STATUS_NOT_MODIFIED as u16 };
        }
    }
    return wire::StageVerdict.Continue;
}

inline fn select_dynamic_gzip_level(body_len: i64, configured_level: i32 = 1) -> i32 {
    if body_len < 128 {
        return 0;
    }
    if configured_level >= 1 && configured_level <= 9 {
        return configured_level;
    }
    return 1;
}

// RFC 9111 Section 5.2.2.6: no-transform - Returns true if Cache-Control contains the no-transform directive.
fn has_cache_no_transform(headers: const http::HeaderMap&) -> bool {
    let cc = http::get_inline(headers, http::WellKnownHeader.CacheControl);
    guard cc.len > 0 else { return false; }
    var tok = goose_core::make_byte_tokenizer(cc, ',');
    loop {
        let dir, ok = goose_core::token_next(tok);
        if !ok { break; }
        let name, _, _ = dir.trim_lws().split_once_byte('=');
        if name.trim_lws().eq_ascii_fold("no-transform") {
            return true;
        }
    }
    return false;
}

// Guard predicate for `stage_server_compress` before invoking zstd/brotli/gzip encoders.
inline fn is_compressible_response(res: const http::Response&, min_bytes: i64 = 1) -> bool {
    guard res.body.len >= min_bytes else { return false; }
    guard res.status_code != 204 && res.status_code != 206 && res.status_code != 304 else {
        return false;
    }
    guard http::get_inline(res.headers, http::WellKnownHeader.ContentEncoding).len == 0 else {
        return false;
    }
    return !has_cache_no_transform(res.headers);
}

// Stage 1..3 (Server Egress): Dynamic response compression (`zstd`, `br`, `gzip`) per `Accept-Encoding`.
fn stage_server_compress(
    req:   const http::Request&,
    res:   http::Response&,
    mask:  u64,
    memo:  server::ServerCompressAndEtagMemo& = server::ServerCompressAndEtagMemo { .. },
    level: i32                                = 1,
) -> wire::StageVerdict {
    guard is_compressible_response(res) else {
        return wire::StageVerdict.Continue;
    }
    let accept_enc = http::get_inline(req.headers, http::WellKnownHeader.AcceptEncoding);
    guard accept_enc.len > 0 else { return wire::StageVerdict.Continue; }
    let _prof = server_prof::lit_prof_enter("stage.compress");
    defer server_prof::lit_prof_leave(_prof);

    let allow_zstd = (mask & (server::STAGE_EGRESS_COMPRESS_ZSTD | wire::STAGE_SRV_OUT_COMPRESS_ZSTD)) != 0;
    let allow_br = (mask & (server::STAGE_EGRESS_COMPRESS_BROTLI | wire::STAGE_SRV_OUT_COMPRESS_BR)) != 0;
    let allow_gzip = (mask & (server::STAGE_EGRESS_COMPRESS_GZIP | wire::STAGE_SRV_OUT_COMPRESS_GZIP)) != 0;

    if allow_zstd && server::client_accepts_encoding(accept_enc, "zstd")
        && apply_compressed_encoding(res, memo, EgressCompressAlgo.Zstd, "zstd", "-zstd") {
        return wire::StageVerdict.Continue;
    }
    if allow_br && server::client_accepts_encoding(accept_enc, "br")
        && apply_compressed_encoding(res, memo, EgressCompressAlgo.Brotli, "br", "-br") {
        return wire::StageVerdict.Continue;
    }
    if allow_gzip && server::client_accepts_encoding(accept_enc, "gzip") {
        let gz_level = select_dynamic_gzip_level(res.body.len, level);
        if !try_apply_gzip_memo(res, memo, gz_level) {
            let _ = apply_compressed_encoding(res, memo, EgressCompressAlgo.Gzip, "gzip", "-gzip", gz_level);
        }
    }
    return wire::StageVerdict.Continue;
}

// Stage 4 (Server Egress): Coalescing route cache store via UFCS `cache.cache_store(now_ms, body)`.
fn stage_server_cache_store(
    cache:      server::HttpRouteCache&,
    now_ms:     u64,
    res:        http::Response&,
    handler_id: i32         = -1,
    url_key:    const u8[:] = "",
) -> wire::StageVerdict {
    let _prof = server_prof::lit_prof_enter("stage.cache_store");
    defer server_prof::lit_prof_leave(_prof);
    // RFC 9111 Section 3 / 4.1: Skip unkeyed Vary, Set-Cookie, and private/no-store/no-cache responses.
    // Defense(route-cache-hdr-preserve): Skips caching responses carrying Content-Encoding, CSP,
    // Cache-Control, or CORS headers because HttpRouteCache stores only Content-Type and ETag.
    let skip_priv = http::has_inline_slot(res.headers, http::SLOT_SET_COOKIE)
        || http::has_inline_slot(res.headers, http::SLOT_VARY)
        || http::has_inline_slot(res.headers, http::SLOT_CONTENT_ENCODING)
        || http::has_inline_slot(res.headers, http::SLOT_CSP)
        || http::has_inline_slot(res.headers, http::SLOT_ACAO)
        || http::has_inline_slot(res.headers, http::SLOT_ACAC)
        || http::has_inline_slot(res.headers, http::SLOT_CACHE_CONTROL)
        || http::has_header(res.headers, "content-security-policy-report-only");
    if !skip_priv && res.status_code == 200 && res.body.len > 0 && url_key.len > 0 {
        let ctype = http::get_inline(res.headers, http::WellKnownHeader.ContentType);
        let existing_etag = http::get_inline(res.headers, http::WellKnownHeader.ETag);
        if existing_etag.len > 0 {
            let _ = cache.cache_store(now_ms, res.body[..], handler_id, ctype, url_key, existing_etag);
        } else {
            let etag_buf = build_body_etag(res.body[..]);
            set_known_pipeline_header(
                res.headers, rfc::HEADER_ETAG, etag_buf[..], http::SLOT_ETAG, 0, http::HASH_HDR_ETAG, false,
            );
            let _ = cache.cache_store(now_ms, res.body[..], handler_id, ctype, url_key, etag_buf[..]);
        }
    } else {
        cache.is_updating = false;
    }
    return wire::StageVerdict.Continue;
}

// Stage 5 (Server Egress): Cross-origin isolation and HSTS security headers.
fn stage_server_security_headers(res: http::Response&) -> wire::StageVerdict {
    let _prof = server_prof::lit_prof_enter("stage.security_headers");
    defer server_prof::lit_prof_leave(_prof);
    let existing_vary = http::get_inline(res.headers, http::WellKnownHeader.Vary);
    let existing_hsts = http::get_inline(res.headers, http::WellKnownHeader.StrictTransportSecurity);
    if existing_hsts.len > 0 && goose_core::starts_with(existing_vary, rfc::FETCH_METADATA_VARY_VALUE) {
        return wire::StageVerdict.Continue;
    }
    if existing_vary.len == 0 && existing_hsts.len == 0 {
        set_known_pipeline_header(
            res.headers, rfc::HEADER_VARY, rfc::FETCH_METADATA_VARY_VALUE,
            http::SLOT_VARY, http::HEADER_FLAG_CONTAINS_COMMA, rfc::HASH_HDR_VARY, true,
        );
        set_known_pipeline_header(
            res.headers, rfc::HEADER_STRICT_TRANSPORT_SECURITY, rfc::HSTS_DEFAULT_VALUE,
            http::SLOT_HSTS, http::HEADER_FLAG_SECURITY_STATE, rfc::HASH_HDR_STRICT_TRANSPORT_SECURITY, false,
        );
        return wire::StageVerdict.Continue;
    }
    security::apply_isolation_headers(res);
    return wire::StageVerdict.Continue;
}

// Stage 7..8 (Server Egress): RFC 9218 / Server-Timing metrics and access log emission.
fn stage_server_metrics_log(
    ext:    const RequestExtensions&,
    res:    http::Response&,
    mask:   u64,
    now_ns: u64,
) -> wire::StageVerdict {
    let _prof = server_prof::lit_prof_enter("stage.metrics_log");
    defer server_prof::lit_prof_leave(_prof);
    let want_metrics = (mask & (server::STAGE_EGRESS_METRICS | wire::STAGE_SRV_OUT_METRICS)) != 0;
    let want_log = (mask & (server::STAGE_EGRESS_ACCESS_LOG | wire::STAGE_SRV_OUT_ACCESS_LOG)) != 0;
    let has_timing = has_custom_header_hash(
        res.headers,
        rfc::HEADER_SERVER_TIMING,
        http::HASH_HDR_SERVER_TIMING,
    );
    if want_metrics && !has_timing {
        let dur_ns = if now_ns >= ext.start_time_ns && ext.start_time_ns > 0 {
            goose_core::sub_sat_u64(now_ns, ext.start_time_ns)
        } else {
            0
        };
        var timing_buf: u8[..64] = [];
        timing_buf.append("wing;dur=");
        let _ = http::format_dur_ms_tenths(dur_ns, timing_buf);
        set_known_pipeline_header(
            res.headers, rfc::HEADER_SERVER_TIMING, timing_buf[..], 0xFF, 0, http::HASH_HDR_SERVER_TIMING, false,
        );
    }
    if want_log
        && ext.matched_route.len > 0
        && !has_custom_header_hash(res.headers, "X-Matched-Route", http::HASH_HDR_X_MATCHED_ROUTE) {
        append_matched_route_log_header(res.headers, ext.matched_route[..]);
    }
    return wire::StageVerdict.Continue;
}

// Executes post-handler egress stages matching the effective PSO or server egress mask.
// Defense(egress-compress-vary-etag): Compresses and appends Accept-Encoding to existing Vary
// before computing ETag; removing drops Vary: Origin and miscomputes ETags.
fn dispatch_egress_pipeline(
    cfg:          server::ServerPipelineConfig&,
    req:          const http::Request&,
    res:          http::Response&,
    mask:         u64,
    now_ns:       u64 = 0,
    ext_slot_idx: i32 = -1,
) {
    let egress_mask = mask & 0xFFFFFFFF00000000;
    let compress_bits = server::STAGE_EGRESS_COMPRESS_GZIP |
        server::STAGE_EGRESS_COMPRESS_BROTLI |
        server::STAGE_EGRESS_COMPRESS_ZSTD;
    if (egress_mask & compress_bits) != 0 {
        let _ = stage_server_compress(req, res, egress_mask, cfg.memo, cfg.gzip_level);
    }
    if http::header(req, rfc::HEADER_WANT_CONTENT_DIGEST).len > 0 && res.body.len > 0 {
        let _ = http::set_response_content_digest(res);
    }
    if (egress_mask & server::STAGE_EGRESS_ETAG) != 0 {
        let _ = stage_server_etag(req, res, cfg.memo);
    }
    if (egress_mask & server::STAGE_EGRESS_SECURITY_HEADERS) != 0 {
        let _ = stage_server_security_headers(res);
    }
    if (egress_mask & (server::STAGE_EGRESS_METRICS | server::STAGE_EGRESS_ACCESS_LOG)) != 0 {
        let e_idx: i64 = ext_slot_idx;
        if e_idx >= 0 && e_idx < cfg.ext_pool.slots.len {
            let _ = stage_server_metrics_log(cfg.ext_pool.slots[e_idx], res, egress_mask, now_ns);
        } else {
            var dummy_ext = RequestExtensions { start_time_ns: now_ns, .. };
            let _ = stage_server_metrics_log(dummy_ext, res, egress_mask, now_ns);
        }
    }
}
