// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Shared internal JOSE, JWE, key validation, JSON formatting, and Digest lexer helpers.
// ============================================================================
// Shared Auth Internal Primitives (auth/internal.goose, wing_auth_internal)
// ----------------------------------------------------------------------------
//   dup-key/JSON -> each_json_member / is_header_key_present / seen_custom_keys_contains
//   key checks   -> hmac_min_key_len / is_valid_jwk_ec_* / is_canonical_jwk_rsa_params
//   JWE framing  -> split_jwe_compact_parts / parse_jwe_protected_header / build_concat_kdf_input
//   Digest lexer -> scan_{digest,qop}_token_len / try_consume_quoted_char / append_digest_*
//
// Usage:
//   let min_bytes = auth_internal::hmac_min_key_len(auth::JwtAlg.HS256);
// ============================================================================
namespace wing_auth_internal;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import crypto.bignum.ec;
import json;
import core;
import rfc.http;
import .types;

namespace auth = wing_auth;
namespace core = wing_core;
namespace rfc = wing_rfc;

// ---- Shared JSON Key Tracking & Algorithm Metadata -----------------------

struct SeenHeaderKey {
    name: u8[..64] = [],
}

struct SeenCustomKey {
    name: u8[..128] = [],
}

inline fn is_header_key_present(name: const u8[:], seen: const SeenHeaderKey[:]) -> bool {
    for &o in seen {
        if o.name[..] == name { return true; }
    }
    return false;
}

inline fn seen_custom_keys_contains(key: const u8[:], seen: const SeenCustomKey[..64]) -> bool {
    for &sc in seen {
        if sc.name[..] == key { return true; }
    }
    return false;
}

fn jwt_alg_to_string(alg: auth::JwtAlg) -> const u8[:] {
    return match alg {
        Unspecified => "",
        None => "none",
        HS256 => "HS256",
        HS384 => "HS384",
        HS512 => "HS512",
        EdDSA => "EdDSA",
        ES256 => "ES256",
        ES384 => "ES384",
        RS256 => "RS256",
        RS384 => "RS384",
        RS512 => "RS512",
        PS256 => "PS256",
        PS384 => "PS384",
        PS512 => "PS512",
        Unknown => "unknown",
    };
}

// RFC 7518 Section 3.2: HMAC with SHA-2 Functions - key must be at least hash output length.
inline fn hmac_min_key_len(alg: auth::JwtAlg) -> i64 {
    return match alg {
        HS256 => rfc::HMAC_SHA256_MAC_LEN,
        HS384 => rfc::HMAC_SHA384_MAC_LEN,
        HS512 => rfc::HMAC_SHA512_MAC_LEN,
        _ => 0,
    };
}

// ---- JWE & ConcatKDF Internal Helpers (RFC 7516 / RFC 7518 §4.6.2) -------

inline fn append_be32_prefixed_slice<B>(buf: B&, s: const u8[:]) -> bool {
    guard s.len >= 0 && s.len <= 0x7FFFFFFF else { return false; }
    var len_be: u8[4] = [0; 4];
    goose_core::write_be_u32_at(len_be[..], 0, (s.len & 0x7FFFFFFF) as u32);
    return buf.try_append(len_be[..]) && buf.try_append(s);
}

inline fn build_concat_kdf_input<B>(
    buf:      B&,
    z:        const u8[:],
    alg_id:   const u8[:],
    apu:      const u8[:],
    apv:      const u8[:],
    key_bits: u32,
) -> bool {
    var round_be: u8[4] = [0, 0, 0, 1];
    var bits_be:  u8[4] = [0; 4];
    goose_core::write_be_u32_at(bits_be[..], 0, key_bits);
    return buf.try_append(round_be[..]) &&
        buf.try_append(z) &&
        append_be32_prefixed_slice(buf, alg_id) &&
        append_be32_prefixed_slice(buf, apu) &&
        append_be32_prefixed_slice(buf, apv) &&
        buf.try_append(bits_be[..]);
}

inline fn read_jwe_str_field<B>(reader: json::Reader&, dst: B&, had_err: bool&) {
    if json::peek(reader) != '"' || !goose_core::read_json_string_into(reader, dst) || dst.len == 0 {
        if json::peek(reader) != '"' { json::skip(reader); }
        dst.clear();
        had_err = true;
    }
}

inline fn read_jwe_epk_field(
    epk_key:  const u8[:],
    reader:   json::Reader&,
    hdr:      auth::JweHeader&,
    seen_epk: SeenHeaderKey[..8]&,
    had_err:  bool&,
) {
    if epk_key.contains('\\') || is_header_key_present(epk_key, seen_epk[..]) {
        had_err = true;
        json::skip(reader);
        return;
    }
    var item = SeenHeaderKey { .. };
    if !item.name.try_set(epk_key) || !seen_epk.try_push(item) {
        had_err = true;
        json::skip(reader);
        return;
    }
    if epk_key == "kty" { read_jwe_str_field(reader, hdr.epk_kty, had_err); return; }
    if epk_key == "crv" { read_jwe_str_field(reader, hdr.epk_crv, had_err); return; }
    if epk_key == "x" { read_jwe_str_field(reader, hdr.epk_x, had_err); return; }
    if epk_key == "y" { read_jwe_str_field(reader, hdr.epk_y, had_err); return; }
    if epk_key == "d" || epk_key == "k" { had_err = true; }
    json::skip(reader);
}

inline fn read_jwe_epk_member(reader: json::Reader&, hdr: auth::JweHeader&, had_err: bool&) {
    guard !hdr.has_epk && json::peek(reader) == '{' else {
        json::skip(reader);
        had_err = true;
        return;
    }
    hdr.has_epk = true;
    var seen_epk: SeenHeaderKey[..8] = [];
    json::each_member(reader) { epk_key =>
        read_jwe_epk_field(epk_key, reader, hdr, seen_epk, had_err);
    };
}

inline fn read_jwe_protected_member(
    key:       const u8[:],
    reader:    json::Reader&,
    seen_keys: SeenHeaderKey[..16]&,
    hdr:       auth::JweHeader&,
    had_err:   bool&,
) {
    if key.contains('\\') || is_header_key_present(key, seen_keys[..]) {
        had_err = true;
        json::skip(reader);
        return;
    }
    var seen_item = SeenHeaderKey { .. };
    if !seen_item.name.try_set(key) || !seen_keys.try_push(seen_item) {
        had_err = true;
        json::skip(reader);
        return;
    }
    if key == "alg" { read_jwe_str_field(reader, hdr.alg, had_err); return; }
    if key == "enc" { read_jwe_str_field(reader, hdr.enc, had_err); return; }
    if key == "kid" {
        var tmp_kid: u8[..2048] = [];
        read_jwe_str_field(reader, tmp_kid, had_err);
        if !had_err && tmp_kid.len <= 64 {
            let _ = hdr.kid.try_set(tmp_kid[..]);
        } else {
            hdr.kid.clear();
        }
        return;
    }
    if key == "apu" { read_jwe_str_field(reader, hdr.apu, had_err); return; }
    if key == "apv" { read_jwe_str_field(reader, hdr.apv, had_err); return; }
    if key == "epk" { read_jwe_epk_member(reader, hdr, had_err); return; }
    if key == "crit" || key == "zip" {
        had_err = true;
        json::skip(reader);
        return;
    }
    json::skip(reader);
}

// Parses an RFC 7516 §4 Base64URL-encoded JWE Protected Header into `out`.
//
// Example:
//   protected_b64 = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0"
//   returns: true, out.alg = "dir", out.enc = "A256GCM"
fn parse_jwe_protected_header(protected_b64: const u8[:], out: auth::JweHeader&) -> bool {
    out = auth::JweHeader { .. };
    guard protected_b64.len > 0 && protected_b64.len <= auth::MAX_JWT_HEADER_PART_LEN else { return false; }
    guard protected_b64.index_of_byte('=') == -1 else { return false; }
    var hdr_json: u8[..2048] = [];
    guard core::base64url_decode(protected_b64, hdr_json) else { return false; }
    guard hdr_json.len > 0 && hdr_json[..].validate_utf8() else { return false; }

    var reader = json::reader(hdr_json[..]);
    guard json::peek(reader) == '{' else { return false; }
    var seen_keys: SeenHeaderKey[..16] = [];
    var hdr = auth::JweHeader { .. };
    var had_err = false;
    json::each_member(reader) { key =>
        read_jwe_protected_member(key, reader, seen_keys, hdr, had_err);
    };
    guard json::finish(reader) && !had_err && hdr.alg.len > 0 && hdr.enc.len > 0 else { return false; }
    out = hdr;
    return true;
}

struct JweParts {
    d1: i64 = -1,
    d2: i64 = -1,
    d3: i64 = -1,
    d4: i64 = -1,
}

// Splits an RFC 7516 JWE Compact Serialization into its 4 dot positions (5 segments).
//
// Example:
//   token = "hdr..iv.ct.tag"
//   returns: JweParts { d1: 3, d2: 4, d3: 7, d4: 10 }, ok = true
fn split_jwe_compact_parts(token: const u8[:]) -> JweParts, bool {
    var parts = JweParts { .. };
    guard token.len > 0 && token.len <= auth::MAX_JWT_TOKEN_LEN else { return parts, false; }
    for i in token.len {
        if token[i] == '.' {
            if parts.d1 == -1 {
                parts.d1 = i;
            } else if parts.d2 == -1 {
                parts.d2 = i;
            } else if parts.d3 == -1 {
                parts.d3 = i;
            } else if parts.d4 == -1 {
                parts.d4 = i;
            } else {
                return JweParts { .. }, false;
            }
        }
    }
    let valid = parts.d1 > 0 && parts.d2 > parts.d1 && parts.d3 > parts.d2 &&
        parts.d4 > parts.d3 && parts.d4 < goose_core::sub_sat_i64(token.len, 1);
    guard valid else { return JweParts { .. }, false; }
    return parts, true;
}

// ---- Digest Internal Helpers (RFC 7616) ----------------------------------

inline fn is_valid_quoted_digest_byte(b: u8) -> bool {
    return goose_core::is_ascii_printable(b) || b >= 0x80;
}

// Consumes one quoted-pair or unescaped character at `pos` into `out`.
//
// Example:
//   s = "\"\\a\"", pos = 1
//   returns: ok = true, pos = 3, out = "a"
// Defense(header-ctl): Rejects ASCII CTLs (0x00..0x1F, 0x7F) in quoted Digest params via
// is_valid_quoted_digest_byte to block control-byte injection.
inline fn try_consume_quoted_char<B>(s: const u8[:], pos: i64&, out: B&) -> bool {
    let cur = pos;
    guard cur >= 0 && cur < s.len else { return false; }
    let b = s[cur];
    let next_pos = goose_core::add_sat_i64(cur, 1);
    if b == '\\' {
        guard next_pos >= 0 && next_pos < s.len else { return false; }
        let esc = s[next_pos];
        guard is_valid_quoted_digest_byte(esc) && out.try_push(esc) else { return false; }
        pos = goose_core::add_sat_i64(next_pos, 1);
        return true;
    }
    guard is_valid_quoted_digest_byte(b) && out.try_push(b) else { return false; }
    pos = next_pos;
    return true;
}

inline fn is_digest_token_delim(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == ',' || b == '\r' || b == '\n';
}

// Scans an unquoted digest token length up to whitespace, comma, or newline (RFC 7616 §3.3).
//
// Example:
//   s = "token123, next=val"
//   returns: 8 (length of "token123")
inline fn scan_digest_token_len(s: const u8[:]) -> i64 {
    var n: i64 = 0;
    for b in s {
        if is_digest_token_delim(b) || !goose_core::is_tchar(b) { break; }
        n++;
    }
    return n;
}

// Scans the byte length of a single qop token up to delimiter (RFC 7616 Section 3.3).
//
// Example:
//   s = "auth-int, auth"
//   returns: 8
inline fn scan_qop_token_len(s: const u8[:]) -> i64 {
    var n: i64 = 0;
    for b in s {
        if !goose_core::is_tchar(b) { break; }
        n++;
    }
    return n;
}

const DIGEST_STACK_FAST_CAP: i64 = 1024;

inline fn append_digest_pair<B>(out: B&, a: const u8[:], b: const u8[:]) {
    out.append(a);
    out.push(':');
    out.append(b);
}

inline fn append_digest_triple<B>(out: B&, a: const u8[:], b: const u8[:], c: const u8[:]) {
    out.append(a);
    out.push(':');
    out.append(b);
    out.push(':');
    out.append(c);
}

inline fn append_digest_kd_parts<B>(
    out:        B&,
    ha1_hex:    const u8[:],
    nonce:      const u8[:],
    nc_str:     const u8[:],
    cnonce:     const u8[:],
    active_qop: const u8[:],
    ha2_hex:    const u8[:],
) {
    out.append(ha1_hex);
    out.push(':');
    out.append(nonce);
    out.push(':');
    if active_qop.len > 0 {
        out.append(nc_str);
        out.push(':');
        out.append(cnonce);
        out.push(':');
        out.append(active_qop);
        out.push(':');
    }
    out.append(ha2_hex);
}

// ---- Shared EC / RSA / Key Validators -----------------------------------

let C_P521: bignum::Curve = bignum::p521();

inline fn is_valid_p384_private_key(priv_key: const u8[48]&) -> bool {
    defer core::secure_scrub_stack();
    var sc, ok = bignum::ec_scalar(core::C_P384, priv_key[..]);
    defer core::secure_zeroize_u32_slice(sc[..]);
    return ok;
}

inline fn is_valid_jwk_ec_p256_coords(x: const u8[:], y: const u8[:]) -> bool {
    guard x.len == 32 && y.len == 32 else { return false; }
    var pub_pt: u8[..65] = [];
    pub_pt.push(0x04);
    pub_pt.append(x);
    pub_pt.append(y);
    let _, ok_pt = core::decode_p256_public_key(pub_pt[..]);
    return ok_pt;
}

inline fn is_valid_jwk_ec_p384_coords(x: const u8[:], y: const u8[:]) -> bool {
    guard x.len == 48 && y.len == 48 else { return false; }
    var pub_pt: u8[..97] = [];
    pub_pt.push(0x04);
    pub_pt.append(x);
    pub_pt.append(y);
    let _, ok_pt = core::decode_p384_public_key(pub_pt[..]);
    return ok_pt;
}

inline fn is_valid_jwk_ec_p521_coords(x: const u8[:], y: const u8[:]) -> bool {
    guard x.len == 66 && y.len == 66 else { return false; }
    var pub_pt: u8[..133] = [];
    pub_pt.push(0x04);
    pub_pt.append(x);
    pub_pt.append(y);
    let _, ok_pt = bignum::ec_decode(C_P521, pub_pt[..]);
    return ok_pt;
}

inline fn is_canonical_jwk_rsa_params(n_be: const u8[:], e_be: const u8[:]) -> bool {
    guard n_be.len >= 256 && n_be.len <= 512 && e_be.len >= 1 && e_be.len <= 8 else { return false; }
    let n_last = goose_core::sub_sat_i64(n_be.len, 1);
    guard n_last >= 0 && n_last < n_be.len else { return false; }
    guard (n_be[0] & 0x80) != 0 else { return false; }
    guard (n_be[n_last] & 1) == 1 else { return false; }
    return e_be[0] != 0 && core::is_valid_rsa_public_exponent(e_be, n_be);
}

inline fn has_nonzero_byte_32(buf: const u8[32]&) -> bool {
    var acc: u8 = 0;
    for b in buf { acc = acc | b; }
    return acc != 0;
}

// ---- Shared JSON Member Formatting Helpers -------------------------------

inline fn append_json_str_member<B>(
    key:   const u8[:],
    val:   const u8[:],
    first: bool&,
    out:   B&,
) -> bool {
    guard val.len > 0 else { return true; }
    if !first { guard out.try_push(',' as u8) else { return false; } }
    first = false;
    return goose_core::try_format_json_key(out, key) && goose_core::try_format_json_string(out, val);
}

inline fn append_json_int_member<B>(
    key:   const u8[:],
    val:   i64,
    first: bool&,
    out:   B&,
) -> bool {
    guard val >= 0 else { return true; }
    if !first { guard out.try_push(',' as u8) else { return false; } }
    first = false;
    return goose_core::try_format_json_key(out, key) && goose_core::try_format_i64_dec(val, out);
}

inline fn serialize_audiences_member<B>(
    claims: const auth::JwtClaims&,
    first:  bool&,
    out:    B&,
) -> bool {
    if claims.audiences.len > 1 {
        if !first { guard out.try_push(',' as u8) else { return false; } }
        first = false;
        guard out.try_append("\"aud\":[") else { return false; }
        for &a, i in claims.audiences {
            if i > 0 { guard out.try_push(',' as u8) else { return false; } }
            guard goose_core::try_format_json_string(out, a[..]) else { return false; }
        }
        return out.try_push(']' as u8);
    }
    if claims.audiences.len == 1 {
        for &a in claims.audiences {
            return append_json_str_member("aud", a[..], first, out);
        }
    }
    if claims.aud.len > 0 {
        return append_json_str_member("aud", claims.aud[..], first, out);
    }
    return true;
}

inline fn serialize_custom_claim<B>(
    c:     const auth::JwtClaimItem&,
    first: bool&,
    out:   B&,
) -> bool {
    if !first { guard out.try_push(',' as u8) else { return false; } }
    first = false;
    guard goose_core::try_format_json_key(out, c.key[..]) else { return false; }
    if c.is_num {
        return goose_core::try_format_i64_dec(c.val_num, out);
    }
    if c.is_bool {
        return out.try_append(if c.val_bool { "true" } else { "false" });
    }
    return goose_core::try_format_json_string(out, c.val_str[..]);
}

// Appends a validated, non-standard, non-duplicate `crit` parameter name to `list` (RFC 7515 §4.1.11).
inline fn append_unique_crit_param(list: auth::CritParam[..8]&, name: const u8[:]) -> bool {
    guard name.len > 0 && !rfc::is_standard_jws_header_param(name) else { return false; }
    for &cp in list {
        guard cp.name[..] != name else { return false; }
    }
    var item = auth::CritParam { .. };
    return item.name.try_set(name) && list.try_push(item);
}

// ---- BCE-Safe JSON Object Member Scanner ---------------------------------

inline fn peek_json_ws(r: json::Reader&) -> u8 {
    let text = r.text;
    var pos = r.pos;
    guard pos >= 0 else { return 0; }
    for _ in text.len {
        guard pos >= 0 && pos < text.len else { break; }
        let b = text[pos];
        if b != ' ' && b != '\n' && b != '\r' && b != '\t' {
            r.pos = pos;
            return b;
        }
        pos++;
    }
    r.pos = text.len;
    return 0;
}

inline fn consume_json_char(r: json::Reader&, expected: u8) -> bool {
    let c = peek_json_ws(r);
    let pos = r.pos;
    guard c == expected && pos >= 0 && pos < r.text.len else { return false; }
    r.pos = pos + 1;
    return true;
}

// Scans a JSON object member key and trailing ':' at `r.pos`, setting `r.error` on failure.
//
// Example:
//   r at "\"sub\":\"u1\""
//   returns: "sub", ok = true (advances r.pos past ':')
fn read_json_member_key(r: json::Reader&) -> const u8[:], bool {
    guard consume_json_char(r, '"') else {
        json::fail(r, "expected a key");
        return "", false;
    }
    let text = r.text;
    let start = r.pos;
    let end, escaped = json::scan_string(text, start);
    guard start >= 0 && end >= start && end < text.len else {
        json::fail(r, "bad string");
        return "", false;
    }
    let key_slice = text[start..end];
    if escaped && !goose_core::validate_json_string_body(text, start, end) {
        json::fail(r, "bad string");
        return "", false;
    }
    r.pos = end + 1;
    guard consume_json_char(r, ':') else {
        json::fail(r, "expected ':'");
        return "", false;
    }
    return key_slice, true;
}

fn each_json_member<F>(r: json::Reader&) {
    guard consume_json_char(r, '{') else {
        json::fail(r, "expected '{'");
        return;
    }
    if consume_json_char(r, '}') { return; }
    loop {
        let key_slice, ok_key = read_json_member_key(r);
        guard ok_key else { return; }
        F(key_slice);
        if consume_json_char(r, ',') { continue; }
        if !consume_json_char(r, '}') { json::fail(r, "expected ',' or '}'"); }
        return;
    }
}
