// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal JWK JSON parsing, validation, and X.509 SPKI binding helpers.
// ============================================================================
// Internal JWK Parsing & Finalization (auth/jwk_internal.goose)
// ----------------------------------------------------------------------------
//   JSON object -> parse_jwk_key_{ident,material} -> validate_jwk_x5c_and_ops
//               -> finalize_{okp,oct,ec,rsa}_key -> JwksKey
//   kty codec   -> parse_jwk_key_type / jwk_key_type_to_string
//
// Usage:
//   let kty = auth_internal::parse_jwk_key_type("EC");
// ============================================================================
namespace wing_auth_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import json;
import core;
import tls.types;
import tls.x509;
import tls.x509_chain_internal;
import rfc.http;
import .types;
import .internal;

namespace auth = wing_auth;
namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

fn jwk_key_type_to_string(kty: auth::JwkKeyType) -> const u8[:] {
    return match kty {
        OKP => "OKP",
        Oct => "oct",
        EC => "EC",
        RSA => "RSA",
        Unknown => "unknown",
    };
}

// Parses a JWK "kty" parameter value into a JwkKeyType enum (RFC 7517 §4.1).
//
// Example:
//   s = "OKP"
//   returns: JwkKeyType.OKP
fn parse_jwk_key_type(s: const u8[:]) -> auth::JwkKeyType {
    if s == "OKP" { return auth::JwkKeyType.OKP; }
    if s == "oct" { return auth::JwkKeyType.Oct; }
    if s == "EC" { return auth::JwkKeyType.EC; }
    if s == "RSA" { return auth::JwkKeyType.RSA; }
    return auth::JwkKeyType.Unknown;
}

inline fn read_nonempty_jwk_str<B>(reader: json::Reader&, dst: B&, invalid: bool&) {
    guard json::peek(reader) == '"' else {
        json::skip(reader);
        dst.clear();
        invalid = true;
        return;
    }
    if !goose_core::read_json_string_into(reader, dst) || dst.len == 0 {
        dst.clear();
        invalid = true;
    }
}

fn classify_jwk_key_op(op: const u8[:]) -> u8, u8 {
    if op == "sign" { return 1, auth::JWK_OP_SIGN; }
    if op == "verify" { return 2, auth::JWK_OP_VERIFY; }
    if op == "encrypt" { return 4, auth::JWK_OP_ENCRYPT; }
    if op == "decrypt" { return 8, auth::JWK_OP_ENCRYPT; }
    if op == "wrapKey" { return 16, auth::JWK_OP_ENCRYPT; }
    if op == "unwrapKey" { return 32, auth::JWK_OP_ENCRYPT; }
    if op == "deriveKey" { return 64, auth::JWK_OP_ENCRYPT; }
    if op == "deriveBits" { return 128, auth::JWK_OP_ENCRYPT; }
    return 0, 0;
}

// Parses JWK "key_ops" array into key_item.key_ops bitmask (RFC 7517 §4.3).
//
// Example:
//   reader at "[\"sign\",\"verify\"]"
//   sets: key_item.key_ops = JWK_OP_SIGN | JWK_OP_VERIFY
inline fn parse_jwk_key_ops_array(reader: json::Reader&, key_item: auth::JwksKey&) {
    guard json::peek(reader) == '[' else {
        json::skip(reader);
        key_item.has_invalid_type = true;
        return;
    }
    var count:    i64 = 0;
    var seen_ops: u8  = 0;
    json::each_element(reader) {
        count = goose_core::add_sat_i64(count, 1);
        guard json::peek(reader) == '"' else {
            json::skip(reader);
            key_item.has_invalid_type = true;
            return;
        }
        var op_buf: u8[..16] = [];
        if !goose_core::read_json_string_into(reader, op_buf) {
            key_item.has_invalid_type = true;
            return;
        }
        let spec_bit, role_bit = classify_jwk_key_op(op_buf[..]);
        if spec_bit == 0 || (seen_ops & spec_bit) != 0 {
            key_item.has_invalid_type = true;
        } else {
            seen_ops = seen_ops | spec_bit;
            key_item.key_ops = key_item.key_ops | role_bit;
        }
    };
    if count == 0 {
        key_item.has_invalid_type = true;
    }
}

// Parses JWK identity and usage fields ("use", "kid", "key_ops", "x5t#S256") from JSON reader (RFC 7517 §4).
//
// Example:
//   field_key = "kid", json string = "key-1"
//   sets: key_item.kid = "key-1", returns: true
fn parse_jwk_key_ident(
    field_key: const u8[:],
    reader:    json::Reader&,
    key_item:  auth::JwksKey&,
) -> bool {
    if field_key == "use" {
        read_nonempty_jwk_str(reader, key_item.use, key_item.has_invalid_type);
        return true;
    }
    if field_key == "kid" {
        read_nonempty_jwk_str(reader, key_item.kid, key_item.has_invalid_type);
        return true;
    }
    if field_key == "key_ops" {
        parse_jwk_key_ops_array(reader, key_item);
        return true;
    }
    if field_key == "x5t#S256" {
        read_nonempty_jwk_str(reader, key_item.x5t_s256, key_item.has_invalid_type);
        return true;
    }
    return false;
}

struct JwkRawMaterial {
    raw_x:        u8[..128]        = [],
    raw_y:        u8[..128]        = [],
    raw_k:        u8[..128]        = [],
    raw_n:        u8[..1024]       = [],
    raw_e:        u8[..32]         = [],
    x5c_buf:      u8[..16384]      = [],
    x5c_spans:    tls::Span16[..8] = [],
    has_x5c:      bool             = false,
    x5c_over_cap: bool             = false,
}

// RFC 7517 Section 4.7: "x5c" (X.509 Certificate Chain) Parameter - every chain entry must be valid PKIX DER.
inline fn append_valid_x5c_cert_b64(reader: json::Reader&, mat: JwkRawMaterial&) -> bool {
    var b64_buf: u8[..3072] = [];
    var der_buf: u8[..2048] = [];
    guard goose_core::read_json_string_into(reader, b64_buf) && b64_buf.len > 0 else { return false; }
    guard core::base64_decode(b64_buf[..], der_buf) && der_buf.len > 0 else { return false; }
    var cert = tls::ParsedCert { .. };
    guard tls::parse_x509_certificate(der_buf[..], cert) else { return false; }
    let off = mat.x5c_buf.len;
    guard off >= 0 && off <= 0xFFFF && der_buf.len <= 0xFFFF else { return false; }
    if mat.x5c_spans.len >= mat.x5c_spans.cap ||
        goose_core::add_sat_i64(off, der_buf.len) > mat.x5c_buf.cap {
        mat.x5c_over_cap = true;
        return true;
    }
    guard mat.x5c_buf.try_append(der_buf[..]) else {
        mat.x5c_over_cap = true;
        return true;
    }
    let sp = tls::Span16 { offset: off as u16, length: der_buf.len as u16 };
    guard mat.x5c_spans.try_push(sp) else {
        mat.x5c_over_cap = true;
        return true;
    }
    return true;
}

// Parses JWK "x5c" certificate chain array and stores decoded DER certs in `mat` (RFC 7517 §4.7).
//
// Example:
//   reader at "[\"MIIB...\"]"
//   sets: mat.has_x5c = true, mat.x5c_spans.len = 1
inline fn parse_jwk_x5c_array(
    reader:   json::Reader&,
    mat:      JwkRawMaterial&,
    key_item: auth::JwksKey&,
) {
    guard json::peek(reader) == '[' else {
        json::skip(reader);
        key_item.has_invalid_type = true;
        return;
    }
    mat.has_x5c = true;
    var count: i64 = 0;
    json::each_element(reader) {
        if json::peek(reader) != '"' {
            json::skip(reader);
            key_item.has_invalid_type = true;
        } else if !append_valid_x5c_cert_b64(reader, mat) {
            key_item.has_invalid_type = true;
        }
        count = goose_core::add_sat_i64(count, 1);
    };
    if count == 0 {
        key_item.has_invalid_type = true;
    }
}

inline fn read_jwk_material_field<B>(reader: json::Reader&, dst: B&, key_item: auth::JwksKey&) -> bool {
    if !goose_core::read_json_string_into(reader, dst) || dst[..].index_of_byte('=') != -1 {
        dst.clear();
        key_item.has_invalid_type = true;
    }
    return true;
}

// Parses JWK cryptographic material fields ("x", "y", "k", "n", "e", "x5c") from JSON reader (RFC 7517 §4).
//
// Example:
//   field_key = "x", json string = "base64url..."
//   stores in mat.raw_x, returns: true
fn parse_jwk_key_material(
    field_key: const u8[:],
    reader:    json::Reader&,
    mat:       JwkRawMaterial&,
    key_item:  auth::JwksKey&,
) -> bool {
    if field_key == "x" { return read_jwk_material_field(reader, mat.raw_x, key_item); }
    if field_key == "y" { return read_jwk_material_field(reader, mat.raw_y, key_item); }
    if field_key == "k" { return read_jwk_material_field(reader, mat.raw_k, key_item); }
    if field_key == "n" { return read_jwk_material_field(reader, mat.raw_n, key_item); }
    if field_key == "e" { return read_jwk_material_field(reader, mat.raw_e, key_item); }
    if field_key == "x5c" {
        parse_jwk_x5c_array(reader, mat, key_item);
        return true;
    }
    return false;
}

fn finalize_okp_key(raw_x: const u8[:], key_item: auth::JwksKey&) -> bool {
    // RFC 8037 §2 & §3.1: OKP curve MUST be Ed25519 for EdDSA signatures
    guard key_item.crv[..] == "Ed25519" else { return false; }
    guard key_item.alg == auth::JwtAlg.Unspecified || key_item.alg == auth::JwtAlg.EdDSA else { return false; }
    guard raw_x.len > 0 else { return false; }
    var decoded_x: u8[..64] = [];
    guard core::base64url_decode(raw_x, decoded_x) else { return false; }
    guard decoded_x.len == rfc::ED25519_KEY_LEN else { return false; }
    for i in rfc::ED25519_KEY_LEN {
        key_item.public_key[i] = decoded_x[i];
    }
    key_item.valid = true;
    return true;
}

fn finalize_oct_key(raw_k: const u8[:], key_item: auth::JwksKey&) -> bool {
    let min_len = if key_item.alg == auth::JwtAlg.Unspecified {
        rfc::HMAC_SHA256_MAC_LEN
    } else {
        hmac_min_key_len(key_item.alg)
    };
    guard min_len > 0 && raw_k.len > 0 else { return false; }
    var decoded_k: u8[..128] = [];
    defer core::secure_zeroize_slice(decoded_k[..]);
    guard core::base64url_decode(raw_k, decoded_k) else { return false; }
    // RFC 7518 Section 3.2: HMAC with SHA-2 Functions - key must be at least hash output length
    guard decoded_k.len >= min_len && decoded_k.len <= key_item.symmetric_key.cap else {
        return false;
    }
    let _ = key_item.symmetric_key.try_set(decoded_k[..]);
    key_item.valid = true;
    return true;
}

fn finalize_ec_key(raw_x: const u8[:], raw_y: const u8[:], key_item: auth::JwksKey&) -> bool {
    // RFC 7518 §6.2: EC curves P-256 (ES256) and P-384 (ES384)
    let is_p256 = key_item.crv[..] == "P-256" &&
        (key_item.alg == auth::JwtAlg.Unspecified || key_item.alg == auth::JwtAlg.ES256);
    let is_p384 = key_item.crv[..] == "P-384" &&
        (key_item.alg == auth::JwtAlg.Unspecified || key_item.alg == auth::JwtAlg.ES384);
    guard is_p256 || is_p384 else { return false; }
    guard raw_x.len > 0 && raw_y.len > 0 else { return false; }
    var decoded_x: u8[..64] = [];
    var decoded_y: u8[..64] = [];
    guard core::base64url_decode(raw_x, decoded_x) && core::base64url_decode(raw_y, decoded_y) else { return false; }
    let coords_ok = if is_p256 {
        is_valid_jwk_ec_p256_coords(decoded_x[..], decoded_y[..])
    } else {
        is_valid_jwk_ec_p384_coords(decoded_x[..], decoded_y[..])
    };
    guard coords_ok else { return false; }
    guard key_item.ec_x.try_set(decoded_x[..]) && key_item.ec_y.try_set(decoded_y[..]) else { return false; }
    key_item.valid = true;
    return true;
}

fn finalize_rsa_key(raw_n: const u8[:], raw_e: const u8[:], key_item: auth::JwksKey&) -> bool {
    // RFC 7518 §6.3: RSA modulus n and exponent e (Base64urlUInt without leading zero byte)
    let alg_ok = key_item.alg == auth::JwtAlg.Unspecified ||
        key_item.alg == auth::JwtAlg.RS256 || key_item.alg == auth::JwtAlg.RS384 ||
        key_item.alg == auth::JwtAlg.RS512 || key_item.alg == auth::JwtAlg.PS256 ||
        key_item.alg == auth::JwtAlg.PS384 || key_item.alg == auth::JwtAlg.PS512;
    guard alg_ok else { return false; }
    guard raw_n.len > 0 && raw_e.len > 0 else { return false; }
    var decoded_n: u8[..512] = [];
    var decoded_e: u8[..8]   = [];
    guard core::base64url_decode(raw_n, decoded_n) && core::base64url_decode(raw_e, decoded_e) else { return false; }
    guard is_canonical_jwk_rsa_params(decoded_n[..], decoded_e[..]) else { return false; }
    guard key_item.rsa_n.try_set(decoded_n[..]) && key_item.rsa_e.try_set(decoded_e[..]) else { return false; }
    key_item.valid = true;
    return true;
}

// RFC 7517 Section 4.7: "x5c" (X.509 Certificate Chain) Parameter - leaf DER must parse and match JWK alg & key.
inline fn validate_jwk_x5c_spki(leaf_der: const u8[:], key_item: const auth::JwksKey&) -> bool {
    guard key_item.kty != auth::JwkKeyType.Oct && key_item.kty != auth::JwkKeyType.Unknown else { return false; }
    var cert = tls::ParsedCert { .. };
    guard tls::parse_x509_certificate(leaf_der, cert) else { return false; }
    let spki_oid = tls::span_slice(leaf_der, cert.spki_alg_oid);
    var spki_pub = tls::span_slice(leaf_der, cert.spki_pubkey);
    if spki_pub.len >= 2 && spki_pub[0] == 0 {
        spki_pub = spki_pub[1..];
    }
    if key_item.kty == auth::JwkKeyType.OKP {
        return spki_oid == rfc::OID_ED25519[..] &&
            spki_pub.len == 32 &&
            core::ct_eq_bytes(spki_pub, key_item.public_key[..]);
    }
    if key_item.kty == auth::JwkKeyType.EC {
        if key_item.crv[..] == "P-256" {
            guard spki_oid == rfc::OID_SECP256R1[..] && spki_pub.len == 65 && spki_pub[0] == 0x04 else {
                return false;
            }
            return core::ct_eq_bytes(spki_pub[1..33], key_item.ec_x[..]) &&
                core::ct_eq_bytes(spki_pub[33..65], key_item.ec_y[..]);
        }
        guard key_item.crv[..] == "P-384" && spki_oid == rfc::OID_SECP384R1[..] &&
            spki_pub.len == 97 && spki_pub[0] == 0x04 else {
            return false;
        }
        return core::ct_eq_bytes(spki_pub[1..49], key_item.ec_x[..]) &&
            core::ct_eq_bytes(spki_pub[49..97], key_item.ec_y[..]);
    }
    if key_item.kty == auth::JwkKeyType.RSA {
        guard spki_oid == rfc::OID_RSA_ENCRYPTION[..] else { return false; }
        let cert_n, cert_e, ok_rsa = core::parse_rsa_public_key_der(spki_pub);
        guard ok_rsa else { return false; }
        return core::ct_eq_bytes(cert_n, key_item.rsa_n[..]) && core::ct_eq_bytes(cert_e, key_item.rsa_e[..]);
    }
    return false;
}

const JWK_X5C_KU_NON_REPUDIATION:   u16 = 0x4000; // RFC 5280 Section 4.2.1.3
const JWK_X5C_KU_DATA_ENCIPHERMENT: u16 = 0x1000; // RFC 5280 Section 4.2.1.3
const JWK_X5C_KU_KEY_AGREEMENT:     u16 = 0x0800; // RFC 5280 Section 4.2.1.3

inline fn leaf_key_usage_matches_jwk(cert: const tls::ParsedCert&, key_item: const auth::JwksKey&) -> bool {
    guard cert.has_key_usage else { return true; }
    let sig_mask = rfc::KEY_USAGE_DIGITAL_SIGNATURE | JWK_X5C_KU_NON_REPUDIATION;
    let enc_mask = rfc::KEY_USAGE_KEY_ENCIPHERMENT | JWK_X5C_KU_DATA_ENCIPHERMENT | JWK_X5C_KU_KEY_AGREEMENT;
    let wants_sig = key_item.use[..] == "sig" ||
        (key_item.key_ops & (auth::JWK_OP_SIGN | auth::JWK_OP_VERIFY)) != 0;
    let wants_enc = key_item.use[..] == "enc" || (key_item.key_ops & auth::JWK_OP_ENCRYPT) != 0;
    if wants_sig && (cert.key_usage & sig_mask) == 0 {
        return false;
    }
    if wants_enc && (cert.key_usage & enc_mask) == 0 {
        return false;
    }
    return true;
}

inline fn validate_x5c_node_constraints(
    cert:                  const tls::ParsedCert&,
    raw_cert:              const u8[:],
    idx:                   i64,
    total_len:             i64,
    non_self_issued_below: i64,
    now_unix:              i64,
    key_item:              const auth::JwksKey&,
) -> bool {
    guard !cert.has_unsupported_critical && !cert.has_malformed_policy_constraints else { return false; }
    guard tls_internal::x509_check_cert_spki_policy(cert, raw_cert) else { return false; }
    guard tls_internal::validate_chain_cert_validity(cert, now_unix, 0) == tls::Alert.CloseNotify else {
        return false;
    }
    let sig_oid = tls::span_slice(raw_cert, cert.sig_alg_oid);
    guard !rfc::is_forbidden_cert_signature_algorithm(sig_oid) else { return false; }
    if idx == 0 {
        guard leaf_key_usage_matches_jwk(cert, key_item) else { return false; }
    }
    if total_len > 1 && idx == 0 {
        guard !cert.is_ca else { return false; }
        if cert.has_key_usage && (cert.key_usage & rfc::KEY_USAGE_KEY_CERT_SIGN) != 0 {
            return false;
        }
        return true;
    }
    if idx > 0 {
        guard cert.has_basic_constraints && cert.is_ca && cert.bc_is_critical else { return false; }
        if cert.has_key_usage && (cert.key_usage & rfc::KEY_USAGE_KEY_CERT_SIGN) == 0 {
            return false;
        }
        if cert.path_len_constraint >= 0 && non_self_issued_below > cert.path_len_constraint {
            return false;
        }
    }
    return true;
}

// Verifies supplied `x5c` certificate links, constraints, and terminal self-signature when self-issued.
// Does not verify a non-self-issued terminal certificate against an omitted issuer or establish PKIX trust.
inline fn verify_jwk_x5c_chain_entries(
    mat:      const JwkRawMaterial&,
    now_unix: i64,
    key_item: const auth::JwksKey&,
) -> bool {
    guard !mat.x5c_over_cap && mat.x5c_spans.len > 0 && mat.x5c_spans.len <= 8 else { return false; }
    var chain_certs: tls::ParsedCert[..8] = [];
    var raw_certs:   const u8[:][..8]     = [];
    for &sp in mat.x5c_spans {
        let der = tls::span_slice(mat.x5c_buf[..], sp);
        var cert = tls::ParsedCert { .. };
        guard der.len > 0 && tls::parse_x509_certificate(der, cert) else { return false; }
        guard chain_certs.try_push(cert) && raw_certs.try_push(der) else { return false; }
    }
    guard !tls_internal::x509_detect_chain_cycles(chain_certs, raw_certs) else { return false; }

    let n = chain_certs.len;
    guard n > 0 && raw_certs.len == n else { return false; }
    for i in n {
        let non_si = tls_internal::x509_count_non_self_issued_below(chain_certs, raw_certs, i);
        guard i < chain_certs.len && i < raw_certs.len &&
            validate_x5c_node_constraints(chain_certs[i], raw_certs[i], i, n, non_si, now_unix, key_item) else {
            return false;
        }
    }
    for i in n - 1 {
        guard i + 1 < chain_certs.len && i + 1 < raw_certs.len else { return false; }
        let link = tls_internal::x509_validate_chain_linkage(
            chain_certs[i], raw_certs[i], chain_certs[i + 1], raw_certs[i + 1],
        );
        guard link == tls::Alert.CloseNotify else { return false; }
    }
    let top_idx = n - 1;
    guard tls_internal::x509_enforce_chain_name_constraints(chain_certs, raw_certs) == tls::Alert.CloseNotify else {
        return false;
    }
    guard top_idx >= 0 && top_idx < chain_certs.len && top_idx < raw_certs.len else { return false; }
    if tls_internal::x509_is_self_issued(chain_certs[top_idx], raw_certs[top_idx]) {
        let self_sig = tls_internal::x509_verify_cert_sig_with_pss(
            chain_certs[top_idx], raw_certs[top_idx], chain_certs[top_idx], raw_certs[top_idx],
        );
        guard self_sig == tls::Alert.CloseNotify else { return false; }
    }
    return true;
}

inline fn validate_jwk_x5c_and_ops(mat: const JwkRawMaterial&, key_item: auth::JwksKey&) -> bool {
    // RFC 7517 §4.3: "use" and "key_ops" MUST NOT be used together unless consistent
    if key_item.use[..] == "sig" && (key_item.key_ops & auth::JWK_OP_ENCRYPT) != 0 {
        return false;
    }
    if key_item.use[..] == "enc" && (key_item.key_ops & (auth::JWK_OP_SIGN | auth::JWK_OP_VERIFY)) != 0 {
        return false;
    }
    if mat.has_x5c {
        guard !mat.x5c_over_cap && mat.x5c_spans.len > 0 else { return false; }
        let leaf_der = tls::span_slice(mat.x5c_buf[..], mat.x5c_spans[0]);
        guard leaf_der.len > 0 && validate_jwk_x5c_spki(leaf_der, key_item) else { return false; }
        guard verify_jwk_x5c_chain_entries(mat, core::now().wall_sec, key_item) else { return false; }
        let digest = core::sha256(leaf_der);
        var computed_x5t: u8[..44] = [];
        core::base64url_encode(digest[..], computed_x5t);
        if key_item.x5t_s256.len > 0 {
            guard core::ct_eq_bytes(computed_x5t[..], key_item.x5t_s256[..]) else {
                return false;
            }
        } else {
            let _ = key_item.x5t_s256.try_set(computed_x5t[..]);
        }
    }
    return true;
}
