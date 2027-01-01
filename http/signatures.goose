// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9421 HTTP Message Signatures (obsoleting all previous draft-cavage specifications).
// Provides end-to-end cryptographic signing and verification of HTTP message components
// using RFC 8941 Structured Fields formatting for Signature-Input and Signature headers.
// Supports HMAC-SHA256, Ed25519, ECDSA-P256, ECDSA-P384, RSA-PSS, RSA-v1.5,
// request and response signing, @query-param, and component parameters (;sf, ;bs, ;key, ;tr, ;req).
// === HTTP Message Signatures (http/signatures.goose, RFC 9421) ===
//
//   base -> build_signature_base -> compute_raw_signature
//   sign -> sign_{request,response}{,_with,_ed25519}
//   verify -> verify_{signature,response_signature}{,_with,_ed25519}
//
// Usage:
//   let ok = http::sign_request_ed25519(req, "k1", priv_key);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .request;
import .response;
import .digest_fields;
import .sfv;
import http.sig_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- RFC 9421 Constants --------------------------------------------------

const SIG_ALG_ECDSA_P384_SHA384: const u8[:] = "ecdsa-p384-sha384"; // RFC 9421 Section 3.3.5

// Identifies the RFC 8941 Structured Field *container* type of an HTTP header when canonicalizing
// the `;sf` component parameter in RFC 9421 signatures. Unlike `SfType` and `SfvType` (which tag
// individual bare value types such as Integer or Token), this enum tags the top-level field shape.
// Defaults to `Unknown`, which causes canonical SF serialization to fail closed.
enum SigSfType {
    // Header field has no known or declared SF container shape; `serialize_sf_field_canonical`
    // returns false.
    Unknown,
    // Single parameterized SF Item (for example `available-dictionary` or `capsule-protocol`).
    Item,
    // SF List of items or inner lists (for example `accept-ch`).
    List,
    // SF Dictionary of keyed members (for example `signature`, `content-digest`, `priority`).
    Dictionary,
}

struct SigSfDecl {
    field: u8[..64]  = [],
    kind:  SigSfType = SigSfType.Unknown,
}

struct SignatureParams {
    label:              u8[..32]       = "sig1",
    key_id:             u8[..64]       = [],
    alg:                u8[..32]       = "hmac-sha256",
    created:            i64            = 0,
    expires:            i64            = 0,
    nonce:              u8[..64]       = [],
    components:         u8[..96][..16] = [],
    max_age_sec:        i64            = 0,
    require_timestamps: bool           = false,
    sf_types:           SigSfDecl[..8] = [],
}

// ---- Signature Base Generation (RFC 9421 Section 2.5) --------------------

fn build_signature_base<B>(
    req:    const Request&,
    params: const SignatureParams&,
    out:    B&,
) -> bool {
    var sp_line: u8[..2048] = [];
    guard http_internal::format_signature_params(params, sp_line) else { return false; }
    out.clear();
    return http_internal::build_signature_base_from_params_line(
        req, params.components, sp_line[..], out, params.sf_types[..],
    );
}

// ---- Cryptographic Engine (HMAC-SHA256, Ed25519, ECDSA-P256, RSA) --------

// Default in-memory key wrapper for UFCS `<Signer>` and `<Verifier>` injection.
struct MemoryKeySigner {
    key: u8[..1024] = [],
}

// Constructs a `MemoryKeySigner` with bounded key material (`<= 1024` bytes).
fn new_memory_key_signer(raw_key: const u8[:]) -> MemoryKeySigner, bool {
    var s = MemoryKeySigner { .. };
    guard raw_key.len > 0 && s.key.try_set(raw_key) else {
        return s, false;
    }
    return s, true;
}

// Zeroizes and clears secret key bytes in `MemoryKeySigner`.
fn clear_memory_key_signer(s: MemoryKeySigner&) {
    core::secure_zeroize_slice(s.key[..]);
    s.key.clear();
}

// Computes raw binary signature bytes for RFC 9421 `alg` over `sig_base`.
fn compute_raw_signature(
    alg:        const u8[:],
    secret_key: const u8[:],
    sig_base:   const u8[:],
    out_sig:    u8[..512]&,
) -> bool {
    out_sig.clear();
    let klen = secret_key.len;
    if alg == rfc::SIG_ALG_ED25519 {
        guard klen == 32 else { return false; }
        var seed_arr: u8[32] = [0; 32];
        defer core::secure_zeroize_32(seed_arr);
        for i in 32 { seed_arr[i] = secret_key[i]; }
        var ed_sig = core::ed25519_sign(seed_arr, sig_base);
        defer core::secure_zeroize_64(ed_sig);
        return out_sig.try_set(ed_sig[..]);
    } else if alg == rfc::SIG_ALG_ECDSA_P256_SHA256 {
        guard klen == 32 else { return false; }
        var priv_arr: u8[32] = [0; 32];
        defer core::secure_zeroize_32(priv_arr);
        for i in 32 { priv_arr[i] = secret_key[i]; }
        var ec_sig = core::ecdsa_p256_sign(priv_arr, sig_base);
        defer core::secure_zeroize_64(ec_sig);
        // Reject silent all-zero output from invalid P-256 scalar (EDGE-15).
        guard http_internal::has_nonzero_bytes(ec_sig[..32]) &&
              http_internal::has_nonzero_bytes(ec_sig[32..]) else {
            return false;
        }
        return out_sig.try_set(ec_sig[..]);
    } else if alg == SIG_ALG_ECDSA_P384_SHA384 {
        guard klen == 48 else { return false; }
        var priv_arr: u8[48] = [0; 48];
        defer core::secure_zeroize_48(priv_arr);
        for i in 48 { priv_arr[i] = secret_key[i]; }
        var ec_sig = core::ecdsa_p384_sign(priv_arr, sig_base);
        defer core::secure_zeroize_slice(ec_sig[..]);
        guard http_internal::has_nonzero_bytes(ec_sig[..48]) &&
              http_internal::has_nonzero_bytes(ec_sig[48..]) else {
            return false;
        }
        return out_sig.try_set(ec_sig[..]);
    } else if alg == rfc::SIG_ALG_HMAC_SHA256 {
        // RFC 9421 Section 3.3.3: HMAC Using SHA-256 requires a key of at least 256 bits (32 bytes).
        guard klen >= rfc::HMAC_SHA256_MAC_LEN else { return false; }
        var hmac_sig = core::hmac_sha256(secret_key, sig_base);
        defer core::secure_zeroize_32(hmac_sig);
        return out_sig.try_set(hmac_sig[..]);
    }
    return http_internal::compute_rsa_raw_signature(alg, secret_key, sig_base, out_sig);
}

// UFCS `<Signer>` implementation for `MemoryKeySigner`.
fn sign_message(
    signer:  const MemoryKeySigner&,
    alg:     const u8[:],
    tbs:     const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    guard signer.key.len > 0 else {
        out_sig.clear();
        return false;
    }
    return compute_raw_signature(alg, signer.key[..], tbs, out_sig);
}

// UFCS `<Verifier>` implementation for `MemoryKeySigner`.
fn verify_message(
    signer:       const MemoryKeySigner&,
    alg:          const u8[:],
    tbs:          const u8[:],
    received_sig: const u8[:],
) -> bool {
    guard signer.key.len > 0 else { return false; }
    return verify_crypto_signature(alg, signer.key[..], tbs, received_sig);
}

fn verify_crypto_signature(
    alg:          const u8[:],
    key_bytes:    const u8[:],
    sig_base:     const u8[:],
    received_sig: const u8[:],
) -> bool {
    if alg == rfc::SIG_ALG_ED25519 {
        guard key_bytes.len == 32 && received_sig.len == 64 else { return false; }
        var pub_arr: u8[32] = [0; 32];
        for i in 32 { pub_arr[i] = key_bytes[i]; }
        var sig_arr: u8[64] = [0; 64];
        for i in 64 { sig_arr[i] = received_sig[i]; }
        return core::ed25519_verify(pub_arr, sig_base, sig_arr);
    } else if alg == rfc::SIG_ALG_ECDSA_P256_SHA256 {
        guard received_sig.len == 64 else { return false; }
        return core::ecdsa_p256_verify_p1363(key_bytes, sig_base, received_sig);
    } else if alg == SIG_ALG_ECDSA_P384_SHA384 {
        // RFC 9421 Section 3.3.5: ECDSA P-384 signatures MUST be fixed-width 96-byte IEEE P1363 (r || s).
        guard received_sig.len == 96 else { return false; }
        return core::ecdsa_p384_verify_p1363(key_bytes, sig_base, received_sig);
    } else if alg == rfc::SIG_ALG_RSA_V1_5_SHA256 {
        if key_bytes.len > 0 && key_bytes[0] == 0x30 {
            return core::rsa_pkcs1_sha256_verify_der(key_bytes, sig_base, received_sig);
        }
        guard http_internal::is_valid_rsa_modulus_2048(key_bytes) else { return false; }
        let default_e: const u8[3] = [0x01, 0x00, 0x01];
        return core::rsa_pkcs1_sha256_verify(key_bytes, default_e[..], sig_base, received_sig);
    } else if alg == rfc::SIG_ALG_RSA_PSS_SHA512 {
        if key_bytes.len > 0 && key_bytes[0] == 0x30 {
            return core::rsa_pss_sha512_verify_der(key_bytes, sig_base, received_sig);
        }
        guard http_internal::is_valid_rsa_modulus_2048(key_bytes) else { return false; }
        let default_e: const u8[3] = [0x01, 0x00, 0x01];
        return core::rsa_pss_sha512_verify(key_bytes, default_e[..], sig_base, received_sig);
    } else if alg == rfc::SIG_ALG_HMAC_SHA256 {
        guard key_bytes.len >= rfc::HMAC_SHA256_MAC_LEN else { return false; }
        var expected_sig = core::hmac_sha256(key_bytes, sig_base);
        defer core::secure_zeroize_32(expected_sig);
        guard received_sig.len == expected_sig.len else { return false; }
        return core::ct_eq_bytes(received_sig, expected_sig[..]);
    }
    return false;
}

// Parses an RFC 8941 Structured Fields Dictionary for Signature header using SfType.Binary.
//
// Example:
//   header_val = "sig1=:ZXhhbXBsZQ==:", label = "sig1"
//   returns: "ZXhhbXBsZQ==", ok = true
fn extract_signature_value(header_val: const u8[:], label: const u8[:]) -> const u8[:], bool {
    var entries: SfDictEntry[..16] = [];
    guard parse_sf_dict(header_val, entries) else { return "", false; }
    for &entry in entries {
        if entry.key == label && entry.item.kind == SfType.Binary {
            return entry.item.str_val, true;
        }
    }
    return "", false;
}

// ---- Request Signing & Verification --------------------------------------

// Signs an HTTP request using an injected UFCS `<Signer>` (HSM / PKCS#11 / CloudKMS).
fn sign_request_with<Signer>(
    req:    Request&,
    params: const SignatureParams&,
    signer: Signer&,
) -> bool {
    guard http_internal::validate_sign_params_timestamps(params) else { return false; }
    var sig_base: u8[..4096] = [];
    defer core::secure_zeroize_slice(sig_base[..]);
    guard build_signature_base(req, params, sig_base) else {
        return false;
    }

    var raw_sig: u8[..512] = [];
    defer core::secure_zeroize_slice(raw_sig[..]);
    guard signer.sign_message(params.alg[..], sig_base[..], raw_sig) else {
        return false;
    }

    var b64_sig: u8[..1024] = [];
    core::base64_encode(raw_sig[..], b64_sig);
    return http_internal::attach_request_signature_headers(req, params, b64_sig[..]);
}

// Signs an HTTP request according to RFC 9421 and attaches Signature-Input and Signature headers.
fn sign_request(
    req:        Request&,
    params:     const SignatureParams&,
    secret_key: const u8[:],
) -> bool {
    var signer, ok_s = new_memory_key_signer(secret_key);
    guard ok_s else { return false; }
    defer clear_memory_key_signer(signer);
    return sign_request_with(req, params, signer);
}

fn matches_signature_component(item: const SfItem&, exp_comp: const u8[:]) -> bool {
    guard item.kind == SfType.String else { return false; }
    let spec = http_internal::parse_sig_component_spec(exp_comp);
    guard spec.valid && item.str_val == spec.base else { return false; }
    return http_internal::match_wire_component_params(item.params[..], spec);
}

fn append_wire_sf_bare<B>(
    kind:     SfType,
    int_val:  i64,
    dec_val:  f64,
    str_val:  const u8[:],
    bool_val: bool,
    out:      B&,
) -> bool {
    if kind == SfType.String {
        return out.try_push('"' as u8) && out.try_append(str_val) && out.try_push('"' as u8);
    }
    if kind == SfType.Integer {
        guard int_val >= SF_MIN_INTEGER && int_val <= SF_MAX_INTEGER else { return false; }
        var ibuf: u8[..24] = [];
        int_val.format_i64_dec(ibuf);
        return out.try_append(ibuf[..]);
    }
    if kind == SfType.Boolean {
        return out.try_append(if bool_val { "?1" } else { "?0" });
    }
    if kind == SfType.Token {
        return out.try_append(str_val);
    }
    if kind == SfType.Binary {
        return out.try_push(':' as u8) && out.try_append(str_val) && out.try_push(':' as u8);
    }
    if kind == SfType.Decimal {
        guard dec_val >= SF_MIN_DEC_FLOAT && dec_val <= SF_MAX_DEC_FLOAT else { return false; }
        var dbuf: u8[..32] = [];
        guard serialize_sfv_decimal(http_internal::sf_f64_to_milliths(dec_val), dbuf) else { return false; }
        return out.try_append(dbuf[..]);
    }
    if kind == SfType.Date {
        var dtbuf: u8[..24] = [];
        dtbuf.push('@' as u8);
        int_val.format_i64_dec(dtbuf);
        return out.try_append(dtbuf[..]);
    }
    return out.try_append("%\"") && out.try_append(str_val) && out.try_push('"' as u8);
}

// Defense(sig-params-and-derive): Verifies alg/keyid/created/expires/nonce on combined 4096 B
// Signature-Input/Signature, lowercases @scheme/@authority, and supports @request-target.
fn verify_signature_input_label(
    sig_input_val: const u8[:],
    label:         const u8[:],
    params:        const SignatureParams&,
) -> bool {
    var wire_sp: u8[..2048] = [];
    var wt = http_internal::SigWireTimestamps { .. };
    return http_internal::find_verified_sig_params_line(sig_input_val, label, params, wire_sp, wt);
}

// Verifies an RFC 9421 signature on a Request using an injected UFCS `<Verifier>`.
fn verify_signature_with<Verifier>(
    req:      const Request&,
    label:    const u8[:],
    params:   const SignatureParams&,
    verifier: Verifier&,
    now_sec:  i64 = 0,
) -> bool {
    guard label == params.label else { return false; }
    guard http_internal::validate_signature_timestamps(params, now_sec) else { return false; }

    var wire_sig_params: u8[..2048] = [];
    var received_sig:    u8[..512]  = [];
    defer core::secure_zeroize_slice(received_sig[..]);
    guard http_internal::validate_and_decode_signature_headers(
        req.headers,
        label,
        params,
        now_sec,
        wire_sig_params,
        received_sig,
    ) else {
        return false;
    }

    var sig_base: u8[..4096] = [];
    defer core::secure_zeroize_slice(sig_base[..]);
    guard http_internal::build_signature_base_from_params_line(
        req, params.components, wire_sig_params[..], sig_base, params.sf_types[..],
    ) else {
        return false;
    }

    return verifier.verify_message(params.alg[..], sig_base[..], received_sig[..]);
}

// Verifies an RFC 9421 signature on a Request.
fn verify_signature(
    req:       const Request&,
    label:     const u8[:],
    params:    const SignatureParams&,
    key_bytes: const u8[:],
    now_sec:   i64 = 0,
) -> bool {
    var verifier, ok_v = new_memory_key_signer(key_bytes);
    guard ok_v else { return false; }
    defer clear_memory_key_signer(verifier);
    return verify_signature_with(req, label, params, verifier, now_sec);
}

// ---- Response Signing & Verification -------------------------------------

// Signs an HTTP response using an injected UFCS `<Signer>` (HSM / PKCS#11 / CloudKMS).
fn sign_response_with<Signer>(
    res:    Response&,
    req:    const Request&,
    params: const SignatureParams&,
    signer: Signer&,
) -> bool {
    guard http_internal::validate_sign_params_timestamps(params) else { return false; }
    var sig_base: u8[..4096] = [];
    defer core::secure_zeroize_slice(sig_base[..]);
    guard http_internal::build_response_signature_base(res, req, params, sig_base) else {
        return false;
    }

    var raw_sig: u8[..512] = [];
    defer core::secure_zeroize_slice(raw_sig[..]);
    guard signer.sign_message(params.alg[..], sig_base[..], raw_sig) else {
        return false;
    }

    var b64_sig: u8[..1024] = [];
    core::base64_encode(raw_sig[..], b64_sig);
    return http_internal::attach_response_signature_headers(res, params, b64_sig[..]);
}

// Signs an HTTP response according to RFC 9421.
fn sign_response(
    res:        Response&,
    req:        const Request&,
    params:     const SignatureParams&,
    secret_key: const u8[:],
) -> bool {
    var signer, ok_s = new_memory_key_signer(secret_key);
    guard ok_s else { return false; }
    defer clear_memory_key_signer(signer);
    return sign_response_with(res, req, params, signer);
}

// Verifies an RFC 9421 signature on a Response using an injected UFCS `<Verifier>`.
fn verify_response_signature_with<Verifier>(
    res:      const Response&,
    req:      const Request&,
    label:    const u8[:],
    params:   const SignatureParams&,
    verifier: Verifier&,
    now_sec:  i64 = 0,
) -> bool {
    guard label == params.label else { return false; }
    guard http_internal::validate_signature_timestamps(params, now_sec) else { return false; }

    var wire_sig_params: u8[..2048] = [];
    var received_sig:    u8[..512]  = [];
    defer core::secure_zeroize_slice(received_sig[..]);
    guard http_internal::validate_and_decode_signature_headers(
        res.headers,
        label,
        params,
        now_sec,
        wire_sig_params,
        received_sig,
    ) else {
        return false;
    }

    var sig_base: u8[..4096] = [];
    defer core::secure_zeroize_slice(sig_base[..]);
    guard http_internal::build_response_signature_base_from_params_line(
        res,
        req,
        params.components,
        wire_sig_params[..],
        sig_base,
        params.sf_types[..],
    ) else {
        return false;
    }

    return verifier.verify_message(params.alg[..], sig_base[..], received_sig[..]);
}

// Verifies an RFC 9421 signature on a Response.
fn verify_response_signature(
    res:       const Response&,
    req:       const Request&,
    label:     const u8[:],
    params:    const SignatureParams&,
    key_bytes: const u8[:],
    now_sec:   i64 = 0,
) -> bool {
    var verifier, ok_v = new_memory_key_signer(key_bytes);
    guard ok_v else { return false; }
    defer clear_memory_key_signer(verifier);
    return verify_response_signature_with(res, req, label, params, verifier, now_sec);
}

// ---- High-Level Convenience Helpers --------------------------------------

// Signs request with RFC 9421 HTTP Message Signatures using Ed25519.
// Automatically configures standard component identifiers (@method, @authority, @path, @query).
fn sign_request_ed25519(req: Request&, key_id: const u8[:], private_key: const u8[:]) -> bool {
    var params = SignatureParams { .. };
    if key_id.len > 0 {
        guard params.key_id.try_set(key_id) else { return false; }
    }
    let _ = params.alg.try_set(rfc::SIG_ALG_ED25519);
    params.components.push("@method");
    params.components.push("@authority");
    params.components.push("@path");
    params.components.push("@query");
    return sign_request(req, params, private_key);
}

// Verifies request signature using Ed25519 public key, key_id, and timestamp (`now_sec == 0` uses wall clock).
fn verify_request_ed25519(
    req:        const Request&,
    key_id:     const u8[:],
    public_key: const u8[:],
    now_sec:    i64 = 0,
) -> bool {
    var params = SignatureParams { .. };
    if key_id.len > 0 {
        guard params.key_id.try_set(key_id) else { return false; }
    }
    let _ = params.alg.try_set(rfc::SIG_ALG_ED25519);
    params.components.push("@method");
    params.components.push("@authority");
    params.components.push("@path");
    params.components.push("@query");
    return verify_signature(req, "sig1", params, public_key, now_sec);
}

const DEFAULT_RESPONSE_SIG_MAX_AGE_SEC: i64 = 300;

// Signs response with RFC 9421 HTTP Message Signatures using Ed25519.
// Automatically attaches SHA-256 Content-Digest if absent, binds @status, content-type,
// and content-digest, and stamps created/expires timestamps.
fn sign_response_ed25519(
    res:         Response&,
    req:         const Request&,
    key_id:      const u8[:],
    private_key: const u8[:],
    now_sec:     i64 = 0,
) -> bool {
    let saved_headers = copy(res.headers);
    var committed = false;
    defer if !committed { res.headers = copy(saved_headers); };
    if header(res, rfc::HEADER_CONTENT_DIGEST).len == 0 {
        guard set_response_content_digest(res) else { return false; }
    }
    let ts_now = http_internal::resolve_sig_verify_now_sec(now_sec);
    guard ts_now > 0 else { return false; }
    var params = SignatureParams {
        created:            ts_now,
        expires:            goose_core::add_sat_i64(ts_now, DEFAULT_RESPONSE_SIG_MAX_AGE_SEC),
        require_timestamps: true,
        ..
    };
    if key_id.len > 0 {
        guard params.key_id.try_set(key_id) else { return false; }
    }
    let _ = params.alg.try_set(rfc::SIG_ALG_ED25519);
    params.components.push("@status");
    params.components.push("content-type");
    params.components.push("content-digest");
    guard sign_response(res, req, params, private_key) else { return false; }
    committed = true;
    return true;
}

// Verifies response signature using Ed25519 public key, key_id, Content-Digest,
// and timestamp window (`now_sec == 0` uses wall clock).
fn verify_response_ed25519(
    res:        const Response&,
    req:        const Request&,
    key_id:     const u8[:],
    public_key: const u8[:],
    now_sec:    i64 = 0,
) -> bool {
    var params = SignatureParams {
        max_age_sec:        DEFAULT_RESPONSE_SIG_MAX_AGE_SEC,
        require_timestamps: true,
        ..
    };
    if key_id.len > 0 {
        guard params.key_id.try_set(key_id) else { return false; }
    }
    let _ = params.alg.try_set(rfc::SIG_ALG_ED25519);
    params.components.push("@status");
    params.components.push("content-type");
    params.components.push("content-digest");
    guard verify_response_signature(res, req, "sig1", params, public_key, now_sec) else {
        return false;
    }
    if req.method[..].eq_ascii_fold("HEAD") || rfc::is_empty_body_status(res.status_code) {
        return true;
    }
    return verify_response_content_digest(res);
}
