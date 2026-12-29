// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Privacy Pass Token Protocol & Blind RSA (RFC 9576/9577/9578/9474) ===
//
// Module map:
//   wire codec -> marshal/unmarshal_token[_challenge] / compute_challenge_digest
//   HTTP auth  -> parse_private_token_challenge / format_private_token_authorization
//   cache/req  -> {put,get,pop}_private_token / attach_private_token / has_private_token_challenge
//
// Usage:
//   let chal, off, ok = security::parse_private_token_challenge(hdr, out_key);
//   let tok, hit = security::get_private_token(cache, chal, now_sec, out_raw);

// RFC 9576 Privacy Pass Architecture, RFC 9577 PrivateToken HTTP Authentication,
// RFC 9578 Token wire formats, and RFC 9474 Blind RSA Type 0x0002 cryptography.
namespace wing_security;

import std;
import core;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import crypto.bignum.rsa;
import rfc.http;
import .crypto_internal;
import .policy_internal;
import .privacypass_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace security_internal = wing_security_internal;

// ---- Data Structures -----------------------------------------------------

struct TokenChallenge {
    token_type:         u16       = rfc::TOKEN_TYPE_BLIND_RSA,
    issuer_name:        u8[..128] = [],
    redemption_context: u8[..32]  = [],
    origin_info:        u8[..256] = [],
}

struct Token {
    token_type:       u16       = rfc::TOKEN_TYPE_BLIND_RSA,
    nonce:            u8[32]    = [0; 32],
    challenge_digest: u8[32]    = [0; 32],
    token_key_id:     u8[..32]  = [],
    authenticator:    u8[..512] = [],
}

struct CachedToken {
    challenge_digest: u8[32]     = [0; 32],
    token:            Token      = Token { .. },
    raw_token:        u8[..1024] = [],
    expires_at_sec:   i64        = 0,
    used:             bool       = false,
}

struct PrivateTokenCache {
    entries: CachedToken[..16] = [],
}

// Blind RSA Type 0x0002 public key (2048..4096-bit RSA, RFC 9578 Section 6).
struct BlindRsaPublicKey {
    n:            u8[..512] = [],
    e:            u8[..8]   = [],
    token_key_id: u8[32]    = [0; 32],
}

// Client blinding state held between TokenRequest and Token finalization (RFC 9578 Section 6.3).
struct BlindRsaBlindState {
    blind_msg:        u8[..512] = [],
    inv:              u8[..512] = [],
    nonce:            u8[32]    = [0; 32],
    challenge_digest: u8[32]    = [0; 32],
    token_key_id:     u8[32]    = [0; 32],
}

// ---- Wire Binary Marshaling & Unmarshaling (RFC 9577 §2.1.1 & §2.2.1) ----

// Marshals TokenChallenge into RFC 9577 §2.1.1 wire presentation format:
// token_type(2) + issuer_len(2) + issuer + ctx_len(1) + ctx + origin_len(2) + origin.
fn marshal_token_challenge<B>(challenge: const TokenChallenge&, out: B&) -> bool {
    let needed = goose_core::add_sat_i64(
        7,
        goose_core::add_sat_i64(
            challenge.issuer_name.len,
            goose_core::add_sat_i64(challenge.redemption_context.len, challenge.origin_info.len),
        ),
    );
    guard security_internal::can_fit(out, needed) else {
        out.clear();
        return false;
    }
    out.clear();
    out.append_u16_be(challenge.token_type);
    out.append_u16_be(challenge.issuer_name.len as u16);
    out.append(challenge.issuer_name[..]);
    out.push(challenge.redemption_context.len as u8);
    out.append(challenge.redemption_context[..]);
    out.append_u16_be(challenge.origin_info.len as u16);
    out.append(challenge.origin_info[..]);
    return true;
}

// Unmarshals TokenChallenge from RFC 9577 §2.1.1 binary wire representation.
//
// Example:
//   data = [0x00,0x02, 0x00,0x0b, "issuer.test"..., 0x00, 0x00,0x00]
//   returns: TokenChallenge { token_type: 2, issuer_name: "issuer.test", .. }, true
fn unmarshal_token_challenge(data: const u8[:]) -> TokenChallenge, bool {
    var cur = core::cursor_from(data);
    let token_type, ok_tt = core::read_u16(cur);
    guard ok_tt else { return TokenChallenge { .. }, false; }

    let iss, ok_iss = core::read_u16_prefixed(cur);
    guard ok_iss && security_internal::is_valid_privacypass_server_name(iss) else {
        return TokenChallenge { .. }, false;
    }

    let ctx, ok_ctx = core::read_u8_prefixed(cur);
    guard ok_ctx && (ctx.len == 0 || ctx.len == 32) else { return TokenChallenge { .. }, false; }

    let orig, ok_orig = core::read_u16_prefixed(cur);
    guard ok_orig && cur.buf.len == 0 && security_internal::is_valid_privacypass_origin_info(orig) else {
        return TokenChallenge { .. }, false;
    }

    var chal = TokenChallenge { token_type: token_type, .. };
    guard chal.issuer_name.try_set(iss) &&
        chal.redemption_context.try_set(ctx) &&
        chal.origin_info.try_set(orig) else {
        return TokenChallenge { .. }, false;
    }
    return chal, true;
}

// Computes SHA-256(TokenChallenge) as defined in RFC 9577 §2.2.1, propagating marshaling errors.
fn try_compute_challenge_digest(challenge: const TokenChallenge&) -> u8[32], bool {
    var raw: u8[..512] = [];
    guard marshal_token_challenge(challenge, raw) else { return [0; 32], false; }
    return core::sha256(raw[..]), true;
}

// Computes SHA-256(TokenChallenge) as defined in RFC 9577 §2.2.1; returns zero digest if marshaling fails.
fn compute_challenge_digest(challenge: const TokenChallenge&) -> u8[32] {
    var raw: u8[..512] = [];
    guard marshal_token_challenge(challenge, raw) else { return [0; 32]; }
    return core::sha256(raw[..]);
}

// Marshals Token into RFC 9577 §2.2.1 wire format:
// token_type(2) + nonce(32) + challenge_digest(32) + key_id(Nid) + authenticator(Nk).
fn marshal_token<B>(token: const Token&, out: B&) -> bool {
    let needed = goose_core::add_sat_i64(
        66,
        goose_core::add_sat_i64(token.token_key_id.len, token.authenticator.len),
    );
    guard security_internal::can_fit(out, needed) else {
        out.clear();
        return false;
    }
    out.clear();
    out.append_u16_be(token.token_type);
    out.append(token.nonce[..]);
    out.append(token.challenge_digest[..]);
    out.append(token.token_key_id[..]);
    out.append(token.authenticator[..]);
    return true;
}

// Unmarshals Token from RFC 9577 §2.2.1 binary representation.
//
// Example:
//   data = wire_bytes, key_id_len = 32, auth_len = 64
//   returns: Token { .. }, true
fn unmarshal_token(data: const u8[:], key_id_len: i64, auth_len: i64) -> Token, bool {
    guard key_id_len > 0 && key_id_len <= 32 && auth_len > 0 && auth_len <= 512 else {
        return Token { .. }, false;
    }

    var cur = core::cursor_from(data);
    let token_type, ok_tt = core::read_u16(cur);
    guard ok_tt else { return Token { .. }, false; }

    let nonce_slice, ok_n = core::read_bytes(cur, 32);
    let digest_slice, ok_d = core::read_bytes(cur, 32);
    let key_id_slice, ok_k = core::read_bytes(cur, key_id_len);
    let auth_slice, ok_a = core::read_bytes(cur, auth_len);
    guard ok_n && ok_d && ok_k && ok_a && cur.buf.len == 0 else {
        return Token { .. }, false;
    }

    var tok = Token { token_type: token_type, .. };
    guard tok.token_key_id.try_set(key_id_slice) && tok.authenticator.try_set(auth_slice) else {
        return Token { .. }, false;
    }

    core::ct_copy_bytes(tok.nonce[..], nonce_slice);
    core::ct_copy_bytes(tok.challenge_digest[..], digest_slice);
    return tok, true;
}

// ---- HTTP Authentication Header Parsing & Formatting (RFC 9577 §2.1 & §2.2)

// Parses `WWW-Authenticate: PrivateToken challenge="<base64url>", ...` header (including multi-challenge lists).
// Returns parsed `TokenChallenge`, `max_age_sec`, and `ok`; writes decoded `token-key` bytes into `out`.
//
// Example:
//   header_val = "PrivateToken challenge=\"AAIADmlzc3Vlci5leGFtcGxlAAAA\", token-key=\"ZXhhbXBsZQ==\""
//   returns: TokenChallenge { .. }, max_age_sec = 0, ok = true (out = "example")
// Invariant(privacypass-key-cap): Sizes token-key buffers to u8[..1024] and checks can_fit on
// generic out so 2048-bit RSA SPKI keys (342 B) are not rejected or truncated.
fn parse_private_token_challenge<B>(header_val: const u8[:], out: B&) -> TokenChallenge, i64, bool {
    let clean = header_val.trim_lws();
    guard clean.len > 0 else { return TokenChallenge { .. }, 0, false; }

    var matched = false;
    var best_chal = TokenChallenge { .. };
    var best_key: u8[..1024] = [];
    var best_age: i64        = 0;

    var idx: i64 = 0;
    for _ in clean.len {
        guard idx >= 0 && idx < clean.len else { break; }
        let rem = clean[idx..].trim_lws_start();
        guard rem.len > 0 && rem.len <= clean.len else { break; }
        idx = clean.len - rem.len;

        let scheme = security_internal::read_param_key(rem);
        guard security_internal::is_valid_cors_token(scheme) && scheme.len <= rem.len else {
            return TokenChallenge { .. }, 0, false;
        }
        idx += scheme.len;
        guard idx >= 0 && idx <= clean.len else { return TokenChallenge { .. }, 0, false; }

        if scheme.eq_ascii_fold(rfc::SCHEME_PRIVATE_TOKEN) {
            guard idx < clean.len && goose_core::is_lws(clean[idx]) else { return TokenChallenge { .. }, 0, false; }
            idx++;
            var challenge_b64:  u8[..1024] = [];
            var temp_token_key: u8[..1024] = [];
            var temp_max_age:   i64        = 0;
            guard security_internal::parse_challenge_params(
                clean, idx, challenge_b64, temp_token_key, temp_max_age,
            ) else {
                return TokenChallenge { .. }, 0, false;
            }
            guard !matched else { continue; }
            var raw_challenge: u8[..1024] = [];
            guard core::base64url_decode(challenge_b64[..], raw_challenge) else { continue; }
            let temp_chal, ok_uc = unmarshal_token_challenge(raw_challenge[..]);
            if ok_uc && !rfc::is_grease_token_type(temp_chal.token_type) {
                best_chal = temp_chal;
                best_key = temp_token_key;
                best_age = temp_max_age;
                matched = true;
            }
        } else if idx < clean.len && clean[idx] == ',' {
            guard security_internal::consume_challenge_param_delimiter(clean, idx) else {
                return TokenChallenge { .. }, 0, false;
            }
        } else {
            guard idx < clean.len && goose_core::is_lws(clean[idx]) else { return TokenChallenge { .. }, 0, false; }
            idx++;
            guard security_internal::skip_other_auth_challenge_params(clean, idx) else {
                return TokenChallenge { .. }, 0, false;
            }
        }
    }

    guard matched && security_internal::can_fit(out, best_key.len) else {
        return TokenChallenge { .. }, 0, false;
    }
    out.clear();
    out.append(best_key[..]);
    return best_chal, best_age, true;
}

// Encodes binary bytes as RFC 4648 Section 5 base64url with mandatory '=' padding.
fn encode_padded_base64url<B>(data: const u8[:], out: B&) -> bool {
    let start_len = out.len;
    let b64_len = goose_core::mul_sat_i64(div_euclid(goose_core::add_sat_i64(data.len, 2), 3), 4);
    guard security_internal::can_fit(out, goose_core::add_sat_i64(start_len, b64_len)) else {
        return false;
    }
    core::base64url_encode(data, out);
    let rem = goose_core::sub_sat_i64(out.len, start_len) & 3;
    if rem == 2 {
        return out.try_append("==");
    }
    if rem == 3 {
        return out.try_push('=' as u8);
    }
    return true;
}

// Formats `Authorization: PrivateToken token="..."` header.
fn format_private_token_authorization<B>(token_bytes: const u8[:], out: B&) -> bool {
    // RFC 9577 Section 2.2.2: Sending Tokens - The token base64url value MUST include padding.
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    guard out.try_append("PrivateToken token=\"") &&
        encode_padded_base64url(token_bytes, out) &&
        out.try_push('"' as u8) else {
        return false;
    }
    committed = true;
    return true;
}

// Formats W3C `Sec-Private-State-Token` header with padded base64url.
fn format_sec_private_state_token<B>(token_bytes: const u8[:], out: B&) -> bool {
    out.clear();
    guard encode_padded_base64url(token_bytes, out) else {
        out.clear();
        return false;
    }
    return true;
}

// ---- Private Token Cache & Redemption Management -------------------------

// Puts a pre-issued or blinded token into cache for a challenge.
// Defense(privacypass-put-guards): Rejects empty raw_token, negative ttl_sec, and negative
// now_sec so negative TTLs cannot create perpetual cache entries.
fn put_private_token(
    cache:     PrivateTokenCache&,
    challenge: const TokenChallenge&,
    token:     const Token&,
    raw_token: const u8[:],
    ttl_sec:   i64,
    now_sec:   i64,
) -> bool {
    guard raw_token.len > 0 && raw_token.len <= 1024 && ttl_sec >= 0 && now_sec >= 0 else { return false; }
    let digest, ok_dig = try_compute_challenge_digest(challenge);
    guard ok_dig else { return false; }
    var target_idx, found_slot = security_internal::find_free_token_slot(cache, now_sec);

    if !found_slot {
        target_idx = cache.entries.len;
        guard cache.entries.try_push(CachedToken { .. }) else { return false; }
    }
    guard target_idx >= 0 && target_idx < cache.entries.len else { return false; }

    let entry .= cache.entries[target_idx];
    guard entry.raw_token.try_set(raw_token) else { return false; }
    entry.challenge_digest = digest;
    entry.token = token;
    entry.expires_at_sec = if ttl_sec > 0 { goose_core::add_sat_i64(now_sec, ttl_sec) } else { 0 };
    entry.used = false;
    return true;
}

// Gets and consumes a single-use token matching the challenge (RFC 9577 §2.1.4 single-spend).
fn get_private_token<B>(
    cache:     PrivateTokenCache&,
    challenge: const TokenChallenge&,
    now_sec:   i64,
    out:       B&,
) -> Token, bool {
    let digest, ok_dig = try_compute_challenge_digest(challenge);
    guard ok_dig else { return Token { .. }, false; }
    for &entry in cache.entries {
        if security_internal::entry_matches_challenge(entry, digest, now_sec) {
            guard out.try_set(entry.raw_token[..]) else { return Token { .. }, false; }
            entry.used = true;
            return entry.token, true;
        }
    }
    return Token { .. }, false;
}

// Pops and consumes a single-use token matching the challenge digest (RFC 9577 §2.1.4 single-spend).
fn pop_private_token<B>(
    cache:            PrivateTokenCache&,
    challenge_digest: const u8[32]&,
    now_sec:          i64,
    out:              B&,
) -> bool {
    for &entry in cache.entries {
        if security_internal::entry_matches_challenge(entry, challenge_digest, now_sec) {
            guard out.try_set(entry.raw_token[..]) else { return false; }
            entry.used = true;
            return true;
        }
    }
    return false;
}

// Attaches an Authorization: PrivateToken header to an outbound request.
fn attach_private_token<R>(req: R&, token_bytes: const u8[:]) -> bool {
    var auth_header: u8[..1024] = [];
    guard format_private_token_authorization(token_bytes, auth_header) else { return false; }
    req.set_header("Authorization", auth_header[..]);
    return true;
}

// Checks whether an HTTP response has a PrivateToken challenge.
fn has_private_token_challenge<Res>(res: const Res&) -> bool {
    guard res.status_code == rfc::STATUS_UNAUTHORIZED else { return false; }
    for &e in res.headers.entries {
        guard res.headers.entry_name(e).eq_ascii_fold("WWW-Authenticate") else { continue; }
        if security_internal::header_contains_private_token_scheme(res.headers.entry_value(e)) {
            return true;
        }
    }
    return false;
}

// ---- Blind RSA Type 0x0002 (RFC 9474 / RFC 9576 / RFC 9578 §6) -----------

// Parses a Privacy Pass Type 0x0002 DER SubjectPublicKeyInfo (`token-key`) into `BlindRsaPublicKey`
// and computes `token_key_id = SHA-256(spki_der)` (RFC 9578 Section 6.2).
//
// Example:
//   spki_der = [0x30, ... DER RSASSA-PSS / rsaEncryption SPKI ...]
//   returns: BlindRsaPublicKey { .. }, true
fn parse_blind_rsa_public_key_spki(spki_der: const u8[:]) -> BlindRsaPublicKey, bool {
    let n_be, e_be, ok = security_internal::parse_blind_rsa_spki_der(spki_der);
    guard ok else { return BlindRsaPublicKey { .. }, false; }
    let pub_key, ok_pk = bignum::rsa_public_from_bytes(n_be, e_be);
    guard ok_pk else { return BlindRsaPublicKey { .. }, false; }
    let _ = pub_key;

    var out = BlindRsaPublicKey { token_key_id: core::sha256(spki_der), .. };
    guard out.n.try_set(n_be) && out.e.try_set(e_be) else {
        return BlindRsaPublicKey { .. }, false;
    }
    return out, true;
}

// Constructs a Type 0x0002 `BlindRsaPublicKey` from 2048-bit `(n_be, e_be)` and optional `id-RSASSA-PSS` `spki_der`.
fn blind_rsa_public_key_from_ne(
    n_be:     const u8[:],
    e_be:     const u8[:],
    spki_der: const u8[:] = "",
) -> BlindRsaPublicKey, bool {
    guard n_be.len == security_internal::BLIND_RSA_TYPE0002_MOD_BYTES &&
        security_internal::blind_rsa_modulus_bits(n_be) == 2048 &&
        core::is_valid_rsa_public_exponent(e_be, n_be) else {
        return BlindRsaPublicKey { .. }, false;
    }
    let _, ok_pk = bignum::rsa_public_from_bytes(n_be, e_be);
    guard ok_pk else { return BlindRsaPublicKey { .. }, false; }
    var out = BlindRsaPublicKey { .. };
    guard out.n.try_set(n_be) && out.e.try_set(e_be) else {
        return BlindRsaPublicKey { .. }, false;
    }
    if spki_der.len > 0 {
        let spki_n, spki_e, ok_spki = security_internal::parse_blind_rsa_spki_der(spki_der);
        guard ok_spki && core::ct_eq_bytes(spki_n, n_be) && core::ct_eq_bytes(spki_e, e_be) else {
            return BlindRsaPublicKey { .. }, false;
        }
        out.token_key_id = core::sha256(spki_der);
    } else {
        var built_spki: u8[..512] = [];
        guard security_internal::encode_blind_rsa_pss_spki_der(n_be, e_be, built_spki) else {
            return BlindRsaPublicKey { .. }, false;
        }
        out.token_key_id = core::sha256(built_spki[..]);
    }
    return out, true;
}

// Blinds `msg` under RSABSSA-SHA384-PSS-Deterministic (RFC 9474 §4.1, RFC 9578 §6) using CSPRNG salt and r.
// Returns `(blind_msg, inv, ok)` where `inv = r^-1 mod n` is kept secret by the client for `blind_rsa_finalize`.
fn blind_rsa_blind(pk: const BlindRsaPublicKey&, msg: const u8[:]) -> u8[..512], u8[..512], bool {
    defer core::secure_scrub_stack();
    var blind_msg: u8[..512] = [];
    var inv:       u8[..512] = [];
    let mod_bits = security_internal::blind_rsa_modulus_bits(pk.n[..]);
    guard mod_bits >= 2048 else { return blind_msg, inv, false; }

    var salt: u8[48] = [0; 48];
    defer core::secure_zeroize_slice(salt[..]);
    guard core::csprng_fill(salt[..]) else { return blind_msg, inv, false; }

    var mhash = core::sha384(msg);
    defer core::secure_zeroize_slice(mhash[..]);
    var em: u8[..512] = [];
    defer core::secure_zeroize_slice(em[..]);
    guard security_internal::blind_rsa_emsa_pss_encode_digest(
        mhash[..], mod_bits, pk.n.len, salt[..], em,
    ) else {
        return blind_msg, inv, false;
    }
    guard security_internal::blind_rsa_sample_and_blind(
        pk.n[..], pk.e[..], em[..], blind_msg, inv,
    ) else {
        core::secure_zeroize_slice(inv[..]);
        inv.clear();
        blind_msg.clear();
        return blind_msg, inv, false;
    }
    return blind_msg, inv, true;
}

// Deterministic RFC 9474 §4.1 blinding with caller-supplied 48-byte `salt` and `k`-byte `r_be` (for RFC vectors).
fn blind_rsa_blind_with_salt_and_r(
    pk:   const BlindRsaPublicKey&,
    msg:  const u8[:],
    salt: const u8[:],
    r_be: const u8[:],
) -> u8[..512], u8[..512], bool {
    defer core::secure_scrub_stack();
    var blind_msg: u8[..512] = [];
    var inv:       u8[..512] = [];
    let mod_bits = security_internal::blind_rsa_modulus_bits(pk.n[..]);
    guard mod_bits >= 2048 else { return blind_msg, inv, false; }

    var mhash = core::sha384(msg);
    defer core::secure_zeroize_slice(mhash[..]);
    var em: u8[..512] = [];
    defer core::secure_zeroize_slice(em[..]);
    guard security_internal::blind_rsa_emsa_pss_encode_digest(
        mhash[..], mod_bits, pk.n.len, salt, em,
    ) else {
        return blind_msg, inv, false;
    }
    guard security_internal::blind_rsa_blind_with_em(
        pk.n[..], pk.e[..], em[..], r_be, blind_msg, inv,
    ) else {
        return blind_msg, inv, false;
    }
    return blind_msg, inv, true;
}

// Blinds `msg` under RSABSSA-SHA384-PSS-Randomized (RFC 9474 §4.1 PrepareRandom).
// Returns `(blind_msg, inv, msg_prefix, ok)`.
fn blind_rsa_blind_randomized(pk: const BlindRsaPublicKey&, msg: const u8[:]) -> u8[..512], u8[..512], u8[32], bool {
    defer core::secure_scrub_stack();
    var blind_msg:  u8[..512] = [];
    var inv:        u8[..512] = [];
    var msg_prefix: u8[32]    = [0; 32];
    let mod_bits = security_internal::blind_rsa_modulus_bits(pk.n[..]);
    guard mod_bits >= 2048 else { return blind_msg, inv, msg_prefix, false; }

    var salt: u8[48] = [0; 48];
    defer core::secure_zeroize_slice(salt[..]);
    guard core::csprng_fill(msg_prefix[..]) && core::csprng_fill(salt[..]) else {
        core::secure_zeroize_32(msg_prefix);
        return blind_msg, inv, msg_prefix, false;
    }
    var mhash = security_internal::sha384_prefixed(msg_prefix[..], msg);
    defer core::secure_zeroize_slice(mhash[..]);
    var em: u8[..512] = [];
    defer core::secure_zeroize_slice(em[..]);
    guard security_internal::blind_rsa_emsa_pss_encode_digest(
        mhash[..], mod_bits, pk.n.len, salt[..], em,
    ) && security_internal::blind_rsa_sample_and_blind(
        pk.n[..], pk.e[..], em[..], blind_msg, inv,
    ) else {
        core::secure_zeroize_32(msg_prefix);
        core::secure_zeroize_slice(inv[..]);
        inv.clear();
        blind_msg.clear();
        return blind_msg, inv, msg_prefix, false;
    }
    return blind_msg, inv, msg_prefix, true;
}

// Computes the issuer's blind signature `blind_sig = blind_msg^d mod n` (RFC 9474 §4.2 BlindSign).
// Delegates to `bignum::rsa_private_op` for constant-time Chaum blinding and Bellcore fault verification.
fn blind_rsa_blind_sign(
    n_be:      const u8[:],
    e_be:      const u8[:],
    d_be:      const u8[:],
    blind_msg: const u8[:],
) -> u8[..512], bool {
    defer core::secure_scrub_stack();
    var out_sig: u8[..512] = [];
    guard n_be.len >= security_internal::BLIND_RSA_MIN_MOD_BYTES &&
        n_be.len <= security_internal::BLIND_RSA_MAX_MOD_BYTES &&
        blind_msg.len == n_be.len &&
        core::is_valid_rsa_public_exponent(e_be, n_be) &&
        core::rsa_be_cmp(blind_msg, n_be) < 0 else {
        return out_sig, false;
    }
    var priv_key, ok_k = bignum::rsa_key_from_bytes_nd(n_be, e_be, d_be);
    defer security_internal::zeroize_blind_rsa_private_key(priv_key);
    guard ok_k else { return out_sig, false; }

    var sig, ok_s = bignum::rsa_private_op(priv_key, blind_msg);
    defer core::secure_zeroize_slice(sig[..]);
    guard ok_s && sig.len == n_be.len && out_sig.try_set(sig[..]) else {
        out_sig.clear();
        return out_sig, false;
    }
    return out_sig, true;
}

// Unblinds `blind_sig` using `inv = r^-1 mod n` and verifies RSASSA-PSS-SHA384 over `msg` (RFC 9474 §4.3).
fn blind_rsa_finalize(
    pk:        const BlindRsaPublicKey&,
    msg:       const u8[:],
    blind_sig: const u8[:],
    inv:       const u8[:],
) -> u8[..512], bool {
    defer core::secure_scrub_stack();
    var sig: u8[..512] = [];
    let k = pk.n.len;
    guard k >= security_internal::BLIND_RSA_MIN_MOD_BYTES &&
        k <= security_internal::BLIND_RSA_MAX_MOD_BYTES &&
        blind_sig.len == k && inv.len == k &&
        core::rsa_be_cmp(blind_sig, pk.n[..]) < 0 &&
        core::rsa_be_cmp(inv, pk.n[..]) < 0 else {
        return sig, false;
    }
    core::rsa_be_mul_mod(blind_sig, inv, pk.n[..], sig);
    guard sig.len == k && core::rsa_pss_sha384_verify(pk.n[..], pk.e[..], msg, sig[..]) else {
        core::secure_zeroize_slice(sig[..]);
        sig.clear();
        return sig, false;
    }
    return sig, true;
}

// Unblinds `blind_sig` and verifies RSASSA-PSS-SHA384 over `msg_prefix || msg` (RFC 9474 §4.3 PrepareRandom).
fn blind_rsa_finalize_randomized(
    pk:         const BlindRsaPublicKey&,
    msg:        const u8[:],
    msg_prefix: const u8[32]&,
    blind_sig:  const u8[:],
    inv:        const u8[:],
) -> u8[..512], bool {
    defer core::secure_scrub_stack();
    var sig: u8[..512] = [];
    let k = pk.n.len;
    guard k >= security_internal::BLIND_RSA_MIN_MOD_BYTES &&
        k <= security_internal::BLIND_RSA_MAX_MOD_BYTES &&
        blind_sig.len == k && inv.len == k &&
        core::rsa_be_cmp(blind_sig, pk.n[..]) < 0 &&
        core::rsa_be_cmp(inv, pk.n[..]) < 0 else {
        return sig, false;
    }
    core::rsa_be_mul_mod(blind_sig, inv, pk.n[..], sig);
    var mhash = security_internal::sha384_prefixed(msg_prefix[..], msg);
    defer core::secure_zeroize_slice(mhash[..]);
    guard sig.len == k &&
        security_internal::verify_pss_sha384_digest(pk.n[..], pk.e[..], mhash[..], sig[..]) else {
        core::secure_zeroize_slice(sig[..]);
        sig.clear();
        return sig, false;
    }
    return sig, true;
}

// Verifies an unblinded RSASSA-PSS-SHA384 signature over `msg` (RFC 9474 §4.4).
fn blind_rsa_verify(pk: const BlindRsaPublicKey&, msg: const u8[:], sig: const u8[:]) -> bool {
    return core::rsa_pss_sha384_verify(pk.n[..], pk.e[..], msg, sig);
}

// Verifies an unblinded RSASSA-PSS-SHA384 signature over `msg_prefix || msg` (RFC 9474 §4.4 PrepareRandom).
fn blind_rsa_verify_randomized(
    pk:         const BlindRsaPublicKey&,
    msg:        const u8[:],
    msg_prefix: const u8[32]&,
    sig:        const u8[:],
) -> bool {
    var mhash = security_internal::sha384_prefixed(msg_prefix[..], msg);
    defer core::secure_zeroize_slice(mhash[..]);
    return security_internal::verify_pss_sha384_digest(pk.n[..], pk.e[..], mhash[..], sig);
}

// Creates a Privacy Pass Type 0x0002 blinded TokenRequest state for `challenge` (RFC 9578 §6.3).
fn blind_rsa_create_token_request(
    pk:        const BlindRsaPublicKey&,
    challenge: const TokenChallenge&,
) -> BlindRsaBlindState, bool {
    guard challenge.token_type == rfc::TOKEN_TYPE_BLIND_RSA &&
        pk.n.len == security_internal::BLIND_RSA_TYPE0002_MOD_BYTES &&
        security_internal::blind_rsa_modulus_bits(pk.n[..]) == 2048 else {
        return BlindRsaBlindState { .. }, false;
    }
    let chal_digest, ok_dig = try_compute_challenge_digest(challenge);
    guard ok_dig else { return BlindRsaBlindState { .. }, false; }

    var nonce: u8[32] = [0; 32];
    guard core::csprng_fill(nonce[..]) else { return BlindRsaBlindState { .. }, false; }

    var tok_input = security_internal::build_blind_rsa_token_input(
        rfc::TOKEN_TYPE_BLIND_RSA, nonce, chal_digest, pk.token_key_id,
    );
    defer core::secure_zeroize_slice(tok_input[..]);
    var blind_msg, inv, ok_b = blind_rsa_blind(pk, tok_input[..]);
    guard ok_b else {
        core::secure_zeroize_32(nonce);
        core::secure_zeroize_slice(inv[..]);
        return BlindRsaBlindState { .. }, false;
    }
    return BlindRsaBlindState {
        blind_msg:        blind_msg,
        inv:              inv,
        nonce:            nonce,
        challenge_digest: chal_digest,
        token_key_id:     pk.token_key_id,
    }, true;
}

// Finalizes a Privacy Pass Type 0x0002 `Token` from the issuer's `blind_sig` and wipes client blinding state.
fn blind_rsa_finalize_token(
    pk:        const BlindRsaPublicKey&,
    state:     BlindRsaBlindState&,
    blind_sig: const u8[:],
) -> Token, bool {
    defer core::secure_zeroize_slice(state.inv[..]);
    defer state.inv.clear();
    guard pk.n.len == security_internal::BLIND_RSA_TYPE0002_MOD_BYTES &&
        security_internal::blind_rsa_modulus_bits(pk.n[..]) == 2048 &&
        blind_sig.len == security_internal::BLIND_RSA_TYPE0002_MOD_BYTES &&
        core::ct_eq_tag32(state.token_key_id, pk.token_key_id) else {
        return Token { .. }, false;
    }
    var tok_input = security_internal::build_blind_rsa_token_input(
        rfc::TOKEN_TYPE_BLIND_RSA, state.nonce, state.challenge_digest, state.token_key_id,
    );
    defer core::secure_zeroize_slice(tok_input[..]);
    let sig, ok_fin = blind_rsa_finalize(pk, tok_input[..], blind_sig, state.inv[..]);
    guard ok_fin && sig.len == security_internal::BLIND_RSA_TYPE0002_MOD_BYTES else { return Token { .. }, false; }

    var tok = Token {
        token_type:       rfc::TOKEN_TYPE_BLIND_RSA,
        nonce:            state.nonce,
        challenge_digest: state.challenge_digest,
        ..
    };
    guard tok.token_key_id.try_set(state.token_key_id[..]) &&
        tok.authenticator.try_set(sig[..]) else {
        return Token { .. }, false;
    }
    return tok, true;
}

// Verifies a Privacy Pass Type 0x0002 `Token` against `pk` and `expected_challenge` (RFC 9578 §6.4).
fn verify_blind_rsa_token(
    pk:                 const BlindRsaPublicKey&,
    token:              const Token&,
    expected_challenge: const TokenChallenge&,
) -> bool {
    guard token.token_type == rfc::TOKEN_TYPE_BLIND_RSA &&
        expected_challenge.token_type == rfc::TOKEN_TYPE_BLIND_RSA &&
        pk.n.len == security_internal::BLIND_RSA_TYPE0002_MOD_BYTES &&
        security_internal::blind_rsa_modulus_bits(pk.n[..]) == 2048 else {
        return false;
    }
    let expected_digest, ok_dig = try_compute_challenge_digest(expected_challenge);
    guard ok_dig &&
        core::ct_eq_tag32(token.challenge_digest, expected_digest) &&
        token.token_key_id.len == 32 &&
        core::ct_eq_bytes(token.token_key_id[..], pk.token_key_id[..]) &&
        token.authenticator.len == security_internal::BLIND_RSA_TYPE0002_MOD_BYTES else {
        return false;
    }
    let tok_input = security_internal::build_blind_rsa_token_input(
        token.token_type, token.nonce, token.challenge_digest, pk.token_key_id,
    );
    return blind_rsa_verify(pk, tok_input[..], token.authenticator[..]);
}
