// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal prepared-key AES-GCM record helpers and QUIC level dispatch for `tls`.
// ============================================================================
// Internal Prepared-Key Records and QUIC OOO (tls/record_internal.goose)
// ----------------------------------------------------------------------------
//   AesGcmKey -> record_seal/decrypt_prepared_into / decrypt_prepared_inplace
//   QUIC OOO  -> quic_crypto_frame_end / stage_ooo / drain_ooo / buf_append
//   integers  -> tls_be_u16_head / tls_be_u24_head / tls_be_u32_head
//
// Usage:
//   let end, ok = quic_crypto_frame_end(offset, data.len);
//   let n = tls_be_u24_head(hdr);
// ============================================================================
namespace wing_tls_internal;

import std;
import core;
import .internal;
import .record;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// Non-inline 32B stack-bounce copy so GCC `-O2` SROA lowers public record copies to SSE2 `movdqu`.
checkfree fn tls_record_copy_span(dst: u8[:], src: const u8[:]) {
    let n = src.len;
    guard n > 0 && n <= dst.len else { return; }
    var blk: u8[32] = [0; 32];
    var pos: i64    = 0;
    while pos >= 0 && pos <= n - 32 {
        blk[..].copy_from(src[pos..pos + 32]);
        dst[pos..pos + 32].copy_from(blk[..]);
        pos += 32;
    }
    if pos >= 0 && pos < n {
        let d = dst[pos..n];
        let s = src[pos..n];
        guard d.len == s.len else { return; }
        d.copy_from(s);
    }
}

// Writes the 5-byte TLSCiphertext outer header directly into `dst[..5]` (RFC 8446 Section 5.2).
checkfree inline fn write_tls13_record_header(dst: u8[:], enc_u16: u16) {
    guard dst.len >= 5 else { return; }
    dst[0] = rfc::TLS_CONTENT_APPLICATION_DATA;
    dst[1] = (rfc::TLS_LEGACY_VERSION_1_2 >> 8) as u8;
    dst[2] = (rfc::TLS_LEGACY_VERSION_1_2 & 0xFF) as u8;
    dst[3] = (enc_u16 >> 8) as u8;
    dst[4] = (enc_u16 & 0xFF) as u8;
}

// Seals a TLS 1.3 record truly in-place using pre-expanded `aes_ctx` with zero plaintext copy.
// Caller stages `plen` plaintext bytes at `record_buf[5..5 + plen]` and supplies `>= 22 + plen` bytes.
// Writes the 5B header at `[0..5]`, inner type at `[5 + plen]`, encrypts `[5..6 + plen]` in-place,
// and writes the 16B GCM tag at `[6 + plen..22 + plen]`. Wipes the record on AEAD failure.
fn record_seal_aes_gcm_prepared_inplace(
    aes_ctx:    const core::AesGcmKey&,
    iv:         const u8[12]&,
    seq_num:    u64,
    inner_type: u8,
    record_buf: u8[:],
    plen:       i64,
) -> i64, tls::Alert, bool {
    guard aes_ctx.valid &&
        (aes_ctx.key_len == 16 || aes_ctx.key_len == 32) &&
        plen >= 0 &&
        plen <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else {
        return 0, tls::Alert.RecordOverflow, false;
    }
    let inner_len = plen + 1;
    let enc_len = inner_len + rfc::TLS_AEAD_TAG_LEN;
    let enc_u16 = (enc_len & 0xFFFF) as u16;
    let total_len = rfc::TLS_RECORD_HEADER_LEN + enc_len;
    let plain_end = rfc::TLS_RECORD_HEADER_LEN + plen;
    guard enc_len <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN && record_buf.len >= total_len else {
        return 0, tls::Alert.RecordOverflow, false;
    }
    guard inner_type >= rfc::TLS_CONTENT_ALERT && inner_type <= rfc::TLS_CONTENT_APPLICATION_DATA else {
        return 0, tls::Alert.UnexpectedMessage, false;
    }
    guard plen > 0 || inner_type == rfc::TLS_CONTENT_APPLICATION_DATA else {
        return 0, tls::Alert.UnexpectedMessage, false;
    }
    let nonce, ok_nonce = tls::compute_record_nonce(iv, seq_num);
    guard ok_nonce else { return 0, tls::Alert.UnexpectedMessage, false; }

    write_tls13_record_header(record_buf, enc_u16);
    record_buf[plain_end] = inner_type;

    var ct_payload = record_buf[rfc::TLS_RECORD_HEADER_LEN..total_len];
    let tag, written, ok_seal = core::aes_gcm_seal_prepared_inplace(
        aes_ctx,
        nonce,
        ct_payload[..inner_len],
        record_buf[..rfc::TLS_RECORD_HEADER_LEN],
    );
    guard ok_seal && written == inner_len else {
        core::secure_zeroize_slice(record_buf[..total_len]);
        return 0, tls::Alert.InternalError, false;
    }
    ct_payload[inner_len..].copy_from(tag[..]);
    return total_len, tls::Alert.CloseNotify, true;
}

// Seals a TLS 1.3 record using pre-expanded `aes_ctx`, writing header, ciphertext, and 16-byte tag in-place.
fn record_seal_aes_gcm_prepared_into(
    aes_ctx:        const core::AesGcmKey&,
    iv:             const u8[12]&,
    seq_num:        u64,
    inner_type:     u8,
    plaintext:      const u8[:],
    out_ciphertext: u8[:],
) -> i64, tls::Alert, bool {
    let plen = plaintext.len;
    guard plen >= 0 && plen <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else {
        return 0, tls::Alert.RecordOverflow, false;
    }
    let total_len = rfc::TLS_RECORD_HEADER_LEN + plen + 1 + rfc::TLS_AEAD_TAG_LEN;
    let plain_end = rfc::TLS_RECORD_HEADER_LEN + plen;
    guard out_ciphertext.len >= total_len else {
        return 0, tls::Alert.RecordOverflow, false;
    }
    if plen >= 32 {
        tls_record_copy_span(out_ciphertext[rfc::TLS_RECORD_HEADER_LEN..plain_end], plaintext);
    } else if plen > 0 {
        out_ciphertext[rfc::TLS_RECORD_HEADER_LEN..plain_end].copy_from(plaintext);
    }
    return record_seal_aes_gcm_prepared_inplace(aes_ctx, iv, seq_num, inner_type, out_ciphertext, plen);
}

// Decrypts a TLS 1.3 record using pre-expanded `aes_ctx` and unpacks TLSInnerPlaintext (RFC 8446 §5.2).
fn record_decrypt_aes_gcm_prepared_into(
    aes_ctx:        const core::AesGcmKey&,
    iv:             const u8[12]&,
    seq_num:        u64,
    record_header:  const u8[:],
    record_payload: const u8[:],
    out_plaintext:  u8[:],
) -> i64, u8, tls::Alert, bool {
    guard aes_ctx.valid &&
        (aes_ctx.key_len == 16 || aes_ctx.key_len == 32) &&
        record_header.len == 5 &&
        record_payload.len >= TLS_MIN_AEAD_PAYLOAD_LEN else {
        return 0, 0, tls::Alert.DecodeError, false;
    }
    guard record_payload.len <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN else {
        return 0, 0, tls::Alert.RecordOverflow, false;
    }
    let ct_len = record_payload.len - rfc::TLS_AEAD_TAG_LEN;
    guard ct_len <= rfc::TLS_MAX_INNER_PLAINTEXT_LEN && out_plaintext.len >= ct_len else {
        return 0, 0, tls::Alert.RecordOverflow, false;
    }
    let nonce, ok_nonce = tls::compute_record_nonce(iv, seq_num);
    guard ok_nonce else { return 0, 0, tls::Alert.UnexpectedMessage, false; }

    var tag: u8[16] = [0; 16];
    let tag_slice = record_payload[ct_len..];
    guard tag_slice.len == 16 else { return 0, 0, tls::Alert.DecodeError, false; }
    tag[..].copy_from(tag_slice);

    let dec_len, ok_open = core::aes_gcm_open_prepared_into(
        aes_ctx,
        nonce,
        record_payload[..ct_len],
        record_header,
        tag,
        out_plaintext[..ct_len],
    );
    guard ok_open && dec_len == ct_len else {
        core::secure_zeroize_slice(out_plaintext[..ct_len]);
        return 0, 0, tls::Alert.BadRecordMac, false;
    }
    let plain, inner_type, alert = tls::unpack_inner_plaintext(out_plaintext[..ct_len]);
    guard alert == tls::Alert.CloseNotify else {
        core::secure_zeroize_slice(out_plaintext[..ct_len]);
        return 0, 0, alert, false;
    }
    let plain_len = plain.len;
    if plain_len < ct_len {
        core::secure_zeroize_slice(out_plaintext[plain_len..ct_len]);
    }
    return plain_len, inner_type, tls::Alert.CloseNotify, true;
}

// Seals a TLS 1.3 record using `aes_ctx` when valid for AES-GCM, falling back to key-slice dispatch.
fn record_seal_prepared_into(
    cipher_suite:   u16,
    key:            const u8[:],
    aes_ctx:        const core::AesGcmKey&,
    iv:             const u8[12]&,
    seq_num:        u64,
    inner_type:     u8,
    plaintext:      const u8[:],
    out_ciphertext: u8[:],
) -> i64, tls::Alert, bool {
    guard inner_type >= rfc::TLS_CONTENT_ALERT && inner_type <= rfc::TLS_CONTENT_APPLICATION_DATA else {
        return 0, tls::Alert.UnexpectedMessage, false;
    }
    guard plaintext.len > 0 || inner_type == rfc::TLS_CONTENT_APPLICATION_DATA else {
        return 0, tls::Alert.UnexpectedMessage, false;
    }
    if aes_ctx.valid && is_aes_gcm_cipher_suite(cipher_suite) {
        guard aes_ctx.key_len == rfc::tls13_cipher_suite_key_len(cipher_suite) else {
            return 0, tls::Alert.InternalError, false;
        }
        return record_seal_aes_gcm_prepared_into(aes_ctx, iv, seq_num, inner_type, plaintext, out_ciphertext);
    }
    return tls::record_seal_into(cipher_suite, key, iv, seq_num, inner_type, plaintext, out_ciphertext);
}

fn record_open_prepared_aead_inplace(
    cipher_suite: u16,
    key:          const u8[:],
    aes_ctx:      const core::AesGcmKey&,
    nonce:        const u8[12]&,
    aad:          const u8[:],
    tag:          const u8[16]&,
    ct_buf:       u8[:],
) -> i64, tls::Alert, bool {
    if aes_ctx.valid && is_aes_gcm_cipher_suite(cipher_suite) {
        guard aes_ctx.key_len == rfc::tls13_cipher_suite_key_len(cipher_suite) else {
            return 0, tls::Alert.InternalError, false;
        }
        let dec_len, ok_open = core::aes_gcm_open_prepared_inplace(aes_ctx, nonce, ct_buf, aad, tag);
        return dec_len, tls::Alert.BadRecordMac, ok_open;
    }
    if cipher_suite == rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256 && key.len == 32 {
        var k32: u8[32] = [0; 32];
        defer core::secure_zeroize_32(k32);
        core::ct_copy_bytes(k32[..], key);
        let dec_len, ok_open = core::chacha20_poly1305_open_inplace(k32, nonce, ct_buf, aad, tag);
        return dec_len, tls::Alert.BadRecordMac, ok_open;
    }
    if cipher_suite == rfc::TLS_CIPHER_AES_128_GCM_SHA256 && key.len == 16 {
        var k16: u8[16] = [0; 16];
        defer core::secure_zeroize_16(k16);
        core::ct_copy_bytes(k16[..], key);
        let dec_len, ok_open = core::aes128_gcm_open_inplace(k16, nonce, ct_buf, aad, tag);
        return dec_len, tls::Alert.BadRecordMac, ok_open;
    }
    if cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 && key.len == 32 {
        var k32: u8[32] = [0; 32];
        defer core::secure_zeroize_32(k32);
        core::ct_copy_bytes(k32[..], key);
        let dec_len, ok_open = core::aes256_gcm_open_inplace(k32, nonce, ct_buf, aad, tag);
        return dec_len, tls::Alert.BadRecordMac, ok_open;
    }
    return 0, tls::Alert.InternalError, false;
}

// Decrypts a TLS 1.3 record in-place inside `record_payload` using pre-expanded `aes_ctx` (RFC 8446 §5.2).
// On success, plaintext occupies `record_payload[..plain_len]`; on failure, wipes `record_payload[..ct_len]`.
fn record_decrypt_prepared_inplace(
    cipher_suite:   u16,
    key:            const u8[:],
    aes_ctx:        const core::AesGcmKey&,
    iv:             const u8[12]&,
    seq_num:        u64,
    record_header:  const u8[:],
    record_payload: u8[:],
) -> i64, u8, tls::Alert, bool {
    guard record_header.len == 5 && record_payload.len >= TLS_MIN_AEAD_PAYLOAD_LEN else {
        return 0, 0, tls::Alert.DecodeError, false;
    }
    guard record_payload.len <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN else {
        return 0, 0, tls::Alert.RecordOverflow, false;
    }
    let ct_len = record_payload.len - rfc::TLS_AEAD_TAG_LEN;
    guard ct_len <= rfc::TLS_MAX_INNER_PLAINTEXT_LEN else {
        return 0, 0, tls::Alert.RecordOverflow, false;
    }
    let nonce, ok_nonce = tls::compute_record_nonce(iv, seq_num);
    guard ok_nonce else { return 0, 0, tls::Alert.UnexpectedMessage, false; }

    var tag: u8[16] = [0; 16];
    let tag_slice = record_payload[ct_len..];
    guard tag_slice.len == 16 else { return 0, 0, tls::Alert.DecodeError, false; }
    tag[..].copy_from(tag_slice);

    let dec_len, open_alert, ok_open = record_open_prepared_aead_inplace(
        cipher_suite, key, aes_ctx, nonce, record_header, tag, record_payload[..ct_len],
    );
    if !ok_open {
        if open_alert == tls::Alert.BadRecordMac {
            core::secure_zeroize_slice(record_payload[..ct_len]);
        }
        return 0, 0, open_alert, false;
    }
    guard dec_len == ct_len else {
        core::secure_zeroize_slice(record_payload[..ct_len]);
        return 0, 0, tls::Alert.BadRecordMac, false;
    }
    let plain, inner_type, alert = tls::unpack_inner_plaintext(record_payload[..ct_len]);
    guard alert == tls::Alert.CloseNotify else {
        core::secure_zeroize_slice(record_payload[..ct_len]);
        return 0, 0, alert, false;
    }
    let plain_len = plain.len;
    if plain_len >= 0 && plain_len < ct_len && ct_len <= record_payload.len {
        core::secure_zeroize_slice(record_payload[plain_len..ct_len]);
    }
    return plain_len, inner_type, tls::Alert.CloseNotify, true;
}

// Decrypts a TLS 1.3 record using `aes_ctx` when valid for AES-GCM, falling back to key-slice dispatch.
fn record_decrypt_prepared_into(
    cipher_suite:   u16,
    key:            const u8[:],
    aes_ctx:        const core::AesGcmKey&,
    iv:             const u8[12]&,
    seq_num:        u64,
    record_header:  const u8[:],
    record_payload: const u8[:],
    out_plaintext:  u8[:],
) -> i64, u8, tls::Alert, bool {
    if aes_ctx.valid && is_aes_gcm_cipher_suite(cipher_suite) {
        guard aes_ctx.key_len == rfc::tls13_cipher_suite_key_len(cipher_suite) else {
            return 0, 0, tls::Alert.InternalError, false;
        }
        return record_decrypt_aes_gcm_prepared_into(
            aes_ctx,
            iv,
            seq_num,
            record_header,
            record_payload,
            out_plaintext,
        );
    }
    return tls::record_decrypt_into(cipher_suite, key, iv, seq_num, record_header, record_payload, out_plaintext);
}

checkfree inline fn tls_be_u16_head(s: const u8[:]) -> u16 {
    if s.len < 2 { return 0; }
    return ((s[0] as u16) << 8) | s[1];
}

checkfree inline fn tls_be_u24_head(s: const u8[:]) -> u32 {
    if s.len < 3 { return 0; }
    let hi = tls_be_u16_head(s) as u32;
    return (hi << 8) | s[2];
}

checkfree inline fn tls_be_u32_head(s: const u8[:]) -> u32 {
    if s.len < 4 { return 0; }
    let hi = tls_be_u16_head(s) as u32;
    let lo = tls_be_u16_head(s[2..]) as u32;
    return (hi << 16) | lo;
}

// RFC 9000 Section 19.6: CRYPTO Frames - Validates 62-bit varint offset and computes end offset.
checkfree fn quic_crypto_frame_end(offset: u64, data_len: i64) -> u64, bool {
    if offset > rfc::QUIC_VARINT_MAX || data_len < 0 { return 0, false; }
    let end_offset = offset + (data_len as u64);
    if end_offset < offset || end_offset > rfc::QUIC_VARINT_MAX { return 0, false; }
    return end_offset, true;
}

// Computes a validated non-negative stream offset span (`hi - lo`) for RFC 9000 Section 7.5 bounds.
checkfree fn quic_crypto_offset_delta(hi: u64, lo: u64) -> u64, bool {
    if hi < lo { return 0, false; }
    return hi - lo, true;
}

// Computes remaining contiguous free capacity in `QuicCryptoStream.buf`.
checkfree inline fn quic_crypto_buf_free_bytes(buf: const u8[..16384]&) -> u64 {
    if buf.len < 0 || buf.len > buf.cap { return 0; }
    return (buf.cap as u64) - (buf.len as u64);
}

checkfree inline fn quic_crypto_buf_append(buf: u8[..16384]&, src: const u8[:]) -> bool {
    guard src.len >= 0 && (src.len as u64) <= quic_crypto_buf_free_bytes(buf) else { return false; }
    buf.append(src);
    return true;
}

checkfree fn quic_ooo_ring_write(ring: u8[4096]&, stream_off: u64, src: const u8[:]) -> bool {
    guard src.len >= 0 && src.len <= tls::QUIC_CRYPTO_OOO_WINDOW_BYTES else { return false; }
    if src.len == 0 { return true; }
    let start = (stream_off & tls::QUIC_CRYPTO_OOO_MASK) as i64;
    guard start >= 0 && start < ring.len else { return false; }
    let dst1 = ring[start..];
    let first = if src.len < dst1.len { src.len } else { dst1.len };
    guard first >= 0 && first <= dst1.len && first <= src.len else { return false; }
    for i in first {
        dst1[i] = src[i];
    }
    let src2 = src[first..];
    guard src2.len <= ring.len else { return false; }
    for i in src2.len {
        ring[i] = src2[i];
    }
    return true;
}

checkfree fn quic_ooo_ring_drain_to_buf(
    ring:       const u8[4096]&,
    stream_off: u64,
    count:      i64,
    buf:        u8[..16384]&,
) -> bool {
    guard count >= 0 && count <= tls::QUIC_CRYPTO_OOO_WINDOW_BYTES else { return false; }
    if count == 0 { return true; }
    guard (count as u64) <= quic_crypto_buf_free_bytes(buf) else { return false; }
    let start = (stream_off & tls::QUIC_CRYPTO_OOO_MASK) as i64;
    guard start >= 0 && start < ring.len else { return false; }
    let part1 = ring[start..];
    let first = if count < part1.len { count } else { part1.len };
    guard first >= 0 && first <= part1.len else { return false; }
    guard quic_crypto_buf_append(buf, part1[..first]) else { return false; }
    let rest_u, ok_rest = quic_crypto_offset_delta(count as u64, first as u64);
    let rest = rest_u as i64;
    guard ok_rest && rest >= 0 && rest <= ring.len else { return false; }
    if rest > 0 {
        guard quic_crypto_buf_append(buf, ring[..rest]) else { return false; }
    }
    return true;
}

checkfree fn quic_ooo_write_subrange(
    ring:         u8[4096]&,
    frame_offset: u64,
    data:         const u8[:],
    seg_start:    u64,
    seg_end:      u64,
) -> bool {
    if seg_start >= seg_end { return true; }
    let off_u, ok_off = quic_crypto_offset_delta(seg_start, frame_offset);
    let len_u, ok_len = quic_crypto_offset_delta(seg_end, seg_start);
    let slice_off = off_u as i64;
    let slice_len = len_u as i64;
    guard ok_off && ok_len && slice_off >= 0 && slice_off <= data.len else { return false; }
    let tail = data[slice_off..];
    guard slice_len >= 0 && slice_len <= tail.len else { return false; }
    return quic_ooo_ring_write(ring, seg_start, tail[..slice_len]);
}

checkfree fn quic_ooo_write_uncovered(
    stream:     tls::QuicCryptoStream&,
    offset:     u64,
    end_offset: u64,
    data:       const u8[:],
    first:      i64,
    after:      i64,
) -> bool {
    let count = stream.ooo_ranges.len;
    guard first >= 0 && first <= after && after <= count else { return false; }
    var cur = offset;
    for idx in first..after {
        let r = stream.ooo_ranges[idx];
        guard quic_ooo_write_subrange(stream.ooo_ring, offset, data, cur, r.start) else { return false; }
        if r.end > cur { cur = r.end; }
    }
    return quic_ooo_write_subrange(stream.ooo_ring, offset, data, cur, end_offset);
}

checkfree fn quic_ooo_replace_ranges(
    ranges: tls::QuicCryptoOooRange[..16]&,
    first:  i64,
    after:  i64,
    merged: tls::QuicCryptoOooRange,
) -> bool {
    let count = ranges.len;
    guard first >= 0 && first <= after && after <= count else { return false; }
    var next: tls::QuicCryptoOooRange[..16] = [];
    for i in first {
        guard next.len < next.cap else { return false; }
        next.push(ranges[i]);
    }
    guard next.len < next.cap else { return false; }
    next.push(merged);
    for k in after..count {
        guard next.len < next.cap else { return false; }
        next.push(ranges[k]);
    }
    ranges = next;
    return true;
}

checkfree fn quic_ooo_find_merge_span(
    ranges:     const tls::QuicCryptoOooRange[..16]&,
    offset:     u64,
    end_offset: u64,
) -> i64, i64, tls::QuicCryptoOooRange {
    let count = ranges.len;
    var first: i64 = count;
    for i in count {
        if ranges[i].end >= offset {
            first = i;
            break;
        }
    }
    var after: i64 = count;
    var merged = tls::QuicCryptoOooRange { start: offset, end: end_offset };
    for i in first..count {
        let r = ranges[i];
        if r.start > end_offset {
            after = i;
            break;
        }
        if r.start < merged.start { merged.start = r.start; }
        if r.end > merged.end { merged.end = r.end; }
    }
    return first, after, merged;
}

// RFC 9000 Section 7.5: Cryptographic Message Buffering - Stages an out-of-order CRYPTO range
// into `stream.ooo_ring` and merges touching/overlapping intervals in `stream.ooo_ranges`.
checkfree fn quic_crypto_stage_ooo(
    stream:     tls::QuicCryptoStream&,
    offset:     u64,
    end_offset: u64,
    data:       const u8[:],
) -> bool {
    let rel_end, ok_rel = quic_crypto_offset_delta(end_offset, stream.consumed_offset);
    guard ok_rel && rel_end <= (tls::QUIC_CRYPTO_OOO_WINDOW_BYTES as u64) else { return false; }
    guard rel_end <= quic_crypto_buf_free_bytes(stream.buf) else { return false; }

    let first, after, merged = quic_ooo_find_merge_span(stream.ooo_ranges, offset, end_offset);
    guard stream.ooo_ranges.len < tls::QUIC_CRYPTO_OOO_MAX_RANGES || after > first else { return false; }
    guard quic_ooo_write_uncovered(stream, offset, end_offset, data, first, after) else { return false; }
    return quic_ooo_replace_ranges(stream.ooo_ranges, first, after, merged);
}

// Drains all newly contiguous or overlapped staged OOO ranges into `stream.buf`.
checkfree fn quic_crypto_drain_ooo(stream: tls::QuicCryptoStream&) -> bool {
    let ranges = stream.ooo_ranges;
    if ranges.len == 0 { return true; }

    var drop_count: i64 = ranges.len;
    for i in ranges.len {
        let r = ranges[i];
        if r.start > stream.consumed_offset {
            drop_count = i;
            break;
        }
        if r.end > stream.consumed_offset {
            let take_u, ok_d = quic_crypto_offset_delta(r.end, stream.consumed_offset);
            guard ok_d else { return false; }
            let ok_drain = quic_ooo_ring_drain_to_buf(
                stream.ooo_ring, stream.consumed_offset, take_u as i64, stream.buf,
            );
            guard ok_drain else { return false; }
            stream.consumed_offset = r.end;
        }
    }
    if drop_count == 0 { return true; }

    var next: tls::QuicCryptoOooRange[..16] = [];
    for k in drop_count..ranges.len {
        guard next.len < next.cap else { return false; }
        next.push(ranges[k]);
    }
    stream.ooo_ranges = next;
    return true;
}
