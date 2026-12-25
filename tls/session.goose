// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live TLS 1.3 Transport Session, Cipher Slot Storage, and Handshake Wire Codecs.
// Conforms to RFC 8446 (TLS 1.3), RFC 6066 (SNI), RFC 7301 (ALPN), and RFC 5280 / RFC 6125 (X.509 PKI).
// ============================================================================
// TLS 1.3 Session and Cipher Slot API (tls/session.goose, RFC 8446)
// ----------------------------------------------------------------------------
//   pool  -> alloc_cipher_slot / alloc_cipher_slot_handle / free_cipher_slot
//   data  -> cipher_slot_seal_app_data / unseal_records / seal_close_notify
//   state -> session_alpn / session_is_resumed / session_export_keying_material
//
// Usage:
//   let h = alloc_cipher_slot_handle();
//   let _ = free_cipher_slot_handle(h);
// ============================================================================
namespace wing_tls;

import std;
import core;
import .internal;
import .record;
import .record_internal;
import .key_schedule;
import .handshake;
import .handshake_internal;
import .asn1;
import .types;
import .sct;
import .x509;
import .ocsp;
import .crl;
import .ticket;
import .ticket_internal;
import .pq_ntt_internal;
import .pq_mlkem_internal;
import .cert_compression;
import .ech;
import .pki_sig_internal;
import .pki_x509_ext_internal;
import .pki_nc_san_internal;
import .pki_ocsp_internal;
import .pki_crl_internal;
import .session_internal;
import .session_codec_internal;
import .handshake_wire_internal;
import .session_slot_internal;
import .session_wire_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

struct CipherSlotHandle {
    slot_idx:   u16 = 0xFFFF,
    generation: u64 = 0,
}

// Returns a value copy of the ALPN protocol negotiated on a cipher slot (empty if none).
fn session_alpn(slot_idx: u16) -> u8[..255] {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    var empty: u8[..255] = [];
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return empty; }
    let ns .= g_tls_cipher_slots[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return empty; }
    return ns.value.negotiated_alpn;
}

// Returns true if the TLS 1.3 session was established via PSK resumption.
inline fn session_is_resumed(slot_idx: u16) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else { return false; }
    return g_tls_cipher_slots[idx].value.resumed;
}

// Returns the active generation tag for `slot_idx`, or 0 if unallocated/inactive.
fn cipher_slot_generation(slot_idx: u16) -> u64 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else { return 0; }
    return tls_internal::cipher_slot_ensure_gen_locked(idx);
}

// Allocates a cipher slot while caller already holds `TLS_LOCK_CIPHER_SLOTS`.
fn alloc_cipher_slot_locked() -> u16, u64 {
    let h, ok = core::nest_arena_acquire(
        g_tls_cipher_slots,
        g_tls_cipher_slots_fs,
        MAX_CIPHER_SLOTS as! i32,
        CipherSlot { .. },
    );
    guard ok && h.slot_idx >= 0 && h.slot_idx < MAX_CIPHER_SLOTS &&
        h.slot_idx < g_tls_cipher_slots.len else {
        return 0xFFFF, 0;
    }
    return (h.slot_idx & 0xFFFF) as u16, h.generation;
}

// Allocates a cipher slot lazily: reuses an inactive slot first, otherwise grows `g_tls_cipher_slots`
// up to `MAX_TLS_CIPHER_SLOTS`.
fn alloc_cipher_slot() -> u16 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let slot_idx, _ = alloc_cipher_slot_locked();
    return slot_idx;
}

// Allocates a generation-tagged cipher slot handle to detect stale reuse across free/alloc cycles.
fn alloc_cipher_slot_handle() -> CipherSlotHandle {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let slot_idx, gen = alloc_cipher_slot_locked();
    return CipherSlotHandle { slot_idx: slot_idx, generation: gen };
}

// Releases a cipher slot while caller already holds `TLS_LOCK_CIPHER_SLOTS`.
fn free_cipher_slot_locked(slot_idx: u16) {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return; }
    let gen = g_tls_cipher_slots[idx].molt.generation;
    guard g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live && gen != 0 else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: gen };
    let released = core::nest_release_with(g_tls_cipher_slots[..], g_tls_cipher_slots_fs, h) { slot =>
        tls_internal::wipe_and_reset_tls_cipher_slot(slot);
    };
    if released && g_tls_cipher_slots_fs.live_count == 0 {
        let _ = core::nest_arena_trim(g_tls_cipher_slots, g_tls_cipher_slots_fs);
    }
}

// Releases a cipher slot and securely wipes all cryptographic key material.
fn free_cipher_slot(slot_idx: u16) {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    free_cipher_slot_locked(slot_idx);
}

// Releases a cipher slot only if its generation matches `handle.generation`.
fn free_cipher_slot_handle(handle: CipherSlotHandle) -> bool {
    guard handle.generation != 0 else { return false; }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let h = core::NestHandle { slot_idx: handle.slot_idx, generation: handle.generation };
    let released = core::nest_release_with(g_tls_cipher_slots[..], g_tls_cipher_slots_fs, h) { slot =>
        tls_internal::wipe_and_reset_tls_cipher_slot(slot);
    };
    guard released else { return false; }
    if g_tls_cipher_slots_fs.live_count == 0 {
        let _ = core::nest_arena_trim(g_tls_cipher_slots, g_tls_cipher_slots_fs);
    }
    return true;
}

inline fn inspect_unsealed_handshake_control(hs_bytes: const u8[:]) -> SliceUnsealStatus {
    guard hs_bytes.len >= 4 else { return SliceUnsealStatus.Error; }
    var rem = hs_bytes;
    while rem.len > 0 {
        guard rem.len >= 4 else { return SliceUnsealStatus.Error; }
        let msg_type, msg_len, ok_m = parse_handshake_header(rem);
        guard ok_m else { return SliceUnsealStatus.Error; }
        let full_len = 4 + (msg_len as i64);
        guard rem.len >= full_len else { return SliceUnsealStatus.Error; }
        if msg_type == rfc::TLS_HS_KEY_UPDATE {
            return SliceUnsealStatus.Closed;
        }
        guard msg_type == rfc::TLS_HS_NEW_SESSION_TICKET else {
            return SliceUnsealStatus.Error;
        }
        rem = rem[full_len..];
    }
    return SliceUnsealStatus.ControlHandled;
}

// Decrypts complete TLS 1.3 records from `cipher_in` into `out_plain` (RFC 8446 Section 5.2).
// Leaves trailing incomplete record bytes unconsumed so reactor buffers can compact them.
//
// Example:
//   cipher_in = <40-byte sealed "GET / HTTP/1.1\r\n\r\n" record>
//   returns: consumed = 40, status = TlsSliceUnsealStatus.Ok, out_plain = "GET / HTTP/1.1\r\n\r\n"
fn cipher_slot_unseal_records<B>(
    slot_idx:  u16,
    cipher_in: const u8[:],
    out_plain: B&,
) -> i64, SliceUnsealStatus {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else {
        return 0, SliceUnsealStatus.Error;
    }
    let slot .= g_tls_cipher_slots[idx].value;
    if slot.peer_closed { return 0, SliceUnsealStatus.Closed; }

    return tls_internal::tls_unseal_records_direct(slot, cipher_in, out_plain, tls_internal::SlotLockMode.Locked);
}

// Decrypts TLS 1.3 records from `cipher_in` into `out_plain` after verifying the handle generation tag.
//
// Example:
//   handle = CipherSlotHandle { slot_idx: 0, generation: 1 }, cipher_in = <sealed record>
//   returns: consumed = 40, status = SliceUnsealStatus.Ok
fn cipher_slot_unseal_records_handle<B>(
    handle:    CipherSlotHandle,
    cipher_in: const u8[:],
    out_plain: B&,
) -> i64, SliceUnsealStatus {
    guard handle.generation != 0 else { return 0, SliceUnsealStatus.Error; }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let idx = core::nest_lookup(
        g_tls_cipher_slots[..],
        core::NestHandle { slot_idx: handle.slot_idx as i64, generation: handle.generation },
    );
    guard idx >= 0 && idx < g_tls_cipher_slots.len else {
        return 0, SliceUnsealStatus.Error;
    }
    let slot .= g_tls_cipher_slots[idx].value;
    if slot.peer_closed { return 0, SliceUnsealStatus.Closed; }
    return tls_internal::tls_unseal_records_direct(slot, cipher_in, out_plain, tls_internal::SlotLockMode.Locked);
}

fn cipher_slot_seal_app_data_locked<B>(
    slot_idx:   u16,
    plain_in:   const u8[:],
    out_cipher: B&,
) -> bool {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return false; }
    let ns .= g_tls_cipher_slots[idx];
    guard ns.molt.phase == core::MoltPhase.Live && !ns.value.peer_closed else { return false; }
    if plain_in.len == 0 { return true; }

    return tls_internal::tls_seal_app_data_direct(ns.value, plain_in, out_cipher);
}

fn cipher_slot_seal_app_data<B>(
    slot_idx:   u16,
    plain_in:   const u8[:],
    out_cipher: B&,
) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    return cipher_slot_seal_app_data_locked(slot_idx, plain_in, out_cipher);
}

// Seals `plain_in` into `out_cipher` only if `handle` matches the active slot generation tag.
fn cipher_slot_seal_app_data_handle<B>(
    handle:     CipherSlotHandle,
    plain_in:   const u8[:],
    out_cipher: B&,
) -> bool {
    guard handle.generation != 0 else { return false; }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let idx = core::nest_lookup(
        g_tls_cipher_slots[..],
        core::NestHandle { slot_idx: handle.slot_idx as i64, generation: handle.generation },
    );
    guard idx >= 0 && idx < g_tls_cipher_slots.len else {
        return false;
    }
    let slot .= g_tls_cipher_slots[idx].value;
    guard !slot.peer_closed else { return false; }
    if plain_in.len == 0 { return true; }
    return tls_internal::tls_seal_app_data_direct(slot, plain_in, out_cipher);
}

// Seals an RFC 8446 Section 6.1 encrypted CloseNotify alert record into `out_cipher`.
fn cipher_slot_seal_close_notify<B>(slot_idx: u16, out_cipher: B&) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return false; }
    let ns .= g_tls_cipher_slots[idx];
    let slot .= ns.value;
    guard ns.molt.phase == core::MoltPhase.Live && !slot.fatal_closed &&
        !aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else {
        return false;
    }
    let saved_len = out_cipher.len;
    let saved_seq = slot.tx_seq;
    var committed = false;
    defer if !committed {
        out_cipher.resize(saved_len);
        slot.tx_seq = saved_seq;
    };
    let alert_data: u8[2] = [1, 0];
    var rec_buf: u8[64] = [0; 64];
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.tx_key.len else { return false; }
    let sealed_len, _, ok_seal = tls_internal::record_seal_prepared_into(
        slot.cipher_suite,
        slot.tx_key[..klen],
        slot.tx_aes_key,
        slot.tx_iv,
        slot.tx_seq,
        rfc::TLS_CONTENT_ALERT,
        alert_data[..],
        rec_buf[..],
    );
    guard ok_seal && sealed_len > 0 && sealed_len <= rec_buf.len &&
        out_cipher.try_append(rec_buf[..sealed_len]) else {
        return false;
    }
    increment_record_seq_num(slot.tx_seq);
    committed = true;
    return true;
}

// Populates DNS SubjectAltName entries from `cert_der` while caller holds `TLS_LOCK_CIPHER_SLOTS`.
fn populate_slot_san_hosts_from_der_locked(slot_idx: u16, cert_der: const u8[:]) -> bool {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else { return false; }
    var leaf_cert = ParsedCert { .. };
    guard parse_x509_certificate(cert_der, leaf_cert) && leaf_cert.has_san else { return false; }
    var names_seq = core::cursor_from(cert_der[..0]);
    guard tls_internal::x509_open_san_sequence(span_slice(cert_der, leaf_cert.san_raw), names_seq) else {
        return false;
    }
    var san_tmp: u8[..128][..8] = [];
    var seen_any = false;
    while names_seq.cursor_len() > 0 {
        let san, ok = tls_internal::x509_next_san_entry(names_seq);
        guard ok else { return false; }
        seen_any = true;
        guard san.san_type == SanType.Dns else { continue; }
        var h_buf: u8[..128] = [];
        if h_buf.try_set(san.val) {
            let _ = san_tmp.try_push(h_buf);
        }
    }
    guard seen_any else { return false; }

    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return false; }
    let aux_i = tls_internal::ensure_cipher_slot_aux_locked(g_tls_cipher_slots[idx].value);
    guard aux_i >= 0 && aux_i < tls_internal::g_tls_cipher_aux_pool.len else { return false; }
    let aux .= tls_internal::g_tls_cipher_aux_pool[aux_i];
    aux.san_hosts.clear();
    for &h in san_tmp {
        let _ = aux.san_hosts.try_push(copy(h));
    }
    return true;
}

// Extracts DNS SubjectAltName entries from a DER X.509 certificate into the slot's lazy aux SAN list.
fn populate_slot_san_hosts_from_der(slot_idx: u16, cert_der: const u8[:]) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    return populate_slot_san_hosts_from_der_locked(slot_idx, cert_der);
}

// Copies verified DNS SubjectAltName entries from `slot_idx` into `out_sans` for HTTP/2 connection coalescing.
fn copy_slot_san_hosts<B>(slot_idx: u16, out_sans: B&) {
    out_sans.clear();
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else { return; }
    let aux_i = g_tls_cipher_slots[idx].value.aux_idx as i64;
    guard aux_i >= 0 && aux_i < tls_internal::g_tls_cipher_aux_pool.len else { return; }
    for &san in tls_internal::g_tls_cipher_aux_pool[aux_i].san_hosts {
        let _ = out_sans.try_push(copy(san));
    }
}

// Exports RFC 5705 / RFC 8446 §7.5 keying material from an active TLS 1.3 cipher slot.
fn session_export_keying_material(
    slot_idx: u16,
    label:    const u8[:],
    context:  const u8[:],
    length:   u16,
    out:      u8[..256]&,
) -> bool {
    var committed = false;
    defer if !committed { out.clear(); };
    let out_len = length as i64;
    guard out_len > 0 && out_len <= out.cap && out_len <= 256 else { return false; }

    var ks = tls_internal::KeySchedule { stage: tls_internal::KS_STAGE_MASTER, .. };
    defer tls_internal::ks_zeroize(ks);
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    var ok_slot = false;
    if idx >= 0 && idx < g_tls_cipher_slots.len &&
        g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live {
        let cs .= g_tls_cipher_slots[idx].value;
        let hlen = cs.hash_len as i64;
        if hlen == 32 || hlen == 48 {
            ks.hash_id = cs.hash_id;
            ks.hash_len = cs.hash_len;
            ks.exporter_secret = cs.exporter_secret;
            ok_slot = true;
        }
    }
    tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard ok_slot else { return false; }

    var tmp: u8[256] = [0; 256];
    defer core::secure_zeroize_slice(tmp[..]);
    guard tls_internal::ks_export_keying_material(ks, label, context, length, tmp[..out_len]) else {
        return false;
    }
    guard out.try_set(tmp[..out_len]) else { return false; }
    committed = true;
    return true;
}

inline fn append_der_sequence<B>(body: const u8[:], out: B&) {
    out.push(0x30);
    if body.len >= 256 {
        out.push(0x82);
        out.push((body.len >> 8) as u8);
        out.push((body.len & 0xFF) as u8);
    } else if body.len >= 128 {
        out.push(0x81);
        out.push(body.len as u8);
    } else {
        out.push(body.len as u8);
    }
    out.append(body);
}

fn append_test_cert_san_ext(dns_san: const u8[:], ip_san: const u8[:], out_ext: core::ByteBuilder&) {
    guard dns_san.len > 0 || ip_san.len > 0 else { return; }
    var b_san_names = core::builder_init();
    if dns_san.len > 0 {
        b_san_names.put_u8(0x82);
        b_san_names.put_u8(dns_san.len as u8);
        b_san_names.put_bytes(dns_san);
    }
    if ip_san.len == 4 {
        b_san_names.put_u8(0x87);
        b_san_names.put_u8(4);
        b_san_names.put_bytes(ip_san);
    } else if ip_san.len > 0 {
        var ip4: u8[4] = [0; 4];
        if tls_internal::parse_ipv4_literal(ip_san, ip4) {
            b_san_names.put_u8(0x87);
            b_san_names.put_u8(4);
            b_san_names.put_bytes(ip4[..]);
        }
    }
    var b_san_seq = core::builder_init();
    b_san_seq.put_u8(0x30);
    b_san_seq.put_u8(b_san_names.buf.len as u8);
    b_san_seq.put_bytes(b_san_names.buf[..]);

    out_ext.put_u8(0x30);
    out_ext.put_u8((2 + 3 + 2 + b_san_seq.buf.len) as u8);
    out_ext.put_u8(0x06);
    out_ext.put_u8(3);
    out_ext.put_bytes("\x55\x1D\x11");
    out_ext.put_u8(0x04);
    out_ext.put_u8(b_san_seq.buf.len as u8);
    out_ext.put_bytes(b_san_seq.buf[..]);
}

fn build_test_cert_tbs_der(
    pub_key:     const u8[32]&,
    common_name: const u8[:],
    dns_san:     const u8[:],
    ip_san:      const u8[:],
    out_tbs:     u8[..1024]&,
) {
    var b_tbs = core::builder_init();
    // version [0] v3(2), serial=1, sigAlg=OID_ED25519
    b_tbs.put_bytes("\xA0\x03\x02\x01\x02\x02\x01\x01\x30\x05\x06\x03\x2B\x65\x70");

    var b_cn = core::builder_init();
    b_cn.put_u8(0x30);
    b_cn.put_u8((7 + common_name.len) as u8);
    b_cn.put_bytes("\x06\x03\x55\x04\x03\x0C");
    b_cn.put_u8(common_name.len as u8);
    b_cn.put_bytes(common_name);

    var b_issuer = core::builder_init();
    b_issuer.put_u8(0x30);
    b_issuer.put_u8((2 + b_cn.buf.len) as u8);
    b_issuer.put_u8(0x31);
    b_issuer.put_u8(b_cn.buf.len as u8);
    b_issuer.put_bytes(b_cn.buf[..]);
    b_tbs.put_bytes(b_issuer.buf[..]);

    // validity: 2024-01-01 to 2035-12-31, subject == issuer, SPKI (Ed25519)
    b_tbs.put_bytes("\x30\x1E\x17\x0D240101000000Z\x17\x0D351231235959Z");
    b_tbs.put_bytes(b_issuer.buf[..]);
    b_tbs.put_bytes("\x30\x2A\x30\x05\x06\x03\x2B\x65\x70\x03\x21\x00");
    b_tbs.put_bytes(pub_key[..]);

    // extensions [3] EXPLICIT: BasicConstraints (cA=true) + optional SAN
    var b_ext = core::builder_init();
    b_ext.put_bytes("\x30\x0C\x06\x03\x55\x1D\x13\x04\x05\x30\x03\x01\x01\xFF");
    append_test_cert_san_ext(dns_san, ip_san, b_ext);
    b_tbs.put_u8(0xA3);
    b_tbs.put_u8((2 + b_ext.buf.len) as u8);
    b_tbs.put_u8(0x30);
    b_tbs.put_u8(b_ext.buf.len as u8);
    b_tbs.put_bytes(b_ext.buf[..]);

    append_der_sequence(b_tbs.buf[..], out_tbs);
}

// Builds a self-signed X.509 v3 Ed25519 certificate in canonical ASN.1 DER format.
fn build_test_ed25519_cert_der(
    seed:        const u8[32]&,
    common_name: const u8[:],
    dns_san:     const u8[:],
    ip_san:      const u8[:],
    out_der:     u8[..2048]&,
) -> bool {
    out_der.clear();
    let kp = core::ed25519_keypair(seed);
    var tbs_full: u8[..1024] = [];
    build_test_cert_tbs_der(kp.public_key, common_name, dns_san, ip_san, tbs_full);

    let sig = core::ed25519_sign(seed, tbs_full[..]);
    var b_cert = core::builder_init();
    b_cert.put_bytes(tbs_full[..]);
    b_cert.put_bytes("\x30\x05\x06\x03\x2B\x65\x70\x03\x41\x00");
    b_cert.put_bytes(sig[..]);
    append_der_sequence(b_cert.buf[..], out_der);
    return true;
}
