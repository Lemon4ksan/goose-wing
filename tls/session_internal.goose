// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal TLS 1.3 session locks, CSPRNG, socket I/O, handshake framing, and revocation checks.
// ============================================================================
// Internal Session State and Checks (tls/session_internal.goose)
// ----------------------------------------------------------------------------
//   transcript -> transcript_update* / current_hash / replace_with_message_hash
//   rx / aux   -> ensure_cipher_slot_aux_locked / stage_rx_buf / drain_rx_buf
//   revocation -> verify_chain_ocsp_and_crl / verify_crl_for_chain_with_store
//   CSPRNG     -> random_bytes_32_checked / wipe_and_reset_tls_cipher_slot
//
// Usage:
//   var rnd: u8[32] = [0; 32];
//   let ok = random_bytes_32_checked(rnd);
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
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
import .pem;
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
import .pki_slot_internal;
import .handshake_wire_internal;
import .session_wire_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

struct TlsSimRngState {
    last_epoch:            u64  = 0,
    csprng_fault_for_test: bool = false,
}

var g_tls_sim_state = TlsSimRngState { .. };

// Enables or disables simulated OS CSPRNG failure for fail-closed tests.
fn tls_set_csprng_fault_for_test(enabled: bool) {
    native_tls_state_lock(TLS_LOCK_ENTROPY_POOL);
    defer native_tls_state_unlock(TLS_LOCK_ENTROPY_POOL);
    g_tls_sim_state.csprng_fault_for_test = enabled;
}

// Fills `out` from deterministic simulation entropy when active, or OS CSPRNG otherwise.
fn native_tls_csprng_bytes(out: u8[:]) -> i32 {
    if core::sim_rng_is_active() {
        let epoch = core::sim_rng_epoch();
        if g_tls_sim_state.last_epoch != epoch {
            g_tls_sim_state.last_epoch = epoch;
            core::secure_zeroize_32(tls::g_tls_entropy_pool);
            tls::g_tls_entropy_counter = 0;
        }
        let _ = core::sim_rng_fill(out);
        return 0;
    }
    if g_tls_sim_state.csprng_fault_for_test {
        core::secure_zeroize_slice(out);
        return -1;
    }
    return if core::csprng_fill(out) { 0 } else { -1 };
}

// Lazy auxiliary storage for `CipherSlot` fields unused by standard PureGoose server connections
// (SAN hosts, blocking-socket rx overflow buffer, and client-side NewSessionTicket cache).
struct CipherSlotAux {
    in_use:                bool                    = false,
    san_hosts:             u8[..128][..8]          = [],
    rx_plain_buf:          u8[..16640]             = [],
    rx_plain_pos:          i64                     = 0,
    post_hs_buf:           u8[..16384]             = [],
    pha_offered:           bool                    = false,
    pha_transcript:        tls::Transcript         = tls::Transcript { .. },
    pha_cert_der:          u8[..4096]              = [],
    pha_chain_der:         u8[..4096][..3]         = [],
    pha_priv_seed:         u8[32]                  = [0; 32],
    pha_key_kind:          tls::PrivateKeyKind     = tls::PrivateKeyKind.Unknown,
    pha_rsa_key_slot:      i32                     = -1,
    pha_rsa_key_gen:       u32                     = 0,
    owns_pha_rsa_key_slot: bool                    = false,
    pha_out_records:       u8[..16384]             = [],
    ticket_cache:          tls::SessionTicketCache = tls::SessionTicketCache { .. },
}

var g_tls_cipher_aux_pool: CipherSlotAux[>..] = [];

fn reset_cipher_slot_aux_locked(aux: CipherSlotAux&) {
    if aux.rx_plain_buf.len > 0 {
        core::secure_zeroize_slice(aux.rx_plain_buf[..]);
        aux.rx_plain_buf.clear();
    }
    if aux.post_hs_buf.len > 0 {
        core::secure_zeroize_slice(aux.post_hs_buf[..]);
        aux.post_hs_buf.clear();
    }
    if aux.pha_out_records.len > 0 {
        core::secure_zeroize_slice(aux.pha_out_records[..]);
        aux.pha_out_records.clear();
    }
    core::secure_zeroize_32(aux.pha_priv_seed);
    if aux.owns_pha_rsa_key_slot && aux.pha_rsa_key_slot >= 0 {
        tls::release_rsa_key_slot_locked(aux.pha_rsa_key_slot, aux.pha_rsa_key_gen);
    }
    aux.pha_rsa_key_slot = -1;
    aux.pha_rsa_key_gen = 0;
    aux.owns_pha_rsa_key_slot = false;
    aux.pha_key_kind = tls::PrivateKeyKind.Unknown;
    aux.pha_offered = false;
    aux.pha_transcript = tls::Transcript { .. };
    aux.pha_cert_der.clear();
    aux.pha_chain_der.clear();
    aux.rx_plain_pos = 0;
    aux.san_hosts.clear();
    for &t in aux.ticket_cache.tickets {
        core::secure_zeroize_slice(t.ticket_nonce[..]);
        core::secure_zeroize_slice(t.ticket[..]);
    }
    aux.ticket_cache = tls::SessionTicketCache { .. };
}
fn ensure_cipher_slot_aux_locked(slot: tls::CipherSlot&) -> i64 {
    if slot.aux_idx >= 0 && slot.aux_idx < g_tls_cipher_aux_pool.len {
        return slot.aux_idx;
    }
    for &aux, i in g_tls_cipher_aux_pool {
        if !aux.in_use {
            // Invariant(aux-reset-on-release): `release_cipher_slot_aux_locked` calls
            // `reset_cipher_slot_aux_locked` before setting `in_use = false`, keeping
            // `release_rsa_key_slot_locked` (`nest_arena_trim`) out of `tls_unseal_records_direct`.
            aux.in_use = true;
            slot.aux_idx = i as i32;
            return i;
        }
    }
    guard g_tls_cipher_aux_pool.len < tls::MAX_CIPHER_SLOTS else { return -1; }
    let idx = g_tls_cipher_aux_pool.len;
    g_tls_cipher_aux_pool.push(CipherSlotAux { in_use: true, .. });
    slot.aux_idx = idx as i32;
    return idx;
}

fn ensure_cipher_slot_aux(slot: tls::CipherSlot&) -> i64 {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    return ensure_cipher_slot_aux_locked(slot);
}

fn release_cipher_slot_aux_locked(slot: tls::CipherSlot&) {
    let idx = slot.aux_idx as i64;
    if idx >= 0 && idx < g_tls_cipher_aux_pool.len {
        let aux .= g_tls_cipher_aux_pool[idx];
        reset_cipher_slot_aux_locked(aux);
        aux.in_use = false;
    }
    slot.aux_idx = -1;
}

inline fn append_pha_framed_msg(msg_type: u8, pay: const u8[:], out: u8[..16384]&) -> bool {
    guard pay.len >= 0 && pay.len <= rfc::MAX_HANDSHAKE_MSG_LEN &&
        goose_core::sub_sat_i64(out.cap, out.len) >= 4 + pay.len else {
        return false;
    }
    out.push(msg_type);
    out.append_u24_be((pay.len & 0xFFFFFF) as u32);
    return out.try_append(pay);
}

// Builds RFC 8446 Section 4.6.2 post-handshake authentication flight (Certificate, CertificateVerify, Finished).
fn build_pha_cert_flight_hs_bytes(
    aux:      const CipherSlotAux&,
    slot:     const tls::CipherSlot&,
    cr_raw:   const u8[:],
    cert_req: const tls::CertificateRequestMsg&,
    out_msgs: u8[..16384]&,
) -> bool {
    out_msgs.clear();
    let hlen = slot.hash_len as i64;
    guard !slot.is_server && aux.pha_offered && (hlen == 32 || hlen == 48) && hlen <= 48 else {
        return false;
    }
    var tr = aux.pha_transcript;
    transcript_update_for_hash(tr, slot.hash_id, cr_raw);

    var cert_pay: u8[..12288] = [];
    guard encode_client_certificate_chain(
        cert_pay, cert_req.context[..], aux.pha_cert_der[..], aux.pha_chain_der[..],
    ) && append_pha_framed_msg(rfc::TLS_HS_CERTIFICATE, cert_pay[..], out_msgs) else {
        return false;
    }
    transcript_update_for_hash(tr, slot.hash_id, out_msgs[..]);

    if aux.pha_cert_der.len > 0 {
        var h_to_cert: u8[..48] = [];
        transcript_current_hash(tr, slot.hash_id, h_to_cert);
        var cv_in: u8[160] = [0; 160];
        let cv_len, ok_cvi = tls::build_certificate_verify_message(false, h_to_cert[..], cv_in[..]);
        var sig_buf: u8[..512] = [];
        defer core::secure_zeroize_slice(sig_buf[..]);
        guard ok_cvi && cv_len >= 0 && cv_len <= cv_in.len else { return false; }
        let pref_rsa = select_rsa_pss_scheme_from_list(cert_req.sig_algorithms[..]);
        let sig_scheme, ok_sig = sign_certificate_verify(
            aux.pha_cert_der[..], aux.pha_priv_seed, cv_in[..cv_len], sig_buf,
            aux.pha_rsa_key_slot, aux.pha_rsa_key_gen, pref_rsa,
        );
        guard ok_sig && cert_req.sig_algorithms.contains(sig_scheme) else { return false; }
        var cv_pay: u8[..1024] = [];
        let cv_start = out_msgs.len;
        guard tls::encode_client_certificate_verify(cv_pay, sig_scheme, sig_buf[..]) &&
            append_pha_framed_msg(rfc::TLS_HS_CERTIFICATE_VERIFY, cv_pay[..], out_msgs) else {
            return false;
        }
        guard cv_start >= 0 && cv_start <= out_msgs.len else { return false; }
        transcript_update_for_hash(tr, slot.hash_id, out_msgs[cv_start..]);
    }

    var h_to_cv: u8[..48] = [];
    transcript_current_hash(tr, slot.hash_id, h_to_cv);
    var fin_vd: u8[48] = [0; 48];
    defer core::secure_zeroize_48(fin_vd);
    guard ks_compute_finished_verify_data(
        slot.hash_id, slot.hash_len, slot.tx_traffic_secret[..hlen], h_to_cv[..], fin_vd[..hlen],
    ) else { return false; }
    return append_pha_framed_msg(rfc::TLS_HS_FINISHED, fin_vd[..hlen], out_msgs);
}

fn cipher_slot_rx_plain_pending_locked(slot: const tls::CipherSlot&) -> bool {
    let aux_i = slot.aux_idx as i64;
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len else { return false; }
    let aux .= g_tls_cipher_aux_pool[aux_i];
    return aux.rx_plain_pos < aux.rx_plain_buf.len;
}

// Wipes all cryptographic keys, IVs, traffic secrets, ticket cache material, and buffered
// plaintext in `slot` and resets metadata fields to inactive defaults (Invariant 11).
fn wipe_and_reset_tls_cipher_slot(slot: tls::CipherSlot&) {
    core::secure_zeroize_32(slot.rx_key);
    core::secure_zeroize_32(slot.tx_key);
    core::zeroize_aes_gcm_key(slot.rx_aes_key);
    core::zeroize_aes_gcm_key(slot.tx_aes_key);
    core::secure_zeroize_slice(slot.rx_iv[..]);
    core::secure_zeroize_slice(slot.tx_iv[..]);
    core::secure_zeroize_48(slot.rx_traffic_secret);
    core::secure_zeroize_48(slot.tx_traffic_secret);
    core::secure_zeroize_48(slot.exporter_secret);
    core::secure_zeroize_48(slot.resumption_secret);
    release_cipher_slot_aux_locked(slot);
    slot = tls::CipherSlot { .. };
}

fn peek_ciphertext_record_len(rem: const u8[:]) -> i64, tls::SliceUnsealStatus {
    if rem.len < rfc::TLS_RECORD_HEADER_LEN {
        return 0, tls::SliceUnsealStatus.NeedMore;
    }
    let ct, _, rec_len_u16, _, ok_hdr = tls::parse_record_header(rem[..rfc::TLS_RECORD_HEADER_LEN]);
    let rec_len = rec_len_u16 as i64;
    guard ok_hdr && ct == rfc::TLS_CONTENT_APPLICATION_DATA &&
        rec_len <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN else {
        return 0, tls::SliceUnsealStatus.Error;
    }
    let total_rec = goose_core::add_sat_i64(rfc::TLS_RECORD_HEADER_LEN, rec_len);
    if rem.len < total_rec {
        return 0, tls::SliceUnsealStatus.NeedMore;
    }
    return total_rec, tls::SliceUnsealStatus.Ok;
}

fn select_tls_outbound_chunk_len(rem: i64, bytes_sent: u64) -> i64, u64 {
    let max_rec_len = if bytes_sent < tls::DYNAMIC_RESIZE_THRESHOLD_BYTES {
        tls::SINGLE_MSS_PLAINTEXT_LEN
    } else {
        rfc::TLS_MAX_RECORD_PLAINTEXT_LEN
    };
    let chunk_len = min(rem, max_rec_len);
    let cur_i64 = (bytes_sent & 0x7FFFFFFFFFFFFFFF) as i64;
    let next_i64 = goose_core::add_sat_i64(cur_i64, chunk_len);
    let next_bytes = (next_i64 & 0x7FFFFFFFFFFFFFFF) as u64;
    return chunk_len, next_bytes;
}

fn tls_drain_rx_buf_locked(idx: i64, dst: u8[:]) -> i32 {
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        tls::g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else { return 0; }
    let aux_i = tls::g_tls_cipher_slots[idx].value.aux_idx as i64;
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len else { return 0; }
    let aux .= g_tls_cipher_aux_pool[aux_i];
    let start = aux.rx_plain_pos;
    guard start >= 0 && start < aux.rx_plain_buf.len else { return 0; }
    let avail = aux.rx_plain_buf[start..];
    let to_copy = min(avail.len, dst.len);
    guard to_copy >= 0 && to_copy <= dst.len && to_copy <= avail.len else { return 0; }
    core::ct_copy_bytes(dst[..to_copy], avail[..to_copy]);
    aux.rx_plain_pos = start + to_copy;
    if aux.rx_plain_pos >= aux.rx_plain_buf.len {
        core::secure_zeroize_slice(aux.rx_plain_buf[..]);
        aux.rx_plain_buf.clear();
        aux.rx_plain_pos = 0;
    }
    return (to_copy & 0x7FFFFFFF) as i32;
}

fn tls_drain_rx_buf(idx: i64, dst: u8[:]) -> i32 {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    return tls_drain_rx_buf_locked(idx, dst);
}

fn tls_stage_rx_buf_locked(slot: tls::CipherSlot&, overflow: const u8[:]) -> bool {
    let aux_i = ensure_cipher_slot_aux_locked(slot);
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len else { return false; }
    let aux .= g_tls_cipher_aux_pool[aux_i];
    guard aux.rx_plain_pos >= aux.rx_plain_buf.len && aux.rx_plain_buf.try_set(overflow) else {
        return false;
    }
    aux.rx_plain_pos = 0;
    return true;
}

fn ocsp_responder_id_matches_anchor(
    resp:     const tls::ParsedOcspResponse&,
    raw_ocsp: const u8[:],
    anchor:   const tls::TrustAnchor&,
) -> bool {
    let rid = tls::span_slice(raw_ocsp, resp.responder_id);
    guard rid.len > 0 else { return false; }
    if resp.responder_id_tag == 0xA1 {
        guard anchor.subject_raw.len > 0 else { return false; }
        var c = core::cursor_from(rid);
        var name_seq = core::cursor_from(rid[..0]);
        if tls::get_asn1_element(c, rfc::ASN1_TAG_SEQUENCE, name_seq) && c.cursor_len() == 0 {
            return x509_dn_equal_canonical(name_seq.buf, anchor.subject_raw[..]);
        }
        return x509_dn_equal_canonical(rid, anchor.subject_raw[..]);
    }
    if resp.responder_id_tag == 0xA2 {
        guard rid.len == 20 && anchor.spki_pubkey.len > 0 else { return false; }
        let kh = core::sha1(anchor.spki_pubkey[..]); // nosec G401 - RFC 6960 ResponderID
        return core::ct_eq_bytes(rid, kh[..]);
    }
    return false;
}

fn verify_ocsp_with_anchor(
    ocsp_parsed: const tls::ParsedOcspResponse&,
    leaf_ocsp:   const u8[:],
    anchor:      const tls::TrustAnchor&,
    eff_clock:   i64,
) -> bool {
    guard x509_verify_ocsp_cert_id_material(
        ocsp_parsed, leaf_ocsp, anchor.subject_raw[..], anchor.spki_pubkey[..],
    ) else {
        return false;
    }
    var sig_alert = tls::Alert.BadCertificateStatusResponse;
    if ocsp_responder_id_matches_anchor(ocsp_parsed, leaf_ocsp, anchor) {
        sig_alert = x509_verify_ocsp_signature_with_pubkey(ocsp_parsed, leaf_ocsp, anchor.spki_pubkey[..]);
    }
    if sig_alert != tls::Alert.CloseNotify && ocsp_parsed.responder_cert_der.length > 0 {
        sig_alert = verify_delegated_ocsp_responder_with_material(
            ocsp_parsed, leaf_ocsp, anchor.subject_raw[..], anchor.spki_pubkey[..], eff_clock,
        );
    }
    return sig_alert == tls::Alert.CloseNotify;
}

fn verify_ocsp_against_trust_store(
    leaf_ocsp:   const u8[:],
    leaf_cert:   const tls::ParsedCert&,
    leaf_raw:    const u8[:],
    eff_clock:   i64,
    trust_store: const tls::TrustAnchorStore&,
) -> bool, bool {
    let leaf_issuer_dn = tls::span_slice(leaf_raw, leaf_cert.issuer_raw);
    let leaf_serial = tls::span_slice(leaf_raw, leaf_cert.serial_number);
    guard leaf_issuer_dn.len > 0 && leaf_serial.len > 0 else { return false, false; }
    var has_subject_match = false;
    for &a in trust_store.anchors {
        if a.is_valid && a.has_pub_material && x509_dn_equal_canonical(a.subject_raw[..], leaf_issuer_dn) {
            has_subject_match = true;
            break;
        }
    }
    guard has_subject_match else { return false, false; }

    var ocsp_parsed = tls::ParsedOcspResponse { .. };
    guard parse_ocsp_response_for_serial(leaf_ocsp, leaf_serial, ocsp_parsed) &&
        ocsp_parsed.status == tls::OcspResponseStatus.Successful &&
        ocsp_parsed.cert_status == tls::OcspCertStatus.Good &&
        ocsp_parsed.signature.length > 0 &&
        ocsp_parsed.sig_alg_oid.length > 0 &&
        x509_validate_ocsp_cert_id_alg(ocsp_parsed, leaf_ocsp) else {
        return true, false;
    }

    let leaf_sig_oid = tls::span_slice(leaf_raw, leaf_cert.sig_alg_oid);
    let leaf_tbs = tls::span_slice(leaf_raw, leaf_cert.tbs_cert);
    let leaf_sig_bytes = tls::span_slice(leaf_raw, leaf_cert.signature_value);

    for &a in trust_store.anchors {
        if !a.is_valid || !a.has_pub_material || !x509_dn_equal_canonical(a.subject_raw[..], leaf_issuer_dn) {
            continue;
        }
        if x509_validate_anchor_validity(a, eff_clock) != tls::Alert.CloseNotify {
            continue;
        }
        let leaf_sig_alert = x509_verify_signature_by_oid(
            leaf_sig_oid,
            leaf_tbs,
            leaf_sig_bytes,
            a.spki_pubkey[..],
            tls::Alert.BadCertificate,
            leaf_cert.pss_hash_id,
        );
        if leaf_sig_alert != tls::Alert.CloseNotify {
            continue;
        }
        if verify_ocsp_with_anchor(ocsp_parsed, leaf_ocsp, a, eff_clock) {
            return true, x509_validate_ocsp_temporal(ocsp_parsed, eff_clock) == tls::Alert.CloseNotify;
        }
    }
    return true, false;
}

inline fn cert_signed_by_ca(
    target_cert: const tls::ParsedCert&,
    target_raw:  const u8[:],
    cand_cert:   const tls::ParsedCert&,
    cand_raw:    const u8[:],
) -> bool {
    guard cand_cert.is_ca else { return false; }
    let target_iss = tls::span_slice(target_raw, target_cert.issuer_raw);
    let cand_subj = tls::span_slice(cand_raw, cand_cert.subject_raw);
    guard x509_dn_equal_canonical(cand_subj, target_iss) else { return false; }
    var iss_pk = tls::span_slice(cand_raw, cand_cert.spki_pubkey);
    if iss_pk.len >= 2 && iss_pk[0] == 0 { iss_pk = iss_pk[1..]; }
    let sig_oid = tls::span_slice(target_raw, target_cert.sig_alg_oid);
    let tbs = tls::span_slice(target_raw, target_cert.tbs_cert);
    let sig_b = tls::span_slice(target_raw, target_cert.signature_value);
    return x509_verify_signature_by_oid(
        sig_oid, tbs, sig_b, iss_pk, tls::Alert.BadCertificate, target_cert.pss_hash_id,
    ) == tls::Alert.CloseNotify;
}

fn verify_single_cert_ocsp_in_chain(
    raw_ocsp:     const u8[:],
    cert_idx:     i64,
    chain_parsed: const tls::ParsedCert[..8]&,
    chain_slices: const (const u8[:])[..8]&,
    eff_clock:    i64,
    trust_store:  const tls::TrustAnchorStore&,
) -> bool {
    let certs = chain_parsed[..];
    let slices = chain_slices[..];
    guard cert_idx >= 0 && cert_idx < certs.len && cert_idx < slices.len else { return false; }
    let target_cert .= certs[cert_idx];
    let target_raw = slices[cert_idx];
    let target_iss = tls::span_slice(target_raw, target_cert.issuer_raw);
    for j in certs.len {
        if j == cert_idx { continue; }
        guard j >= 0 && j < certs.len && j < slices.len else { break; }
        if cert_signed_by_ca(target_cert, target_raw, certs[j], slices[j]) &&
            tls::validate_ocsp_stapling(raw_ocsp, target_cert, target_raw, eff_clock, slices[j]) ==
            tls::Alert.CloseNotify {
            return true;
        }
    }
    let anchor_matched, anchor_ok = verify_ocsp_against_trust_store(
        raw_ocsp, target_cert, target_raw, eff_clock, trust_store,
    );
    if anchor_matched {
        return anchor_ok;
    }
    let target_subj = tls::span_slice(target_raw, target_cert.subject_raw);
    guard target_subj.len > 0 && x509_dn_equal_canonical(target_subj, target_iss) else { return false; }
    let self_alert = tls::validate_ocsp_stapling(raw_ocsp, target_cert, target_raw, eff_clock, target_raw);
    return self_alert == tls::Alert.CloseNotify;
}

fn verify_stapled_ocsp_for_chain_multi(
    entry_ocsps:           const (const u8[:])[..8]&,
    chain_parsed:          const tls::ParsedCert[..8]&,
    chain_slices:          const (const u8[:])[..8]&,
    eff_clock:             i64,
    trust_store:           const tls::TrustAnchorStore&,
    require_ocsp_stapling: bool = false,
) -> bool {
    let certs = chain_parsed[..];
    let slices = chain_slices[..];
    guard certs.len > 0 && slices.len == certs.len else { return false; }
    let ocsps = entry_ocsps[..];
    let leaf_ocsp = if ocsps.len > 0 { ocsps[0] } else { "" };
    if leaf_ocsp.len == 0 {
        guard !require_ocsp_stapling && !certs[0].has_must_staple else { return false; }
    }
    for i in ocsps.len {
        if i >= certs.len { break; }
        if ocsps[i].len == 0 { continue; }
        guard verify_single_cert_ocsp_in_chain(
            ocsps[i], i, chain_parsed, chain_slices, eff_clock, trust_store,
        ) else {
            return false;
        }
    }
    return true;
}

fn verify_stapled_ocsp_for_chain(
    leaf_ocsp:             const u8[:],
    chain_parsed:          const tls::ParsedCert[..8]&,
    chain_slices:          const (const u8[:])[..8]&,
    eff_clock:             i64,
    trust_store:           const tls::TrustAnchorStore&,
    require_ocsp_stapling: bool = false,
) -> bool {
    var entry_ocsps: (const u8[:])[..8] = [];
    if leaf_ocsp.len > 0 {
        let _ = entry_ocsps.try_push(leaf_ocsp);
    }
    return verify_stapled_ocsp_for_chain_multi(
        entry_ocsps, chain_parsed, chain_slices, eff_clock, trust_store, require_ocsp_stapling,
    );
}

// RFC 5280 Section 6.3.3: CRL Processing - Streams CRL verification with exact canonical DER serials
// (avoiding 64 KB Span16, 1,024-entry, and 63-bit serial hash truncation limits).
fn verify_crl_for_cert_streaming(
    crl_der:      const u8[:],
    crl_issuer:   const u8[:],
    cert_idx:     i64,
    chain_parsed: const tls::ParsedCert[..8]&,
    chain_slices: const (const u8[:])[..8]&,
    now_sec:      i64,
    trust_store:  const tls::TrustAnchorStore&,
) -> bool {
    let certs = chain_parsed[..];
    let slices = chain_slices[..];
    guard cert_idx >= 0 && cert_idx < certs.len && cert_idx < slices.len else { return false; }
    let self_cert .= certs[cert_idx];
    let self_slice = slices[cert_idx];
    let target_serial = tls::span_slice(self_slice, self_cert.serial_number);
    let target_is_ca: i32 = if self_cert.is_ca { 1 } else { 0 };
    for j in certs.len {
        if j == cert_idx { continue; }
        guard j >= 0 && j < certs.len && j < slices.len else { break; }
        let cand_cert .= certs[j];
        let cand_slice = slices[j];
        let cand_subj = tls::span_slice(cand_slice, cand_cert.subject_raw);
        if x509_dn_equal_canonical(cand_subj, crl_issuer) &&
            cert_signed_by_ca(self_cert, self_slice, cand_cert, cand_slice) {
            var iss_pk = tls::span_slice(cand_slice, cand_cert.spki_pubkey);
            if iss_pk.len >= 2 && iss_pk[0] == 0 { iss_pk = iss_pk[1..]; }
            if check_crl_der_revocation_with_material(
                crl_der, target_serial, cand_subj,
                iss_pk, cand_cert.has_key_usage, cand_cert.key_usage, now_sec, target_is_ca,
            ) == tls::Alert.CloseNotify {
                return true;
            }
        }
    }
    for &a in trust_store.anchors {
        if a.is_valid && a.has_pub_material && x509_dn_equal_canonical(a.subject_raw[..], crl_issuer) {
            if check_crl_der_revocation_with_material(
                crl_der, target_serial, a.subject_raw[..],
                a.spki_pubkey[..], a.has_key_usage, a.key_usage, now_sec, target_is_ca,
            ) == tls::Alert.CloseNotify {
                return true;
            }
        }
    }
    let self_subj = tls::span_slice(self_slice, self_cert.subject_raw);
    guard self_subj.len > 0 && x509_dn_equal_canonical(self_subj, crl_issuer) else { return false; }
    var self_pk = tls::span_slice(self_slice, self_cert.spki_pubkey);
    if self_pk.len >= 2 && self_pk[0] == 0 { self_pk = self_pk[1..]; }
    return check_crl_der_revocation_with_material(
        crl_der, target_serial, self_subj,
        self_pk, self_cert.has_key_usage, self_cert.key_usage, now_sec, target_is_ca,
    ) == tls::Alert.CloseNotify;
}

// RFC 5280 Section 6.3.3: CRL Processing - Verifies CRL freshness, issuer signature, and revocation status across matching chain certificates.
fn verify_crl_for_chain_with_store(
    crl_der:      const u8[:],
    chain_parsed: const tls::ParsedCert[..8]&,
    chain_slices: const (const u8[:])[..8]&,
    now_unix:     i64,
    trust_store:  const tls::TrustAnchorStore&,
) -> bool {
    guard crl_der.len > 0 else { return true; }
    let certs = chain_parsed[..];
    let slices = chain_slices[..];
    guard certs.len > 0 && slices.len == certs.len else { return false; }
    let crl_issuer, ok_iss = crl_peek_issuer_dn(crl_der);
    guard ok_iss else { return false; }
    let now_sec = if now_unix > 0 { now_unix } else { core::unix(core::now()) };
    var matched_any = false;
    for i in certs.len {
        let cert_issuer = tls::span_slice(slices[i], certs[i].issuer_raw);
        if x509_dn_equal_canonical(cert_issuer, crl_issuer) {
            matched_any = true;
            guard verify_crl_for_cert_streaming(
                crl_der, crl_issuer, i, chain_parsed, chain_slices, now_sec, trust_store,
            ) else { return false; }
        }
    }
    return matched_any;
}

fn transcript_update(t: tls::Transcript&, data: const u8[:]) {
    core::sha256_update(t.sha256_ctx, data);
    core::sha384_update(t.sha384_ctx, data);
}

// Updates only the negotiated cipher suite's transcript hash (avoids redundant SHA-384 work on SHA-256 suites).
fn transcript_update_for_hash(t: tls::Transcript&, hash_id: u8, data: const u8[:]) {
    if hash_id == HASH_SHA384 {
        core::sha384_update(t.sha384_ctx, data);
    } else {
        core::sha256_update(t.sha256_ctx, data);
    }
}

fn transcript_update_msg(t: tls::Transcript&, msg_type: u8, body: const u8[:]) {
    let hdr: u8[4] = [
        msg_type,
        ((body.len >> 16) & 0xFF) as u8,
        ((body.len >> 8) & 0xFF) as u8,
        (body.len & 0xFF) as u8,
    ];
    transcript_update(t, hdr[..]);
    transcript_update(t, body);
}

fn transcript_update_msg_for_hash(t: tls::Transcript&, hash_id: u8, msg_type: u8, body: const u8[:]) {
    let hdr: u8[4] = [
        msg_type,
        ((body.len >> 16) & 0xFF) as u8,
        ((body.len >> 8) & 0xFF) as u8,
        (body.len & 0xFF) as u8,
    ];
    transcript_update_for_hash(t, hash_id, hdr[..]);
    transcript_update_for_hash(t, hash_id, body);
}

fn transcript_current_hash(t: const tls::Transcript&, hash_id: u8, out_hash: u8[..48]&) {
    out_hash.clear();
    if hash_id == HASH_SHA384 {
        var ctx = t.sha384_ctx;
        let h = core::sha384_final(ctx);
        out_hash.append(h[..]);
    } else {
        var ctx = t.sha256_ctx;
        let h = core::sha256_final(ctx);
        out_hash.append(h[..]);
    }
}

// Replaces transcript state with synthetic message_hash after HelloRetryRequest (RFC 8446 §4.4.1).
fn transcript_replace_with_message_hash(t: tls::Transcript&, hash_id: u8, hash_len: u8) -> bool {
    var ch1_hash: u8[..48] = [];
    transcript_current_hash(t, hash_id, ch1_hash);
    var synth: u8[64] = [0; 64];
    let synth_len, ok_s = compress_hrr_transcript(hash_len, ch1_hash[..], synth[..]);
    guard ok_s && synth_len >= 0 && synth_len <= synth.len else { return false; }
    t.sha256_ctx = core::Sha256Ctx { .. };
    t.sha384_ctx = core::Sha384Ctx { .. };
    transcript_update(t, synth[..synth_len]);
    return true;
}

// Fills `out` with 32 cryptographically secure random bytes by mixing OS kernel CSPRNG
// (`BCryptGenRandom` / `RtlGenRandom` / `getrandom`), monotonic timer, wall clock,
// entropy pool, and sequence counter via Fast-Key-Erasure SHA-256 ratcheting (Invariant 16).
// Returns deterministic `core::sim_rng_fill` bytes directly when DST simulation entropy is active.
// Fails closed on OS CSPRNG error by wiping `out` and `g_tls_entropy_pool` and returning `false`.
fn random_bytes_32_checked(out: u8[32]&) -> bool {
    if core::sim_rng_is_active() {
        guard core::sim_rng_fill(out[..]) else {
            core::secure_zeroize_32(out);
            return false;
        }
        return true;
    }
    native_tls_state_lock(TLS_LOCK_ENTROPY_POOL);
    defer native_tls_state_unlock(TLS_LOCK_ENTROPY_POOL);

    var os_seed: u8[32] = [0; 32];
    defer core::secure_zeroize_32(os_seed);
    guard native_tls_csprng_bytes(os_seed[..]) == 0 else {
        core::secure_zeroize_32(tls::g_tls_entropy_pool);
        tls::g_tls_entropy_counter = 0;
        core::secure_zeroize_32(out);
        return false;
    }
    for i in 32 {
        tls::g_tls_entropy_pool[i] ^= os_seed[i];
    }

    tls::g_tls_entropy_counter = goose_core::add_sat_u64(tls::g_tls_entropy_counter, 1);
    let mono_ns = core::monotonic_now().nanos;
    let wall_now = core::now();
    let wall_sec = (max(0, wall_now.wall_sec) & 0x7FFFFFFFFFFFFFFF) as u64;
    let wall_nsec = (max(0, wall_now.nsec) & 0x7FFFFFFF) as u32;

    var mix: u8[64] = [0; 64];
    defer core::secure_zeroize_64(mix);
    core::ct_copy_bytes(mix[0..32], tls::g_tls_entropy_pool[..]);
    goose_core::write_le_u64_at(mix[..], 32, tls::g_tls_entropy_counter);
    goose_core::write_le_u64_at(mix[..], 40, mono_ns);
    goose_core::write_le_u64_at(mix[..], 48, wall_sec);
    goose_core::write_le_u32_at(mix[..], 56, wall_nsec);
    mix[60] = 0x01;
    let out_bytes = core::sha256(mix[..]);

    core::ct_copy_bytes(mix[0..32], tls::g_tls_entropy_pool[..]);
    mix[60] = 0x02;
    for i in 32 {
        mix[32 + i] ^= out_bytes[i];
    }
    tls::g_tls_entropy_pool = core::sha256(mix[..]);
    out = out_bytes;
    return true;
}

// Fills two 32-byte outputs in one entropy-pool lock, OS CSPRNG call, and clock read.
fn random_bytes_64_checked(out_a: u8[32]&, out_b: u8[32]&) -> bool {
    var committed = false;
    defer if !committed {
        core::secure_zeroize_32(out_a);
        core::secure_zeroize_32(out_b);
    };
    if core::sim_rng_is_active() {
        guard core::sim_rng_fill(out_a[..]) && core::sim_rng_fill(out_b[..]) else {
            return false;
        }
        committed = true;
        return true;
    }
    native_tls_state_lock(TLS_LOCK_ENTROPY_POOL);
    defer native_tls_state_unlock(TLS_LOCK_ENTROPY_POOL);

    var os_seed: u8[32] = [0; 32];
    defer core::secure_zeroize_32(os_seed);
    guard native_tls_csprng_bytes(os_seed[..]) == 0 else {
        core::secure_zeroize_32(tls::g_tls_entropy_pool);
        tls::g_tls_entropy_counter = 0;
        return false;
    }
    for i in 32 {
        tls::g_tls_entropy_pool[i] ^= os_seed[i];
    }

    tls::g_tls_entropy_counter = goose_core::add_sat_u64(tls::g_tls_entropy_counter, 1);
    let mono_ns = core::monotonic_now().nanos;
    let wall_now = core::now();
    let wall_sec = (max(0, wall_now.wall_sec) & 0x7FFFFFFFFFFFFFFF) as u64;
    let wall_nsec = (max(0, wall_now.nsec) & 0x7FFFFFFF) as u32;

    var mix: u8[64] = [0; 64];
    defer core::secure_zeroize_64(mix);
    core::ct_copy_bytes(mix[0..32], tls::g_tls_entropy_pool[..]);
    goose_core::write_le_u64_at(mix[..], 32, tls::g_tls_entropy_counter);
    goose_core::write_le_u64_at(mix[..], 40, mono_ns);
    goose_core::write_le_u64_at(mix[..], 48, wall_sec);
    goose_core::write_le_u32_at(mix[..], 56, wall_nsec);
    mix[60] = 0x01;
    let a = core::sha256(mix[..]);
    mix[60] = 0x02;
    let b = core::sha256(mix[..]);

    core::ct_copy_bytes(mix[0..32], tls::g_tls_entropy_pool[..]);
    mix[60] = 0x03;
    for i in 32 {
        mix[32 + i] ^= a[i] ^ b[i];
    }
    tls::g_tls_entropy_pool = core::sha256(mix[..]);
    out_a = a;
    out_b = b;
    committed = true;
    return true;
}

fn resolve_leaf_issuer_key_hash(
    chain_parsed: const tls::ParsedCert[..8]&,
    chain_slices: const (const u8[:])[..8]&,
    trust_store:  const tls::TrustAnchorStore&,
    out_hash:     u8[32]&,
) -> bool {
    guard chain_parsed.len > 0 && chain_slices.len == chain_parsed.len else { return false; }
    let leaf .= chain_parsed[0];
    let leaf_raw = chain_slices[0];
    for j in 1..chain_parsed.len {
        guard j < chain_parsed.len && j < chain_slices.len else { break; }
        let cand_p .= chain_parsed[j];
        let cand_s = chain_slices[j];
        if cert_signed_by_ca(leaf, leaf_raw, cand_p, cand_s) {
            let iss_spki = tls::span_slice(cand_s, cand_p.spki_raw);
            guard iss_spki.len > 0 else { return false; }
            out_hash = core::sha256(iss_spki);
            return true;
        }
    }
    let leaf_issuer_dn = tls::span_slice(leaf_raw, leaf.issuer_raw);
    let leaf_sig_oid = tls::span_slice(leaf_raw, leaf.sig_alg_oid);
    let leaf_tbs = tls::span_slice(leaf_raw, leaf.tbs_cert);
    let leaf_sig_bytes = tls::span_slice(leaf_raw, leaf.signature_value);
    for &a in trust_store.anchors {
        if !a.is_valid || !a.has_pub_material || !x509_dn_equal_canonical(a.subject_raw[..], leaf_issuer_dn) {
            continue;
        }
        let sig_alert = x509_verify_signature_by_oid(
            leaf_sig_oid, leaf_tbs, leaf_sig_bytes, a.spki_pubkey[..],
            tls::Alert.BadCertificate, leaf.pss_hash_id,
        );
        if sig_alert == tls::Alert.CloseNotify {
            out_hash = a.spki_sha256;
            return true;
        }
    }
    let leaf_spki = tls::span_slice(leaf_raw, leaf.spki_raw);
    let leaf_subj = tls::span_slice(leaf_raw, leaf.subject_raw);
    guard leaf_spki.len > 0 && leaf_subj.len > 0 && x509_dn_equal_canonical(leaf_subj, leaf_issuer_dn) else {
        return false;
    }
    out_hash = core::sha256(leaf_spki);
    return true;
}

// Extracts the OCSP-embedded SCT list extension bytes for `leaf_cert` from `leaf_ocsp`.
//
// Example:
//   leaf_ocsp = [0x30, ...], leaf_cert = ParsedCert { serial_number: ... }
//   returns: encoded SignedCertificateTimestampList slice, or "" if absent
fn extract_leaf_ocsp_scts(
    leaf_ocsp: const u8[:],
    leaf_cert: const tls::ParsedCert&,
    leaf_raw:  const u8[:],
) -> const u8[:] {
    guard leaf_ocsp.len > 0 else { return ""; }
    let leaf_serial = tls::span_slice(leaf_raw, leaf_cert.serial_number);
    var ocsp_parsed = tls::ParsedOcspResponse { .. };
    guard leaf_serial.len > 0 && parse_ocsp_response_for_serial(leaf_ocsp, leaf_serial, ocsp_parsed) else {
        return "";
    }
    guard ocsp_parsed.has_ocsp_sct_list && ocsp_parsed.ocsp_sct_list_raw.length > 0 else { return ""; }
    return tls::span_slice(leaf_ocsp, ocsp_parsed.ocsp_sct_list_raw);
}

fn verify_chain_with_store(
    chain_parsed: const tls::ParsedCert[..8]&,
    chain_slices: const (const u8[:])[..8]&,
    entry_ocsps:  const (const u8[:])[..8]&,
    leaf_sct:     const u8[:],
    config:       const tls::ClientHandshakeConfig&,
    eff_clock:    i64,
    store:        const tls::TrustAnchorStore&,
) -> bool {
    let alert = tls::verify_certificate_chain(
        chain_parsed,
        chain_slices,
        store,
        eff_clock,
        tls::CertValidationRole.Server,
        config.expired_leaf_grace_sec,
    );
    guard alert == tls::Alert.CloseNotify else { return false; }
    guard verify_stapled_ocsp_for_chain_multi(
        entry_ocsps, chain_parsed, chain_slices, eff_clock, store, config.require_ocsp_stapling,
    ) else {
        return false;
    }
    let crl_i, has_crl = pki_crl_retain_index(config.crl);
    defer if has_crl { pki_crl_release(config.crl); };
    var crl_bytes: const u8[:] = "";
    if has_crl {
        if crl_i >= 0 && crl_i < g_tls_crls.len {
            let cslot .= g_tls_crls[crl_i].value;
            crl_bytes = cslot.der[..];
        }
    }
    guard verify_crl_for_chain_with_store(
        crl_bytes, chain_parsed, chain_slices, eff_clock, store,
    ) else {
        return false;
    }
    if config.ct_policy != tls::CtPolicy.Disabled {
        let certs = chain_parsed[..];
        let slices = chain_slices[..];
        guard certs.len > 0 && slices.len == certs.len else { return false; }
        let leaf_cert .= certs[0];
        let leaf_raw = slices[0];
        var iss_key_hash: u8[32] = [0; 32];
        let has_iss = resolve_leaf_issuer_key_hash(chain_parsed, chain_slices, store, iss_key_hash);
        let iss_slice = if has_iss { iss_key_hash[..] } else { "" };
        let leaf_ocsp = if entry_ocsps.len > 0 { entry_ocsps[0] } else { "" };
        let ocsp_sct = extract_leaf_ocsp_scts(leaf_ocsp, leaf_cert, leaf_raw);
        let ct_res = tls::verify_cert_ct_policy(
            leaf_cert, leaf_raw, leaf_sct, iss_slice, config, eff_clock, ocsp_sct,
        );
        guard ct_res.meets_policy else { return false; }
    }
    return true;
}

fn verify_chain_ocsp_and_crl(
    chain_parsed: const tls::ParsedCert[..8]&,
    chain_slices: const (const u8[:])[..8]&,
    entry_ocsps:  const (const u8[:])[..8]&,
    leaf_sct:     const u8[:],
    config:       const tls::ClientHandshakeConfig&,
    eff_clock:    i64,
) -> bool {
    let ts_i, has_ts = pki_trust_store_retain_index(config.trust_store);
    defer if has_ts { pki_trust_store_release(config.trust_store); };
    if has_ts && ts_i >= 0 && ts_i < g_tls_trust_stores.len &&
        g_tls_trust_stores[ts_i].value.store.anchors.len > 0 {
        return verify_chain_with_store(
            chain_parsed, chain_slices, entry_ocsps, leaf_sct, config, eff_clock,
            g_tls_trust_stores[ts_i].value.store,
        );
    }
    if !config.use_system_roots {
        var empty_store = tls::TrustAnchorStore { .. };
        return verify_chain_with_store(
            chain_parsed, chain_slices, entry_ocsps, leaf_sct, config, eff_clock, empty_store,
        );
    }

    let certs = chain_parsed[..];
    let slices = chain_slices[..];
    guard certs.len > 0 && slices.len == certs.len else { return false; }

    var sys_store = tls::TrustAnchorStore { .. };
    for i in certs.len {
        let cert_issuer = tls::span_slice(slices[i], certs[i].issuer_raw);
        let _ = tls::load_system_roots_for_issuer(sys_store, cert_issuer);
        let cert_subj = tls::span_slice(slices[i], certs[i].subject_raw);
        if !x509_dn_equal_canonical(cert_subj, cert_issuer) {
            let _ = tls::load_system_roots_for_issuer(sys_store, cert_subj);
        }
    }
    return verify_chain_with_store(
        chain_parsed, chain_slices, entry_ocsps, leaf_sct, config, eff_clock, sys_store,
    );
}

inline fn verify_cv_sig_with_min_rsa(
    sig_scheme: u16,
    sig_bytes:  const u8[:],
    leaf_pub:   const u8[:],
    cv_msg:     const u8[:],
) -> bool {
    if sig_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256 ||
        sig_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA384 ||
        sig_scheme == SIG_SCHEME_RSA_PSS_RSAE_SHA512 {
        guard is_valid_rsa_pubkey_min_bits(leaf_pub) else { return false; }
    }
    return verify_certificate_verify_sig(sig_scheme, sig_bytes, leaf_pub, cv_msg);
}
