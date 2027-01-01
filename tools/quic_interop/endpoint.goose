// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Official quic-interop-runner & h3spec verification endpoint for goose-wing.
// Exercises RFC 9000 QUIC transport, real TLS 1.3 QUIC handshakes (RFC 9001),
// AES-128-GCM / ChaCha20-Poly1305 packet protection, Retry Integrity Tags,
// RFC 9001 Section 6 Key Updates, and RFC 9114 HTTP/3 over loopback UDP.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

// RFC 9001 Section 5.8: Retry Packet Integrity - AEAD_AES_128_GCM key and nonce for QUIC v1.
const RETRY_KEY_V1: const u8[16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
    0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE_V1: const u8[12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

const INTEROP_CHUNK_BYTES: i64         = 960;
const CRYPTO_CHUNK_BYTES:  i64         = 1000;
const TLS_EXT_QUIC_TP:     u16         = 0x0039; // RFC 9001 Section 8.2: QUIC Transport Parameters
const INTEROP_RETRY_TOKEN: const u8[:] = "WING-RETRY-TOKEN-V1";
const INTEROP_CERT_SEED: const u8[32] = [
    0x42, 0x19, 0x8F, 0x2C, 0x71, 0xE3, 0x55, 0xA8,
    0x11, 0x90, 0x3D, 0x74, 0xC6, 0x2B, 0x88, 0x4E,
    0x5A, 0x1F, 0x62, 0xD4, 0x93, 0x07, 0xB5, 0x61,
    0xCA, 0x28, 0x4F, 0x99, 0x30, 0xE1, 0x77, 0x15,
];

struct InteropTlsAudit {
    cipher:        u16    = rfc::TLS_CIPHER_AES_128_GCM_SHA256,
    client_random: u8[32] = [0; 32],
    c_secret:      u8[48] = [0; 48],
    s_secret:      u8[48] = [0; 48],
    secret_len:    u8     = 32,
    has_c_app:     bool   = false,
    has_s_app:     bool   = false,
    has_app_keys:  bool   = false,
}

struct InteropPnState {
    tx_init_pn: u64 = 0,
    tx_hs_pn:   u64 = 0,
    tx_app_pn:  u64 = 0,
}

fn zeroize_interop_audit(audit: InteropTlsAudit&) {
    core::secure_zeroize_32(audit.client_random);
    core::secure_zeroize_48(audit.c_secret);
    core::secure_zeroize_48(audit.s_secret);
}

fn append_hex_bytes<B>(src: const u8[:], out: B&) -> bool {
    var tmp: u8[..4] = [];
    for b in src {
        tmp.clear();
        goose_core::format_u64_hex_fixed(b, 2, tmp, false);
        guard out.try_append(tmp[..]) else { return false; }
    }
    return true;
}

fn write_sslkeylogfile(path: const u8[:], audit: const InteropTlsAudit&) {
    guard path.len > 0 && audit.has_app_keys && audit.secret_len >= 32 && audit.secret_len <= 48 else { return; }
    let slen = audit.secret_len as i64;
    var out: u8[..512] = [];
    let ok = out.try_append("CLIENT_TRAFFIC_SECRET_0 ")
        && append_hex_bytes(audit.client_random[..], out)
        && out.try_push(' ')
        && append_hex_bytes(audit.c_secret[..slen], out)
        && out.try_push('\n')
        && out.try_append("SERVER_TRAFFIC_SECRET_0 ")
        && append_hex_bytes(audit.client_random[..], out)
        && out.try_push(' ')
        && append_hex_bytes(audit.s_secret[..slen], out)
        && out.try_push('\n');
    if ok {
        let _ = write_file_atomic(path, out[..]);
    }
}

// ---- Self-Signed ECDSA P-256 PEM Credentials ------------------------------

fn der_put_len<B>(out: B&, n: i64) {
    if n < 128 {
        let _ = out.try_push(n as u8);
    } else if n < 256 {
        let _ = out.try_push(0x81);
        let _ = out.try_push(n as u8);
    } else {
        let _ = out.try_push(0x82);
        let _ = out.try_push(((n >> 8) & 0xFF) as u8);
        let _ = out.try_push((n & 0xFF) as u8);
    }
}

fn der_tlv<B>(out: B&, tag: u8, val: const u8[:]) {
    let _ = out.try_push(tag);
    der_put_len(out, val.len);
    let _ = out.try_append(val);
}

fn der_wrap<B>(tag: u8, inner: const u8[:], out: B&) {
    out.clear();
    der_tlv(out, tag, inner);
}

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(goose_core::add_sat_i64(pos, 64), b64.len);
        out.append(b64[pos..end]);
        out.push('\n');
        pos = end;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

fn encode_cn_dn<B>(cn: const u8[:], out: B&) {
    var atv_body: u8[..128] = [];
    der_tlv(atv_body, rfc::ASN1_TAG_OID, rfc::OID_COMMON_NAME[..]);
    der_tlv(atv_body, rfc::ASN1_TAG_UTF8_STRING, cn);
    var atv: u8[..140] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, atv_body[..], atv);
    var rdn: u8[..148] = [];
    der_wrap(rfc::ASN1_TAG_SET, atv[..], rdn);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, rdn[..], out);
}

fn encode_cert_extensions<B>(out_exts: B&) {
    // BasicConstraints: CA=TRUE, critical (RFC 5280 Section 4.2.1.9)
    let bc_val: u8[3] = [0x30, 0x03, 0x01];
    var bc_inner: u8[..8] = [];
    let _ = bc_inner.try_append(bc_val[..]);
    let _ = bc_inner.try_push(0x01);
    let _ = bc_inner.try_push(0xFF);
    var bc_ext: u8[..32] = [];
    der_tlv(bc_ext, rfc::ASN1_TAG_OID, rfc::OID_BASIC_CONSTRAINTS[..]);
    let crit: u8[1] = [0xFF];
    der_tlv(bc_ext, rfc::ASN1_TAG_BOOLEAN, crit[..]);
    der_tlv(bc_ext, rfc::ASN1_TAG_OCTET_STRING, bc_inner[..]);
    der_tlv(out_exts, rfc::ASN1_TAG_SEQUENCE, bc_ext[..]);

    // SubjectAltName: DNS localhost + IP 127.0.0.1 (RFC 5280 Section 4.2.1.6)
    var san_inner: u8[..64] = [];
    der_tlv(san_inner, 0x82, "localhost");
    let ip4: u8[4] = [127, 0, 0, 1];
    der_tlv(san_inner, 0x87, ip4[..]);
    var san_seq: u8[..80] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, san_inner[..], san_seq);
    var san_ext: u8[..112] = [];
    der_tlv(san_ext, rfc::ASN1_TAG_OID, rfc::OID_SUBJECT_ALT_NAME[..]);
    der_tlv(san_ext, rfc::ASN1_TAG_OCTET_STRING, san_seq[..]);
    der_tlv(out_exts, rfc::ASN1_TAG_SEQUENCE, san_ext[..]);
}

fn build_p256_cert_der<B>(priv_key: const u8[32]&, out_der: B&) {
    let subj_pub = core::ecdsa_p256_public_key(priv_key);
    var tbs_body: u8[..2048] = [];
    let ver_v3: u8[3] = [0x02, 0x01, 0x02];
    der_tlv(tbs_body, 0xA0, ver_v3[..]);
    let ser: u8[2] = [0x01, 0x2A];
    der_tlv(tbs_body, rfc::ASN1_TAG_INTEGER, ser[..]);

    var ecdsa_alg: u8[..16] = [];
    der_tlv(ecdsa_alg, rfc::ASN1_TAG_OID, rfc::OID_SIG_ECDSA_SHA256[..]);
    der_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, ecdsa_alg[..]);

    var dn: u8[..160] = [];
    encode_cn_dn("localhost", dn);
    let _ = tbs_body.try_append(dn[..]);

    var val_body: u8[..64] = [];
    der_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "240101000000Z");
    der_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "351231235959Z");
    der_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, val_body[..]);
    let _ = tbs_body.try_append(dn[..]);

    var spki_alg: u8[..32] = [];
    der_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    der_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    var spki_body: u8[..120] = [];
    der_tlv(spki_body, rfc::ASN1_TAG_SEQUENCE, spki_alg[..]);
    var pk_bits: u8[..66] = [];
    let _ = pk_bits.try_push(0x00);
    let _ = pk_bits.try_append(subj_pub[..]);
    der_tlv(spki_body, rfc::ASN1_TAG_BIT_STRING, pk_bits[..]);
    der_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, spki_body[..]);

    var exts_body: u8[..256] = [];
    encode_cert_extensions(exts_body);
    var exts_seq: u8[..280] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, exts_body[..], exts_seq);
    der_tlv(tbs_body, 0xA3, exts_seq[..]);

    var tbs_der: u8[..2200] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, tbs_body[..], tbs_der);
    let raw_sig = core::ecdsa_p256_sign(priv_key, tbs_der[..]);
    var der_sig: u8[..72] = [];
    let _ = core::ecdsa_p256_encode_der_sig(raw_sig, der_sig);

    var cert_body: u8[..2400] = [];
    let _ = cert_body.try_append(tbs_der[..]);
    der_tlv(cert_body, rfc::ASN1_TAG_SEQUENCE, ecdsa_alg[..]);
    var sig_bits: u8[..80] = [];
    let _ = sig_bits.try_push(0x00);
    let _ = sig_bits.try_append(der_sig[..]);
    der_tlv(cert_body, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, cert_body[..], out_der);
}

fn build_p256_pkcs8_pem(priv_key: const u8[32]&, out_pem: u8[>..]&) {
    out_pem.clear();
    let pub65 = core::ecdsa_p256_public_key(priv_key);
    var b_ec = core::builder_init();
    b_ec.put_bytes("\x02\x01\x01\x04\x20");
    b_ec.put_bytes(priv_key[..]);
    b_ec.put_bytes("\xA1\x44\x03\x42\x00");
    b_ec.put_bytes(pub65[..]);
    var ec_seq: u8[..256] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, b_ec.buf[..], ec_seq);

    var pki: u8[..512] = [];
    let zero_v: u8[1] = [0x00];
    der_tlv(pki, rfc::ASN1_TAG_INTEGER, zero_v[..]);
    var alg_body: u8[..32] = [];
    der_tlv(alg_body, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    der_tlv(alg_body, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    der_tlv(pki, rfc::ASN1_TAG_SEQUENCE, alg_body[..]);
    der_tlv(pki, rfc::ASN1_TAG_OCTET_STRING, ec_seq[..]);

    var pkcs8_der: u8[..512] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, pki[..], pkcs8_der);
    append_pem_block("PRIVATE KEY", pkcs8_der[..], out_pem);
}

fn init_interop_credentials(cert_pem: u8[>..]&, key_pem: u8[>..]&) {
    cert_pem.clear();
    key_pem.clear();
    var priv: u8[32] = INTEROP_CERT_SEED;
    defer core::secure_zeroize_32(priv);
    var cert_der: u8[..2400] = [];
    build_p256_cert_der(priv, cert_der);
    append_pem_block("CERTIFICATE", cert_der[..], cert_pem);
    build_p256_pkcs8_pem(priv, key_pem);
}

// ---- RFC 9001 Retry & QUIC Packet Helpers ---------------------------------

// Computes the 16-byte RFC 9001 Section 5.8 Retry Integrity Tag for a QUIC v1 Retry packet.
fn compute_retry_integrity_tag(odcid: const u8[:], retry_body: const u8[:]) -> u8[16], bool {
    var pseudo: u8[..1024] = [];
    guard odcid.len <= 20 && pseudo.try_push(odcid.len as u8)
        && pseudo.try_append(odcid)
        && pseudo.try_append(retry_body) else {
        return [0; 16], false;
    }
    var empty: u8[0] = [];
    return core::aes128_gcm_seal_inplace(RETRY_KEY_V1, RETRY_NONCE_V1, empty[..], pseudo[..]);
}

// Encodes an RFC 9000 Section 17.2.5 Retry packet with RFC 9001 Section 5.8 Retry Integrity Tag.
fn build_retry_packet(
    odcid:      const u8[:],
    client_cid: const u8[:],
    retry_scid: const u8[:],
    token:      const u8[:],
    out:        u8[..1024]&,
) -> bool {
    out.clear();
    var hdr = quic::QuicHeader {
        header_type: quic::QuicHeaderType.Retry,
        version:     rfc::QUIC_VERSION_1,
        ..
    };
    guard hdr.dcid.try_set(client_cid) && hdr.scid.try_set(retry_scid) else { return false; }
    guard quic::encode_header(hdr, 0, out) && out.try_append(token) else {
        out.clear();
        return false;
    }
    let tag, ok_tag = compute_retry_integrity_tag(odcid, out[..]);
    guard ok_tag && out.try_append(tag[..]) else {
        out.clear();
        return false;
    }
    return true;
}

// Verifies an inbound RFC 9000 Section 17.2.5 Retry packet and extracts its token and new SCID.
//
// Example:
//   pkt = encoded Retry packet, odcid = original client DCID
//   returns: true, out_scid = server retry SCID, out_token = retry token
fn parse_and_verify_retry_packet(
    pkt:       const u8[:],
    odcid:     const u8[:],
    out_scid:  u8[..20]&,
    out_token: u8[..512]&,
) -> bool {
    out_scid.clear();
    out_token.clear();
    let hdr, ok_hdr = quic::parse_header(pkt);
    guard ok_hdr && hdr.header_type == quic::QuicHeaderType.Retry else { return false; }
    let hdr_len = hdr.header_len as i64;
    guard pkt.len >= goose_core::add_sat_i64(hdr_len, 17) else { return false; }
    let body_end = goose_core::sub_sat_i64(pkt.len, 16);
    let calc_tag, ok_tag = compute_retry_integrity_tag(odcid, pkt[..body_end]);
    guard ok_tag else { return false; }
    var wire_tag: u8[16] = [0; 16];
    for i in 16 { wire_tag[i] = pkt[goose_core::add_sat_i64(body_end, i)]; }
    guard core::ct_eq_tag16(calc_tag, wire_tag) else { return false; }
    return out_scid.try_set(hdr.scid[..]) && out_token.try_set(pkt[hdr_len..body_end]);
}

fn build_interop_alpn(testcase: const u8[:], out: u8[..32]&) -> bool {
    out.clear();
    let proto = if testcase == "http3" { "h3" } else { "hq-interop" };
    guard out.try_push(proto.len as u8) else { return false; }
    return out.try_append(proto);
}

fn build_interop_tp(
    is_server: bool,
    scid:      const u8[:],
    odcid:     const u8[:],
    retry_cid: const u8[:],
    out:       u8[..512]&,
) -> bool {
    out.clear();
    var tp = quic::QuicTransportParams {
        max_udp_payload_size:                1500,
        initial_max_data:                    1048576,
        initial_max_stream_data_bidi_local:  524288,
        initial_max_stream_data_bidi_remote: 524288,
        initial_max_stream_data_uni:         262144,
        initial_max_streams_bidi:            16,
        initial_max_streams_uni:             16,
        disable_active_migration:            false,
        ..
    };
    guard tp.initial_source_connection_id.try_set(scid) else { return false; }
    if is_server {
        guard tp.original_destination_connection_id.try_set(odcid) else { return false; }
        if retry_cid.len > 0 {
            guard tp.retry_source_connection_id.try_set(retry_cid) else { return false; }
        }
    }
    return quic::encode_transport_params(tp, is_server, out);
}

fn send_crypto_stream_packets(
    udp_tr:    net::Transport,
    space:     const quic::PnSpaceState&,
    htype:     quic::QuicHeaderType,
    dcid:      const u8[:],
    scid:      const u8[:],
    token:     const u8[:],
    pn:        u64&,
    crypto_tx: const u8[:],
    pad_init:  bool,
) -> bool {
    guard crypto_tx.len > 0 else { return true; }
    var off:   i64        = 0;
    var plain: u8[..1350] = [];
    var wire:  u8[..2048] = [];
    while off < crypto_tx.len {
        let end = min(goose_core::add_sat_i64(off, CRYPTO_CHUNK_BYTES), crypto_tx.len);
        plain.clear();
        wire.clear();
        guard quic::encode_crypto_frame(off as u64, crypto_tx[off..end], plain) else { return false; }
        var hdr = quic::QuicHeader {
            header_type:   htype,
            version:       rfc::QUIC_VERSION_1,
            packet_number: pn,
            ..
        };
        guard hdr.dcid.try_set(dcid) && hdr.scid.try_set(scid) && hdr.token.try_set(token) else {
            return false;
        }
        guard quic::seal_packet(space, hdr, 2, plain[..], wire) else { return false; }
        if pad_init && htype == quic::QuicHeaderType.Initial && wire.len < 1200 {
            let need_pad = (1200 - wire.len) as u64;
            guard quic::encode_padding_frame(plain, need_pad) else { return false; }
            wire.clear();
            guard quic::seal_packet(space, hdr, 2, plain[..], wire) && wire.len >= 1200 else {
                return false;
            }
        }
        pn = goose_core::add_sat_u64(pn, 1);
        guard net::send(udp_tr, wire[..]) > 0 else { return false; }
        off = end;
    }
    return true;
}

fn send_1rtt_frame_pkt(
    udp_tr:        net::Transport,
    conn:          quic::QuicConnection&,
    dcid:          const u8[:],
    pn:            u64&,
    plain:         const u8[:],
    ack_eliciting: bool = true,
) -> bool {
    var padded: u8[..1500] = [];
    guard padded.try_append(plain) else { return false; }
    // RFC 9001 Section 5.4.2: Ensure >= 20 bytes after pn_offset for 16-byte HP sample with pn_len = 2.
    while padded.len < 2 {
        guard padded.try_push(0x00) else { return false; }
    }
    let sent_pn = pn;
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        packet_number: sent_pn,
        ..
    };
    guard hdr.dcid.try_set(dcid) else { return false; }
    var wire: u8[..2048] = [];
    guard quic::seal_packet(conn.tx_app_space, hdr, 2, padded[..], wire) else { return false; }
    pn = goose_core::add_sat_u64(pn, 1);
    quic::record_sent(conn, quic::PnSpaceId.ApplicationData, sent_pn, wire.len as u64, ack_eliciting, 3000);
    return net::send(udp_tr, wire[..]) > 0;
}

fn send_1rtt_stream_pkt(
    udp_tr:    net::Transport,
    conn:      quic::QuicConnection&,
    dcid:      const u8[:],
    pn:        u64&,
    stream_id: u64,
    offset:    u64,
    data:      const u8[:],
    fin:       bool,
) -> bool {
    var plain: u8[..1400] = [];
    let fl = quic::QuicStreamFlags { fin: fin, with_len: true, with_offset: offset > 0 };
    guard quic::encode_stream_frame(stream_id, offset, data, plain, fl) else { return false; }
    return send_1rtt_frame_pkt(udp_tr, conn, dcid, pn, plain[..]);
}

fn send_1rtt_ack_pkt(
    udp_tr: net::Transport,
    conn:   quic::QuicConnection&,
    dcid:   const u8[:],
    pn:     u64&,
    ack_pn: u64,
) -> bool {
    var plain: u8[..64] = [];
    let ack = quic::AckFrame { largest_acked: ack_pn, .. };
    guard quic::encode_ack_frame(ack, plain) else { return false; }
    return send_1rtt_frame_pkt(udp_tr, conn, dcid, pn, plain[..], false);
}

fn send_1rtt_handshake_done_pkt(
    udp_tr: net::Transport,
    conn:   quic::QuicConnection&,
    dcid:   const u8[:],
    pn:     u64&,
) -> bool {
    let hd: u8[1] = [0x1E];
    return send_1rtt_frame_pkt(udp_tr, conn, dcid, pn, hd[..]);
}

fn record_app_audit_secrets(
    role:  quic::QuicRole,
    sec:   const tls::QuicTlsSecrets&,
    audit: InteropTlsAudit&,
) {
    audit.cipher = sec.cipher_suite;
    audit.secret_len = sec.hash_len;
    let c_is_read = role == quic::QuicRole.Server;
    if sec.has_read {
        if c_is_read {
            audit.c_secret = sec.read_secret;
            audit.has_c_app = true;
        } else {
            audit.s_secret = sec.read_secret;
            audit.has_s_app = true;
        }
    }
    if sec.has_write {
        if c_is_read {
            audit.s_secret = sec.write_secret;
            audit.has_s_app = true;
        } else {
            audit.c_secret = sec.write_secret;
            audit.has_c_app = true;
        }
    }
    audit.has_app_keys = audit.has_c_app && audit.has_s_app;
}

fn apply_secret_event(
    conn:  quic::QuicConnection&,
    sec:   const tls::QuicTlsSecrets&,
    audit: InteropTlsAudit&,
) -> bool {
    let hlen = sec.hash_len as i64;
    guard hlen >= 32 && hlen <= 48 else { return false; }
    if sec.has_read {
        guard quic::install_tls_secret(conn, sec.level, true, sec.read_secret[..hlen], sec.cipher_suite) else {
            return false;
        }
    }
    if sec.has_write {
        guard quic::install_tls_secret(conn, sec.level, false, sec.write_secret[..hlen], sec.cipher_suite) else {
            return false;
        }
    }
    if sec.level == tls::QuicTlsLevel.Application {
        record_app_audit_secrets(conn.role, sec, audit);
    }
    return true;
}

fn record_client_random_from_ch(ch_msg: const u8[:], audit: InteropTlsAudit&) {
    guard ch_msg.len >= 38 && ch_msg[0] == rfc::TLS_HS_CLIENT_HELLO else { return; }
    for i in 32 {
        audit.client_random[i] = ch_msg[6 + i];
    }
}

// ---- ChaCha20-Poly1305 TLS 1.3 QUIC Client Handshake ----------------------

fn build_chacha_client_hello(
    cli_random: const u8[32]&,
    x_pub32:    const u8[32]&,
    alpn_wire:  const u8[:],
    local_tp:   const u8[:],
    out_msg:    u8[..4096]&,
) -> bool {
    out_msg.clear();
    var ext: u8[..2048] = [];
    // SNI extension (0x0000) -> "localhost"
    let sni_name: const u8[:] = "localhost";
    ext.append_u16_be(rfc::TLS_EXT_SERVER_NAME);
    ext.append_u16_be((sni_name.len + 5) as u16);
    ext.append_u16_be((sni_name.len + 3) as u16);
    guard ext.try_push(0) else { return false; }
    ext.append_u16_be(sni_name.len as u16);
    guard ext.try_append(sni_name) else { return false; }

    // supported_versions (0x002B): TLS 1.3 (0x0304)
    let sv: u8[7] = [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04];
    guard ext.try_append(sv[..]) else { return false; }
    // supported_groups (0x000A): X25519 (0x001D)
    let sg: u8[8] = [0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D];
    guard ext.try_append(sg[..]) else { return false; }
    // signature_algorithms (0x000D): ECDSA P-256 SHA256 (0x0403)
    let sa: u8[8] = [0x00, 0x0D, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03];
    guard ext.try_append(sa[..]) else { return false; }
    // key_share (0x0033): X25519 (0x001D, len=32)
    let ks_hdr: u8[10] = [0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20];
    guard ext.try_append(ks_hdr[..]) && ext.try_append(x_pub32[..]) else { return false; }
    // ALPN (0x0010)
    ext.append_u16_be(rfc::TLS_EXT_ALPN);
    ext.append_u16_be((alpn_wire.len + 2) as u16);
    ext.append_u16_be(alpn_wire.len as u16);
    guard ext.try_append(alpn_wire) else { return false; }
    // QUIC Transport Parameters (0x0039)
    ext.append_u16_be(TLS_EXT_QUIC_TP);
    ext.append_u16_be(local_tp.len as u16);
    guard ext.try_append(local_tp) else { return false; }

    var pay: u8[..3072] = [];
    pay.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
    guard pay.try_append(cli_random[..]) && pay.try_push(0) else { return false; }
    pay.append_u16_be(2);
    pay.append_u16_be(rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256);
    guard pay.try_push(1) && pay.try_push(0) else { return false; }
    pay.append_u16_be(ext.len as u16);
    guard pay.try_append(ext[..]) else { return false; }
    return tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, pay[..], out_msg);
}

// Reads one TLS 1.3 handshake message `[type:1][len:3][body...]` from `buf` starting at `off`.
//
// Example:
//   buf = [0x08, 0x00, 0x00, 0x02, 0x00, 0x00], off = 0
//   returns: (type = 0x08, body = [0x00, 0x00], next_off = 6, true)
fn parse_hs_msg_at(buf: const u8[:], off: i64) -> u8, const u8[:], i64, bool {
    guard off >= 0 && goose_core::add_sat_i64(off, 4) <= buf.len else { return 0, buf[..0], off, false; }
    let mtype = buf[off];
    let mlen = ((buf[off + 1] as i64) << 16)
        | ((buf[off + 2] as i64) << 8)
        | (buf[off + 3]);
    let body_start = goose_core::add_sat_i64(off, 4);
    let end = goose_core::add_sat_i64(body_start, mlen);
    guard mlen >= 0 && end <= buf.len else { return 0, buf[..0], off, false; }
    return mtype, buf[body_start..end], end, true;
}

// Extracts the first leaf X.509 certificate DER slice from a TLS 1.3 Certificate body.
//
// Example:
//   cert_body = [0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x03, 0x30, 0x82, 0x01]
//   returns: [0x30, 0x82, 0x01], true
fn extract_first_cert_der(cert_body: const u8[:]) -> const u8[:], bool {
    guard cert_body.len >= 9 else { return cert_body[..0], false; }
    let ctx_len = cert_body[0] as i64;
    let list_off = goose_core::add_sat_i64(1, ctx_len);
    let len_off = goose_core::add_sat_i64(list_off, 3);
    let der_start = goose_core::add_sat_i64(list_off, 6);
    guard der_start <= cert_body.len else { return cert_body[..0], false; }
    let cert_len = goose_core::read_be_u24(cert_body, len_off) as i64;
    let der_end = goose_core::add_sat_i64(der_start, cert_len);
    guard cert_len > 0 && der_end <= cert_body.len else { return cert_body[..0], false; }
    return cert_body[der_start..der_end], true;
}

fn build_tls13_cv_signed_input(cert_hash: const u8[:], out: u8[..160]&) -> bool {
    out.clear();
    for _ in 64 { guard out.try_push(0x20); }
    return out.try_append("TLS 1.3, server CertificateVerify")
        && out.try_push(0)
        && out.try_append(cert_hash);
}

fn verify_chacha_server_cert_and_sig(
    cert_body: const u8[:],
    cv_body:   const u8[:],
    cert_hash: const u8[:],
    trust_pem: const u8[:],
) -> bool {
    let leaf_der, ok_der = extract_first_cert_der(cert_body);
    guard ok_der else { return false; }

    var store = tls::TrustAnchorStore { .. };
    let added, ok_add = tls::add_trust_anchors_pem(store, trust_pem);
    guard ok_add && added > 0 else { return false; }

    var leaf = tls::ParsedCert { .. };
    guard tls::parse_x509_certificate(leaf_der, leaf) else { return false; }
    var chain: tls::ParsedCert[..8] = [];
    var raws:  const u8[:][..8]     = [];
    guard chain.try_push(leaf) && raws.try_push(leaf_der) else { return false; }
    let alert = tls::verify_certificate_chain(chain, raws, store, core::now().wall_sec);
    guard alert == tls::Alert.CloseNotify else { return false; }

    guard cv_body.len >= 4 else { return false; }
    let scheme = goose_core::read_be_u16(cv_body, 0);
    let sig_len = goose_core::read_be_u16(cv_body, 2) as i64;
    guard goose_core::add_sat_i64(4, sig_len) == cv_body.len else { return false; }
    var signed_in: u8[..160] = [];
    guard build_tls13_cv_signed_input(cert_hash, signed_in) else { return false; }
    var pub_key = tls::span_slice(leaf_der, leaf.spki_pubkey);
    if pub_key.len >= 2 && pub_key[0] == 0 { pub_key = pub_key[1..]; }
    return tls_internal::verify_certificate_verify_sig(scheme, cv_body[4..], pub_key, signed_in[..]);
}

fn verify_chacha_sfin_mac(
    ks:       tls_internal::KeySchedule&,
    local_tr: core::Sha256Ctx&,
    mbody:    const u8[:],
) -> bool {
    var hcopy = local_tr;
    let pre_fin_h = core::sha256_final(hcopy);
    var exp_fin: u8[32] = [0; 32];
    defer core::secure_zeroize_32(exp_fin);
    guard mbody.len == 32 else { return false; }
    let ok_vd = tls_internal::ks_compute_finished_verify_data(
        ks.hash_id, ks.hash_len, ks.server_hs_traffic[..32], pre_fin_h[..], exp_fin[..],
    );
    return ok_vd && core::ct_eq_bytes(exp_fin[..], mbody);
}

fn install_chacha_app_keys(
    cli:      quic::QuicConnection&,
    ks:       tls_internal::KeySchedule&,
    master_h: const u8[:],
    audit:    InteropTlsAudit&,
    out_cfin: u8[..128]&,
) -> bool {
    guard tls_internal::ks_advance_to_master(ks, master_h) else { return false; }
    var cfin_vd: u8[32] = [0; 32];
    defer core::secure_zeroize_32(cfin_vd);
    guard tls_internal::ks_compute_finished_verify_data(
        ks.hash_id, ks.hash_len, ks.client_hs_traffic[..32], master_h, cfin_vd[..],
    ) else {
        return false;
    }
    out_cfin.clear();
    guard out_cfin.try_push(rfc::TLS_HS_FINISHED)
        && out_cfin.try_push(0) && out_cfin.try_push(0) && out_cfin.try_push(32)
        && out_cfin.try_append(cfin_vd[..]) else {
        return false;
    }

    let cs = rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256;
    guard quic::install_tls_secret(cli, tls::QuicTlsLevel.Application, true, ks.server_ap_traffic[..32], cs)
        && quic::install_tls_secret(cli, tls::QuicTlsLevel.Application, false, ks.client_ap_traffic[..32], cs) else {
        return false;
    }
    audit.cipher = cs;
    audit.secret_len = 32;
    audit.c_secret = ks.client_ap_traffic;
    audit.s_secret = ks.server_ap_traffic;
    audit.has_app_keys = true;
    return true;
}

fn verify_and_finish_chacha_hs(
    cli:       quic::QuicConnection&,
    ks:        tls_internal::KeySchedule&,
    tr_ctx:    core::Sha256Ctx&,
    trust_pem: const u8[:],
    audit:     InteropTlsAudit&,
    out_cfin:  u8[..128]&,
) -> bool {
    let hs_buf = cli.handshake_crypto.buf[..];
    var off:       i64         = 0;
    var cert_body: const u8[:] = hs_buf[..0];
    var cv_body:   const u8[:] = hs_buf[..0];
    var cert_hash: u8[32]      = [0; 32];
    var flags:     u8          = 0;

    var local_tr = tr_ctx;
    while off < hs_buf.len {
        let mtype, mbody, next_off, ok_m = parse_hs_msg_at(hs_buf, off);
        guard ok_m else { return false; }
        let msg_raw = hs_buf[off..next_off];
        if mtype == rfc::TLS_HS_ENCRYPTED_EXTENSIONS {
            flags = flags | 1;
            core::sha256_update(local_tr, msg_raw);
        } else if mtype == rfc::TLS_HS_CERTIFICATE {
            flags = flags | 2;
            cert_body = mbody;
            core::sha256_update(local_tr, msg_raw);
            var hcopy = local_tr;
            cert_hash = core::sha256_final(hcopy);
        } else if mtype == rfc::TLS_HS_CERTIFICATE_VERIFY {
            flags = flags | 4;
            cv_body = mbody;
            core::sha256_update(local_tr, msg_raw);
        } else if mtype == rfc::TLS_HS_FINISHED {
            guard verify_chacha_sfin_mac(ks, local_tr, mbody) else {
                write_stderr("CC20_ERR: sfin_verify_failed\n");
                return false;
            }
            core::sha256_update(local_tr, msg_raw);
            flags = flags | 8;
        } else {
            return false;
        }
        off = next_off;
    }
    guard flags == 15 else { return false; }
    guard verify_chacha_server_cert_and_sig(cert_body, cv_body, cert_hash[..], trust_pem) else {
        write_stderr("CC20_ERR: cert_or_cv_failed\n");
        return false;
    }

    tr_ctx = local_tr;
    var h_master = tr_ctx;
    let master_h = core::sha256_final(h_master);
    return install_chacha_app_keys(cli, ks, master_h[..], audit, out_cfin);
}

// ---- HTTP/3 Encoding / Decoding -------------------------------------------

fn join_dir_file(dir: const u8[:], name: const u8[:], out: u8[..512]&) -> bool {
    out.clear();
    let clean = name.trim_start_byte('/');
    guard dir.len > 0 && clean.len > 0 && !goose_core::contains(clean, "..") else { return false; }
    guard out.try_append(dir) else { return false; }
    if !goose_core::ends_with(dir, "/") && !goose_core::ends_with(dir, "\\") {
        guard out.try_push('/') else { return false; }
    }
    return out.try_append(clean);
}

fn prepare_h3_response_payload(
    www_dir:  const u8[:],
    h3_req:   const u8[:],
    file_raw: u8[>..]&,
    resp_buf: u8[>..]&,
) -> bool {
    resp_buf.clear();
    file_raw.clear();
    let h3_settings = rfc::H3Settings { .. };
    var h3_srv = http3::new_server_connection(h3_settings);
    let err = http3::handle_stream_data(h3_srv, 0, true, h3_req, true);
    guard err == rfc::H3_ERR_NO_ERROR else { return false; }
    let s_idx, found = http3::find_stream_idx(h3_srv, 0);
    guard found && s_idx >= 0 && s_idx < h3_srv.streams.len else { return false; }

    var path_buf: u8[..512] = [];
    guard join_dir_file(www_dir, h3_srv.streams[s_idx].req_path[..], path_buf) else { return false; }
    guard read_file(path_buf[..], file_raw) else { return false; }

    var hdr_payload: u8[..32] = [];
    guard hdr_payload.try_push(0x00) && hdr_payload.try_push(0x00)
        && http3::encode_qpack_field(hdr_payload, ":status", "200", false) else {
        return false;
    }
    var hdr_frame: u8[..64] = [];
    guard http3::encode_headers_frame(hdr_frame, hdr_payload[..]) else { return false; }
    resp_buf.append(hdr_frame[..]);

    var data_hdr: u8[..16] = [];
    guard http3::encode_frame_header(data_hdr, rfc::H3_FRAME_DATA, file_raw.len as u64) else {
        return false;
    }
    resp_buf.append(data_hdr[..]);
    resp_buf.append(file_raw[..]);
    return true;
}

// Decodes an RFC 9114 HTTP/3 response stream (HEADERS :status 200 + DATA) into `out_body`.
//
// Example:
//   wire = [0x01, 0x03, 0x00, 0x00, 0xD9, 0x00, 0x02, 'o', 'k']
//   returns: true, out_body = "ok"
fn decode_h3_response_stream(wire: const u8[:], out_body: u8[>..]&) -> bool {
    out_body.clear();
    let h_hdr, ok_h = http3::parse_frame_header(wire, 0);
    guard ok_h && h_hdr.frame_type == rfc::H3_FRAME_HEADERS else { return false; }
    let h_start = h_hdr.header_len as i64;
    let h_end = goose_core::add_sat_i64(h_start, h_hdr.payload_len as i64);
    guard h_end <= wire.len else { return false; }

    let qtbl = http3::new_qpack_table(0, 0, 0);
    var pseudo = http3::PseudoHeaders { .. };
    var hmap = http::HeaderMap { .. };
    let qerr = http3::decode_qpack_to_map(qtbl, wire[h_start..h_end], pseudo, hmap, 16384);
    guard qerr == http3::QpackError.None && pseudo.status == 200 else { return false; }

    let d_hdr, ok_d = http3::parse_frame_header(wire, h_end as u64);
    guard ok_d && d_hdr.frame_type == rfc::H3_FRAME_DATA else { return false; }
    let d_start = goose_core::add_sat_i64(h_end, d_hdr.header_len as i64);
    let d_end = goose_core::add_sat_i64(d_start, d_hdr.payload_len as i64);
    guard d_end <= wire.len else { return false; }
    out_body.append(wire[d_start..d_end]);
    return true;
}

// ---- Server Side (Real TLS 1.3 QUIC + Retry + KeyUpdate + HTTP/3) ----------

fn drain_srv_tls_secrets(
    tls_srv: tls::QuicTlsServer&,
    srv:     quic::QuicConnection&,
    audit:   InteropTlsAudit&,
) -> bool {
    var sec = tls::QuicTlsSecrets { .. };
    while tls::quic_tls_server_take_secrets(tls_srv, sec) {
        guard apply_secret_event(srv, sec, audit) else { return false; }
    }
    return true;
}

fn build_retry_token_with_odcid(odcid: const u8[:], out_tok: u8[..128]&) -> bool {
    out_tok.clear();
    guard odcid.len <= 20 else { return false; }
    return out_tok.try_append(INTEROP_RETRY_TOKEN)
        && out_tok.try_push(odcid.len as u8)
        && out_tok.try_append(odcid);
}

// Verifies a server Retry token and extracts the embedded original destination CID.
//
// Example:
//   token = "WING-RETRY-TOKEN-V1\x08<8B odcid>"
//   returns: true, out_odcid = <8B odcid>
fn verify_retry_token_odcid(token: const u8[:], out_odcid: u8[..20]&) -> bool {
    out_odcid.clear();
    let pfx_len = INTEROP_RETRY_TOKEN.len;
    guard token.len > pfx_len else { return false; }
    guard core::ct_eq_bytes(token[..pfx_len], INTEROP_RETRY_TOKEN) else { return false; }
    let cid_len = token[pfx_len] as i64;
    let cid_start = pfx_len + 1;
    let cid_end = cid_start + cid_len;
    guard cid_len <= 20 && cid_end == token.len else { return false; }
    return out_odcid.try_set(token[cid_start..cid_end]);
}

fn check_server_retry_gate(
    udp_tr:    net::Transport,
    pre_hdr:   const quic::QuicHeader&,
    srv_cid:   const u8[:],
    testcase:  const u8[:],
    out_odcid: u8[..20]&,
) -> bool {
    guard testcase == "retry" else { return out_odcid.try_set(pre_hdr.dcid[..]); }
    if pre_hdr.token.len == 0 {
        var tok:        u8[..128]  = [];
        var retry_wire: u8[..1024] = [];
        if build_retry_token_with_odcid(pre_hdr.dcid[..], tok) &&
            build_retry_packet(pre_hdr.dcid[..], pre_hdr.scid[..], srv_cid, tok[..], retry_wire) {
            let _ = net::send(udp_tr, retry_wire[..]);
        }
        return false;
    }
    return verify_retry_token_odcid(pre_hdr.token[..], out_odcid);
}

fn server_finish_tls_handshake(
    sock:    i64,
    srv:     quic::QuicConnection&,
    tls_srv: tls::QuicTlsServer&,
    audit:   InteropTlsAudit&,
    rx_buf:  u8[:],
) -> bool {
    var p_ip: u32 = 0;
    var p_pt: u16 = 0;
    var ack = quic::AckFrame { .. };
    for _ in 64 {
        let n = net::udp_recvfrom(sock, rx_buf, 3000, p_ip, p_pt);
        guard n > 0 && n <= rx_buf.len else {
            write_stderr("SRV_ERR: finish_hs_timeout\n");
            return false;
        }
        let res = quic::process_datagram(srv, rx_buf[..n], 2000, ack);
        if !res.handled || srv.handshake_crypto.buf.len == 0 { continue; }
        let st = tls::quic_tls_server_provide_crypto(tls_srv, tls::QuicTlsLevel.Handshake, srv.handshake_crypto.buf[..]);
        srv.handshake_crypto.buf.clear();
        guard drain_srv_tls_secrets(tls_srv, srv, audit) else {
            write_stderr("SRV_ERR: finish_hs_secrets_failed\n");
            return false;
        }
        if st == tls::QuicTlsStatus.Established {
            srv.state = quic::QuicConnState.Established;
            if !audit.has_app_keys {
                write_stderr("SRV_ERR: finish_hs_missing_app_keys\n");
            }
            return audit.has_app_keys;
        }
        guard st == tls::QuicTlsStatus.Ok || st == tls::QuicTlsStatus.WantMore else {
            write_stderr("SRV_ERR: hs_alert_error\n");
            return false;
        }
    }
    write_stderr("SRV_ERR: finish_hs_exhausted\n");
    return false;
}

fn wait_srv_1rtt_ack(
    sock:      i64,
    srv:       quic::QuicConnection&,
    rx_buf:    u8[:],
    plain_buf: u8[..16384]&,
) -> bool {
    var p_ip: u32 = 0;
    var p_pt: u16 = 0;
    var ack = quic::AckFrame { .. };
    var htype = quic::QuicHeaderType.Initial;
    let n = net::udp_recvfrom(sock, rx_buf, 2000, p_ip, p_pt);
    guard n > 0 && n <= rx_buf.len else { return false; }
    let consumed, res = quic::process_coalesced_packet(srv, rx_buf[..n], n, 3000, ack, plain_buf, htype);
    return consumed > 0 && res.handled;
}

fn server_stream_1rtt_payload(
    sock:       i64,
    udp_tr:     net::Transport,
    srv:        quic::QuicConnection&,
    peer_cid:   const u8[:],
    payload:    const u8[:],
    do_key_upd: bool,
    tx_pn:      u64&,
    rx_buf:     u8[:],
    plain_buf:  u8[..16384]&,
) -> bool {
    let half = payload.len >> 1;
    var off: i64 = 0;
    var rotated = false;
    while off < payload.len || (payload.len == 0 && off == 0) {
        if do_key_upd && !rotated && off >= half && off > 0 {
            guard quic::initiate_connection_key_update(srv) else { return false; }
            rotated = true;
        }
        let end = min(goose_core::add_sat_i64(off, INTEROP_CHUNK_BYTES), payload.len);
        let is_fin = end >= payload.len;
        guard send_1rtt_stream_pkt(udp_tr, srv, peer_cid, tx_pn, 0, off as u64, payload[off..end], is_fin) else {
            write_stderr("SRV_ERR: stream_tx_failed\n");
            return false;
        }
        guard wait_srv_1rtt_ack(sock, srv, rx_buf, plain_buf) else {
            write_stderr("SRV_ERR: wait_ack_failed\n");
            return false;
        }
        if is_fin { break; }
        off = end;
    }
    return true;
}

fn read_next_srv_1rtt_stream_payload(
    sock:      i64,
    srv:       quic::QuicConnection&,
    rx_buf:    u8[:],
    plain_buf: u8[..16384]&,
    out_pay:   u8[>..]&,
) -> bool {
    out_pay.clear();
    var p_ip: u32 = 0;
    var p_pt: u16 = 0;
    var ack = quic::AckFrame { .. };
    var htype = quic::QuicHeaderType.Initial;
    for _ in 64 {
        let n = net::udp_recvfrom(sock, rx_buf, 3000, p_ip, p_pt);
        guard n > 0 && n <= rx_buf.len else {
            write_stderr("SRV_ERR: req_timeout\n");
            return false;
        }
        let consumed, res = quic::process_coalesced_packet(srv, rx_buf[..n], n, 2500, ack, plain_buf, htype);
        guard consumed > 0 && res.handled && htype == quic::QuicHeaderType.OneRtt else {
            write_stderr("SRV_ERR: req_decrypt_failed\n");
            return false;
        }
        var fidx: i64 = 0;
        while fidx < plain_buf.len {
            let frame, ok_f = quic::decode_frame_cursor(plain_buf[..], fidx);
            guard ok_f else {
                write_stderr("SRV_ERR: req_frame_failed\n");
                return false;
            }
            if frame.frame_type == quic::QuicFrameType.Stream {
                out_pay.append(frame.payload);
                return true;
            }
        }
    }
    write_stderr("SRV_ERR: req_frame_failed\n");
    return false;
}

fn server_serve_1rtt_request(
    sock:      i64,
    udp_tr:    net::Transport,
    srv:       quic::QuicConnection&,
    peer_cid:  const u8[:],
    www_dir:   const u8[:],
    testcase:  const u8[:],
    tx_pn:     u64&,
    rx_buf:    u8[:],
    plain_buf: u8[..16384]&,
    file_raw:  u8[>..]&,
    resp_buf:  u8[>..]&,
) {
    var req_payload: u8[>..] = [];
    guard read_next_srv_1rtt_stream_payload(sock, srv, rx_buf, plain_buf, req_payload) else {
        return;
    }

    let do_ku = testcase == "keyupdate";
    if testcase == "handshake" {
        let _ = server_stream_1rtt_payload(
            sock, udp_tr, srv, peer_cid, "HANDSHAKE_OK", false, tx_pn, rx_buf, plain_buf,
        );
        return;
    }
    if testcase == "http3" {
        guard prepare_h3_response_payload(www_dir, req_payload[..], file_raw, resp_buf) else { return; }
        let _ = server_stream_1rtt_payload(
            sock, udp_tr, srv, peer_cid, resp_buf[..], false, tx_pn, rx_buf, plain_buf,
        );
        return;
    }
    var path_buf: u8[..512] = [];
    file_raw.clear();
    guard join_dir_file(www_dir, req_payload[..], path_buf) && read_file(path_buf[..], file_raw) else {
        return;
    }
    let _ = server_stream_1rtt_payload(
        sock, udp_tr, srv, peer_cid, file_raw[..], do_ku, tx_pn, rx_buf, plain_buf,
    );
}

fn server_decrypt_initial_ch(
    udp_tr:    net::Transport,
    srv:       quic::QuicConnection&,
    srv_cid:   const u8[:],
    dgram:     const u8[:],
    testcase:  const u8[:],
    out_scid:  u8[..20]&,
    out_odcid: u8[..20]&,
    audit:     InteropTlsAudit&,
) -> bool {
    guard dgram.len >= 1200 else { return false; }
    let pre_hdr, ok_pre = quic_internal::parse_quic_packet_pre_hp(srv, dgram, 8);
    guard ok_pre && pre_hdr.header_type == quic::QuicHeaderType.Initial else { return false; }
    guard out_scid.try_set(pre_hdr.scid[..]) else { return false; }
    guard check_server_retry_gate(udp_tr, pre_hdr, srv_cid, testcase, out_odcid) else { return false; }
    guard quic::install_initial_keys(srv, pre_hdr.dcid[..], rfc::QUIC_VERSION_1) else { return false; }
    var ack = quic::AckFrame { .. };
    let res = quic::process_datagram(srv, dgram, 1000, ack);
    guard res.handled && srv.initial_crypto.buf.len > 0 else { return false; }
    record_client_random_from_ch(srv.initial_crypto.buf[..], audit);
    return true;
}

fn server_send_initial_hs_flight(
    udp_tr:    net::Transport,
    srv:       quic::QuicConnection&,
    tls_srv:   tls::QuicTlsServer&,
    peer_scid: const u8[:],
    srv_cid:   const u8[:],
    pns:       InteropPnState&,
) -> bool {
    var tx_init: u8[>..] = [];
    var tx_hs:   u8[>..] = [];
    let _ = tls::quic_tls_server_drain_crypto(tls_srv, tls::QuicTlsLevel.Initial, tx_init);
    let _ = tls::quic_tls_server_drain_crypto(tls_srv, tls::QuicTlsLevel.Handshake, tx_hs);
    return send_crypto_stream_packets(
        udp_tr, srv.tx_initial_space, quic::QuicHeaderType.Initial,
        peer_scid, srv_cid, "", pns.tx_init_pn, tx_init[..], true,
    ) && send_crypto_stream_packets(
        udp_tr, srv.tx_handshake_space, quic::QuicHeaderType.Handshake,
        peer_scid, srv_cid, "", pns.tx_hs_pn, tx_hs[..], false,
    );
}

fn server_handle_initial(
    sock:        i64,
    udp_tr:      net::Transport,
    dgram:       const u8[:],
    www_dir:     const u8[:],
    testcase:    const u8[:],
    keylog_path: const u8[:],
    cert_pem:    const u8[:],
    key_pem:     const u8[:],
    rx_buf:      u8[:],
    plain_buf:   u8[..16384]&,
    file_raw:    u8[>..]&,
    resp_buf:    u8[>..]&,
) {
    let srv_cid: const u8[:] = "\xAA\xBB\xCC\xDD\xEE\xFF\x01\x02";
    var srv = quic::new_server_connection(srv_cid);
    var peer_scid: u8[..20] = [];
    var peer_dcid: u8[..20] = [];
    var audit = InteropTlsAudit { .. };
    defer zeroize_interop_audit(audit);
    guard server_decrypt_initial_ch(udp_tr, srv, srv_cid, dgram, testcase, peer_scid, peer_dcid, audit) else {
        return;
    }

    var alpn_wire: u8[..32]  = [];
    var srv_tp:    u8[..512] = [];
    let retry_scid: const u8[:] = if testcase == "retry" { srv_cid } else { "" };
    guard build_interop_alpn(testcase, alpn_wire)
        && build_interop_tp(true, srv_cid, peer_dcid[..], retry_scid, srv_tp) else {
        return;
    }

    var tls_srv = tls::quic_tls_server_open(alpn_wire[..], srv_tp[..], false, cert_pem, key_pem);
    guard tls_srv.generation != 0 else {
        write_stderr("SRV_ERR: open_failed\n");
        return;
    }
    defer tls::quic_tls_server_close(tls_srv);

    let st1 = tls::quic_tls_server_provide_crypto(tls_srv, tls::QuicTlsLevel.Initial, srv.initial_crypto.buf[..]);
    srv.initial_crypto.buf.clear();
    let ok_st1 = st1 == tls::QuicTlsStatus.Ok
        || st1 == tls::QuicTlsStatus.WantMore
        || st1 == tls::QuicTlsStatus.Established;
    guard ok_st1 && drain_srv_tls_secrets(tls_srv, srv, audit) else {
        write_stderr("SRV_ERR: initial_step_failed\n");
        return;
    }

    var pns = InteropPnState { .. };
    guard server_send_initial_hs_flight(udp_tr, srv, tls_srv, peer_scid[..], srv_cid, pns) else {
        return;
    }
    guard server_finish_tls_handshake(sock, srv, tls_srv, audit, rx_buf) else { return; }
    write_sslkeylogfile(keylog_path, audit);
    guard send_1rtt_handshake_done_pkt(udp_tr, srv, peer_scid[..], pns.tx_app_pn) else {
        write_stderr("SRV_ERR: send_hd_failed\n");
        return;
    }
    server_serve_1rtt_request(
        sock, udp_tr, srv, peer_scid[..], www_dir, testcase,
        pns.tx_app_pn, rx_buf, plain_buf, file_raw, resp_buf,
    );
}

fn run_interop_server(
    port:        u16,
    www_dir:     const u8[:],
    testcase:    const u8[:],
    keylog_path: const u8[:],
) -> i32 {
    let sock = net::udp_bind("0.0.0.0", port);
    guard sock > 0 else {
        print("ERROR_FAILED_TO_BIND\n");
        return 1;
    }
    defer net::tcp_close(sock);

    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    init_interop_credentials(cert_pem, key_pem);

    let bound_port = net::tcp_getsockname_port(sock);
    print("READY_PORT:", bound_port, "\n");

    var rx_buf:    u8[4096]    = [0; 4096];
    var plain_buf: u8[..16384] = [];
    var file_raw:  u8[>..]     = [];
    var resp_buf:  u8[>..]     = [];
    var p_ip:      u32         = 0;
    var p_pt:      u16         = 0;

    loop {
        let n = net::udp_recvfrom(sock, rx_buf[..], 500, p_ip, p_pt);
        if n <= 0 || n > rx_buf.len { continue; }
        let udp_tr = net::Transport.Udp { fd: sock, peer_ip4: p_ip, peer_port: p_pt };
        if n >= 8 && rx_buf[..8] == "SHUTDOWN" {
            let _ = net::send(udp_tr, "BYE");
            break;
        }
        server_handle_initial(
            sock, udp_tr, rx_buf[..n], www_dir, testcase, keylog_path,
            cert_pem[..], key_pem[..], rx_buf[..], plain_buf, file_raw, resp_buf,
        );
    }
    return 0;
}

// ---- Client Side (Real TLS 1.3 QUIC + ChaCha20 + Retry + KeyUpdate) -------

fn drain_cli_tls_secrets(
    tls_cli: tls::QuicTlsClient&,
    cli:     quic::QuicConnection&,
    audit:   InteropTlsAudit&,
) -> bool {
    var sec = tls::QuicTlsSecrets { .. };
    while tls::quic_tls_client_take_secrets(tls_cli, sec) {
        guard apply_secret_event(cli, sec, audit) else { return false; }
    }
    return true;
}

fn send_client_ch_and_wait(
    sock:     i64,
    host:     const u8[:],
    port:     u16,
    cli:      quic::QuicConnection&,
    dcid:     const u8[:],
    scid:     const u8[:],
    token:    const u8[:],
    ch_bytes: const u8[:],
    out_rx:   u8[:],
    out_ip:   u32&,
    out_pt:   u16&,
) -> i32 {
    var plain: u8[..1300] = [];
    guard quic::encode_crypto_frame(0, ch_bytes, plain) else { return -1; }
    if plain.len < 1160 {
        guard quic::encode_padding_frame(plain, (1160 - plain.len) as u64) else { return -1; }
    }
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.Initial,
        version:       rfc::QUIC_VERSION_1,
        packet_number: 0,
        ..
    };
    guard hdr.dcid.try_set(dcid) && hdr.scid.try_set(scid) && hdr.token.try_set(token) else {
        return -1;
    }
    var wire: u8[..2048] = [];
    guard quic::seal_packet(cli.tx_initial_space, hdr, 2, plain[..], wire) else { return -1; }
    guard net::udp_sendto_dual(sock, wire[..], host, port) > 0 else { return -1; }
    return net::udp_recvfrom(sock, out_rx, 3000, out_ip, out_pt);
}

fn client_retry_if_requested(
    sock:         i64,
    host:         const u8[:],
    port:         u16,
    testcase:     const u8[:],
    scid:         const u8[:],
    ch_bytes:     const u8[:],
    cur_dcid:     u8[..20]&,
    cli:          quic::QuicConnection&,
    rx:           u8[:],
    n_rx:         i32&,
    out_srv_ip:   u32&,
    out_srv_port: u16&,
) -> bool {
    if (rx[0] & 0xF0) != 0xF0 {
        return testcase != "retry";
    }
    var new_dcid:  u8[..20]  = [];
    var retry_tok: u8[..512] = [];
    guard parse_and_verify_retry_packet(rx[..n_rx], cur_dcid[..], new_dcid, retry_tok) else {
        return false;
    }
    guard cur_dcid.try_set(new_dcid[..]) else { return false; }
    cli = quic::new_client_connection(cur_dcid[..], scid);
    guard quic::install_initial_keys(cli, cur_dcid[..], rfc::QUIC_VERSION_1) else { return false; }
    let n2 = send_client_ch_and_wait(
        sock, host, port, cli, cur_dcid[..], scid, retry_tok[..], ch_bytes, rx, out_srv_ip, out_srv_port,
    );
    guard n2 > 0 && n2 <= rx.len else { return false; }
    n_rx = n2;
    return true;
}

fn client_step_initial_sh(
    cli:      quic::QuicConnection&,
    tls_cli:  tls::QuicTlsClient&,
    pkt:      const u8[:],
    scid_len: u8,
    out_scid: u8[..20]&,
    audit:    InteropTlsAudit&,
) -> bool {
    let pre_s, ok_ps = quic_internal::parse_quic_packet_pre_hp(cli, pkt, scid_len);
    guard ok_ps && out_scid.try_set(pre_s.scid[..]) else { return false; }
    var ack = quic::AckFrame { .. };
    let res = quic::process_datagram(cli, pkt, 2000, ack);
    guard res.handled && cli.initial_crypto.buf.len > 0 else { return false; }
    let st = tls::quic_tls_client_provide_crypto(tls_cli, tls::QuicTlsLevel.Initial, cli.initial_crypto.buf[..]);
    cli.initial_crypto.buf.clear();
    return (st == tls::QuicTlsStatus.Ok || st == tls::QuicTlsStatus.WantMore)
        && drain_cli_tls_secrets(tls_cli, cli, audit);
}

fn verify_client_retry_tp(
    tls_cli:    const tls::QuicTlsClient&,
    testcase:   const u8[:],
    first_dcid: const u8[:],
    srv_cid:    const u8[:],
) -> bool {
    let raw_tp = tls::quic_tls_client_peer_tp(tls_cli);
    let tp, ok_tp = quic::decode_transport_params(raw_tp[..], true);
    guard ok_tp && tp.original_destination_connection_id[..] == first_dcid else {
        write_stderr("CLI_ERR: odcid_mismatch\n");
        return false;
    }
    if testcase == "retry" {
        guard tp.retry_source_connection_id[..] == srv_cid else {
            write_stderr("CLI_ERR: retry_scid_mismatch\n");
            return false;
        }
    }
    return true;
}

fn client_poll_standard_hs_flight(
    sock:         i64,
    cli:          quic::QuicConnection&,
    tls_cli:      tls::QuicTlsClient&,
    testcase:     const u8[:],
    scid:         const u8[:],
    first_dcid:   const u8[:],
    out_srv_cid:  const u8[:],
    out_srv_ip:   u32&,
    out_srv_port: u16&,
    rx:           u8[:],
    audit:        InteropTlsAudit&,
) -> bool {
    let udp_tr = net::Transport.Udp { fd: sock, peer_ip4: out_srv_ip, peer_port: out_srv_port };
    var pns = InteropPnState { .. };
    var ack = quic::AckFrame { .. };
    for _ in 64 {
        let nr = net::udp_recvfrom(sock, rx, 3000, out_srv_ip, out_srv_port);
        guard nr > 0 && nr <= rx.len else { return false; }
        let res = quic::process_datagram(cli, rx[..nr], 2200, ack);
        if !res.handled || cli.handshake_crypto.buf.len == 0 { continue; }
        let st = tls::quic_tls_client_provide_crypto(tls_cli, tls::QuicTlsLevel.Handshake, cli.handshake_crypto.buf[..]);
        cli.handshake_crypto.buf.clear();
        guard drain_cli_tls_secrets(tls_cli, cli, audit) else { return false; }
        if st == tls::QuicTlsStatus.Established {
            guard verify_client_retry_tp(tls_cli, testcase, first_dcid, out_srv_cid) else { return false; }
            var tx_hs: u8[>..] = [];
            let _ = tls::quic_tls_client_drain_crypto(tls_cli, tls::QuicTlsLevel.Handshake, tx_hs);
            return send_crypto_stream_packets(
                udp_tr, cli.tx_handshake_space, quic::QuicHeaderType.Handshake,
                out_srv_cid, scid, "", pns.tx_hs_pn, tx_hs[..], false,
            ) && audit.has_app_keys;
        }
        guard st == tls::QuicTlsStatus.Ok || st == tls::QuicTlsStatus.WantMore else {
            write_stderr("CLI_ERR: hs_alert_error\n");
            return false;
        }
    }
    return false;
}

fn client_drive_standard_tls(
    sock:         i64,
    host:         const u8[:],
    port:         u16,
    testcase:     const u8[:],
    trust_pem:    const u8[:],
    scid:         const u8[:],
    cur_dcid:     u8[..20]&,
    cli:          quic::QuicConnection&,
    out_srv_cid:  u8[..20]&,
    out_srv_ip:   u32&,
    out_srv_port: u16&,
    audit:        InteropTlsAudit&,
) -> bool {
    var first_dcid: u8[..20] = [];
    guard first_dcid.try_set(cur_dcid[..]) else { return false; }
    var alpn_wire: u8[..32]  = [];
    var cli_tp:    u8[..512] = [];
    guard build_interop_alpn(testcase, alpn_wire)
        && build_interop_tp(false, scid, "", "", cli_tp) else {
        return false;
    }
    var tls_cli = tls::quic_tls_client_open("localhost", alpn_wire[..], cli_tp[..], trust_pem);
    guard tls_cli.generation != 0 else {
        write_stderr("CLI_ERR: open_failed\n");
        return false;
    }
    defer tls::quic_tls_client_close(tls_cli);

    var ch_buf: u8[>..] = [];
    guard tls::quic_tls_client_start(tls_cli) == tls::QuicTlsStatus.Ok
        && tls::quic_tls_client_drain_crypto(tls_cli, tls::QuicTlsLevel.Initial, ch_buf) > 0 else {
        write_stderr("CLI_ERR: start_or_drain_failed\n");
        return false;
    }
    record_client_random_from_ch(ch_buf[..], audit);

    var rx: u8[4096] = [0; 4096];
    var n = send_client_ch_and_wait(
        sock, host, port, cli, cur_dcid[..], scid, "", ch_buf[..], rx[..], out_srv_ip, out_srv_port,
    );
    guard n > 0 && n <= rx.len else {
        write_stderr("CLI_ERR: send_ch_wait_failed\n");
        return false;
    }
    guard client_retry_if_requested(
        sock, host, port, testcase, scid, ch_buf[..], cur_dcid, cli, rx[..], n, out_srv_ip, out_srv_port,
    ) else {
        write_stderr("CLI_ERR: retry_failed\n");
        return false;
    }
    guard client_step_initial_sh(cli, tls_cli, rx[..n], scid.len as u8, out_srv_cid, audit) else {
        write_stderr("CLI_ERR: sh_step_failed\n");
        return false;
    }
    return client_poll_standard_hs_flight(
        sock, cli, tls_cli, testcase, scid, first_dcid[..], out_srv_cid[..], out_srv_ip, out_srv_port, rx[..], audit,
    );
}

fn client_chacha_derive_and_install_hs(
    cli:      quic::QuicConnection&,
    rx_pkt:   const u8[:],
    ch_msg:   const u8[:],
    x_priv:   const u8[32]&,
    scid_len: u8,
    srv_cid:  u8[..20]&,
    ks:       tls_internal::KeySchedule&,
    tr_ctx:   core::Sha256Ctx&,
) -> bool {
    let pre_s, ok_ps = quic_internal::parse_quic_packet_pre_hp(cli, rx_pkt, scid_len);
    guard ok_ps && srv_cid.try_set(pre_s.scid[..]) else { return false; }
    var ack = quic::AckFrame { .. };
    let res = quic::process_datagram(cli, rx_pkt, 2000, ack);
    guard res.handled && cli.initial_crypto.buf.len > 0 else { return false; }

    let stype, _, s_end, ok_sh = parse_hs_msg_at(cli.initial_crypto.buf[..], 0);
    guard ok_sh && stype == rfc::TLS_HS_SERVER_HELLO else {
        write_stderr("CC20_ERR: not_server_hello\n");
        return false;
    }
    var sh_cs:  u16 = 0;
    var sh_grp: u16 = 0;
    var sh_hrr = false;
    var sh_psk = false;
    var sh_pub: u8[..2048] = [];
    let sh_raw = cli.initial_crypto.buf[..s_end];
    guard tls_internal::parse_server_hello_or_hrr(sh_raw, sh_cs, sh_hrr, sh_grp, sh_pub, sh_psk)
        && !sh_hrr && sh_cs == rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256 && sh_pub.len == 32 else {
        write_stderr("CC20_ERR: sh_parse_or_cipher_failed\n");
        return false;
    }
    var peer_pub32: u8[32] = [0; 32];
    for i in 32 { peer_pub32[i] = sh_pub[i]; }
    var shared = core::x25519_shared_secret(x_priv, peer_pub32);
    defer core::secure_zeroize_32(shared);

    core::sha256_update(tr_ctx, ch_msg);
    core::sha256_update(tr_ctx, sh_raw);
    cli.initial_crypto.buf.clear();
    var h_sh = tr_ctx;
    let sh_hash = core::sha256_final(h_sh);
    guard tls_internal::ks_init_early_secret(ks, "")
        && tls_internal::ks_advance_to_handshake(ks, shared[..])
        && tls_internal::ks_derive_handshake_traffic(ks, sh_hash[..]) else {
        return false;
    }
    return quic::install_tls_secret(cli, tls::QuicTlsLevel.Handshake, true, ks.server_hs_traffic[..32], sh_cs)
        && quic::install_tls_secret(cli, tls::QuicTlsLevel.Handshake, false, ks.client_hs_traffic[..32], sh_cs);
}

fn client_drive_chacha20_tls(
    sock:         i64,
    host:         const u8[:],
    port:         u16,
    trust_pem:    const u8[:],
    scid:         const u8[:],
    cur_dcid:     u8[..20]&,
    cli:          quic::QuicConnection&,
    out_srv_cid:  u8[..20]&,
    out_srv_ip:   u32&,
    out_srv_port: u16&,
    audit:        InteropTlsAudit&,
) -> bool {
    var alpn_wire: u8[..32]  = [];
    var cli_tp:    u8[..512] = [];
    var x_priv:    u8[32]    = [0; 32];
    defer core::secure_zeroize_32(x_priv);
    guard build_interop_alpn("chacha20", alpn_wire)
        && build_interop_tp(false, scid, "", "", cli_tp)
        && core::csprng_fill(audit.client_random[..])
        && core::csprng_fill(x_priv[..]) else {
        return false;
    }
    let x_pub = core::x25519_base_scalarmult(x_priv);
    var ch_msg: u8[..4096] = [];
    guard build_chacha_client_hello(audit.client_random, x_pub, alpn_wire[..], cli_tp[..], ch_msg) else {
        return false;
    }

    var rx: u8[4096] = [0; 4096];
    let n = send_client_ch_and_wait(
        sock, host, port, cli, cur_dcid[..], scid, "", ch_msg[..], rx[..], out_srv_ip, out_srv_port,
    );
    guard n > 0 && n <= rx.len else { return false; }

    var tr_ctx = core::Sha256Ctx { .. };
    defer core::zeroize_sha256_ctx(tr_ctx);
    var ks, ok_ks = tls_internal::ks_init(rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256);
    defer tls_internal::ks_zeroize(ks);
    guard ok_ks
        && client_chacha_derive_and_install_hs(
            cli, rx[..n], ch_msg[..], x_priv, scid.len as u8, out_srv_cid, ks, tr_ctx,
        ) else {
            return false;
        }

    var ack = quic::AckFrame { .. };
    var cfin_msg: u8[..128] = [];
    for _ in 32 {
        let nr = net::udp_recvfrom(sock, rx[..], 3000, out_srv_ip, out_srv_port);
        guard nr > 0 && nr <= rx.len else {
            write_stderr("CC20_ERR: hs_rx_timeout\n");
            return false;
        }
        let res_hs = quic::process_datagram(cli, rx[..nr], 2200, ack);
        if !res_hs.handled { continue; }
        if verify_and_finish_chacha_hs(cli, ks, tr_ctx, trust_pem, audit, cfin_msg) {
            cli.handshake_crypto.buf.clear();
            let udp_tr = net::Transport.Udp { fd: sock, peer_ip4: out_srv_ip, peer_port: out_srv_port };
            var hs_pn: u64 = 0;
            return send_crypto_stream_packets(
                udp_tr, cli.tx_handshake_space, quic::QuicHeaderType.Handshake,
                out_srv_cid[..], scid, "", hs_pn, cfin_msg[..], false,
            );
        }
    }
    write_stderr("CC20_ERR: hs_loop_failed\n");
    return false;
}

fn client_build_request_payload(
    testcase: const u8[:],
    filename: const u8[:],
    out:      u8[..1024]&,
) -> bool {
    out.clear();
    if testcase == "handshake" {
        return out.try_append("HANDSHAKE_PING");
    }
    if testcase == "http3" {
        let h3_settings = rfc::H3Settings { .. };
        var h3_cli = http3::new_client_connection(h3_settings);
        let sid, ok_s = http3::open_request_stream(h3_cli);
        guard ok_s else { return false; }
        var req_path: u8[..256] = [];
        guard req_path.try_push('/') && req_path.try_append(filename.trim_start_byte('/')) else {
            return false;
        }
        let empty_hdrs = http::HeaderMap { .. };
        return http3::send_request_headers(
            h3_cli, sid, "GET", "https", "127.0.0.1", req_path[..], empty_hdrs, true, out,
        );
    }
    return out.try_append(filename);
}

fn client_recv_1rtt_stream(
    sock:     i64,
    udp_tr:   net::Transport,
    cli:      quic::QuicConnection&,
    srv_cid:  const u8[:],
    tx_pn:    u64&,
    out_data: u8[>..]&,
) -> bool {
    out_data.clear();
    var rx_buf:    u8[4096]    = [0; 4096];
    var plain_buf: u8[..16384] = [];
    var ack = quic::AckFrame { .. };
    var htype = quic::QuicHeaderType.Initial;
    var p_ip: u32 = 0;
    var p_pt: u16 = 0;

    for _ in 4096 {
        let n = net::udp_recvfrom(sock, rx_buf[..], 3000, p_ip, p_pt);
        guard n > 0 && n <= rx_buf.len else {
            write_stderr("CLI_ERR: stream_rx_timeout\n");
            return false;
        }
        let consumed, res = quic::process_coalesced_packet(cli, rx_buf[..n], n, 3000, ack, plain_buf, htype);
        guard consumed > 0 && res.handled && htype == quic::QuicHeaderType.OneRtt else {
            write_stderr("CLI_ERR: stream_rx_decrypt_failed\n");
            return false;
        }
        var fidx: i64 = 0;
        var stream_fin = false;
        var saw_stream = false;
        while fidx < plain_buf.len {
            let frame, ok_f = quic::decode_frame_cursor(plain_buf[..], fidx);
            guard ok_f else {
                write_stderr("CLI_ERR: stream_frame_decode_failed\n");
                return false;
            }
            if frame.frame_type == quic::QuicFrameType.Stream {
                saw_stream = true;
                out_data.append(frame.payload);
                if frame.fin { stream_fin = true; }
            }
        }
        if saw_stream {
            guard send_1rtt_ack_pkt(udp_tr, cli, srv_cid, tx_pn, ack.largest_acked) else { return false; }
        }
        if stream_fin { return true; }
    }
    return false;
}

fn client_finalize_and_report(
    testcase: const u8[:],
    dl_dir:   const u8[:],
    filename: const u8[:],
    cli:      const quic::QuicConnection&,
    raw_rx:   const u8[:],
    audit:    const InteropTlsAudit&,
) -> i32 {
    var body_buf: u8[>..] = [];
    if testcase == "http3" {
        guard decode_h3_response_stream(raw_rx, body_buf) else {
            print("INTEROP_FAIL\t", testcase, "\th3_decode_failed\n");
            return 1;
        }
    } else {
        body_buf.append(raw_rx);
    }
    let flips = cli.app_space.key_update_count;
    if testcase == "keyupdate" && flips == 0 {
        print("INTEROP_FAIL\t", testcase, "\tno_key_phase_flip\n");
        return 1;
    }
    if testcase != "handshake" && dl_dir.len > 0 && filename.len > 0 {
        var out_path: u8[..512] = [];
        guard join_dir_file(dl_dir, filename, out_path) && write_file_atomic(out_path[..], body_buf[..]) else {
            print("INTEROP_FAIL\t", testcase, "\twrite_failed\n");
            return 1;
        }
    }
    let digest = core::sha256(body_buf[..]);
    var sha_hex: u8[..68] = [];
    let _ = append_hex_bytes(digest[..], sha_hex);
    print(
        "INTEROP_OK\t", testcase, "\t", filename, "\t", body_buf.len,
        "\t", sha_hex[..], "\t", flips, "\t", audit.cipher, "\n",
    );
    return 0;
}

fn run_interop_client(
    host:        const u8[:],
    port:        u16,
    dl_dir:      const u8[:],
    testcase:    const u8[:],
    filename:    const u8[:],
    keylog_path: const u8[:],
) -> i32 {
    let sock = net::udp_bind("0.0.0.0", 0);
    guard sock > 0 else {
        print("INTEROP_FAIL\t", testcase, "\tbind_failed\n");
        return 1;
    }
    defer net::tcp_close(sock);

    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    init_interop_credentials(cert_pem, key_pem);

    let scid: const u8[:] = "\x88\x77\x66\x55\x44\x33\x22\x11";
    var cur_dcid: u8[..20] = [];
    guard cur_dcid.try_set("\x11\x22\x33\x44\x55\x66\x77\x88") else { return 1; }
    var cli = quic::new_client_connection(cur_dcid[..], scid);
    guard quic::install_initial_keys(cli, cur_dcid[..], rfc::QUIC_VERSION_1) else { return 1; }

    var srv_cid:  u8[..20] = [];
    var srv_ip:   u32      = 0;
    var srv_port: u16      = 0;
    var audit = InteropTlsAudit { .. };
    defer zeroize_interop_audit(audit);

    let ok_hs = if testcase == "chacha20" {
        client_drive_chacha20_tls(
            sock, host, port, cert_pem[..], scid, cur_dcid, cli, srv_cid, srv_ip, srv_port, audit,
        )
    } else {
        client_drive_standard_tls(
            sock, host, port, testcase, cert_pem[..], scid, cur_dcid, cli, srv_cid, srv_ip, srv_port, audit,
        )
    };
    guard ok_hs else {
        print("INTEROP_FAIL\t", testcase, "\thandshake_failed\n");
        return 1;
    }
    cli.state = quic::QuicConnState.Established;
    cli.stream_table.remote_max_streams_bidi = 16;
    cli.stream_table.has_remote_max_streams_bidi = true;
    cli.stream_table.remote_max_streams_uni = 16;
    cli.stream_table.has_remote_max_streams_uni = true;
    let sid, _, ok_st = quic::open_local_stream(cli.stream_table, true, cli.flow_ctrl.local_window_size);
    guard ok_st && sid == 0 else {
        print("INTEROP_FAIL\t", testcase, "\tstream_open_failed\n");
        return 1;
    }
    write_sslkeylogfile(keylog_path, audit);

    let udp_tr = net::Transport.Udp { fd: sock, peer_ip4: srv_ip, peer_port: srv_port };
    var req_buf: u8[..1024] = [];
    guard client_build_request_payload(testcase, filename, req_buf) else {
        print("INTEROP_FAIL\t", testcase, "\treq_build_failed\n");
        return 1;
    }
    var tx_pn: u64 = 0;
    guard send_1rtt_stream_pkt(udp_tr, cli, srv_cid[..], tx_pn, 0, 0, req_buf[..], true) else {
        print("INTEROP_FAIL\t", testcase, "\treq_send_failed\n");
        return 1;
    }

    var raw_rx: u8[>..] = [];
    guard client_recv_1rtt_stream(sock, udp_tr, cli, srv_cid[..], tx_pn, raw_rx) else {
        print("INTEROP_FAIL\t", testcase, "\trecv_failed\n");
        return 1;
    }
    return client_finalize_and_report(testcase, dl_dir, filename, cli, raw_rx[..], audit);
}

// ---- h3spec Framing & Stream Probes ---------------------------------------

fn emit_probe(name: const u8[:], ok: bool, err_code: u64) {
    print("H3SPEC_PROBE\t", name, "\t", if ok { "PASS" } else { "FAIL" }, "\t", err_code, "\n");
}

fn probe_h3_control_and_stream_creation(settings: const rfc::H3Settings&) {
    var c1 = http3::new_server_connection(settings);
    var ctrl: u8[..64] = [];
    let _ = rfc::encode_varint(rfc::H3_STREAM_CONTROL, ctrl);
    let _ = http3::encode_settings_frame(ctrl, settings);
    let e1a = http3::handle_stream_data(c1, 2, false, ctrl[..], false);
    let e1b = http3::handle_stream_data(c1, 6, false, ctrl[..], false);
    emit_probe("duplicate_control_stream", e1a == rfc::H3_ERR_NO_ERROR && e1b == rfc::H3_ERR_STREAM_CREATION, e1b);

    var c2 = http3::new_server_connection(settings);
    var qenc: u8[..8] = [];
    let _ = rfc::encode_varint(rfc::H3_STREAM_QPACK_ENCODER, qenc);
    let e2a = http3::handle_stream_data(c2, 6, false, qenc[..], false);
    let e2b = http3::handle_stream_data(c2, 10, false, qenc[..], false);
    emit_probe("duplicate_qpack_encoder_stream", e2a == rfc::H3_ERR_NO_ERROR && e2b == rfc::H3_ERR_STREAM_CREATION, e2b);

    var c3 = http3::new_server_connection(settings);
    let e3 = http3::handle_stream_data(c3, 2, false, ctrl[..], true);
    emit_probe("closed_critical_control_stream", e3 == rfc::H3_ERR_CLOSED_CRITICAL_STREAM, e3);

    var c4 = http3::new_server_connection(settings);
    var no_set: u8[..32] = [];
    let _ = rfc::encode_varint(rfc::H3_STREAM_CONTROL, no_set);
    let _ = http3::encode_goaway_frame(no_set, 0);
    let e4 = http3::handle_stream_data(c4, 2, false, no_set[..], false);
    emit_probe("missing_initial_settings", e4 == rfc::H3_ERR_MISSING_SETTINGS, e4);
}

fn probe_h3_framing_and_grease(settings: const rfc::H3Settings&) {
    let bad_set_pay: u8[2] = [0x02, 0x01];
    let _, e5 = http3::parse_settings_frame(bad_set_pay[..]);
    emit_probe("forbidden_h2_settings_id", e5 == rfc::H3_ERR_SETTINGS_ERROR, e5);

    var c6 = http3::new_server_connection(settings);
    var data_only: u8[..32] = [];
    let _ = http3::encode_data_frame(data_only, "early");
    let e6 = http3::handle_stream_data(c6, 0, true, data_only[..], true);
    emit_probe("data_before_headers", e6 == rfc::H3_ERR_FRAME_UNEXPECTED, e6);

    var c7 = http3::new_server_connection(settings);
    var res_f: u8[..16] = [];
    let _ = http3::encode_frame_header(res_f, 0x06, 0);
    let e7 = http3::handle_stream_data(c7, 0, true, res_f[..], false);
    emit_probe("h2_reserved_frame_type", e7 == rfc::H3_ERR_FRAME_UNEXPECTED, e7);

    let trunc_v: u8[2] = [0x01, 0x40];
    let _, ok_v = http3::parse_frame_header(trunc_v[..], 0);
    emit_probe("malformed_varint_frame_header", !ok_v, if ok_v { 0 } else { rfc::H3_ERR_FRAME_ERROR });

    var c9 = http3::new_server_connection(settings);
    var grease_uni: u8[..16] = [];
    let _ = rfc::encode_varint(0x21, grease_uni);
    let _ = grease_uni.try_append("grease");
    let e9a = http3::handle_stream_data(c9, 14, false, grease_uni[..], true);
    var ctrl_g: u8[..64] = [];
    let _ = rfc::encode_varint(rfc::H3_STREAM_CONTROL, ctrl_g);
    let _ = http3::encode_settings_frame(ctrl_g, settings);
    let _ = http3::encode_frame_header(ctrl_g, 0x21, 0);
    let e9b = http3::handle_stream_data(c9, 2, false, ctrl_g[..], false);
    emit_probe("unknown_grease_tolerance", e9a == rfc::H3_ERR_NO_ERROR && e9b == rfc::H3_ERR_NO_ERROR, e9b);
}

fn dispatch_server_cli(a: u8[:][:]) -> i32 {
    guard a.len >= 5 else { return 2; }
    let port_u, ok_p = a[2].parse_u64_dec();
    guard ok_p && port_u <= 65535 else { return 2; }
    let keylog = if a.len >= 6 { a[5] } else { "" };
    return run_interop_server(port_u as u16, a[3], a[4], keylog);
}

fn dispatch_client_cli(a: u8[:][:]) -> i32 {
    guard a.len >= 7 else { return 2; }
    let port_u, ok_p = a[3].parse_u64_dec();
    guard ok_p && port_u > 0 && port_u <= 65535 else { return 2; }
    let keylog = if a.len >= 8 { a[7] } else { "" };
    return run_interop_client(a[2], port_u as u16, a[4], a[5], a[6], keylog);
}

fn main() {
    let a = args();
    guard a.len >= 2 else {
        print("USAGE: endpoint <server|client|h3spec-probe> ...\n");
        exit(2);
    }
    if a[1] == "h3spec-probe" {
        let settings = rfc::H3Settings { .. };
        probe_h3_control_and_stream_creation(settings);
        probe_h3_framing_and_grease(settings);
        return;
    }
    if a[1] == "server" { exit(dispatch_server_cli(a[..])); }
    if a[1] == "client" { exit(dispatch_client_cli(a[..])); }
    print("ERR:UNKNOWN_MODE\n");
    exit(2);
}
