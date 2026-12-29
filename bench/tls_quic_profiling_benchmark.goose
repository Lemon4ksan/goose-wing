// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// TLS 1.3 and QUIC Transport Hardware Cycle Profiling Suite.
// Covers `tls/record*`, `tls/x509*`, `tls/key_schedule*`, `tls/backend*`, and `quic/{packet,AckFrame}*`.
//
// RUN: goose build --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

const CERT_NOW_SEC: i64 = 1735689600;

fn pump_pure_tls_wire(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&, wire: u8[:]) -> i64 {
    var total: i64 = 0;
    loop {
        let n, st_d = tls::tls_endpoint_drain_wire(src, wire);
        assert(st_d == tls::TlsBackendStatus.Ok);
        guard n > 0 else { break; }
        let fed, st_f = tls::tls_endpoint_feed_wire(dst, wire[..n]);
        assert(st_f == tls::TlsBackendStatus.Ok && fed == n);
        total += n;
    }
    return total;
}

fn step_pure_tls_handshake_once(
    cli_cfg: const tls::TlsBackendConfig&,
    srv_cfg: const tls::TlsBackendConfig&,
    wire:    u8[:],
    rx_buf:  u8[:],
    msg:     const u8[:],
) -> u64 {
    var cli_ep, cli_st = tls::tls_endpoint_open(cli_cfg);
    var srv_ep, srv_st = tls::tls_endpoint_open(srv_cfg);
    assert(cli_st == tls::TlsBackendStatus.Ok && srv_st == tls::TlsBackendStatus.Ok);
    defer {
        tls::tls_endpoint_close(cli_ep);
        tls::tls_endpoint_close(srv_ep);
    };

    var moved: i64 = 0;
    for _ in 8 {
        let cs = tls::tls_endpoint_step_handshake(cli_ep);
        assert(cs == tls::TlsBackendStatus.Ok || cs == tls::TlsBackendStatus.WantRead);
        moved += pump_pure_tls_wire(cli_ep, srv_ep, wire);
        let ss = tls::tls_endpoint_step_handshake(srv_ep);
        assert(ss == tls::TlsBackendStatus.Ok || ss == tls::TlsBackendStatus.WantRead);
        moved += pump_pure_tls_wire(srv_ep, cli_ep, wire);
        if tls::tls_endpoint_is_established(cli_ep) && tls::tls_endpoint_is_established(srv_ep) {
            break;
        }
    }
    assert(tls::tls_endpoint_is_established(cli_ep) && tls::tls_endpoint_is_established(srv_ep));

    let wc, st_wc = tls::tls_endpoint_write_app(cli_ep, msg);
    assert(st_wc == tls::TlsBackendStatus.Ok && wc == msg.len);
    moved += pump_pure_tls_wire(cli_ep, srv_ep, wire);
    let rs, st_rs = tls::tls_endpoint_read_app(srv_ep, rx_buf);
    assert(st_rs == tls::TlsBackendStatus.Ok && rs == msg.len && rx_buf[..rs] == msg);
    return (moved + rs) as u64;
}

fn bench_tls_record_aes128_seal_open(suite: lit::BenchSuite&) {
    lit::bench(suite, "TLS_Record_AES128_Seal_Open_1K") { b =>
        let key: u8[16] = [0x2B; 16];
        let iv:  u8[12] = [0x17; 12];
        var plain:   u8[1024] = [0; 1024];
        var ct_buf:  u8[1046] = [0; 1046];
        var dec_buf: u8[1046] = [0; 1046];
        for i in 1024 { plain[i] = ((i * 13 + 5) & 0xFF) as u8; }

        var seq:      u64 = 1;
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 1024);
        lit::bench_reset_timer(b);
        for k in b.n {
            plain[k & 1023] = ((k + 1) & 0xFF) as u8;
            let ct_len, s_alert, ok_s = tls::record_seal_aes128_gcm_into(
                key,
                iv,
                seq,
                rfc::TLS_CONTENT_APPLICATION_DATA,
                plain[..],
                ct_buf[..],
            );
            assert(ok_s && s_alert == tls::Alert.CloseNotify && ct_len == 1046);
            let dec_len, inner_t, d_alert, ok_d = tls::record_decrypt_aes128_gcm_into(
                key,
                iv,
                seq,
                ct_buf[..5],
                ct_buf[5..ct_len],
                dec_buf[..],
            );
            assert(ok_d && d_alert == tls::Alert.CloseNotify && dec_len == 1024);
            assert(inner_t == rfc::TLS_CONTENT_APPLICATION_DATA);
            checksum += (ct_len as u64) + (dec_buf[k & 1023] as u64);
            seq += 1;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_tls_x509_cert_parse_verify(suite: lit::BenchSuite&) {
    lit::bench(suite, "TLS_X509_Cert_Parse_Verify") { b =>
        let seed0: u8[32] = [0x5A; 32];
        let seed1: u8[32] = [0x7C; 32];
        var cert0: u8[..2048] = [];
        var cert1: u8[..2048] = [];
        assert(tls::build_test_ed25519_cert_der(seed0, "localhost", "localhost", "127.0.0.1", cert0));
        assert(tls::build_test_ed25519_cert_der(
            seed1,
            "api.example.com",
            "api.example.com",
            "127.0.0.1",
            cert1,
        ));

        var store = tls::TrustAnchorStore { .. };
        assert(tls::add_trust_anchor_cert_der(store, cert0[..]));
        assert(tls::add_trust_anchor_cert_der(store, cert1[..]));

        var parsed = tls::ParsedCert { .. };
        var sans:      tls::SanEntry[..16]  = [];
        var chain:     tls::ParsedCert[..8] = [];
        var raw_chain: const u8[:][..8]     = [];
        var checksum:  u64                  = 0;

        lit::bench_set_bytes(b, cert0.len);
        lit::bench_reset_timer(b);
        for k in b.n {
            let pick = (k ^ (checksum as i64)) & 1;
            let raw_der = if pick == 0 { cert0[..] } else { cert1[..] };
            let host = if pick == 0 { "localhost" } else { "api.example.com" };
            assert(tls::parse_x509_certificate(raw_der, parsed));
            sans.clear();
            assert(tls::get_cert_san_extension(parsed, raw_der, sans));
            assert(tls::match_any_san(sans, host));
            chain.clear();
            raw_chain.clear();
            assert(chain.try_push(parsed) && raw_chain.try_push(raw_der));
            assert(tls::verify_certificate_chain(chain, raw_chain, store, CERT_NOW_SEC) == tls::Alert.CloseNotify);
            checksum += (parsed.raw_len as u64) + (sans.len as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_tls_key_schedule_derive(suite: lit::BenchSuite&) {
    lit::bench(suite, "TLS_KeySchedule_Derive_13") { b =>
        var ecdhe:   u8[32] = [0x42; 32];
        var ch_hash: u8[32] = [0x55; 32];
        let hs_hash:  u8[32] = [0xAA; 32];
        let fin_hash: u8[32] = [0xBB; 32];
        var app_key:  u8[16] = [0; 16];
        var app_iv:   u8[12] = [0; 12];
        var hp_key:   u8[16] = [0; 16];
        var vdata:    u8[32] = [0; 32];
        var checksum: u64    = 0;

        lit::bench_set_bytes(b, 32);
        lit::bench_reset_timer(b);
        for k in b.n {
            ecdhe[k & 31] = (((k + 7) | 1) & 0xFF) as u8;
            ch_hash[k & 31] = ((k + 19) & 0xFF) as u8;
            var ks, ok_i = tls_internal::ks_init(rfc::TLS_CIPHER_AES_128_GCM_SHA256);
            assert(ok_i && tls_internal::ks_init_early_secret(ks, []));
            assert(tls_internal::ks_advance_to_handshake(ks, ecdhe[..]));
            assert(tls_internal::ks_derive_handshake_traffic(ks, ch_hash[..]));
            assert(tls_internal::ks_advance_to_master(ks, hs_hash[..]));
            assert(tls_internal::ks_advance_to_resumption(ks, fin_hash[..]));
            assert(tls_internal::ks_derive_key_iv(ks.hash_id, ks.client_ap_traffic[..32], 16, app_key[..], app_iv));
            assert(tls_internal::ks_derive_quic_hp_key(ks.hash_id, ks.client_ap_traffic[..32], 16, hp_key[..]));
            assert(tls_internal::ks_compute_finished_verify_data(
                ks.hash_id,
                ks.hash_len,
                ks.client_hs_traffic[..32],
                hs_hash[..],
                vdata[..],
            ));
            checksum += (app_key[0] as u64) + (hp_key[1] as u64) + (vdata[2] as u64) + 1;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_tls_pure_handshake_full(suite: lit::BenchSuite&) {
    lit::bench(suite, "TLS_Pure_Handshake_Full") { b =>
        let seed: u8[32] = [0x5A; 32];
        var cert_der: u8[..2048] = [];
        assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));
        let trust, ok_ts = tls::trust_store_alloc();
        assert(ok_ts);
        defer tls::trust_store_release(trust);
        assert(tls::trust_store_add_cert_der(trust, cert_der[..]));

        let alpn_wire: u8[12] = [2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'];
        var cli_cfg = tls::TlsBackendConfig {
            kind:                 tls::TlsBackendKind.PureGoose,
            is_server:            false,
            insecure_skip_verify: false,
            trust_store:          trust,
            ..
        };
        assert(cli_cfg.server_name.try_set("localhost"));
        assert(cli_cfg.alpn_wire.try_set(alpn_wire[..]));

        var srv_cfg = tls::TlsBackendConfig {
            kind:      tls::TlsBackendKind.PureGoose,
            is_server: true,
            priv_seed: seed,
            ..
        };
        assert(srv_cfg.cert_der.try_set(cert_der[..]));
        assert(srv_cfg.alpn_wire.try_set(alpn_wire[..]));

        var wire:     u8[16384] = [0; 16384];
        var rx_buf:   u8[256]   = [0; 256];
        var msg:      u8[64]    = ['P'; 64];
        var checksum: u64       = 0;

        lit::bench_set_bytes(b, 64);
        lit::bench_reset_timer(b);
        for k in b.n {
            msg[k & 63] = ((k + 3) & 0xFF) as u8;
            checksum += step_pure_tls_handshake_once(cli_cfg, srv_cfg, wire[..], rx_buf[..], msg[..]);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_quic_packet_header_protect(suite: lit::BenchSuite&) {
    lit::bench(suite, "QUIC_Packet_Header_Protect") { b =>
        let hp_key: u8[16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        var sample_payload: u8[66]    = [0xA5; 66];
        var pkt:            u8[..128] = [];
        var samples:        u8[16][1] = [[0; 16]];
        var masks:          u8[5][1]  = [[0; 5]];

        var hdr = quic::QuicHeader {
            header_type:    quic::QuicHeaderType.Initial,
            version:        rfc::QUIC_VERSION_1,
            payload_length: 68,
            packet_number:  1,
            ..
        };
        assert(hdr.dcid.try_set("dcid1234") && hdr.scid.try_set("scid5678"));

        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 96);
        lit::bench_reset_timer(b);
        for k in b.n {
            hdr.packet_number = ((k + 1) as u64) & 0x3FFF;
            sample_payload[k & 63] = ((k + 11) & 0xFF) as u8;
            pkt.clear();
            assert(quic::encode_header(hdr, 2, pkt));
            let pn_off = (pkt.len - 2) as u32;
            assert(pkt.try_append(sample_payload[..]));
            let s_off = (pn_off as i64) + 4;
            for i in 16 { samples[0][i] = pkt[s_off + i]; }
            let n_m = quic::compute_hp_masks_batch(
                rfc::TLS_CIPHER_AES_128_GCM_SHA256,
                hp_key[..],
                samples[..],
                masks[..],
            );
            assert(n_m == 1);
            quic::apply_header_protection(pkt[..], pn_off, 2, masks[0]);
            let unm_len, trunc_pn = quic::remove_header_protection(pkt[..], pn_off, masks[0]);
            let parsed, ok_p = quic::parse_header(pkt[..], 8);
            let full_pn, ok_pn = quic::decode_packet_number_checked(0, trunc_pn, unm_len);
            assert(ok_p && ok_pn && unm_len == 2 && full_pn == hdr.packet_number);
            checksum += full_pn + (parsed.header_len as u64) + 1;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_quic_ack_frame_roundtrip(suite: lit::BenchSuite&) {
    lit::bench(suite, "QUIC_Ack_Frame_Roundtrip") { b =>
        var ranges: quic::AckInterval[..64] = [];
        for i in 8 {
            let top = (1000 - i * 20) as u64;
            assert(ranges.try_push(quic::AckInterval { smallest: top, largest: top + 15 }));
        }
        var wire:     u8[..128] = [];
        var checksum: u64       = 0;

        lit::bench_set_bytes(b, 32);
        lit::bench_reset_timer(b);
        for k in b.n {
            let delta = (k & 15) as u64;
            ranges[0].largest = 1015 + delta;
            let ack, ok_b = quic::build_ack_frame(ranges, 40 + ((k & 31) as u64), false);
            assert(ok_b);
            wire.clear();
            assert(quic::encode_ack_frame(ack, wire));
            let dec, consumed, ok_d = quic::decode_ack_frame(wire[..], 0);
            assert(ok_d && consumed == (wire.len as u64) && dec.largest_acked == ranges[0].largest);
            checksum += consumed + dec.first_ack_range;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn main() {
    var suite = lit::new_bench_suite("WingTLSQuic", 150);
    bench_tls_record_aes128_seal_open(suite);
    bench_tls_x509_cert_parse_verify(suite);
    bench_tls_key_schedule_derive(suite);
    bench_tls_pure_handshake_full(suite);
    bench_quic_packet_header_protect(suite);
    bench_quic_ack_frame_roundtrip(suite);
    lit::finish_bench_suite(suite);
}
