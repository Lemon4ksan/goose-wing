// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of wing_spar end-to-end DST harness across H2, ProxyBridge, and H1.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: SPAR_DST_S1_MUX_OK
// CHECK: SPAR_DST_S2_SPLIT1_OK
// CHECK: SPAR_DST_S3_JITTER_OK
// CHECK: SPAR_DST_S4_SLOWLORIS_OK
// CHECK: SPAR_DST_S5_RAPID_RESET_OK
// CHECK: SPAR_DST_S6_SMUGGLE_CLTE_OK
// CHECK: SPAR_DST_S7_H2_TRAILERS_OK
// CHECK: SPAR_DST_S8_HPACK_SIZE_UPDATE_OK
// CHECK: SPAR_DST_S9_MOLT_NEST_OK
// CHECK: SPAR_DST_S9B_AUTH_HOST_OK
// CHECK: SPAR_DST_S9C_H2_SEC_OK
// CHECK: SPAR_DST_S9D_H1_1XX_OK
// CHECK: SPAR_DST_S9E_HPACK_PROXY_OK
// CHECK: SPAR_DST_S9F_PROXY_FLOW_RST_OK
// CHECK: SPAR_DST_S10_AIRBRAKE_GCRA_OK
// CHECK: SPAR_DST_S11_H1_HEAD_OK
// CHECK: SPAR_DST_S12_H2_RESP_META_OK
// CHECK: SPAR_DST_S13_H1_CHUNK_EXT_OK
// CHECK: SPAR_DST_S14_H1_CONNECT_TUNNEL_OK
// CHECK: SPAR_DST_S15_H2_BODYLESS_DATA_OK
// CHECK: SPAR_DST_S16_H2_CONNECT_INTERIM_OK
// CHECK: SPAR_DST_ALL_OK

import std;
import wing_spar from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";

namespace core = wing_core;
namespace spar = wing_spar;

const DST_BASE_NS: u64 = 1000000000;

fn copy_send_eff(eff: spar::Effect, dst: u8[:]) -> i64, bool {
    var n: i64 = 0;
    var ok = false;
    match eff {
        Send s => {
            if s.data.len <= dst.len {
                if s.data.len > 0 { dst[..s.data.len].copy_from(s.data); }
                n = s.data.len;
                ok = true;
            }
        },
        _ => {},
    };
    return n, ok;
}

fn h2_pair_handshake(cli: spar::H2Conn&, srv: spar::H2Conn&, out: u8[:]) -> bool {
    var c2s: u8[256] = [0; 256];
    var s2c: u8[256] = [0; 256];
    var ack: u8[32]  = [0; 32];
    var c:   i64     = 0;
    let c0, ok0 = copy_send_eff(
        spar::h2_step(cli, spar::Input.Flush, c, out, DST_BASE_NS), c2s[..],
    );
    guard ok0 && c0 == 63 else { return false; }
    let s0, oks0 = copy_send_eff(
        spar::h2_step(srv, spar::Input.Bytes { data: c2s[..c0], eof: false }, c, out, DST_BASE_NS),
        s2c[..],
    );
    guard oks0 && c == 24 && s0 == 39 else { return false; }
    let s1, oks1 = copy_send_eff(
        spar::h2_step(
            srv, spar::Input.Bytes { data: c2s[24..c0], eof: false }, c, out, DST_BASE_NS,
        ),
        s2c[s0..],
    );
    guard oks1 && c == 39 && s1 == 9 else { return false; }
    let a0, oka0 = copy_send_eff(
        spar::h2_step(cli, spar::Input.Bytes { data: s2c[..48], eof: false }, c, out, DST_BASE_NS),
        ack[..],
    );
    guard oka0 && c == 39 && a0 == 9 else { return false; }
    let _ = spar::h2_step(
        cli, spar::Input.Bytes { data: s2c[39..48], eof: false }, c, out, DST_BASE_NS,
    );
    guard c == 9 else { return false; }
    let _ = spar::h2_step(
        srv, spar::Input.Bytes { data: ack[..9], eof: false }, c, out, DST_BASE_NS,
    );
    return c == 9 && cli.preface == spar::H2PrefaceState.Ready &&
        srv.preface == spar::H2PrefaceState.Ready;
}

fn header_matches(view: const spar::QuillView&, name: const u8[:], val: const u8[:]) -> bool {
    for e in view.entries {
        if spar::quill_name(view, e) == name && spar::quill_val(view, e) == val {
            return true;
        }
    }
    return false;
}

fn is_headers_match(ev: spar::HttpEvent, sid: u32, name: const u8[:], val: const u8[:]) -> bool {
    return match ev {
        Headers h => h.stream_id == sid && (name.len == 0 || header_matches(h.head, name, val)),
        _ => false,
    };
}

fn is_trailers_match(ev: spar::HttpEvent, sid: u32, name: const u8[:], val: const u8[:]) -> bool {
    return match ev {
        Trailers tr => tr.stream_id == sid &&
            (tr.trailers.msg_flags & spar::QUILL_MSG_IS_TRAILER) != 0 &&
            tr.trailers.entries.len == 1 && header_matches(tr.trailers, name, val),
        _ => false,
    };
}

fn is_rst_proto_err(eff: spar::Effect, sid: u32) -> bool {
    return match eff {
        Send s => s.data.len == 13 &&
            s.data[3] == spar::H2_FRAME_RST_STREAM &&
            s.data[5] == 0 && s.data[6] == 0 && s.data[7] == 0 && s.data[8] == (sid as u8) &&
            s.data[9] == 0 && s.data[10] == 0 && s.data[11] == 0 &&
            s.data[12] == (spar::H2_ERR_PROTOCOL_ERROR as u8),
        _ => false,
    };
}

fn cli_encode_req(
    cli:    spar::H2Conn&,
    sid:    u32,
    method: const u8[:],
    path:   const u8[:],
    end_s:  bool,
    x_name: const u8[:],
    x_val:  const u8[:],
    wire:   u8[:],
    out:    u8[:],
) -> i64, bool {
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    let _, ok_b = spar::tunnel_build_req(q, sc, method, path, "", false);
    guard ok_b else { return 0, false; }
    if x_name.len > 0 {
        guard spar::tunnel_push_hdr(q, sc, x_name, x_val, true) else { return 0, false; }
    }
    let view = spar::quill_view(q, "", sc[..]);
    var c: i64 = 0;
    let eff = spar::h2_step(
        cli, spar::Input.SendHead { stream_id: sid, view: view, end_stream: end_s }, c, out,
        DST_BASE_NS,
    );
    return copy_send_eff(eff, wire);
}

fn srv_expect_headers(
    srv:    spar::H2Conn&,
    wire:   const u8[:],
    sid:    u32,
    x_name: const u8[:],
    x_val:  const u8[:],
    out:    u8[:],
) -> bool {
    var c: i64 = 0;
    let eff = spar::h2_step(
        srv, spar::Input.Bytes { data: wire, eof: false }, c, out, DST_BASE_NS,
    );
    let ok = match eff {
        Deliver d => is_headers_match(d.ev, sid, x_name, x_val),
        _ => false,
    };
    return ok && c == wire.len;
}

// Scenario 7: valid H2 request trailers deliver HttpEvent.Trailers; pseudo and disallowed
// fields in trailers elicit RST_STREAM(PROTOCOL_ERROR).
fn test_s7_h2_trailers() -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var out:  u8[20480] = [0; 20480];
    var wire: u8[256]   = [0; 256];
    guard h2_pair_handshake(cli, srv, out[..]) else { return false; }

    let n1, ok1 = cli_encode_req(cli, 1, "POST", "/t", false, "", "", wire[..], out[..]);
    guard ok1 && srv_expect_headers(srv, wire[..n1], 1, "", "", out[..]) else { return false; }
    var tq = spar::Quill { .. };
    var tsc: u8[..16384] = [];
    tq.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    guard spar::tunnel_push_hdr(tq, tsc, "x-checksum", "abc123", true) else { return false; }
    let tv = spar::quill_view(tq, "", tsc[..]);
    var c: i64 = 0;
    let nt, okt = copy_send_eff(
        spar::h2_step(
            cli, spar::Input.SendHead { stream_id: 1, view: tv, end_stream: true }, c, out[..],
            DST_BASE_NS,
        ),
        wire[..],
    );
    guard okt else { return false; }
    let teff = spar::h2_step(
        srv, spar::Input.Bytes { data: wire[..nt], eof: false }, c, out[..], DST_BASE_NS,
    );
    let tr_ok = match teff {
        Deliver d => is_trailers_match(d.ev, 1, "x-checksum", "abc123"),
        _ => false,
    };
    guard tr_ok && c == nt else { return false; }

    let n3, ok3 = cli_encode_req(cli, 3, "POST", "/bad", false, "", "", wire[..], out[..]);
    guard ok3 && srv_expect_headers(srv, wire[..n3], 3, "", "", out[..]) else { return false; }
    let ok_h3 = spar::h2_write_frame_hdr(
        wire[..], 0, 1, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 3,
    );
    guard ok_h3 else { return false; }
    wire[9] = 0x88; // RFC 7541 Appendix A index 8 = :status: 200 (forbidden in trailers)
    let e3 = spar::h2_step(
        srv, spar::Input.Bytes { data: wire[..10], eof: false }, c, out[..], DST_BASE_NS,
    );
    guard c == 10 && is_rst_proto_err(e3, 3) else { return false; }

    let n5, ok5 = cli_encode_req(cli, 5, "POST", "/cl", false, "", "", wire[..], out[..]);
    guard ok5 && srv_expect_headers(srv, wire[..n5], 5, "", "", out[..]) else { return false; }
    let ok_h5 = spar::h2_write_frame_hdr(
        wire[..], 0, 4, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 5,
    );
    guard ok_h5 else { return false; }
    wire[9] = 0x0F;
    wire[10] = 0x0D;
    wire[11] = 0x01;
    wire[12] = '0'; // literal without indexing: content-length (index 28) = "0"
    let e5 = spar::h2_step(
        srv, spar::Input.Bytes { data: wire[..13], eof: false }, c, out[..], DST_BASE_NS,
    );
    return c == 13 && is_rst_proto_err(e5, 5);
}

// Scenario 8: SETTINGS_HEADER_TABLE_SIZE shrink emits RFC 7541 001xxxxx prefix on the next
// encoded block, evicts oldest entry, clears the pending flag, and keeps enc/dec synced.
fn test_s8_hpack_size_update() -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var out:  u8[20480] = [0; 20480];
    var wire: u8[256]   = [0; 256];
    guard h2_pair_handshake(cli, srv, out[..]) else { return false; }

    let n1, ok1 = cli_encode_req(
        cli, 1, "GET", "/one", true, "x-custom", "alpha-value-1", wire[..], out[..],
    );
    guard ok1 && srv_expect_headers(srv, wire[..n1], 1, "x-custom", "alpha-value-1", out[..]) else {
        return false;
    }
    guard cli.hpack_enc.count == 2 && srv.hpack_dec.count == 2 &&
        cli.hpack_enc.used_bytes == 105 && srv.hpack_dec.used_bytes == 105 else {
        return false;
    }

    let ok_s = spar::h2_write_frame_hdr(
        wire[..], 0, 6, spar::H2_FRAME_SETTINGS, spar::H2_FLAG_NONE, 0,
    ) && spar::h2_write_setting(wire[..], 9, spar::H2_SET_HEADER_TABLE_SIZE, 64);
    guard ok_s else { return false; }
    var c: i64 = 0;
    let seff = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..15], eof: false }, c, out[..], DST_BASE_NS,
    );
    let acked = match seff {
        Send s => s.data.len == 9 && s.data[3] == spar::H2_FRAME_SETTINGS &&
            s.data[4] == spar::H2_FLAG_ACK,
        _ => false,
    };
    guard acked && c == 15 && cli.hpack_enc.size_upd_pend &&
        cli.hpack_enc.max_allowed == 64 && cli.hpack_enc.current_max == 64 &&
        cli.hpack_enc.min_pending == 64 &&
        cli.hpack_enc.count == 1 && cli.hpack_enc.used_bytes == 53 else {
        return false;
    }

    let n3, ok3 = cli_encode_req(
        cli, 3, "GET", "/two", true, "x-custom", "alpha-value-1", wire[..], out[..],
    );
    // RFC 7541 Section 6.3: 5-bit prefixed 64 encodes as [0x3F, 0x21] (00111111, 00100001).
    guard ok3 && n3 >= 11 && wire[9] == 0x3F && wire[10] == 0x21 &&
        !cli.hpack_enc.size_upd_pend else {
        return false;
    }
    guard srv_expect_headers(srv, wire[..n3], 3, "x-custom", "alpha-value-1", out[..]) else {
        return false;
    }
    guard srv.hpack_dec.current_max == 64 && srv.hpack_dec.count == 1 &&
        srv.hpack_dec.used_bytes == 53 && cli.hpack_enc.count == 1 &&
        cli.hpack_enc.used_bytes == 53 else {
        return false;
    }

    let n5, ok5 = cli_encode_req(cli, 5, "GET", "/three", true, "", "", wire[..], out[..]);
    guard ok5 && n5 >= 10 && (wire[9] & 0xE0) != 0x20 else { return false; }
    return srv_expect_headers(srv, wire[..n5], 5, "", "", out[..]);
}

// Scenario 9: Molt quarantine drain gate, Nest generational ABA rejection, and Airbrake bounds.
fn test_s9_molt_nest_airbrake() -> bool {
    var slots = [core::NestSlot<i64> { .. }; 2];
    var fs = core::NestFreeState { .. };
    let h0, ok0 = core::nest_acquire(slots[..], fs, 11);
    let h1, ok1 = core::nest_acquire(slots[..], fs, 22);
    let _, ok_full = core::nest_acquire(slots[..], fs, 33);
    guard ok0 && ok1 && !ok_full && h0.slot_idx == 0 && h0.generation == 1 &&
          h1.slot_idx == 1 && h1.generation == 2 && fs.next_gen == 3 else { return false; }
    guard core::nest_lookup(slots[..], h0) == 0 && slots[0].value == 11 else { return false; }
    guard core::nest_begin_op(slots[..], h0) && core::nest_begin_op(slots[..], h0) else {
        return false;
    }
    guard !core::nest_reclaim(slots[..], fs, h0) else { return false; }
    guard core::nest_begin_drain(slots[..], h0) && !core::nest_begin_drain(slots[..], h0) else {
        return false;
    }
    guard slots[0].molt.phase == core::MoltPhase.Draining &&
          core::nest_lookup(slots[..], h0) == -1 &&
          !core::nest_begin_op(slots[..], h0) &&
          !core::nest_reclaim(slots[..], fs, h0) else { return false; }
    guard core::nest_finish_op(slots[..], h0) && !core::molt_can_reclaim(slots[0].molt) &&
          !core::nest_reclaim(slots[..], fs, h0) else { return false; }
    guard core::nest_finish_op(slots[..], h0) && core::molt_can_reclaim(slots[0].molt) &&
          !core::nest_finish_op(slots[..], h0) else { return false; }
    guard core::nest_reclaim(slots[..], fs, h0) && !core::nest_reclaim(slots[..], fs, h0) &&
          slots[0].value == 0 else { return false; }
    let h0_new, ok_rn = core::nest_acquire(slots[..], fs, 99);
    guard ok_rn && h0_new.slot_idx == 0 && h0_new.generation == 3 &&
          fs.next_gen == 4 else { return false; }
    guard core::nest_lookup(slots[..], h0) == -1 && !core::nest_begin_op(slots[..], h0) &&
          !core::nest_begin_drain(slots[..], h0) && !core::nest_finish_op(slots[..], h0) &&
          !core::nest_reclaim(slots[..], fs, h0) else { return false; }
    guard core::nest_lookup(slots[..], h0_new) == 0 && slots[0].value == 99 else { return false; }
    guard core::nest_begin_drain(slots[..], h1) && core::molt_can_reclaim(slots[1].molt) &&
          core::nest_reclaim(slots[..], fs, h1) else { return false; }
    let gen_max: u64 = 0xFFFFFFFFFFFFFFFF;
    guard core::molt_next_gen(gen_max) == 1 else { return false; }

    var ab = core::Airbrake { .. };
    let dl = core::airbrake_arm_header(ab, DST_BASE_NS, spar::AIRBRAKE_HEADER_TIMEOUT_NS);
    guard !core::airbrake_header_expired(ab, dl - 1) &&
          core::airbrake_header_expired(ab, dl) else { return false; }
    for _ in spar::AIRBRAKE_MAX_CONT_FRAMES as i64 {
        guard core::airbrake_note_cont(ab, spar::AIRBRAKE_MAX_CONT_FRAMES) else { return false; }
    }
    guard !core::airbrake_note_cont(ab, spar::AIRBRAKE_MAX_CONT_FRAMES) else { return false; }
    core::airbrake_reset(ab);
    for _ in spar::AIRBRAKE_MAX_RST_PER_SEC as i64 {
        guard core::airbrake_check_rst(ab, spar::SPAR_AIRBRAKE_POLICY, DST_BASE_NS) else {
            return false;
        }
    }
    guard !core::airbrake_check_rst(ab, spar::SPAR_AIRBRAKE_POLICY, DST_BASE_NS) else {
        return false;
    }
    return core::airbrake_check_rst(
        ab, spar::SPAR_AIRBRAKE_POLICY, DST_BASE_NS + spar::AIRBRAKE_RST_WINDOW_NS,
    );
}

fn h2_expect_goaway_close(
    srv:      spar::H2Conn&,
    eff:      spar::Effect,
    exp_err:  spar::ProtoError,
    exp_code: u32,
    out:      u8[:],
    now_ns:   u64,
) -> bool {
    let go_ok = match eff {
        Send sn => sn.data.len == 17 && sn.data[3] == spar::H2_FRAME_GOAWAY &&
            goose_core::read_be_u32(sn.data, 13) == exp_code,
        _ => false,
    };
    guard go_ok else { return false; }
    var fc: i64 = 0;
    let ceff = spar::h2_step(srv, spar::Input.Flush, fc, out, now_ns);
    return match ceff {
        Close cl => cl.err == exp_err && cl.wire_code == exp_code,
        _ => false,
    };
}

fn h2_send_one_rst_pair(
    srv:    spar::H2Conn&,
    sid:    u32,
    f:      u8[:],
    out:    u8[:],
    now_ns: u64,
) -> spar::Effect, bool {
    var c: i64 = 0;
    let h_flags = spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS;
    guard f.len >= 13 &&
          spar::h2_write_frame_hdr(f, 0, 3, spar::H2_FRAME_HEADERS, h_flags, sid) else {
        return spar::Effect.NeedBytes { min_bytes: 0 }, false;
    }
    f[9] = 0x82;
    f[10] = 0x86;
    f[11] = 0x84;
    let _ = spar::h2_step(srv, spar::Input.Bytes { data: f[..12], eof: false }, c, out, now_ns);
    let nr, okr = spar::h2_write_u32_frame(
        f, 0, spar::H2_FRAME_RST_STREAM, sid, spar::H2_ERR_CANCEL,
    );
    guard okr else { return spar::Effect.NeedBytes { min_bytes: 0 }, false; }
    let eff = spar::h2_step(
        srv, spar::Input.Bytes { data: f[..nr], eof: false }, c, out, now_ns,
    );
    return eff, true;
}

// Verifies GCRA eliminates the 2x window-boundary burst at t = 0.999s -> 1.001s (unit + wire),
// matches runtime new_gcra_rule constants, and preserves penalize floor_tat across drift.
fn s10_check_rst_boundary(out: u8[:]) -> bool {
    let r_rst = core::new_gcra_rule(100, 99);
    let p_rst = spar::SPAR_AIRBRAKE_POLICY.rst_rule;
    guard r_rst.emission_ns == p_rst.emission_ns && r_rst.tau_ns == p_rst.tau_ns &&
          r_rst.max_burst == p_rst.max_burst &&
          r_rst.limit_window_ns == p_rst.limit_window_ns else { return false; }
    var ab = core::Airbrake { .. };
    let t0: u64 = 999000000;
    let t1: u64 = 1001000000;
    let t2: u64 = 1009000000;
    for _ in 100 {
        guard core::airbrake_check_rst(ab, spar::SPAR_AIRBRAKE_POLICY, t0) else { return false; }
    }
    guard !core::airbrake_check_rst(ab, spar::SPAR_AIRBRAKE_POLICY, t1) &&
          core::airbrake_check_rst(ab, spar::SPAR_AIRBRAKE_POLICY, t2) &&
          !core::airbrake_check_rst(ab, spar::SPAR_AIRBRAKE_POLICY, t2) else { return false; }
    var tat:   u64 = 0;
    var floor: u64 = 0;
    core::gcra_penalize(r_rst, tat, 20000000000, 10000000000, floor);
    guard !core::gcra_peek(r_rst, tat, 1, 1000000000, floor).allowed &&
          core::gcra_clamp_drift(tat, 1000000000, r_rst.limit_window_ns, floor) == floor else {
        return false;
    }
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var f: u8[32] = [0; 32];
    guard h2_pair_handshake(cli, srv, out) else { return false; }
    for i in 100 {
        let eff, ok_r = h2_send_one_rst_pair(srv, ((i as u32) * 2) + 1, f[..], out, t0);
        let got_rst = match eff {
            Deliver d => match d.ev {
                StreamReset _ => true,
                _ => false,
            },
            _ => false,
        };
        guard ok_r && got_rst else { return false; }
    }
    let e_ovf, ok_ovf = h2_send_one_rst_pair(srv, 201, f[..], out, t1);
    return ok_ovf && h2_expect_goaway_close(
        srv, e_ovf, spar::ProtoError.RapidReset, spar::H2_ERR_ENHANCE_YOUR_CALM, out, t1,
    );
}

// Verifies CVE-2019-9512 PING and CVE-2019-9515 SETTINGS GCRA floods on wire.
fn s10_check_ping_settings(out: u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var f: u8[32] = [0; 32];
    var c: i64    = 0;
    guard h2_pair_handshake(cli, srv, out) else { return false; }
    for i in 16 {
        guard spar::h2_write_frame_hdr(f[..], 0, 8, spar::H2_FRAME_PING, 0, 0) else {
            return false;
        }
        f[16] = i as! u8;
        let ep = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..17], eof: false }, c, out, DST_BASE_NS,
        );
        let ack_ok = match ep {
            Send sn => sn.data.len == 17 && sn.data[3] == spar::H2_FRAME_PING &&
                sn.data[4] == spar::H2_FLAG_ACK,
            _ => false,
        };
        guard ack_ok else { return false; }
    }
    let ep_fail = spar::h2_step(
        srv, spar::Input.Bytes { data: f[..17], eof: false }, c, out, DST_BASE_NS,
    );
    guard h2_expect_goaway_close(
        srv, ep_fail, spar::ProtoError.ProtocolError, spar::H2_ERR_ENHANCE_YOUR_CALM,
        out, DST_BASE_NS,
    ) else { return false; }
    cli = spar::H2Conn { role: spar::Role.Client, .. };
    srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_handshake(cli, srv, out) &&
          spar::h2_write_frame_hdr(f[..], 0, 0, spar::H2_FRAME_SETTINGS, 0, 0) else {
        return false;
    }
    // Handshake consumed 1 non-ACK SETTINGS; 15 more succeed and the 16th (total 17) trips.
    for _ in 15 {
        let es = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..9], eof: false }, c, out, DST_BASE_NS,
        );
        let ack_s = match es {
            Send sn => sn.data.len == 9 && sn.data[3] == spar::H2_FRAME_SETTINGS &&
                sn.data[4] == spar::H2_FLAG_ACK,
            _ => false,
        };
        guard ack_s else { return false; }
    }
    let es_fail = spar::h2_step(
        srv, spar::Input.Bytes { data: f[..9], eof: false }, c, out, DST_BASE_NS,
    );
    return h2_expect_goaway_close(
        srv, es_fail, spar::ProtoError.ProtocolError, spar::H2_ERR_ENHANCE_YOUR_CALM,
        out, DST_BASE_NS,
    );
}

// Verifies RFC 9218 / PRIORITY frame GCRA cap on wire.
fn s10_check_prio(out: u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var f: u8[32] = [0; 32];
    var c: i64    = 0;
    guard h2_pair_handshake(cli, srv, out) &&
          spar::h2_write_frame_hdr(f[..], 0, 5, spar::H2_FRAME_PRIORITY, 0, 1) else {
        return false;
    }
    f[13] = 15;
    for _ in 128 {
        let er = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..14], eof: false }, c, out, DST_BASE_NS,
        );
        let ok_p = match er {
            NeedBytes _ => true,
            _ => false,
        };
        guard ok_p else { return false; }
    }
    let er_fail = spar::h2_step(
        srv, spar::Input.Bytes { data: f[..14], eof: false }, c, out, DST_BASE_NS,
    );
    return h2_expect_goaway_close(
        srv, er_fail, spar::ProtoError.ProtocolError, spar::H2_ERR_ENHANCE_YOUR_CALM,
        out, DST_BASE_NS,
    );
}

// Verifies CVE-2019-9518 empty DATA streak and tiny-DATA GCRA flood on wire.
fn s10_check_data_floods(out: u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var wire: u8[256] = [0; 256];
    var f:    u8[32]  = [0; 32];
    var c:    i64     = 0;
    guard h2_pair_handshake(cli, srv, out) else { return false; }
    let n1, ok1 = cli_encode_req(cli, 1, "POST", "/e", false, "", "", wire[..], out);
    guard ok1 && srv_expect_headers(srv, wire[..n1], 1, "", "", out) &&
          spar::h2_write_frame_hdr(f[..], 0, 0, spar::H2_FRAME_DATA, 0, 1) else { return false; }
    for _ in 8 {
        let ed = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..9], eof: false }, c, out, DST_BASE_NS,
        );
        let ok_d = match ed {
            Deliver _ => true,
            _ => false,
        };
        guard ok_d else { return false; }
    }
    let ed_fail = spar::h2_step(
        srv, spar::Input.Bytes { data: f[..9], eof: false }, c, out, DST_BASE_NS,
    );
    guard h2_expect_goaway_close(
        srv, ed_fail, spar::ProtoError.ProtocolError, spar::H2_ERR_ENHANCE_YOUR_CALM,
        out, DST_BASE_NS,
    ) else { return false; }
    cli = spar::H2Conn { role: spar::Role.Client, .. };
    srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_handshake(cli, srv, out) else { return false; }
    let n2, ok2 = cli_encode_req(cli, 1, "POST", "/tiny", false, "", "", wire[..], out);
    guard ok2 && srv_expect_headers(srv, wire[..n2], 1, "", "", out) &&
          spar::h2_write_frame_hdr(f[..], 0, 1, spar::H2_FRAME_DATA, 0, 1) else { return false; }
    f[9] = 'x';
    for _ in 2048 {
        let et = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..10], eof: false }, c, out, DST_BASE_NS,
        );
        let ok_t = match et {
            Deliver _ => true,
            _ => false,
        };
        guard ok_t else { return false; }
    }
    let et_fail = spar::h2_step(
        srv, spar::Input.Bytes { data: f[..10], eof: false }, c, out, DST_BASE_NS,
    );
    return h2_expect_goaway_close(
        srv, et_fail, spar::ProtoError.ProtocolError, spar::H2_ERR_ENHANCE_YOUR_CALM,
        out, DST_BASE_NS,
    );
}

// Verifies CVE-2025-8671 MadeYouReset shares rst_rule with inbound RST_STREAM frames.
fn s10_check_madeyoureset(out: u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var wire: u8[256] = [0; 256];
    var f:    u8[32]  = [0; 32];
    var c:    i64     = 0;
    guard h2_pair_handshake(cli, srv, out) else { return false; }
    for i in 50 {
        let _, ok_r = h2_send_one_rst_pair(srv, ((i as u32) * 2) + 1, f[..], out, DST_BASE_NS);
        guard ok_r else { return false; }
    }
    let n3, ok3 = cli_encode_req(cli, 101, "POST", "/myr", false, "", "", wire[..], out);
    guard ok3 && srv_expect_headers(srv, wire[..n3], 101, "", "", out) else { return false; }
    let nw, okw = spar::h2_write_u32_frame(f[..], 0, spar::H2_FRAME_WINDOW_UPDATE, 101, 0);
    guard okw else { return false; }
    for _ in 50 {
        let ew = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..nw], eof: false }, c, out, DST_BASE_NS,
        );
        guard is_rst_proto_err(ew, 101) else { return false; }
    }
    let ew_fail = spar::h2_step(
        srv, spar::Input.Bytes { data: f[..nw], eof: false }, c, out, DST_BASE_NS,
    );
    return h2_expect_goaway_close(
        srv, ew_fail, spar::ProtoError.RapidReset, spar::H2_ERR_ENHANCE_YOUR_CALM,
        out, DST_BASE_NS,
    );
}

fn test_s10_airbrake_gcra() -> bool {
    var out: u8[20480] = [0; 20480];
    return s10_check_rst_boundary(out[..]) &&
        s10_check_ping_settings(out[..]) &&
        s10_check_prio(out[..]) &&
        s10_check_data_floods(out[..]) &&
        s10_check_madeyoureset(out[..]);
}

fn push_raw_quill(
    q:    spar::Quill&,
    sc:   u8[..16384]&,
    name: const u8[:],
    val:  const u8[:],
    id:   spar::KnownId,
) -> bool {
    guard q.entries.len < q.entries.cap else { return false; }
    let n_off, n_len, ok_n = spar::quill_scratch_append(sc, name);
    guard ok_n else { return false; }
    let v_off, v_len, ok_v = spar::quill_scratch_append(sc, val);
    guard ok_v else { return false; }
    let slot = spar::known_id_slot(id);
    q.entries.push(spar::QuillEntry {
        name_off: n_off,
        name_len: n_len,
        val_off:  v_off,
        val_len:  v_len,
        name_id:  slot,
        src_kind: spar::QUILL_SRC_SCRATCH,
        ..
    });
    if slot < 38 { q.known_mask |= (1 as u64) << slot; }
    return true;
}

fn push_sc_quill_err(
    q:     spar::Quill&,
    sc:    u8[..16384]&,
    name:  const u8[:],
    val:   const u8[:],
    is_h2: bool,
) -> spar::ProtoError {
    let saved_sc = sc.len;
    let n_off, n_len, ok_n = spar::quill_scratch_append(sc, name);
    guard ok_n else { return spar::ProtoError.HeadersTooLarge; }
    let v_off, v_len, ok_v = spar::quill_scratch_append(sc, val);
    guard ok_v else { sc.resize(saved_sc); return spar::ProtoError.HeadersTooLarge; }
    let e = spar::QuillEntry {
        name_off: n_off,
        name_len: n_len,
        val_off:  v_off,
        val_len:  v_len,
        src_kind: spar::QUILL_SRC_SCRATCH,
        ..
    };
    let err = spar::quill_push_validated(q, e, name, val, is_h2, sc[..]);
    if err != spar::ProtoError.None { sc.resize(saved_sc); }
    return err;
}

// Scenario 9b: RFC 9113 Section 8.3.1 :authority and Host syntax and equality enforcement.
fn test_s9b_authority_host() -> bool {
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    let _, ok_m = spar::tunnel_build_req(q, sc, "GET", "/", "", false);
    guard ok_m && spar::tunnel_push_hdr(q, sc, "host", "SPAR.LOCAL", true) else { return false; }
    let ok_view = spar::quill_view(q, "", sc[..]);
    guard spar::proxy_check_fwd_headers(ok_view, true) == spar::ProtoError.None else {
        return false;
    }
    spar::quill_reset(q, sc);
    let _, ok_b = spar::tunnel_build_req(q, sc, "GET", "/", "", false);
    guard ok_b else { return false; }
    let len_before = q.entries.len;
    let pe = spar::ProtoError.ProtocolError;
    guard push_sc_quill_err(q, sc, "host", "evil.local", true) == pe &&
          q.entries.len == len_before else { return false; }
    guard push_sc_quill_err(q, sc, "host", "", true) == pe &&
          push_sc_quill_err(q, sc, "host", "a b", true) == pe &&
          push_sc_quill_err(q, sc, "host", "a/x", true) == pe &&
          push_sc_quill_err(q, sc, "host", "u@a", true) == pe &&
          push_sc_quill_err(q, sc, "Host", "a/b", false) == spar::ProtoError.InvalidHeader &&
          push_sc_quill_err(q, sc, "Host", "", false) == spar::ProtoError.InvalidHeader else {
        return false;
    }
    spar::quill_reset(q, sc);
    guard push_sc_quill_err(q, sc, ":authority", "", true) == pe &&
          push_sc_quill_err(q, sc, ":authority", "a b", true) == pe &&
          push_sc_quill_err(q, sc, ":authority", "a,b", true) == pe &&
          push_sc_quill_err(q, sc, ":authority", "u@a", true) == pe else {
        return false;
    }
    spar::quill_reset(q, sc);
    guard push_sc_quill_err(q, sc, ":method", "GE T", true) == pe &&
          push_sc_quill_err(q, sc, ":method", "GE/T", true) == pe &&
          push_sc_quill_err(q, sc, ":scheme", "1http", true) == pe &&
          push_sc_quill_err(q, sc, ":scheme", "ht tp", true) == pe &&
          push_sc_quill_err(q, sc, ":scheme", "http+unix", true) == spar::ProtoError.None else {
        return false;
    }
    spar::quill_reset(q, sc);
    let _, ok_abs = spar::tunnel_build_req(q, sc, "GET", "http://evil.local/p", "", false);
    guard ok_abs else { return false; }
    let qv_abs = spar::quill_view(q, "", sc[..]);
    guard spar::proxy_check_fwd_headers(qv_abs, true) == pe else { return false; }
    spar::quill_reset(q, sc);
    guard push_raw_quill(q, sc, ":method", "GET", spar::KnownId.Method) &&
          push_raw_quill(q, sc, ":path", "/ok", spar::KnownId.Path) &&
          push_raw_quill(q, sc, ":scheme", "http", spar::KnownId.Scheme) else { return false; }
    let qv_ok = spar::quill_view(q, "", sc[..]);
    guard spar::proxy_check_fwd_headers(qv_ok, true) == spar::ProtoError.None else { return false; }
    spar::quill_reset(q, sc);
    guard push_raw_quill(q, sc, ":method", "GET", spar::KnownId.Method) &&
          push_raw_quill(q, sc, ":authority", "Spar.Local", spar::KnownId.Authority) &&
          push_raw_quill(q, sc, "host", "evil.local", spar::KnownId.Host) else { return false; }
    let qv_mismatch = spar::quill_view(q, "", sc[..]);
    guard spar::proxy_check_fwd_headers(qv_mismatch, true) == pe else {
        return false;
    }
    spar::quill_reset(q, sc);
    guard push_raw_quill(q, sc, ":method", "GET", spar::KnownId.Method) &&
          push_raw_quill(q, sc, ":authority", "a/bad", spar::KnownId.Authority) else {
        return false;
    }
    let qv_bad_auth = spar::quill_view(q, "", sc[..]);
    guard spar::proxy_check_fwd_headers(qv_bad_auth, true) == pe else {
        return false;
    }
    spar::quill_reset(q, sc);
    guard push_raw_quill(q, sc, ":method", "GET", spar::KnownId.Method) &&
          push_raw_quill(q, sc, ":path", "/", spar::KnownId.Path) &&
          push_raw_quill(q, sc, "host", "a b", spar::KnownId.Host) else { return false; }
    let qv_bad_host = spar::quill_view(q, "", sc[..]);
    guard spar::proxy_check_fwd_headers(qv_bad_host, true) == pe else { return false; }

    // RFC 9113 §8.3.1: HPACK decoder rejects absolute-form :path on requests.
    var enc_q = spar::Quill { .. };
    var enc_sc: u8[..16384] = [];
    let _, ok_enc_q = spar::tunnel_build_req(enc_q, enc_sc, "GET", "http://evil.local/p", "", false);
    guard ok_enc_q else { return false; }
    let enc_view = spar::quill_view(enc_q, "", enc_sc[..]);
    var enc_dt = spar::HpackDynTable { .. };
    var wire: u8[512] = [0; 512];
    let n_enc, err_enc = spar::hpack_encode_block(enc_dt, enc_view, spar::Role.Client, wire[..]);
    guard err_enc == spar::ProtoError.None && n_enc > 0 else { return false; }
    var dec_dt = spar::HpackDynTable { .. };
    var dec_q = spar::Quill { .. };
    var dec_sc: u8[..16384] = [];
    let derr = spar::hpack_decode_block(
        dec_dt, wire[..n_enc], dec_q, dec_sc, 16384, spar::HpackBlockKind.RequestHeaders,
    );
    return derr == pe;
}

fn is_goaway_proto_err(eff: spar::Effect, conn: const spar::H2Conn&) -> bool {
    let sent_ok = match eff {
        Send s => s.data.len == 17 &&
            s.data[3] == spar::H2_FRAME_GOAWAY &&
            s.data[5] == 0 && s.data[6] == 0 && s.data[7] == 0 && s.data[8] == 0 &&
            s.data[13] == 0 && s.data[14] == 0 && s.data[15] == 0 &&
            s.data[16] == (spar::H2_ERR_PROTOCOL_ERROR as u8),
        _ => false,
    };
    return sent_ok && conn.pending_close == spar::ProtoError.ProtocolError &&
        conn.pending_wire_code == spar::H2_ERR_PROTOCOL_ERROR;
}

fn test_s9c_cont_and_trailer_alerts(out: u8[:]) -> bool {
    var wire: u8[256] = [0; 256];
    var c:    i64     = 0;

    // #687: unsolicited CONTINUATION (with or without END_HEADERS) fails conn with GOAWAY.
    var cli1 = spar::H2Conn { role: spar::Role.Client, .. };
    var srv1 = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_handshake(cli1, srv1, out) else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 1, spar::H2_FRAME_CONTINUATION, spar::H2_FLAG_END_HEADERS, 0,
    ) else { return false; }
    wire[9] = 0x82;
    let e_u0 = spar::h2_step(
        srv1, spar::Input.Bytes { data: wire[..10], eof: false }, c, out, DST_BASE_NS,
    );
    guard is_goaway_proto_err(e_u0, srv1) && srv1.hdr_accum.len == 0 else { return false; }

    var cli2 = spar::H2Conn { role: spar::Role.Client, .. };
    var srv2 = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_handshake(cli2, srv2, out) else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 1, spar::H2_FRAME_CONTINUATION, spar::H2_FLAG_NONE, 1,
    ) else { return false; }
    wire[9] = 0x82;
    let e_u1 = spar::h2_step(
        srv2, spar::Input.Bytes { data: wire[..10], eof: false }, c, out, DST_BASE_NS,
    );
    guard is_goaway_proto_err(e_u1, srv2) && srv2.hdr_accum.len == 0 else { return false; }

    // #687: valid HEADERS + CONTINUATION clears hdr_accum after completion.
    var cli3 = spar::H2Conn { role: spar::Role.Client, .. };
    var srv3 = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_handshake(cli3, srv3, out) else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 2, spar::H2_FRAME_HEADERS, spar::H2_FLAG_END_STREAM, 1,
    ) else { return false; }
    wire[9] = 0x82;
    wire[10] = 0x86;
    let _ = spar::h2_step(
        srv3, spar::Input.Bytes { data: wire[..11], eof: false }, c, out, DST_BASE_NS,
    );
    guard c == 11 && srv3.cont_stream_id == 1 && srv3.hdr_accum.len == 2 else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 1, spar::H2_FRAME_CONTINUATION, spar::H2_FLAG_END_HEADERS, 1,
    ) else { return false; }
    wire[9] = 0x84;
    let e_ok = spar::h2_step(
        srv3, spar::Input.Bytes { data: wire[..10], eof: false }, c, out, DST_BASE_NS,
    );
    let delivered = match e_ok {
        Deliver d => is_headers_match(d.ev, 1, "", ""),
        _ => false,
    };
    guard delivered && c == 10 && srv3.hdr_accum.len == 0 else { return false; }

    // #688: trailer HEADERS without END_STREAM fails conn with GOAWAY(PROTOCOL_ERROR).
    let n3, ok3 = cli_encode_req(cli3, 3, "POST", "/tr", false, "", "", wire[..], out);
    guard ok3 && srv_expect_headers(srv3, wire[..n3], 3, "", "", out) else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 1, spar::H2_FRAME_HEADERS, spar::H2_FLAG_NONE, 3,
    ) else { return false; }
    wire[9] = 0x40;
    let e_tr = spar::h2_step(
        srv3, spar::Input.Bytes { data: wire[..10], eof: false }, c, out, DST_BASE_NS,
    );
    guard is_goaway_proto_err(e_tr, srv3) else { return false; }

    var cli4 = spar::H2Conn { role: spar::Role.Client, .. };
    var srv4 = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_handshake(cli4, srv4, out) else { return false; }
    let n4, ok4 = cli_encode_req(cli4, 1, "POST", "/tr2", false, "", "", wire[..], out);
    guard ok4 && srv_expect_headers(srv4, wire[..n4], 1, "", "", out) else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 1, spar::H2_FRAME_HEADERS, spar::H2_FLAG_END_HEADERS, 1,
    ) else { return false; }
    wire[9] = 0x40;
    let e_tr2 = spar::h2_step(
        srv4, spar::Input.Bytes { data: wire[..10], eof: false }, c, out, DST_BASE_NS,
    );
    return is_goaway_proto_err(e_tr2, srv4);
}

// Scenario 9c: Security regressions for #687 (CONTINUATION), #688 (trailers), #689 (pseudo roles).
fn test_s9c_h2_security_alerts() -> bool {
    var out:  u8[20480] = [0; 20480];
    var wire: u8[256]   = [0; 256];
    var c:    i64       = 0;
    guard test_s9c_cont_and_trailer_alerts(out[..]) else { return false; }

    // #689: Role.Server rejects :status: 200 in request HEADERS.
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_handshake(cli, srv, out[..]) else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 1, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 1,
    ) else { return false; }
    wire[9] = 0x88; // :status: 200
    let e_srv = spar::h2_step(
        srv, spar::Input.Bytes { data: wire[..10], eof: false }, c, out[..], DST_BASE_NS,
    );
    guard c == 10 && is_rst_proto_err(e_srv, 1) else { return false; }

    // #689: Role.Client rejects request pseudo-headers (:method/:scheme/:path) in response.
    let n1, ok1 = cli_encode_req(cli, 1, "GET", "/", true, "", "", wire[..], out[..]);
    guard ok1 && n1 > 0 else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 3, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 1,
    ) else { return false; }
    wire[9] = 0x82;
    wire[10] = 0x86;
    wire[11] = 0x84;
    let e_cli_bad = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..12], eof: false }, c, out[..], DST_BASE_NS,
    );
    guard c == 12 && is_rst_proto_err(e_cli_bad, 1) else { return false; }

    // #689: Role.Client accepts valid :status: 200 response HEADERS.
    let n3, ok3 = cli_encode_req(cli, 3, "GET", "/", true, "", "", wire[..], out[..]);
    guard ok3 && n3 > 0 else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 1, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 3,
    ) else { return false; }
    wire[9] = 0x88;
    let e_cli_ok = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..10], eof: false }, c, out[..], DST_BASE_NS,
    );
    let cli_ok = match e_cli_ok {
        Deliver d => is_headers_match(d.ev, 3, ":status", "200"),
        _ => false,
    };
    return c == 10 && cli_ok;
}

inline fn is_invalid_hdr_close(e: spar::Effect) -> bool {
    return match e {
        Close cl => cl.err == spar::ProtoError.InvalidHeader,
        _ => false,
    };
}

fn test_s9d_h1_interim_1xx() -> bool {
    var c:   i64      = 0;
    var out: u8[4096] = [0; 4096];
    var h1 = spar::H1Conn { .. };
    spar::h1_reset(h1, spar::Role.Client, true);
    let seq = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\nConnection: close\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let e1 = spar::h1_step(
        h1, spar::Input.Bytes { data: seq, eof: false }, c, out[..], DST_BASE_NS,
    );
    let ok1 = match e1 {
        Deliver d => match d.ev {
            Headers h => h.head.status_code == 103 && !h.end_stream,
            _ => false,
        },
        _ => false,
    };
    guard ok1 && c > 0 && c < seq.len && h1.phase == spar::H1Phase.StartLine && h1.keep_alive else {
        return false;
    }
    let off = c;
    let e2 = spar::h1_step(
        h1, spar::Input.Bytes { data: seq[off..], eof: false }, c, out[..], DST_BASE_NS,
    );
    let ok2 = match e2 {
        Deliver d => match d.ev {
            Headers h => h.head.status_code == 200 && !h.end_stream,
            _ => false,
        },
        _ => false,
    };
    guard ok2 && c > 0 && off + c < seq.len else { return false; }
    let off2 = off + c;
    let e3 = spar::h1_step(
        h1, spar::Input.Bytes { data: seq[off2..], eof: false }, c, out[..], DST_BASE_NS,
    );
    let ok3 = match e3 {
        Deliver d => match d.ev {
            Data b => b.chunk == "ok" && b.end_stream,
            _ => false,
        },
        _ => false,
    };
    guard ok3 && c == 2 && h1.keep_alive else { return false; }

    // Reject 101 and framed 1xx responses (CL or TE: chunked).
    spar::h1_reset(h1, spar::Role.Client, true);
    let bad101 = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
    let e101 = spar::h1_step(
        h1, spar::Input.Bytes { data: bad101, eof: false }, c, out[..], DST_BASE_NS,
    );
    let bad_cl = "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n";
    var h1b = spar::H1Conn { .. };
    spar::h1_reset(h1b, spar::Role.Client, true);
    let ecl = spar::h1_step(
        h1b, spar::Input.Bytes { data: bad_cl, eof: false }, c, out[..], DST_BASE_NS,
    );
    let bad_te = "HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    var h1c = spar::H1Conn { .. };
    spar::h1_reset(h1c, spar::Role.Client, true);
    let ete = spar::h1_step(
        h1c, spar::Input.Bytes { data: bad_te, eof: false }, c, out[..], DST_BASE_NS,
    );
    guard is_invalid_hdr_close(e101) && is_invalid_hdr_close(ecl) && is_invalid_hdr_close(ete) else {
        return false;
    }

    // ProxyBridge: 103 Early Hints must keep active_h2_stream=1 and resp_end_seen=false.
    var p = spar::ProxyBridge { .. };
    spar::proxy_reset(p);
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var req_wire: u8[2048] = [0; 2048];
    var tx:       u8[4096] = [0; 4096];
    let n_req, ok_req = cli_encode_req(cli, 1, "GET", "/", true, "", "", req_wire[..], tx[..]);
    guard ok_req && n_req > 0 else { return false; }
    var p_off: i64 = 0;
    while p_off < n_req {
        let _ = spar::proxy_step_client(p, req_wire[p_off..n_req], false, c, out[..], DST_BASE_NS);
        guard c > 0 else { return false; }
        p_off += c;
    }
    guard p.active_h2_stream == 1 && p.req_end_seen && !p.resp_end_seen else { return false; }
    let r103 = "HTTP/1.0 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let res1 = spar::proxy_step_upstream(p, r103, false, c, out[..], DST_BASE_NS);
    guard res1.status == spar::ProxyStepStatus.Progressed && c > 0 &&
          p.active_h2_stream == 1 && !p.resp_end_seen && p.h1.keep_alive else { return false; }
    let roff = c;
    let res2 = spar::proxy_step_upstream(p, r103[roff..], false, c, out[..], DST_BASE_NS);
    guard res2.status == spar::ProxyStepStatus.Progressed && c > 0 &&
          p.active_h2_stream == 1 && !p.resp_end_seen else { return false; }
    let roff2 = roff + c;
    let res3 = spar::proxy_step_upstream(p, r103[roff2..], false, c, out[..], DST_BASE_NS);
    return res3.status == spar::ProxyStepStatus.Progressed && c == 2 &&
        p.active_h2_stream == 0 && !p.resp_end_seen;
}

fn check_hpack_rt(
    enc_dt: spar::HpackDynTable&,
    dec_dt: spar::HpackDynTable&,
    q:      const spar::Quill&,
    sc:     const u8[:],
    wire:   u8[:],
) -> bool {
    let view = spar::quill_view(q, "", sc);
    let n, e_err = spar::hpack_encode_block(enc_dt, view, spar::Role.Client, wire);
    guard e_err == spar::ProtoError.None && n > 0 else { return false; }
    var dq = spar::Quill { .. };
    var dsc: u8[..16384] = [];
    let d_err = spar::hpack_decode_block(
        dec_dt, wire[..n], dq, dsc, 16384, spar::HpackBlockKind.Trailers,
    );
    guard d_err == spar::ProtoError.None && dq.entries.len == q.entries.len else { return false; }
    let dview = spar::quill_view(dq, "", dsc[..]);
    for i in q.entries.len {
        let on = spar::quill_name(view, view.entries[i]);
        let ov = spar::quill_val(view, view.entries[i]);
        let dn = spar::quill_name(dview, dview.entries[i]);
        let dv = spar::quill_val(dview, dview.entries[i]);
        guard on == dn && ov == dv else { return false; }
    }
    return true;
}

fn test_s9e_hpack_intrablock_sync() -> bool {
    var enc_dt = spar::HpackDynTable { .. };
    var dec_dt = spar::HpackDynTable { .. };
    var q = spar::Quill { .. };
    var sc:   u8[..16384] = [];
    var wire: u8[512]     = [0; 512];

    // Shift + full-match + indexed-name-match inside a single block (#691).
    q.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    guard spar::tunnel_push_hdr(q, sc, "x-old", "alpha", true) &&
          spar::tunnel_push_hdr(q, sc, "x-mid", "beta", true) &&
          check_hpack_rt(enc_dt, dec_dt, q, sc[..], wire[..]) else { return false; }
    spar::quill_reset(q, sc);
    q.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    guard spar::tunnel_push_hdr(q, sc, "x-first", "one", true) &&
          spar::tunnel_push_hdr(q, sc, "x-mid", "beta", true) &&
          spar::tunnel_push_hdr(q, sc, "x-old", "gamma", true) &&
          check_hpack_rt(enc_dt, dec_dt, q, sc[..], wire[..]) else { return false; }
    spar::quill_reset(q, sc);
    q.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    guard spar::tunnel_push_hdr(q, sc, "x-old", "gamma", true) &&
          spar::tunnel_push_hdr(q, sc, "x-first", "one", true) &&
          spar::tunnel_push_hdr(q, sc, "x-mid", "beta", true) &&
          spar::tunnel_push_hdr(q, sc, "x-old", "alpha", true) &&
          check_hpack_rt(enc_dt, dec_dt, q, sc[..], wire[..]) else { return false; }

    // OutputFull after an earlier 01xxxxxx insert must roll back dt and zeroize out.
    let saved_cnt = enc_dt.count;
    let saved_used = enc_dt.used_bytes;
    let saved_wp = enc_dt.write_pos;
    spar::quill_reset(q, sc);
    q.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    guard spar::tunnel_push_hdr(q, sc, "x-fit", "1", true) &&
          spar::tunnel_push_hdr(q, sc, "x-overflow", "0123456789abcdef", true) else {
        return false;
    }
    let ov_view = spar::quill_view(q, "", sc[..]);
    var tiny: u8[10] = [0xAA; 10];
    let n_ov, e_ov = spar::hpack_encode_block(enc_dt, ov_view, spar::Role.Client, tiny[..]);
    guard n_ov == 0 && e_ov == spar::ProtoError.OutputFull && enc_dt.count == saved_cnt &&
          enc_dt.used_bytes == saved_used && enc_dt.write_pos == saved_wp &&
          tiny[0] == 0 else { return false; }

    // Eviction inside the same block: x-new evicts x-evict before x-evict repeats (#691).
    var enc2 = spar::HpackDynTable { .. };
    var dec2 = spar::HpackDynTable { .. };
    spar::hpack_dyn_set_max(enc2, 96);
    spar::quill_reset(q, sc);
    q.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    guard spar::tunnel_push_hdr(q, sc, "x-evict", "1234567890", true) &&
          check_hpack_rt(enc2, dec2, q, sc[..], wire[..]) else { return false; }
    spar::quill_reset(q, sc);
    q.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    guard spar::tunnel_push_hdr(q, sc, "x-new", "abcdefghijkl", true) &&
          spar::tunnel_push_hdr(q, sc, "x-evict", "1234567890", true) &&
          check_hpack_rt(enc2, dec2, q, sc[..], wire[..]) else { return false; }
    spar::quill_reset(q, sc);
    q.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    return spar::tunnel_push_hdr(q, sc, "x-evict", "1234567890", true) &&
        check_hpack_rt(enc2, dec2, q, sc[..], wire[..]);
}

fn test_s9e_proxy_queue_overflow() -> bool {
    var p = spar::ProxyBridge { .. };
    spar::proxy_reset(p);
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var req_wire: u8[2048] = [0; 2048];
    var tx:       u8[4096] = [0; 4096];
    var out:      u8[4096] = [0; 4096];
    var c:        i64      = 0;
    let n1, ok1 = cli_encode_req(cli, 1, "POST", "/up", false, "", "", req_wire[..], tx[..]);
    guard ok1 && n1 > 0 else { return false; }
    var off: i64 = 0;
    while off < n1 {
        let _ = spar::proxy_step_client(p, req_wire[off..n1], false, c, out[..], DST_BASE_NS);
        guard c > 0 else { return false; }
        off += c;
    }
    guard p.active_h2_stream == 1 && !p.req_end_seen && !p.resp_end_seen else { return false; }

    var frm: u8[12] = [0; 12];
    frm[9] = 0x82;
    frm[10] = 0x86;
    frm[11] = 0x84;
    for k in spar::PROXY_QUEUE_CAP {
        let sid = (3 + k * 2) as u32;
        guard spar::h2_write_frame_hdr(
            frm[..], 0, 3, spar::H2_FRAME_HEADERS,
            spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, sid,
        ) else { return false; }
        let res = spar::proxy_step_client(p, frm[..], false, c, out[..], DST_BASE_NS);
        guard res.status == spar::ProxyStepStatus.NeedBytes && res.tx_len == 0 &&
              c == 0 && p.active_h2_stream == 1 && p.queue.len == k + 1 else {
            return false;
        }
    }
    // 17th non-active stream (35) must remain deferred and must not overwrite stream 1 (#692).
    guard spar::h2_write_frame_hdr(
        frm[..], 0, 3, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 35,
    ) else { return false; }
    let r17 = spar::proxy_step_client(p, frm[..], false, c, out[..], DST_BASE_NS);
    guard r17.status == spar::ProxyStepStatus.NeedBytes && r17.tx_len == 0 &&
          c == 0 && p.active_h2_stream == 1 && p.queue.len == spar::PROXY_QUEUE_CAP else {
        return false;
    }
    // Defense-in-depth: proxy_handle_h2_event refuses Headers while active_h2_stream != 0.
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    let _, ok_q = spar::tunnel_build_req(q, sc, "GET", "/", "", false);
    guard ok_q else { return false; }
    let ev = spar::HttpEvent.Headers {
        stream_id: 35, head: spar::quill_view(q, "", sc[..]), end_stream: true,
    };
    let r_def = spar::proxy_handle_h2_event(p, ev, out[..], DST_BASE_NS);
    return r_def.status == spar::ProxyStepStatus.Closed &&
        r_def.err == spar::ProtoError.ProtocolError && p.active_h2_stream == 1;
}

fn test_s9e_hpack_and_proxy_queue() -> bool {
    return test_s9e_hpack_intrablock_sync() && test_s9e_proxy_queue_overflow();
}

fn test_s9f_proxy_flow_and_rst() -> bool {
    var c:        i64      = 0;
    var out:      u8[4096] = [0; 4096];
    var tx:       u8[4096] = [0; 4096];
    var req_wire: u8[2048] = [0; 2048];

    // #694: H1 body larger than H2 send window must fragment/backpressure instead of aborting.
    var p = spar::ProxyBridge { .. };
    spar::proxy_reset(p);
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    let n_req, ok_req = cli_encode_req(cli, 1, "GET", "/big", true, "", "", req_wire[..], tx[..]);
    guard ok_req && n_req > 0 else { return false; }
    var off: i64 = 0;
    while off < n_req {
        let _ = spar::proxy_step_client(p, req_wire[off..n_req], false, c, out[..], DST_BASE_NS);
        guard c > 0 else { return false; }
        off += c;
    }
    guard p.active_h2_stream == 1 && p.req_end_seen && !p.resp_end_seen else { return false; }
    p.h2.conn_send_win = 10;
    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\nabcdefghijklmnopqrstuvwxy";
    let rh = spar::proxy_step_upstream(p, resp, false, c, out[..], DST_BASE_NS);
    guard rh.status == spar::ProxyStepStatus.Progressed && c > 0 && p.active_h2_stream == 1 else {
        return false;
    }
    let b_off = c;
    let r1 = spar::proxy_step_upstream(p, resp[b_off..], false, c, out[..], DST_BASE_NS);
    guard r1.status == spar::ProxyStepStatus.Progressed && c == 10 && r1.tx_len == 19 &&
          p.active_h2_stream == 1 && !p.resp_end_seen else { return false; }
    let b_off2 = b_off + c;
    let r_bp = spar::proxy_step_upstream(p, resp[b_off2..], false, c, out[..], DST_BASE_NS);
    guard r_bp.status == spar::ProxyStepStatus.NeedBytes && c == 0 && r_bp.tx_len == 0 &&
          p.active_h2_stream == 1 else { return false; }
    p.h2.conn_send_win = 100;
    let r2 = spar::proxy_step_upstream(p, resp[b_off2..], false, c, out[..], DST_BASE_NS);
    guard r2.status == spar::ProxyStepStatus.Progressed && c == 15 && r2.tx_len == 24 &&
          p.active_h2_stream == 0 else { return false; }

    // #693: H2 auto RST_STREAM (WINDOW_UPDATE 0) releases active_h2_stream and resets H1.
    var p2 = spar::ProxyBridge { .. };
    spar::proxy_reset(p2);
    var cli2 = spar::H2Conn { role: spar::Role.Client, .. };
    let n2, ok2 = cli_encode_req(cli2, 1, "POST", "/up", false, "2", "", req_wire[..], tx[..]);
    guard ok2 && n2 > 0 else { return false; }
    off = 0;
    while off < n2 {
        let _ = spar::proxy_step_client(p2, req_wire[off..n2], false, c, out[..], DST_BASE_NS);
        guard c > 0 else { return false; }
        off += c;
    }
    guard p2.active_h2_stream == 1 && !p2.req_end_seen else { return false; }
    var bad_wu: u8[13] = [0; 13];
    let wu_n, wu_ok = spar::h2_write_u32_frame(bad_wu[..], 0, spar::H2_FRAME_WINDOW_UPDATE, 1, 0);
    guard wu_ok && wu_n == 13 else { return false; }
    let rr = spar::proxy_step_client(p2, bad_wu[..], false, c, out[..], DST_BASE_NS);
    guard rr.status == spar::ProxyStepStatus.Progressed && rr.tx_len == 13 &&
          p2.active_h2_stream == 0 && p2.upstream_reset && p2.h1.phase == spar::H1Phase.StartLine else {
        return false;
    }

    // #695: ChunkSize -> ChunkData transition honors H2 send cap (including cap == 0).
    var p3 = spar::ProxyBridge { .. };
    spar::proxy_reset(p3);
    var cli3 = spar::H2Conn { role: spar::Role.Client, .. };
    let n3, ok3 = cli_encode_req(cli3, 1, "GET", "/chk", true, "", "", req_wire[..], tx[..]);
    guard ok3 && n3 > 0 else { return false; }
    off = 0;
    while off < n3 {
        let _ = spar::proxy_step_client(p3, req_wire[off..n3], false, c, out[..], DST_BASE_NS);
        guard c > 0 else { return false; }
        off += c;
    }
    let chk_resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n19\r\nabcdefghijklmnopqrstuvwxy\r\n0\r\n\r\n";
    let rch = spar::proxy_step_upstream(p3, chk_resp, false, c, out[..], DST_BASE_NS);
    guard rch.status == spar::ProxyStepStatus.Progressed && c > 0 && p3.active_h2_stream == 1 else {
        return false;
    }
    var co = c;
    p3.h2.conn_send_win = 0;
    let rc0 = spar::proxy_step_upstream(p3, chk_resp[co..], false, c, out[..], DST_BASE_NS);
    guard rc0.status == spar::ProxyStepStatus.NeedBytes && c == 4 && rc0.tx_len == 0 &&
          p3.active_h2_stream == 1 && p3.h1.phase == spar::H1Phase.ChunkData else { return false; }
    co += c;
    p3.h2.conn_send_win = 10;
    let rc1 = spar::proxy_step_upstream(p3, chk_resp[co..], false, c, out[..], DST_BASE_NS);
    guard rc1.status == spar::ProxyStepStatus.Progressed && c == 10 && rc1.tx_len == 19 &&
          p3.active_h2_stream == 1 else { return false; }
    co += c;
    p3.h2.conn_send_win = 100;
    let rc2 = spar::proxy_step_upstream(p3, chk_resp[co..], false, c, out[..], DST_BASE_NS);
    guard rc2.status == spar::ProxyStepStatus.Progressed && c == 15 && rc2.tx_len == 24 &&
          p3.active_h2_stream == 1 else { return false; }
    co += c;
    let rc3 = spar::proxy_step_upstream(p3, chk_resp[co..], false, c, out[..], DST_BASE_NS);
    guard rc3.status == spar::ProxyStepStatus.Progressed && p3.active_h2_stream == 0 else {
        return false;
    }

    // #696: close-delimited body with eof=true must not truncate when capped by H2 send window.
    var p4 = spar::ProxyBridge { .. };
    spar::proxy_reset(p4);
    var cli4 = spar::H2Conn { role: spar::Role.Client, .. };
    let n4, ok4 = cli_encode_req(cli4, 1, "GET", "/eof", true, "", "", req_wire[..], tx[..]);
    guard ok4 && n4 > 0 else { return false; }
    off = 0;
    while off < n4 {
        let _ = spar::proxy_step_client(p4, req_wire[off..n4], false, c, out[..], DST_BASE_NS);
        guard c > 0 else { return false; }
        off += c;
    }
    p4.h2.conn_send_win = 10;
    let eof_resp = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabcdefghijklmnopqrstuvwxy";
    let reh = spar::proxy_step_upstream(p4, eof_resp, true, c, out[..], DST_BASE_NS);
    guard reh.status == spar::ProxyStepStatus.Progressed && c > 0 && p4.active_h2_stream == 1 else {
        return false;
    }
    var eo = c;
    let re1 = spar::proxy_step_upstream(p4, eof_resp[eo..], true, c, out[..], DST_BASE_NS);
    guard re1.status == spar::ProxyStepStatus.Progressed && c == 10 && re1.tx_len == 19 &&
          p4.active_h2_stream == 1 && !p4.resp_end_seen && p4.h1.phase == spar::H1Phase.FixedBody else {
        return false;
    }
    eo += c;
    p4.h2.conn_send_win = 100;
    let re2 = spar::proxy_step_upstream(p4, eof_resp[eo..], true, c, out[..], DST_BASE_NS);
    return re2.status == spar::ProxyStepStatus.Progressed && c == 15 && re2.tx_len == 24 &&
        p4.active_h2_stream == 0;
}

// Verifies RFC 9112 Section 6.3 rule 1: HEAD responses never carry a body regardless of
// Content-Length or Transfer-Encoding, and ProxyBridge completes the active H2 stream.
fn test_s11_h1_head_response() -> bool {
    var c:   i64      = 0;
    var out: u8[4096] = [0; 4096];
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    let view, ok_req = spar::tunnel_build_req(q, sc, "HEAD", "/file", "", false);
    guard ok_req else { return false; }
    let cases: const u8[:][3] = [
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\n",
    ];
    for resp in cases {
        var h1 = spar::H1Conn { .. };
        spar::h1_reset(h1, spar::Role.Client, true);
        let es = spar::h1_step(
            h1,
            spar::Input.SendHead { stream_id: 1, view: view, end_stream: true },
            c,
            out[..],
            DST_BASE_NS,
        );
        let sent = match es {
            Send s => s.data.len > 0,
            _ => false,
        };
        guard sent else { return false; }
        let er = spar::h1_step(
            h1, spar::Input.Bytes { data: resp, eof: false }, c, out[..], DST_BASE_NS,
        );
        let head_ok = match er {
            Deliver d => match d.ev {
                Headers h => h.end_stream && h.head.status_code == 200,
                _ => false,
            },
            _ => false,
        };
        guard head_ok && c == resp.len && h1.phase == spar::H1Phase.StartLine && h1.keep_alive else {
            return false;
        }
    }

    var p = spar::ProxyBridge { .. };
    spar::proxy_reset(p);
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var req_wire: u8[2048] = [0; 2048];
    var tx:       u8[4096] = [0; 4096];
    let n_req, ok_req2 = cli_encode_req(cli, 1, "HEAD", "/file", true, "", "", req_wire[..], tx[..]);
    guard ok_req2 && n_req > 0 else { return false; }
    var p_off: i64 = 0;
    while p_off < n_req {
        let _ = spar::proxy_step_client(p, req_wire[p_off..n_req], false, c, out[..], DST_BASE_NS);
        guard c > 0 else { return false; }
        p_off += c;
    }
    guard p.active_h2_stream == 1 && p.req_end_seen && !p.resp_end_seen else { return false; }
    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\n";
    let r = spar::proxy_step_upstream(p, resp, false, c, out[..], DST_BASE_NS);
    guard r.status == spar::ProxyStepStatus.Progressed && c == resp.len &&
        p.active_h2_stream == 0 && !p.resp_end_seen && r.tx_len > 0 else { return false; }
    cli.preface = spar::H2PrefaceState.Ready;
    var down: u8[4096] = [0; 4096];
    var dc:   i64      = 0;
    let de = spar::h2_step(
        cli, spar::Input.Bytes { data: out[..r.tx_len], eof: false }, dc, down[..], DST_BASE_NS,
    );
    let resp_ok = match de {
        Deliver d => match d.ev {
            Headers h => h.stream_id == 1 && h.end_stream && h.head.status_code == 200 &&
                h.head.cl_val == 25,
            _ => false,
        },
        _ => false,
    };
    return resp_ok && dc > 0;
}

fn test_s12_h2_response_metadata() -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var out:  u8[20480] = [0; 20480];
    var wire: u8[256]   = [0; 256];
    var c:    i64       = 0;
    guard h2_pair_handshake(cli, srv, out[..]) else { return false; }

    // RFC 9113 §8.1: 1xx response HEADERS with END_STREAM is a stream protocol error.
    let n1, ok1 = cli_encode_req(cli, 1, "GET", "/", true, "", "", wire[..], out[..]);
    guard ok1 && n1 > 0 else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 5, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 1,
    ) else { return false; }
    wire[9] = 0x08;
    wire[10] = 0x03;
    wire[11] = '1';
    wire[12] = '0';
    wire[13] = '0';
    let e1 = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..14], eof: false }, c, out[..], DST_BASE_NS,
    );
    guard c == 14 && is_rst_proto_err(e1, 1) else { return false; }

    // RFC 9113 §8.1 / RFC 9110 §15.4.5: 304 with Content-Length is metadata only, no body.
    let n3, ok3 = cli_encode_req(cli, 3, "GET", "/cached", true, "", "", wire[..], out[..]);
    guard ok3 && n3 > 0 else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 6, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 3,
    ) else { return false; }
    wire[9] = 0x8B;
    wire[10] = 0x0F;
    wire[11] = 0x0D;
    wire[12] = 0x02;
    wire[13] = '1';
    wire[14] = '0';
    let e3 = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..15], eof: false }, c, out[..], DST_BASE_NS,
    );
    let ok_304 = match e3 {
        Deliver d => is_headers_match(d.ev, 3, ":status", "304"),
        _ => false,
    };
    guard c == 15 && ok_304 else { return false; }

    // RFC 9113 §8.1: HEAD response with non-zero Content-Length carries no body.
    let n5, ok5 = cli_encode_req(cli, 5, "HEAD", "/file", true, "", "", wire[..], out[..]);
    guard ok5 && n5 > 0 else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 6, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 5,
    ) else { return false; }
    wire[9] = 0x88;
    wire[10] = 0x0F;
    wire[11] = 0x0D;
    wire[12] = 0x02;
    wire[13] = '1';
    wire[14] = '0';
    let e5 = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..15], eof: false }, c, out[..], DST_BASE_NS,
    );
    let ok_head = match e5 {
        Deliver d => is_headers_match(d.ev, 5, ":status", "200"),
        _ => false,
    };
    guard c == 15 && ok_head else { return false; }

    // Interim 1xx without END_STREAM can be followed by the final response on the same stream.
    let n7, ok7 = cli_encode_req(cli, 7, "GET", "/interim", true, "", "", wire[..], out[..]);
    guard ok7 && n7 > 0 else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 5, spar::H2_FRAME_HEADERS, spar::H2_FLAG_END_HEADERS, 7,
    ) else { return false; }
    wire[9] = 0x08;
    wire[10] = 0x03;
    wire[11] = '1';
    wire[12] = '0';
    wire[13] = '0';
    let e_interim = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..14], eof: false }, c, out[..], DST_BASE_NS,
    );
    let ok_interim = match e_interim {
        Deliver d => is_headers_match(d.ev, 7, ":status", "100"),
        _ => false,
    };
    guard c == 14 && ok_interim else { return false; }
    guard spar::h2_write_frame_hdr(
        wire[..], 0, 1, spar::H2_FRAME_HEADERS,
        spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, 7,
    ) else { return false; }
    wire[9] = 0x88;
    let e_final = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..10], eof: false }, c, out[..], DST_BASE_NS,
    );
    let ok_final = match e_final {
        Deliver d => is_headers_match(d.ev, 7, ":status", "200"),
        _ => false,
    };
    return c == 10 && ok_final;
}

fn raw_resp_has_header_ci(wire: const u8[:], name: const u8[:]) -> bool {
    var rest = wire;
    while rest.len > 0 {
        let line, tail, has_nl = goose_core::split_once_byte(rest, '\n');
        let stripped = if line.len > 0 && line[line.len - 1] == '\r' {
            line[..line.len - 1]
        } else {
            line
        };
        guard stripped.len > 0 else { break; }
        let h_name, _, has_col = goose_core::split_once_byte(stripped, ':');
        if has_col && goose_core::eq_ascii_fold(goose_core::trim_lws(h_name), name) { return true; }
        guard has_nl else { break; }
        rest = tail;
    }
    return false;
}

fn test_s13_h1_chunk_ext_and_empty_status_cl() -> bool {
    // RFC 9112 §7.1.1 chunk-ext ABNF.
    let sz1, ext1, err1 = spar::parse_h1_chunk_size("1a;ext=1");
    let _, _, err2 = spar::parse_h1_chunk_size("5;=bad");
    let _, _, err3 = spar::parse_h1_chunk_size("5;foo=\"unterminated");
    let _, _, err4 = spar::parse_h1_chunk_size("5;foo=bar ");
    let sz5, _, err5 = spar::parse_h1_chunk_size("5; foo = \"bar\" ;baz");
    guard sz1 == 26 && ext1 == 5 && err1 == spar::ProtoError.None &&
          sz5 == 5 && err5 == spar::ProtoError.None &&
          err2 == spar::ProtoError.BadFrame && err3 == spar::ProtoError.BadFrame &&
          err4 == spar::ProtoError.BadFrame else {
        return false;
    }

    // RFC 9112 §6.1 / RFC 9110 §8.6: 1xx and 204 responses must not carry Content-Length.
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    guard push_raw_quill(q, sc, ":status", "204", spar::KnownId.Status) &&
          push_raw_quill(q, sc, "content-length", "5", spar::KnownId.ContentLength) else {
        return false;
    }
    let view = spar::quill_view(q, "", sc[..]);
    var srv = spar::H1Conn { .. };
    spar::h1_reset(srv, spar::Role.Server, true);
    var out: u8[512] = [0; 512];
    var c:   i64     = 0;
    let eff = spar::h1_step(
        srv, spar::Input.SendHead { stream_id: 1, view: view, end_stream: true },
        c, out[..], DST_BASE_NS,
    );
    let ok_204 = match eff {
        Send s => goose_core::contains(s.data, "HTTP/1.1 204 ") &&
            !raw_resp_has_header_ci(s.data, "content-length") &&
            !raw_resp_has_header_ci(s.data, "transfer-encoding"),
        _ => false,
    };
    return ok_204;
}

// RFC 9110 §9.3.6: 2xx CONNECT responses keep the tunnel open and pass raw bytes until EOF.
fn test_s14_h1_connect_tunnel() -> bool {
    var p = spar::ProxyBridge { .. };
    spar::proxy_reset(p);
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var out: u8[4096] = [0; 4096];
    guard h2_pair_handshake(cli, p.h2, out[..]) else { return false; }
    var req_q = spar::Quill { .. };
    var req_sc: u8[..16384] = [];
    guard spar::tunnel_push_hdr(req_q, req_sc, ":method", "CONNECT", true) &&
          spar::tunnel_push_hdr(req_q, req_sc, ":authority", "origin.test:443", true) else {
        return false;
    }
    var req_wire: u8[2048] = [0; 2048];
    var tx:       u8[4096] = [0; 4096];
    var c:        i64      = 0;
    let n_req, ok_req = copy_send_eff(
        spar::h2_step(
            cli,
            spar::Input.SendHead {
                stream_id: 1, view: spar::quill_view(req_q, "", req_sc[..]), end_stream: false,
            },
            c, tx[..], DST_BASE_NS,
        ),
        req_wire[..],
    );
    guard ok_req && n_req > 0 else { return false; }
    var off: i64 = 0;
    while off < n_req {
        let _ = spar::proxy_step_client(p, req_wire[off..n_req], false, c, out[..], DST_BASE_NS);
        guard c > 0 else { return false; }
        off += c;
    }
    guard p.active_h2_stream == 1 && p.h1.active_req_connect else { return false; }
    let resp = "HTTP/1.1 200 Connection Established\r\nContent-Length: 5\r\n\r\ntunnel-ok";
    let r_hdr = spar::proxy_step_upstream(p, resp, false, c, out[..], DST_BASE_NS);
    guard r_hdr.status == spar::ProxyStepStatus.Progressed && c > 0 && c < resp.len &&
          r_hdr.tx_len > 0 && r_hdr.tx_len <= out.len &&
          p.active_h2_stream == 1 && !p.resp_end_seen && !p.h1.keep_alive &&
          p.h1.phase == spar::H1Phase.FixedBody && p.h1.body_rem == -1 else { return false; }
    let b_off = c;
    var cli_c: i64 = 0;
    let e_hdr = spar::h2_step(
        cli, spar::Input.Bytes { data: out[..r_hdr.tx_len], eof: false },
        cli_c, tx[..], DST_BASE_NS,
    );
    let ok_hdr = match e_hdr {
        Deliver d => match d.ev {
            Headers h => h.stream_id == 1 && !h.end_stream &&
                header_matches(h.head, ":status", "200") &&
                spar::quill_find_id(h.head, spar::KnownId.ContentLength) < 0 &&
                spar::quill_find_id(h.head, spar::KnownId.TransferEncoding) < 0,
            _ => false,
        },
        _ => false,
    };
    guard cli_c == r_hdr.tx_len && ok_hdr else { return false; }
    let r_data = spar::proxy_step_upstream(p, resp[b_off..], false, c, out[..], DST_BASE_NS);
    guard r_data.status == spar::ProxyStepStatus.Progressed && c == 9 &&
          r_data.tx_len == 18 && p.active_h2_stream == 1 && !p.resp_end_seen else { return false; }
    let e_data = spar::h2_step(
        cli, spar::Input.Bytes { data: out[..18], eof: false }, cli_c, tx[..], DST_BASE_NS,
    );
    let ok_data = match e_data {
        Deliver d => match d.ev {
            Data dt => dt.stream_id == 1 && !dt.end_stream && dt.chunk == "tunnel-ok",
            _ => false,
        },
        _ => false,
    };
    guard cli_c == 18 && ok_data else { return false; }
    let r_eof = spar::proxy_step_upstream(p, "", true, c, out[..], DST_BASE_NS);
    guard r_eof.status == spar::ProxyStepStatus.Progressed && r_eof.tx_len > 0 &&
          r_eof.tx_len <= out.len && p.resp_end_seen &&
          p.h1.phase == spar::H1Phase.Done else { return false; }
    let e_eof = spar::h2_step(
        cli, spar::Input.Bytes { data: out[..r_eof.tx_len], eof: false },
        cli_c, tx[..], DST_BASE_NS,
    );
    let ok_eof = match e_eof {
        Deliver d => match d.ev {
            Data dt => dt.stream_id == 1 && dt.end_stream && dt.chunk.len == 0,
            _ => false,
        },
        _ => false,
    };
    return cli_c == r_eof.tx_len && ok_eof;
}

fn check_spar_h2_bodyless_data(
    method: const u8[:],
    path:   const u8[:],
    status: const u8[:],
) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var out:  u8[20480] = [0; 20480];
    var wire: u8[512]   = [0; 512];
    guard h2_pair_handshake(cli, srv, out[..]) else { return false; }
    let n1, ok1 = cli_encode_req(cli, 1, method, path, true, "", "", wire[..], out[..]);
    guard ok1 && n1 > 0 else { return false; }
    var c: i64 = 0;
    let req_eff = spar::h2_step(
        srv, spar::Input.Bytes { data: wire[..n1], eof: false }, c, out[..], DST_BASE_NS,
    );
    let got_req = match req_eff {
        Deliver d => match d.ev {
            Headers h => h.stream_id == 1 && h.end_stream,
            _ => false,
        },
        _ => false,
    };
    guard got_req else { return false; }

    var rq = spar::Quill { .. };
    var rsc: u8[..16384] = [];
    guard spar::tunnel_push_hdr(rq, rsc, ":status", status, true) else { return false; }
    let rv = spar::quill_view(rq, "", rsc[..]);
    let nr, okr = copy_send_eff(
        spar::h2_step(
            srv, spar::Input.SendHead { stream_id: 1, view: rv, end_stream: false },
            c, out[..], DST_BASE_NS,
        ),
        wire[..],
    );
    guard okr && nr > 0 else { return false; }
    let hdr_eff = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..nr], eof: false }, c, out[..], DST_BASE_NS,
    );
    let got_hdr = match hdr_eff {
        Deliver d => match d.ev {
            Headers h => h.stream_id == 1 && !h.end_stream,
            _ => false,
        },
        _ => false,
    };
    guard got_hdr else { return false; }

    var dwire: u8[64] = [0; 64];
    let nd, okd = copy_send_eff(
        spar::h2_step(
            srv, spar::Input.SendData { stream_id: 1, data: "x", end_stream: false },
            c, out[..], DST_BASE_NS,
        ),
        dwire[..],
    );
    guard okd && nd > 0 else { return false; }
    let dat_eff = spar::h2_step(
        cli, spar::Input.Bytes { data: dwire[..nd], eof: false }, c, out[..], DST_BASE_NS,
    );
    return match dat_eff {
        Send s => s.data.len == 13 && s.data[3] == spar::H2_FRAME_RST_STREAM &&
            s.data[12] == (spar::H2_ERR_PROTOCOL_ERROR as u8),
        _ => false,
    };
}

fn test_s15_h2_bodyless_data() -> bool {
    return check_spar_h2_bodyless_data("HEAD", "/", "200") &&
        check_spar_h2_bodyless_data("GET", "/x", "204") &&
        check_spar_h2_bodyless_data("GET", "/y", "205") &&
        check_spar_h2_bodyless_data("GET", "/z", "304");
}

fn check_spar_h2_interim_then_unbounded_data() -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var out:  u8[20480] = [0; 20480];
    var wire: u8[512]   = [0; 512];
    guard h2_pair_handshake(cli, srv, out[..]) else { return false; }
    let n1, ok1 = cli_encode_req(cli, 1, "GET", "/interim-body", true, "", "", wire[..], out[..]);
    guard ok1 && n1 > 0 else { return false; }
    var c: i64 = 0;
    let req_eff = spar::h2_step(
        srv, spar::Input.Bytes { data: wire[..n1], eof: false }, c, out[..], DST_BASE_NS,
    );
    let got_req = match req_eff {
        Deliver d => match d.ev {
            Headers h => h.stream_id == 1 && h.end_stream,
            _ => false,
        },
        _ => false,
    };
    guard got_req else { return false; }

    var rq = spar::Quill { .. };
    var rsc: u8[..16384] = [];
    guard spar::tunnel_push_hdr(rq, rsc, ":status", "103", true) else { return false; }
    let nr1, okr1 = copy_send_eff(
        spar::h2_step(
            srv, spar::Input.SendHead {
                stream_id: 1, view: spar::quill_view(rq, "", rsc[..]), end_stream: false,
            }, c, out[..], DST_BASE_NS,
        ),
        wire[..],
    );
    guard okr1 && nr1 > 0 else { return false; }
    let e1 = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..nr1], eof: false }, c, out[..], DST_BASE_NS,
    );
    let got_103 = match e1 {
        Deliver d => match d.ev {
            Headers h => h.stream_id == 1 && h.head.status_code == 103,
            _ => false,
        },
        _ => false,
    };
    guard got_103 else { return false; }

    spar::quill_reset(rq, rsc);
    guard spar::tunnel_push_hdr(rq, rsc, ":status", "200", true) else { return false; }
    let nr2, okr2 = copy_send_eff(
        spar::h2_step(
            srv, spar::Input.SendHead {
                stream_id: 1, view: spar::quill_view(rq, "", rsc[..]), end_stream: false,
            }, c, out[..], DST_BASE_NS,
        ),
        wire[..],
    );
    guard okr2 && nr2 > 0 else { return false; }
    let e2 = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..nr2], eof: false }, c, out[..], DST_BASE_NS,
    );
    let got_200 = match e2 {
        Deliver d => match d.ev {
            Headers h => h.stream_id == 1 && h.head.status_code == 200,
            _ => false,
        },
        _ => false,
    };
    guard got_200 else { return false; }

    let nd, okd = copy_send_eff(
        spar::h2_step(
            srv, spar::Input.SendData { stream_id: 1, data: "hi", end_stream: true },
            c, out[..], DST_BASE_NS,
        ),
        wire[..],
    );
    guard okd && nd > 0 else { return false; }
    let e3 = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..nd], eof: false }, c, out[..], DST_BASE_NS,
    );
    return match e3 {
        Deliver d => match d.ev {
            Data b => b.stream_id == 1 && b.chunk == "hi" && b.end_stream,
            _ => false,
        },
        _ => false,
    };
}

fn check_spar_h2_connect_tunnel_data(status: const u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var out:  u8[20480] = [0; 20480];
    var wire: u8[512]   = [0; 512];
    guard h2_pair_handshake(cli, srv, out[..]) else { return false; }
    var cq = spar::Quill { .. };
    var csc: u8[..16384] = [];
    guard spar::tunnel_push_hdr(cq, csc, ":method", "CONNECT", true) &&
          spar::tunnel_push_hdr(cq, csc, ":authority", "origin.test:443", true) else {
        return false;
    }
    var c: i64 = 0;
    let n1, ok1 = copy_send_eff(
        spar::h2_step(
            cli, spar::Input.SendHead {
                stream_id: 1, view: spar::quill_view(cq, "", csc[..]), end_stream: false,
            }, c, out[..], DST_BASE_NS,
        ),
        wire[..],
    );
    guard ok1 && n1 > 0 else { return false; }
    let req_eff = spar::h2_step(
        srv, spar::Input.Bytes { data: wire[..n1], eof: false }, c, out[..], DST_BASE_NS,
    );
    let got_req = match req_eff {
        Deliver d => match d.ev {
            Headers h => h.stream_id == 1 && !h.end_stream,
            _ => false,
        },
        _ => false,
    };
    guard got_req else { return false; }

    var rq = spar::Quill { .. };
    var rsc: u8[..16384] = [];
    guard spar::tunnel_push_hdr(rq, rsc, ":status", status, true) else { return false; }
    let nr, okr = copy_send_eff(
        spar::h2_step(
            srv, spar::Input.SendHead {
                stream_id: 1, view: spar::quill_view(rq, "", rsc[..]), end_stream: false,
            }, c, out[..], DST_BASE_NS,
        ),
        wire[..],
    );
    guard okr && nr > 0 else { return false; }
    let e_hdr = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..nr], eof: false }, c, out[..], DST_BASE_NS,
    );
    let got_hdr = match e_hdr {
        Deliver d => match d.ev {
            Headers h => h.stream_id == 1 && !h.end_stream &&
                header_matches(h.head, ":status", status),
            _ => false,
        },
        _ => false,
    };
    guard got_hdr else { return false; }

    let nd, okd = copy_send_eff(
        spar::h2_step(
            srv, spar::Input.SendData { stream_id: 1, data: "tun", end_stream: false },
            c, out[..], DST_BASE_NS,
        ),
        wire[..],
    );
    guard okd && nd > 0 else { return false; }
    let e_dat = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[..nd], eof: false }, c, out[..], DST_BASE_NS,
    );
    return match e_dat {
        Deliver d => match d.ev {
            Data b => b.stream_id == 1 && b.chunk == "tun" && !b.end_stream,
            _ => false,
        },
        _ => false,
    };
}

fn test_s16_h2_connect_and_interim_data() -> bool {
    return check_spar_h2_connect_tunnel_data("200") &&
        check_spar_h2_connect_tunnel_data("204") &&
        check_spar_h2_connect_tunnel_data("205") &&
        check_spar_h2_interim_then_unbounded_data();
}

fn main() {
    let ok = spar::run_spar_dst_suite(0x5A17C0FFEE123456);
    assert(ok);
    let ok7 = test_s7_h2_trailers();
    if ok7 { print("SPAR_DST_S7_H2_TRAILERS_OK\n"); }
    let ok8 = test_s8_hpack_size_update();
    if ok8 { print("SPAR_DST_S8_HPACK_SIZE_UPDATE_OK\n"); }
    let ok9 = test_s9_molt_nest_airbrake();
    if ok9 { print("SPAR_DST_S9_MOLT_NEST_OK\n"); }
    let ok9b = test_s9b_authority_host();
    if ok9b { print("SPAR_DST_S9B_AUTH_HOST_OK\n"); }
    let ok9c = test_s9c_h2_security_alerts();
    if ok9c { print("SPAR_DST_S9C_H2_SEC_OK\n"); }
    let ok9d = test_s9d_h1_interim_1xx();
    if ok9d { print("SPAR_DST_S9D_H1_1XX_OK\n"); }
    let ok9e = test_s9e_hpack_and_proxy_queue();
    if ok9e { print("SPAR_DST_S9E_HPACK_PROXY_OK\n"); }
    let ok9f = test_s9f_proxy_flow_and_rst();
    if ok9f { print("SPAR_DST_S9F_PROXY_FLOW_RST_OK\n"); }
    let ok10 = test_s10_airbrake_gcra();
    if ok10 { print("SPAR_DST_S10_AIRBRAKE_GCRA_OK\n"); }
    let ok11 = test_s11_h1_head_response();
    if ok11 { print("SPAR_DST_S11_H1_HEAD_OK\n"); }
    let ok12 = test_s12_h2_response_metadata();
    if ok12 { print("SPAR_DST_S12_H2_RESP_META_OK\n"); }
    let ok13 = test_s13_h1_chunk_ext_and_empty_status_cl();
    if ok13 { print("SPAR_DST_S13_H1_CHUNK_EXT_OK\n"); }
    let ok14 = test_s14_h1_connect_tunnel();
    if ok14 { print("SPAR_DST_S14_H1_CONNECT_TUNNEL_OK\n"); }
    let ok15 = test_s15_h2_bodyless_data();
    if ok15 { print("SPAR_DST_S15_H2_BODYLESS_DATA_OK\n"); }
    let ok16 = test_s16_h2_connect_and_interim_data();
    if ok16 { print("SPAR_DST_S16_H2_CONNECT_INTERIM_OK\n"); }
    assert(ok7 && ok8 && ok9 && ok9b && ok9c && ok9d && ok9e && ok9f && ok10 && ok11 && ok12 && ok13 && ok14 && ok15 && ok16);
    print("SPAR_DST_ALL_OK\n");
}
