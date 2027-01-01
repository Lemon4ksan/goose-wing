// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Header-only HTTP/2 DATA step with flow-control debit and scatter-gather header emission.
// RUN: goose build -O0 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import wing_spar from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";

namespace spar = wing_spar;
namespace core = wing_core;

fn test_prepare_data_frame_header_only() {
    var conn = spar::H2Conn { role: spar::Role.Server, .. };
    conn.preface = spar::H2PrefaceState.Ready;
    conn.conn_send_win = 100;
    conn.peer_max_frame = 16;
    var st = spar::H2Stream { .. };
    st.id = 1;
    st.state = spar::H2StreamState.Open;
    st.send_win = 100;
    conn.streams[0] = st;

    var fout: u8[9] = [0; 9];
    let take1, eff1 = spar::h2_prepare_data_frame(conn, 1, 50, true, fout[..]);
    assert(take1 == 16 && conn.conn_send_win == 84 && conn.streams[0].send_win == 84);
    assert(fout[2] == 16 && fout[3] == spar::H2_FRAME_DATA && fout[4] == 0 && fout[8] == 1);
    let eff1_ok = match eff1 {
        Send d => d.data.len == 9,
        _ => false,
    };
    assert(eff1_ok);

    conn.peer_max_frame = 64;
    var consumed: i64 = 0;
    let eff2 = spar::h2_step(
        conn,
        spar::Input.SendDataHeader { stream_id: 1, payload_len: 34, end_stream: true },
        consumed,
        fout[..],
        0,
    );
    assert(consumed == 34 && conn.conn_send_win == 50 && conn.streams[0].send_win == 50);
    assert(fout[2] == 34 && fout[4] == spar::H2_FLAG_END_STREAM);
    let eff2_ok = match eff2 {
        Send d => d.data.len == 9,
        _ => false,
    };
    assert(eff2_ok);

    var conn2 = spar::H2Conn { role: spar::Role.Server, .. };
    conn2.preface = spar::H2PrefaceState.Ready;
    conn2.conn_send_win = 5;
    conn2.peer_max_frame = 64;
    var st2 = spar::H2Stream { .. };
    st2.id = 1;
    st2.state = spar::H2StreamState.Open;
    st2.send_win = 10;
    conn2.streams[0] = st2;
    var fout2: u8[9] = [0; 9];
    let take2, _ = spar::h2_prepare_data_frame(conn2, 1, 20, true, fout2[..]);
    assert(take2 == 5 && conn2.conn_send_win == 0 && conn2.streams[0].send_win == 5);
    let take3, eff3 = spar::h2_prepare_data_frame(conn2, 1, 5, false, fout2[..]);
    assert(take3 == 0);
    let eff3_ok = match eff3 {
        NeedBytes n => n.min_bytes == 9,
        _ => false,
    };
    assert(eff3_ok);

    var conn3 = spar::H2Conn { role: spar::Role.Server, .. };
    conn3.preface = spar::H2PrefaceState.Ready;
    conn3.conn_send_win = 10;
    conn3.peer_max_frame = 64;
    var st3 = spar::H2Stream { .. };
    st3.id = 1;
    st3.state = spar::H2StreamState.Open;
    st3.send_win = 10;
    conn3.streams[0] = st3;
    var out_short: u8[8] = [0; 8];
    let take4, eff4 = spar::h2_prepare_data_frame(conn3, 1, 1, false, out_short[..]);
    assert(take4 == 0 && conn3.conn_send_win == 10 && conn3.streams[0].send_win == 10);
    let eff4_ok = match eff4 {
        Close c => c.err == spar::ProtoError.OutputFull,
        _ => false,
    };
    assert(eff4_ok);
}

fn test_send_data_header_zero_length_and_end() {
    var conn = spar::H2Conn { role: spar::Role.Server, .. };
    conn.preface = spar::H2PrefaceState.Ready;
    conn.conn_send_win = 10;
    conn.peer_max_frame = 64;
    var st = spar::H2Stream { .. };
    st.id = 3;
    st.state = spar::H2StreamState.Open;
    st.send_win = 10;
    conn.streams[0] = st;
    var c:   i64   = 0;
    var out: u8[9] = [0; 9];
    let eff = spar::h2_step(
        conn,
        spar::Input.SendDataHeader { stream_id: 3, payload_len: 0, end_stream: true },
        c,
        out[..],
        0,
    );
    assert(c == 0 && conn.conn_send_win == 10 && conn.streams[0].send_win == 10);
    assert(out[2] == 0 && out[4] == spar::H2_FLAG_END_STREAM && out[8] == 3);
    let ok = match eff {
        Send d => d.data.len == 9,
        _ => false,
    };
    assert(ok);
}

fn main() {
    test_prepare_data_frame_header_only();
    test_send_data_header_zero_length_and_end();
    print("spar_header_only_ok: true\n");
}

// CHECK: spar_header_only_ok: true
