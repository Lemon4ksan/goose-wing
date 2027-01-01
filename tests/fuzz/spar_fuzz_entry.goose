// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone white-box fuzz and invariant harness for wing_spar (zero globals,
// zero [>..] declarations in harness code, zero goose-crypto, shim/core_base.c only).
// Note: os::args() in ::main() returns stdlib's u8[:][>..] solely to parse optional CLI flags.
//
// Targets:
//   0: h1_step Server/Client fuzz + 1-byte split equivalence + smuggling/syntax rejection
//   1: hpack_decode_block (req/resp & Trailers) + Huffman/int/size-upd/dt-sync checks
//   2: h2_step framed fuzz + preface/SETTINGS/CONTINUATION/DATA-pad/RST/WIN/PING/trailers
//   3: hpack_encode_block <-> hpack_decode_block roundtrip across table-size shrinks
//   4: ProxyBridge H2<->H1 fuzz + hop-by-hop stripping + QuillView lifetime safety
//   5: Tunnel randomized ChaosConfig seed sweep (64 seeds default) + negative drop sweep
namespace wing_spar_fuzz;

import std;
import os;
import wing_spar from "../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";

namespace core = wing_core;
namespace spar = wing_spar;

const DEFAULT_SEED:         u64 = 0x5A17F02212345678;
const DEFAULT_ITERS:        u64 = 256;
const DEFAULT_TUNNEL_SEEDS: u64 = 64;
const BASE_NS:              u64 = 1000000000;
const FNV_PRIME:            u64 = 0x00000100000001B3;

const INTERESTING_BYTES: const u8[20] = [
    '\r', '\n', ':', ' ', '\t', ';', ',', '0', '9', '/',
    0x00, 0x01, 0x0F, 0x10, 0x20, 0x3F, 0x40, 0x7F, 0x80, 0xFF,
];
const MAX_CHUNK_CHOICES: const i64[13] = [
    1, 2, 3, 5, 7, 13, 24, 37, 64, 128, 512, 2048, 16384,
];
const HPACK_SIZES: const u32[9] = [0, 32, 64, 128, 256, 512, 1024, 2048, 4096];
const TOK_CHARS: const u8[16] = [
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', '0', '1', '2', '3', '-', '_', '.', 'x',
];

struct H1Trace {
    head_count:    i64              = 0,
    trailer_count: i64              = 0,
    body_len:      i64              = 0,
    body_hash:     u64              = 0xCBF29CE484222325,
    head_hash:     u64              = 0xCBF29CE484222325,
    tr_hash:       u64              = 0xCBF29CE484222325,
    end_seen:      i64              = 0,
    closed:        bool             = false,
    close_err:     spar::ProtoError = spar::ProtoError.None,
    final_phase:   spar::H1Phase    = spar::H1Phase.StartLine,
}

enum SplitMode {
    Whole,
    Split1,
}

inline fn fnv_u8(h: u64, b: u8) -> u64 {
    return (h ^ (b as u64)) * FNV_PRIME;
}

inline fn fnv_u64(h: u64, v: u64) -> u64 {
    var acc = h;
    for i in 8 {
        acc = fnv_u8(acc, ((v >> ((i * 8) as u64)) & 0xFF) as! u8);
    }
    return acc;
}

inline fn fnv_bytes(h: u64, s: const u8[:]) -> u64 {
    var acc = h;
    for b in s {
        acc = fnv_u8(acc, b);
    }
    return fnv_u8(acc, 0xFF);
}

fn fuzz_fail(target: const u8[:], seed: u64, iter: u64, msg: const u8[:]) {
    var line: u8[..256] = [];
    let ok0 = line.try_append("FAIL target=") && line.try_append(target) &&
        line.try_append(" seed=");
    if ok0 && line.cap - line.len >= 24 { goose_core::format_u64_hex(seed, line, false); }
    let ok1 = line.try_append(" iter=");
    if ok1 && line.cap - line.len >= 24 { goose_core::format_u64_dec(iter, line); }
    let _ = line.try_append(" ") && line.try_append(msg) && line.try_append("\n");
    write_stderr(line[..]);
}

inline fn rng_range(rng: goose_core::WyRand&, limit: u64) -> u64 {
    guard limit > 1 else { return 0; }
    return goose_core::fast_range_biased_u64(goose_core::next_u64(rng), limit);
}

fn mutate_bytes(rng: goose_core::WyRand&, buf: u8[..2048]&, max_len: i64) {
    let cap_lim = min(max_len, buf.cap);
    let rounds = 1 + (rng_range(rng, 4) as! i64);
    for _ in rounds {
        let op = rng_range(rng, 6);
        if op == 0 && buf.len > 0 {
            let i = rng_range(rng, buf.len as! u64) as! i64;
            buf[i] = (goose_core::next_u64(rng) & 0xFF) as! u8;
        } else if op == 1 && buf.len > 0 {
            let i = rng_range(rng, buf.len as! u64) as! i64;
            buf[i] ^= (1 as u8) << ((rng_range(rng, 8)) as! u8);
        } else if op == 2 && buf.len > 0 {
            let i = rng_range(rng, buf.len as! u64) as! i64;
            let pick = rng_range(rng, INTERESTING_BYTES.len as! u64) as! i64;
            buf[i] = INTERESTING_BYTES[pick];
        } else if op == 3 && buf.len < cap_lim {
            let pick = rng_range(rng, INTERESTING_BYTES.len as! u64) as! i64;
            let _ = buf.try_push(INTERESTING_BYTES[pick]);
        } else if op == 4 && buf.len > 1 {
            let new_len = rng_range(rng, buf.len as! u64) as! i64;
            buf.resize(new_len);
        } else if buf.len >= 2 {
            let a = rng_range(rng, buf.len as! u64) as! i64;
            let b = rng_range(rng, buf.len as! u64) as! i64;
            let tmp = buf[a];
            buf[a] = buf[b];
            buf[b] = tmp;
        }
    }
}

fn fill_random_bytes(rng: goose_core::WyRand&, buf: u8[..2048]&, max_len: i64) {
    buf.clear();
    let n = rng_range(rng, (min(max_len, buf.cap) + 1) as! u64) as! i64;
    for _ in n {
        let pick = if rng_range(rng, 3) == 0 {
            INTERESTING_BYTES[rng_range(rng, INTERESTING_BYTES.len as! u64) as! i64]
        } else {
            (goose_core::next_u64(rng) & 0xFF) as! u8
        };
        let _ = buf.try_push(pick);
    }
}

fn hash_quill_view(h: u64, v: const spar::QuillView&) -> u64 {
    var acc = fnv_u64(h, v.status_code as! u64);
    acc = fnv_u64(acc, v.cl_val as! u64);
    acc = fnv_u64(acc, v.msg_flags as! u64);
    acc = fnv_u64(acc, v.entries.len as! u64);
    for e in v.entries {
        acc = fnv_u8(acc, e.name_id);
        acc = fnv_bytes(acc, spar::quill_name(v, e));
        acc = fnv_bytes(acc, spar::quill_val(v, e));
    }
    return acc;
}

fn hpack_dt_ok(dt: const spar::HpackDynTable&) -> bool {
    guard dt.count <= 128 && dt.head < 128 && dt.write_pos <= 4096 else { return false; }
    guard dt.used_bytes <= dt.current_max && dt.current_max <= dt.max_allowed &&
          dt.max_allowed <= 4096 else { return false; }
    if dt.count == 0 && (dt.head != 0 || dt.write_pos != 0 || dt.used_bytes != 0) {
        return false;
    }
    if dt.size_upd_pend && dt.min_pending > dt.max_allowed { return false; }
    return true;
}

fn copy_send_eff(eff: spar::Effect, dst: u8[:]) -> i64, bool {
    var n: i64 = 0;
    var ok = false;
    match eff {
        Send sn => {
            if sn.data.len <= dst.len {
                if sn.data.len > 0 { dst[..sn.data.len].copy_from(sn.data); }
                n = sn.data.len;
                ok = true;
            }
        },
        _ => {},
    };
    return n, ok;
}

fn h2_is_rst(eff: spar::Effect, sid: u32, code: u32) -> bool {
    return match eff {
        Send sn => sn.data.len == 13 && sn.data[3] == spar::H2_FRAME_RST_STREAM &&
            goose_core::read_be_u32(sn.data, 5) == (sid & 0x7FFFFFFF) &&
            goose_core::read_be_u32(sn.data, 9) == code,
        _ => false,
    };
}

fn h2_is_goaway_close(
    srv:  spar::H2Conn&,
    eff:  spar::Effect,
    err:  spar::ProtoError,
    code: u32,
    out:  u8[:],
) -> bool {
    let go_ok = match eff {
        Send sn => sn.data.len == 17 && sn.data[3] == spar::H2_FRAME_GOAWAY &&
            goose_core::read_be_u32(sn.data, 13) == code,
        _ => false,
    };
    guard go_ok else { return false; }
    var fc: i64 = 0;
    let ceff = spar::h2_step(srv, spar::Input.Flush, fc, out, BASE_NS);
    return match ceff {
        Close cl => cl.err == err && cl.wire_code == code,
        _ => false,
    };
}

fn h2_pair_ready(cli: spar::H2Conn&, srv: spar::H2Conn&, out: u8[:]) -> bool {
    var c2s: u8[256] = [0; 256];
    var s2c: u8[256] = [0; 256];
    var ack: u8[32]  = [0; 32];
    var c:   i64     = 0;
    let c0, ok0 = copy_send_eff(spar::h2_step(cli, spar::Input.Flush, c, out, BASE_NS), c2s[..]);
    guard ok0 && c0 == 63 else { return false; }
    let s0, oks0 = copy_send_eff(
        spar::h2_step(srv, spar::Input.Bytes { data: c2s[..c0], eof: false }, c, out, BASE_NS),
        s2c[..],
    );
    guard oks0 && c == 24 && s0 == 39 else { return false; }
    let s1, oks1 = copy_send_eff(
        spar::h2_step(srv, spar::Input.Bytes { data: c2s[24..c0], eof: false }, c, out, BASE_NS),
        s2c[s0..],
    );
    guard oks1 && c == 39 && s1 == 9 else { return false; }
    let a0, oka0 = copy_send_eff(
        spar::h2_step(cli, spar::Input.Bytes { data: s2c[..48], eof: false }, c, out, BASE_NS),
        ack[..],
    );
    guard oka0 && c == 39 && a0 == 9 else { return false; }
    let _ = spar::h2_step(
        cli, spar::Input.Bytes { data: s2c[39..48], eof: false }, c, out, BASE_NS,
    );
    guard c == 9 else { return false; }
    let _ = spar::h2_step(srv, spar::Input.Bytes { data: ack[..9], eof: false }, c, out, BASE_NS);
    return c == 9 && cli.preface == spar::H2PrefaceState.Ready &&
        srv.preface == spar::H2PrefaceState.Ready;
}

fn h2_open_stream_on_srv(
    cli:   spar::H2Conn&,
    srv:   spar::H2Conn&,
    sid:   u32,
    end_s: bool,
    out:   u8[:],
) -> bool {
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    let view, ok_b = spar::tunnel_build_req(q, sc, "POST", "/fuzz", "", false);
    guard ok_b else { return false; }
    var wire: u8[256] = [0; 256];
    var c:    i64     = 0;
    let n, ok = copy_send_eff(
        spar::h2_step(
            cli, spar::Input.SendHead { stream_id: sid, view: view, end_stream: end_s },
            c, out, BASE_NS,
        ),
        wire[..],
    );
    guard ok else { return false; }
    let eff = spar::h2_step(
        srv, spar::Input.Bytes { data: wire[..n], eof: false }, c, out, BASE_NS,
    );
    let got = match eff {
        Deliver dl => match dl.ev {
            Headers hd => hd.stream_id == sid,
            _ => false,
        },
        _ => false,
    };
    return got && c == n;
}

// ---- Target 0: H1 step fuzz + 1-byte split equivalence + rejection invariants ----

fn h1_record_event(tr: H1Trace&, ev: spar::HttpEvent) {
    match ev {
        Headers hd => {
            tr.head_count += 1;
            tr.head_hash = hash_quill_view(tr.head_hash, hd.head);
            tr.head_hash = fnv_u8(tr.head_hash, if hd.end_stream { 1 } else { 0 });
            if hd.end_stream { tr.end_seen += 1; }
        },
        Data bd => {
            tr.body_len += bd.chunk.len;
            for b in bd.chunk {
                tr.body_hash = fnv_u8(tr.body_hash, b);
            }
            if bd.end_stream { tr.end_seen += 1; }
        },
        Trailers tl => {
            tr.trailer_count += 1;
            tr.tr_hash = hash_quill_view(tr.tr_hash, tl.trailers);
            tr.end_seen += 1;
        },
        _ => {},
    };
}

fn h1_flush_close(conn: spar::H1Conn&, tr: H1Trace&, out: u8[:]) {
    var fc: i64 = 0;
    let ceff = spar::h1_step(conn, spar::Input.Flush, fc, out, BASE_NS);
    match ceff {
        Close cl => { tr.closed = true; tr.close_err = cl.err; },
        _ => {},
    };
}

fn run_h1_trace(
    role: spar::Role,
    raw:  const u8[:],
    mode: SplitMode,
    out:  u8[:],
) -> H1Trace, bool {
    var conn = spar::H1Conn { role: role, .. };
    var tr = H1Trace { .. };
    var off: i64 = 0;
    var win: i64 = if mode == SplitMode.Split1 && raw.len > 0 { 1 } else { raw.len };
    let max_steps = raw.len * 4 + 64;
    for _ in max_steps {
        let slice = raw[off..win];
        let eof = win == raw.len;
        var c: i64 = 0;
        let eff = spar::h1_step(conn, spar::Input.Bytes { data: slice, eof: eof }, c, out, BASE_NS);
        guard c >= 0 && c <= slice.len else { return tr, false; }
        off += c;
        if win < off { win = off; }
        match eff {
            Deliver dl => { h1_record_event(tr, dl.ev); },
            Send _ => { h1_flush_close(conn, tr, out); break; },
            Close cl => { tr.closed = true; tr.close_err = cl.err; break; },
            _ => {
                if win < raw.len { win += 1; } else { break; }
            },
        };
    }
    tr.final_phase = conn.phase;
    return tr, true;
}

fn h1_traces_eq(a: const H1Trace&, b: const H1Trace&) -> bool {
    return a.head_count == b.head_count && a.trailer_count == b.trailer_count &&
        a.body_len == b.body_len && a.body_hash == b.body_hash &&
        a.head_hash == b.head_hash && a.tr_hash == b.tr_hash &&
        a.end_seen == b.end_seen && a.closed == b.closed &&
        a.close_err == b.close_err && a.final_phase == b.final_phase;
}

fn h1_expect_reject(raw: const u8[:], exp_err: spar::ProtoError, out: u8[:]) -> bool {
    var srv = spar::H1Conn { role: spar::Role.Server, .. };
    var c: i64 = 0;
    let eff = spar::h1_step(srv, spar::Input.Bytes { data: raw, eof: false }, c, out, BASE_NS);
    let got_400 = match eff {
        Send sn => sn.data.len >= 12 && sn.data[..12] == "HTTP/1.1 400",
        _ => false,
    };
    guard got_400 else { return false; }
    let ceff = spar::h1_step(srv, spar::Input.Flush, c, out, BASE_NS);
    return match ceff {
        Close cl => cl.err == exp_err && cl.wire_code == 400,
        _ => false,
    };
}

fn run_h1_reject_checks(seed: u64, out: u8[:]) -> bool {
    var cl_te: u8[..128] = [];
    var te_cl: u8[..128] = [];
    guard cl_te.try_append("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n") &&
          cl_te.try_append("Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n") &&
          te_cl.try_append("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n") &&
          te_cl.try_append("Content-Length: 4\r\n\r\n0\r\n\r\n") else { return false; }
    let ok = h1_expect_reject(cl_te[..], spar::ProtoError.SmuggleClTe, out) &&
        h1_expect_reject(te_cl[..], spar::ProtoError.SmuggleClTe, out) &&
        h1_expect_reject(
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", spar::ProtoError.DuplicateHost, out,
        ) &&
        h1_expect_reject(
            "GET / HTTP/1.1\r\nHost: a\r\nhOsT: a\r\n\r\n", spar::ProtoError.DuplicateHost, out,
        ) &&
        h1_expect_reject(
            "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n cont\r\n\r\n",
            spar::ProtoError.InvalidHeader, out,
        ) &&
        h1_expect_reject(
            "GET / HTTP/1.1\r\nHost: a\r\n\tcont\r\n\r\n", spar::ProtoError.InvalidHeader, out,
        ) &&
        h1_expect_reject(
            "GET / HTTP/1.1\nHost: a\r\n\r\n", spar::ProtoError.InvalidHeader, out,
        ) &&
        h1_expect_reject(
            "GET / HTTP/1.1\rX\r\nHost: a\r\n\r\n", spar::ProtoError.InvalidHeader, out,
        ) &&
        h1_expect_reject(
            "GET / HTTP/1.1\r\nHost: a\nX: 1\r\n\r\n", spar::ProtoError.InvalidHeader, out,
        ) &&
        h1_expect_reject(
            "GET / HTTP/1.1\r\nHost: a\rX\r\n\r\n", spar::ProtoError.InvalidHeader, out,
        ) &&
        h1_expect_reject(
            "GET / HTTP/1.1\r\nX-A: 1\r\n\r\n", spar::ProtoError.InvalidHeader, out,
        ) &&
        h1_expect_reject(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            spar::ProtoError.InvalidHeader, out,
        ) &&
        h1_expect_reject(
            "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            spar::ProtoError.InvalidHeader, out,
        );
    if !ok { fuzz_fail("h1", seed, 0, "rejection invariant failed"); }
    return ok;
}

fn h1_seed_corpus(buf: u8[..2048]&, idx: u64) {
    buf.clear();
    let pick = idx % 4;
    if pick == 0 {
        let _ = buf.try_append("GET /hello HTTP/1.1\r\nHost: a.local\r\nX-T: 1\r\n\r\n");
    } else if pick == 1 {
        let _ = buf.try_append("POST /p HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
        let _ = buf.try_append("5\r\nhello\r\n0\r\nx-tr: ok\r\n\r\n");
    } else if pick == 2 {
        let _ = buf.try_append("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld");
    } else {
        let _ = buf.try_append(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        );
    }
}

fn fuzz_target_h1(seed: u64, iters: u64, out: u8[:]) -> bool {
    guard run_h1_reject_checks(seed, out) else { return false; }
    var rng = goose_core::new_wyrand(seed);
    var buf: u8[..2048] = [];
    var i:   u64        = 0;
    while i < iters {
        if i % 3 == 0 {
            fill_random_bytes(rng, buf, 512);
        } else {
            h1_seed_corpus(buf, i);
            mutate_bytes(rng, buf, 512);
        }
        let role = if (i & 1) == 0 { spar::Role.Server } else { spar::Role.Client };
        let t_all, ok_a = run_h1_trace(role, buf[..], SplitMode.Whole, out);
        let t_sp1, ok_b = run_h1_trace(role, buf[..], SplitMode.Split1, out);
        guard ok_a && ok_b else {
            fuzz_fail("h1", seed, i, "consumed out of range");
            return false;
        }
        guard h1_traces_eq(t_all, t_sp1) else {
            fuzz_fail("h1", seed, i, "whole vs 1-byte split mismatch");
            return false;
        }
        i += 1;
    }
    return true;
}

// ---- Target 1: HPACK decode adversarial + dynamic-table sync + fuzz ----

fn hpack_expect_err(
    src:  const u8[:],
    exp:  spar::ProtoError,
    kind: spar::HpackBlockKind,
) -> bool {
    var dt = spar::HpackDynTable { .. };
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    let err = spar::hpack_decode_block(dt, src, q, sc, 16384, kind);
    return err == exp && q.entries.len == 0 && sc.len == 0 && hpack_dt_ok(dt);
}

fn run_hpack_static_checks(seed: u64) -> bool {
    let bad_eos:     const u8[6] = [0x41, 0x84, 0xFF, 0xFF, 0xFF, 0xFF];
    let bad_pad:     const u8[3] = [0x41, 0x81, 0x00];
    let bad_8pad:    const u8[3] = [0x41, 0x81, 0xFF];
    let trunc_huff:  const u8[3] = [0x41, 0x82, 0xF1];
    let ovf_int1:    const u8[7] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    let ovf_int2:    const u8[6] = [0xFF, 0x80, 0x80, 0x80, 0x80, 0x10];
    let ovf_upd:     const u8[6] = [0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F];
    let upd_too_big: const u8[3] = [0x3F, 0xE2, 0x1F];
    let upd_after:   const u8[4] = [0x82, 0x20, 0x86, 0x84];
    let idx_zero:    const u8[1] = [0x80];
    let idx_oob:     const u8[1] = [0xBE];
    let tr_pseudo:   const u8[1] = [0x88];
    let tr_cl:       const u8[4] = [0x0F, 0x0D, 0x01, '0'];
    let tr_host:     const u8[4] = [0x0F, 0x17, 0x01, 'a'];
    let req_k = spar::HpackBlockKind.RequestHeaders;
    let tr_k = spar::HpackBlockKind.Trailers;
    let ok_base = hpack_expect_err(bad_eos[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(bad_pad[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(bad_8pad[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(trunc_huff[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(ovf_int1[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(ovf_int2[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(ovf_upd[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(upd_too_big[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(upd_after[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(idx_zero[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(idx_oob[..], spar::ProtoError.CompressionError, req_k) &&
        hpack_expect_err(tr_pseudo[..], spar::ProtoError.ProtocolError, tr_k) &&
        hpack_expect_err(tr_cl[..], spar::ProtoError.ProtocolError, tr_k) &&
        hpack_expect_err(tr_host[..], spar::ProtoError.ProtocolError, tr_k);
    if !ok_base { fuzz_fail("hpack", seed, 0, "malformed block check failed"); return false; }
    var u17_blk: u8[20] = [0x20; 20];
    u17_blk[17] = 0x82;
    u17_blk[18] = 0x86;
    u17_blk[19] = 0x84;
    if !hpack_expect_err(u17_blk[..], spar::ProtoError.CompressionError, req_k) {
        fuzz_fail("hpack", seed, 1, "17 size-update boundary failed");
        return false;
    }
    return run_hpack_sync_checks(seed);
}

fn run_hpack_sync_checks(seed: u64) -> bool {
    var dt = spar::HpackDynTable { .. };
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    // Valid 16 size updates followed by GET http / must succeed.
    var u16_blk: u8[19] = [0x20; 19];
    u16_blk[16] = 0x82;
    u16_blk[17] = 0x86;
    u16_blk[18] = 0x84;
    let req_k = spar::HpackBlockKind.RequestHeaders;
    guard spar::hpack_decode_block(dt, u16_blk[..], q, sc, 16384, req_k) == spar::ProtoError.None &&
          q.entries.len == 3 && dt.current_max == 0 else {
        fuzz_fail("hpack", seed, 2, "16 size updates valid block failed");
        return false;
    }
    // Failing multi-field block with stream error (InvalidHeader) must keep dt synced
    // while wiping quill and scratch.
    var dt2 = spar::HpackDynTable { .. };
    let bad_multi: const u8[23] = [
        0x82, 0x87, 0x84,
        0x40, 0x06, 'x', '-', 's', 'y', 'n', 'c', 0x02, 'o', 'k',
        0x40, 0x05, 'X', '-', 'B', 'a', 'd', 0x01, '1',
    ];
    let err1 = spar::hpack_decode_block(dt2, bad_multi[..], q, sc, 16384, req_k);
    guard err1 == spar::ProtoError.InvalidHeader && q.entries.len == 0 && sc.len == 0 &&
          dt2.count == 2 && dt2.used_bytes == 78 && hpack_dt_ok(dt2) else {
        fuzz_fail("hpack", seed, 3, "invalid-header dynamic-table sync failed");
        return false;
    }
    // Duplicate :method followed by incremental header must also keep dt synced.
    var dt3 = spar::HpackDynTable { .. };
    let dup_pseudo: const u8[26] = [
        0x82, 0x87, 0x84,
        0x40, 0x06, 'x', '-', 's', 'y', 'n', 'c', 0x02, 'o', 'k',
        0x83,
        0x40, 0x07, 'x', '-', 'a', 'f', 't', 'e', 'r', 0x01, 'y',
    ];
    let err2 = spar::hpack_decode_block(dt3, dup_pseudo[..], q, sc, 16384, req_k);
    guard err2 == spar::ProtoError.ProtocolError && q.entries.len == 0 && sc.len == 0 &&
          dt3.count == 2 && hpack_dt_ok(dt3) else {
        fuzz_fail("hpack", seed, 4, "dup-pseudo dynamic-table sync failed");
        return false;
    }
    return true;
}

fn check_decoded_quill(q: const spar::Quill&, sc: const u8[:], is_tr: bool) -> bool {
    let view = spar::quill_view(q, "", sc);
    if is_tr && (view.msg_flags & spar::QUILL_MSG_IS_TRAILER) == 0 { return false; }
    for e in view.entries {
        if spar::quill_name(view, e).len == 0 { return false; }
        let _ = spar::quill_val(view, e);
    }
    return true;
}

fn fuzz_target_hpack_decode(seed: u64, iters: u64) -> bool {
    guard run_hpack_static_checks(seed) else { return false; }
    var rng = goose_core::new_wyrand(seed);
    var dt = spar::HpackDynTable { .. };
    var q = spar::Quill { .. };
    var sc:  u8[..16384] = [];
    var buf: u8[..2048]  = [];
    let valid_seed: const u8[13] = [
        0x82, 0x87, 0x84, 0x40, 0x04, 'x', '-', 'a', 'b', 0x02, 'o', 'k', 0xBE,
    ];
    var i: u64 = 0;
    while i < iters {
        if i % 3 == 0 {
            fill_random_bytes(rng, buf, 256);
        } else {
            buf.clear();
            let _ = buf.try_append(valid_seed[..]);
            mutate_bytes(rng, buf, 256);
        }
        let is_tr = (i & 1) == 1;
        let kind = if is_tr {
            spar::HpackBlockKind.Trailers
        } else {
            spar::HpackBlockKind.RequestHeaders
        };
        let err = spar::hpack_decode_block(dt, buf[..], q, sc, 16384, kind);
        guard hpack_dt_ok(dt) else {
            fuzz_fail("hpack_dec", seed, i, "dynamic table invariant violated");
            return false;
        }
        if err != spar::ProtoError.None {
            guard q.entries.len == 0 && sc.len == 0 else {
                fuzz_fail("hpack_dec", seed, i, "dirty quill/scratch on error");
                return false;
            }
            if err == spar::ProtoError.CompressionError ||
               err == spar::ProtoError.HeadersTooLarge {
                dt = spar::HpackDynTable { .. };
            }
        } else if !check_decoded_quill(q, sc[..], is_tr) {
            fuzz_fail("hpack_dec", seed, i, "invalid decoded quill view");
            return false;
        }
        i += 1;
    }
    return true;
}

// ---- Target 2: H2 framed fuzz + defense invariants ----

fn run_h2_preface_and_settings(seed: u64, out: u8[:]) -> bool {
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var c: i64 = 0;
    let bad_pref = "PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n";
    let ep = spar::h2_step(srv, spar::Input.Bytes { data: bad_pref, eof: false }, c, out, BASE_NS);
    let ok_p = match ep {
        Close cl => cl.err == spar::ProtoError.ProtocolError &&
            cl.wire_code == spar::H2_ERR_PROTOCOL_ERROR,
        _ => false,
    };
    guard ok_p else { fuzz_fail("h2", seed, 0, "bad preface accepted"); return false; }
    var frame: u8[32] = [0; 32];
    srv = spar::H2Conn { role: spar::Role.Server, .. };
    let _ = spar::h2_step(
        srv, spar::Input.Bytes { data: spar::H2_CLIENT_PREFACE[..], eof: false }, c, out, BASE_NS,
    );
    guard spar::h2_write_frame_hdr(frame[..], 0, 8, spar::H2_FRAME_PING, 0, 0) else {
        return false;
    }
    let e_init = spar::h2_step(
        srv, spar::Input.Bytes { data: frame[..17], eof: false }, c, out, BASE_NS,
    );
    guard h2_is_goaway_close(
        srv, e_init, spar::ProtoError.ProtocolError, spar::H2_ERR_PROTOCOL_ERROR, out,
    ) else { fuzz_fail("h2", seed, 1, "missing initial SETTINGS allowed"); return false; }
    return run_h2_bad_settings(seed, out);
}

fn h2_bad_settings_case(
    sid:     u32,
    flags:   u8,
    len:     u32,
    set_id:  u16,
    set_val: u32,
    exp_err: spar::ProtoError,
    exp_c:   u32,
    out:     u8[:],
) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_ready(cli, srv, out) else { return false; }
    var f: u8[32] = [0; 32];
    guard spar::h2_write_frame_hdr(f[..], 0, len, spar::H2_FRAME_SETTINGS, flags, sid) else {
        return false;
    }
    if len == 6 {
        guard spar::h2_write_setting(f[..], 9, set_id, set_val) else { return false; }
    }
    var c: i64 = 0;
    let total = 9 + (len as i64);
    let eff = spar::h2_step(
        srv, spar::Input.Bytes { data: f[..total], eof: false }, c, out, BASE_NS,
    );
    return h2_is_goaway_close(srv, eff, exp_err, exp_c, out);
}

fn run_h2_bad_settings(seed: u64, out: u8[:]) -> bool {
    let ok = h2_bad_settings_case(
        1, 0, 0, 0, 0, spar::ProtoError.ProtocolError, spar::H2_ERR_PROTOCOL_ERROR, out,
    ) && h2_bad_settings_case(
        0, 0, 5, 0, 0, spar::ProtoError.FrameSize, spar::H2_ERR_FRAME_SIZE_ERROR, out,
    ) && h2_bad_settings_case(
        0, spar::H2_FLAG_ACK, 6, 0, 0, spar::ProtoError.FrameSize, spar::H2_ERR_FRAME_SIZE_ERROR,
        out,
    ) && h2_bad_settings_case(
        0, 0, 6, spar::H2_SET_ENABLE_PUSH, 2, spar::ProtoError.ProtocolError,
        spar::H2_ERR_PROTOCOL_ERROR, out,
    ) && h2_bad_settings_case(
        0, 0, 6, spar::H2_SET_INITIAL_WINDOW, 0x80000000, spar::ProtoError.FlowControl,
        spar::H2_ERR_FLOW_CONTROL_ERROR, out,
    ) && h2_bad_settings_case(
        0, 0, 6, spar::H2_SET_MAX_FRAME_SIZE, 16383, spar::ProtoError.ProtocolError,
        spar::H2_ERR_PROTOCOL_ERROR, out,
    );
    if !ok { fuzz_fail("h2", seed, 2, "SETTINGS validation check failed"); }
    return ok;
}

fn run_h2_cont_and_ping_checks(seed: u64, out: u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_ready(cli, srv, out) else { return false; }
    var f: u8[32] = [0; 32];
    var c: i64    = 0;
    guard spar::h2_write_frame_hdr(f[..], 0, 1, spar::H2_FRAME_HEADERS, 0, 1) else {
        return false;
    }
    f[9] = 0x82;
    let _ = spar::h2_step(srv, spar::Input.Bytes { data: f[..10], eof: false }, c, out, BASE_NS);
    guard spar::h2_write_frame_hdr(f[..], 0, 1, spar::H2_FRAME_CONTINUATION, 0, 1) else {
        return false;
    }
    f[9] = 0x87;
    for _ in 8 {
        let _ = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..10], eof: false }, c, out, BASE_NS,
        );
    }
    let ef = spar::h2_step(srv, spar::Input.Bytes { data: f[..10], eof: false }, c, out, BASE_NS);
    guard h2_is_goaway_close(
        srv, ef, spar::ProtoError.ContinuationFlood, spar::H2_ERR_ENHANCE_YOUR_CALM, out,
    ) else { fuzz_fail("h2", seed, 3, "CONTINUATION flood not rejected"); return false; }
    cli = spar::H2Conn { role: spar::Role.Client, .. };
    srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_ready(cli, srv, out) else { return false; }
    for i in 16 {
        guard spar::h2_write_frame_hdr(f[..], 0, 8, spar::H2_FRAME_PING, 0, 0) else {
            return false;
        }
        f[16] = i as! u8;
        let ep = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..17], eof: false }, c, out, BASE_NS,
        );
        let ok_ack = match ep {
            Send sn => sn.data.len == 17 && sn.data[3] == spar::H2_FRAME_PING &&
                sn.data[4] == spar::H2_FLAG_ACK && sn.data[9..17] == f[9..17],
            _ => false,
        };
        guard ok_ack else { fuzz_fail("h2", seed, 4, "PING ACK echo mismatch"); return false; }
    }
    let ep_ovf = spar::h2_step(
        srv, spar::Input.Bytes { data: f[..17], eof: false }, c, out, BASE_NS,
    );
    guard h2_is_goaway_close(
        srv, ep_ovf, spar::ProtoError.ProtocolError, spar::H2_ERR_ENHANCE_YOUR_CALM, out,
    ) else { fuzz_fail("h2", seed, 5, "PING flood not rejected"); return false; }
    return true;
}

fn run_h2_data_win_rst_checks(seed: u64, out: u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_ready(cli, srv, out) && h2_open_stream_on_srv(cli, srv, 1, false, out) else {
        return false;
    }
    var big:     u8[12009] = [0; 12009];
    var pad_buf: u8[20]    = [0; 20];
    var c:       i64       = 0;
    guard spar::h2_write_frame_hdr(
        pad_buf[..], 0, 11, spar::H2_FRAME_DATA, spar::H2_FLAG_PADDED, 1,
    ) else {
        return false;
    }
    pad_buf[9] = 5;
    pad_buf[10..15].copy_from("hello");
    let ep = spar::h2_step(
        srv, spar::Input.Bytes { data: pad_buf[..20], eof: false }, c, out, BASE_NS,
    );
    let pad_ok = match ep {
        Deliver dl => match dl.ev {
            Data bd => bd.stream_id == 1 && bd.chunk == "hello" && !bd.end_stream,
            _ => false,
        },
        _ => false,
    };
    guard pad_ok && srv.conn_recv_win == 65524 && srv.conn_recv_consumed == 11 else {
        fuzz_fail("h2", seed, 6, "DATA pad accounting failed");
        return false;
    }
    guard spar::h2_write_frame_hdr(big[..], 0, 12000, spar::H2_FRAME_DATA, 0, 1) else {
        return false;
    }
    for _ in 3 {
        let _ = spar::h2_step(
            srv, spar::Input.Bytes { data: big[..], eof: false }, c, out, BASE_NS,
        );
    }
    let w0 = spar::h2_step(srv, spar::Input.Flush, c, out, BASE_NS);
    let w0_ok = match w0 {
        Send sn => sn.data.len == 13 && sn.data[3] == spar::H2_FRAME_WINDOW_UPDATE &&
            goose_core::read_be_u32(sn.data, 5) == 0 && goose_core::read_be_u32(sn.data, 9) == 36011,
        _ => false,
    };
    let w1 = spar::h2_step(srv, spar::Input.Flush, c, out, BASE_NS);
    let w1_ok = match w1 {
        Send sn => sn.data.len == 13 && sn.data[3] == spar::H2_FRAME_WINDOW_UPDATE &&
            goose_core::read_be_u32(sn.data, 5) == 1 && goose_core::read_be_u32(sn.data, 9) == 36011,
        _ => false,
    };
    guard w0_ok && w1_ok && srv.conn_recv_win == 65535 && srv.conn_recv_consumed == 0 else {
        fuzz_fail("h2", seed, 7, "WINDOW_UPDATE refund failed");
        return false;
    }
    return run_h2_win_rst_trailer_checks(seed, out);
}

fn run_h2_win_rst_trailer_checks(seed: u64, out: u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_ready(cli, srv, out) && h2_open_stream_on_srv(cli, srv, 1, false, out) else {
        return false;
    }
    var f: u8[32] = [0; 32];
    var c: i64    = 0;
    let n0, ok0 = spar::h2_write_u32_frame(f[..], 0, spar::H2_FRAME_WINDOW_UPDATE, 1, 0);
    guard ok0 && h2_is_rst(
        spar::h2_step(srv, spar::Input.Bytes { data: f[..n0], eof: false }, c, out, BASE_NS),
        1, spar::H2_ERR_PROTOCOL_ERROR,
    ) else { fuzz_fail("h2", seed, 8, "stream WINDOW_UPDATE 0 not reset"); return false; }
    let n1, ok1 = spar::h2_write_u32_frame(f[..], 0, spar::H2_FRAME_WINDOW_UPDATE, 0, 0x7FFFFFFF);
    guard ok1 && h2_is_goaway_close(
        srv, spar::h2_step(srv, spar::Input.Bytes { data: f[..n1], eof: false }, c, out, BASE_NS),
        spar::ProtoError.FlowControl, spar::H2_ERR_FLOW_CONTROL_ERROR, out,
    ) else { fuzz_fail("h2", seed, 9, "conn WINDOW_UPDATE overflow not rejected"); return false; }
    cli = spar::H2Conn { role: spar::Role.Client, .. };
    srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_ready(cli, srv, out) && h2_open_stream_on_srv(cli, srv, 1, false, out) else {
        return false;
    }
    // Valid trailer followed by invalid pseudo trailer on stream 3.
    let tr_ok_flags = spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS;
    let tr_pl: const u8[8] = [0x00, 0x03, 'x', '-', 's', 0x02, 'o', 'k'];
    guard spar::h2_write_frame_hdr(f[..], 0, 8, spar::H2_FRAME_HEADERS, tr_ok_flags, 1) else {
        return false;
    }
    f[9..17].copy_from(tr_pl[..]);
    let teff = spar::h2_step(srv, spar::Input.Bytes { data: f[..17], eof: false }, c, out, BASE_NS);
    let got_tr = match teff {
        Deliver dl => match dl.ev {
            Trailers tl => tl.stream_id == 1 &&
                (tl.trailers.msg_flags & spar::QUILL_MSG_IS_TRAILER) != 0,
            _ => false,
        },
        _ => false,
    };
    guard got_tr && h2_open_stream_on_srv(cli, srv, 3, false, out) else {
        fuzz_fail("h2", seed, 10, "valid H2 trailer failed");
        return false;
    }
    guard spar::h2_write_frame_hdr(f[..], 0, 1, spar::H2_FRAME_HEADERS, tr_ok_flags, 3) else {
        return false;
    }
    f[9] = 0x88;
    guard h2_is_rst(
        spar::h2_step(srv, spar::Input.Bytes { data: f[..10], eof: false }, c, out, BASE_NS),
        3, spar::H2_ERR_PROTOCOL_ERROR,
    ) else { fuzz_fail("h2", seed, 11, "pseudo in trailer not reset"); return false; }
    return run_h2_rapid_reset_check(seed, out);
}

fn run_h2_rapid_reset_check(seed: u64, out: u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    guard h2_pair_ready(cli, srv, out) else { return false; }
    var f: u8[32] = [0; 32];
    var c: i64    = 0;
    var tripped = false;
    for i in 101 {
        let sid = ((i as u32) * 2) + 1;
        let _ = spar::h2_write_frame_hdr(
            f[..], 0, 3, spar::H2_FRAME_HEADERS,
            spar::H2_FLAG_END_STREAM | spar::H2_FLAG_END_HEADERS, sid,
        );
        f[9] = 0x82;
        f[10] = 0x86;
        f[11] = 0x84;
        let _ = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..12], eof: false }, c, out, BASE_NS,
        );
        let nr, okr = spar::h2_write_u32_frame(
            f[..], 0, spar::H2_FRAME_RST_STREAM, sid, spar::H2_ERR_CANCEL,
        );
        guard okr else { return false; }
        let eff = spar::h2_step(
            srv, spar::Input.Bytes { data: f[..nr], eof: false }, c, out, BASE_NS,
        );
        if i == 100 {
            tripped = h2_is_goaway_close(
                srv, eff, spar::ProtoError.RapidReset, spar::H2_ERR_ENHANCE_YOUR_CALM, out,
            );
        }
    }
    if !tripped { fuzz_fail("h2", seed, 12, "rapid reset did not trip"); }
    return tripped;
}

fn build_fuzz_h2_frame(rng: goose_core::WyRand&, dst: u8[..2048]&) {
    dst.clear();
    let ftype = rng_range(rng, 12) as! u8;
    let flags = (goose_core::next_u64(rng) & 0xFF) as! u8;
    let sid_pick = rng_range(rng, 6);
    let sid: u32 = match sid_pick {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 5,
        _ => 0x7FFFFFFF,
    };
    let plen = rng_range(rng, 40) as! u32;
    var hdr: u8[9] = [0; 9];
    let _ = spar::h2_write_frame_hdr(hdr[..], 0, plen, ftype, flags, sid);
    let _ = dst.try_append(hdr[..]);
    for _ in (plen as i64) {
        let _ = dst.try_push((goose_core::next_u64(rng) & 0xFF) as! u8);
    }
}

fn h2_invariants_ok(s: const spar::H2Conn&) -> bool {
    return s.conn_recv_win >= 0 && s.conn_recv_win <= spar::H2_MAX_WINDOW &&
        s.conn_send_win <= spar::H2_MAX_WINDOW &&
        s.airbrake.cont_count <= spar::AIRBRAKE_MAX_CONT_FRAMES &&
        s.airbrake.empty_streak <= spar::AIRBRAKE_MAX_EMPTY_STREAK &&
        hpack_dt_ok(s.hpack_dec) && hpack_dt_ok(s.hpack_enc);
}

fn fuzz_target_h2(seed: u64, iters: u64, out: u8[:]) -> bool {
    guard run_h2_preface_and_settings(seed, out) &&
          run_h2_cont_and_ping_checks(seed, out) &&
          run_h2_data_win_rst_checks(seed, out) else { return false; }
    var rng = goose_core::new_wyrand(seed);
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var srv = spar::H2Conn { role: spar::Role.Server, .. };
    var buf: u8[..2048] = [];
    var i:   u64        = 0;
    while i < iters {
        if i % 8 == 0 {
            cli = spar::H2Conn { role: spar::Role.Client, .. };
            srv = spar::H2Conn { role: spar::Role.Server, .. };
            if (i % 16) == 0 { guard h2_pair_ready(cli, srv, out) else { return false; } }
        }
        if rng_range(rng, 4) == 0 {
            fill_random_bytes(rng, buf, 128);
        } else {
            build_fuzz_h2_frame(rng, buf);
        }
        var c: i64 = 0;
        let now = goose_core::add_sat_u64(BASE_NS, rng_range(rng, 6000000000));
        let eff = spar::h2_step(
            srv, spar::Input.Bytes { data: buf[..], eof: (i % 17) == 0 }, c, out, now,
        );
        guard c >= 0 && c <= buf.len && h2_invariants_ok(srv) else {
            fuzz_fail("h2", seed, i, "h2 invariant violated");
            return false;
        }
        let ok_send = match eff {
            Send sn => sn.data.len <= out.len,
            _ => true,
        };
        guard ok_send else { fuzz_fail("h2", seed, i, "send slice exceeded out"); return false; }
        if srv.pending_close != spar::ProtoError.None {
            let _ = spar::h2_step(srv, spar::Input.Flush, c, out, now);
            guard srv.pending_close == spar::ProtoError.None else {
                fuzz_fail("h2", seed, i, "pending_close not cleared");
                return false;
            }
        }
        if (i % 5) == 0 {
            let _ = spar::h2_step(srv, spar::Input.Tick { now_ns: now }, c, out, now);
        }
        i += 1;
    }
    return true;
}

// ---- Target 3: HPACK encode <-> decode roundtrip across size shrinks ----

fn push_rand_tok(rng: goose_core::WyRand&, dst: u8[..64]&, prefix: const u8[:]) {
    dst.clear();
    let _ = dst.try_append(prefix);
    let extra = 1 + (rng_range(rng, 16) as! i64);
    for _ in extra {
        let _ = dst.try_push(TOK_CHARS[rng_range(rng, 16) as! i64]);
    }
}

fn build_hpack_rt_block(
    rng:  goose_core::WyRand&,
    iter: u64,
    q:    spar::Quill&,
    sc:   u8[..16384]&,
) -> spar::Role, bool {
    spar::quill_reset(q, sc);
    let mode = iter % 3;
    var role = spar::Role.Client;
    var ok = true;
    if mode == 0 {
        let m_pick = rng_range(rng, 5);
        let meth = match m_pick {
            0 => "GET",
            1 => "POST",
            2 => "HEAD",
            3 => "OPTIONS",
            _ => "CONNECT",
        };
        ok = spar::tunnel_push_hdr(q, sc, ":method", meth, true);
        if m_pick == 4 {
            ok = ok && spar::tunnel_push_hdr(q, sc, ":authority", "spar.local:443", true);
        } else {
            let path = if m_pick == 3 { "*" } else { "/fuzz/path" };
            ok = ok && spar::tunnel_push_hdr(q, sc, ":scheme", "https", true) &&
                spar::tunnel_push_hdr(q, sc, ":authority", "spar.local", true) &&
                spar::tunnel_push_hdr(q, sc, ":path", path, true);
        }
    } else if mode == 1 {
        role = spar::Role.Server;
        let st_s = match rng_range(rng, 6) {
            0 => "200",
            1 => "204",
            2 => "304",
            3 => "400",
            4 => "404",
            _ => "500",
        };
        ok = spar::tunnel_push_hdr(q, sc, ":status", st_s, true);
    } else {
        q.msg_flags |= spar::QUILL_MSG_IS_TRAILER;
    }
    var nbuf: u8[..64] = [];
    var vbuf: u8[..64] = [];
    let extra = 1 + (rng_range(rng, 6) as! i64);
    for _ in extra {
        push_rand_tok(rng, nbuf, "x-f-");
        push_rand_tok(rng, vbuf, "v-");
        ok = ok && spar::tunnel_push_hdr(q, sc, nbuf[..], vbuf[..], true);
    }
    if mode != 2 && (iter % 4) == 0 {
        ok = ok && spar::tunnel_push_hdr(q, sc, "authorization", "Bearer secret-tok", true);
    }
    if mode != 2 && (iter % 5) == 0 {
        ok = ok && spar::tunnel_push_hdr(q, sc, "content-length", "42", true);
    }
    return role, ok;
}

fn quill_entries_equal(a: const spar::QuillView&, b: const spar::QuillView&) -> bool {
    guard a.entries.len == b.entries.len else { return false; }
    for i in a.entries.len {
        if spar::quill_name(a, a.entries[i]) != spar::quill_name(b, b.entries[i]) ||
           spar::quill_val(a, a.entries[i]) != spar::quill_val(b, b.entries[i]) {
            return false;
        }
    }
    return true;
}

fn run_hpack_outputfull_and_never_idx(seed: u64) -> bool {
    var enc_dt = spar::HpackDynTable { .. };
    var dec_dt = spar::HpackDynTable { .. };
    var q = spar::Quill { .. };
    var sc:   u8[..16384] = [];
    var wire: u8[512]     = [0; 512];
    q.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    guard spar::tunnel_push_hdr(q, sc, "x-sens", "ok", true) else { return false; }
    spar::hpack_dyn_set_max(enc_dt, 64);
    let view = spar::quill_view(q, "", sc[..]);
    let n_fail, e_fail = spar::hpack_encode_block(enc_dt, view, spar::Role.Client, wire[..3]);
    guard n_fail == 0 && e_fail == spar::ProtoError.OutputFull && enc_dt.size_upd_pend &&
          enc_dt.min_pending == 64 && enc_dt.max_allowed == 64 else {
        fuzz_fail("hpack_rt", seed, 0, "OutputFull rollback failed");
        return false;
    }
    let n_ok, e_ok = spar::hpack_encode_block(enc_dt, view, spar::Role.Client, wire[..]);
    guard e_ok == spar::ProtoError.None && n_ok > 2 && (wire[0] & 0xE0) == 0x20 &&
          !enc_dt.size_upd_pend else {
        fuzz_fail("hpack_rt", seed, 1, "size update opcode not emitted/cleared");
        return false;
    }
    var dq = spar::Quill { .. };
    var dsc: u8[..16384] = [];
    let derr = spar::hpack_decode_block(
        dec_dt, wire[..n_ok], dq, dsc, 16384, spar::HpackBlockKind.Trailers,
    );
    guard derr == spar::ProtoError.None && dec_dt.current_max == 64 else {
        fuzz_fail("hpack_rt", seed, 2, "decoder failed size update block");
        return false;
    }
    spar::quill_reset(q, sc);
    q.msg_flags = spar::QUILL_MSG_IS_TRAILER;
    guard spar::tunnel_push_hdr(q, sc, "x-never", "s", true) else { return false; }
    q.entries[0].flags |= spar::QUILL_FLAG_NEVER_INDEX;
    let nv = spar::quill_view(q, "", sc[..]);
    let n_ni, e_ni = spar::hpack_encode_block(enc_dt, nv, spar::Role.Client, wire[..]);
    guard e_ni == spar::ProtoError.None && n_ni > 0 && (wire[0] & 0xF0) == 0x10 else {
        fuzz_fail("hpack_rt", seed, 3, "never-index prefix missing");
        return false;
    }
    return true;
}

fn check_pending_size_prefix(
    wire:    const u8[:],
    exp_min: u32,
    exp_max: u32,
) -> bool {
    guard wire.len > 0 && (wire[0] & 0xE0) == 0x20 else { return false; }
    var pos: i64 = 0;
    let v0, ok0 = spar::hpack_decode_int(wire, pos, 5);
    guard ok0 && v0 == (exp_min as u64) else { return false; }
    if exp_max > exp_min {
        guard pos < wire.len && (wire[pos] & 0xE0) == 0x20 else { return false; }
        let v1, ok1 = spar::hpack_decode_int(wire, pos, 5);
        guard ok1 && v1 == (exp_max as u64) else { return false; }
    }
    return true;
}

fn fuzz_target_hpack_roundtrip(seed: u64, iters: u64) -> bool {
    guard run_hpack_outputfull_and_never_idx(seed) else { return false; }
    var rng = goose_core::new_wyrand(seed);
    var enc_dt = spar::HpackDynTable { .. };
    var dec_dt = spar::HpackDynTable { .. };
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    var dq = spar::Quill { .. };
    var dsc:  u8[..16384] = [];
    var wire: u8[4096]    = [0; 4096];
    var i:    u64         = 0;
    while i < iters {
        if i % 5 == 0 {
            let sz = HPACK_SIZES[rng_range(rng, HPACK_SIZES.len as! u64) as! i64];
            spar::hpack_dyn_set_max(enc_dt, sz);
            if i % 10 == 0 {
                let sz2 = HPACK_SIZES[rng_range(rng, HPACK_SIZES.len as! u64) as! i64];
                spar::hpack_dyn_set_max(enc_dt, sz2);
            }
            if enc_dt.max_allowed > dec_dt.max_allowed {
                dec_dt.max_allowed = enc_dt.max_allowed;
            }
        }
        let was_pend = enc_dt.size_upd_pend;
        let exp_min = enc_dt.min_pending;
        let exp_max = enc_dt.max_allowed;
        let role, ok_b = build_hpack_rt_block(rng, i, q, sc);
        guard ok_b else { fuzz_fail("hpack_rt", seed, i, "req build failed"); return false; }
        let is_tr = (q.msg_flags & spar::QUILL_MSG_IS_TRAILER) != 0;
        let view = spar::quill_view(q, "", sc[..]);
        let enc_len, e_err = spar::hpack_encode_block(enc_dt, view, role, wire[..]);
        guard e_err == spar::ProtoError.None && !enc_dt.size_upd_pend else {
            fuzz_fail("hpack_rt", seed, i, "encode failed or size_upd_pend stuck");
            return false;
        }
        if was_pend && !check_pending_size_prefix(wire[..enc_len], exp_min, exp_max) {
            fuzz_fail("hpack_rt", seed, i, "001xxxxx update prefix mismatch");
            return false;
        }
        let d_kind = if is_tr {
            spar::HpackBlockKind.Trailers
        } else if role == spar::Role.Server {
            spar::HpackBlockKind.ResponseHeaders
        } else {
            spar::HpackBlockKind.RequestHeaders
        };
        let d_err = spar::hpack_decode_block(dec_dt, wire[..enc_len], dq, dsc, 16384, d_kind);
        let dview = spar::quill_view(dq, "", dsc[..]);
        guard d_err == spar::ProtoError.None &&
              enc_dt.current_max == dec_dt.current_max &&
              enc_dt.count == dec_dt.count &&
              enc_dt.used_bytes == dec_dt.used_bytes &&
              quill_entries_equal(view, dview) else {
            fuzz_fail("hpack_rt", seed, i, "roundtrip or dyn-table mismatch");
            return false;
        }
        i += 1;
    }
    return true;
}

// ---- Target 4: ProxyBridge H2<->H1 fuzz + hop-by-hop stripping ----

fn proxy_handshake(cli: spar::H2Conn&, p: spar::ProxyBridge&, out: u8[:]) -> bool {
    var c2s: u8[256] = [0; 256];
    var s2c: u8[256] = [0; 256];
    var ack: u8[32]  = [0; 32];
    var c:   i64     = 0;
    let c0, ok0 = copy_send_eff(spar::h2_step(cli, spar::Input.Flush, c, out, BASE_NS), c2s[..]);
    guard ok0 && c0 == 63 else { return false; }
    let r0 = spar::proxy_step_client(p, c2s[..c0], false, c, out, BASE_NS);
    guard r0.status == spar::ProxyStepStatus.Progressed && c == 24 && r0.tx_len == 39 else {
        return false;
    }
    s2c[..39].copy_from(out[..39]);
    let r1 = spar::proxy_step_client(p, c2s[24..c0], false, c, out, BASE_NS);
    guard r1.status == spar::ProxyStepStatus.Progressed && c == 39 && r1.tx_len == 9 else {
        return false;
    }
    s2c[39..48].copy_from(out[..9]);
    let a0, oka0 = copy_send_eff(
        spar::h2_step(cli, spar::Input.Bytes { data: s2c[..48], eof: false }, c, out, BASE_NS),
        ack[..],
    );
    guard oka0 && c == 39 && a0 == 9 else { return false; }
    let _ = spar::h2_step(
        cli, spar::Input.Bytes { data: s2c[39..48], eof: false }, c, out, BASE_NS,
    );
    let _ = spar::proxy_step_client(p, ack[..9], false, c, out, BASE_NS);
    return cli.preface == spar::H2PrefaceState.Ready &&
        p.h2.preface == spar::H2PrefaceState.Ready;
}

fn contains_ci(hay: const u8[:], needle: const u8[:]) -> bool {
    guard needle.len > 0 && hay.len >= needle.len else { return false; }
    let last = hay.len - needle.len + 1;
    for i in last {
        if goose_core::eq_ascii_fold(hay[i..i + needle.len], needle) { return true; }
    }
    return false;
}

fn is_hop_by_hop_name(name: const u8[:]) -> bool {
    return goose_core::eq_ascii_fold(name, "connection") ||
        goose_core::eq_ascii_fold(name, "keep-alive") ||
        goose_core::eq_ascii_fold(name, "proxy-connection") ||
        goose_core::eq_ascii_fold(name, "upgrade") ||
        goose_core::eq_ascii_fold(name, "transfer-encoding") ||
        goose_core::eq_ascii_fold(name, "te");
}

fn resp_headers_no_hop(hd: const spar::QuillView&) -> bool {
    guard hd.status_code == 200 else { return false; }
    var saw_keep = false;
    for e in hd.entries {
        let n = spar::quill_name(hd, e);
        if is_hop_by_hop_name(n) { return false; }
        if n == "x-keep" && spar::quill_val(hd, e) == "yes" { saw_keep = true; }
    }
    return saw_keep;
}

fn verify_h2_resp_no_hop(
    cli:  spar::H2Conn&,
    wire: const u8[:],
    out:  u8[:],
) -> bool {
    var c: i64 = 0;
    let eff = spar::h2_step(cli, spar::Input.Bytes { data: wire, eof: false }, c, out, BASE_NS);
    let hdr_ok = match eff {
        Deliver dl => match dl.ev {
            Headers hd => hd.stream_id == 1 && resp_headers_no_hop(hd.head),
            _ => false,
        },
        _ => false,
    };
    guard hdr_ok && c > 0 && c < wire.len else { return false; }
    var c2: i64 = 0;
    let deff = spar::h2_step(
        cli, spar::Input.Bytes { data: wire[c..], eof: false }, c2, out, BASE_NS,
    );
    return match deff {
        Deliver dl => match dl.ev {
            Data bd => bd.stream_id == 1 && bd.chunk == "ok" && bd.end_stream,
            _ => false,
        },
        _ => false,
    };
}

fn run_proxy_hop_by_hop_check(seed: u64, out: u8[:]) -> bool {
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var p = spar::ProxyBridge { .. };
    guard proxy_handshake(cli, p, out) else {
        fuzz_fail("proxy", seed, 0, "proxy handshake failed");
        return false;
    }
    var q = spar::Quill { .. };
    var sc: u8[..16384] = [];
    let _, ok_b = spar::tunnel_build_req(q, sc, "GET", "/hop", "", false);
    guard ok_b && spar::tunnel_push_hdr(q, sc, "te", "trailers", true) else { return false; }
    let view = spar::quill_view(q, "", sc[..]);
    var wire: u8[512] = [0; 512];
    var c:    i64     = 0;
    let n_req, ok_r = copy_send_eff(
        spar::h2_step(
            cli, spar::Input.SendHead { stream_id: 1, view: view, end_stream: true },
            c, out, BASE_NS,
        ),
        wire[..],
    );
    guard ok_r else { return false; }
    let pr = spar::proxy_step_client(p, wire[..n_req], false, c, out, BASE_NS);
    guard pr.status == spar::ProxyStepStatus.Progressed &&
          pr.side == spar::ProxySide.Upstream && pr.tx_len > 0 &&
          !contains_ci(out[..pr.tx_len], "\r\nte:") else {
        fuzz_fail("proxy", seed, 1, "H2->H1 te header not stripped");
        return false;
    }
    var resp: u8[..256] = [];
    let ok_resp = resp.try_append("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n") &&
        resp.try_append("Keep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\n") &&
        resp.try_append("Upgrade: h2c\r\nX-Keep: yes\r\nContent-Length: 2\r\n\r\nok");
    guard ok_resp else { return false; }
    let ru0 = spar::proxy_step_upstream(p, resp[..], false, c, out, BASE_NS);
    guard ru0.status == spar::ProxyStepStatus.Progressed && ru0.side == spar::ProxySide.Client &&
          ru0.tx_len > 0 && c < resp.len else {
        fuzz_fail("proxy", seed, 2, "H1->H2 response headers failed");
        return false;
    }
    let n_h = ru0.tx_len;
    wire[..n_h].copy_from(out[..n_h]);
    var c2: i64 = 0;
    let ru1 = spar::proxy_step_upstream(p, resp[c..], false, c2, out, BASE_NS);
    guard ru1.status == spar::ProxyStepStatus.Progressed && ru1.side == spar::ProxySide.Client &&
          ru1.tx_len > 0 && n_h + ru1.tx_len <= wire.len else {
        fuzz_fail("proxy", seed, 3, "H1->H2 response body failed");
        return false;
    }
    wire[n_h..n_h + ru1.tx_len].copy_from(out[..ru1.tx_len]);
    guard verify_h2_resp_no_hop(cli, wire[..n_h + ru1.tx_len], out) else {
        fuzz_fail("proxy", seed, 4, "H1->H2 hop-by-hop header leaked");
        return false;
    }
    return true;
}

fn proxy_invariants_ok(p: const spar::ProxyBridge&) -> bool {
    return p.queue.len <= spar::PROXY_QUEUE_CAP && h2_invariants_ok(p.h2);
}

fn fuzz_target_proxy(seed: u64, iters: u64, out: u8[:]) -> bool {
    guard run_proxy_hop_by_hop_check(seed, out) else { return false; }
    var rng = goose_core::new_wyrand(seed);
    var cli = spar::H2Conn { role: spar::Role.Client, .. };
    var p = spar::ProxyBridge { .. };
    var buf: u8[..2048] = [];
    var i:   u64        = 0;
    while i < iters {
        if i % 8 == 0 {
            cli = spar::H2Conn { role: spar::Role.Client, .. };
            spar::proxy_reset(p);
            if (i % 16) == 0 { guard proxy_handshake(cli, p, out) else { return false; } }
        }
        let now = goose_core::add_sat_u64(BASE_NS, rng_range(rng, 6000000000));
        var c: i64 = 0;
        let res = if (i & 1) == 0 {
            if rng_range(rng, 3) == 0 { fill_random_bytes(rng, buf, 128); }
            else { build_fuzz_h2_frame(rng, buf); }
            spar::proxy_step_client(p, buf[..], (i % 13) == 0, c, out, now)
        } else {
            if rng_range(rng, 3) == 0 { fill_random_bytes(rng, buf, 256); }
            else { h1_seed_corpus(buf, i); mutate_bytes(rng, buf, 256); }
            spar::proxy_step_upstream(p, buf[..], (i % 11) == 0, c, out, now)
        };
        guard c >= 0 && c <= buf.len && res.tx_len >= 0 && res.tx_len <= out.len &&
              proxy_invariants_ok(p) else {
            fuzz_fail("proxy", seed, i, "proxy invariant violated");
            return false;
        }
        if (i % 5) == 0 {
            let rf = spar::proxy_flush_client(p, out, now);
            guard rf.tx_len >= 0 && rf.tx_len <= out.len else { return false; }
        }
        if (i % 7) == 0 {
            let rt = spar::proxy_tick(p, now, out);
            guard rt.tx_len >= 0 && rt.tx_len <= out.len else { return false; }
        }
        i += 1;
    }
    return true;
}

// ---- Target 5: Tunnel randomized ChaosConfig seed sweep ----

fn run_tunnel_drop_probe(t: spar::Tunnel&, seed: u64, drop_at: i64, out: u8[:]) -> bool {
    let cfg = spar::ChaosConfig { max_chunk: 64, jitter_ns: 500000, drop_at_byte: drop_at, .. };
    spar::tunnel_reset(t, seed, cfg);
    var ds = spar::DstState { .. };
    guard spar::tunnel_send_mux_requests(t, ds, out) else {
        fuzz_fail("tunnel_drop", seed, 0, "send_mux_requests failed");
        return false;
    }
    for step in spar::TUNNEL_MAX_STEPS {
        t.step = step;
        var prog = spar::tunnel_drain_all(t);
        if spar::tunnel_pump_client(t, ds, out) { prog = true; }
        if spar::tunnel_pump_proxy(t, ds, out) { prog = true; }
        if spar::tunnel_pump_server_rx(t, ds, out) { prog = true; }
        if spar::tunnel_pump_server_tx(t, ds, out) { prog = true; }
        if ds.proxy_err != spar::ProtoError.None || ds.server_err != spar::ProtoError.None {
            break;
        }
        if !prog {
            let nxt = spar::tunnel_next_time(t);
            let step_ns = goose_core::add_sat_u64(t.now_ns, spar::TUNNEL_TICK_NS);
            t.now_ns = if nxt > t.now_ns { nxt } else { step_ns };
        }
    }
    let all_done = ds.streams[0].got_end && ds.streams[1].got_end && ds.streams[2].got_end;
    if drop_at < 40 && all_done {
        fuzz_fail("tunnel_drop", seed, 0, "mux completed despite preface truncation");
        return false;
    }
    return true;
}

fn fuzz_target_tunnel(base_seed: u64, tunnel_seeds: u64, out: u8[:]) -> bool {
    var t = spar::Tunnel { .. };
    var rng = goose_core::new_wyrand(base_seed);
    var i: u64 = 0;
    while i < tunnel_seeds {
        let seed = goose_core::next_u64(rng);
        let mc_idx = rng_range(rng, MAX_CHUNK_CHOICES.len as! u64) as! i64;
        let mc = MAX_CHUNK_CHOICES[mc_idx];
        let jit = if rng_range(rng, 4) == 0 { 0 } else { rng_range(rng, 5000001) };
        let coalesce = (goose_core::next_u64(rng) & 1) != 0;
        let cfg = spar::ChaosConfig { max_chunk: mc, jitter_ns: jit, .. };
        if !spar::tunnel_run_mux_scenario(t, seed, cfg, coalesce, out) {
            fuzz_fail("tunnel_mux", seed, i, "randomized chaos mux failed");
            return false;
        }
        if i % 8 == 0 {
            let drop_at = rng_range(rng, 220) as! i64;
            if !run_tunnel_drop_probe(t, seed, drop_at, out) { return false; }
        }
        if i % 16 == 0 {
            if !spar::tunnel_run_slowloris(t, seed ^ 3, out) {
                fuzz_fail("tunnel_slowloris", seed ^ 3, i, "slowloris failed");
                return false;
            }
            if !spar::tunnel_run_rapid_reset(t, seed ^ 4, out) {
                fuzz_fail("tunnel_rapid_reset", seed ^ 4, i, "rapid reset failed");
                return false;
            }
            if !spar::tunnel_run_smuggle_cl_te(t, seed ^ 5, out) {
                fuzz_fail("tunnel_smuggle", seed ^ 5, i, "smuggle cl+te failed");
                return false;
            }
        }
        i += 1;
    }
    return true;
}

// Parses a decimal or 0x-prefixed hex u64 seed string.
//
// Example:
//   raw = "0x5A17"
//   returns: 0x5A17, true
fn parse_seed_u64(raw: const u8[:]) -> u64, bool {
    if raw.len >= 2 && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X') {
        return goose_core::parse_u64_hex(raw);
    }
    return goose_core::parse_u64_dec(raw);
}

// Matches a `--key=val` CLI flag and returns the value slice after '='.
//
// Example:
//   flag = "--iters=128", prefix = "--iters="
//   returns: "128", true
fn parse_kv_flag(flag: const u8[:], prefix: const u8[:]) -> const u8[:], bool {
    guard flag.len >= prefix.len && flag[..prefix.len] == prefix else { return "", false; }
    return flag[prefix.len..], true;
}

fn parse_cli_u64(raw: const u8[:], is_seed: bool) -> u64, bool {
    if is_seed { return parse_seed_u64(raw); }
    let v, ok = goose_core::parse_u64_dec(raw);
    return v, ok && v >= 1;
}

fn fail_usage(msg: const u8[:]) {
    write_stderr(msg);
    write_stderr("\nusage: spar_fuzz_entry [--seed <u64>] [--iters <n>] [--tunnel-seeds <n>]\n");
    exit(2);
}

fn run_cli() {
    var seed = DEFAULT_SEED;
    var iters = DEFAULT_ITERS;
    var tunnel_seeds = DEFAULT_TUNNEL_SEEDS;
    let argv = args();
    var i: i64 = 1;
    while i < argv.len {
        let a = argv[i];
        let sv, is_sv = parse_kv_flag(a, "--seed=");
        let iv, is_iv = parse_kv_flag(a, "--iters=");
        let tv, is_tv = parse_kv_flag(a, "--tunnel-seeds=");
        if is_sv {
            let v, ok = parse_cli_u64(sv, true);
            if !ok { fail_usage("invalid --seed value"); }
            seed = v;
        } else if is_iv {
            let v, ok = parse_cli_u64(iv, false);
            if !ok { fail_usage("invalid --iters value"); }
            iters = v;
        } else if is_tv {
            let v, ok = parse_cli_u64(tv, false);
            if !ok { fail_usage("invalid --tunnel-seeds value"); }
            tunnel_seeds = v;
        } else if a == "--seed" && i + 1 < argv.len {
            i += 1;
            let v, ok = parse_cli_u64(argv[i], true);
            if !ok { fail_usage("invalid --seed value"); }
            seed = v;
        } else if a == "--iters" && i + 1 < argv.len {
            i += 1;
            let v, ok = parse_cli_u64(argv[i], false);
            if !ok { fail_usage("invalid --iters value"); }
            iters = v;
        } else if a == "--tunnel-seeds" && i + 1 < argv.len {
            i += 1;
            let v, ok = parse_cli_u64(argv[i], false);
            if !ok { fail_usage("invalid --tunnel-seeds value"); }
            tunnel_seeds = v;
        } else {
            fail_usage("unknown or incomplete flag");
        }
        i += 1;
    }
    var out: u8[20480] = [0; 20480];
    guard fuzz_target_h1(seed, iters, out[..]) else { exit(1); }
    print("SPAR_FUZZ_T0_H1_OK\n");
    guard fuzz_target_hpack_decode(seed ^ 0x101, iters) else { exit(1); }
    print("SPAR_FUZZ_T1_HPACK_DEC_OK\n");
    guard fuzz_target_h2(seed ^ 0x202, iters, out[..]) else { exit(1); }
    print("SPAR_FUZZ_T2_H2_OK\n");
    guard fuzz_target_hpack_roundtrip(seed ^ 0x303, iters) else { exit(1); }
    print("SPAR_FUZZ_T3_HPACK_RT_OK\n");
    guard fuzz_target_proxy(seed ^ 0x404, iters, out[..]) else { exit(1); }
    print("SPAR_FUZZ_T4_PROXY_OK\n");
    guard fuzz_target_tunnel(seed ^ 0x505, tunnel_seeds, out[..]) else { exit(1); }
    print("SPAR_FUZZ_T5_TUNNEL_OK\n");
    print("SPAR_FUZZ_ALL_OK\n");
}

fn ::main() {
    wing_spar_fuzz::run_cli();
}
