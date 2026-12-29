// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Module map:
//   H2Conn(Client) -> c2p/p2c -> ProxyBridge(Quill) -> p2s/s2p -> H1Conn(Server)
//   ChaosConfig + core::WyRand + virtual now_ns -> ordered TunnelPipe[4]
// Usage:
//   let ok = run_spar_dst_suite(0x5A17C0FFEE123456);
//
// Non-goals: real sockets, threads, packet reordering (TCP preserves byte order).
//
// ============================================================================
// Deterministic Simulation Tunnel (zero globals, zero [>..], ~690 KiB stack)
// ----------------------------------------------------------------------------
//   +--------------+  c2p  +-------------+  p2s  +--------------+
//   | H2Conn       | ----> | ProxyBridge | ----> | H1Conn       |
//   | (Client)     | <---- | (H2S + H1C) | <---- | (Server)     |
//   +--------------+  p2c  +-------------+  s2p  +--------------+
//
//   Each pipe stores 64 fixed TunnelPackets (data: u8[..2048], deliver_at_ns).
//   Deliver times stay monotonic per pipe so jitter coalesces bursts without
//   reordering bytes; max_chunk = 1 splits reads at 1 byte on receive.
// ============================================================================
namespace wing_spar;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import .quill;
import .effect;
import .h1;
import .h2;
import .proxy;

namespace core = wing_core;

const TUNNEL_PKT_CAP:   i64 = 2048;
const TUNNEL_PIPE_CAP:  i64 = 64;
const TUNNEL_PIPE_MASK: u16 = 63;
const TUNNEL_RX_CAP:    i64 = 16640;      // 16384 H2 payload + 9B header + margin
const TUNNEL_OUT_CAP:   i64 = 20480;
const TUNNEL_BASE_NS:   u64 = 1000000000; // Non-zero epoch so H2 RST window activates
const TUNNEL_MAX_STEPS: i64 = 4096;
const TUNNEL_TICK_NS:   u64 = 1000000;

struct ChaosConfig {
    max_chunk:         i64  = 16384,
    jitter_ns:         u64  = 0,
    drop_at_byte:      i64  = -1,
    slowloris_gap_ns:  u64  = 0,
    rapid_reset_count: u16  = 0,
    inject_cl_te:      bool = false,
}

struct TunnelPacket {
    data:          u8[..2048] = [],
    deliver_at_ns: u64        = 0,
}

struct TunnelPipe {
    pkts:            TunnelPacket[64] = [TunnelPacket { .. }; 64],
    head:            u16              = 0,
    tail:            u16              = 0,
    count:           u16              = 0,
    head_off:        u16              = 0,
    bytes_sent:      i64              = 0,
    last_deliver_ns: u64              = 0,
    eof:             bool             = false,
    truncated:       bool             = false,
}

// Invariant(Determinism): all randomness derives from `rng` (WyRand) and all
//   timing derives from `now_ns`; zero globals or OS clocks are touched.
struct Tunnel {
    rng:    goose_core::WyRand = goose_core::WyRand { .. },
    cfg:    ChaosConfig        = ChaosConfig { .. },
    now_ns: u64                = 1000000000,
    step:   i64                = 0,
    c2p:    TunnelPipe         = TunnelPipe { .. },
    p2c:    TunnelPipe         = TunnelPipe { .. },
    p2s:    TunnelPipe         = TunnelPipe { .. },
    s2p:    TunnelPipe         = TunnelPipe { .. },
    c_rx:   u8[..16640]        = [],
    p_c_rx: u8[..16640]        = [],
    p_s_rx: u8[..16640]        = [],
    s_rx:   u8[..16640]        = [],
    client: H2Conn             = H2Conn { role: Role.Client, .. },
    proxy:  ProxyBridge        = ProxyBridge { .. },
    server: H1Conn             = H1Conn { role: Role.Server, strip_hop_by_hop: false, .. },
}

struct StreamExpect {
    sid:      u32       = 0,
    status:   i32       = 0,
    body:     u8[..128] = [],
    got_head: bool      = false,
    got_end:  bool      = false,
}

struct DstState {
    streams:        StreamExpect[3] = [StreamExpect { .. }; 3],
    server_reqs:    i64             = 0,
    server_post_ok: bool            = false,
    server_err:     ProtoError      = ProtoError.None,
    server_code:    u32             = 0,
    proxy_err:      ProtoError      = ProtoError.None,
    proxy_code:     u32             = 0,
    client_goaway:  bool            = false,
    goaway_code:    u32             = 0,
    post_buf:       u8[..64]        = [],
    resp_kind:      u8              = 0,
    resp_stage:     u8              = 0, // 0=idle, 1=head, 2=body1, 3=body2
}

inline fn tunnel_pipe_clear(pipe: TunnelPipe&) {
    pipe.head = 0;
    pipe.tail = 0;
    pipe.count = 0;
    pipe.head_off = 0;
    pipe.bytes_sent = 0;
    pipe.last_deliver_ns = 0;
    pipe.eof = false;
    pipe.truncated = false;
}

fn tunnel_reset(t: Tunnel&, seed: u64, cfg: ChaosConfig) {
    t.rng = goose_core::new_wyrand(seed);
    t.cfg = cfg;
    t.now_ns = TUNNEL_BASE_NS;
    t.step = 0;
    tunnel_pipe_clear(t.c2p);
    tunnel_pipe_clear(t.p2c);
    tunnel_pipe_clear(t.p2s);
    tunnel_pipe_clear(t.s2p);
    t.c_rx.clear();
    t.p_c_rx.clear();
    t.p_s_rx.clear();
    t.s_rx.clear();
    t.client = H2Conn { role: Role.Client, .. };
    proxy_reset(t.proxy);
    h1_reset(t.server, Role.Server, false);
}

fn tunnel_fail(seed: u64, tick_ns: u64, step: i64, msg: const u8[:]) {
    var line: u8[..192] = [];
    line.append("seed=");
    goose_core::format_u64_hex(seed, line, false);
    line.append(" tick=");
    goose_core::format_u64_dec(tick_ns, line);
    line.append(" step=");
    goose_core::format_u64_dec(step as! u64, line);
    line.append(" ");
    line.append(msg);
    line.append("\n");
    print(line[..]);
}

inline fn tunnel_consume(buf: u8[..16640]&, n: i64) {
    guard n > 0 else { return; }
    if n >= buf.len {
        buf.clear();
        return;
    }
    let rem = buf.len - n;
    for i in rem {
        let src_i = n + i;
        guard i >= 0 && i < buf.len && src_i >= 0 && src_i < buf.len else { break; }
        buf[i] = buf[src_i];
    }
    buf.resize(rem);
}

fn tunnel_pipe_send(
    pipe:   TunnelPipe&,
    src:    const u8[:],
    now_ns: u64,
    rng:    goose_core::WyRand&,
    cfg:    const ChaosConfig&,
) -> bool {
    guard src.len > 0 && !pipe.truncated else { return true; }
    var take_total = src.len;
    var will_drop = false;
    if cfg.drop_at_byte >= 0 {
        let rem = cfg.drop_at_byte - pipe.bytes_sent;
        if rem <= 0 {
            pipe.eof = true;
            pipe.truncated = true;
            return true;
        }
        if rem < take_total {
            take_total = rem;
            will_drop = true;
        }
    }
    var off: i64 = 0;
    while off < take_total {
        guard pipe.count < TUNNEL_PIPE_CAP else { return false; }
        let chunk_len = min(take_total - off, TUNNEL_PKT_CAP);
        let delay = if cfg.jitter_ns > 0 {
            goose_core::fast_range_biased_u64(goose_core::next_u64(rng), goose_core::add_sat_u64(cfg.jitter_ns, 1))
        } else { 0 };
        let deliver = max(pipe.last_deliver_ns, goose_core::add_sat_u64(now_ns, delay));
        let ti = (pipe.tail & TUNNEL_PIPE_MASK) as i64;
        let end = off + chunk_len;
        guard off >= 0 && end >= off && end <= src.len &&
              chunk_len <= pipe.pkts[ti].data.cap else { return false; }
        pipe.pkts[ti].data.clear();
        pipe.pkts[ti].data.append(src[off..end]);
        pipe.pkts[ti].deliver_at_ns = deliver;
        pipe.tail = (pipe.tail + 1) & TUNNEL_PIPE_MASK;
        pipe.count += 1;
        pipe.last_deliver_ns = deliver;
        pipe.bytes_sent += chunk_len;
        off += chunk_len;
    }
    if will_drop {
        pipe.eof = true;
        pipe.truncated = true;
    }
    return true;
}

fn tunnel_pipe_recv(
    pipe:      TunnelPipe&,
    rx:        u8[..16640]&,
    max_chunk: i64,
    now_ns:    u64,
) -> i64 {
    guard max_chunk > 0 && rx.len < rx.cap else { return 0; }
    var budget = min(max_chunk, rx.cap - rx.len);
    var moved: i64 = 0;
    while pipe.count > 0 && budget > 0 {
        let hi = (pipe.head & TUNNEL_PIPE_MASK) as i64;
        guard pipe.pkts[hi].deliver_at_ns <= now_ns else { break; }
        let off = pipe.head_off as i64;
        let src_pkt .= pipe.pkts[hi].data;
        let pkt_len = src_pkt.len;
        let take = min(pkt_len - off, budget);
        if take > 0 {
            let end = off + take;
            guard off >= 0 && end >= off && end <= src_pkt.len else { break; }
            let chunk = src_pkt[off..end];
            guard chunk.len >= 0 && chunk.len <= rx.cap - rx.len else { break; }
            rx.append(chunk);
            moved += take;
            budget -= take;
        }
        if off + take >= pkt_len {
            pipe.pkts[hi].data.clear();
            pipe.head = (pipe.head + 1) & TUNNEL_PIPE_MASK;
            pipe.count -= 1;
            pipe.head_off = 0;
        } else {
            pipe.head_off = (off + take) as! u16;
        }
    }
    return moved;
}

inline fn tunnel_pipe_next_ns(pipe: const TunnelPipe&) -> u64 {
    guard pipe.count > 0 else { return 0; }
    return pipe.pkts[(pipe.head & TUNNEL_PIPE_MASK) as i64].deliver_at_ns;
}

inline fn tunnel_next_time(t: const Tunnel&) -> u64 {
    var best: u64 = 0;
    let t0 = tunnel_pipe_next_ns(t.c2p);
    let t1 = tunnel_pipe_next_ns(t.p2c);
    let t2 = tunnel_pipe_next_ns(t.p2s);
    let t3 = tunnel_pipe_next_ns(t.s2p);
    if t0 > 0 && (best == 0 || t0 < best) { best = t0; }
    if t1 > 0 && (best == 0 || t1 < best) { best = t1; }
    if t2 > 0 && (best == 0 || t2 < best) { best = t2; }
    if t3 > 0 && (best == 0 || t3 < best) { best = t3; }
    return best;
}

inline fn tunnel_drain_all(t: Tunnel&) -> bool {
    let mc = t.cfg.max_chunk;
    let n0 = tunnel_pipe_recv(t.c2p, t.p_c_rx, mc, t.now_ns);
    let n1 = tunnel_pipe_recv(t.p2c, t.c_rx, mc, t.now_ns);
    let n2 = tunnel_pipe_recv(t.p2s, t.s_rx, mc, t.now_ns);
    let n3 = tunnel_pipe_recv(t.s2p, t.p_s_rx, mc, t.now_ns);
    return (n0 + n1 + n2 + n3) > 0;
}

inline fn tunnel_push_hdr(
    q:       Quill&,
    scratch: u8[..16384]&,
    name:    const u8[:],
    val:     const u8[:],
    is_h2:   bool,
) -> bool {
    let n_off, n_len, ok_n = quill_scratch_append(scratch, name);
    guard ok_n else { return false; }
    let v_off, v_len, ok_v = quill_scratch_append(scratch, val);
    guard ok_v else { return false; }
    let e = QuillEntry {
        name_off: n_off,
        name_len: n_len,
        val_off:  v_off,
        val_len:  v_len,
        src_kind: QUILL_SRC_SCRATCH,
        ..
    };
    return quill_push_validated(q, e, name, val, is_h2, scratch[..]) == ProtoError.None;
}

fn tunnel_build_req(
    q:       Quill&,
    scratch: u8[..16384]&,
    method:  const u8[:],
    path:    const u8[:],
    cl_str:  const u8[:],
    extra:   bool,
) -> QuillView, bool {
    quill_reset(q, scratch);
    var ok = tunnel_push_hdr(q, scratch, ":method", method, true) &&
        tunnel_push_hdr(q, scratch, ":scheme", "https", true) &&
        tunnel_push_hdr(q, scratch, ":authority", "spar.local", true) &&
        tunnel_push_hdr(q, scratch, ":path", path, true);
    if ok && cl_str.len > 0 { ok = tunnel_push_hdr(q, scratch, "content-length", cl_str, true); }
    if ok && extra { ok = tunnel_push_hdr(q, scratch, "x-spar", "ok", true); }
    return quill_view(q, "", scratch[..]), ok;
}

inline fn tunnel_send_effect_c2p(t: Tunnel&, eff: Effect) -> bool {
    return match eff {
        Send s => tunnel_pipe_send(t.c2p, s.data, t.now_ns, t.rng, t.cfg),
        _ => false,
    };
}

fn tunnel_send_mux_requests(t: Tunnel&, ds: DstState&, out: u8[:]) -> bool {
    var dummy: i64 = 0;
    guard tunnel_send_effect_c2p(t, h2_step(t.client, Input.Flush, dummy, out, t.now_ns)) else {
        return false;
    }
    var q = Quill { .. };
    var sc: u8[..16384] = [];
    let v1, ok1 = tunnel_build_req(q, sc, "GET", "/hello", "", true);
    guard ok1 else { return false; }
    let e1 = h2_step(
        t.client, Input.SendHead { stream_id: 1, view: v1, end_stream: true }, dummy, out, t.now_ns,
    );
    guard tunnel_send_effect_c2p(t, e1) else { return false; }
    let v3, ok3 = tunnel_build_req(q, sc, "POST", "/echo", "11", false);
    guard ok3 else { return false; }
    let e3 = h2_step(
        t.client,
        Input.SendHead { stream_id: 3, view: v3, end_stream: false },
        dummy,
        out,
        t.now_ns,
    );
    guard tunnel_send_effect_c2p(t, e3) else { return false; }
    let d3 = h2_step(
        t.client,
        Input.SendData { stream_id: 3, data: "hello world", end_stream: true },
        dummy,
        out,
        t.now_ns,
    );
    guard tunnel_send_effect_c2p(t, d3) else { return false; }
    let v5, ok5 = tunnel_build_req(q, sc, "GET", "/stream", "", false);
    guard ok5 else { return false; }
    let e5 = h2_step(
        t.client, Input.SendHead { stream_id: 5, view: v5, end_stream: true }, dummy, out, t.now_ns,
    );
    guard tunnel_send_effect_c2p(t, e5) else { return false; }
    ds.streams[0] = StreamExpect { sid: 1, .. };
    ds.streams[1] = StreamExpect { sid: 3, .. };
    ds.streams[2] = StreamExpect { sid: 5, .. };
    return true;
}

inline fn tunnel_find_stream(ds: DstState&, sid: u32) -> i64 {
    for i in 3 {
        if ds.streams[i].sid == sid { return i; }
    }
    return -1;
}

fn tunnel_handle_client_ev(ds: DstState&, ev: HttpEvent) {
    match ev {
        Headers h => {
            let i = tunnel_find_stream(ds, h.stream_id);
            if i >= 0 && i < ds.streams.len {
                ds.streams[i].status = h.head.status_code;
                ds.streams[i].got_head = true;
                if h.end_stream { ds.streams[i].got_end = true; }
            }
        },
        Data b => {
            let i = tunnel_find_stream(ds, b.stream_id);
            if i >= 0 && i < ds.streams.len {
                let room = ds.streams[i].body.cap - ds.streams[i].body.len;
                if b.chunk.len <= room { ds.streams[i].body.append(b.chunk); }
                if b.end_stream { ds.streams[i].got_end = true; }
            }
        },
        GoAway g => {
            ds.client_goaway = true;
            ds.goaway_code = g.code;
        },
        _ => {},
    };
}

fn tunnel_pump_client(t: Tunnel&, ds: DstState&, out: u8[:]) -> bool {
    var consumed: i64 = 0;
    let eff = h2_step(
        t.client,
        Input.Bytes { data: t.c_rx[..], eof: t.p2c.eof && t.p2c.count == 0 },
        consumed,
        out,
        t.now_ns,
    );
    let res = match eff {
        Send s => {
            let _ = tunnel_pipe_send(t.c2p, s.data, t.now_ns, t.rng, t.cfg);
            true
        },
        Deliver d => {
            tunnel_handle_client_ev(ds, d.ev);
            true
        },
        _ => consumed > 0,
    };
    if consumed > 0 { tunnel_consume(t.c_rx, consumed); }
    return res;
}

fn tunnel_route_proxy_res(t: Tunnel&, ds: DstState&, res: ProxyStepResult, out: u8[:]) -> bool {
    if res.status == ProxyStepStatus.Closed {
        if ds.proxy_err == ProtoError.None {
            ds.proxy_err = res.err;
            ds.proxy_code = res.wire_code;
        }
        return true;
    }
    if res.status != ProxyStepStatus.Progressed { return false; }
    let tx_len = res.tx_len;
    if tx_len > 0 && tx_len <= out.len {
        if res.side == ProxySide.Client {
            let _ = tunnel_pipe_send(t.p2c, out[..tx_len], t.now_ns, t.rng, t.cfg);
        } else {
            let _ = tunnel_pipe_send(t.p2s, out[..tx_len], t.now_ns, t.rng, t.cfg);
        }
    }
    return true;
}

fn tunnel_pump_proxy(t: Tunnel&, ds: DstState&, out: u8[:]) -> bool {
    var progressed = false;
    var c1: i64 = 0;
    let r1 = proxy_step_client(
        t.proxy, t.p_c_rx[..], t.c2p.eof && t.c2p.count == 0, c1, out, t.now_ns,
    );
    if c1 > 0 { tunnel_consume(t.p_c_rx, c1); progressed = true; }
    if tunnel_route_proxy_res(t, ds, r1, out) { progressed = true; }
    let rf = proxy_flush_client(t.proxy, out, t.now_ns);
    if tunnel_route_proxy_res(t, ds, rf, out) { progressed = true; }
    if t.proxy.upstream_reset {
        t.proxy.upstream_reset = false;
        tunnel_pipe_clear(t.p2s);
        tunnel_pipe_clear(t.s2p);
        t.p_s_rx.clear();
        t.s_rx.clear();
        h1_reset(t.server, Role.Server, false);
        progressed = true;
    }
    var c2: i64 = 0;
    let r2 = proxy_step_upstream(
        t.proxy, t.p_s_rx[..], t.s2p.eof && t.s2p.count == 0, c2, out, t.now_ns,
    );
    if c2 > 0 { tunnel_consume(t.p_s_rx, c2); progressed = true; }
    if tunnel_route_proxy_res(t, ds, r2, out) { progressed = true; }
    return progressed;
}

fn tunnel_handle_server_ev(ds: DstState&, ev: HttpEvent) {
    match ev {
        Headers h => {
            ds.server_reqs += 1;
            let p_idx = quill_find_id(h.head, KnownId.Path);
            let path = if p_idx >= 0 && p_idx < h.head.entries.len {
                quill_val(h.head, h.head.entries[p_idx])
            } else { "" };
            let has_host = quill_might_have(h.head, "host");
            if path == "/hello" && has_host && quill_might_have(h.head, "x-spar") {
                ds.resp_kind = 1;
                ds.resp_stage = 1;
            } else if path == "/echo" && h.head.cl_val == 11 {
                ds.post_buf.clear();
                ds.resp_kind = 2;
            } else if path == "/stream" && has_host {
                ds.resp_kind = 3;
                ds.resp_stage = 1;
            }
        },
        Data b => {
            if ds.resp_kind == 2 && b.chunk.len <= ds.post_buf.cap - ds.post_buf.len {
                ds.post_buf.append(b.chunk);
            }
            if ds.resp_kind == 2 && b.end_stream {
                ds.server_post_ok = ds.post_buf[..] == "hello world";
                ds.resp_stage = 1;
            }
        },
        _ => {},
    };
}

fn tunnel_pump_server_rx(t: Tunnel&, ds: DstState&, out: u8[:]) -> bool {
    var consumed: i64 = 0;
    let eff = h1_step(
        t.server,
        Input.Bytes { data: t.s_rx[..], eof: t.p2s.eof && t.p2s.count == 0 },
        consumed,
        out,
        t.now_ns,
    );
    let res = match eff {
        Send s => {
            let _ = tunnel_pipe_send(t.s2p, s.data, t.now_ns, t.rng, t.cfg);
            true
        },
        Close c => {
            ds.server_err = c.err;
            ds.server_code = c.wire_code;
            true
        },
        Deliver d => {
            tunnel_handle_server_ev(ds, d.ev);
            true
        },
        _ => consumed > 0,
    };
    if consumed > 0 { tunnel_consume(t.s_rx, consumed); }
    return res;
}

fn tunnel_pump_server_tx(t: Tunnel&, ds: DstState&, out: u8[:]) -> bool {
    guard ds.resp_stage > 0 else { return false; }
    var dummy: i64 = 0;
    if ds.resp_stage == 1 {
        var q = Quill { .. };
        var sc: u8[..16384] = [];
        q.status_code = 200;
        let cl = if ds.resp_kind == 1 { "5" } else if ds.resp_kind == 2 { "11" } else { "" };
        if cl.len > 0 && !tunnel_push_hdr(q, sc, "content-length", cl, false) { return false; }
        let view = quill_view(q, "", sc[..]);
        let eff = h1_step(
            t.server,
            Input.SendHead { stream_id: 1, view: view, end_stream: false },
            dummy,
            out,
            t.now_ns,
        );
        ds.resp_stage = 2;
        return match eff {
            Send s => tunnel_pipe_send(t.s2p, s.data, t.now_ns, t.rng, t.cfg),
            _ => false,
        };
    }
    let body = if ds.resp_kind == 1 { "world" }
        else if ds.resp_kind == 2 { "hello world" }
        else if ds.resp_stage == 2 { "chunk1-" }
        else { "chunk2" };
    let end_s = ds.resp_kind != 3 || ds.resp_stage == 3;
    let eff = h1_step(
        t.server,
        Input.SendData { stream_id: 1, data: body, end_stream: end_s },
        dummy,
        out,
        t.now_ns,
    );
    if end_s {
        ds.resp_stage = 0;
        ds.resp_kind = 0;
    } else {
        ds.resp_stage = 3;
    }
    return match eff {
        Send s => tunnel_pipe_send(t.s2p, s.data, t.now_ns, t.rng, t.cfg),
        _ => false,
    };
}

fn tunnel_body_eq(s: const StreamExpect&, exp: const u8[:]) -> bool {
    let n = s.body.len;
    guard n == exp.len && n <= 128 else { return false; }
    for i in n {
        if s.body[i] != exp[i] { return false; }
    }
    return true;
}

fn tunnel_verify_mux(seed: u64, t: const Tunnel&, ds: const DstState&) -> bool {
    let ok = ds.proxy_err == ProtoError.None && ds.server_err == ProtoError.None &&
        ds.server_reqs == 3 && ds.server_post_ok &&
        ds.streams[0].got_end && ds.streams[0].status == 200 &&
        tunnel_body_eq(ds.streams[0], "world") &&
        ds.streams[1].got_end && ds.streams[1].status == 200 &&
        tunnel_body_eq(ds.streams[1], "hello world") &&
        ds.streams[2].got_end && ds.streams[2].status == 200 &&
        tunnel_body_eq(ds.streams[2], "chunk1-chunk2");
    if !ok { tunnel_fail(seed, t.now_ns, t.step, "mux assertion failed"); }
    return ok;
}

fn tunnel_run_mux_scenario(
    t:        Tunnel&,
    seed:     u64,
    cfg:      ChaosConfig,
    coalesce: bool,
    out:      u8[:],
) -> bool {
    tunnel_reset(t, seed, cfg);
    var ds = DstState { .. };
    guard tunnel_send_mux_requests(t, ds, out) else {
        tunnel_fail(seed, t.now_ns, t.step, "send_mux_requests failed");
        return false;
    }
    if coalesce && cfg.jitter_ns > 0 { t.now_ns = goose_core::add_sat_u64(t.now_ns, cfg.jitter_ns); }
    for step in TUNNEL_MAX_STEPS {
        t.step = step;
        var prog = tunnel_drain_all(t);
        if tunnel_pump_client(t, ds, out) { prog = true; }
        if tunnel_pump_proxy(t, ds, out) { prog = true; }
        if tunnel_pump_server_rx(t, ds, out) { prog = true; }
        if tunnel_pump_server_tx(t, ds, out) { prog = true; }
        if ds.streams[0].got_end && ds.streams[1].got_end && ds.streams[2].got_end { break; }
        if ds.proxy_err != ProtoError.None || ds.server_err != ProtoError.None { break; }
        if !prog {
            let nxt = tunnel_next_time(t);
            let step_ns = goose_core::add_sat_u64(t.now_ns, TUNNEL_TICK_NS);
            t.now_ns = if nxt > t.now_ns { nxt } else { step_ns };
        }
    }
    return tunnel_verify_mux(seed, t, ds);
}

// Scenario 4: partial H1 request stalls past H1_HEADER_TIMEOUT_NS (5s) -> 408 + Timeout.
fn tunnel_run_slowloris(t: Tunnel&, seed: u64, out: u8[:]) -> bool {
    let cfg = ChaosConfig { slowloris_gap_ns: 6000000000, .. };
    tunnel_reset(t, seed, cfg);
    var ds = DstState { .. };
    let partial = "GET /slow HTTP/1.1\r\nHost: spar.local\r\n";
    guard tunnel_pipe_send(t.p2s, partial, t.now_ns, t.rng, t.cfg) else {
        tunnel_fail(seed, t.now_ns, 0, "slowloris pipe send failed");
        return false;
    }
    let _ = tunnel_drain_all(t);
    var c: i64 = 0;
    let t_eff = h1_step(
        t.server, Input.Bytes { data: t.s_rx[..], eof: false }, c, out, t.now_ns,
    );
    let armed = match t_eff {
        Timer tm => tm.deadline_ns > t.now_ns,
        _ => false,
    };
    guard armed else {
        tunnel_fail(seed, t.now_ns, 1, "slowloris timer not armed");
        return false;
    }
    t.now_ns = goose_core::add_sat_u64(t.now_ns, cfg.slowloris_gap_ns);
    let p_tick = proxy_tick(t.proxy, t.now_ns, out);
    guard p_tick.status == ProxyStepStatus.NeedBytes else {
        tunnel_fail(seed, t.now_ns, 2, "unexpected proxy tick status");
        return false;
    }
    let s_eff = h1_step(t.server, Input.Tick { now_ns: t.now_ns }, c, out, t.now_ns);
    let sent_408 = match s_eff {
        Send s => s.data.len >= 12 && s.data[..12] == "HTTP/1.1 408" &&
            tunnel_pipe_send(t.s2p, s.data, t.now_ns, t.rng, t.cfg),
        _ => false,
    };
    let close_eff = h1_step(t.server, Input.Flush, c, out, t.now_ns);
    match close_eff {
        Close cl => {
            ds.server_err = cl.err;
            ds.server_code = cl.wire_code;
        },
        _ => {},
    };
    let ok = sent_408 && ds.server_err == ProtoError.Timeout && ds.server_code == 408;
    if !ok { tunnel_fail(seed, t.now_ns, 3, "slowloris timeout assertion failed"); }
    return ok;
}

inline fn tunnel_pump_pair(t: Tunnel&, ds: DstState&, out: u8[:]) {
    for _ in 8 {
        let _ = tunnel_drain_all(t);
        let _ = tunnel_pump_proxy(t, ds, out);
        let _ = tunnel_pump_client(t, ds, out);
        if ds.proxy_err != ProtoError.None && ds.client_goaway { break; }
    }
}

// Scenario 5: 101 rapid HEADERS+RST_STREAM bursts in 1s -> GOAWAY(ENHANCE_YOUR_CALM).
fn tunnel_run_rapid_reset(t: Tunnel&, seed: u64, out: u8[:]) -> bool {
    let cfg = ChaosConfig { rapid_reset_count: 101, .. };
    tunnel_reset(t, seed, cfg);
    var ds = DstState { .. };
    var dummy: i64 = 0;
    let _ = tunnel_send_effect_c2p(t, h2_step(t.client, Input.Flush, dummy, out, t.now_ns));
    for k in 16 {
        t.step = k;
        let _ = tunnel_drain_all(t);
        let _ = tunnel_pump_client(t, ds, out);
        let _ = tunnel_pump_proxy(t, ds, out);
        if t.proxy.h2.preface == H2PrefaceState.Ready && t.client.preface == H2PrefaceState.Ready {
            break;
        }
    }
    var q = Quill { .. };
    var sc: u8[..16384] = [];
    let req_v, ok_v = tunnel_build_req(q, sc, "GET", "/rst", "", false);
    guard ok_v else {
        tunnel_fail(seed, t.now_ns, 0, "rapid reset req build failed");
        return false;
    }
    for i in cfg.rapid_reset_count as i64 {
        t.step = i;
        if ds.proxy_err != ProtoError.None { break; }
        let sid = ((i as u32) * 2) + 1;
        let h_eff = h2_step(
            t.client,
            Input.SendHead { stream_id: sid, view: req_v, end_stream: true },
            dummy,
            out,
            t.now_ns,
        );
        let _ = tunnel_send_effect_c2p(t, h_eff);
        let r_eff = h2_step(
            t.client,
            Input.ResetStream { stream_id: sid, code: H2_ERR_CANCEL },
            dummy,
            out,
            t.now_ns,
        );
        let _ = tunnel_send_effect_c2p(t, r_eff);
        tunnel_pump_pair(t, ds, out);
    }
    tunnel_pump_pair(t, ds, out);
    let ok = ds.proxy_err == ProtoError.RapidReset &&
        ds.proxy_code == H2_ERR_ENHANCE_YOUR_CALM &&
        ds.client_goaway && ds.goaway_code == H2_ERR_ENHANCE_YOUR_CALM;
    if !ok { tunnel_fail(seed, t.now_ns, t.step, "rapid reset assertion failed"); }
    return ok;
}

fn tunnel_probe_smuggle(t: Tunnel&, seed: u64, raw: const u8[:], step: i64, out: u8[:]) -> bool {
    let cfg = ChaosConfig { inject_cl_te: true, .. };
    tunnel_reset(t, seed, cfg);
    guard tunnel_pipe_send(t.p2s, raw, t.now_ns, t.rng, t.cfg) else {
        tunnel_fail(seed, t.now_ns, step, "smuggle pipe send failed");
        return false;
    }
    let _ = tunnel_drain_all(t);
    var c: i64 = 0;
    let s_eff = h1_step(t.server, Input.Bytes { data: t.s_rx[..], eof: false }, c, out, t.now_ns);
    let sent_400 = match s_eff {
        Send s => s.data.len >= 12 && s.data[..12] == "HTTP/1.1 400" &&
            tunnel_pipe_send(t.s2p, s.data, t.now_ns, t.rng, t.cfg),
        _ => false,
    };
    let close_eff = h1_step(t.server, Input.Flush, c, out, t.now_ns);
    let closed_ok = match close_eff {
        Close cl => cl.err == ProtoError.SmuggleClTe && cl.wire_code == 400,
        _ => false,
    };
    if !(sent_400 && closed_ok) {
        tunnel_fail(seed, t.now_ns, step, "cl+te smuggling assertion failed");
        return false;
    }
    return true;
}

// Scenario 6: CL+TE and TE+CL smuggling probes both emit 400 and close with SmuggleClTe.
fn tunnel_run_smuggle_cl_te(t: Tunnel&, seed: u64, out: u8[:]) -> bool {
    let cl_te =
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let te_cl =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n";
    return tunnel_probe_smuggle(t, seed, cl_te, 0, out) &&
        tunnel_probe_smuggle(t, seed, te_cl, 1, out);
}

// Runs all 6 deterministic end-to-end DST scenarios against one reused Tunnel instance.
// Prints `SPAR_DST_S*` markers for FileCheck verification; prints `seed=<hex> tick=<ns> step=<i>`
// on any failure and returns false.
fn run_spar_dst_suite(seed: u64) -> bool {
    var t = Tunnel { .. };
    var out: u8[20480] = [0; 20480];
    let ok1 = tunnel_run_mux_scenario(t, seed, ChaosConfig { .. }, false, out[..]);
    if ok1 { print("SPAR_DST_S1_MUX_OK\n"); }
    let ok2 = tunnel_run_mux_scenario(
        t, seed ^ 1, ChaosConfig { max_chunk: 1, .. }, false, out[..],
    );
    if ok2 { print("SPAR_DST_S2_SPLIT1_OK\n"); }
    let ok3 = tunnel_run_mux_scenario(
        t, seed ^ 2, ChaosConfig { max_chunk: 16384, jitter_ns: 2000000, .. }, true, out[..],
    );
    if ok3 { print("SPAR_DST_S3_JITTER_OK\n"); }
    let ok4 = tunnel_run_slowloris(t, seed ^ 3, out[..]);
    if ok4 { print("SPAR_DST_S4_SLOWLORIS_OK\n"); }
    let ok5 = tunnel_run_rapid_reset(t, seed ^ 4, out[..]);
    if ok5 { print("SPAR_DST_S5_RAPID_RESET_OK\n"); }
    let ok6 = tunnel_run_smuggle_cl_te(t, seed ^ 5, out[..]);
    if ok6 { print("SPAR_DST_S6_SMUGGLE_CLTE_OK\n"); }
    return ok1 && ok2 && ok3 && ok4 && ok5 && ok6;
}
