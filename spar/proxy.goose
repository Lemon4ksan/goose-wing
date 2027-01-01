// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Module map:
//   C2P bytes -> h2_step(Server) -> Deliver(Headers/Data/Trailers) -> h1_step(Client) -> P2S
//   S2P bytes -> h1_step(Client) -> Deliver(Headers/Data/Trailers) -> h2_step(Server) -> P2C
// State diagram:
//   Idle --(H2 Headers sid)--> Active(sid) --(req+resp end_stream)--> Idle (pop queue[0])
//   Active(sid) --(H2 StreamReset sid)--> Idle (h1_reset + upstream_reset = true)
// Usage:
//   var p = ProxyBridge { .. }; proxy_reset(p);
//   let rc = proxy_step_client(p, c2p, false, c_used, out[..], now_ns);
//   let ru = proxy_step_upstream(p, s2p, false, s_used, out[..], now_ns);
//
// Non-goals: pipelined H1 upstream requests, header value rewriting, TLS, socket I/O.
//
// ============================================================================
// Zero-Copy QuillView Bridge (single call frame, zero header byte buffering)
// ----------------------------------------------------------------------------
//   C2P -> h2_step(p.h2) -> Deliver(Headers { head: QuillView })
//                             | (same frame; head borrows p.h2.scratch)
//                             v
//                           h1_step(p.h1, SendHead { view: head }) -> P2S
//
//   S2P -> h1_step(p.h1) -> Deliver(Headers { head: QuillView })
//                             | (same frame; head borrows S2P wire)
//                             v
//                           h2_step(p.h2, SendHead { view: head }) -> P2C
//
//   Serialization: when active_h2_stream != 0, proxy_should_defer_h2 peeks the
//     9-byte frame header and enqueues non-active stream IDs while leaving
//     their raw frames in C2P until the active H1 exchange completes.
// ============================================================================
namespace wing_spar;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.time.airbrake;
import .quill;
import .effect;
import .h1;
import .h2;

namespace core = wing_core;

const PROXY_QUEUE_CAP: i64 = 16; // Matches MAX_H2_STREAMS in spar/h2.goose

// Identifies which peer socket side a `ProxyStepResult` targets (outbound bytes or close event).
enum ProxySide {
    // Downstream HTTP/2 client side (`P2C` / `C2P`).
    Client,
    // Upstream HTTP/1.1 origin server side (`P2S` / `S2P`).
    Upstream,
}

// Outcome of a single `proxy_step_client`, `proxy_step_upstream`, `proxy_flush_client`, or
// `proxy_tick` call. Defaults to `NeedBytes` in `ProxyStepResult`.
enum ProxyStepStatus {
    // Step wrote `tx_len` outbound bytes to `out` (for `side`), or advanced internal state
    // (such as handling a reset or trailer) with `tx_len == 0`.
    Progressed,
    // More inbound bytes are needed (or check `needs_tick`/`deadline` to arm a timeout).
    NeedBytes,
    // Connection closed or failed; inspect `side`, `err`, and `wire_code`.
    Closed,
}

struct ProxyStepResult {
    status:     ProxyStepStatus = ProxyStepStatus.NeedBytes,
    side:       ProxySide       = ProxySide.Client,
    tx_len:     i64             = 0,
    err:        ProtoError      = ProtoError.None,
    wire_code:  u32             = 0,
    needs_tick: bool            = false,
    deadline:   u64             = 0,
}

// Invariant(Lifetime): `ProxyBridge` owns `h2` (Server), `h1` (Client), and the
//   FIFO stream-ID queue. Delivered `QuillView` slices never escape the step call.
struct ProxyBridge {
    h2:               H2Conn    = H2Conn { role: Role.Server, .. },
    h1:               H1Conn    = H1Conn { role: Role.Client, strip_hop_by_hop: true, .. },
    active_h2_stream: u32       = 0,
    req_end_seen:     bool      = false,
    resp_end_seen:    bool      = false,
    upstream_reset:   bool      = false,
    queue:            u32[..16] = [],
}

inline fn proxy_reset_hpack_table(dt: HpackDynTable&) {
    dt.head = 0;
    dt.count = 0;
    dt.write_pos = 0;
    dt.used_bytes = 0;
    dt.max_allowed = 4096;
    dt.current_max = 4096;
    dt.min_pending = 4096;
    dt.size_upd_pend = false;
}

fn proxy_reset_h2(s: H2Conn&) {
    s.role = Role.Server;
    s.preface = H2PrefaceState.NeedClientPreface;
    for &st in s.streams {
        if st.id != 0 || st.state != H2StreamState.Idle || st.flags != 0 ||
           st.send_win != H2_DEFAULT_WINDOW || st.recv_win != H2_DEFAULT_WINDOW {
            st = H2Stream { .. };
        }
    }
    s.conn_send_win = H2_DEFAULT_WINDOW;
    s.conn_recv_win = H2_DEFAULT_WINDOW;
    s.conn_recv_consumed = 0;
    s.peer_init_win = H2_DEFAULT_WINDOW;
    s.peer_max_frame = H2_DEFAULT_MAX_FRAME;
    s.last_peer_sid = 0;
    s.last_local_sid = 0;
    s.cont_stream_id = 0;
    s.cont_hdr_flags = 0;
    core::airbrake_reset(s.airbrake);
    s.hdr_accum.clear();
    quill_reset(s.quill, s.scratch);
    proxy_reset_hpack_table(s.hpack_enc);
    proxy_reset_hpack_table(s.hpack_dec);
    s.pending_close = ProtoError.None;
    s.pending_wire_code = 0;
    s.settings_sent = false;
    s.preface_sent = false;
}

// Resets both protocol codecs and the stream queue for a fresh connection pair.
fn proxy_reset(p: ProxyBridge&) {
    proxy_reset_h2(p.h2);
    h1_reset(p.h1, Role.Client, true);
    p.active_h2_stream = 0;
    p.req_end_seen = false;
    p.resp_end_seen = false;
    p.upstream_reset = false;
    p.queue.clear();
}

inline fn proxy_queue_contains(p: const ProxyBridge&, sid: u32) -> bool {
    for qid in p.queue {
        if qid == sid { return true; }
    }
    return false;
}

inline fn proxy_queue_push(p: ProxyBridge&, sid: u32) -> bool {
    guard sid != 0 && !proxy_queue_contains(p, sid) else { return true; }
    guard p.queue.len < PROXY_QUEUE_CAP else { return false; }
    p.queue.push(sid);
    return true;
}

inline fn proxy_queue_pop(p: ProxyBridge&) -> u32 {
    guard p.queue.len > 0 else { return 0; }
    let sid = p.queue[0];
    let last = p.queue.len - 1;
    for i in last {
        p.queue[i] = p.queue[i + 1];
    }
    p.queue.resize(last);
    return sid;
}

inline fn proxy_queue_remove(p: ProxyBridge&, sid: u32) {
    var out_i: i64 = 0;
    for i in p.queue.len {
        let qid = p.queue[i];
        if qid != sid {
            p.queue[out_i] = qid;
            out_i += 1;
        }
    }
    p.queue.resize(out_i);
}

inline fn proxy_finish_active(p: ProxyBridge&) {
    p.active_h2_stream = 0;
    p.req_end_seen = false;
    p.resp_end_seen = false;
}

inline fn proxy_activate_stream(p: ProxyBridge&, sid: u32, end_s: bool) {
    if p.queue.len > 0 && p.queue[0] == sid { let _ = proxy_queue_pop(p); }
    p.active_h2_stream = sid;
    p.req_end_seen = end_s;
    p.resp_end_seen = false;
}

checkfree inline fn proxy_check_req_pseudo_syntax(view: const QuillView&) -> ProtoError {
    let m_idx = quill_find_id(view, KnownId.Method);
    guard m_idx >= 0 && m_idx < view.entries.len else { return ProtoError.InvalidHeader; }
    guard is_valid_h2_method(quill_val(view, view.entries[m_idx])) else {
        return ProtoError.ProtocolError;
    }
    let s_idx = quill_find_id(view, KnownId.Scheme);
    if s_idx >= 0 && s_idx < view.entries.len {
        guard is_valid_h2_scheme(quill_val(view, view.entries[s_idx])) else {
            return ProtoError.ProtocolError;
        }
    }
    let p_idx = quill_find_id(view, KnownId.Path);
    if p_idx >= 0 && p_idx < view.entries.len {
        guard is_valid_h2_path(quill_val(view, view.entries[p_idx])) else {
            return ProtoError.ProtocolError;
        }
    }
    let has_target = p_idx >= 0 || quill_find_id(view, KnownId.Authority) >= 0;
    return if has_target { ProtoError.None } else { ProtoError.InvalidHeader };
}

// Defense(Authority/Host Confusion): RFC 9113 Section 8.3.1 requires valid authority
//   syntax on :authority and Host, and ASCII case-insensitive equality when both exist.
checkfree inline fn proxy_check_req_authority(view: const QuillView&) -> ProtoError {
    let a_idx = quill_find_id(view, KnownId.Authority);
    let h_idx = quill_find_id(view, KnownId.Host);
    if a_idx >= 0 && a_idx < view.entries.len {
        let a_ent = view.entries[a_idx];
        let a_val = quill_val(view, a_ent);
        guard is_valid_authority(a_val) else { return ProtoError.ProtocolError; }
        if h_idx >= 0 && h_idx < view.entries.len {
            let h_ent = view.entries[h_idx];
            let h_val = quill_val(view, h_ent);
            guard is_valid_authority(h_val) && goose_core::eq_ascii_fold(a_val, h_val) else {
                return ProtoError.ProtocolError;
            }
        }
        return ProtoError.None;
    }
    if h_idx >= 0 && h_idx < view.entries.len {
        let h_ent = view.entries[h_idx];
        let h_val = quill_val(view, h_ent);
        guard is_valid_authority(h_val) else { return ProtoError.ProtocolError; }
    }
    return ProtoError.None;
}

// Defense(CL+TE Smuggling): re-checks forwarded QuillView headers before transcoding.
// Quirk(Quill Wire Pseudo): spar/h1.goose stores start-line :method/:path/:authority
//   slots with name_len = 0, so header presence checks use quill_find_id, never quill_name.
inline fn proxy_check_fwd_headers(view: const QuillView&, is_req: bool) -> ProtoError {
    if view.cl_val >= 0 && (view.msg_flags & QUILL_MSG_TE_CHUNKED) != 0 {
        return ProtoError.SmuggleClTe;
    }
    if is_req {
        if quill_find_id(view, KnownId.TransferEncoding) >= 0 {
            return ProtoError.ProtocolError;
        }
        let serr = proxy_check_req_pseudo_syntax(view);
        guard serr == ProtoError.None else { return serr; }
        return proxy_check_req_authority(view);
    }
    let st = view.status_code;
    guard (st >= 100 && st <= 599 && st != 101) ||
          quill_find_id(view, KnownId.Status) >= 0 else {
        return ProtoError.InvalidHeader;
    }
    return ProtoError.None;
}

inline fn proxy_result_from_effect(eff: Effect, side: ProxySide) -> ProxyStepResult {
    return match eff {
        Send s => ProxyStepResult {
            status: ProxyStepStatus.Progressed,
            side:   side,
            tx_len: s.data.len,
            ..
        },
        Timer t => ProxyStepResult {
            status:     ProxyStepStatus.NeedBytes,
            side:       side,
            needs_tick: true,
            deadline:   t.deadline_ns,
            ..
        },
        Close c => ProxyStepResult {
            status:    ProxyStepStatus.Closed,
            side:      side,
            err:       c.err,
            wire_code: c.wire_code,
            ..
        },
        _ => ProxyStepResult { status: ProxyStepStatus.NeedBytes, side: side, .. },
    };
}

// Peeks the next H2 frame header to defer non-active HEADERS/DATA in C2P.
// Returns true when `data` must stay queued in C2P until `active_h2_stream` completes.
//
// Example:
//   active_h2_stream = 1, data = HEADERS(stream_id = 3)
//   returns: true (enqueues 3; control frames like RST_STREAM always return false)
fn proxy_should_defer_h2(p: ProxyBridge&, data: const u8[:]) -> bool {
    guard p.h2.pending_close == ProtoError.None && p.h2.role == Role.Server &&
          p.h2.preface == H2PrefaceState.Ready && p.h2.cont_stream_id == 0 else {
        return false;
    }
    var peek: i64 = 0;
    let hdr, ok = parse_h2_frame_header(data, peek);
    guard ok && hdr.stream_id != 0 else { return false; }
    if hdr.ftype != H2_FRAME_HEADERS && hdr.ftype != H2_FRAME_DATA { return false; }
    // Defense(Stream Serialization): Defer non-active streams even when p.queue is full
    //   so queue overflow never bypasses serialization or jumps ahead of queued FIFO entries.
    if p.active_h2_stream == 0 {
        guard p.queue.len > 0 && p.queue[0] != hdr.stream_id else { return false; }
        let _ = proxy_queue_push(p, hdr.stream_id);
        return true;
    }
    if hdr.stream_id == p.active_h2_stream { return false; }
    let _ = proxy_queue_push(p, hdr.stream_id);
    return true;
}

fn proxy_reject_h2_stream(
    p:      ProxyBridge&,
    sid:    u32,
    err:    ProtoError,
    out:    u8[:],
    now_ns: u64,
) -> ProxyStepResult {
    var dummy: i64 = 0;
    let inp: Input = if err == ProtoError.SmuggleClTe {
        Input.GoAway { last_stream_id: p.h2.last_peer_sid, code: proto_err_to_h2_code(err) }
    } else {
        Input.ResetStream { stream_id: sid, code: proto_err_to_h2_code(err) }
    };
    let eff = h2_step(p.h2, inp, dummy, out, now_ns);
    return proxy_result_from_effect(eff, ProxySide.Client);
}

fn proxy_on_h2_data(
    p:      ProxyBridge&,
    d_sid:  u32,
    chunk:  const u8[:],
    end_s:  bool,
    out:    u8[:],
    now_ns: u64,
) -> ProxyStepResult {
    var dummy: i64 = 0;
    guard d_sid == p.active_h2_stream else {
        return proxy_reject_h2_stream(p, d_sid, ProtoError.ProtocolError, out, now_ns);
    }
    let fwd = Input.SendData { stream_id: d_sid, data: chunk, end_stream: end_s };
    let eff = h1_step(p.h1, fwd, dummy, out, now_ns);
    if end_s { p.req_end_seen = true; }
    if p.req_end_seen && p.resp_end_seen { proxy_finish_active(p); }
    return proxy_result_from_effect(eff, ProxySide.Upstream);
}

fn proxy_on_h2_headers(
    p:      ProxyBridge&,
    h_sid:  u32,
    head:   const QuillView&,
    end_s:  bool,
    out:    u8[:],
    now_ns: u64,
) -> ProxyStepResult {
    // Defense(Stream Serialization): Never overwrite an active H2 stream ID.
    guard p.active_h2_stream == 0 else {
        return ProxyStepResult {
            status:    ProxyStepStatus.Closed,
            side:      ProxySide.Client,
            err:       ProtoError.ProtocolError,
            wire_code: proto_err_to_h2_code(ProtoError.ProtocolError),
            ..
        };
    }
    let chk = proxy_check_fwd_headers(head, true);
    guard chk == ProtoError.None else {
        return proxy_reject_h2_stream(p, h_sid, chk, out, now_ns);
    }
    proxy_activate_stream(p, h_sid, end_s);
    var dummy: i64 = 0;
    let fwd = Input.SendHead { stream_id: h_sid, view: head, end_stream: end_s };
    return proxy_result_from_effect(h1_step(p.h1, fwd, dummy, out, now_ns), ProxySide.Upstream);
}

fn proxy_handle_h2_event(
    p:      ProxyBridge&,
    ev:     HttpEvent,
    out:    u8[:],
    now_ns: u64,
) -> ProxyStepResult {
    var dummy: i64 = 0;
    match ev {
        Headers h => {
            return proxy_on_h2_headers(p, h.stream_id, h.head, h.end_stream, out, now_ns);
        },
        Data d => {
            return proxy_on_h2_data(p, d.stream_id, d.chunk, d.end_stream, out, now_ns);
        },
        Trailers t => {
            if t.stream_id == p.active_h2_stream {
                let fwd = Input.SendData { stream_id: t.stream_id, data: "", end_stream: true };
                let eff = h1_step(p.h1, fwd, dummy, out, now_ns);
                p.req_end_seen = true;
                if p.resp_end_seen { proxy_finish_active(p); }
                return proxy_result_from_effect(eff, ProxySide.Upstream);
            }
            return ProxyStepResult { status: ProxyStepStatus.Progressed, .. };
        },
        StreamReset r => {
            if r.stream_id == p.active_h2_stream {
                proxy_finish_active(p);
                h1_reset(p.h1, Role.Client, true);
                p.upstream_reset = true;
            } else {
                proxy_queue_remove(p, r.stream_id);
            }
            return ProxyStepResult { status: ProxyStepStatus.Progressed, .. };
        },
        GoAway g => {
            return ProxyStepResult {
                status:    ProxyStepStatus.Closed,
                side:      ProxySide.Client,
                err:       ProtoError.PeerClosed,
                wire_code: g.code,
                ..
            };
        },
    };
}

fn proxy_on_h1_data(
    p:      ProxyBridge&,
    sid:    u32,
    chunk:  const u8[:],
    end_s:  bool,
    out:    u8[:],
    now_ns: u64,
) -> ProxyStepResult {
    var dummy: i64 = 0;
    let fwd = Input.SendData { stream_id: sid, data: chunk, end_stream: end_s };
    let eff = h2_step(p.h2, fwd, dummy, out, now_ns);
    if dummy < chunk.len {
        return ProxyStepResult {
            status: ProxyStepStatus.Closed,
            side:   ProxySide.Client,
            err:    ProtoError.FlowControl,
            ..
        };
    }
    if end_s { p.resp_end_seen = true; }
    if p.req_end_seen && p.resp_end_seen { proxy_finish_active(p); }
    return proxy_result_from_effect(eff, ProxySide.Client);
}

// RFC 9110 Section 9.3.6: 2xx CONNECT responses establish a tunnel; strip framing headers
//   before forwarding to H2 so the peer never rejects raw tunnel bytes against Content-Length.
checkfree fn proxy_strip_framing_headers(src: const QuillView&, dst: Quill&) -> QuillView {
    let cl_slot = known_id_slot(KnownId.ContentLength);
    let te_slot = known_id_slot(KnownId.TransferEncoding);
    let strip_mask = ((1 as u64) << cl_slot) | ((1 as u64) << te_slot);
    dst = Quill {
        known_mask:  src.known_mask & (src.known_mask ^ strip_mask),
        bloom:       src.bloom,
        cl_val:      -1,
        status_code: src.status_code,
        msg_flags:   src.msg_flags & (src.msg_flags ^ QUILL_MSG_TE_CHUNKED),
        ..
    };
    for e in src.entries {
        if e.name_id == cl_slot || e.name_id == te_slot { continue; }
        guard dst.entries.len < MAX_QUILL_HEADERS else { break; }
        dst.entries.push(e);
    }
    return quill_view(dst, src.wire, src.scratch);
}

fn proxy_on_h1_headers(
    p:           ProxyBridge&,
    was_connect: bool,
    sid:         u32,
    head:        const QuillView&,
    end_s:       bool,
    out:         u8[:],
    now_ns:      u64,
) -> ProxyStepResult {
    let chk = proxy_check_fwd_headers(head, false);
    guard chk == ProtoError.None else {
        proxy_finish_active(p);
        h1_reset(p.h1, Role.Client, true);
        p.upstream_reset = true;
        return proxy_reject_h2_stream(p, sid, chk, out, now_ns);
    }
    var fwd_q = Quill { .. };
    let fwd_view = if was_connect && head.status_code >= 200 && head.status_code < 300 {
        proxy_strip_framing_headers(head, fwd_q)
    } else {
        head
    };
    var dummy: i64 = 0;
    let fwd = Input.SendHead { stream_id: sid, view: fwd_view, end_stream: end_s };
    let eff = h2_step(p.h2, fwd, dummy, out, now_ns);
    if end_s { p.resp_end_seen = true; }
    if p.req_end_seen && p.resp_end_seen { proxy_finish_active(p); }
    return proxy_result_from_effect(eff, ProxySide.Client);
}

fn proxy_handle_h1_event(
    p:           ProxyBridge&,
    ev:          HttpEvent,
    was_connect: bool,
    out:         u8[:],
    now_ns:      u64,
) -> ProxyStepResult {
    guard p.active_h2_stream != 0 else {
        return ProxyStepResult {
            status: ProxyStepStatus.Closed,
            side:   ProxySide.Upstream,
            err:    ProtoError.ProtocolError,
            ..
        };
    }
    let sid = p.active_h2_stream;
    var dummy: i64 = 0;
    match ev {
        Headers h => {
            return proxy_on_h1_headers(p, was_connect, sid, h.head, h.end_stream, out, now_ns);
        },
        Data d => { return proxy_on_h1_data(p, sid, d.chunk, d.end_stream, out, now_ns); },
        Trailers t => {
            let fwd = Input.SendHead { stream_id: sid, view: t.trailers, end_stream: true };
            let eff = h2_step(p.h2, fwd, dummy, out, now_ns);
            p.resp_end_seen = true;
            if p.req_end_seen { proxy_finish_active(p); }
            return proxy_result_from_effect(eff, ProxySide.Client);
        },
        _ => { return ProxyStepResult { status: ProxyStepStatus.NeedBytes, .. }; },
    };
}

// Caps inbound H1 body reads to what H2 can send in a single DATA frame without aborting.
checkfree inline fn proxy_h2_send_cap(p: const ProxyBridge&, sid: u32, out_len: i64) -> i64 {
    guard out_len > H2_FRAME_HEADER_LEN else { return 0; }
    let slot = h2_find_stream(p.h2, sid);
    guard slot >= 0 && slot < MAX_H2_STREAMS else { return 0; }
    let win = min(p.h2.conn_send_win, p.h2.streams[slot].send_win);
    guard win > 0 else { return 0; }
    let peer_max = if p.h2.peer_max_frame > 0 {
        p.h2.peer_max_frame as i64
    } else {
        H2_DEFAULT_MAX_FRAME as i64
    };
    let max_f = min(peer_max, out_len - H2_FRAME_HEADER_LEN);
    return max(0, min(win, max_f));
}

// Steps inbound H2 client bytes (`C2P`) and forwards any event to H1 (`P2S`) in-frame.
// `consumed` advances strictly by bytes consumed from `data` (0 if deferred or NeedBytes).
//
// Example:
//   data = H2 HEADERS(stream 1, GET /hello), eof = false
//   returns: ProxyStepResult { status: Progressed, side: Upstream, tx_len: 44 }, consumed > 0
fn proxy_step_client(
    p:        ProxyBridge&,
    data:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
    now_ns:   u64,
) -> ProxyStepResult {
    consumed = 0;
    if proxy_should_defer_h2(p, data) {
        return ProxyStepResult { status: ProxyStepStatus.NeedBytes, side: ProxySide.Client, .. };
    }
    let eff = h2_step(p.h2, Input.Bytes { data: data, eof: eof }, consumed, out, now_ns);
    let is_deliver = match eff {
        Deliver _ => true,
        _ => false,
    };
    if is_deliver {
        return match eff {
            Deliver d => proxy_handle_h2_event(p, d.ev, out, now_ns),
            _ => proxy_result_from_effect(eff, ProxySide.Client),
        };
    }
    // Defense(Active Stream Wedge): h2_step emits Effect.Send(RST_STREAM) directly on framing
    //   violations instead of Deliver(StreamReset); release the proxy slot and reset H1.
    if p.active_h2_stream != 0 {
        let slot = h2_find_stream(p.h2, p.active_h2_stream);
        if slot < 0 || (slot < MAX_H2_STREAMS && p.h2.streams[slot].state == H2StreamState.Closed) {
            proxy_finish_active(p);
            h1_reset(p.h1, Role.Client, true);
            p.upstream_reset = true;
        }
    }
    return proxy_result_from_effect(eff, ProxySide.Client);
}

// Steps inbound H1 upstream bytes (`S2P`) and forwards any event to H2 (`P2C`) in-frame.
// `consumed` advances strictly by bytes consumed from `data`.
//
// Example:
//   data = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", eof = false
//   returns: ProxyStepResult { status: Progressed, side: Client, tx_len > 0 }, consumed = 38
fn proxy_step_upstream(
    p:        ProxyBridge&,
    data:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
    now_ns:   u64,
) -> ProxyStepResult {
    consumed = 0;
    let cap = if p.active_h2_stream != 0 {
        proxy_h2_send_cap(p, p.active_h2_stream, out.len)
    } else {
        0
    };
    // Defense(FlowControl/Truncation): cap H1 body emission inside h1_step across phase
    //   transitions (ChunkSize -> ChunkData) without slicing data or falsifying eof.
    p.h1.max_data_cap = if p.active_h2_stream == 0 {
        0
    } else if cap > 0 {
        cap
    } else {
        -1
    };
    let was_connect = p.h1.active_req_connect;
    let eff = h1_step(p.h1, Input.Bytes { data: data, eof: eof }, consumed, out, now_ns);
    p.h1.max_data_cap = 0;
    return match eff {
        Deliver d => proxy_handle_h1_event(p, d.ev, was_connect, out, now_ns),
        Close c => {
            if is_fatal_proto_err(c.err) && p.active_h2_stream != 0 {
                let sid = p.active_h2_stream;
                proxy_finish_active(p);
                h1_reset(p.h1, Role.Client, true);
                p.upstream_reset = true;
                return proxy_reject_h2_stream(p, sid, c.err, out, now_ns);
            }
            proxy_result_from_effect(eff, ProxySide.Upstream)
        },
        _ => proxy_result_from_effect(eff, ProxySide.Upstream),
    };
}

// Drains pending H2 control replies (initial SETTINGS or auto WINDOW_UPDATE) into `out`.
fn proxy_flush_client(p: ProxyBridge&, out: u8[:], now_ns: u64) -> ProxyStepResult {
    var dummy: i64 = 0;
    return proxy_result_from_effect(
        h2_step(p.h2, Input.Flush, dummy, out, now_ns), ProxySide.Client,
    );
}

// Advances timers on both proxy codecs (H2 CONTINUATION timeout / RST window, H1 Slowloris).
fn proxy_tick(p: ProxyBridge&, now_ns: u64, out: u8[:]) -> ProxyStepResult {
    var dummy: i64 = 0;
    let h2_res = proxy_result_from_effect(
        h2_step(p.h2, Input.Tick { now_ns: now_ns }, dummy, out, now_ns), ProxySide.Client,
    );
    if h2_res.status != ProxyStepStatus.NeedBytes { return h2_res; }
    return proxy_result_from_effect(
        h1_step(p.h1, Input.Tick { now_ns: now_ns }, dummy, out, now_ns), ProxySide.Upstream,
    );
}
