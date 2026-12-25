// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated AppBuilder Regression Flight (Cycles 1 & 2).
// --- verify_regression_app_builder_c1.goose ---
// Folded Wave-1A flight module from tests/lit/verify_regression_app_builder_c1.goose.
// --- verify_regression_app_builder_c2.goose ---
//
// Cycle 2 AppBuilder Regression Suite (AB-C2-01 .. AB-C2-04):
// Verifies end-user routing, transactional request decoders, load balancer recovery,
// and WebSocket session lifecycle invariants across server/*, client/*, proxy/*, and realtime/*.
// Folded Wave-1A flight module from tests/lit/verify_regression_app_builder_c2.goose.

namespace flight_app_builder;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace proxy = wing_proxy;
namespace realtime = wing_realtime;
namespace realtime_internal = wing_realtime_internal;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace wire = wing_wire;

// =============================================================================
// cycle1
// =============================================================================

struct AppUserProfile {
    id:   i64      = 0,
    name: u8[..32] = [],
}

fn build_h2_frame_hdr(out: u8[>..]&, length: u32, ftype: u8, flags: u8, stream_id: u32) {
    out.push(((length >> 16) & 0xFF) as! u8);
    out.push(((length >> 8) & 0xFF) as! u8);
    out.push((length & 0xFF) as! u8);
    out.push(ftype);
    out.push(flags);
    out.append_u32_be(stream_id & 0x7FFFFFFF);
}

fn count_active_slabs(pool: const server_internal::SpillSlabPool&) -> i64 {
    return server_internal::count_active_spill_slabs(pool);
}

// 1. Bug 1: Content-Encoding unknown token rejection, multi-layer rollback, and Content-Digest pre-decompress order
fn test_bug1_response_content_decoding_and_digest() {
    // 1a. Unknown Content-Encoding token must return false and preserve Content-Encoding header
    var res_unknown = http::Response { status_code: 200, .. };
    http::set_header(res_unknown, "Content-Encoding", "lz4");
    http::set_header(res_unknown, "Content-Length", "11");
    res_unknown.body.append("RAW_LZ4_DAT");
    let ok_unknown = http::decode_body(res_unknown);
    let hdr_preserved = http::header(res_unknown, "Content-Encoding") == "lz4";
    let body_intact = res_unknown.body[..] == "RAW_LZ4_DAT";

    // 1b. Multi-layer Content-Encoding ("gzip, deflate"): outer deflate succeeds, inner gzip fails -> must roll back res.body
    var outer_deflate: u8[>..] = [];
    let ok_comp = core::zlib_compress("NOT_VALID_GZIP_STREAM", outer_deflate);
    assert(ok_comp);
    var res_chain = http::Response { status_code: 200, .. };
    http::set_header(res_chain, "Content-Encoding", "gzip, deflate");
    res_chain.body.append(outer_deflate[..]);
    let ok_chain = http::decode_body(res_chain);
    let chain_rolled_back = !ok_chain && res_chain.body[..] == outer_deflate[..];

    // 1c. Client with verify_content_digest = true receiving gzipped response + valid RFC 9530 Content-Digest over wire bytes
    var gz_wire: u8[>..] = [];
    let ok_gz = core::gzip_compress("digest-verified-payload", gz_wire);
    assert(ok_gz);
    var cd_hdr: u8[..128] = [];
    let ok_cd = http::format_digest_field_value("sha-256", gz_wire[..], cd_hdr);
    assert(ok_cd);

    var cli = client::new_client("https://api.example.com");
    cli.verify_content_digest = true;
    cli.strict_content_decoding = true;
    var route_ok = client::MockExchange {
        status_code: 200,
        ..
    };
    let _ = route_ok.method.try_set("GET");
    let _ = route_ok.pattern_url.try_set("https://api.example.com/compressed");
    client::add_mock_header(route_ok, "Content-Encoding", "gzip");
    client::add_mock_header(route_ok, "Content-Digest", cd_hdr[..]);
    let _ = route_ok.body.try_set(gz_wire[..]);
    let _ = cli.mock_routes.try_push(route_ok);

    var route_bad_enc = client::MockExchange {
        status_code: 200,
        ..
    };
    let _ = route_bad_enc.method.try_set("GET");
    let _ = route_bad_enc.pattern_url.try_set("https://api.example.com/unknown-enc");
    client::add_mock_header(route_bad_enc, "Content-Encoding", "snappy");
    let _ = route_bad_enc.body.try_set("RAW_SNAPPY");
    let _ = cli.mock_routes.try_push(route_bad_enc);

    let req1 = http::new_request("GET", "https://api.example.com/compressed");
    let resp1, err1 = client::execute_request(cli, req1);
    let cd_gz_ok = http::ok(err1) && resp1.status_code == 200 && resp1.body[..] == "digest-verified-payload";

    let req2 = http::new_request("GET", "https://api.example.com/unknown-enc");
    let _, err2 = client::execute_request(cli, req2);
    let strict_unknown_rejected = !http::ok(err2) && err2.code == 502;

    print(
        "BUG1_CONTENT_DECODE: unknown_rejected=", !ok_unknown,
        " hdr_preserved=", hdr_preserved,
        " body_intact=", body_intact,
        " chain_rollback=", chain_rolled_back,
        " cd_gz_ok=", cd_gz_ok,
        " strict_unknown_rejected=", strict_unknown_rejected, "\n",
    );
}

// 2. Bug 2: Response json<T> transactional rollback on partial/malformed JSON
fn test_bug2_response_json_transactional_rollback() {
    var profile = AppUserProfile { id: 7 };
    let _ = profile.name.try_set("alice");

    var bad_res = http::Response { status_code: 200, .. };
    bad_res.body.append("{\"id\":999,\"name\":12345}");

    let err = http::json(bad_res, profile);
    let rejected = !http::ok(err);
    let rolled_back = profile.id == 7 && profile.name[..] == "alice";

    print("BUG2_JSON_ROLLBACK: rejected=", rejected, " rolled_back=", rolled_back, "\n");
}

// 3. Bug 3: HTTP/2 server SpillSlabPool leak when connection aborts with GOAWAY mid-stream
fn test_bug3_h2_spill_slab_reclaimed_on_goaway() {
    var sess = server_internal::new_h2_server_session("goose-wing/1.0", 1000);
    var pipeline = server::new_server_pipeline_config("127.0.0.1", security::new_gcra_quota(1000, wing::secs(1), 100));
    var timer = server_internal::new_connection_timer(30000000000, 1000000000);
    server::add_route(pipeline.router, "POST", "/upload", 1);

    var init_wire: u8[>..] = [];
    init_wire.append(rfc::H2_CLIENT_PREFACE);
    build_h2_frame_hdr(init_wire, 0, rfc::H2_FRAME_SETTINGS, 0, 0);
    var wire_out: u8[>..] = [];
    let _, ok_init = server_internal::handle_h2_server_ingress(
        sess, pipeline, timer, "127.0.0.1", init_wire[..], 1000, wire_out,
    );
    assert(ok_init);

    var dt = http2::new_dynamic_table(4096);
    var h_block: u8[>..] = [];
    http2::encode_hpack_field(dt, h_block, ":method", "POST", http2::HpackIndexing.Incremental, false);
    http2::encode_hpack_field(dt, h_block, ":scheme", "https", http2::HpackIndexing.Incremental, false);
    http2::encode_hpack_field(dt, h_block, ":path", "/upload", http2::HpackIndexing.Incremental, false);

    var stream_wire: u8[>..] = [];
    build_h2_frame_hdr(stream_wire, h_block.len as u32, rfc::H2_FRAME_HEADERS, rfc::H2_FLAG_END_HEADERS, 1);
    stream_wire.append(h_block[..]);

    var chunk8k: u8[>..] = [];
    for _ in 8192 { chunk8k.push('A'); }
    build_h2_frame_hdr(stream_wire, 8192, rfc::H2_FRAME_DATA, 0, 1);
    stream_wire.append(chunk8k[..]);
    build_h2_frame_hdr(stream_wire, 8192, rfc::H2_FRAME_DATA, 0, 1);
    stream_wire.append(chunk8k[..]);

    wire_out.clear();
    let _, ok_data = server_internal::handle_h2_server_ingress(
        sess, pipeline, timer, "127.0.0.1", stream_wire[..], 1001, wire_out,
    );
    let leased_during_stream = ok_data && count_active_slabs(pipeline.slab_pool) == 1;

    // Peer sends illegal PUSH_PROMISE frame -> fatal connection error (GOAWAY)
    var fatal_wire: u8[>..] = [];
    build_h2_frame_hdr(fatal_wire, 4, rfc::H2_FRAME_PUSH_PROMISE, rfc::H2_FLAG_END_HEADERS, 1);
    fatal_wire.append("\x00\x00\x00\x02");

    wire_out.clear();
    let _, ok_fatal = server_internal::handle_h2_server_ingress(
        sess, pipeline, timer, "127.0.0.1", fatal_wire[..], 1002, wire_out,
    );
    let reclaimed_after_goaway = !ok_fatal && count_active_slabs(pipeline.slab_pool) == 0;

    print(
        "BUG3_H2_SLAB_GOAWAY: leased=", leased_during_stream,
        " reclaimed=", reclaimed_after_goaway, "\n",
    );
}

// 4. Bug 4: ReverseProxy & ClusterHealthChecker sync_cluster_target_health counter preservation
fn test_bug4_proxy_health_sync_counters() {
    var rp = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
    rp.cluster.max_fails = 0;
    assert(rp.cluster.add_upstream_target("10.0.0.1", 8080, 1));
    assert(rp.cluster.set_target_health_thresholds(0, 3, 3));
    rp.health_checker = proxy::new_cluster_health_checker(proxy::new_health_check_config(1000, 500, 3, 3));
    assert(rp.health_checker.register_target_for_probing(0));

    // 4a. Single failed upstream exchange (502) while Up (unhealthy_threshold = 3) must NOT reset fails to 0
    rp.cluster.targets[0].active_conns = 1;
    rp.complete_upstream_exchange(0, 502, true);
    let fails_preserved = rp.cluster.targets[0].fails == 1 && rp.cluster.targets[0].is_healthy;

    // Trip to Down with 2 more failures
    rp.cluster.targets[0].active_conns = 1;
    rp.complete_upstream_exchange(0, 502, true);
    rp.cluster.targets[0].active_conns = 1;
    rp.complete_upstream_exchange(0, 502, true);
    let tripped_down = rp.cluster.targets[0].health_state == proxy::UpstreamHealthState.Down;

    // 4b. Two probe successes with healthy_threshold = 3 must record successes = 2 in Probing (not hardcode 1)
    let st1 = rp.health_checker.on_probe_success(rp.cluster, 0, 150);
    let st2 = rp.health_checker.on_probe_success(rp.cluster, 0, 150);
    let probing_count_two = st1 == proxy::HealthState.Probing &&
        st2 == proxy::HealthState.Probing &&
        rp.cluster.targets[0].successes == 2 &&
        !rp.cluster.targets[0].is_healthy;

    // 3rd success via passive upstream success reaches healthy_threshold = 3 -> transitions to Up!
    rp.cluster.record_upstream_success(0);
    let recovered_at_three = rp.cluster.targets[0].health_state == proxy::UpstreamHealthState.Up &&
        rp.cluster.targets[0].is_healthy;

    print(
        "BUG4_PROXY_HEALTH_SYNC: fails_preserved=", fails_preserved,
        " tripped_down=", tripped_down,
        " probing_count_two=", probing_count_two,
        " recovered_at_three=", recovered_at_three, "\n",
    );
}

fn run_cycle1() -> i32 {
    test_bug1_response_content_decoding_and_digest();
    test_bug2_response_json_transactional_rollback();
    test_bug3_h2_spill_slab_reclaimed_on_goaway();
    test_bug4_proxy_health_sync_counters();
    return 0;
}

// =============================================================================
// cycle2
// =============================================================================

struct C2GrowableDto {
    id:   i64     = 0,
    name: u8[>..] = [],
}

// AB-C2-01: RadixTree matches_static_suffix_chain partial-prefix & internal-node split regression.
fn test_ab_c2_01_router_suffix_chain() {
    var tree = server::new_radix_tree();
    // Register suffixed route and fallback route on the same parameter segment
    let ok_gz = server::insert_route(tree, "/files/{name}.tar.gz", 10);
    let ok_bz2 = server::insert_route(tree, "/files/{name}.tar.bz2", 11);
    let ok_fb = server::insert_route(tree, "/files/{name}", 12);
    // Register multi-segment suffixed route and multi-segment fallback route
    let ok_png = server::insert_route(tree, "/assets/{item}.png/info", 20);
    let ok_afb = server::insert_route(tree, "/assets/{item}/info", 21);

    // 1. Exact ".tar.gz" match must route to handler 10 with name="archive"
    var p_gz = http::ZeroAllocParams { .. };
    let res_gz = server::match_path(tree, "/files/archive.tar.gz", p_gz);
    let id_gz = match res_gz { Found f => f.handler_id, _ => -1 };
    let val_gz, _ = http::param_by_name(p_gz, "name", "/files/archive.tar.gz");

    // 2. Partial suffix ".tar" (prefix of ".tar.gz"/".tar.bz2" with no handler at ".tar")
    //    must fall back to handler 12 with name="archive.tar", NOT 404!
    var p_tar = http::ZeroAllocParams { .. };
    let res_tar = server::match_path(tree, "/files/archive.tar", p_tar);
    let id_tar = match res_tar { Found f => f.handler_id, _ => -1 };
    let val_tar, _ = http::param_by_name(p_tar, "name", "/files/archive.tar");

    // 3. Partial suffix ".t" (strict prefix inside node ".tar") must fall back to handler 12
    var p_t = http::ZeroAllocParams { .. };
    let res_t = server::match_path(tree, "/files/archive.t", p_t);
    let id_t = match res_t { Found f => f.handler_id, _ => -1 };
    let val_t, _ = http::param_by_name(p_t, "name", "/files/archive.t");

    // 4. Multi-segment partial suffix ".p" before "/info" must route to handler 21 with item="icon.p"
    var p_p = http::ZeroAllocParams { .. };
    let res_p = server::match_path(tree, "/assets/icon.p/info", p_p);
    let id_p = match res_p { Found f => f.handler_id, _ => -1 };
    let val_p, _ = http::param_by_name(p_p, "item", "/assets/icon.p/info");

    print(
        "AB-C2-01:",
        " setup=", ok_gz && ok_bz2 && ok_fb && ok_png && ok_afb,
        " gz=", id_gz, ":", val_gz,
        " tar=", id_tar, ":", val_tar,
        " t=", id_t, ":", val_t,
        " p=", id_p, ":", val_p,
    );
}

// AB-C2-02: Request query_param and decode_json_body transactional rollback on pre-populated buffers.
fn test_ab_c2_02_request_transactional_rollback() {
    var req = http::new_get("https://example.com/search?region=0123456789abcdef_overflow&flag");
    let _ = http::query(req, "local_big", "0123456789abcdef_overflow");

    // 1. Pre-populated bounded buffer must remain intact ("fallback") on missing key and overflow
    var bounded_out: u8[..16] = [];
    bounded_out.append("fallback");
    let ok_missing = http::query_param(req, "missing_key", bounded_out);
    let preserved_missing = bounded_out[..] == "fallback";

    var ovf_out1: u8[..16] = [];
    ovf_out1.append("fallback");
    let ok_url_ovf = http::query_param(req, "region", ovf_out1);
    let preserved_url_ovf = ovf_out1[..] == "fallback";

    var ovf_out2: u8[..16] = [];
    ovf_out2.append("fallback");
    let ok_loc_ovf = http::query_param(req, "local_big", ovf_out2);
    let preserved_loc_ovf = ovf_out2[..] == "fallback";

    // 2. Valueless URL query parameter ("?flag") must succeed with empty string ""
    var flag_out: u8[..16] = [];
    flag_out.append("stale");
    let ok_flag = http::query_param(req, "flag", flag_out);
    let flag_empty = ok_flag && flag_out.len == 0;

    // 3. decode_json_body into struct with growable u8[>..] field must roll back on malformed trailing JSON
    var dto = C2GrowableDto { id: 77, .. };
    dto.name.append("initial_name");
    var bad_req = http::new_post("https://example.com/items");
    http::raw_json(bad_req, "{\"name\":\"mutated_before_error\",\"id\":invalid_json}");
    let dec_err = http::decode_json_body(bad_req, dto);
    let dto_rolled_back = !http::ok(dec_err) && dto.id == 77 && dto.name[..] == "initial_name";

    print(
        "AB-C2-02:",
        " miss=", !ok_missing && preserved_missing,
        " url_ovf=", !ok_url_ovf && preserved_url_ovf,
        " loc_ovf=", !ok_loc_ovf && preserved_loc_ovf,
        " flag_ok=", flag_empty,
        " json_rollback=", dto_rolled_back,
    );
}

// AB-C2-03: Load balancer Probing circuit-breaker recovery, Ketama failover, and DynamicWeightBalancer.
fn test_ab_c2_03_load_balancer_recovery() {
    // 1. Full cluster failure opens circuit; set_upstream_probing must allow half-open probe selection
    var cluster = proxy::new_upstream_cluster(proxy::LbPolicy.RoundRobin, 2);
    let _ = cluster.add_upstream_target("10.0.0.1", 8080);
    let _ = cluster.add_upstream_target("10.0.0.2", 8080);
    cluster.record_upstream_failure(0);
    cluster.record_upstream_failure(0);
    cluster.record_upstream_failure(1);
    cluster.record_upstream_failure(1);
    let tripped = cluster.circuit_open;

    let probe_ok = cluster.set_upstream_probing(1);
    let sel_probe, ok_sel_probe = cluster.select_upstream();

    // 2. ConsistentHash lazy ring build via select_upstream
    var ch_cluster = proxy::new_upstream_cluster(proxy::LbPolicy.ConsistentHash, 3);
    let _ = ch_cluster.add_upstream_target("10.0.1.1", 8080, 4);
    let _ = ch_cluster.add_upstream_target("10.0.1.2", 8080, 1);
    let ch_idx, ok_ch = ch_cluster.select_upstream();
    let ch_built = ok_ch && ch_idx >= 0 && ch_cluster.ketama_ring.points.len > 32;

    // 3. DynamicWeightBalancer with custom initial weights < 100 and draining high-weight node
    var bal = proxy::DynamicWeightBalancer { .. };
    let _ = bal.entries.try_push(proxy::DynamicWeightEntry { effective_weight: 40, need_drain: false, .. });
    let _ = bal.entries.try_push(proxy::DynamicWeightEntry { effective_weight: 100, need_drain: true, .. });
    let w_idx, ok_w = bal.select_weighted_upstream();

    print(
        "AB-C2-03:",
        " tripped=", tripped,
        " probe_transition=", probe_ok,
        " probe_selectable=", ok_sel_probe && sel_probe == 1,
        " ch_built=", ch_built,
        " weighted_ok=", ok_w && w_idx == 0,
    );
}

// AB-C2-04: WebSocket unlimited max_payload_length=0 fragmentation, CloseSent heartbeat, and receive() hygiene.
fn test_ab_c2_04_websocket_session_invariants() {
    // 1. drain_ws_session_frames with max_payload_length == 0 (unlimited) must assemble fragmented messages
    var ws = realtime::new_websocket_session(false);
    realtime::set_max_payload_length(ws, 0);
    let mask_k: u8[4] = [0x12, 0x34, 0x56, 0x78];
    var in_wire: u8[..256] = [];
    realtime::encode_ws_frame(in_wire, rfc::WS_OPCODE_TEXT, "Hel", true, mask_k, false);
    realtime::encode_ws_frame(in_wire, rfc::WS_OPCODE_CONTINUATION, "lo!", true, mask_k, true);

    var frag_buf: u8[..1024] = [];
    var out_wire: u8[..1024] = [];
    var stage = wire::NoOpStage {};
    let consumed = realtime_internal::drain_ws_session_frames(-1, ws, stage, in_wire[..], frag_buf, out_wire);
    let frag_unlimited_ok = !ws.is_closed && consumed == in_wire.len && frag_buf[..] == "Hello!";

    // 2. check_heartbeat must not emit SendPing after close_at (CloseSent half-closed state)
    var ws_hb = realtime::new_websocket_session(false);
    ws_hb.idle_timeout_s = 10;
    ws_hb.send_pings_automatically = true;
    var wheel = core::TickTimerWheel { current_tick: 0, .. };
    realtime::arm_heartbeat(ws_hb, wheel);
    var close_wire: u8[..64] = [];
    realtime::close_at(ws_hb, rfc::WS_STATUS_NORMAL, "closing", 1000, close_wire);
    // Advance wheel to ping_slot
    wheel.current_tick = ws_hb.ping_slot;
    var hb_wire: u8[..64] = [];
    let hb_action = realtime::tick_heartbeat(ws_hb, wheel, hb_wire);
    let no_ghost_ping = hb_action == realtime::WsHeartbeatAction.None && hb_wire.len == 0;

    // 3. receive() on reused WsMessage must clear stale valid state when frame is incomplete
    var ws_rx = realtime::new_websocket_session(false);
    var msg_wire: u8[..64] = [];
    realtime::encode_ws_frame(msg_wire, rfc::WS_OPCODE_TEXT, "first_msg", true, mask_k, true);
    var reused_msg = realtime::WsMessage { .. };
    var rx_reply: u8[..64] = [];
    let ok1 = realtime::receive(ws_rx, msg_wire[..], reused_msg, rx_reply);
    var trunc_wire: u8[..4] = [0x81, 0x85, 0x01]; // truncated frame
    let ok2 = realtime::receive(ws_rx, trunc_wire[..], reused_msg, rx_reply);
    let msg_cleaned = ok1 && !ok2 && !reused_msg.is_valid && reused_msg.data.len == 0;

    print(
        "AB-C2-04:",
        " frag_unlimited=", frag_unlimited_ok,
        " no_ghost_ping=", no_ghost_ping,
        " msg_cleaned=", msg_cleaned,
    );
}

fn run_cycle2() -> i32 {
    test_ab_c2_01_router_suffix_chain();
    test_ab_c2_02_request_transactional_rollback();
    test_ab_c2_03_load_balancer_recovery();
    test_ab_c2_04_websocket_session_invariants();
    return 0;
}

fn run() -> i32 {
    let rc1 = run_cycle1();
    if rc1 != 0 {
        return rc1;
    }
    return run_cycle2();
}
