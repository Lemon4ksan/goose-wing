// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Server request execution pipeline with Tier 2 L7 stage bricks, UFCS-replaceable subsystems,
// rate limiting, CORS/CSRF evaluation, routing, JWT/cookie auth, route caching, and pooling.
// ============================================================================
// Server L7 Execution Pipeline & Stage Context (server/pipeline.goose)
// ----------------------------------------------------------------------------
//   req -> ServerPipelineConfig (tiers, router, auth, cache, filters)
//     -> execute_server_pipeline_with_stage / execute_server_pipeline_async
//     -> suspend_server_request -> resume_server_pipeline_egress -> PipelineOutcome
//
// Usage:
//   var cfg = server::new_default_server_pipeline_config("127.0.0.1");
//   let outcome = server::execute_pipeline(cfg, timer, ip, req, now, res, fut);
// ============================================================================
namespace wing_server;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import .router;
import .pool;
import .edge_filter;
import .cache;
import http.digest_fields;
import http.signatures;
import http.security_txt;
import http.problem;
import http.negotiate;
import http.server_timing;
import auth.dpop;
import security.cors;
import security.crypto_jar;
import security.csrf;
import security.rate_limiter;
import wire.pipeline;
import .pipeline_internal;
import .pipeline_ingress_internal;
import .pipeline_egress_internal;
import .h1_codec;
import .h1_codec_internal;
import .router_internal;

namespace auth = wing_auth;
namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server_internal = wing_server_internal;
namespace wire = wing_wire;

struct ServerCompressAndEtagMemo {
    etag_src:         u8[..512]  = [],
    etag_val:         u8[..32]   = [],
    gzip_src:         u8[..512]  = [],
    gzip_dst:         u8[..512]  = [],
    gzip_level:       i32        = 0,
    compress_scratch: u8[..8192] = [],
}

var g_tier_limiters: security::ShardedGcraLimiter[>..] = [];

struct ServerPipelineConfig {
    limiter:                       security::ShardedGcraLimiter    = security::ShardedGcraLimiter { .. },
    tier_limiters:                 i32[..4]                        = [],
    tier_quotas:                   security::GcraQuota[..4]        = [],
    tier_limiter_owner:            u64                             = 0,
    csrf_guard:                    security::CrossOriginGuard      = security::CrossOriginGuard { .. },
    cors_policy:                   security::CorsPolicy            = security::CorsPolicy { .. },
    router:                        RadixRouter                     = RadixRouter { .. },
    private_jar:                   security::PrivateJar            = security::PrivateJar { .. },
    edge_filter:                   EdgeFilter                      = EdgeFilter { .. },
    route_cache:                   HttpRouteCache                  = HttpRouteCache { .. },
    jwks:                          auth::Jwks                      = auth::Jwks { .. },
    jwt_options:                   auth::JwtValidationOptions      = auth::JwtValidationOptions { .. },
    security_txt:                  http::SecurityTxt               = http::SecurityTxt { .. },
    dpop_replay_cache:             auth::DPoPReplayCache           = auth::DPoPReplayCache { .. },
    dpop_public_key:               u8[..64]                        = [],
    sig_key_id:                    u8[..64]                        = [],
    sig_public_key:                u8[..64]                        = [],
    verify_request_digest:         bool                            = false,
    emit_problem_details:          bool                            = false,
    wire_pipeline:                 wire::WirePipeline              = wire::default_server_pipeline(),
    header_pool:                   server_internal::HeaderMapPool  = server_internal::HeaderMapPool { .. },
    ext_pool:                      server_internal::ExtensionsPool = server_internal::ExtensionsPool { .. },
    slab_pool:                     server_internal::SpillSlabPool  = server_internal::SpillSlabPool { .. },
    memo:                          ServerCompressAndEtagMemo       = ServerCompressAndEtagMemo { .. },
    target_host:                   u8[..256]                       = [],
    deadline_ns:                   u64                             = 30000000000, // 30s
    gzip_level:                    i32                             = 1,
    enable_rate_limiter:           bool                            = true,
    enable_csrf_guard:             bool                            = true,
    enable_cors:                   bool                            = true,
    enable_slowloris_timer:        bool                            = true,
    tls_enabled:                   bool                            = true,
    trust_proxy_headers:           bool                            = false,
    trusted_proxy_cidrs:           u8[..64][..8]                   = [],
    server_pso_capabilities:       u64                             = 0xFFFFFFFFFFFFFFFF,
    hdr_scan_cursor:               i64                             = 0,
    last_valid_host:               u8[..128]                       = [],
    has_valid_host:                bool                            = false,
    max_header_bytes:              i64                             = 16384,
    max_body_bytes:                i64                             = 10485760,
    max_h2_concurrent_streams:     u32                             = 100,
    reactor_leftover_leased_bytes: i64                             = 0,
    reactor_leftover_leased_slots: i64                             = 0,
    reactor_leftover_pool_hwm:     i64                             = 0,
}

// Initializes an existing `ServerPipelineConfig` in place without allocating a stack temporary.
fn init_server_pipeline_config_inplace(
    cfg:         ServerPipelineConfig&,
    target_host: const u8[:],
    quota:       security::GcraQuota,
) {
    cfg.limiter.quota = quota;
    init_radix_router_inplace(cfg.router);
    cfg.wire_pipeline = wire::default_server_pipeline();
    let _ = cfg.target_host.try_set(target_host);
    cfg.deadline_ns = 30000000000;
    cfg.gzip_level = 1;
    cfg.trust_proxy_headers = false;
    cfg.trusted_proxy_cidrs.clear();
    cfg.server_pso_capabilities = 0xFFFFFFFFFFFFFFFF;
    cfg.max_header_bytes = 16384;
    cfg.max_body_bytes = 10485760;
    cfg.max_h2_concurrent_streams = 100;
}

fn new_server_pipeline_config(target_host: const u8[:], quota: security::GcraQuota) -> ServerPipelineConfig {
    var cfg = ServerPipelineConfig {
        limiter: security::new_sharded_limiter(quota),
        router:  new_radix_router(),
        ..
    };
    let _ = cfg.target_host.try_set(target_host);
    return cfg;
}

fn new_default_server_pipeline_config(target_host: const u8[:]) -> ServerPipelineConfig {
    return new_server_pipeline_config(target_host, security::new_gcra_quota(1000, core::SECOND, 100));
}

// Configures or updates a parameter-slot GCRA rate limiter (slot 0..3) in `cfg.tier_limiters`.
// Stores the quota value inline so worker copies re-materialize thread-local limiters safely.
fn configure_tier_limiter(cfg: ServerPipelineConfig&, slot: u8, quota: security::GcraQuota) -> bool {
    guard slot < 4 else { return false; }
    let cur_tag = server_internal::current_pool_thread_tag();
    if cfg.tier_limiter_owner != cur_tag {
        for i in cfg.tier_limiters.len {
            cfg.tier_limiters[i] = -1;
        }
        cfg.tier_limiter_owner = cur_tag;
    }
    let target_len: i64 = (slot as i64) + 1;
    let missing = target_len - cfg.tier_limiters.len;
    if missing > 0 {
        for _ in missing {
            guard cfg.tier_limiters.try_push(-1) else { return false; }
        }
    }
    let q_missing = target_len - cfg.tier_quotas.len;
    if q_missing > 0 {
        for _ in q_missing {
            guard cfg.tier_quotas.try_push(security::GcraQuota { limit: 0, .. }) else { return false; }
        }
    }
    let s_idx: i64 = slot;
    guard s_idx >= 0 && s_idx < cfg.tier_limiters.len && s_idx < cfg.tier_quotas.len else { return false; }
    cfg.tier_quotas[s_idx] = quota;
    var g_idx = cfg.tier_limiters[s_idx] as i64;
    if g_idx < 0 || g_idx >= g_tier_limiters.len {
        g_idx = g_tier_limiters.len;
        g_tier_limiters.push(security::new_sharded_limiter(quota));
        cfg.tier_limiters[s_idx] = g_idx as i32;
        return true;
    }
    g_tier_limiters[g_idx] = security::new_sharded_limiter(quota);
    return true;
}

// PipelineOutcome classifies the result of running a request through the server
// pipeline stages (`server/pipeline.goose` and `server/pipeline_internal.goose`).
// Default on `ServerStageCtx` is `Handled`.
enum PipelineOutcome {
    // Request ran through route handling (or an already-generated response) normally.
    Handled,
    // Route handler called `suspend_server_request`; response awaits `sctx.wake_token`.
    Pending,
    // Rate-limit stage rejected the request (HTTP 429), or extension-slot acquisition failed
    // (HTTP 503 Service Unavailable).
    RateLimited,
    // CSRF stage rejected the request. Note: `pipeline_internal.goose` also reuses
    // `CsrfRejected` as the catch-all outcome for other `ShortCircuit` statuses besides
    // 404, 405, and 429.
    CsrfRejected,
    // CORS preflight stage answered an `OPTIONS` preflight request directly, or failed with
    // HTTP 500 on `CorsResult.InvalidConfig` (including non-OPTIONS requests with an `Origin`).
    CorsPreflight,
    // Route matched path but not method (HTTP 405 Method Not Allowed).
    MethodNotAllowed,
    // No route matched the request path (HTTP 404 Not Found).
    RouteNotFound,
    // Request aborted by the Slowloris/burst guard (`Abort` verdict).
    SlowlorisClosed,
    // `Expect` validation failed (HTTP 417 Expectation Failed).
    ExpectationFailed,
}

// Per-request server stage execution context passed to custom `<UserStage>` hooks.
struct ServerStageCtx {
    ext_slot_idx:      i32             = -1,
    handler_id:        i32             = -1,
    entries_mask:      u32             = 0,
    pso_mask:          u64             = 0,
    ingress_mask:      u64             = wire::STAGE_SRV_IN_DEFAULT_MASK,
    egress_mask:       u64             = wire::STAGE_SRV_OUT_DEFAULT_MASK,
    now_ns:            u64             = 0,
    outcome:           PipelineOutcome = PipelineOutcome.Handled,
    hdr_scan_cursor:   i64             = 0,
    last_valid_host:   u8[..128]       = [],
    has_valid_host:    bool            = false,
    wake_token:        core::WakeToken = core::WakeToken { .. },
    is_pending:        bool            = false,
    emit_100_continue: bool            = false,
}

// Marks an in-flight route handler as parked until the caller's `sctx.wake_token` fires.
fn suspend_server_request(sctx: ServerStageCtx&) -> bool {
    guard core::wake_token_is_valid(sctx.wake_token) else { return false; }
    sctx.is_pending = true;
    return true;
}

// Extracts a route path parameter by name from the active request extension slot (`:id`, `*wildcard`).
fn route_param(
    cfg:  const ServerPipelineConfig&,
    ctx:  const ServerStageCtx&,
    name: const u8[:],
) -> const u8[:], bool {
    let idx: i64 = ctx.ext_slot_idx;
    guard idx >= 0 && idx < cfg.ext_pool.slots.len else {
        return "", false;
    }
    let slot .= cfg.ext_pool.slots[idx];
    return http::param_by_name(slot.params, name, slot.canon_url[..]);
}

// Extracts a route path parameter by name, returning `default_val` if absent.
fn route_param_or(
    cfg:         const ServerPipelineConfig&,
    ctx:         const ServerStageCtx&,
    name:        const u8[:],
    default_val: const u8[:],
) -> const u8[:] {
    let val, ok = route_param(cfg, ctx, name);
    return if ok { val } else { default_val };
}

// Returns the effective client IP address for the active request extension slot.
fn peer_ip(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&) -> const u8[:] {
    let idx: i64 = ctx.ext_slot_idx;
    guard idx >= 0 && idx < cfg.ext_pool.slots.len else { return ""; }
    let slot .= cfg.ext_pool.slots[idx];
    return slot.peer_ip[..];
}

// Returns the verified JWT `sub` claim populated by `stage_server_auth_jwt`.
fn auth_subject(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&) -> const u8[:] {
    let idx: i64 = ctx.ext_slot_idx;
    guard idx >= 0 && idx < cfg.ext_pool.slots.len else { return ""; }
    let slot .= cfg.ext_pool.slots[idx];
    guard (slot.populated_entries & server_internal::ENTRY_SECURITY) != 0 else { return ""; }
    return slot.auth_subject[..];
}

// Returns the verified `JwtClaims` populated by `stage_server_auth_jwt` and `true`,
// or `(empty, false)` when the request has no authenticated security slot.
fn auth_claims(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&) -> auth::JwtClaims, bool {
    let idx: i64 = ctx.ext_slot_idx;
    guard idx >= 0 && idx < cfg.ext_pool.slots.len else {
        return auth::JwtClaims { .. }, false;
    }
    let slot .= cfg.ext_pool.slots[idx];
    guard (slot.populated_entries & server_internal::ENTRY_SECURITY) != 0 else {
        return auth::JwtClaims { .. }, false;
    }
    return slot.jwt_claims, true;
}

// Returns the decrypted `PrivateJar` session cookie payload populated by `stage_server_auth_cookie`.
fn session_data(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&) -> const u8[:] {
    let idx: i64 = ctx.ext_slot_idx;
    guard idx >= 0 && idx < cfg.ext_pool.slots.len else { return ""; }
    let slot .= cfg.ext_pool.slots[idx];
    return slot.session_data[..];
}

// Programmable user stage slot identifiers (slots 16..19 in `WirePipeline.custom_bindings`).
const STAGE_ID_USER_0: u8 = 16;

const STAGE_ID_USER_1: u8 = 17;

const STAGE_ID_USER_2: u8 = 18;

const STAGE_ID_USER_3: u8 = 19;

// Default zero-cost no-op custom slot hook implementation for `wire::NoOpStage`.
inline fn on_server_custom_slot(
    _stage:      wire::NoOpStage&,
    _slot_id:    u8,
    _param_slot: u8,
    _cfg:        ServerPipelineConfig&,
    _req:        const http::Request&,
    _sctx:       ServerStageCtx&,
    _res:        http::Response&,
) -> wire::StageVerdict {
    return wire::StageVerdict.Continue;
}

// Composes two independent server stages `<First, Next>` sequentially at a custom stage slot (`STAGE_ID_USER_0..3`).
inline fn on_server_custom_slot<First, Next>(
    chain:      wire::StageChain<First, Next>&,
    slot_id:    u8,
    param_slot: u8,
    cfg:        ServerPipelineConfig&,
    req:        const http::Request&,
    sctx:       ServerStageCtx&,
    res:        http::Response&,
) -> wire::StageVerdict {
    var p = wire::begin_pipeline();
    if p.step(chain.first.on_server_custom_slot(slot_id, param_slot, cfg, req, sctx, res)) {
        let _ = p.step(chain.next.on_server_custom_slot(slot_id, param_slot, cfg, req, sctx, res));
    }
    return p.verdict;
}

// Default zero-cost no-op custom slot hook fallback for stages that only implement `on_server_stage`.
inline fn on_server_custom_slot<Stage>(
    _stage:      Stage&,
    _slot_id:    i64,
    _param_slot: u8,
    _cfg:        ServerPipelineConfig&,
    _req:        const http::Request&,
    _sctx:       ServerStageCtx&,
    _res:        http::Response&,
) -> wire::StageVerdict {
    return wire::StageVerdict.Continue;
}

// Default zero-cost no-op server hook implementation for `wire::NoOpStage` by `ServerHookPhase`.
inline fn on_server_stage(
    _stage: wire::NoOpStage&,
    _phase: wire::ServerHookPhase,
    _cfg:   ServerPipelineConfig&,
    _req:   const http::Request&,
    _ctx:   ServerStageCtx&,
    _res:   http::Response&,
) -> wire::StageVerdict {
    return wire::StageVerdict.Continue;
}

// Returns true when `<Stage>` does not intercept static L0 GET routes
// (`PreRoute`, `PostAuth`, `PreSerialize`, `AfterResponse`), permitting L0 fast-path bypass.
inline fn allows_fast_l0_static(_stage: const wire::NoOpStage&) -> bool {
    return true;
}

inline fn allows_fast_l0_static<Stage>(_stage: const Stage&) -> bool {
    return false;
}

// Lean zero-copy HTTP/1.1 request view for dynamic `<Stage>` fast-path handlers.
// Avoids instantiating `http::Request`, `HeaderMap`, and `RequestExtensions` when middleware stages are disabled.
struct ServerReqView {
    method:      const u8[:]           = "",
    target:      const u8[:]           = "",
    path:        const u8[:]           = "",
    raw_query:   const u8[:]           = "",
    raw_headers: const u8[:]           = "",
    host:        const u8[:]           = "",
    body:        const u8[:]           = "",
    params:      http::ZeroAllocParams = http::ZeroAllocParams { .. },
    handler_id:  i32                   = -1,
    is_http10:   bool                  = false,
    wants_close: bool                  = false,
    now_sec:     i64                   = 0,
}

// Lightweight response descriptor written directly to the connection TX buffer without `http::Response`.
struct ServerReply {
    status_code:   i32         = rfc::STATUS_OK,
    content_type:  const u8[:] = "text/plain; charset=utf-8",
    body:          const u8[:] = "",
    extra_headers: u8[..512]   = [],
    close:         bool        = false,
}

inline fn is_reserved_reply_header(name: const u8[:]) -> bool {
    return name.eq_ascii_fold("content-length")
        || name.eq_ascii_fold("transfer-encoding")
        || name.eq_ascii_fold("connection")
        || name.eq_ascii_fold("keep-alive")
        || name.eq_ascii_fold("host")
        || name.eq_ascii_fold("content-type")
        || name.eq_ascii_fold("server")
        || name.eq_ascii_fold("date");
}

// Appends a validated `Name: Value\r\n` header line onto `reply.extra_headers`.
// Rejects CRLF/CTL bytes and framing or auto-emitted headers that could cause response smuggling.
fn set_reply_header(reply: ServerReply&, name: const u8[:], value: const u8[:]) -> bool {
    guard name.len > 0 && http::is_valid_header_name(name) && !is_reserved_reply_header(name) &&
        goose_core::swar_find_ctl(value) == value.len && !value.contains_byte(0x7F) else {
        return false;
    }
    let saved_len = reply.extra_headers.len;
    if reply.extra_headers.try_append(name) &&
        reply.extra_headers.try_append(": ") &&
        reply.extra_headers.try_append(value) &&
        reply.extra_headers.try_append("\r\n") {
        return true;
    }
    reply.extra_headers.resize(saved_len);
    return false;
}

// Opt-in hook enabling zero-copy `ServerReqView` / `ServerReply` dispatch when middleware stages are disabled.
inline fn allows_fast_server_req(_stage: const wire::NoOpStage&) -> bool {
    return false;
}

inline fn allows_fast_server_req<Stage>(_stage: const Stage&) -> bool {
    return false;
}

// Default fallback returning `false` so unhandled requests proceed through the full `on_server_stage` pipeline.
inline fn on_server_fast_request<Stage>(
    _stage: Stage&,
    _req:   const ServerReqView&,
    _reply: ServerReply&,
) -> bool {
    return false;
}

// Composes two independent server stages `<First, Next>` sequentially at each `ServerHookPhase`.
// Short-circuits or aborts immediately if `chain.first` does not return `StageVerdict.Continue`.
inline fn on_server_stage<First, Next>(
    chain: wire::StageChain<First, Next>&,
    phase: wire::ServerHookPhase,
    cfg:   ServerPipelineConfig&,
    req:   const http::Request&,
    ctx:   ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    var p = wire::begin_pipeline();
    if p.step(chain.first.on_server_stage(phase, cfg, req, ctx, res)) {
        let _ = p.step(chain.next.on_server_stage(phase, cfg, req, ctx, res));
    }
    return p.verdict;
}

// Opt-in error-mapping stage wrapper (`onError` equivalent) that formats
// unhandled 4xx/5xx `ShortCircuit` or `OnError` responses into RFC 9457 `ProblemDetails` JSON.
struct ProblemErrorGuardStage<Inner> {
    inner: Inner,
}

inline fn on_server_stage<Inner>(
    guard_stage: ProblemErrorGuardStage<Inner>&,
    phase:       wire::ServerHookPhase,
    cfg:         ServerPipelineConfig&,
    req:         const http::Request&,
    ctx:         ServerStageCtx&,
    res:         http::Response&,
) -> wire::StageVerdict {
    let v = guard_stage.inner.on_server_stage(phase, cfg, req, ctx, res);
    match v {
        ShortCircuit sc => {
            if sc.status_code >= 400 && res.body.len == 0 {
                http::respond_problem(res, sc.status_code as i32, "Request Rejected");
            }
        },
        _ => {
            if phase == wire::ServerHookPhase.OnError && res.status_code >= 400 && res.body.len == 0 {
                http::respond_problem(res, res.status_code, "Request Rejected");
            }
        },
    };
    return v;
}

fn has_expect_100_continue(req: const http::Request&) -> bool {
    guard !req.is_http10 else { return false; }
    if req.presence_mask != 0 && (req.presence_mask & http::HDR_PRESENCE_EXPECT) == 0 {
        return false;
    }
    var seen_100 = false;
    for &e in req.headers.entries {
        if http::entry_name(req.headers, e).eq_ascii_fold(rfc::HEADER_EXPECT) {
            let exp_val = http::entry_value(req.headers, e).trim_lws();
            guard exp_val.eq_ascii_fold(rfc::EXPECT_100_CONTINUE) else { return false; }
            seen_100 = true;
        }
    }
    return seen_100;
}

// Validates Expect header compliance per RFC 9110 Section 10.1.1.
// Returns true if valid or absent; false if unsupported expectation requested.
fn validate_pipeline_expect_header(req: const http::Request&) -> bool {
    if req.presence_mask != 0 && (req.presence_mask & http::HDR_PRESENCE_EXPECT) == 0 {
        return true;
    }
    for &e in req.headers.entries {
        if http::entry_name(req.headers, e).eq_ascii_fold(rfc::HEADER_EXPECT) {
            let exp_val = http::entry_value(req.headers, e).trim_lws();
            if !exp_val.eq_ascii_fold(rfc::EXPECT_100_CONTINUE) {
                return false;
            }
        }
    }
    return true;
}

fn is_unescaped_quote_backward(fwd: const u8[:], i: i64) -> bool {
    var bs_cnt: i64 = 0;
    var j = i - 1;
    while j >= 0 && fwd[j] == '\\' {
        bs_cnt += 1;
        j -= 1;
    }
    return (bs_cnt & 1) == 0;
}

// Defense(forwarded-rtl-unbounded): Walks RFC 7239 Forwarded right-to-left with quote-aware comma
// splitting instead of a 32-element cap so leading entries cannot hide the real client IP.
fn step_forwarded_header_rtl(
    fwd:                 const u8[:],
    trusted_proxy_cidrs: const u8[..64][..8],
) -> const u8[:], bool {
    var end = fwd.len;
    var last_trusted = fwd[0..0];
    while end > 0 {
        var in_quotes = false;
        var seg_start: i64 = 0;
        var i = end - 1;
        while i >= 0 {
            let b = fwd[i];
            if in_quotes && b == '"' && is_unescaped_quote_backward(fwd, i) {
                in_quotes = false;
            } else if !in_quotes && b == '"' {
                in_quotes = true;
            } else if !in_quotes && b == ',' {
                seg_start = i + 1;
                break;
            }
            i -= 1;
        }
        guard seg_start >= 0 && seg_start <= end && end <= fwd.len else {
            return last_trusted, true;
        }
        let elem = fwd[seg_start..end];
        let ip = server_internal::extract_forwarded_element_ip(elem);
        guard ip.len > 0 && ip.len <= 48 else { return last_trusted, true; }
        if server_internal::is_ip_in_cidr_list(ip, trusted_proxy_cidrs) {
            last_trusted = ip;
        } else {
            return ip, true;
        }
        if seg_start == 0 { break; }
        end = seg_start - 1;
    }
    return last_trusted, false;
}

// Extracts the client IP from the first untrusted element of an RFC 7239 Forwarded header.
//
// Example:
//   fwd = "for=\"192.0.2.60:4711\";proto=http, for=198.51.100.17"
//   returns: "198.51.100.17"
fn extract_rfc7239_forwarded_for(
    fwd:                 const u8[:],
    trusted_proxy_cidrs: const u8[..64][..8] = [],
) -> const u8[:] {
    let ip, _ = step_forwarded_header_rtl(fwd, trusted_proxy_cidrs);
    return ip;
}

fn step_xff_header_rtl(
    xff:                 const u8[:],
    trusted_proxy_cidrs: const u8[..64][..8],
) -> const u8[:], bool {
    var last_trusted = xff[0..0];
    var rem = xff;
    loop {
        guard rem.len > 0 else { break; }
        let head, tail, has_comma = rem.rsplit_once_byte(',');
        let raw_tok = if has_comma { tail } else { head };
        let token = raw_tok.trim_lws();
        guard token.len > 0 else { return last_trusted, true; }
        let ip = server_internal::normalize_forwarded_ip(token);
        guard ip.len > 0 && ip.len <= 48 else { return last_trusted, true; }
        if server_internal::is_ip_in_cidr_list(ip, trusted_proxy_cidrs) {
            last_trusted = ip;
            guard has_comma else { break; }
            guard head.len > 0 else { return last_trusted, true; }
            rem = head;
            continue;
        }
        return ip, true;
    }
    return last_trusted, false;
}

// Steps a single Forwarded or X-Forwarded-For header right-to-left, skipping trusted proxy CIDRs.
//
// Example:
//   raw = "1.2.3.4, 10.0.0.1", is_rfc7239 = false, trusted_proxy_cidrs = ["10.0.0.0/8"]
//   returns: "1.2.3.4", true
fn step_proxy_header_rtl(
    raw:                 const u8[:],
    is_rfc7239:          bool,
    trusted_proxy_cidrs: const u8[..64][..8],
) -> const u8[:], bool {
    if is_rfc7239 {
        return step_forwarded_header_rtl(raw, trusted_proxy_cidrs);
    }
    return step_xff_header_rtl(raw, trusted_proxy_cidrs);
}

fn resolve_multi_proxy_header_rtl(
    req:                 const http::Request&,
    hdr_name:            const u8[:],
    is_rfc7239:          bool,
    trusted_proxy_cidrs: const u8[..64][..8],
    out_has_hdr:         bool&,
) -> const u8[:] {
    out_has_hdr = false;
    var fallback_val = req.headers.raw_buf[0..0];
    let n = req.headers.entries.len;
    for rev in n {
        let idx = n - 1 - rev;
        guard idx >= 0 && idx < req.headers.entries.len else { break; }
        let ent .= req.headers.entries[idx];
        guard http::entry_name(req.headers, ent).eq_ascii_fold(hdr_name) else { continue; }
        out_has_hdr = true;
        let val = http::entry_value(req.headers, ent);
        let resolved, done = step_proxy_header_rtl(val, is_rfc7239, trusted_proxy_cidrs);
        if done {
            if resolved.len > 0 { return resolved; }
            break;
        }
        if resolved.len > 0 && fallback_val.len == 0 {
            fallback_val = resolved;
        }
    }
    return fallback_val;
}

// Extracts the effective client IP, checking proxy forwarding headers only from trusted peers.
// Priority: RFC 7239 Forwarded (right-to-left), X-Forwarded-For (right-to-left), X-Real-IP, client_ip.
//
// Example:
//   trust = true, client_ip = "127.0.0.1", req header "Forwarded: for=192.0.2.60"
//   returns: "192.0.2.60"
fn extract_effective_client_ip(
    trust_proxy_headers: bool,
    client_ip:           const u8[:],
    req:                 const http::Request&,
    trusted_proxy_cidrs: const u8[..64][..8] = [],
) -> const u8[:] {
    guard server_internal::is_trusted_proxy_peer(trust_proxy_headers, client_ip, trusted_proxy_cidrs) &&
        server_internal::has_custom_forwarding_header(req.headers) else {
        return client_ip;
    }
    var has_fwd = false;
    let fwd_ip = resolve_multi_proxy_header_rtl(req, rfc::HEADER_FORWARDED, true, trusted_proxy_cidrs, has_fwd);
    if has_fwd {
        return if fwd_ip.len > 0 { fwd_ip } else { client_ip };
    }
    var has_xff = false;
    let xff_ip = resolve_multi_proxy_header_rtl(
        req, rfc::HEADER_X_FORWARDED_FOR, false, trusted_proxy_cidrs, has_xff,
    );
    if has_xff {
        return if xff_ip.len > 0 { xff_ip } else { client_ip };
    }
    let real_ip = server_internal::normalize_forwarded_ip(http::header(req, rfc::HEADER_X_REAL_IP).trim_lws());
    if real_ip.len > 0 && real_ip.len <= 48 {
        return real_ip;
    }
    return client_ip;
}

// Defense(egress-compress-vary-etag): Tokenizes Accept-Encoding strictly and checks q=0 via
// is_zero_qvalue; removing falsely matches zstd;q=0 or x-br (RFC 9110 Section 12.5.3).
fn client_accepts_encoding(accept_enc: const u8[:], token: const u8[:]) -> bool {
    guard accept_enc.len > 0 && token.len > 0 else { return false; }
    if accept_enc.eq_ascii_fold(token) { return true; }
    var tok = goose_core::make_byte_tokenizer(accept_enc, ',');
    loop {
        let item, ok = goose_core::token_next(tok);
        guard ok else { break; }
        let head, params, has_semi = item.trim_lws().split_once_byte(';');
        if head.trim_lws().eq_ascii_fold(token) && (!has_semi || !http::is_zero_qvalue(params)) {
            return true;
        }
    }
    return false;
}

struct ServerBodyStreamState {
    sha256_ctx:      core::Sha256Ctx = core::Sha256Ctx { .. },
    expected_sha256: u8[..32]        = [],
    compressed_buf:  u8[..16384]     = [],
    verify_digest:   bool            = false,
    decompress_gzip: bool            = false,
    decompress_zstd: bool            = false,
    bytes_processed: u64             = 0,
    has_error:       bool            = false,
}

// Initializes streaming body verification (`Content-Digest`) and decompression (`Content-Encoding`) state.
fn begin_server_body_stream(req: const http::Request&, ingress_mask: u64) -> ServerBodyStreamState, bool {
    var state = ServerBodyStreamState { .. };
    if (ingress_mask & wire::STAGE_SRV_IN_CONTENT_DIGEST) != 0
        && http::has_header(req, rfc::HEADER_CONTENT_DIGEST) {
        var cd_buf: u8[..4096] = [];
        guard req.headers.get_combined(rfc::HEADER_CONTENT_DIGEST, cd_buf, 4096) else {
            state.has_error = true;
            return state, false;
        }
        let cd_trimmed = cd_buf[..].trim_lws();
        let dig, ok_dig = server_internal::extract_sha256_content_digest(cd_trimmed);
        guard cd_trimmed.len > 0 && ok_dig else {
            state.has_error = true;
            return state, false;
        }
        state.expected_sha256 = dig;
        state.verify_digest = true;
    }
    if (ingress_mask & wire::STAGE_SRV_IN_DECOMPRESS) != 0
        && http::has_header(req, rfc::HEADER_CONTENT_ENCODING) {
        var ce_buf: u8[..512] = [];
        guard req.headers.get_combined(rfc::HEADER_CONTENT_ENCODING, ce_buf, 512) else {
            state.has_error = true;
            return state, false;
        }
        let ce_hdr = ce_buf[..].trim_lws();
        state.decompress_gzip = ce_hdr.eq_ascii_fold("gzip") || ce_hdr.eq_ascii_fold("x-gzip");
        state.decompress_zstd = ce_hdr.eq_ascii_fold("zstd");
        guard ce_hdr.len > 0
            && (state.decompress_gzip || state.decompress_zstd || ce_hdr.eq_ascii_fold("identity")) else {
            state.has_error = true;
            return state, false;
        }
    }
    return state, true;
}

// Default zero-cost no-op streaming body chunk hook for `wire::NoOpStage`.
inline fn on_server_body_chunk(
    _stage:   wire::NoOpStage&,
    _cfg:     ServerPipelineConfig&,
    _req:     const http::Request&,
    _ctx:     ServerStageCtx&,
    _chunk:   const u8[:],
    _is_last: bool,
    _res:     http::Response&,
) -> wire::StageVerdict {
    return wire::StageVerdict.Continue;
}

// Composes two independent server stages `<First, Next>` sequentially on each streaming body chunk.
inline fn on_server_body_chunk<First, Next>(
    chain:   wire::StageChain<First, Next>&,
    cfg:     ServerPipelineConfig&,
    req:     const http::Request&,
    ctx:     ServerStageCtx&,
    chunk:   const u8[:],
    is_last: bool,
    res:     http::Response&,
) -> wire::StageVerdict {
    var p = wire::begin_pipeline();
    if p.step(chain.first.on_server_body_chunk(cfg, req, ctx, chunk, is_last, res)) {
        let _ = p.step(chain.next.on_server_body_chunk(cfg, req, ctx, chunk, is_last, res));
    }
    return p.verdict;
}

inline fn body_stream_short_circuit(
    state: ServerBodyStreamState&,
    res:   http::Response&,
    code:  i32,
) -> wire::StageVerdict {
    state.has_error = true;
    res.status_code = code;
    return wire::StageVerdict.ShortCircuit { status_code: code as u16 };
}

// Processes a streaming body chunk through decompression, SHA-256 digest verification, and `<UserStage>`.
fn feed_server_body_chunk_with_stage<UserStage>(
    cfg:        ServerPipelineConfig&,
    state:      ServerBodyStreamState&,
    req:        const http::Request&,
    sctx:       ServerStageCtx&,
    chunk:      const u8[:],
    is_last:    bool,
    res:        http::Response&,
    user_stage: UserStage&,
) -> wire::StageVerdict {
    guard !state.has_error else {
        res.status_code = rfc::STATUS_BAD_REQUEST;
        return wire::StageVerdict.ShortCircuit { status_code: rfc::STATUS_BAD_REQUEST as u16 };
    }
    // RFC 9530 Section 2: Integrity Fields - Content-Digest covers the encoded content (wire bytes
    // after Content-Encoding), so hash incoming chunks prior to decompression.
    if state.verify_digest {
        core::sha256_update(state.sha256_ctx, chunk);
        if is_last {
            let actual = core::sha256_final(state.sha256_ctx);
            guard core::ct_eq_bytes(actual[..], state.expected_sha256[..]) else {
                return body_stream_short_circuit(state, res, rfc::STATUS_BAD_REQUEST);
            }
        }
    }
    var decoded: u8[..16384] = [];
    let is_compressed = state.decompress_zstd || state.decompress_gzip;
    if is_compressed {
        guard state.compressed_buf.try_append(chunk) else {
            return body_stream_short_circuit(state, res, rfc::STATUS_CONTENT_TOO_LARGE);
        }
        if !is_last { return wire::StageVerdict.Continue; }
        guard server_internal::decompress_buffered_server_stream(state, decoded) else {
            return body_stream_short_circuit(state, res, rfc::STATUS_BAD_REQUEST);
        }
    }
    let active_chunk = if is_compressed { decoded[..] } else { chunk };
    state.bytes_processed = goose_core::add_sat_u64(state.bytes_processed, active_chunk.len as u64);
    if cfg.max_body_bytes >= 0 && state.bytes_processed > (cfg.max_body_bytes as u64) {
        return body_stream_short_circuit(state, res, rfc::STATUS_CONTENT_TOO_LARGE);
    }
    return user_stage.on_server_body_chunk(cfg, req, sctx, active_chunk, is_last, res);
}

// Resumes a parked request after `Wake`, running `ResumeHandler`, error hooks, cache store, and egress stages.
fn resume_server_pipeline_egress<UserStage>(
    cfg:        ServerPipelineConfig&,
    req:        const http::Request&,
    now_ns:     u64,
    sctx:       ServerStageCtx&,
    res:        http::Response&,
    user_stage: UserStage&,
) -> PipelineOutcome {
    let saved_ext_idx = sctx.ext_slot_idx;
    defer if saved_ext_idx >= 0 {
        server_internal::release_extensions(cfg.ext_pool, saved_ext_idx);
    };
    sctx.is_pending = false;
    sctx.ext_slot_idx = -1;
    sctx.now_ns = now_ns;
    res.status_code = 0;

    var outcome = PipelineOutcome.Handled;
    let resume_v = user_stage.on_server_stage(wire::ServerHookPhase.ResumeHandler, cfg, req, sctx, res);
    match resume_v {
        ShortCircuit sc => {
            if res.status_code == 0 {
                res.status_code = sc.status_code as i32;
            }
        },
        Abort _ => {
            outcome = PipelineOutcome.CsrfRejected;
            if res.status_code == 0 {
                res.status_code = rfc::STATUS_INTERNAL_SERVER_ERROR;
            }
        },
        _ => {},
    };
    guard outcome == PipelineOutcome.Handled else {
        return server_internal::complete_pipeline_egress_and_hooks(
            cfg, req, now_ns, res, saved_ext_idx, sctx.pso_mask, outcome, sctx, user_stage,
        );
    }
    if res.status_code == 0 {
        res.status_code = rfc::STATUS_OK;
        if sctx.handler_id >= 0 {
            server_internal::apply_route_payload(cfg, sctx.handler_id, res);
        }
    }
    var canon_url: u8[..2048] = [];
    if canonicalize_route_path(req.url[..], canon_url) {
        server_internal::maybe_store_server_route_cache(
            cfg, req, now_ns, res, sctx.handler_id, sctx.egress_mask, canon_url[..],
        );
    } else {
        cfg.route_cache.is_updating = false;
    }
    return server_internal::complete_pipeline_egress_and_hooks(
        cfg, req, now_ns, res, saved_ext_idx, sctx.pso_mask, outcome, sctx, user_stage,
    );
}

// Validates request header and body sizes against configured DoS ceilings.
// Returns 0 when within limits, 431 for oversized headers, or 413 for oversized body/Content-Length.
inline fn check_pipeline_dos_limits(cfg: const ServerPipelineConfig&, req: const http::Request&) -> i32 {
    if cfg.max_header_bytes > 0 && req.headers.raw_buf.len > cfg.max_header_bytes {
        return rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE;
    }
    guard cfg.max_body_bytes >= 0 else { return 0; }
    if req.body.len > cfg.max_body_bytes {
        return rfc::STATUS_CONTENT_TOO_LARGE;
    }
    let check_cl = req.presence_mask == 0 || (req.presence_mask & http::HDR_PRESENCE_CONTENT_LENGTH) != 0;
    guard check_cl else { return 0; }
    let cl_raw = http::header(req, rfc::HEADER_CONTENT_LENGTH);
    guard cl_raw.len > 0 else { return 0; }
    let cl_val, ok_cl = cl_raw.trim_lws().parse_i64_dec();
    if ok_cl && cl_val > cfg.max_body_bytes {
        return rfc::STATUS_CONTENT_TOO_LARGE;
    }
    return 0;
}

inline fn init_server_stage_ctx(
    sctx:         ServerStageCtx&,
    cfg:          const ServerPipelineConfig&,
    ext_slot_idx: i32,
    now_ns:       u64,
) {
    sctx.ext_slot_idx = ext_slot_idx;
    sctx.handler_id = -1;
    sctx.entries_mask = 0;
    sctx.pso_mask = cfg.server_pso_capabilities;
    sctx.ingress_mask = cfg.wire_pipeline.ingress_mask;
    sctx.egress_mask = cfg.wire_pipeline.egress_mask;
    sctx.now_ns = now_ns;
    sctx.outcome = PipelineOutcome.Handled;
    sctx.is_pending = false;
}

fn try_serve_security_txt(
    cfg:       const ServerPipelineConfig&,
    canon_url: const u8[:],
    method:    const u8[:],
    res:       http::Response&,
) -> bool {
    guard cfg.security_txt.is_valid && http::is_security_txt_path(canon_url)
        && (method == "GET" || method == "HEAD") else {
        return false;
    }
    res.status_code = rfc::STATUS_OK;
    http::set_header(res, "Content-Type", "text/plain; charset=utf-8");
    res.body.clear();
    http::format_security_txt(cfg.security_txt, res.body);
    server_internal::handle_head_method_suppression(method, res);
    return true;
}

// Executes an incoming request using a caller-owned `ServerStageCtx` carrying `wake_token`.
// Returns `PipelineOutcome.Pending` if `suspend_server_request(sctx)` was called during handling.
// Defense(pipeline-ext-lifetime): Keeps ext_slot_idx live via outer defer through egress and
// PreSerialize; releasing early falls back to dummy_ext (wing;dur=0, missing X-Matched-Route).
fn execute_server_pipeline_async<UserStage>(
    cfg:        ServerPipelineConfig&,
    conn_timer: server_internal::ConnectionTimer&,
    client_ip:  const u8[:],
    req:        const http::Request&,
    now_ns:     u64,
    res:        http::Response&,
    out_future: server_internal::InlineHandlerFuture&,
    sctx:       ServerStageCtx&,
    user_stage: UserStage&,
) -> PipelineOutcome {
    defer server_internal::handle_head_method_suppression(req.method[..], res);
    let limit_status = check_pipeline_dos_limits(cfg, req);
    if limit_status != 0 {
        res.status_code = limit_status;
        http::set_header(res, "Connection", "close");
        return PipelineOutcome.Handled;
    }
    let eff_ip = if cfg.trust_proxy_headers {
        extract_effective_client_ip(true, client_ip, req, cfg.trusted_proxy_cidrs)
    } else {
        client_ip
    };
    let slow_v = server_internal::stage_server_slowloris(conn_timer, cfg.enable_slowloris_timer, now_ns, res);
    match slow_v {
        Abort _ => { return PipelineOutcome.SlowlorisClosed; },
        _ => {},
    };
    let e_idx: i64 = server_internal::acquire_extensions(cfg.ext_pool);
    guard e_idx >= 0 && e_idx < cfg.ext_pool.slots.len else {
        server_internal::notify_pipeline_timer_end(cfg.enable_slowloris_timer, conn_timer);
        res.status_code = rfc::STATUS_SERVICE_UNAVAILABLE;
        return PipelineOutcome.RateLimited;
    }
    // Defense(pipeline-pending-ext): Keeps ext_slot_idx and Slowloris timer live across Pending suspension
    // so concurrent requests cannot alias the slot before resume_server_pipeline_egress finishes.
    var is_pending = false;
    defer if !is_pending {
        server_internal::release_extensions(cfg.ext_pool, e_idx as i32);
        sctx.ext_slot_idx = -1;
        server_internal::notify_pipeline_timer_end(cfg.enable_slowloris_timer, conn_timer);
    };

    guard e_idx < cfg.ext_pool.slots.len else { return PipelineOutcome.Handled; }
    let slot .= cfg.ext_pool.slots[e_idx];
    let _ = slot.peer_ip.try_set(server_internal::truncate_bytes(eff_ip, 48));
    slot.start_time_ns = now_ns;
    guard server_internal::canonicalize_pipeline_ingress_url(req, slot, res) else {
        return PipelineOutcome.Handled;
    }
    init_server_stage_ctx(sctx, cfg, e_idx as i32, now_ns);

    let pre_route_v = user_stage.on_server_stage(wire::ServerHookPhase.PreRoute, cfg, req, sctx, res);
    match pre_route_v {
        ShortCircuit sc => {
            if res.status_code == 0 { res.status_code = sc.status_code as i32; }
            return PipelineOutcome.Handled;
        },
        Abort _ => { return PipelineOutcome.CsrfRejected; },
        _ => {},
    };
    guard e_idx < cfg.ext_pool.slots.len else { return PipelineOutcome.Handled; }
    let post_slot .= cfg.ext_pool.slots[e_idx];
    if cfg.security_txt.is_valid && try_serve_security_txt(cfg, post_slot.canon_url[..], req.method[..], res) {
        return PipelineOutcome.Handled;
    }
    let match_res = server_internal::resolve_pipeline_route_match(cfg, req, post_slot, sctx, res);
    let effective_pso = server_internal::resolve_route_effective_pso(match_res, cfg.server_pso_capabilities);
    guard e_idx < cfg.ext_pool.slots.len else { return PipelineOutcome.Handled; }
    cfg.ext_pool.slots[e_idx].effective_pso = effective_pso;
    sctx.pso_mask = effective_pso;

    guard e_idx < cfg.ext_pool.slots.len else { return PipelineOutcome.Handled; }
    let ingress_outcome, is_terminal = server_internal::dispatch_ingress_pipeline(
        cfg, req, res, cfg.ext_pool.slots[e_idx], effective_pso, now_ns, sctx, user_stage,
    );
    if is_terminal { return ingress_outcome; }
    let out = server_internal::finalize_post_auth_and_egress(
        cfg, req, now_ns, res, out_future, match_res, e_idx as i32, effective_pso, sctx, user_stage,
    );
    if out == PipelineOutcome.Pending {
        is_pending = true;
    }
    return out;
}

// Executes an incoming request through the configured pipeline stages with a compile-time `<UserStage>` hook.
fn execute_server_pipeline_with_stage<UserStage>(
    cfg:        ServerPipelineConfig&,
    conn_timer: server_internal::ConnectionTimer&,
    client_ip:  const u8[:],
    req:        const http::Request&,
    now_ns:     u64,
    res:        http::Response&,
    out_future: server_internal::InlineHandlerFuture&,
    user_stage: UserStage&,
) -> PipelineOutcome {
    var sctx = ServerStageCtx { now_ns: now_ns, .. };
    return execute_server_pipeline_async(
        cfg, conn_timer, client_ip, req, now_ns, res, out_future, sctx, user_stage,
    );
}

// Executes an incoming request through the configured pipeline stages.
//
// Pipeline stages:
// 1. Connection liveliness / timeout check (Slowloris defense)
// 2. Radix trie route matching & extension acquisition
// 3. Ingress PSO dispatch (Expect header, EdgeFilter, Rate limiting, CORS/CSRF, Cookie/JWT auth)
// 4. Handler execution, Route Cache lookup/store & response generation
// 5. Egress PSO dispatch (ETag, Compression, Security headers, Metrics/Access log)
fn execute_pipeline(
    cfg:        ServerPipelineConfig&,
    conn_timer: server_internal::ConnectionTimer&,
    client_ip:  const u8[:],
    req:        const http::Request&,
    now_ns:     u64,
    res:        http::Response&,
    out_future: server_internal::InlineHandlerFuture&,
) -> PipelineOutcome {
    var noop = wire::NoOpStage {};
    return execute_server_pipeline_with_stage(cfg, conn_timer, client_ip, req, now_ns, res, out_future, noop);
}
