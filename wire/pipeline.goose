// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Tier 2 L7 Stage Pipeline & Bitmasks ===
//
// Tracks 64-bit ingress/egress stage masks, ordered StageBinding lists, and StageVerdict.
//
// Pipeline state flow:
//   begin_pipeline() [Continue] --step(verdict)--> Continue
//                                              --> ShortCircuit / RetryAuth /
//                                                  FollowRedirect / Abort
//
// Usage:
//   var state = wire::begin_pipeline();
//   let keep_going = wire::step(state, wire::StageVerdict.Continue);
//   let pipe = wire::default_client_pipeline();
namespace wing_wire;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core.ufcs_base;

namespace core = wing_core;

// Pipeline role separating client and server stage bitmasks and stage slots.
// Default on WirePipeline is Client.
enum PipelineRole {
    // Outbound request pipeline using STAGE_CLI_IN_* and STAGE_CLI_OUT_* defaults.
    Client,
    // Inbound request pipeline using STAGE_SRV_IN_* and STAGE_SRV_OUT_* defaults.
    Server,
}

// Uniform verdict returned by every Tier 2 L7 pipeline stage.
// Distinct from wing_h1::StageVerdict (which has only 3 unit variants: Continue/ShortCircuit/Abort).
// Default on PipelineState is Continue; step() ignores later verdicts once state leaves Continue.
enum StageVerdict {
    // Stage completed without intercepting; proceed to the next stage or inner service.
    Continue,
    // Halt pipeline immediately and synthesize an HTTP response with status_code.
    ShortCircuit { status_code: u16 },
    // Trigger authentication challenge handling / retry (also treated as transient by RetryService).
    RetryAuth,
    // Signal the client loop to follow a redirect response rather than returning it directly.
    FollowRedirect,
    // Abort pipeline execution with package/handler err_code (also treated as transient by RetryService).
    Abort { err_code: i32 },
}

// Step-by-step code combinator for assembling custom L7 stage pipelines without branching boilerplate.
struct PipelineState {
    verdict: StageVerdict = StageVerdict.Continue,
}

// Initializes a new PipelineState in the Continue state.
inline fn begin_pipeline() -> PipelineState {
    return PipelineState { verdict: StageVerdict.Continue };
}

// Returns true when the pipeline has not short-circuited, retried, redirected, or aborted.
inline fn can_continue(p: const PipelineState&) -> bool {
    return match p.verdict {
        Continue => true,
        _ => false,
    };
}

// Advances the pipeline state with `next` if the pipeline was previously in `Continue`.
// Returns true if the pipeline remains in `Continue` after this step.
inline fn step(p: PipelineState&, next: StageVerdict) -> bool {
    match p.verdict {
        Continue => {
            p.verdict = next;
        },
        _ => {},
    };
    return can_continue(p);
}

// Fixed compile-time generic hook phases passed to Server <UserStage>.on_server_stage callbacks.
enum ServerHookPhase {
    // Before route matching on an incoming request.
    PreRoute,
    // After ingress authentication stages have succeeded, before body/route dispatch.
    PostAuth,
    // During WebSocket upgrade authentication in server/server_h1_internal.goose.
    WsUpgradeAuth,
    // When processing an incremental request body chunk.
    BodyChunk,
    // Dispatching a matched route handler.
    RouteHandler,
    // Resuming an async/suspended handler from the reactor.
    ResumeHandler,
    // After handler execution, before serializing the response onto the wire.
    PreSerialize,
    // Error-handling phase invoked when building an error response (status >= 400).
    OnError,
    // Cleanup/observability hook invoked in `complete_pipeline_egress_and_hooks`, before the
    // response is serialized and sent on the wire.
    AfterResponse,
}

// Fixed compile-time generic hook phases passed to Client invoke_stage_hook callbacks.
enum ClientHookPhase {
    // Before entering the per-hop wire retry/redirect loop.
    PreFlight,
    // Immediately before transmitting each outbound wire hop (after built-in pre-hop stages).
    PreWireHop,
    // After receiving a wire hop response, before subsequent hops or return.
    PostWireHop,
}

// Default zero-cost no-op user stage when no custom <UserStage> is provided.
struct NoOpStage {}

// Compile-time zero-allocation stage combinator chaining two independent `<First, Next>` user stages.
// Allows composing an unlimited number of modular stage structs (`chain_stages(s1, chain_stages(s2, s3))`)
// without heap allocation, virtual dispatch, or numeric slot limits.
struct StageChain<First, Next> {
    first: First,
    next:  Next,
}

// Combines two user stage structs into a single `StageChain<First, Next>` pipeline hook.
inline fn chain_stages<First, Next>(first: First, next: Next) -> StageChain<First, Next> {
    return StageChain<First, Next> {
        first: first,
        next:  next,
    };
}

// ---- Built-In Stage Slot Identifiers (0..47) and Bitmasks -------------------

// Server Ingress Stage Slot IDs (0..13) and Bitmasks
const STAGE_ID_SRV_IN_SLOWLORIS:         u8 = 0;
const STAGE_ID_SRV_IN_EXPECT_100:        u8 = 1;
const STAGE_ID_SRV_IN_EDGE_FILTER:       u8 = 2;
const STAGE_ID_SRV_IN_RATELIMIT_IP:      u8 = 3;
const STAGE_ID_SRV_IN_ROUTE_MATCH:       u8 = 4;
const STAGE_ID_SRV_IN_RATELIMIT_ROUTE:   u8 = 5;
const STAGE_ID_SRV_IN_CORS:              u8 = 6;
const STAGE_ID_SRV_IN_CSRF:              u8 = 7;
const STAGE_ID_SRV_IN_AUTH_COOKIE:       u8 = 8;
const STAGE_ID_SRV_IN_AUTH_JWT:          u8 = 9;
const STAGE_ID_SRV_IN_CACHE_LOOKUP:      u8 = 10;
const STAGE_ID_SRV_IN_DECOMPRESS:        u8 = 11;
const STAGE_ID_SRV_IN_CONTENT_DIGEST:    u8 = 12;
const STAGE_ID_SRV_IN_RATELIMIT_SUBJECT: u8 = 13;

const STAGE_SRV_IN_SLOWLORIS:         u64 = (1 as u64) << 0;
const STAGE_SRV_IN_EXPECT_100:        u64 = (1 as u64) << 1;
const STAGE_SRV_IN_EDGE_FILTER:       u64 = (1 as u64) << 2;
const STAGE_SRV_IN_RATELIMIT_IP:      u64 = (1 as u64) << 3;
const STAGE_SRV_IN_ROUTE_MATCH:       u64 = (1 as u64) << 4;
const STAGE_SRV_IN_RATELIMIT_ROUTE:   u64 = (1 as u64) << 5;
const STAGE_SRV_IN_CORS:              u64 = (1 as u64) << 6;
const STAGE_SRV_IN_CSRF:              u64 = (1 as u64) << 7;
const STAGE_SRV_IN_AUTH_COOKIE:       u64 = (1 as u64) << 8;
const STAGE_SRV_IN_AUTH_JWT:          u64 = (1 as u64) << 9;
const STAGE_SRV_IN_CACHE_LOOKUP:      u64 = (1 as u64) << 10;
const STAGE_SRV_IN_DECOMPRESS:        u64 = (1 as u64) << 11;
const STAGE_SRV_IN_CONTENT_DIGEST:    u64 = (1 as u64) << 12;
const STAGE_SRV_IN_RATELIMIT_SUBJECT: u64 = (1 as u64) << 13;

const STAGE_SRV_IN_DEFAULT_MASK: u64 =
    STAGE_SRV_IN_SLOWLORIS |
    STAGE_SRV_IN_EXPECT_100 |
    STAGE_SRV_IN_EDGE_FILTER |
    STAGE_SRV_IN_RATELIMIT_IP |
    STAGE_SRV_IN_ROUTE_MATCH |
    STAGE_SRV_IN_CORS |
    STAGE_SRV_IN_CSRF |
    STAGE_SRV_IN_AUTH_COOKIE;

// Server Egress Stage Slot IDs (0..8) and Bitmasks
const STAGE_ID_SRV_OUT_ETAG:             u8 = 0;
const STAGE_ID_SRV_OUT_COMPRESS_GZIP:    u8 = 1;
const STAGE_ID_SRV_OUT_COMPRESS_BR:      u8 = 2;
const STAGE_ID_SRV_OUT_COMPRESS_ZSTD:    u8 = 3;
const STAGE_ID_SRV_OUT_CACHE_STORE:      u8 = 4;
const STAGE_ID_SRV_OUT_SECURITY_HEADERS: u8 = 5;
const STAGE_ID_SRV_OUT_ALT_SVC:          u8 = 6;
const STAGE_ID_SRV_OUT_METRICS:          u8 = 7;
const STAGE_ID_SRV_OUT_ACCESS_LOG:       u8 = 8;

const STAGE_SRV_OUT_ETAG:             u64 = (1 as u64) << 0;
const STAGE_SRV_OUT_COMPRESS_GZIP:    u64 = (1 as u64) << 1;
const STAGE_SRV_OUT_COMPRESS_BR:      u64 = (1 as u64) << 2;
const STAGE_SRV_OUT_COMPRESS_ZSTD:    u64 = (1 as u64) << 3;
const STAGE_SRV_OUT_CACHE_STORE:      u64 = (1 as u64) << 4;
const STAGE_SRV_OUT_SECURITY_HEADERS: u64 = (1 as u64) << 5;
const STAGE_SRV_OUT_ALT_SVC:          u64 = (1 as u64) << 6;
const STAGE_SRV_OUT_METRICS:          u64 = (1 as u64) << 7;
const STAGE_SRV_OUT_ACCESS_LOG:       u64 = (1 as u64) << 8;

const STAGE_SRV_OUT_DEFAULT_MASK: u64 =
    STAGE_SRV_OUT_SECURITY_HEADERS |
    STAGE_SRV_OUT_METRICS;

// Client Ingress (Pre-Hop) Stage Slot IDs (0..5) and Bitmasks
const STAGE_ID_CLI_IN_URL_HSTS:         u8 = 0;
const STAGE_ID_CLI_IN_SSRF_GUARD:       u8 = 1;
const STAGE_ID_CLI_IN_CACHE_LOOKUP:     u8 = 2;
const STAGE_ID_CLI_IN_COOKIE_LOAD:      u8 = 3;
const STAGE_ID_CLI_IN_DICT_NEGOTIATE:   u8 = 4;
const STAGE_ID_CLI_IN_INTERCEPTOR_AUTH: u8 = 5;

const STAGE_CLI_IN_URL_HSTS:         u64 = (1 as u64) << 0;
const STAGE_CLI_IN_SSRF_GUARD:       u64 = (1 as u64) << 1;
const STAGE_CLI_IN_CACHE_LOOKUP:     u64 = (1 as u64) << 2;
const STAGE_CLI_IN_COOKIE_LOAD:      u64 = (1 as u64) << 3;
const STAGE_CLI_IN_DICT_NEGOTIATE:   u64 = (1 as u64) << 4;
const STAGE_CLI_IN_INTERCEPTOR_AUTH: u64 = (1 as u64) << 5;

const STAGE_CLI_IN_DEFAULT_MASK: u64 =
    STAGE_CLI_IN_URL_HSTS |
    STAGE_CLI_IN_SSRF_GUARD |
    STAGE_CLI_IN_CACHE_LOOKUP |
    STAGE_CLI_IN_COOKIE_LOAD |
    STAGE_CLI_IN_DICT_NEGOTIATE |
    STAGE_CLI_IN_INTERCEPTOR_AUTH;

// Client Egress (Post-Hop) Stage Slot IDs (0..5) and Bitmasks
const STAGE_ID_CLI_OUT_COOKIE_STORE:   u8 = 0;
const STAGE_ID_CLI_OUT_ALT_SVC:        u8 = 1;
const STAGE_ID_CLI_OUT_DECOMPRESS:     u8 = 2;
const STAGE_ID_CLI_OUT_CACHE_STORE:    u8 = 3;
const STAGE_ID_CLI_OUT_AUTH_CHALLENGE: u8 = 4;
const STAGE_ID_CLI_OUT_REDIRECT:       u8 = 5;

const STAGE_CLI_OUT_COOKIE_STORE:   u64 = (1 as u64) << 0;
const STAGE_CLI_OUT_ALT_SVC:        u64 = (1 as u64) << 1;
const STAGE_CLI_OUT_DECOMPRESS:     u64 = (1 as u64) << 2;
const STAGE_CLI_OUT_CACHE_STORE:    u64 = (1 as u64) << 3;
const STAGE_CLI_OUT_AUTH_CHALLENGE: u64 = (1 as u64) << 4;
const STAGE_CLI_OUT_REDIRECT:       u64 = (1 as u64) << 5;

const STAGE_CLI_OUT_DEFAULT_MASK: u64 =
    STAGE_CLI_OUT_COOKIE_STORE |
    STAGE_CLI_OUT_ALT_SVC |
    STAGE_CLI_OUT_DECOMPRESS |
    STAGE_CLI_OUT_CACHE_STORE |
    STAGE_CLI_OUT_AUTH_CHALLENGE |
    STAGE_CLI_OUT_REDIRECT;

// Programmable User Stage Slot IDs (16..19) and Bitmasks
const STAGE_ID_USER_0: u8 = 16;
const STAGE_ID_USER_1: u8 = 17;
const STAGE_ID_USER_2: u8 = 18;
const STAGE_ID_USER_3: u8 = 19;

const STAGE_USER_0: u64 = (1 as u64) << 16;
const STAGE_USER_1: u64 = (1 as u64) << 17;
const STAGE_USER_2: u64 = (1 as u64) << 18;
const STAGE_USER_3: u64 = (1 as u64) << 19;

inline fn is_user_stage_slot(stage_id: u8) -> bool {
    return stage_id >= STAGE_ID_USER_0 && stage_id <= STAGE_ID_USER_3;
}

inline fn is_valid_stage_id(stage_id: u8) -> bool {
    return stage_id < 64;
}

// Descriptor slot binding associating a pipeline stage ID with a parameter slot (0..3).
struct StageBinding {
    stage_id:   u8 = 0,
    param_slot: u8 = 0,
}

// Declarative L7 stage pipeline state and programmable stage conveyor.
struct WirePipeline {
    role:             PipelineRole       = PipelineRole.Client,
    ingress_stages:   u8[..64]           = [],
    egress_stages:    u8[..64]           = [],
    custom_bindings:  StageBinding[..64] = [],
    ingress_mask:     u64                = STAGE_CLI_IN_DEFAULT_MASK,
    egress_mask:      u64                = STAGE_CLI_OUT_DEFAULT_MASK,
    has_custom_order: bool               = false,
    is_valid:         bool               = true,
}

const MAX_PIPELINE_STAGES: i64 = 64;
const VALID_STAGE_MASK:    u64 = 0xFFFFFFFFFFFFFFFF;

const DEFAULT_CLI_IN_STAGES: const u8[6] = [
    STAGE_ID_CLI_IN_URL_HSTS,
    STAGE_ID_CLI_IN_SSRF_GUARD,
    STAGE_ID_CLI_IN_CACHE_LOOKUP,
    STAGE_ID_CLI_IN_COOKIE_LOAD,
    STAGE_ID_CLI_IN_DICT_NEGOTIATE,
    STAGE_ID_CLI_IN_INTERCEPTOR_AUTH,
];

// Defense(dict-stage-order): Runs STAGE_ID_CLI_OUT_DECOMPRESS before STAGE_ID_CLI_OUT_ALT_SVC so
// Use-As-Dictionary updates cannot overwrite the active dictionary before decompression (RFC 9842
// Section 2.1).
const DEFAULT_CLI_OUT_STAGES: const u8[6] = [
    STAGE_ID_CLI_OUT_DECOMPRESS,
    STAGE_ID_CLI_OUT_ALT_SVC,
    STAGE_ID_CLI_OUT_AUTH_CHALLENGE,
    STAGE_ID_CLI_OUT_COOKIE_STORE,
    STAGE_ID_CLI_OUT_CACHE_STORE,
    STAGE_ID_CLI_OUT_REDIRECT,
];

const DEFAULT_SRV_IN_STAGES: const u8[12] = [
    STAGE_ID_SRV_IN_SLOWLORIS,
    STAGE_ID_SRV_IN_EXPECT_100,
    STAGE_ID_SRV_IN_EDGE_FILTER,
    STAGE_ID_SRV_IN_RATELIMIT_IP,
    STAGE_ID_SRV_IN_ROUTE_MATCH,
    STAGE_ID_SRV_IN_RATELIMIT_ROUTE,
    STAGE_ID_SRV_IN_CORS,
    STAGE_ID_SRV_IN_CSRF,
    STAGE_ID_SRV_IN_AUTH_COOKIE,
    STAGE_ID_SRV_IN_AUTH_JWT,
    STAGE_ID_SRV_IN_CACHE_LOOKUP,
    STAGE_ID_SRV_IN_DECOMPRESS,
];

const DEFAULT_SRV_OUT_STAGES: const u8[9] = [
    STAGE_ID_SRV_OUT_ETAG,
    STAGE_ID_SRV_OUT_COMPRESS_GZIP,
    STAGE_ID_SRV_OUT_COMPRESS_BR,
    STAGE_ID_SRV_OUT_COMPRESS_ZSTD,
    STAGE_ID_SRV_OUT_CACHE_STORE,
    STAGE_ID_SRV_OUT_SECURITY_HEADERS,
    STAGE_ID_SRV_OUT_ALT_SVC,
    STAGE_ID_SRV_OUT_METRICS,
    STAGE_ID_SRV_OUT_ACCESS_LOG,
];

// Appends a stage slot ID to `pipe.ingress_stages` and enables its corresponding bit in `pipe.ingress_mask`.
// Invariant(pipeline-stage-dedup): Skips try_push when stage_id is already present; removing
// appends duplicate stage entries and exhausts the 64-slot array.
fn add_ingress_stage(pipe: WirePipeline&, stage_id: u8) -> bool {
    guard pipe.is_valid && is_valid_stage_id(stage_id) else { return false; }
    if !pipe.ingress_stages[..].contains_byte(stage_id) {
        guard pipe.ingress_stages.try_push(stage_id) else { return false; }
    }
    pipe.ingress_mask = pipe.ingress_mask | goose_core::shl_sat_u64(1, stage_id);
    return true;
}

// Appends a stage slot ID to `pipe.egress_stages` and enables its corresponding bit in `pipe.egress_mask`.
// Invariant(pipeline-stage-dedup): Skips try_push when stage_id is already present; removing
// appends duplicate stage entries and exhausts the 64-slot array.
fn add_egress_stage(pipe: WirePipeline&, stage_id: u8) -> bool {
    guard pipe.is_valid && is_valid_stage_id(stage_id) else { return false; }
    if !pipe.egress_stages[..].contains_byte(stage_id) {
        guard pipe.egress_stages.try_push(stage_id) else { return false; }
    }
    pipe.egress_mask = pipe.egress_mask | goose_core::shl_sat_u64(1, stage_id);
    return true;
}

// Appends a parameterized stage binding to `pipe.custom_bindings` and enables `pipe.has_custom_order`.
fn add_stage_binding(pipe: WirePipeline&, stage_id: u8, param_slot: u8 = 0) -> bool {
    guard pipe.is_valid && is_valid_stage_id(stage_id) && param_slot < 4 else { return false; }
    guard pipe.custom_bindings.try_push(StageBinding {
        stage_id:   stage_id,
        param_slot: param_slot,
    }) else {
        return false;
    }
    pipe.has_custom_order = true;
    pipe.ingress_mask = pipe.ingress_mask | goose_core::shl_sat_u64(1, stage_id);
    return true;
}

// Clears custom stage bindings and restores bitmask-driven stage ordering.
fn clear_stage_bindings(pipe: WirePipeline&) {
    guard pipe.is_valid else { return; }
    pipe.custom_bindings.clear();
    pipe.has_custom_order = false;
}

// Transactionally replaces `pipe.custom_bindings` and `pipe.ingress_mask` for runtime xDS / control-plane updates.
fn replace_ingress_bindings(pipe: WirePipeline&, bindings: const StageBinding[:]) -> bool {
    guard pipe.is_valid && bindings.len <= MAX_PIPELINE_STAGES else { return false; }
    let saved_bindings = pipe.custom_bindings;
    let saved_mask = pipe.ingress_mask;
    let saved_custom = pipe.has_custom_order;
    var committed = false;
    defer if !committed {
        pipe.custom_bindings = saved_bindings;
        pipe.ingress_mask = saved_mask;
        pipe.has_custom_order = saved_custom;
    };
    pipe.custom_bindings.clear();
    var new_mask = 0 as u64;
    for &b in bindings {
        guard is_valid_stage_id(b.stage_id) && b.param_slot < 4 else { return false; }
        guard pipe.custom_bindings.try_push(b) else { return false; }
        new_mask = new_mask | goose_core::shl_sat_u64(1, b.stage_id);
    }
    pipe.ingress_mask = new_mask;
    pipe.has_custom_order = bindings.len > 0;
    committed = true;
    return true;
}

inline fn is_ingress_stage_enabled(pipe: const WirePipeline&, stage_id: u8) -> bool {
    guard pipe.is_valid && is_valid_stage_id(stage_id) else { return false; }
    return (pipe.ingress_mask & goose_core::shl_sat_u64(1, stage_id)) != 0;
}

inline fn is_egress_stage_enabled(pipe: const WirePipeline&, stage_id: u8) -> bool {
    guard pipe.is_valid && is_valid_stage_id(stage_id) else { return false; }
    return (pipe.egress_mask & goose_core::shl_sat_u64(1, stage_id)) != 0;
}

// Enables ingress stage bitmask bits directly using a STAGE_* u64 mask (unlike the u8 overload,
// which shifts 1 << stage_id for a STAGE_ID_* slot in 0..63).
inline fn enable_ingress_stage(pipe: WirePipeline&, mask_bit: u64) {
    guard pipe.is_valid else { return; }
    pipe.ingress_mask = pipe.ingress_mask | (mask_bit & VALID_STAGE_MASK);
}

// Enables a single ingress stage slot (0..63) using a STAGE_ID_* u8 index (unlike the u64 mask overload).
inline fn enable_ingress_stage(pipe: WirePipeline&, stage_id: u8) {
    guard pipe.is_valid && is_valid_stage_id(stage_id) else { return; }
    pipe.ingress_mask = pipe.ingress_mask | goose_core::shl_sat_u64(1, stage_id);
}

// Disables ingress stage bitmask bits directly using a STAGE_* u64 mask (not a 0..63 slot ID).
inline fn disable_ingress_stage(pipe: WirePipeline&, mask_bit: u64) {
    guard pipe.is_valid else { return; }
    pipe.ingress_mask = pipe.ingress_mask & (~mask_bit);
}

// Disables a single ingress stage slot (0..63) using a STAGE_ID_* u8 index (not a u64 mask).
inline fn disable_ingress_stage(pipe: WirePipeline&, stage_id: u8) {
    guard pipe.is_valid && is_valid_stage_id(stage_id) else { return; }
    pipe.ingress_mask = pipe.ingress_mask & (~goose_core::shl_sat_u64(1, stage_id));
}

// Enables egress stage bitmask bits directly using a STAGE_* u64 mask (not a 0..63 slot ID).
inline fn enable_egress_stage(pipe: WirePipeline&, mask_bit: u64) {
    guard pipe.is_valid else { return; }
    pipe.egress_mask = pipe.egress_mask | (mask_bit & VALID_STAGE_MASK);
}

// Enables a single egress stage slot (0..63) using a STAGE_ID_* u8 index (not a u64 mask).
inline fn enable_egress_stage(pipe: WirePipeline&, stage_id: u8) {
    guard pipe.is_valid && is_valid_stage_id(stage_id) else { return; }
    pipe.egress_mask = pipe.egress_mask | goose_core::shl_sat_u64(1, stage_id);
}

// Disables egress stage bitmask bits directly using a STAGE_* u64 mask (not a 0..63 slot ID).
inline fn disable_egress_stage(pipe: WirePipeline&, mask_bit: u64) {
    guard pipe.is_valid else { return; }
    pipe.egress_mask = pipe.egress_mask & (~mask_bit);
}

// Disables a single egress stage slot (0..63) using a STAGE_ID_* u8 index (not a u64 mask).
inline fn disable_egress_stage(pipe: WirePipeline&, stage_id: u8) {
    guard pipe.is_valid && is_valid_stage_id(stage_id) else { return; }
    pipe.egress_mask = pipe.egress_mask & (~goose_core::shl_sat_u64(1, stage_id));
}

// Constructs the default Client `WirePipeline` with standard pre-hop and post-hop stages.
fn default_client_pipeline() -> WirePipeline {
    var p = WirePipeline {
        role:         PipelineRole.Client,
        ingress_mask: STAGE_CLI_IN_DEFAULT_MASK,
        egress_mask:  STAGE_CLI_OUT_DEFAULT_MASK,
        is_valid:     true,
        ..
    };
    let _ = p.ingress_stages.try_set(DEFAULT_CLI_IN_STAGES[..]);
    let _ = p.egress_stages.try_set(DEFAULT_CLI_OUT_STAGES[..]);
    return p;
}

// Constructs the default Server `WirePipeline` with standard ingress and egress stages.
fn default_server_pipeline() -> WirePipeline {
    var p = WirePipeline {
        role:         PipelineRole.Server,
        ingress_mask: STAGE_SRV_IN_DEFAULT_MASK,
        egress_mask:  STAGE_SRV_OUT_DEFAULT_MASK,
        is_valid:     true,
        ..
    };
    let _ = p.ingress_stages.try_set(DEFAULT_SRV_IN_STAGES[..]);
    let _ = p.egress_stages.try_set(DEFAULT_SRV_OUT_STAGES[..]);
    return p;
}
