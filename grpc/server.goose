// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// gRPC server dispatcher.
// Implements RFC gRPC over HTTP/2, RFC 7540/9113 framing, and RFC gRPC-Web (binary and text).
namespace wing_grpc;

import std;
import core;
import rfc.http;
import rfc.h2;
import rfc.grpc;
import wire.types;
import wire.h2;
import http2.hpack;
import http.headers;
import http.request;
import http.response;
import net.tcp;
import net.transport;
import tls.types;
import server.server;
import .constants;
import .framing;
import .status;
import .connect;
import .health;
import .internal;
import .connect_internal;
import .server_internal;
import .server_dispatch_internal;

namespace core = wing_core;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace tls = wing_tls;
namespace wire = wing_wire;

// Parses standard gRPC URI path: `/{service}/{method}` or `/{package}.{service}/{method}`.
// Leaves `out_service` and `out_method` untouched when returning false.
//
// Example:
//   path = "/helloworld.Greeter/SayHello"
//   returns: ok = true, out_service = "helloworld.Greeter", out_method = "SayHello"
fn parse_path<S, M>(
    path:        const u8[:],
    out_service: S&,
    out_method:  M&,
) -> bool {
    guard path.len >= 3 && path[0] == '/' else { return false; }
    let service_part, method_part, ok_split = path[1..].split_once_byte('/');
    guard ok_split
        && grpc_internal::is_valid_path_segment(service_part)
        && grpc_internal::is_valid_path_segment(method_part) else {
        return false;
    }
    guard service_part.len <= out_service.cap && method_part.len <= out_method.cap else {
        return false;
    }
    let _ = out_service.try_set(service_part);
    let _ = out_method.try_set(method_part);
    return true;
}

// ---- Server Invocation Context ------------------------------------------

struct ServerContext {
    service:           u8[..128]      = [],
    method:            u8[..128]      = [],
    peer_ip:           u8[..48]       = [],
    timeout_ms:        u64            = 0,
    deadline_mono_ns:  u64            = 0,
    is_web:            bool           = false,
    is_web_text:       bool           = false,
    res_is_web_text:   bool           = false,
    is_connect:        bool           = false,
    is_connect_stream: bool           = false,
    is_connect_json:   bool           = false,
    accept_encoding:   u8[..64]       = [],
    response_encoding: u8[..16]       = [],
    metadata:          Metadata[..16] = [],
    response_metadata: Metadata[..16] = [],
    response_trailers: Metadata[..16] = [],
}

fn get_metadata(ctx: const ServerContext&, key: const u8[:]) -> const u8[:] {
    for &m in ctx.metadata {
        if m.key[..].eq_ascii_fold(key) {
            return m.value[..];
        }
    }
    return "";
}

fn add_response_metadata(ctx: ServerContext&, key: const u8[:], value: const u8[:]) -> bool {
    guard grpc_internal::is_valid_custom_metadata(key, value) else { return false; }
    var item = Metadata { .. };
    guard item.key.try_set(key) && item.value.try_set(value) else { return false; }
    return ctx.response_metadata.try_push(item);
}

fn add_response_trailer(ctx: ServerContext&, key: const u8[:], value: const u8[:]) -> bool {
    guard grpc_internal::is_valid_custom_metadata(key, value) else { return false; }
    var item = Metadata { .. };
    guard item.key.try_set(key) && item.value.try_set(value) else { return false; }
    return ctx.response_trailers.try_push(item);
}

fn is_deadline_exceeded(ctx: const ServerContext&, now_mono_ns: u64) -> bool {
    if ctx.deadline_mono_ns > 0 {
        return now_mono_ns > ctx.deadline_mono_ns;
    }
    return false;
}

// ---- Service & Method Registry ------------------------------------------

enum MethodType {
    Unary,
    ClientStreaming,
    ServerStreaming,
    BidiStreaming,
}

enum Idempotency {
    Default,
    Idempotent,
    NoSideEffects,
}

struct MethodEntry {
    service:     u8[..128]   = [],
    method:      u8[..128]   = [],
    full_path:   u8[..260]   = [],
    method_type: MethodType  = MethodType.Unary,
    idempotency: Idempotency = Idempotency.Default,
    handler_id:  u16         = 0,
}

struct ServerDispatcher {
    methods:           MethodEntry[..64]          = [],
    health_entries:    HealthServiceEntry[..32]   = [],
    descriptors:       ReflectionDescriptor[..16] = [],
    max_message_size:  u32                        = rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE,
    enable_web:        bool                       = true,
    enable_reflection: bool                       = true,
    response_encoding: u8[..16]                   = [],
}

fn new_server_dispatcher(max_msg_size: u32 = rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE) -> ServerDispatcher {
    let eff_max = if max_msg_size > 0 { max_msg_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    return ServerDispatcher {
        methods:           [],
        health_entries:    [],
        descriptors:       [],
        max_message_size:  eff_max,
        enable_web:        true,
        enable_reflection: true,
        response_encoding: [],
    };
}

// Configures default response compression encoding ("identity", "gzip", "deflate", "zstd", or "auto").
fn set_response_compression(d: ServerDispatcher&, encoding: const u8[:]) -> bool {
    let trimmed = encoding.trim_lws();
    guard trimmed.len == 0
        || grpc_internal::is_supported_encoding(trimmed)
        || trimmed.eq_ascii_fold("auto") else {
        return false;
    }
    return d.response_encoding.try_set(trimmed);
}

// Registers a serialized FileDescriptorProto for gRPC Server Reflection queries.
fn register_reflection_descriptor(
    d:            ServerDispatcher&,
    filename:     const u8[:],
    raw_fd_proto: const u8[:],
) -> bool {
    guard filename.len > 0 && filename.len <= 128 && raw_fd_proto.len <= 4096 else {
        return false;
    }
    for &entry in d.descriptors {
        if entry.filename[..] == filename {
            return entry.data.try_set(raw_fd_proto);
        }
    }
    var desc = ReflectionDescriptor { .. };
    guard desc.filename.try_set(filename) && desc.data.try_set(raw_fd_proto) else {
        return false;
    }
    return d.descriptors.try_push(desc);
}

// Registers or updates the serving status of a service for `/grpc.health.v1.Health/Check` (gRFC A66).
fn set_service_health(
    d:       ServerDispatcher&,
    service: const u8[:],
    status:  ServingStatus,
) -> bool {
    guard service.len <= 128 else { return false; }
    for &entry in d.health_entries {
        if entry.service[..] == service {
            entry.status = status;
            return true;
        }
    }
    var entry = HealthServiceEntry { status: status, .. };
    guard entry.service.try_set(service) else { return false; }
    return d.health_entries.try_push(entry);
}

// Looks up the serving status for a service in `d.health_entries` (gRFC A66).
fn lookup_service_health(
    d:       const ServerDispatcher&,
    service: const u8[:],
) -> ServingStatus, bool {
    for &entry in d.health_entries {
        if entry.service[..] == service {
            return entry.status, true;
        }
    }
    if service.len == 0 && d.health_entries.len == 0 {
        return ServingStatus.Serving, true;
    }
    return ServingStatus.ServiceUnknown, false;
}

fn register_unary(
    d:           ServerDispatcher&,
    service:     const u8[:],
    method:      const u8[:],
    handler_id:  u16,
    idempotency: Idempotency = Idempotency.Default,
) -> bool {
    return grpc_internal::register_method(d, service, method, MethodType.Unary, handler_id, idempotency);
}

fn register_server_streaming(
    d:          ServerDispatcher&,
    service:    const u8[:],
    method:     const u8[:],
    handler_id: u16,
) -> bool {
    return grpc_internal::register_method(d, service, method, MethodType.ServerStreaming, handler_id);
}

fn register_client_streaming(
    d:          ServerDispatcher&,
    service:    const u8[:],
    method:     const u8[:],
    handler_id: u16,
) -> bool {
    return grpc_internal::register_method(d, service, method, MethodType.ClientStreaming, handler_id);
}

fn register_bidi_streaming(
    d:          ServerDispatcher&,
    service:    const u8[:],
    method:     const u8[:],
    handler_id: u16,
) -> bool {
    return grpc_internal::register_method(d, service, method, MethodType.BidiStreaming, handler_id);
}

fn find_method(d: const ServerDispatcher&, full_path: const u8[:]) -> i64, bool {
    for &entry, i in d.methods {
        if entry.full_path[..] == full_path {
            return i, true;
        }
    }
    return 0, false;
}

fn find_method_by_name(
    d:       const ServerDispatcher&,
    service: const u8[:],
    method:  const u8[:],
) -> i64, bool {
    for &entry, i in d.methods {
        if entry.service[..] == service && entry.method[..] == method {
            return i, true;
        }
    }
    return 0, false;
}

// ---- Streaming Primitives -----------------------------------------------

struct MessageSpan {
    offset:     u32  = 0,
    len:        u32  = 0,
    compressed: bool = false,
}

struct ClientStreamReader {
    spans: MessageSpan[..32] = [],
    wire:  u8[>..]           = [],
}

// Parses sequential client stream LPM frames into message spans.
//
// Example:
//   raw_body = "\x00\x00\x00\x00\x04ping\x00\x00\x00\x00\x04pong", is_web_text = false
//   returns: ok = true, out_reader.spans.len = 2
fn parse_client_stream(
    raw_body:    const u8[:],
    is_web_text: bool,
    out_reader:  ClientStreamReader&,
) -> bool {
    out_reader.wire.clear();
    out_reader.spans.clear();
    var committed = false;
    defer if !committed {
        out_reader.wire.clear();
        out_reader.spans.clear();
    };

    if is_web_text {
        guard decode_web_text(raw_body, out_reader.wire) else { return false; }
    } else {
        out_reader.wire.append(raw_body);
    }

    var idx: i64 = 0;
    let wire_slice = out_reader.wire[..];
    let total_len = wire_slice.len;
    let hdr_len = rfc::GRPC_LPM_HEADER_LEN as i64;
    guard total_len <= 0xFFFFFFFF else { return false; }
    while idx <= total_len - hdr_len {
        guard idx >= 0 && idx < wire_slice.len else { return false; }
        let flag = wire_slice[idx];
        guard (flag & ~rfc::GRPC_FLAG_COMPRESSED) == 0 else { return false; }
        let is_comp = (flag & rfc::GRPC_FLAG_COMPRESSED) != 0;

        let len_val = core::read_be_u32(wire_slice, idx + 1);
        idx += hdr_len;

        let len_i64 = len_val as i64;
        guard len_i64 <= total_len - idx else { return false; }
        let payload_offset = idx as u32;
        idx += len_i64;

        let span = MessageSpan {
            offset:     payload_offset,
            len:        len_val,
            compressed: is_comp,
        };
        guard out_reader.spans.try_push(span) else { return false; }
    }

    guard idx == total_len else { return false; }
    committed = true;
    return true;
}

fn get_client_stream_message(reader: const ClientStreamReader&, idx: i64) -> const u8[:] {
    guard idx >= 0 && idx < reader.spans.len else { return ""; }
    let span = reader.spans[idx];
    let start = span.offset as i64;
    let end = core::add_sat_u64(span.offset, span.len) as i64;
    guard start >= 0 && end >= start && end <= reader.wire.len else { return ""; }
    return reader.wire[start..end];
}

struct ServerStreamWriter {
    message_count:   u32      = 0,
    encoding:        u8[..16] = [],
    is_connect:      bool     = false,
    is_connect_json: bool     = false,
    body:            u8[>..]  = [],
}

inline fn encode_stream_writer_frame(writer: ServerStreamWriter&, payload: const u8[:], compressed: bool) {
    var enc_local: u8[..16] = [];
    let _ = enc_local.try_set(writer.encoding[..].trim_lws());
    let use_enc_comp = enc_local.len > 0 && !enc_local[..].eq_ascii_fold("identity");
    let eff_comp = compressed || use_enc_comp;
    let eff_enc: const u8[:] = if use_enc_comp { enc_local[..] } else { "gzip" };
    if writer.is_connect {
        let _ = encode_connect_stream_frame(payload, writer.body, eff_comp, eff_enc);
    } else {
        let _ = try_encode_lpm(payload, writer.body, eff_comp, eff_enc);
    }
}

fn write_stream_message(
    writer:     ServerStreamWriter&,
    payload:    const u8[:],
    compressed: bool = false,
) {
    encode_stream_writer_frame(writer, payload, compressed);
    writer.message_count = core::add_sat_u64(writer.message_count, 1) as u32;
}

// ---- Core Dispatch Execution --------------------------------------------

// Validates received message compression flag (`0x01`) against the `grpc-encoding` header.
// Per gRPC compression spec (`grpc-go` `checkRecvPayload` / `tonic` `decode_chunk`),
// setting `Compressed-Flag = 1` when `grpc-encoding` is empty or `"identity"` is an `Internal` error.
fn validate_recv_compression(is_compressed: bool, enc: const u8[:], is_server: bool) -> StatusCode {
    let trimmed = enc.trim_lws();
    if !is_compressed {
        if grpc_internal::is_supported_encoding(trimmed) {
            return StatusCode.Ok;
        }
        return if is_server { StatusCode.Unimplemented } else { StatusCode.Internal };
    }
    if trimmed.len == 0 || trimmed.eq_ascii_fold("identity") {
        return StatusCode.Internal;
    }
    if grpc_internal::is_compressed_grpc_encoding(trimmed) {
        return StatusCode.Ok;
    }
    return if is_server { StatusCode.Unimplemented } else { StatusCode.Internal };
}

// Built-in handler for `/grpc.health.v1.Health/Check` (gRFC A66).
fn handle_builtin_health_check(
    d:   const ServerDispatcher&,
    req: const http::Request&,
    ctx: const ServerContext&,
    res: http::Response&,
) -> bool {
    var req_payload: u8[>..] = [];
    guard grpc_internal::decode_and_validate_single_lpm(d, req, ctx, res, req_payload) else {
        return true;
    }
    let target_svc, ok_pb = grpc_internal::try_decode_health_check_request(req_payload[..]);
    if !ok_pb {
        grpc_internal::build_trailers_only_response(
            StatusCode.InvalidArgument, "Malformed HealthCheckRequest protobuf", ctx, res,
        );
        return true;
    }
    let serving_st, found = d.lookup_service_health(target_svc);
    if !found {
        grpc_internal::build_trailers_only_response(StatusCode.NotFound, "unknown service", ctx, res);
        return true;
    }
    var res_pb: u8[..16] = [];
    let _ = encode_health_check_payload(serving_st, res_pb);
    let st_ok = ok();
    grpc_internal::finalize_unary_response_status(d, st_ok, res_pb[..], ctx, res);
    return true;
}

// Built-in handler for `/grpc.health.v1.Health/List` (gRFC A66).
fn handle_builtin_health_list(
    d:   const ServerDispatcher&,
    req: const http::Request&,
    ctx: const ServerContext&,
    res: http::Response&,
) -> bool {
    var req_payload: u8[>..] = [];
    guard grpc_internal::decode_and_validate_single_lpm(d, req, ctx, res, req_payload) else {
        return true;
    }
    guard try_decode_health_list_request(req_payload[..]) else {
        grpc_internal::build_trailers_only_response(
            StatusCode.InvalidArgument, "Malformed HealthListRequest protobuf", ctx, res,
        );
        return true;
    }
    var res_pb: u8[>..] = [];
    guard encode_health_list_payload(d.health_entries[..], res_pb) else {
        grpc_internal::build_trailers_only_response(
            StatusCode.ResourceExhausted, "Health list exceeds response capacity", ctx, res,
        );
        return true;
    }
    let st_ok = ok();
    grpc_internal::finalize_unary_response_status(d, st_ok, res_pb[..], ctx, res);
    return true;
}

// Built-in handler for `/grpc.health.v1.Health/Watch` (server streaming, gRFC A66).
fn handle_builtin_health_watch(
    d:         const ServerDispatcher&,
    req_bytes: const u8[:],
    writer:    ServerStreamWriter&,
) -> Status {
    let target_svc, ok_pb = grpc_internal::try_decode_health_check_request(req_bytes);
    guard ok_pb else {
        return error(StatusCode.InvalidArgument, "Malformed HealthCheckRequest protobuf");
    }
    let serving_st, found = d.lookup_service_health(target_svc);
    let out_st = if found { serving_st } else { ServingStatus.ServiceUnknown };
    var res_pb: u8[..16] = [];
    let _ = encode_health_check_payload(out_st, res_pb);
    write_stream_message(writer, res_pb[..], false);
    return ok();
}

inline fn append_unique_service_name(
    services: u8[..128][..64]&,
    svc:      const u8[:],
) {
    guard svc.len > 0 && svc.len <= 128 else { return; }
    for &existing in services {
        if existing[..] == svc { return; }
    }
    var item: u8[..128] = [];
    if item.try_set(svc) {
        let _ = services.try_push(item);
    }
}

inline fn find_reflection_descriptor_idx(d: const ServerDispatcher&, target: const u8[:]) -> i64 {
    for &desc, i in d.descriptors {
        if desc.filename[..] == target {
            return i;
        }
        if core::ends_with(desc.filename[..], ".proto") && desc.filename.len >= 6 {
            let stem = desc.filename[..desc.filename.len - 6];
            if stem == target { return i; }
            if target.len > stem.len + 1 && core::starts_with(target, stem) && target[stem.len] == '.' {
                return i;
            }
        }
    }
    return -1;
}

inline fn resolve_reflection_service_match(
    d:       const ServerDispatcher&,
    target:  const u8[:],
    out_svc: u8[..128]&,
) -> bool {
    out_svc.clear();
    if target == "grpc.health.v1.Health" || core::starts_with(target, "grpc.health.v1.Health.")
        || target == "grpc.health.v1.Health.proto" || target == "grpc/health/v1/health.proto" {
        return out_svc.try_set("grpc.health.v1.Health");
    }
    if target == "grpc.reflection.v1.ServerReflection"
        || core::starts_with(target, "grpc.reflection.v1.ServerReflection.")
        || target == "grpc.reflection.v1.ServerReflection.proto" {
        return out_svc.try_set("grpc.reflection.v1.ServerReflection");
    }
    if target == "grpc.reflection.v1alpha.ServerReflection"
        || core::starts_with(target, "grpc.reflection.v1alpha.ServerReflection.")
        || target == "grpc.reflection.v1alpha.ServerReflection.proto" {
        return out_svc.try_set("grpc.reflection.v1alpha.ServerReflection");
    }
    for &entry in d.methods {
        let svc = entry.service[..];
        if svc == target || (target.len > svc.len + 1 && core::starts_with(target, svc) && target[svc.len] == '.') {
            return out_svc.try_set(svc);
        }
        if core::ends_with(target, ".proto") && target.len >= 6 && svc == target[..target.len - 6] {
            return out_svc.try_set(svc);
        }
    }
    return false;
}

inline fn collect_synthetic_service_methods(
    d:           const ServerDispatcher&,
    matched_svc: const u8[:],
    out_methods: u8[..64][..64]&,
    out_cli:     bool[..64]&,
    out_srv:     bool[..64]&,
) {
    for &entry in d.methods {
        guard entry.service[..] == matched_svc else { continue; }
        var mn: u8[..64] = [];
        if mn.try_set(entry.method[..]) {
            let cs = entry.method_type == MethodType.ClientStreaming || entry.method_type == MethodType.BidiStreaming;
            let ss = entry.method_type == MethodType.ServerStreaming || entry.method_type == MethodType.BidiStreaming;
            if out_methods.try_push(mn) {
                let _ = out_cli.try_push(cs);
                let _ = out_srv.try_push(ss);
            }
        }
    }
    if matched_svc == "grpc.health.v1.Health" && out_methods.len == 0 {
        var m1: u8[..64] = [];
        var m2: u8[..64] = [];
        var m3: u8[..64] = [];
        if m1.try_set("Check") && out_methods.try_push(m1) {
            let _ = out_cli.try_push(false);
            let _ = out_srv.try_push(false);
        }
        if m2.try_set("List") && out_methods.try_push(m2) {
            let _ = out_cli.try_push(false);
            let _ = out_srv.try_push(false);
        }
        if m3.try_set("Watch") && out_methods.try_push(m3) {
            let _ = out_cli.try_push(false);
            let _ = out_srv.try_push(true);
        }
    }
}

inline fn handle_reflection_file_descriptor(
    d:         const ServerDispatcher&,
    r_req:     const ReflectionRequest&,
    req_bytes: const u8[:],
    writer:    ServerStreamWriter&,
) -> Status {
    var res_pb: u8[>..] = [];
    let desc_idx = find_reflection_descriptor_idx(d, r_req.target[..]);
    for &desc, i in d.descriptors {
        guard i == desc_idx else { continue; }
        guard encode_reflection_file_descriptor(
            r_req.host[..], req_bytes, desc.data[..], res_pb,
        ) else {
            return error(StatusCode.ResourceExhausted, "Reflection response exceeds capacity");
        }
        write_stream_message(writer, res_pb[..], false);
        return ok();
    }
    var matched_svc: u8[..128] = [];
    if resolve_reflection_service_match(d, r_req.target[..], matched_svc) {
        var synth_fd: u8[..512]      = [];
        var m_names:  u8[..64][..64] = [];
        var m_cli:    bool[..64]     = [];
        var m_srv:    bool[..64]     = [];
        collect_synthetic_service_methods(d, matched_svc[..], m_names, m_cli, m_srv);
        var m_slices: const u8[:][..64] = [];
        for &mn in m_names {
            let _ = m_slices.try_push(mn[..]);
        }
        guard encode_synthetic_service_fd(matched_svc[..], m_slices[..], m_cli[..], m_srv[..], synth_fd)
            && encode_reflection_file_descriptor(r_req.host[..], req_bytes, synth_fd[..], res_pb) else {
            return error(StatusCode.ResourceExhausted, "Reflection response exceeds capacity");
        }
        write_stream_message(writer, res_pb[..], false);
        return ok();
    }
    guard encode_reflection_error(r_req.host[..], req_bytes, 5, "Symbol or file not found", res_pb) else {
        return error(StatusCode.Internal, "Failed to encode reflection error");
    }
    write_stream_message(writer, res_pb[..], false);
    return ok();
}

// Processes a single ServerReflectionRequest message and appends a ServerReflectionResponse to `writer`.
fn handle_builtin_reflection_message(
    d:         const ServerDispatcher&,
    req_bytes: const u8[:],
    writer:    ServerStreamWriter&,
) -> Status {
    guard d.enable_reflection else {
        return error(StatusCode.Unimplemented, "Server reflection disabled");
    }
    var r_req = ReflectionRequest { .. };
    guard decode_reflection_request(req_bytes, r_req) else {
        return error(StatusCode.InvalidArgument, "Malformed ServerReflectionRequest protobuf");
    }
    var res_pb: u8[>..] = [];
    if r_req.kind == ReflectionReqKind.ListServices {
        var names: u8[..128][..64] = [];
        for &m in d.methods {
            append_unique_service_name(names, m.service[..]);
        }
        for &h in d.health_entries {
            append_unique_service_name(names, h.service[..]);
        }
        append_unique_service_name(names, "grpc.health.v1.Health");
        append_unique_service_name(names, "grpc.reflection.v1.ServerReflection");
        append_unique_service_name(names, "grpc.reflection.v1alpha.ServerReflection");
        var svc_slices: const u8[:][..64] = [];
        for &nm in names {
            let _ = svc_slices.try_push(nm[..]);
        }
        guard encode_reflection_list_services(r_req.host[..], req_bytes, svc_slices[..], res_pb) else {
            return error(StatusCode.ResourceExhausted, "Reflection response exceeds capacity");
        }
        write_stream_message(writer, res_pb[..], false);
        return ok();
    }
    if r_req.kind == ReflectionReqKind.FileByFilename || r_req.kind == ReflectionReqKind.FileContainingSymbol {
        return handle_reflection_file_descriptor(d, r_req, req_bytes, writer);
    }
    guard encode_reflection_error(r_req.host[..], req_bytes, 12, "Unsupported reflection request kind", res_pb) else {
        return error(StatusCode.Unimplemented, "Unsupported reflection request kind");
    }
    write_stream_message(writer, res_pb[..], false);
    return ok();
}

inline fn try_dispatch_builtin_health_unary(
    d:           const ServerDispatcher&,
    path:        const u8[:],
    is_conn_get: bool,
    now_mono_ns: u64,
    req:         const http::Request&,
    ctx:         const ServerContext&,
    res:         http::Response&,
) -> bool {
    let is_check = path == "/grpc.health.v1.Health/Check";
    let is_list = path == "/grpc.health.v1.Health/List";
    guard !is_conn_get && (is_check || is_list) else { return false; }
    if ctx.is_deadline_exceeded(now_mono_ns) {
        grpc_internal::build_trailers_only_response(
            StatusCode.DeadlineExceeded, "Deadline exceeded before handler dispatch", ctx, res,
        );
        return true;
    }
    if is_check {
        return handle_builtin_health_check(d, req, ctx, res);
    }
    return handle_builtin_health_list(d, req, ctx, res);
}

// Unary RPC Dispatcher:
// Executes a single Request-Response RPC cycle conforming to RFC gRPC over HTTP/2 and gRPC-Web.
fn dispatch_unary<HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status>(
    d:                 const ServerDispatcher&,
    req:               const http::Request&,
    now_mono_ns:       u64,
    res:               http::Response&,
    req_start_mono_ns: u64 = 0,
) -> bool {
    guard grpc_internal::is_request(req) else { return false; }

    var ctx = ServerContext { .. };
    grpc_internal::init_context_transport(req, ctx);

    let is_conn_get = grpc_internal::is_connect_get_request(req);
    if !req.method[..].eq_ascii_fold("POST") && !is_conn_get {
        grpc_internal::build_trailers_only_response(StatusCode.Internal, "HTTP method must be POST", ctx, res);
        return true;
    }

    let ctx_st = grpc_internal::extract_server_context_status(req, ctx, now_mono_ns, req_start_mono_ns);
    if ctx_st != StatusCode.Ok {
        let ctx_msg = if ctx_st == StatusCode.Unimplemented {
            "Malformed gRPC URI path"
        } else {
            "Malformed gRPC request headers"
        };
        grpc_internal::build_trailers_only_response(ctx_st, ctx_msg, ctx, res);
        return true;
    }

    var path_buf: u8[..260] = [];
    path_buf.push('/');
    path_buf.append(ctx.service[..]);
    path_buf.push('/');
    path_buf.append(ctx.method[..]);

    if try_dispatch_builtin_health_unary(d, path_buf[..], is_conn_get, now_mono_ns, req, ctx, res) {
        return true;
    }

    let method_idx, ok_method = d.find_method(path_buf[..]);
    if !ok_method {
        grpc_internal::reply_method_not_found(path_buf[..], ctx, res);
        return true;
    }

    guard method_idx >= 0 && method_idx < d.methods.len else { return false; }
    let entry .= d.methods[method_idx];
    if ctx.is_web && !d.enable_web {
        grpc_internal::build_trailers_only_response(
            StatusCode.PermissionDenied, "gRPC-Web transport disabled", ctx, res,
        );
        return true;
    }
    if entry.method_type != MethodType.Unary {
        grpc_internal::build_trailers_only_response(StatusCode.Unimplemented, "Method type mismatch", ctx, res);
        return true;
    }

    if is_conn_get {
        return grpc_internal::dispatch_connect_unary_get(d, req, entry, now_mono_ns, ctx, res, HandlerFn);
    }

    if ctx.is_deadline_exceeded(now_mono_ns) {
        grpc_internal::build_trailers_only_response(
            StatusCode.DeadlineExceeded, "Deadline exceeded before handler dispatch", ctx, res,
        );
        return true;
    }

    var req_payload: u8[>..] = [];
    guard grpc_internal::decode_and_validate_single_lpm(d, req, ctx, res, req_payload) else {
        return true;
    }

    var res_payload: u8[>..] = [];
    let st = HandlerFn(entry.handler_id, ctx, req_payload[..], res_payload);
    grpc_internal::finalize_unary_response_status(d, st, res_payload[..], ctx, res);
    return true;
}

// Default UFCS unary gRPC stage hook on wire::NoOpStage.
fn on_unary<B>(
    _stage:      wire::NoOpStage&,
    _handler_id: u16,
    _ctx:        ServerContext&,
    _req_bytes:  const u8[:],
    _res_bytes:  B&,
) -> Status {
    return error(StatusCode.Unimplemented, "Method not implemented");
}

// Default UFCS server-streaming gRPC stage hook on wire::NoOpStage.
fn on_server_stream(
    _stage:      wire::NoOpStage&,
    _handler_id: u16,
    _ctx:        ServerContext&,
    _req_bytes:  const u8[:],
    _writer:     ServerStreamWriter&,
) -> Status {
    return error(StatusCode.Unimplemented, "Method not implemented");
}

// Default UFCS client-streaming gRPC stage hook on wire::NoOpStage.
fn on_client_stream<B>(
    _stage:      wire::NoOpStage&,
    _handler_id: u16,
    _ctx:        ServerContext&,
    _reader:     const ClientStreamReader&,
    _res_bytes:  B&,
) -> Status {
    return error(StatusCode.Unimplemented, "Method not implemented");
}

// Default UFCS bidirectional streaming per-message hook on wire::NoOpStage.
fn on_bidi_message(
    _stage:      wire::NoOpStage&,
    _handler_id: u16,
    _ctx:        ServerContext&,
    _req_msg:    const u8[:],
    _writer:     ServerStreamWriter&,
) -> Status {
    return error(StatusCode.Unimplemented, "Method not implemented");
}

// Default UFCS bidirectional streaming end-of-stream hook on wire::NoOpStage.
fn on_bidi_end(
    _stage:      wire::NoOpStage&,
    _handler_id: u16,
    _ctx:        ServerContext&,
    _writer:     ServerStreamWriter&,
) -> Status {
    return ok();
}

// Stateful UFCS `<Stage>` Unary RPC Dispatcher: invokes `on_unary`.
fn dispatch_unary_stage<Stage>(
    d:                 const ServerDispatcher&,
    stage:             Stage&,
    req:               const http::Request&,
    now_mono_ns:       u64,
    res:               http::Response&,
    req_start_mono_ns: u64 = 0,
) -> bool {
    guard grpc_internal::is_request(req) else { return false; }
    var ctx = ServerContext { .. };
    let method_idx, ok_prep = grpc_internal::prepare_method_dispatch(
        d, req, MethodType.Unary, now_mono_ns, req_start_mono_ns, ctx, res,
    );
    guard ok_prep else { return true; }

    var req_payload: u8[>..] = [];
    guard grpc_internal::decode_and_validate_single_lpm(d, req, ctx, res, req_payload) else {
        return true;
    }

    guard method_idx >= 0 && method_idx < d.methods.len else { return false; }
    let handler_id = d.methods[method_idx].handler_id;
    var res_payload: u8[>..] = [];
    let st = on_unary(stage, handler_id, ctx, req_payload[..], res_payload);
    grpc_internal::finalize_unary_response_status(d, st, res_payload[..], ctx, res);
    return true;
}

inline fn finalize_server_stream_response(
    d:      const ServerDispatcher&,
    st:     const Status&,
    writer: const ServerStreamWriter&,
    ctx:    const ServerContext&,
    res:    http::Response&,
) {
    if st.code != StatusCode.Ok && writer.body.len == 0 {
        grpc_internal::build_trailers_only_response_status(st, ctx, res);
        return;
    }
    grpc_internal::build_wire_response_status(st, writer.body[..], ctx, res, writer.encoding[..]);
}

inline fn init_stream_writer_from_ctx(d: const ServerDispatcher&, ctx: const ServerContext&) -> ServerStreamWriter {
    let enc_name = grpc_internal::resolve_response_encoding(d.response_encoding[..], ctx);
    var writer = ServerStreamWriter {
        is_connect:      ctx.is_connect_stream,
        is_connect_json: ctx.is_connect_json,
        ..
    };
    if enc_name.len > 0 {
        let _ = writer.encoding.try_set(enc_name);
    }
    return writer;
}

inline fn try_dispatch_builtin_health_watch(
    d:                 const ServerDispatcher&,
    req:               const http::Request&,
    now_mono_ns:       u64,
    req_start_mono_ns: u64,
    res:               http::Response&,
) -> bool {
    var ctx = ServerContext { .. };
    grpc_internal::init_context_transport(req, ctx);
    let ctx_st = grpc_internal::extract_server_context_status(req, ctx, now_mono_ns, req_start_mono_ns);
    guard ctx_st == StatusCode.Ok && ctx.service[..] == "grpc.health.v1.Health" && ctx.method[..] == "Watch" else {
        return false;
    }
    if ctx.is_deadline_exceeded(now_mono_ns) {
        grpc_internal::build_trailers_only_response(
            StatusCode.DeadlineExceeded, "Deadline exceeded before handler dispatch", ctx, res,
        );
        return true;
    }
    var req_pb: u8[>..] = [];
    guard grpc_internal::decode_and_validate_single_lpm(d, req, ctx, res, req_pb) else { return true; }
    var w = init_stream_writer_from_ctx(d, ctx);
    let st_hw = handle_builtin_health_watch(d, req_pb[..], w);
    finalize_server_stream_response(d, st_hw, w, ctx, res);
    return true;
}

// Server-Streaming RPC Dispatcher:
// Handler sends 0, 1, or multiple messages through ServerStreamWriter.
fn dispatch_server_streaming<
    HandlerFn: fn(u16, ServerContext&, const u8[:], ServerStreamWriter&) -> Status,
>(
    d:                 const ServerDispatcher&,
    req:               const http::Request&,
    now_mono_ns:       u64,
    res:               http::Response&,
    req_start_mono_ns: u64 = 0,
) -> bool {
    guard grpc_internal::is_request(req) else { return false; }
    if try_dispatch_builtin_health_watch(d, req, now_mono_ns, req_start_mono_ns, res) {
        return true;
    }

    var ctx = ServerContext { .. };
    let method_idx, ok_prep = grpc_internal::prepare_method_dispatch(
        d, req, MethodType.ServerStreaming, now_mono_ns, req_start_mono_ns, ctx, res,
    );
    guard ok_prep else { return true; }

    var req_payload: u8[>..] = [];
    guard grpc_internal::decode_and_validate_single_lpm(d, req, ctx, res, req_payload) else {
        return true;
    }

    guard method_idx >= 0 && method_idx < d.methods.len else { return false; }
    var writer = init_stream_writer_from_ctx(d, ctx);
    let st = HandlerFn(d.methods[method_idx].handler_id, ctx, req_payload[..], writer);
    finalize_server_stream_response(d, st, writer, ctx, res);
    return true;
}

// Stateful UFCS `<Stage>` Server-Streaming RPC Dispatcher: invokes `on_server_stream`.
fn dispatch_server_streaming_stage<Stage>(
    d:                 const ServerDispatcher&,
    stage:             Stage&,
    req:               const http::Request&,
    now_mono_ns:       u64,
    res:               http::Response&,
    req_start_mono_ns: u64 = 0,
) -> bool {
    guard grpc_internal::is_request(req) else { return false; }
    var ctx = ServerContext { .. };
    let method_idx, ok_prep = grpc_internal::prepare_method_dispatch(
        d, req, MethodType.ServerStreaming, now_mono_ns, req_start_mono_ns, ctx, res,
    );
    guard ok_prep else { return true; }

    var req_payload: u8[>..] = [];
    guard grpc_internal::decode_and_validate_single_lpm(d, req, ctx, res, req_payload) else {
        return true;
    }

    guard method_idx >= 0 && method_idx < d.methods.len else { return false; }
    var writer = init_stream_writer_from_ctx(d, ctx);
    let st = on_server_stream(stage, d.methods[method_idx].handler_id, ctx, req_payload[..], writer);
    finalize_server_stream_response(d, st, writer, ctx, res);
    return true;
}

// Client-Streaming RPC Dispatcher:
// Parses all received LPM messages from the request body into ClientStreamReader.
fn dispatch_client_streaming<
    HandlerFn: fn(u16, ServerContext&, const ClientStreamReader&, u8[>..]&) -> Status,
>(
    d:                 const ServerDispatcher&,
    req:               const http::Request&,
    now_mono_ns:       u64,
    res:               http::Response&,
    req_start_mono_ns: u64 = 0,
) -> bool {
    guard grpc_internal::is_request(req) else { return false; }
    var ctx = ServerContext { .. };
    let method_idx, ok_prep = grpc_internal::prepare_method_dispatch(
        d, req, MethodType.ClientStreaming, now_mono_ns, req_start_mono_ns, ctx, res,
    );
    guard ok_prep else { return true; }

    var reader = ClientStreamReader { .. };
    let ok_stream = parse_client_stream(req.body[..], ctx.is_web_text, reader);
    if !ok_stream {
        grpc_internal::build_trailers_only_response(
            StatusCode.InvalidArgument, "Malformed client stream LPM frames", ctx, res,
        );
        return true;
    }

    guard grpc_internal::validate_and_decompress_client_stream(reader, d.max_message_size, ctx, res) else {
        return true;
    }

    guard method_idx >= 0 && method_idx < d.methods.len else { return false; }
    var res_payload: u8[>..] = [];
    let st = HandlerFn(d.methods[method_idx].handler_id, ctx, reader, res_payload);
    grpc_internal::finalize_unary_response_status(d, st, res_payload[..], ctx, res);
    return true;
}

// Stateful UFCS `<Stage>` Client-Streaming RPC Dispatcher: invokes `on_client_stream`.
fn dispatch_client_streaming_stage<Stage>(
    d:                 const ServerDispatcher&,
    stage:             Stage&,
    req:               const http::Request&,
    now_mono_ns:       u64,
    res:               http::Response&,
    req_start_mono_ns: u64 = 0,
) -> bool {
    guard grpc_internal::is_request(req) else { return false; }
    var ctx = ServerContext { .. };
    let method_idx, ok_prep = grpc_internal::prepare_method_dispatch(
        d, req, MethodType.ClientStreaming, now_mono_ns, req_start_mono_ns, ctx, res,
    );
    guard ok_prep else { return true; }

    var reader = ClientStreamReader { .. };
    guard parse_client_stream(req.body[..], ctx.is_web_text, reader) else {
        grpc_internal::build_trailers_only_response(
            StatusCode.InvalidArgument, "Malformed client stream LPM frames", ctx, res,
        );
        return true;
    }
    guard grpc_internal::validate_and_decompress_client_stream(reader, d.max_message_size, ctx, res) else {
        return true;
    }
    guard method_idx >= 0 && method_idx < d.methods.len else { return false; }
    var res_payload: u8[>..] = [];
    let st = on_client_stream(stage, d.methods[method_idx].handler_id, ctx, reader, res_payload);
    grpc_internal::finalize_unary_response_status(d, st, res_payload[..], ctx, res);
    return true;
}

// ---- Bidirectional Streaming LPM Coordinator -----------------------------

enum H2StreamState {
    Idle,
    ReservedLocal,
    ReservedRemote,
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
    Closed,
}

struct H2Stream {
    stream_id:               u32           = 0,
    state:                   H2StreamState = H2StreamState.Open,
    send_window:             i64           = 65535,
    recv_window:             i64           = 65535,
    pending_send_bytes:      u32           = 0,
    declared_content_length: i64           = -1,
    received_data_bytes:     i64           = 0,
    headers_received:        bool          = false,
    trailers_received:       bool          = false,
    status_code:             i32           = 0,
    active:                  bool          = true,
}

// Bounded zero-allocation Length-Prefixed Message (LPM) stream reader (Invariant 10 & 13).
struct LpmReader {
    spans:        MessageSpan[..32] = [],
    wire_buf:     u8[..16384]       = [],
    read_cursor:  i64               = 0,
    max_msg_size: u32               = rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE,
}

// Bounded zero-allocation Length-Prefixed Message (LPM) stream writer (Invariant 13).
struct LpmWriter {
    message_count: u32         = 0,
    wire_buf:      u8[..16384] = [],
}

// Feeds raw wire bytes into `LpmReader` and parses complete 5-byte LPM frames.
// Rejects truncated frames, invalid compression flags, or capacity overflows (Invariant 13).
fn feed_lpm_reader(reader: LpmReader&, raw: const u8[:]) -> bool {
    var committed = false;
    defer if !committed {
        reader.wire_buf.clear();
        reader.spans.clear();
        reader.read_cursor = 0;
    };
    guard reader.wire_buf.try_set(raw) else { return false; }
    reader.spans.clear();
    reader.read_cursor = 0;

    var idx: i64 = 0;
    let wire_slice = reader.wire_buf[..];
    let total_len = wire_slice.len;
    let hdr_len = rfc::GRPC_LPM_HEADER_LEN as i64;
    let limit = if reader.max_msg_size > 0 {
        reader.max_msg_size
    } else {
        rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE
    };

    while idx <= total_len - hdr_len {
        guard idx >= 0 && idx < wire_slice.len else { return false; }
        let flag = wire_slice[idx];
        guard (flag & ~rfc::GRPC_FLAG_COMPRESSED) == 0 else { return false; }
        let is_comp = (flag & rfc::GRPC_FLAG_COMPRESSED) != 0;

        let len_val = core::read_be_u32(wire_slice, idx + 1);
        guard len_val <= limit else { return false; }
        idx += hdr_len;

        let len_i64 = len_val as i64;
        guard len_i64 <= total_len - idx else { return false; }
        let payload_offset = idx as u32;
        idx += len_i64;

        let span = MessageSpan {
            offset:     payload_offset,
            len:        len_val,
            compressed: is_comp,
        };
        guard reader.spans.try_push(span) else { return false; }
    }

    guard idx == total_len else { return false; }
    committed = true;
    return true;
}

// Reads the next zero-copy message slice from `LpmReader` and advances `read_cursor`.
//
// Example:
//   reader has 1 frame "ping" at span 0, reader.read_cursor = 0
//   returns: ("ping", true), reader.read_cursor = 1
fn read_next_lpm(reader: LpmReader&) -> const u8[:], bool {
    let cur = reader.read_cursor;
    guard cur >= 0 && cur < reader.spans.len else {
        return "", false;
    }
    let span = reader.spans[cur];
    let start = span.offset as i64;
    let end = (core::add_sat_u64(span.offset, span.len)) as i64;
    guard start >= 0 && end >= start && end <= reader.wire_buf.len else { return "", false; }
    reader.read_cursor = (core::add_sat_u64(cur as u64, 1)) as i64;
    return reader.wire_buf[start..end], true;
}

// Encodes and appends a single LPM frame into `LpmWriter` with fail-closed bounds checking.
fn write_lpm_frame(
    writer:     LpmWriter&,
    payload:    const u8[:],
    compressed: bool = false,
) -> bool {
    let frame_len = core::add_sat_u64(5, payload.len as u64);
    let total_needed = core::add_sat_u64(writer.wire_buf.len as u64, frame_len);
    guard total_needed <= (writer.wire_buf.cap as u64) else { return false; }

    let flag: u8 = if compressed { rfc::GRPC_FLAG_COMPRESSED } else { 0x00 };
    writer.wire_buf.push(flag);
    writer.wire_buf.append_u32_be(payload.len as u32);
    writer.wire_buf.append(payload);
    writer.message_count = (core::add_sat_u64(writer.message_count, 1)) as u32;
    return true;
}

inline fn next_bidi_input_payload(
    reader:     LpmReader&,
    encoding:   const u8[:],
    limit:      u32,
    decomp_buf: u8[..16384]&,
    out_span:   MessageSpan&,
) -> const u8[:], StatusCode {
    let cur = reader.read_cursor;
    guard cur >= 0 && cur < reader.spans.len else {
        return "", StatusCode.Internal;
    }
    out_span = reader.spans[cur];
    let msg, ok = read_next_lpm(reader);
    guard ok else { return "", StatusCode.InvalidArgument; }
    let comp_st = validate_recv_compression(out_span.compressed, encoding, true);
    guard comp_st == StatusCode.Ok else { return "", comp_st; }
    if !out_span.compressed {
        return msg, StatusCode.Ok;
    }
    decomp_buf.clear();
    let ok_dec, err_st = grpc_internal::decompress_grpc_payload(msg, encoding, limit, decomp_buf);
    if ok_dec {
        return decomp_buf[..], StatusCode.Ok;
    }
    return "", err_st;
}

inline fn commit_bidi_flow_windows(
    conn:        H2Stream&,
    writer:      LpmWriter&,
    consumed_in: i64,
    prev_out:    i64,
) -> bool {
    let delta_out = core::sub_sat_i64(writer.wire_buf.len, prev_out);
    guard conn.recv_window >= consumed_in && conn.send_window >= delta_out else {
        return false;
    }
    let next_recvd = core::add_sat_u64(conn.received_data_bytes as u64, consumed_in as u64);
    conn.received_data_bytes = next_recvd as i64;
    conn.recv_window = (core::sub_sat_u64(conn.recv_window as u64, consumed_in as u64)) as i64;
    conn.send_window = (core::sub_sat_u64(conn.send_window as u64, delta_out as u64)) as i64;
    conn.pending_send_bytes = writer.wire_buf.len as u32;
    return true;
}

// Dispatches bidirectional streaming messages from `reader` through `HandlerFn`
// into `writer`, enforcing HTTP/2 flow-control windows and transactional rollback.
fn dispatch_bidi_streaming<
    HandlerFn: fn(u16, ServerContext&, const u8[:], LpmWriter&) -> Status,
>(
    conn:       H2Stream&,
    ctx:        ServerContext&,
    handler_id: u16,
    reader:     LpmReader&,
    writer:     LpmWriter&,
    encoding:   const u8[:] = "",
) -> Status {
    guard conn.state == H2StreamState.Open || conn.state == H2StreamState.HalfClosedRemote else {
        return error(StatusCode.FailedPrecondition, "Invalid HTTP/2 stream state");
    }
    let start_cursor = reader.read_cursor;
    let prev_out = writer.wire_buf.len;
    let prev_count = writer.message_count;
    var committed = false;
    defer if !committed {
        reader.read_cursor = start_cursor;
        writer.wire_buf.resize(prev_out);
        writer.message_count = prev_count;
    };

    let limit = if reader.max_msg_size > 0 { reader.max_msg_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    let span_count = reader.spans.len;
    var consumed_in: i64         = 0;
    var decomp_buf:  u8[..16384] = [];
    var span = MessageSpan { .. };
    while reader.read_cursor < span_count {
        let msg_slice, dec_code = next_bidi_input_payload(reader, encoding, limit, decomp_buf, span);
        guard dec_code == StatusCode.Ok else {
            return error(dec_code, "Invalid bidirectional stream input frame");
        }
        consumed_in += 5 + (span.len as i64);
        let st = HandlerFn(handler_id, ctx, msg_slice, writer);
        guard st.code == StatusCode.Ok else { return st; }
    }
    guard commit_bidi_flow_windows(conn, writer, consumed_in, prev_out) else {
        return error(StatusCode.ResourceExhausted, "HTTP/2 flow-control window exceeded");
    }
    committed = true;
    return ok();
}

// Stateful UFCS `<Stage>` bidirectional streaming dispatcher: invokes `on_bidi_message`
// for each inbound LPM message and `on_bidi_end` when `HalfClosedRemote`.
fn dispatch_bidi_streaming_stage<Stage>(
    conn:       H2Stream&,
    stage:      Stage&,
    ctx:        ServerContext&,
    handler_id: u16,
    reader:     LpmReader&,
    writer:     LpmWriter&,
    encoding:   const u8[:] = "",
) -> Status {
    guard conn.state == H2StreamState.Open || conn.state == H2StreamState.HalfClosedRemote else {
        return error(StatusCode.FailedPrecondition, "Invalid HTTP/2 stream state");
    }
    let start_cursor = reader.read_cursor;
    let prev_out = writer.wire_buf.len;
    let prev_count = writer.message_count;
    var committed = false;
    defer if !committed {
        reader.read_cursor = start_cursor;
        writer.wire_buf.resize(prev_out);
        writer.message_count = prev_count;
    };

    let limit = if reader.max_msg_size > 0 { reader.max_msg_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    let span_count = reader.spans.len;
    var consumed_in: i64         = 0;
    var decomp_buf:  u8[..16384] = [];
    var span = MessageSpan { .. };
    var sw = ServerStreamWriter { .. };
    while reader.read_cursor < span_count {
        let msg_slice, dec_code = next_bidi_input_payload(reader, encoding, limit, decomp_buf, span);
        guard dec_code == StatusCode.Ok else {
            return error(dec_code, "Invalid bidirectional stream input frame");
        }
        consumed_in += 5 + (span.len as i64);
        sw.body.clear();
        let st = on_bidi_message(stage, handler_id, ctx, msg_slice, sw);
        guard st.code == StatusCode.Ok else { return st; }
        if sw.body.len > 0 {
            guard writer.wire_buf.try_append(sw.body[..]) else {
                return error(StatusCode.ResourceExhausted, "Bidi writer buffer overflow");
            }
            writer.message_count = core::add_sat_u64(writer.message_count, sw.message_count) as u32;
        }
    }
    if conn.state == H2StreamState.HalfClosedRemote {
        sw.body.clear();
        let end_st = on_bidi_end(stage, handler_id, ctx, sw);
        guard end_st.code == StatusCode.Ok else { return end_st; }
        if sw.body.len > 0 {
            guard writer.wire_buf.try_append(sw.body[..]) else {
                return error(StatusCode.ResourceExhausted, "Bidi writer buffer overflow");
            }
            writer.message_count = core::add_sat_u64(writer.message_count, sw.message_count) as u32;
        }
    }
    guard commit_bidi_flow_windows(conn, writer, consumed_in, prev_out) else {
        return error(StatusCode.ResourceExhausted, "HTTP/2 flow-control window exceeded");
    }
    committed = true;
    return ok();
}

// ---- Public Server Pipeline & Transport Integration ---------------------

inline fn emit_h2_body_chunks<B>(
    stream_id:    u32,
    body:         const u8[:],
    max_frame:    i64,
    has_trailers: bool,
    out:          B&,
) -> bool {
    let body_len = body.len;
    guard body_len > 0 else { return true; }
    var offset: i64 = 0;
    while offset < body_len {
        let chunk_len = min(body_len - offset, max_frame);
        let next_offset = offset + chunk_len;
        guard offset >= 0 && next_offset >= offset && next_offset <= body_len else { return false; }
        let end_data = (next_offset >= body_len) && !has_trailers;
        guard wire::encode_data_frame(stream_id, body[offset..next_offset], end_data, out) else {
            return false;
        }
        offset = next_offset;
    }
    return true;
}

fn emit_h2_response_frames<B>(
    hpack_enc:      http2::DynamicTable&,
    stream_id:      u32,
    res:            const http::Response&,
    out:            B&,
    max_frame_size: u32 = 16384,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let end_hdr = res.body.len == 0 && res.trailers.entries.len == 0;
    let code_val = if res.status_code > 0 { res.status_code } else { 200 };
    let eff_max_f = min(max(max_frame_size, rfc::H2_DEFAULT_MAX_FRAME_SIZE), rfc::H2_MAX_FRAME_SIZE_LIMIT);
    let status_pseudo = http2::PseudoHeaders { status: code_val, has_status: true, .. };
    guard wire::encode_h2_headers_frame_from_map(
        hpack_enc, stream_id, status_pseudo, res.headers, end_hdr, out, eff_max_f,
    ) else {
        return false;
    }
    guard emit_h2_body_chunks(stream_id, res.body[..], eff_max_f, res.trailers.entries.len > 0, out) else {
        return false;
    }
    if res.trailers.entries.len > 0 {
        let tr_pseudo = http2::PseudoHeaders { is_trailer: true, .. };
        guard wire::encode_h2_headers_frame_from_map(
            hpack_enc, stream_id, tr_pseudo, res.trailers, true, out, eff_max_f,
        ) else {
            return false;
        }
    }
    committed = true;
    return true;
}

fn handle_h2_control_frame(
    conn:    i64,
    hdr:     const wire::WireFrameHeader&,
    payload: const u8[:],
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_SETTINGS {
        guard grpc_internal::is_valid_h2_settings_frame(hdr) && payload.len == hdr.length else { return false; }
        if (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            guard grpc_internal::validate_h2_settings_payload(payload) else { return false; }
            var ack: u8[..16] = [];
            let ack_hdr = wire::WireFrameHeader {
                length:     0,
                frame_type: rfc::H2_FRAME_SETTINGS,
                flags:      rfc::H2_FLAG_ACK,
                stream_id:  0,
            };
            let _ = wire::encode_frame_header(ack_hdr, ack);
            let _ = net::tcp_send(conn, ack[..]);
        }
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_PING {
        guard hdr.stream_id == 0 && payload.len == 8 else { return false; }
        if (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var ping_data: u8[8] = [0; 8];
            for p in 8 { ping_data[p] = payload[p]; }
            var pong: u8[..24] = [];
            let _ = wire::encode_ping_frame(ping_data, true, pong);
            let _ = net::tcp_send(conn, pong[..]);
        }
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return false; }
        let inc = core::read_be_u32(payload, 0) & 0x7FFFFFFF;
        return inc >= 1 && inc <= rfc::H2_MAX_WINDOW_SIZE;
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        return hdr.stream_id > 0 && (hdr.stream_id & 1) == 1 && payload.len == 4;
    }
    if hdr.frame_type == rfc::H2_FRAME_PRIORITY {
        guard hdr.stream_id > 0 && payload.len == 5 else { return false; }
        let dep_id = core::read_be_u32(payload, 0) & 0x7FFFFFFF;
        return dep_id != hdr.stream_id;
    }
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY {
        guard hdr.stream_id == 0 && payload.len >= 8 else { return false; }
        return false;
    }
    if hdr.frame_type == rfc::H2_FRAME_PUSH_PROMISE || hdr.frame_type == rfc::H2_FRAME_CONTINUATION {
        return false;
    }
    return true;
}

fn finish_h2_grpc_unary<
    HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status,
    B,
>(
    conn:              i64,
    server:            server::HttpServer&,
    d:                 const ServerDispatcher&,
    client_ip:         const u8[:],
    hpack_enc:         http2::DynamicTable&,
    pending:           http::Request&,
    pending_stream_id: u32&,
    stream_id:         u32,
    out_wire:          B&,
) -> bool {
    var res = http::Response { .. };
    grpc_internal::execute_server_unary(server, d, client_ip, pending, res, HandlerFn);
    out_wire.clear();
    let ok_emit = emit_h2_response_frames(hpack_enc, stream_id, res, out_wire);
    http::reset_request(pending);
    pending_stream_id = 0;
    guard ok_emit else { return false; }
    if out_wire.len > 0 && conn >= 0 {
        guard net::tcp_send(conn, out_wire[..]) >= 0 else { return false; }
    }
    return true;
}

// Decodes an assembled HPACK header block fragment into `pending` and sets `pending_stream_id`.
//
// Example:
//   frag = <HPACK POST /pkg.Svc/Call>, stream_id = 1
//   returns: true (pending.url = "/pkg.Svc/Call", pending_stream_id = 1)
inline fn decode_hpack_request_into_pending(
    hpack_dec:         http2::DynamicTable&,
    pending:           http::Request&,
    pending_stream_id: u32&,
    stream_id:         u32,
    frag:              const u8[:],
) -> bool {
    var pseudo = http2::PseudoHeaders { .. };
    http::reset_request(pending);
    let _ = pending.method.try_set("POST");
    let hpack_res = http2::decode_hpack_to_map(hpack_dec, frag, pseudo, pending.headers, 8192, true);
    guard hpack_res == rfc::H2_ERR_NO_ERROR
        && pseudo.has_method && pseudo.has_scheme
        && (pseudo.scheme[..].eq_ascii_fold("http") || pseudo.scheme[..].eq_ascii_fold("https"))
        && !pseudo.has_status && !pseudo.has_protocol else {
        http::reset_request(pending);
        pending_stream_id = 0;
        return false;
    }
    pending_stream_id = stream_id;
    if pseudo.method.len > 0 { let _ = pending.method.try_set(pseudo.method[..]); }
    if pseudo.path.len > 0 { let _ = pending.url.try_set(pseudo.path[..]); } else { pending.url.clear(); }
    if pseudo.authority.len > 0 && pending.header("host").len == 0 {
        let _ = pending.headers.append_header("host", pseudo.authority[..]);
    }
    return true;
}

// Decodes a client HTTP/2 HEADERS frame payload into a pending gRPC POST request.
// Accumulates initial header block fragments when END_HEADERS is unset so CONTINUATION
// frames complete the header block.
//
// Example:
//   hdr = WireFrameHeader { stream_id: 1, flags: H2_FLAG_END_HEADERS, .. }, payload = <HPACK POST /pkg.Svc/Call>
//   returns: true (pending.path = "/pkg.Svc/Call", pending_stream_id = 1)
fn decode_h2_grpc_headers_frame(
    hpack_dec:         http2::DynamicTable&,
    pending:           http::Request&,
    pending_stream_id: u32&,
    hdr:               const wire::WireFrameHeader&,
    payload:           const u8[:],
) -> bool {
    guard hdr.stream_id > 0 && (hdr.stream_id & 1) == 1
        && pending_stream_id == 0
        && pending.headers.entries.len == 0 else {
        return false;
    }
    let frag, ok_frag = grpc_internal::slice_h2_headers_fragment(payload, hdr.flags, hdr.stream_id);
    guard ok_frag else { return false; }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        http::reset_request(pending);
        guard pending.body.try_append(frag) else { return false; }
        pending_stream_id = hdr.stream_id;
        pending.body_consumed = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
        return true;
    }
    return decode_hpack_request_into_pending(hpack_dec, pending, pending_stream_id, hdr.stream_id, frag);
}

fn append_h2_grpc_data_frame(
    d:                 const ServerDispatcher&,
    pending:           http::Request&,
    pending_stream_id: u32&,
    hdr:               const wire::WireFrameHeader&,
    payload:           const u8[:],
) -> bool {
    guard hdr.stream_id > 0 && hdr.stream_id == pending_stream_id && pending.headers.entries.len > 0 else {
        return false;
    }
    let data_slice, ok_data = grpc_internal::slice_h2_data_payload(payload, hdr.flags);
    guard ok_data else { return false; }
    let eff_max = if d.max_message_size > 0 { d.max_message_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    let max_body = max(
        core::add_sat_u64(eff_max, rfc::GRPC_LPM_HEADER_LEN),
        core::add_sat_u64(rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE, rfc::GRPC_LPM_HEADER_LEN),
    );
    guard core::add_sat_u64(pending.body.len as u64, data_slice.len as u64) <= max_body else {
        http::reset_request(pending);
        pending_stream_id = 0;
        return false;
    }
    pending.body.append(data_slice);
    return true;
}

inline fn handle_h2_continuation_wire_frame(
    hpack_dec:         http2::DynamicTable&,
    pending:           http::Request&,
    pending_stream_id: u32&,
    hdr:               const wire::WireFrameHeader&,
    payload:           const u8[:],
    out_end_stream:    bool&,
) -> bool, bool {
    out_end_stream = false;
    guard hdr.frame_type == rfc::H2_FRAME_CONTINUATION && hdr.stream_id == pending_stream_id else {
        return false, false;
    }
    guard core::add_sat_i64(pending.body.len, payload.len) <= 65536
        && pending.body.try_append(payload) else {
        http::reset_request(pending);
        pending_stream_id = 0;
        return false, false;
    }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        return true, false;
    }
    var hpack_frag: u8[>..] = [];
    hpack_frag.append(pending.body[..]);
    out_end_stream = pending.body_consumed;
    pending.body_consumed = false;
    pending_stream_id = 0;
    let ok_dec = decode_hpack_request_into_pending(
        hpack_dec, pending, pending_stream_id, hdr.stream_id, hpack_frag[..],
    );
    return ok_dec, true;
}

inline fn handle_h2_wire_cont_step<
    HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status,
    B,
>(
    conn:              i64,
    server:            server::HttpServer&,
    d:                 const ServerDispatcher&,
    client_ip:         const u8[:],
    hpack_dec:         http2::DynamicTable&,
    hpack_enc:         http2::DynamicTable&,
    pending:           http::Request&,
    pending_stream_id: u32&,
    hdr:               const wire::WireFrameHeader&,
    payload:           const u8[:],
    out_wire:          B&,
) -> bool {
    var end_after_cont = false;
    let ok_c, done_hdrs = handle_h2_continuation_wire_frame(
        hpack_dec, pending, pending_stream_id, hdr, payload, end_after_cont,
    );
    guard ok_c else { return false; }
    if done_hdrs && end_after_cont {
        return finish_h2_grpc_unary(
            conn, server, d, client_ip, hpack_enc, pending, pending_stream_id, hdr.stream_id, out_wire, HandlerFn,
        );
    }
    return true;
}

inline fn handle_h2_wire_non_data<
    HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status,
    B,
>(
    conn:              i64,
    server:            server::HttpServer&,
    d:                 const ServerDispatcher&,
    client_ip:         const u8[:],
    hpack_dec:         http2::DynamicTable&,
    hpack_enc:         http2::DynamicTable&,
    pending:           http::Request&,
    pending_stream_id: u32&,
    hdr:               const wire::WireFrameHeader&,
    payload:           const u8[:],
    out_wire:          B&,
) -> bool {
    if pending_stream_id != 0 && pending.headers.entries.len == 0 {
        return handle_h2_wire_cont_step(
            conn, server, d, client_ip, hpack_dec, hpack_enc, pending, pending_stream_id, hdr, payload, out_wire,
            HandlerFn,
        );
    }
    let ok_ctrl = handle_h2_control_frame(conn, hdr, payload);
    if ok_ctrl && hdr.frame_type == rfc::H2_FRAME_RST_STREAM && hdr.stream_id == pending_stream_id {
        http::reset_request(pending);
        pending_stream_id = 0;
    }
    return ok_ctrl;
}

fn handle_h2_wire_frame<
    HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status,
    B,
>(
    conn:              i64,
    server:            server::HttpServer&,
    d:                 const ServerDispatcher&,
    client_ip:         const u8[:],
    hpack_dec:         http2::DynamicTable&,
    hpack_enc:         http2::DynamicTable&,
    pending:           http::Request&,
    pending_stream_id: u32&,
    hdr:               const wire::WireFrameHeader&,
    payload:           const u8[:],
    out_wire:          B&,
) -> bool {
    guard hdr.length <= rfc::H2_DEFAULT_MAX_FRAME_SIZE && payload.len == hdr.length else {
        return false;
    }
    if hdr.frame_type != rfc::H2_FRAME_HEADERS && hdr.frame_type != rfc::H2_FRAME_DATA {
        return handle_h2_wire_non_data(
            conn, server, d, client_ip, hpack_dec, hpack_enc, pending, pending_stream_id, hdr, payload, out_wire,
            HandlerFn,
        );
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        guard decode_h2_grpc_headers_frame(hpack_dec, pending, pending_stream_id, hdr, payload) else {
            return false;
        }
        guard (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 else { return true; }
    } else {
        guard append_h2_grpc_data_frame(d, pending, pending_stream_id, hdr, payload) else {
            return false;
        }
    }
    if (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 {
        return finish_h2_grpc_unary(
            conn, server, d, client_ip, hpack_enc, pending, pending_stream_id, hdr.stream_id, out_wire, HandlerFn,
        );
    }
    return true;
}

// Serves an accepted `net::Transport` (TCP h2c, TLS, or Virtual) over HTTP/2 or HTTP/1.1 gRPC-Web.
fn serve_h2_transport<
    HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status,
>(
    server:   server::HttpServer&,
    d:        const ServerDispatcher&,
    trans:    net::Transport&,
    peer_ip:  const u8[:],
    force_h2: bool = false,
) {
    grpc_internal::serve_transport_fn(server, d, trans, peer_ip, force_h2, HandlerFn);
}

// Stateful `<Stage>` transport loop supporting unary, server, client, and bidi streaming RPCs over HTTP/2.
fn serve_h2_transport_stage<Stage>(
    server:   server::HttpServer&,
    d:        const ServerDispatcher&,
    stage:    Stage&,
    trans:    net::Transport&,
    peer_ip:  const u8[:],
    force_h2: bool = false,
) {
    grpc_internal::serve_transport_stage(server, d, stage, trans, peer_ip, force_h2);
}

// Runs the accept loop on `listener_fd`, serving gRPC (multiplexed h2c, Connect, and gRPC-Web) connections.
fn serve_listener<
    HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status,
>(
    listener_fd: i64,
    server:      server::HttpServer&,
    d:           const ServerDispatcher&,
) {
    server.is_running = true;
    while server.is_running {
        let conn = net::tcp_accept(listener_fd, 200);
        if conn < 0 {
            continue;
        }
        grpc_internal::serve_connection(server, d, conn, HandlerFn);
        net::tcp_close(conn);
    }
}

// Runs a stateful `<Stage>` accept loop on `listener_fd` for unary and live streaming RPCs.
fn serve_listener_stage<Stage>(
    listener_fd: i64,
    server:      server::HttpServer&,
    d:           const ServerDispatcher&,
    stage:       Stage&,
    max_conns:   i64 = 0,
) {
    server.is_running = true;
    var served: i64 = 0;
    while server.is_running && (max_conns <= 0 || served < max_conns) {
        let conn = net::tcp_accept(listener_fd, 200);
        if conn < 0 {
            continue;
        }
        var peer_ip: u8[..64] = [];
        net::tcp_get_peer_ip(conn, peer_ip);
        var trans: net::Transport = net::Transport.Tcp { fd: conn };
        grpc_internal::serve_transport_stage(server, d, stage, trans, peer_ip[..], false);
        trans.close();
        served += 1;
    }
}

// Runs a TLS 1.3 / ALPN accept loop on `listener_fd` using `server`'s TLS backend configuration.
fn serve_tls_listener<
    HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status,
>(
    listener_fd: i64,
    server:      server::HttpServer&,
    d:           const ServerDispatcher&,
) {
    server.is_running = true;
    let alpn_pref = if server.tls_alpn_wire.len > 0 { server.tls_alpn_wire[..] } else { "\x02h2\x08http/1.1" };
    while server.is_running {
        let conn = net::tcp_accept(listener_fd, 200);
        if conn < 0 {
            continue;
        }
        var peer_ip: u8[..64] = [];
        net::tcp_get_peer_ip(conn, peer_ip);
        var trans, neg_alpn, tls_st = server::accept_tls_backend_connection(server, conn, alpn_pref);
        if tls_st == tls::TlsBackendStatus.Ok {
            let force_h2 = neg_alpn[..] == "h2";
            grpc_internal::serve_transport_fn(server, d, trans, peer_ip[..], force_h2, HandlerFn);
            trans.close();
        } else {
            net::tcp_close(conn);
        }
    }
}

// Runs a stateful `<Stage>` TLS 1.3 / ALPN accept loop on `listener_fd` for unary and streaming RPCs.
fn serve_tls_listener_stage<Stage>(
    listener_fd: i64,
    server:      server::HttpServer&,
    d:           const ServerDispatcher&,
    stage:       Stage&,
    max_conns:   i64 = 0,
) {
    server.is_running = true;
    let alpn_pref = if server.tls_alpn_wire.len > 0 { server.tls_alpn_wire[..] } else { "\x02h2\x08http/1.1" };
    var served: i64 = 0;
    while server.is_running && (max_conns <= 0 || served < max_conns) {
        let conn = net::tcp_accept(listener_fd, 200);
        if conn < 0 {
            continue;
        }
        var peer_ip: u8[..64] = [];
        net::tcp_get_peer_ip(conn, peer_ip);
        var trans, neg_alpn, tls_st = server::accept_tls_backend_connection(server, conn, alpn_pref);
        if tls_st == tls::TlsBackendStatus.Ok {
            let force_h2 = neg_alpn[..] == "h2";
            grpc_internal::serve_transport_stage(server, d, stage, trans, peer_ip[..], force_h2);
            trans.close();
            served += 1;
        } else {
            net::tcp_close(conn);
        }
    }
}
