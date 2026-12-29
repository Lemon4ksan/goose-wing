// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === gRPC Health Checking & Server Reflection Wire Codecs ===
//
// Module map:
//   health     -> ServingStatus / encode_health_{check,list}_payload / try_decode_health_list_request
//   reflection -> decode_reflection_request / encode_reflection_{list_services,file_descriptors,error}
//
// Usage:
//   let ok = grpc::encode_health_check_payload(grpc::ServingStatus.Serving, out_pb);
//   let parsed = grpc::decode_reflection_request(wire, out_req);

// Built-in gRPC Health Checking Protocol (`Check`, `Watch`, `List`) and
// Server Reflection (`grpc.reflection.v1` / `v1alpha`, gRFC A66 / A88).
namespace wing_grpc;

import std;
import core;
import .constants;
import .framing;
import .internal;

namespace core = wing_core;
namespace grpc_internal = wing_grpc_internal;

// Protobuf enum values for grpc.health.v1.HealthCheckResponse.ServingStatus (gRFC A66).
// Mapped explicitly by serving_status_to_u64 (0..3). HealthServiceEntry defaults to Serving.
enum ServingStatus {
    // 0: Service status is unknown. Omitted from the wire in encode_health_check_payload (proto3 default).
    Unknown,
    // 1: Service is accepting RPCs. Default for empty-service checks when health_entries is empty.
    Serving,
    // 2: Service is registered but not currently accepting RPCs.
    NotServing,
    // 3: Lookup result when a service name is not registered in ServerDispatcher.health_entries.
    // Health/Check returns gRPC NotFound (not ServiceUnknown) and Health/Watch returns Unimplemented
    // without looking up the service.
    ServiceUnknown,
}

struct HealthServiceEntry {
    service: u8[..128]     = [],
    status:  ServingStatus = ServingStatus.Serving,
}

// Registered protobuf FileDescriptorProto entry served by Server Reflection.
struct ReflectionDescriptor {
    filename: u8[..128]  = [],
    data:     u8[..4096] = [],
}

// ---- Health Check & Health List Protobuf Codecs -------------------------

inline fn serving_status_to_u64(st: ServingStatus) -> u64 {
    return match st {
        Unknown => 0,
        Serving => 1,
        NotServing => 2,
        ServiceUnknown => 3,
    };
}

// Encodes `grpc.health.v1.HealthCheckResponse` (`field 1 = ServingStatus`).
fn encode_health_check_payload<B>(serving_st: ServingStatus, out_pb: B&) -> bool {
    let saved_len = out_pb.len;
    var committed = false;
    defer if !committed { out_pb.resize(saved_len); };
    if serving_st != ServingStatus.Unknown {
        guard pb_write_varint_field(1, serving_status_to_u64(serving_st), out_pb) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Validates a protobuf `grpc.health.v1.HealthListRequest` payload.
//
// Example:
//   req_payload = "" -> returns: true
fn try_decode_health_list_request(req_payload: const u8[:]) -> bool {
    var pos: i64 = 0;
    let total = req_payload.len;
    while pos < total {
        let _, wtype, ok_tag = grpc_internal::read_pb_tag(req_payload, pos);
        guard ok_tag && pb_skip_field(req_payload, pos, wtype) else { return false; }
    }
    return true;
}

// Encodes `grpc.health.v1.HealthListResponse` (`map<string, HealthCheckResponse> statuses = 1`).
fn encode_health_list_payload<B>(entries: const HealthServiceEntry[:], out_pb: B&) -> bool {
    let saved_len = out_pb.len;
    var committed = false;
    defer if !committed { out_pb.resize(saved_len); };
    var val_pb:   u8[..16]  = [];
    var entry_pb: u8[..160] = [];
    for &e in entries {
        val_pb.clear();
        entry_pb.clear();
        guard encode_health_check_payload(e.status, val_pb) else { return false; }
        guard pb_write_bytes_field(1, e.service[..], entry_pb)
            && pb_write_bytes_field(2, val_pb[..], entry_pb)
            && pb_write_bytes_field(1, entry_pb[..], out_pb) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// ---- gRPC Server Reflection Codecs (v1 & v1alpha) ------------------------

// Discriminator for decoded grpc.reflection.v1 / v1alpha ServerReflectionRequest oneof fields.
// Default on ReflectionRequest is Unknown; decode_reflection_request returns false when still Unknown.
// Note: FileContainingExtension and AllExtensionNumbersOfType are parsed here, but
// handle_builtin_reflection_message in grpc/server.goose currently returns reflection error code 12.
enum ReflectionReqKind {
    // No recognized message_request oneof field was present. decode_reflection_request rejects this.
    Unknown,
    // Field 3 (file_by_filename): fetch a FileDescriptorProto and its transitive dependencies.
    FileByFilename,
    // Field 4 (file_containing_symbol): look up the descriptor defining the named symbol.
    FileContainingSymbol,
    // Field 5 (file_containing_extension): parsed into target/ext_num, not yet served (error 12).
    FileContainingExtension,
    // Field 6 (all_extension_numbers_of_type): parsed into target, not yet served (error 12).
    AllExtensionNumbersOfType,
    // Field 7 (list_services): return up to 64 service names (if 64 distinct method services fill
    // the list, built-in Health/Reflection and health-entry names are silently omitted).
    ListServices,
}

struct ReflectionRequest {
    host:    u8[..128]         = [],
    kind:    ReflectionReqKind = ReflectionReqKind.Unknown,
    target:  u8[..256]         = [],
    ext_num: i32               = 0,
}

// Decodes nested `ExtensionRequest` (`containing_type`, `extension_number`) into `out_req`.
//
// Example:
//   wire = "\x0A\x03foo\x10\x0A"
//   returns: true, out_req.target = "foo", out_req.ext_num = 10
inline fn decode_reflection_ext_req(wire: const u8[:], out_req: ReflectionRequest&) -> bool {
    let wire_n = wire.len;
    var pos: i64 = 0;
    while pos < wire_n {
        let fnum, wtype, ok_tag = grpc_internal::read_pb_tag(wire, pos);
        guard ok_tag else { return false; }
        if fnum == 1 {
            guard wtype == PB_WIRE_LEN else { return false; }
            let s, ok_s = grpc_internal::read_pb_len_bytes(wire, pos);
            guard ok_s && s.validate_utf8() && out_req.target.try_set(s) else { return false; }
        } else if fnum == 2 {
            guard wtype == PB_WIRE_VARINT else { return false; }
            let v, ok_v = pb_read_varint(wire, pos);
            guard ok_v && v <= 0x7FFFFFFF else { return false; }
            out_req.ext_num = v as i32;
        } else {
            guard pb_skip_field(wire, pos, wtype) else { return false; }
        }
    }
    return true;
}

inline fn assign_reflection_target_field(
    fnum:    u32,
    slice:   const u8[:],
    out_req: ReflectionRequest&,
) -> bool {
    guard slice.validate_utf8() else { return false; }
    if fnum == 1 {
        return out_req.host.try_set(slice);
    }
    out_req.kind = match fnum {
        3 => ReflectionReqKind.FileByFilename,
        4 => ReflectionReqKind.FileContainingSymbol,
        6 => ReflectionReqKind.AllExtensionNumbersOfType,
        _ => ReflectionReqKind.ListServices,
    };
    return out_req.target.try_set(slice);
}

// Decodes a `grpc.reflection.v1.ServerReflectionRequest` protobuf wire message.
//
// Example:
//   wire = "\x3A\x00" (field 7 list_services = "")
//   returns: true, out_req.kind = ReflectionReqKind.ListServices
fn decode_reflection_request(wire: const u8[:], out_req: ReflectionRequest&) -> bool {
    out_req = ReflectionRequest { .. };
    let wire_n = wire.len;
    var pos: i64 = 0;
    while pos < wire_n {
        let fnum, wtype, ok_tag = grpc_internal::read_pb_tag(wire, pos);
        guard ok_tag else { return false; }
        if fnum == 1 || fnum == 3 || fnum == 4 || fnum == 6 || fnum == 7 {
            guard wtype == PB_WIRE_LEN else { return false; }
            let s, ok_s = grpc_internal::read_pb_len_bytes(wire, pos);
            guard ok_s && assign_reflection_target_field(fnum, s, out_req) else { return false; }
        } else if fnum == 5 {
            guard wtype == PB_WIRE_LEN else { return false; }
            let ext_wire, ok_e = grpc_internal::read_pb_len_bytes(wire, pos);
            guard ok_e else { return false; }
            out_req.kind = ReflectionReqKind.FileContainingExtension;
            guard decode_reflection_ext_req(ext_wire, out_req) else { return false; }
        } else {
            guard pb_skip_field(wire, pos, wtype) else { return false; }
        }
    }
    return out_req.kind != ReflectionReqKind.Unknown;
}

inline fn append_reflection_resp_prefix<B>(
    valid_host:    const u8[:],
    orig_req_wire: const u8[:],
    out_pb:        B&,
) -> bool {
    if valid_host.len > 0 {
        guard pb_write_bytes_field(1, valid_host, out_pb) else { return false; }
    }
    if orig_req_wire.len > 0 {
        guard pb_write_bytes_field(2, orig_req_wire, out_pb) else { return false; }
    }
    return true;
}

// Encodes `ServerReflectionResponse` carrying `ListServiceResponse` (`field 6`).
fn encode_reflection_list_services<B>(
    valid_host:    const u8[:],
    orig_req_wire: const u8[:],
    services:      const u8[:][:],
    out_pb:        B&,
) -> bool {
    let saved_len = out_pb.len;
    var committed = false;
    defer if !committed { out_pb.resize(saved_len); };
    guard append_reflection_resp_prefix(valid_host, orig_req_wire, out_pb) else { return false; }

    var list_pb:   u8[>..]   = [];
    var svc_entry: u8[..160] = [];
    for svc in services {
        svc_entry.clear();
        guard pb_write_bytes_field(1, svc, svc_entry)
            && pb_write_bytes_field(1, svc_entry[..], list_pb) else {
            return false;
        }
    }
    guard pb_write_bytes_field(6, list_pb[..], out_pb) else { return false; }
    committed = true;
    return true;
}

// Encodes `ServerReflectionResponse` carrying `FileDescriptorResponse` (`field 4`)
// with one or more serialized `FileDescriptorProto` entries (root + transitive dependencies).
fn encode_reflection_file_descriptors<B>(
    valid_host:    const u8[:],
    orig_req_wire: const u8[:],
    fd_list:       const u8[:][:],
    out_pb:        B&,
) -> bool {
    guard fd_list.len > 0 else { return false; }
    let saved_len = out_pb.len;
    var committed = false;
    defer if !committed { out_pb.resize(saved_len); };
    guard append_reflection_resp_prefix(valid_host, orig_req_wire, out_pb) else { return false; }

    var fd_resp_pb: u8[>..] = [];
    for fd_bytes in fd_list {
        guard pb_write_bytes_field(1, fd_bytes, fd_resp_pb) else { return false; }
    }
    guard pb_write_bytes_field(4, fd_resp_pb[..], out_pb) else { return false; }
    committed = true;
    return true;
}

// Encodes `ServerReflectionResponse` carrying `ErrorResponse` (`field 7`).
fn encode_reflection_error<B>(
    valid_host:    const u8[:],
    orig_req_wire: const u8[:],
    err_code:      i32,
    err_msg:       const u8[:],
    out_pb:        B&,
) -> bool {
    let saved_len = out_pb.len;
    var committed = false;
    defer if !committed { out_pb.resize(saved_len); };
    guard append_reflection_resp_prefix(valid_host, orig_req_wire, out_pb) else { return false; }

    var err_pb: u8[..512] = [];
    guard err_code >= 0 else { return false; }
    guard pb_write_varint_field(1, err_code as u64, err_pb) else { return false; }
    if err_msg.len > 0 {
        guard pb_write_bytes_field(2, err_msg, err_pb) else { return false; }
    }
    guard pb_write_bytes_field(7, err_pb[..], out_pb) else { return false; }
    committed = true;
    return true;
}
