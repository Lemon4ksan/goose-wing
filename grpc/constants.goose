// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === gRPC Canonical Status Codes & Wire Helpers ===
//
// Module map:
//   types   -> StatusCode / Metadata / ErrorDetail / Status
//   mapping -> status_{name,to_code,from_code,from_http} / h2_error_to_status
//   MIME    -> is_content_type
//
// Usage:
//   let code = grpc::status_from_http(429); // StatusCode.ResourceExhausted
//   let wire = grpc::status_to_code(code);

// gRPC wire framing constants, canonical status codes, and HTTP/2 / HTTP/3 content types.
// Conforms to gRPC Over HTTP/2 Specification and gRPC-Web Specification.
namespace wing_grpc;

import std;
import core;
import rfc.http;
import rfc.h2;
import rfc.grpc;
import .internal;

namespace grpc_internal = wing_grpc_internal;
namespace rfc = wing_rfc;

// ---- Canonical gRPC Status Codes (RFC / gRPC Core) ----------------------

enum StatusCode {
    Ok,
    Cancelled,
    Unknown,
    InvalidArgument,
    DeadlineExceeded,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    ResourceExhausted,
    FailedPrecondition,
    Aborted,
    OutOfRange,
    Unimplemented,
    Internal,
    Unavailable,
    DataLoss,
    Unauthenticated,
}

const GRPC_STATUS_NAMES: const u8[:][17] = [
    "OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED",
    "NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED",
    "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED",
    "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED",
];

// Converts a StatusCode enum value to its integer code (0..16).
checkfree fn status_to_code(code: StatusCode) -> u32 {
    var idx: u32 = 0;
    const for <N, V> in variants<StatusCode> {
        let v: StatusCode = default<V>();
        if code == v { return idx; }
        idx += 1;
    }
    return 2;
}

// Converts a StatusCode to its standard string representation.
checkfree fn status_name(code: StatusCode) -> const u8[:] {
    let idx = status_to_code(code) as i64;
    return if idx < 17 { GRPC_STATUS_NAMES[idx] } else { "UNKNOWN" };
}

// Converts an integer code to its StatusCode enum value.
checkfree fn status_from_code(code: u32) -> StatusCode {
    var idx: u32 = 0;
    const for <N, V> in variants<StatusCode> {
        if code == idx { return default<V>(); }
        idx += 1;
    }
    return StatusCode.Unknown;
}

// Maps standard HTTP status codes to canonical gRPC status codes when grpc-status is missing.
// Follows gRPC HTTP/2 transport mapping specifications:
// HTTP 200 without grpc-status maps to Unknown (success requires explicit grpc-status: 0).
fn status_from_http(http_status: i32) -> StatusCode {
    return match http_status {
        rfc::STATUS_OK => StatusCode.Unknown,
        rfc::STATUS_BAD_REQUEST => StatusCode.Internal,
        rfc::STATUS_UNAUTHORIZED => StatusCode.Unauthenticated,
        rfc::STATUS_FORBIDDEN => StatusCode.PermissionDenied,
        rfc::STATUS_NOT_FOUND => StatusCode.Unimplemented,
        rfc::STATUS_TOO_MANY_REQUESTS => StatusCode.ResourceExhausted,
        rfc::STATUS_BAD_GATEWAY => StatusCode.Unavailable,
        rfc::STATUS_SERVICE_UNAVAILABLE => StatusCode.Unavailable,
        rfc::STATUS_GATEWAY_TIMEOUT => StatusCode.DeadlineExceeded,
        _ => StatusCode.Unknown,
    };
}

// Returns true if Content-Type matches standard gRPC, gRPC-Web, or gRPC-Web-Text.
fn is_content_type(ct: const u8[:]) -> bool {
    let trimmed = ct.trim_lws();
    return grpc_internal::matches_media_type(trimmed, rfc::GRPC_CONTENT_TYPE)
        || grpc_internal::matches_media_type(trimmed, rfc::GRPC_WEB_CONTENT_TYPE)
        || grpc_internal::matches_media_type(trimmed, rfc::GRPC_WEB_TEXT_CONTENT_TYPE);
}

// RFC 9113 Section 7: Error Codes - wire codes 0x00..0x0D mapped to canonical gRPC status codes.
const H2_ERR_TO_STATUS: StatusCode[14] = [
    StatusCode.Internal, StatusCode.Internal, StatusCode.Internal, StatusCode.Internal,
    StatusCode.Internal, StatusCode.Unknown, StatusCode.Internal, StatusCode.Unavailable,
    StatusCode.Cancelled, StatusCode.Internal, StatusCode.Internal, StatusCode.ResourceExhausted,
    StatusCode.PermissionDenied, StatusCode.Unknown,
];

// Maps HTTP/2 RST_STREAM error codes (RFC 9113 §7) to canonical gRPC status codes.
checkfree fn h2_error_to_status(h2_err: u32) -> StatusCode {
    return if h2_err < 14 { H2_ERR_TO_STATUS[h2_err as i64] } else { StatusCode.Unknown };
}

struct Metadata {
    key:   u8[..64]  = [],
    value: u8[..256] = [],
}

// Structured error detail extracted from `google.rpc.Status.details` (`google.protobuf.Any`).
struct ErrorDetail {
    type_url: u8[..128] = [],
    value:    u8[..256] = [],
}

// Value-returned gRPC status outcome for unary and streaming RPC handlers.
struct Status {
    code:    StatusCode       = StatusCode.Ok,
    message: u8[..256]        = [],
    details: ErrorDetail[..4] = [],
}
