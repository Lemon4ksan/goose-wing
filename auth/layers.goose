// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Decoupled SOLID Bearer authorization middleware layer (zero knowledge of SSRF, cookies, TLS, or sockets).
// ============================================================================
// Bearer Authorization Layer (auth/layers.goose)
// ----------------------------------------------------------------------------
//   BearerAuthLayer { token: u8[..4096] }
//     -> on_request: sets Authorization: Bearer <token> when absent
//     -> on_response: pass-through
//
// Usage:
//   let layer = auth::BearerAuthLayer { token: "eyJ..." };
//   layer.on_request(req);
// ============================================================================
namespace wing_auth;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.http;

namespace core = wing_core;
namespace rfc = wing_rfc;

// Zero-allocation Bearer token injector for `wire::WireEngine` / `wire::LayerStack`.
// Works on any `<Req>` supporting `req.header(name)` and `req.set_header(name, val)`.
struct BearerAuthLayer {
    token: u8[..4096] = [],
}

// Attaches `Authorization: Bearer <token>` when no `Authorization` header is already present.
fn on_request<Req, Res>(layer: BearerAuthLayer&, req: Req&, _res: Res&) -> core::LayerVerdict {
    guard layer.token.len > 0 else {
        return core::LayerVerdict.Continue;
    }
    guard goose_core::swar_find_ctl(layer.token[..]) == layer.token.len && !layer.token[..].contains_byte(0x7F) else {
        return core::LayerVerdict.Abort { err_code: rfc::STATUS_BAD_REQUEST };
    }
    guard req.header("Authorization").len == 0 else {
        return core::LayerVerdict.Continue;
    }
    var val: u8[..4104] = [];
    defer core::secure_zeroize_slice(val[..]);
    guard val.try_append("Bearer ") && val.try_append(layer.token[..]) else {
        return core::LayerVerdict.Abort { err_code: rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE };
    }
    req.set_header("Authorization", val[..]);
    return core::LayerVerdict.Continue;
}

inline fn on_response<Req, Res>(
    _layer: BearerAuthLayer&,
    _req:   const Req&,
    _res:   Res&,
) -> core::LayerVerdict {
    return core::LayerVerdict.Continue;
}
