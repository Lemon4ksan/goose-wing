// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Decoupled SOLID SSRF request-guard middleware layer (zero knowledge of HTTP, auth, cookies, or sockets).
namespace security;

import std;
import core;
import rfc.http;
import .ssrf;

// Zero-allocation SSRF guard layer for `wire::WireEngine` / `wire::LayerStack`.
// Works on any `<Req>` exposing `req.url` and `<Res>` exposing `res.status_code`.
struct SsrfRequestLayer {
    policy: SsrfGuardPolicy = SsrfGuardPolicy { .. },
}

// Rejects requests targeting forbidden internal/metadata hosts or dangerous ports with HTTP 403.
fn on_request<Req, Res>(layer: SsrfRequestLayer&, req: Req&, res: Res&) -> core::LayerVerdict {
    guard layer.policy.enabled else { return core::LayerVerdict.Continue; }
    let parsed, err = core::parse_url(req.url[..]);
    guard err == core::UrlParseError.None else {
        res.status_code = rfc::STATUS_BAD_REQUEST;
        return core::LayerVerdict.ShortCircuit { status_code: rfc::STATUS_BAD_REQUEST as u16 };
    }
    if layer.policy.https_only && !parsed.scheme().eq_ascii_fold("https") {
        res.status_code = rfc::STATUS_FORBIDDEN;
        return core::LayerVerdict.ShortCircuit { status_code: rfc::STATUS_FORBIDDEN as u16 };
    }
    let host = parsed.hostname();
    if layer.policy.deny_local_network && is_forbidden_internal_host(host) {
        res.status_code = rfc::STATUS_FORBIDDEN;
        return core::LayerVerdict.ShortCircuit { status_code: rfc::STATUS_FORBIDDEN as u16 };
    }
    let port = parsed.effective_port() as i32;
    if is_dangerous_service_port(port) {
        res.status_code = rfc::STATUS_FORBIDDEN;
        return core::LayerVerdict.ShortCircuit { status_code: rfc::STATUS_FORBIDDEN as u16 };
    }
    return core::LayerVerdict.Continue;
}

inline fn on_response<Req, Res>(
    _layer: SsrfRequestLayer&,
    _req:   const Req&,
    _res:   Res&,
) -> core::LayerVerdict {
    return core::LayerVerdict.Continue;
}
