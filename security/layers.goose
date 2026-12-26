// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === SSRF Request Guard Middleware Layer ===
//
// Module map:
//   SsrfRequestLayer -> on_request (URL parse, scheme, port, SSRF host/IP checks)
//   response hook    -> on_response (pass-through LayerVerdict.Continue)
//
// Usage:
//   var layer = security::SsrfRequestLayer { .. };
//   let verdict = security::on_request(layer, req, res);

// Decoupled SOLID SSRF request-guard middleware layer (zero knowledge of HTTP, auth, cookies, or sockets).
namespace wing_security;

import std;
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
namespace core = wing_core;
namespace rfc = wing_rfc;

// Zero-allocation SSRF guard layer for `wire::WireEngine` / `wire::LayerStack`.
// Works on any `<Req>` exposing `req.url` and `<Res>` exposing `res.status_code`.
struct SsrfRequestLayer {
    policy: url::SsrfPolicy = url::SsrfPolicy { .. },
}

// Rejects requests targeting forbidden internal/metadata hosts or disallowed ports with HTTP 403.
fn on_request<Req, Res>(layer: SsrfRequestLayer&, req: Req&, res: Res&) -> core::LayerVerdict {
    guard layer.policy.enabled else { return core::LayerVerdict.Continue; }
    let parsed, err = url::parse(req.url[..]);
    guard err == url::ParseError.None else {
        res.status_code = rfc::STATUS_BAD_REQUEST;
        return core::LayerVerdict.ShortCircuit { status_code: rfc::STATUS_BAD_REQUEST as u16 };
    }
    let scheme = parsed.scheme();
    if layer.policy.https_only && !scheme.eq_ascii_fold("https") && !scheme.eq_ascii_fold("wss") {
        res.status_code = rfc::STATUS_FORBIDDEN;
        return core::LayerVerdict.ShortCircuit { status_code: rfc::STATUS_FORBIDDEN as u16 };
    }
    let port = parsed.effective_port() as i32;
    let port_blocked = layer.policy.denied_ports.contains(port)
        || (layer.policy.allowed_ports.len > 0 && !layer.policy.allowed_ports.contains(port))
        || (layer.policy.allowed_ports.len == 0 && url::is_dangerous_service_port(port));
    if port_blocked {
        res.status_code = rfc::STATUS_FORBIDDEN;
        return core::LayerVerdict.ShortCircuit { status_code: rfc::STATUS_FORBIDDEN as u16 };
    }
    let host = parsed.hostname();
    let ip_blocked = if layer.policy.deny_local_network {
        url::is_forbidden_internal_host(host)
    } else {
        url::is_cloud_metadata_or_reserved_ip(host) || url::is_non_canonical_ipv4(host)
    };
    if url::is_cloud_metadata_domain(host) || ip_blocked {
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
