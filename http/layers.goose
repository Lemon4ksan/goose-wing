// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Decoupled SOLID HTTP middleware layers: static default header injection and RFC 6797 HSTS upgrades.
// Zero knowledge of auth, SSRF, cookies, TLS, or sockets.
namespace wing_http;

import std;
import core;
import rfc.http;
import .headers;
import .hsts;
import .request;

namespace core = wing_core;
namespace rfc = wing_rfc;

// Zero-allocation static default header layer for `wire::WireEngine` / `wire::LayerStack`.
struct DefaultHeaderLayer {
    name:  u8[..64]  = [],
    value: u8[..256] = [],
}

// Injects `layer.name: layer.value` into `req` when that header is not already set.
fn on_request<Req, Res>(layer: DefaultHeaderLayer&, req: Req&, _res: Res&) -> core::LayerVerdict {
    guard layer.name.len > 0 && req.header(layer.name[..]).len == 0 else {
        return core::LayerVerdict.Continue;
    }
    req.set_header(layer.name[..], layer.value[..]);
    return core::LayerVerdict.Continue;
}

inline fn on_response<Req, Res>(
    _layer: DefaultHeaderLayer&,
    _req:   const Req&,
    _res:   Res&,
) -> core::LayerVerdict {
    return core::LayerVerdict.Continue;
}

// Zero-allocation RFC 6797 HSTS upgrade and response-learning layer.
struct HstsUpgradeLayer {
    cache:   HstsCache = HstsCache { .. },
    now_sec: i64       = 0,
}

// Upgrades cleartext `http://` URLs to `https://` when the target host is cached in HSTS.
fn on_request<Req, Res>(layer: HstsUpgradeLayer&, req: Req&, _res: Res&) -> core::LayerVerdict {
    var upgraded: u8[..2048] = [];
    if hsts_upgrade_url(layer.cache, req.url[..], layer.now_sec, upgraded) {
        req.url.clear();
        let _ = req.url.try_append(upgraded[..]);
    }
    return core::LayerVerdict.Continue;
}

// Learns `Strict-Transport-Security` directives from HTTPS responses into `layer.cache`.
fn on_response<Req, Res>(layer: HstsUpgradeLayer&, req: const Req&, res: Res&) -> core::LayerVerdict {
    let parsed, err = core::parse_url(req.url[..]);
    guard err == core::UrlParseError.None && parsed.scheme().eq_ascii_fold("https") else {
        return core::LayerVerdict.Continue;
    }
    let hdr = get_header(res.headers, rfc::HEADER_STRICT_TRANSPORT_SECURITY);
    guard hdr.len > 0 else { return core::LayerVerdict.Continue; }
    let _ = hsts_cache_update(layer.cache, parsed.hostname(), hdr, layer.now_sec);
    return core::LayerVerdict.Continue;
}

// RFC 9110 Section 9.2.2: Idempotent methods (or explicit Idempotency-Key) are safe for RetryService.
fn is_retryable_request(req: const Request&) -> bool {
    let m = req.method[..];
    if m.eq_ascii_fold(rfc::METHOD_GET) ||
        m.eq_ascii_fold(rfc::METHOD_HEAD) ||
        m.eq_ascii_fold(rfc::METHOD_OPTIONS) ||
        m.eq_ascii_fold(rfc::METHOD_PUT) ||
        m.eq_ascii_fold(rfc::METHOD_DELETE) {
        return true;
    }
    return get_header(req.headers, "Idempotency-Key").len > 0;
}
