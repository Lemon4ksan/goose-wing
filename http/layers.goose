// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Decoupled SOLID HTTP middleware layers: static default header injection and RFC 6797 HSTS upgrades.
// Zero knowledge of auth, SSRF, cookies, TLS, or sockets.
// === HTTP Middleware Layers (http/layers.goose) ===
//
//   DefaultHeaderLayer: on_request injects missing static header
//   HstsUpgradeLayer: on_request upgrades http://, on_response updates cache
//   is_retryable_request: checks safe/idempotent retry eligibility
//
// Usage:
//   var layer = http::DefaultHeaderLayer { name: "X-App", value: "wing" };
//   let verdict = http::on_request(layer, req, res);
// ===
namespace wing_http;

import std;
import url from "Lemon4ksan/goose-url@v0.1.0";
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

inline fn resolve_hsts_now_sec(layer_now_sec: i64) -> i64 {
    return if layer_now_sec > 0 { layer_now_sec } else { core::now().wall_sec };
}

// Upgrades cleartext `http://` URLs to `https://` when the target host is cached in HSTS.
// Fails closed with `Abort { 414 }` if upgrading to `https://` exceeds `req.url` capacity.
fn on_request<Req, Res>(layer: HstsUpgradeLayer&, req: Req&, _res: Res&) -> core::LayerVerdict {
    let cur_sec = resolve_hsts_now_sec(layer.now_sec);
    var upgraded: u8[..4096] = [];
    if hsts_upgrade_url(layer.cache, req.url[..], cur_sec, upgraded) {
        guard upgraded.len <= req.url.cap else {
            return core::LayerVerdict.Abort { err_code: rfc::STATUS_URI_TOO_LONG };
        }
        req.url.clear();
        guard req.url.try_append(upgraded[..]) else {
            return core::LayerVerdict.Abort { err_code: rfc::STATUS_URI_TOO_LONG };
        }
        return core::LayerVerdict.Continue;
    }
    let parsed, err = url::parse(req.url[..]);
    if err == url::ParseError.None && parsed.valid && !parsed.has_opaque_path &&
       parsed.scheme() == "http" && is_hsts_host(layer.cache, parsed.hostname(), cur_sec) {
        return core::LayerVerdict.Abort { err_code: rfc::STATUS_URI_TOO_LONG };
    }
    return core::LayerVerdict.Continue;
}

// Learns `Strict-Transport-Security` directives from HTTPS responses into `layer.cache`.
fn on_response<Req, Res>(layer: HstsUpgradeLayer&, req: const Req&, res: Res&) -> core::LayerVerdict {
    let parsed, err = url::parse(req.url[..]);
    guard err == url::ParseError.None && parsed.scheme().eq_ascii_fold("https") else {
        return core::LayerVerdict.Continue;
    }
    let hdr = get_header(res.headers, rfc::HEADER_STRICT_TRANSPORT_SECURITY);
    guard hdr.len > 0 else { return core::LayerVerdict.Continue; }
    let cur_sec = resolve_hsts_now_sec(layer.now_sec);
    let _ = hsts_cache_update(layer.cache, parsed.hostname(), hdr, cur_sec);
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
