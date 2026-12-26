// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Client-session URL SSRF enforcement returning RedirectError.
// ============================================================================
// Session SSRF URL Guard (client/session/ssrf.goose)
// ----------------------------------------------------------------------------
//   core::Url + SsrfGuardPolicy -> validate_url_against_ssrf -> RedirectError
//
// Usage:
//   let err = client::validate_url_against_ssrf(parsed_url, session.ssrf_policy);
// ============================================================================
namespace wing_client;

import std;
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import client.redirect;

namespace core = wing_core;
fn validate_url_against_ssrf(url_val: const url::Url&, policy: const url::SsrfPolicy&) -> RedirectError {
    guard policy.enabled else { return RedirectError.None; }

    if policy.https_only && url_val.scheme() != "https" && url_val.scheme() != "wss" {
        return RedirectError.SchemeDowngradeBlocked;
    }

    let raw_port = url_val.port;
    let port_val = if raw_port == 0 { 0 } else { url_val.effective_port() };
    if policy.denied_ports.contains(port_val) {
        return RedirectError.SsrfBlockedUrl;
    }
    if policy.allowed_ports.len > 0 {
        if !policy.allowed_ports.contains(port_val) {
            return RedirectError.SsrfBlockedUrl;
        }
    } else if policy.deny_local_network && url::is_dangerous_service_port(port_val) {
        return RedirectError.SsrfBlockedUrl;
    }

    let host_str = url_val.hostname();
    if url::is_cloud_metadata_domain(host_str) {
        return RedirectError.SsrfBlockedIp;
    }
    if policy.deny_local_network {
        if url::is_forbidden_internal_host(host_str) {
            return RedirectError.SsrfBlockedIp;
        }
    } else if url::is_cloud_metadata_or_reserved_ip(host_str) || url::is_non_canonical_ipv4(host_str) {
        return RedirectError.SsrfBlockedIp;
    }

    return RedirectError.None;
}
