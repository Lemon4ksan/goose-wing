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
import core;
import client.redirect;
import security.ssrf;

namespace core = wing_core;
namespace security = wing_security;

fn validate_url_against_ssrf(url_val: const core::Url&, policy: const security::SsrfGuardPolicy&) -> RedirectError {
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
    } else if policy.deny_local_network && security::is_dangerous_service_port(port_val) {
        return RedirectError.SsrfBlockedUrl;
    }

    let host_str = url_val.hostname();
    if security::is_cloud_metadata_domain(host_str) {
        return RedirectError.SsrfBlockedIp;
    }
    if policy.deny_local_network {
        if security::is_forbidden_internal_host(host_str) {
            return RedirectError.SsrfBlockedIp;
        }
    } else if security::is_cloud_metadata_or_reserved_ip(host_str) || security::is_non_canonical_ipv4(host_str) {
        return RedirectError.SsrfBlockedIp;
    }

    return RedirectError.None;
}
