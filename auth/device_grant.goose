// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// OAuth 2.0 Device Authorization Grant helpers (RFC 8628).
// ============================================================================
// OAuth 2.0 Device Grant Flow (auth/device_grant.goose, RFC 8628)
// ----------------------------------------------------------------------------
//   auth request  -> build_device_auth_request_form
//   auth response -> parse_device_auth_response -> DeviceAuthResponse
//   poll loop     -> build_device_token_poll_form / parse_device_poll_{response,error}
//                    -> step_device_poll_interval (+5s on SlowDown)
//
// Usage:
//   let resp, ok = auth::parse_device_auth_response(raw_json);
//   let next_sec, keep = auth::step_device_poll_interval(status, resp.interval_sec, 60);
// ============================================================================
namespace wing_auth;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import json;
import core;
import rfc.http;
import .types;
import .internal;
import .oauth_internal;

namespace auth_internal = wing_auth_internal;
namespace core = wing_core;
namespace rfc = wing_rfc;

// RFC 8628 Section 3.2: Device Authorization Response - parses response JSON fields.
//
// Example:
//   raw_json = "{\"device_code\":\"dc1\",\"user_code\":\"uc1\",\"verification_uri\":\"https://ex.com\",\"expires_in\":600}"
//   returns: DeviceAuthResponse { device_code: "dc1", ... }, ok = true
fn parse_device_auth_response(raw_json: const u8[:]) -> DeviceAuthResponse, bool {
    var resp = DeviceAuthResponse { .. };
    var reader = json::reader(raw_json);
    guard json::peek(reader) == '{' else { return DeviceAuthResponse { .. }, false; }

    var seen_mask: u32 = 0;
    var had_err = false;
    auth_internal::each_json_member(reader) { key =>
        auth_internal::parse_device_auth_field(key, reader, resp, seen_mask, had_err);
    };

    guard json::finish(reader) && !had_err && (seen_mask & 23) == 23 else {
        return DeviceAuthResponse { .. }, false;
    }
    guard auth_internal::is_valid_device_verification_uri(resp.verification_uri[..]) else {
        return DeviceAuthResponse { .. }, false;
    }
    if resp.verification_uri_complete.len > 0 {
        guard auth_internal::is_valid_device_verification_uri(resp.verification_uri_complete[..]) else {
            return DeviceAuthResponse { .. }, false;
        }
    }
    return resp, true;
}

// RFC 8628 Section 3.5: Device Access Token Response - steps polling backoff by status.
fn step_device_poll_interval(
    status:               DevicePollStatus,
    current_interval_sec: i64,
    max_backoff_sec:      i64,
) -> i64, bool {
    let base = max(current_interval_sec, rfc::DEFAULT_DEVICE_POLL_INTERVAL_SEC);
    let ceiling = max(max_backoff_sec, rfc::DEFAULT_DEVICE_POLL_INTERVAL_SEC);
    match status {
        AuthorizationPending => { return min(base, ceiling), true; },
        SlowDown => { return min(goose_core::add_sat_i64(base, rfc::DEVICE_SLOW_DOWN_INCREMENT_SEC), ceiling), true; },
        TransportError => { return min(goose_core::add_sat_i64(base, base), ceiling), true; },
        Granted => { return current_interval_sec, false; },
        AccessDenied => { return current_interval_sec, false; },
        ExpiredToken => { return current_interval_sec, false; },
    }
}

// RFC 8628 Section 3.1: Device Authorization Request - encodes `client_id` and optional `scope`
// as an `application/x-www-form-urlencoded` POST body into `out`.
//
// Example:
//   client_id = "app1", scope = "openid profile"
//   returns: true, out = "client_id=app1&scope=openid+profile"
fn build_device_auth_request_form<B>(
    client_id: const u8[:],
    out:       B&,
    scope:     const u8[:] = "",
) -> bool {
    guard client_id.len > 0 && auth_internal::is_valid_basic_auth_credential(client_id) else { return false; }
    if scope.len > 0 {
        guard auth_internal::is_valid_basic_auth_credential(scope) else { return false; }
    }
    var committed = false;
    defer if !committed { out.resize(0); };
    out.clear();
    guard out.try_append("client_id=") && auth_internal::append_form_urlencoded(client_id, out) else {
        return false;
    }
    if scope.len > 0 {
        guard out.try_append("&scope=") && auth_internal::append_form_urlencoded(scope, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// RFC 8628 Section 3.4: Device Access Token Request - encodes the device_code poll POST body into `out`.
//
// Example:
//   client_id = "app1", device_code = "dc1"
//   returns: true, out = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=dc1&client_id=app1"
fn build_device_token_poll_form<B>(
    client_id:   const u8[:],
    device_code: const u8[:],
    out:         B&,
) -> bool {
    guard client_id.len > 0 && device_code.len > 0 else { return false; }
    guard auth_internal::is_valid_basic_auth_credential(client_id)
        && auth_internal::is_valid_basic_auth_credential(device_code) else {
        return false;
    }
    var committed = false;
    defer if !committed { out.resize(0); };
    out.clear();
    guard out.try_append("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code") else {
        return false;
    }
    guard out.try_append("&device_code=") && auth_internal::append_form_urlencoded(device_code, out) else {
        return false;
    }
    guard out.try_append("&client_id=") && auth_internal::append_form_urlencoded(client_id, out) else {
        return false;
    }
    committed = true;
    return true;
}

// RFC 8628 Section 3.5: Device Access Token Response - maps device polling error codes.
// Fails closed with `ok = false` on unrecognized error codes.
//
// Example:
//   error_code = "slow_down"
//   returns: DevicePollStatus.SlowDown, ok = true
fn parse_device_poll_error(error_code: const u8[:]) -> DevicePollStatus, bool {
    if error_code == "authorization_pending" { return DevicePollStatus.AuthorizationPending, true; }
    if error_code == "slow_down" { return DevicePollStatus.SlowDown, true; }
    if error_code == "access_denied" { return DevicePollStatus.AccessDenied, true; }
    if error_code == "expired_token" { return DevicePollStatus.ExpiredToken, true; }
    return DevicePollStatus.TransportError, false;
}

// RFC 8628 Section 3.5: Device Access Token Response - parses either an issued token payload
// or a polling error JSON payload (`authorization_pending`, `slow_down`, `access_denied`, `expired_token`).
//
// Example:
//   raw_json = "{\"error\":\"authorization_pending\"}"
//   returns: DeviceTokenResponse { status: DevicePollStatus.AuthorizationPending, .. }, ok = true
fn parse_device_poll_response(raw_json: const u8[:]) -> DeviceTokenResponse, bool {
    var resp = DeviceTokenResponse { .. };
    var ok_ret = false;
    defer if !ok_ret {
        core::secure_zeroize_slice(resp.access_token[..]);
        core::secure_zeroize_slice(resp.refresh_token[..]);
    };

    var reader = json::reader(raw_json);
    guard json::peek(reader) == '{' else { return DeviceTokenResponse { .. }, false; }

    var seen_mask: u32 = 0;
    var had_err = false;
    auth_internal::each_json_member(reader) { key =>
        auth_internal::parse_device_token_field(key, reader, resp, seen_mask, had_err);
    };
    guard json::finish(reader) && !had_err else { return DeviceTokenResponse { .. }, false; }

    if (seen_mask & 32) != 0 {
        guard (seen_mask & 1) == 0 else { return DeviceTokenResponse { .. }, false; }
        let err_status, ok_err = parse_device_poll_error(resp.error[..]);
        guard ok_err else { return DeviceTokenResponse { .. }, false; }
        resp.status = err_status;
        ok_ret = true;
        return resp, true;
    }

    guard (seen_mask & 3) == 3 && resp.access_token.len > 0 && resp.token_type.len > 0 else {
        return DeviceTokenResponse { .. }, false;
    }
    resp.status = DevicePollStatus.Granted;
    ok_ret = true;
    return resp, true;
}
