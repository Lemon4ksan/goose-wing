// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 8470 0-RTT Early Data Anti-Replay Guard and HTTP 425 (Too Early) Recovery.
// - Protects state-mutating requests from network replay attacks during TLS 1.3 / QUIC 0-RTT handshakes
// - Signals `Early-Data: 1` header per RFC 8470 Section 5.1
// - Detects HTTP 425 (Too Early) and triggers automatic transparent safe retry over 1-RTT
// ============================================================================
// 0-RTT Early Data Replay Guard (client/replay_guard.goose, RFC 8470)
// ----------------------------------------------------------------------------
//   request method -> evaluate_early_data_request -> Allow | RejectMutating
//     -> append_early_data_header ("Early-Data: 1")
//   response 425 -> evaluate_early_data_response -> RetryOn1Rtt
//
// Usage:
//   let dec = client::evaluate_early_data_request("GET");
// ============================================================================
namespace wing_client;

import std;
import core;
import rfc.http;

namespace rfc = wing_rfc;

// EarlyDataDecision reports whether a request may be sent in TLS 1.3 / QUIC 0-RTT
// early data or must be retried over 1-RTT after HTTP 425 (RFC 8470).
// `evaluate_early_data_request` returns only `Allow` or `RejectMutating`;
// `evaluate_early_data_response` returns only `Allow` or `RetryOn1Rtt`.
enum EarlyDataDecision {
    // Request may proceed in 0-RTT (`GET`, `HEAD`, `OPTIONS`, `TRACE` case-insensitive,
    // uppercase `QUERY`, or any method when `allow_mutating_override` is true), or the
    // response did not require a 1-RTT retry.
    Allow,
    // Non-safe method rejected for 0-RTT because of replay risk; wait for a 1-RTT
    // handshake before sending.
    RejectMutating,
    // Server returned HTTP 425 Too Early for a request sent with early data; retry the
    // request over a full 1-RTT connection.
    RetryOn1Rtt,
}

// Inspects outbound request for 0-RTT early data eligibility.
fn evaluate_early_data_request(method: const u8[:], allow_mutating_override: bool = false) -> EarlyDataDecision {
    if rfc::is_safe_http_method(method) || rfc::is_safe_for_early_data(method) || allow_mutating_override {
        return EarlyDataDecision.Allow;
    }
    return EarlyDataDecision.RejectMutating;
}

// Evaluates response status to determine if 425 Too Early recovery retry is required.
fn evaluate_early_data_response(status_code: u16, was_sent_early: bool) -> EarlyDataDecision {
    if was_sent_early && status_code == rfc::STATUS_TOO_EARLY {
        return EarlyDataDecision.RetryOn1Rtt;
    }
    return EarlyDataDecision.Allow;
}

// RFC 8470 Section 5.1: The Early-Data Header Field - Appends `Early-Data: 1\r\n` with capacity check.
fn append_early_data_header<B>(out: B&) -> bool {
    return out.try_append("Early-Data: 1\r\n");
}
