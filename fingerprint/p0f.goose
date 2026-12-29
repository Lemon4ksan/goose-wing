// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === p0f v3 TCP SYN Fingerprinting ===
//
// Parser, formatter, matcher, and OS socket option mapper (RFC 793, RFC 2018, RFC 7323).
//
// Flow:
//   presets / custom_p0f_signature -> P0fSignature -> format_p0f / to_socket_opts
//   raw signature string           -> parse_p0f    -> match_p0f(actual, target)
//   Delegates field codecs and quirk lookup to fingerprint/p0f_internal.goose.
//
// Usage:
//   let sig = fingerprint::wing_p0f_signature();
//   let text = fingerprint::format_p0f(sig);
//   let parsed, ok = fingerprint::parse_p0f(text[..]);
namespace wing_fingerprint;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .types;
import .p0f_internal;

namespace core = wing_core;
namespace fingerprint_internal = wing_fingerprint_internal;

// ---- Authentic Wing TCP SYN Signature --------------------------------------

// Constructs the authentic Wing TCP SYN profile:
// Format string: "*:64:0:*:mss*20,10:mss,sok,ts,nop,ws:df,id+:0"
fn wing_p0f_signature() -> P0fSignature {
    var sig = P0fSignature {
        ip_version:    0,
        ttl:           64,
        has_ttl_minus: false,
        ip_opt_len:    0,
        mss:           -1,
        window_type:   P0fWindowType.Mss,
        window_size:   20,
        window_scale:  10,
        options:       [],
        quirks: P0fQuirks {
            df:      true,
            id_plus: true,
            ..
        },
        payload: [],
    };
    let opts: P0fTcpOption[5] = [
        P0fTcpOption.Mss, P0fTcpOption.Sok, P0fTcpOption.Ts, P0fTcpOption.Nop, P0fTcpOption.Ws,
    ];
    for o in opts {
        let _ = sig.options.try_push(o);
    }
    let _ = sig.payload.try_set("0");
    return sig;
}

// Constructs a Windows 10/11 TCP SYN signature for Chrome/Firefox presets:
// Format string: "*:128:0:*:64240,8:mss,nop,ws,nop,nop,sok:df,id+:0"
fn windows_p0f_signature() -> P0fSignature {
    var sig = P0fSignature {
        ip_version:    0,
        ttl:           128,
        has_ttl_minus: false,
        ip_opt_len:    0,
        mss:           -1,
        window_type:   P0fWindowType.Normal,
        window_size:   64240,
        window_scale:  8,
        options:       [],
        quirks: P0fQuirks {
            df:      true,
            id_plus: true,
            ..
        },
        payload: [],
    };
    let opts: P0fTcpOption[6] = [
        P0fTcpOption.Mss, P0fTcpOption.Nop, P0fTcpOption.Ws,
        P0fTcpOption.Nop, P0fTcpOption.Nop, P0fTcpOption.Sok,
    ];
    for o in opts {
        let _ = sig.options.try_push(o);
    }
    let _ = sig.payload.try_set("0");
    return sig;
}

// Constructs a macOS/Darwin TCP SYN signature for Safari presets:
// Format string: "*:64:0:*:65535,6:mss,nop,ws,nop,nop,ts,sok,eol+1:df,id+:0"
fn darwin_p0f_signature() -> P0fSignature {
    var sig = P0fSignature {
        ip_version:    0,
        ttl:           64,
        has_ttl_minus: false,
        ip_opt_len:    0,
        mss:           -1,
        window_type:   P0fWindowType.Normal,
        window_size:   65535,
        window_scale:  6,
        options:       [],
        quirks: P0fQuirks {
            df:      true,
            id_plus: true,
            ..
        },
        payload: [],
    };
    let opts: P0fTcpOption[8] = [
        P0fTcpOption.Mss, P0fTcpOption.Nop, P0fTcpOption.Ws, P0fTcpOption.Nop,
        P0fTcpOption.Nop, P0fTcpOption.Ts, P0fTcpOption.Sok, P0fTcpOption.Eol,
    ];
    for o in opts {
        let _ = sig.options.try_push(o);
    }
    let _ = sig.payload.try_set("0");
    return sig;
}

// Constructs a blank custom p0f signature for user customization.
fn custom_p0f_signature(
    ip_version:    u8            = 0,
    ttl:           u8            = 64,
    has_ttl_minus: bool          = false,
    mss:           i32           = -1,
    window_type:   P0fWindowType = P0fWindowType.Mss,
    window_size:   i32           = 20,
    window_scale:  i16           = 10,
) -> P0fSignature {
    return P0fSignature {
        ip_version:    ip_version,
        ttl:           ttl,
        has_ttl_minus: has_ttl_minus,
        ip_opt_len:    0,
        mss:           mss,
        window_type:   window_type,
        window_size:   window_size,
        window_scale:  window_scale,
        options:       [],
        quirks:        P0fQuirks { .. },
        payload:       [],
    };
}

// ---- Signature Formatting & Parsing ----------------------------------------

// Formats a p0f signature structure into the standard 8-field p0f v3 string.
fn format_p0f(sig: const P0fSignature&) -> u8[..256] {
    var out: u8[..256] = [];

    if sig.ip_version == 4 {
        out.push('4');
    } else if sig.ip_version == 6 {
        out.push('6');
    } else {
        out.push('*');
    }
    out.push(':');

    sig.ttl.format_u32_dec(out);
    if sig.has_ttl_minus {
        out.push('-');
    }
    out.push(':');

    sig.ip_opt_len.format_u32_dec(out);
    out.push(':');

    if sig.mss == -1 || sig.mss < 0 {
        out.push('*');
    } else {
        sig.mss.format_i64_dec(out);
    }
    out.push(':');

    fingerprint_internal::append_p0f_window(sig, out);
    out.push(':');

    fingerprint_internal::append_p0f_options(sig.options[..], out);
    out.push(':');

    fingerprint_internal::append_p0f_quirks(sig.quirks, out);
    out.push(':');

    out.append(sig.payload[..]);
    return out;
}

// Parses an 8-field p0f v3 signature string without dynamic heap allocations.
//
// Example:
//   raw = "4:64:0:1460:mss*10,0:mss,sok,ts,nop,ws:df,id+:0"
//   returns: sig = P0fSignature { .. }, ok = true
fn parse_p0f(raw: const u8[:]) -> P0fSignature, bool {
    var dummy = P0fSignature { .. };
    guard raw.len > 0 else { return dummy, false; }

    var colons: i64[..8] = [];
    guard fingerprint_internal::parse_p0f_colons(raw, colons) else { return dummy, false; }
    guard colons.len == 7 else { return dummy, false; }
    let c0 = colons[0];
    let c1 = colons[1];
    let c2 = colons[2];
    let c3 = colons[3];
    let c4 = colons[4];
    let c5 = colons[5];
    let c6 = colons[6];
    guard c0 >= 0 && c0 < raw.len && c1 >= 0 && c1 < raw.len && c2 >= 0 && c2 < raw.len else {
        return dummy, false;
    }
    guard c3 >= 0 && c3 < raw.len && c4 >= 0 && c4 < raw.len && c5 >= 0 && c5 < raw.len else {
        return dummy, false;
    }
    guard c6 >= 0 && c6 < raw.len else { return dummy, false; }
    let s1 = c0 + 1;
    let s2 = c1 + 1;
    let s3 = c2 + 1;
    let s4 = c3 + 1;
    let s5 = c4 + 1;
    let s6 = c5 + 1;
    let s7 = c6 + 1;
    guard s1 >= 0 && s1 <= c1 && s2 >= 0 && s2 <= c2 && s3 >= 0 && s3 <= c3 else {
        return dummy, false;
    }
    guard s4 >= 0 && s4 <= c4 && s5 >= 0 && s5 <= c5 && s6 >= 0 && s6 <= c6 else {
        return dummy, false;
    }
    guard s7 >= 0 && s7 <= raw.len else { return dummy, false; }

    let f0 = raw[..c0];
    let f1 = raw[s1..c1];
    let f2 = raw[s2..c2];
    let f3 = raw[s3..c3];
    let f4 = raw[s4..c4];
    let f5 = raw[s5..c5];
    let f6 = raw[s6..c6];
    let f7 = raw[s7..];

    var sig = P0fSignature {
        ip_version:    0,
        ttl:           64,
        has_ttl_minus: false,
        ip_opt_len:    0,
        mss:           -1,
        window_type:   P0fWindowType.Normal,
        window_size:   0,
        window_scale:  0,
        options:       [],
        quirks:        P0fQuirks { .. },
        payload:       [],
    };

    guard fingerprint_internal::parse_p0f_header_fields(f0, f1, f2, f3, sig) else {
        return dummy, false;
    }
    guard fingerprint_internal::parse_p0f_window(f4, sig) else { return dummy, false; }
    guard fingerprint_internal::parse_p0f_options_field(f5, sig) else { return dummy, false; }
    guard fingerprint_internal::parse_p0f_quirks_field(f6, sig) else { return dummy, false; }
    guard (f7 == "0" || f7 == "+" || f7 == "*") && sig.payload.try_set(f7) else {
        return dummy, false;
    }

    return sig, true;
}

// ---- Pattern Matching ------------------------------------------------------

// Matches an observed TCP SYN signature against a target pattern signature.
// Supports wildcards ('*', '64-', '*,-1', mss/mtu multipliers).
fn match_p0f(actual: const P0fSignature&, target: const P0fSignature&) -> bool {
    guard target.ip_version == 0 || actual.ip_version == 0
        || actual.ip_version == target.ip_version else {
        return false;
    }
    guard fingerprint_internal::match_p0f_ttl(actual, target) else { return false; }
    guard actual.ip_opt_len == target.ip_opt_len else { return false; }
    guard target.mss == -1 || (actual.mss != -1 && actual.mss == target.mss) else { return false; }
    guard target.window_scale == -1 || actual.window_scale == target.window_scale else { return false; }
    guard fingerprint_internal::match_p0f_window(actual, target) else { return false; }
    guard actual.options[..] == target.options[..] else { return false; }
    guard actual.quirks == target.quirks else { return false; }
    guard target.payload[..] == "*" || actual.payload[..] == target.payload[..] else { return false; }
    return true;
}

// ---- Builder Helpers & Socket Option Extraction ----------------------------

// Appends a TCP option to the signature, returning `false` if at capacity (16 options).
fn push_option(sig: P0fSignature&, opt: P0fTcpOption) -> bool {
    return sig.options.try_push(opt);
}

// Sets a quirk by token name, returning `false` if `quirk_name` is unknown.
fn set_quirk(sig: P0fSignature&, quirk_name: const u8[:], enabled: bool) -> bool {
    return fingerprint_internal::apply_quirk(sig.quirks, quirk_name, enabled);
}

// Checks whether a quirk by token name is set.
fn has_quirk(sig: const P0fSignature&, quirk_name: const u8[:]) -> bool {
    let idx, ok = fingerprint_internal::quirk_index(quirk_name);
    guard ok else { return false; }
    let flags = fingerprint_internal::quirks_flags(sig.quirks);
    guard idx >= 0 && idx < flags.len else { return false; }
    return flags[idx];
}

// Converts a p0f signature into concrete OS socket options (IP_TTL, IP_DONTFRAGMENT, SO_RCVBUF).
fn to_socket_opts(sig: const P0fSignature&, base_mss: i32 = 1460) -> P0fSocketOpts {
    var opts = P0fSocketOpts {
        ttl:                 sig.ttl,
        dont_fragment:       sig.quirks.df,
        receive_buffer_size: 262144,
    };
    let eff_mss = (if sig.mss == -1 || sig.mss <= 0 { max(base_mss, 0) } else { sig.mss }) as u64;

    match sig.window_type {
        Normal => {
            if sig.window_size > 0 {
                opts.receive_buffer_size = sig.window_size;
            }
        },
        Mss => {
            let prod = goose_core::mul_sat_u64(eff_mss, max(sig.window_size, 0) as u64);
            opts.receive_buffer_size = min(prod, 2147483647) as i32;
        },
        Mtu => {
            let hdr_len: u64 = if sig.ip_version == 6 { 60 } else { 40 };
            let mtu = goose_core::add_sat_u64(eff_mss, hdr_len);
            let prod = goose_core::mul_sat_u64(mtu, max(sig.window_size, 0) as u64);
            opts.receive_buffer_size = min(prod, 2147483647) as i32;
        },
        _ => {},
    }

    return opts;
}

// Exports a full TCP wire-shaping configuration from a p0f signature.
fn to_tcp_wire_config(sig: const P0fSignature&, base_mss: i32 = 1460) -> TcpWireConfig {
    let sock = to_socket_opts(sig, base_mss);
    let eff_mss = if sig.mss == -1 || sig.mss <= 0 { max(base_mss, 0) } else { sig.mss };
    return TcpWireConfig {
        ip_version:          sig.ip_version,
        ttl:                 sock.ttl,
        dont_fragment:       sock.dont_fragment,
        mss:                 eff_mss,
        window_size:         sock.receive_buffer_size,
        window_scale:        sig.window_scale,
        receive_buffer_size: sock.receive_buffer_size,
        ecn:                 sig.quirks.ecn,
        options:             copy(sig.options),
        quirks:              sig.quirks,
        tcp_nodelay:         true,
        tcp_keepalive:       true,
    };
}
