// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9116: A File Format to Aid in Security Vulnerability Disclosure (security.txt).
// Zero-heap parser, validator, and formatter for /.well-known/security.txt.
// === security.txt Codec (http/security_txt.goose, RFC 9116) ===
//
//   path check -> is_security_txt_path
//   document <-> parse_security_txt / format_security_txt -> SecurityTxt
//
// Usage:
//   let sec = http::parse_security_txt(raw_doc, now_epoch);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import http.meta_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- error codes -----------------------------------------------------------

const SEC_TXT_OK:                    i32 = 0;
const SEC_TXT_ERR_MISSING_CONTACT:   i32 = 1;
const SEC_TXT_ERR_MISSING_EXPIRES:   i32 = 2;
const SEC_TXT_ERR_DUPLICATE_EXPIRES: i32 = 3;
const SEC_TXT_ERR_INVALID_EXPIRES:   i32 = 4;
const SEC_TXT_ERR_EXPIRED:           i32 = 5;
const SEC_TXT_ERR_INVALID_CANONICAL: i32 = 6;
const SEC_TXT_ERR_EMPTY_VALUE:       i32 = 7;
const SEC_TXT_ERR_INVALID_FIELD:     i32 = 8;

// ---- data structures -------------------------------------------------------

struct SecurityTxt {
    contact:             u8[..256][..8] = [],
    expires:             u8[..64]       = "",
    expires_unix:        i64            = 0,
    encryption:          u8[..256][..4] = [],
    canonical:           u8[..256][..4] = [],
    acknowledgments:     u8[..256][..4] = [],
    policy:              u8[..256][..4] = [],
    hiring:              u8[..256][..4] = [],
    preferred_languages: u8[..64]       = "",
    is_valid:            bool           = false,
    has_contact:         bool           = false,
    has_expires:         bool           = false,
    is_expired:          bool           = false,
    status:              i32            = 0,
}

// Returns whether the request URI path matches the RFC 9116 security.txt location.
fn is_security_txt_path(path: const u8[:]) -> bool {
    return path == rfc::SECURITY_TXT_WELL_KNOWN_PATH || path == rfc::SECURITY_TXT_LEGACY_PATH;
}

// ---- parser implementation -------------------------------------------------

// Parses and validates a security.txt buffer per RFC 9116.
//
// Example:
//   content = "Contact: mailto:sec@example.com\nExpires: 2027-01-01T00:00:00Z\n"
//   returns: sec with status=SEC_TXT_OK, is_valid=true
fn parse_security_txt(content: const u8[:], now_epoch: i64 = 0) -> SecurityTxt {
    var sec = SecurityTxt { .. };
    var tok = goose_core::make_byte_tokenizer(content, '\n');

    loop {
        let line, ok = tok.token_next();
        guard ok else { break; }

        let line_ok = http_internal::parse_security_txt_line(line, now_epoch, sec);
        guard line_ok else { return sec; }
    }

    http_internal::validate_mandatory_security_fields(sec);
    return sec;
}

// ---- formatter implementation ----------------------------------------------

inline fn append_security_txt_line<B>(out: B&, prefix: const u8[:], val: const u8[:]) -> bool {
    guard val.len > 0 && !http_internal::has_security_txt_ctl(val) else { return false; }
    return out.try_append(prefix) && out.try_append(val) && out.try_append("\r\n");
}

inline fn append_security_txt_list<B, A>(out: B&, prefix: const u8[:], items: const A&) -> bool {
    for &item in items {
        guard append_security_txt_line(out, prefix, item[..]) else { return false; }
    }
    return true;
}

// Formats a valid SecurityTxt object into wire text format per RFC 9116.
// Rejects CR, LF, NUL, and control characters and rolls back `out` on capacity overflow.
fn format_security_txt<B>(sec: const SecurityTxt&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard append_security_txt_list(out, "Contact: ", sec.contact) else { return false; }
    if sec.expires.len > 0 {
        guard append_security_txt_line(out, "Expires: ", sec.expires[..]) else { return false; }
    }
    guard append_security_txt_list(out, "Encryption: ", sec.encryption) &&
          append_security_txt_list(out, "Canonical: ", sec.canonical) &&
          append_security_txt_list(out, "Acknowledgments: ", sec.acknowledgments) &&
          append_security_txt_list(out, "Policy: ", sec.policy) &&
          append_security_txt_list(out, "Hiring: ", sec.hiring) else {
        return false;
    }
    if sec.preferred_languages.len > 0 {
        guard append_security_txt_line(out, "Preferred-Languages: ", sec.preferred_languages[..]) else {
            return false;
        }
    }
    committed = true;
    return true;
}
