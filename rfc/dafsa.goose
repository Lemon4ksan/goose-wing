// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Mozilla PSL DAFSA Delegate (RFC 6265 / Public Suffix List) ===
//
// Module map:
//   psl.goose -> dafsa_find_public_suffix -> core::dafsa_find_public_suffix
//   (direct)  -> dafsa_lookup_string      -> core::dafsa_lookup_string
//
// Usage:
//   let sfx, hit, icann, exc = rfc_internal::dafsa_find_public_suffix("sub.www.ck");

// Public Suffix List (Mozilla PSL) DAFSA flags and delegates to the canonical
// full-list DAFSA engine in `wing_core` (`core/url/psl_dafsa.goose`).
namespace wing_rfc_internal;

import std;
import core;

namespace core = wing_core;

const PSL_DAFSA_FLAG_EXCEPTION: i32 = core::PSL_DAFSA_FLAG_EXCEPTION;
const PSL_DAFSA_FLAG_WILDCARD:  i32 = core::PSL_DAFSA_FLAG_WILDCARD;
const PSL_DAFSA_FLAG_PRIVATE:   i32 = core::PSL_DAFSA_FLAG_PRIVATE;

// Evaluates the full Mozilla PSL DAFSA for `key` after DNS label-length validation.
//
// Example:
//   key = "com.mx" -> returns (0, true)
fn dafsa_lookup_string(key: const u8[:]) -> i32, bool {
    guard key.len > 0 && key.len <= 253 else {
        return 0, false;
    }
    return core::dafsa_lookup_string(key);
}

// Evaluates candidate suffixes of `norm` against the full Mozilla PSL DAFSA.
// Returns `(suffix_slice, matched, is_icann, is_exception)`.
//
// Example:
//   norm = "sub.www.ck" -> returns "ck", true, true, true
fn dafsa_find_public_suffix(norm: const u8[:]) -> const u8[:], bool, bool, bool {
    guard norm.len > 0 && norm.len <= 253 else {
        return norm[0..0], false, false, false;
    }
    return core::dafsa_find_public_suffix(norm);
}
