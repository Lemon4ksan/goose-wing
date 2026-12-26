// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 6797 HTTP Strict Transport Security (HSTS) & Automated Protocol Upgrade Engine.
// Supports:
// - `Strict-Transport-Security` response header parsing (max-age, includeSubDomains, preload)
// - Dynamic HSTS Host Cache with TTL expiration and deletion (max-age=0)
// - Embedded static Chromium/IETF Preload List (top secure domains & .dev / .app HSTS TLDs)
// - Pre-flight transparent URL upgrade (rewriting http:// to https:// before network dispatch)
// - RFC 6797 Section 8.1 transport security constraint (insecure HTTP HSTS rejection)
// === HSTS Engine & Preload Cache (http/hsts.goose, RFC 6797) ===
//
//   Strict-Transport-Security -> parse_hsts_header -> HstsCache
//   http:// URL -> is_hsts_host -> hsts_upgrade_url -> https:// URL
//   persistence -> save_hsts_cache / load_hsts_cache
//
// Usage:
//   let d, ok = http::parse_hsts_header("max-age=31536000; includeSubDomains");
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import .mime;
import http.hsts_nvs_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;

// ---- HSTS Directive Model ------------------------------------------------

struct HstsDirective {
    max_age_sec:        i64  = 0,
    include_subdomains: bool = false,
    preload:            bool = false,
    valid:              bool = false,
}

// ---- Header Parsing (RFC 6797 Section 6.1) -------------------------------

// Parses `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
//
// Example:
//   raw = "max-age=31536000; includeSubDomains"
//   returns: d with max_age_sec=31536000, include_subdomains=true, ok = true
// Defense(hsts-strict-upgrade): Splits directives outside quotes, checks unique extensions,
// lowercases scheme via core::parse_url on upgrade, and trims CRLF on cache lines.
fn parse_hsts_header(raw: const u8[:]) -> HstsDirective, bool {
    var d = HstsDirective { .. };
    guard raw.len > 0 else { return d, false; }

    var seen_ext: u8[..64][..16] = [];
    var rem = raw;
    while rem.len > 0 {
        let semi_idx = rem.find_unquoted_byte(';');
        guard semi_idx >= 0 && semi_idx <= rem.len else { break; }
        let part = rem[..semi_idx].trim_lws();
        rem = if semi_idx < rem.len { rem[semi_idx + 1..] } else { rem[..0] };
        guard part.len > 0 else { continue; }
        guard http_internal::apply_hsts_directive(d, seen_ext, part) else {
            return HstsDirective { .. }, false;
        }
    }

    guard d.valid else { return HstsDirective { .. }, false; }
    return d, true;
}

// ---- HSTS Cache & Preload List -------------------------------------------

const HSTS_CACHE_CAPACITY:   i64 = 256;
const HSTS_HOST_ARENA_BYTES: i64 = 8192;

struct HstsEntry {
    expiry_epoch_sec:   i64  = 0,
    host_off:           u16  = 0,
    host_len:           u16  = 0,
    include_subdomains: bool = false,
    is_preload:         bool = false,
    valid:              bool = false,
}

struct HstsCache {
    entries:             HstsEntry[..256] = [],
    host_hashes:         u32[..256]       = [],
    host_arena:          u8[..8192]       = [],
    enable_preload_list: bool             = true,
}

// Returns the hostname slice stored for `entry` inside `cache.host_arena`.
inline fn hsts_entry_host(cache: const HstsCache&, entry: const HstsEntry&) -> const u8[:] {
    let off = entry.host_off as i64;
    let end = off + entry.host_len;
    guard off >= 0 && end >= off && end <= cache.host_arena.len else { return ""; }
    return cache.host_arena[off..end];
}

// Counts active unexpired dynamic HSTS entries currently stored in `cache`.
fn hsts_active_count(cache: const HstsCache&, now_sec: i64) -> i64 {
    var active: i64 = 0;
    for &entry in cache.entries {
        if entry.valid && entry.expiry_epoch_sec >= now_sec {
            active += 1;
        }
    }
    return active;
}

const HSTS_PRELOAD_TLDS: const u8[:][30] = [
    ".dev", ".app", ".page", ".bank", ".insurance", ".chrome",
    ".gle", ".gmail", ".goog", ".google", ".hangouts", ".nexus",
    ".play", ".search", ".youtube", ".android", ".fly", ".foo",
    ".meet", ".new", ".phd", ".prof", ".rsvp", ".day",
    ".boo", ".dad", ".esq", ".mov", ".zip", ".ing",
];

const HSTS_PRELOAD_DOMAINS: const u8[:][64] = [
    "google.com", "github.com", "paypal.com", "bankofamerica.com",
    "cloudflare.com", "wikipedia.org", "stripe.com", "facebook.com",
    "twitter.com", "x.com", "apple.com", "microsoft.com",
    "amazon.com", "linkedin.com", "dropbox.com", "slack.com",
    "discord.com", "zoom.us", "notion.so", "figma.com",
    "gitlab.com", "bitbucket.org", "npmjs.com", "pypi.org",
    "crates.io", "golang.org", "rust-lang.org", "python.org",
    "mozilla.org", "eff.org", "torproject.org", "signal.org",
    "proton.me", "protonmail.com", "fastmail.com", "tutanota.com",
    "1password.com", "bitwarden.com", "lastpass.com", "dashlane.com",
    "chase.com", "wellsfargo.com", "citibank.com", "americanexpress.com",
    "capitalone.com", "hsbc.com", "barclays.co.uk", "revolut.com",
    "wise.com", "coinbase.com", "binance.com", "kraken.com",
    "vercel.com", "netlify.com", "heroku.com", "digitalocean.com",
    "linode.com", "vultr.com", "render.com", "fly.io",
    "supabase.com", "planetscale.com", "tailscale.com", "wireguard.com",
];

// Queries if hostname is a Known HSTS Host
fn is_hsts_host(cache: const HstsCache&, hostname: const u8[:], now_sec: i64) -> bool {
    let clean = hostname.trim_end_byte('.');
    guard clean.len > 0 else { return false; }
    // RFC 6797 Section 8.1.1: An HSTS Host MUST NOT be an IP address literal
    guard !url::is_ip_address_literal(clean) && !http_internal::is_localhost_hsts_exempt(clean) else { return false; }

    // 1. Check dynamic cache
    let host_hash = http_internal::hsts_hash_host_lower(clean);
    for &entry, i in cache.entries {
        let h_i = if i < cache.host_hashes.len { cache.host_hashes[i] } else { 0 };
        if http_internal::entry_matches_hsts(cache, entry, h_i, clean, host_hash, now_sec) {
            return true;
        }
    }

    // 2. Check static preload list
    if cache.enable_preload_list {
        let preloaded, _ = http_internal::is_static_preloaded_host(clean);
        return preloaded;
    }

    return false;
}

// Ingests a validated Strict-Transport-Security header into the HSTS cache
// RFC 6797 Section 8.1: Must ONLY be called for secure HTTPS connections!
fn hsts_cache_update(
    cache:      HstsCache&,
    hostname:   const u8[:],
    raw_header: const u8[:],
    now_sec:    i64,
) -> bool {
    let clean = hostname.trim_end_byte('.');
    guard http_internal::is_valid_hsts_hostname(clean) else { return false; }

    let dir, ok_d = parse_hsts_header(raw_header);
    guard ok_d else { return false; }

    let existing_idx = http_internal::find_hsts_entry_index(cache, clean);

    // RFC 6797 Section 6.1.1: max-age=0 signals deletion of known HSTS host
    if dir.max_age_sec == 0 {
        if existing_idx >= 0 && existing_idx < cache.entries.len {
            cache.entries[existing_idx].valid = false;
        }
        return true;
    }

    let expiry = goose_core::add_sat_i64(now_sec, dir.max_age_sec);

    // Update existing entry
    if existing_idx >= 0 && existing_idx < cache.entries.len {
        cache.entries[existing_idx].expiry_epoch_sec = expiry;
        cache.entries[existing_idx].include_subdomains = dir.include_subdomains;
        cache.entries[existing_idx].is_preload = dir.preload;
        return true;
    }

    // Insert new entry
    let meta = HstsEntry {
        expiry_epoch_sec:   expiry,
        include_subdomains: dir.include_subdomains,
        is_preload:         dir.preload,
        valid:              true,
        ..
    };
    http_internal::store_hsts_entry(cache, clean, meta, now_sec);
    return true;
}

// ---- HSTS Cache Persistence (RFC 6797 Section 5.3) ------------------------

// Serializes active unexpired dynamic HSTS entries into tab-separated lines.
fn save_hsts_cache<B>(cache: const HstsCache&, now_sec: i64, out: B&) -> i64 {
    var saved: i64 = 0;
    for &entry in cache.entries {
        if entry.valid && entry.expiry_epoch_sec >= now_sec {
            if http_internal::format_hsts_cache_line(cache, entry, out) {
                saved += 1;
            }
        }
    }
    return saved;
}

// Deserializes persisted HSTS entries into `cache`, skipping expired or invalid hosts.
fn load_hsts_cache(cache: HstsCache&, data: const u8[:], now_sec: i64) -> i64 {
    guard data.len > 0 else { return 0; }
    var loaded: i64 = 0;
    var tok = goose_core::make_byte_tokenizer(data, '\n');
    loop {
        let line, ok = tok.token_next();
        guard ok else { break; }
        var host_buf: u8[..256] = [];
        let meta, entry_ok = http_internal::parse_hsts_cache_line(line, now_sec, host_buf);
        if entry_ok {
            http_internal::upsert_hsts_entry(cache, host_buf[..], meta, now_sec);
            loaded += 1;
        }
    }
    return loaded;
}

// ---- Automated URL Upgrade Engine (RFC 6797 Section 8.3) ------------------

// Splits an `http://` URL into `(host, port, path_and_query, ok)`.
//
// Example:
//   raw_url = "http://user@example.com:8080/api?q=1"
//   returns: host = "example.com", port = "8080", rem = "/api?q=1", ok = true
fn split_http_url(raw_url: const u8[:]) -> const u8[:], const u8[:], const u8[:], bool {
    guard raw_url.len >= 7 else { return "", "", "", false; }
    guard raw_url.starts_with_fold("http://") else { return "", "", "", false; }

    let auth_end = http_internal::find_authority_end(raw_url);
    guard auth_end >= 7 && auth_end <= raw_url.len else { return "", "", "", false; }
    let auth = raw_url[7..auth_end];
    let _, host, port, ok = http_internal::split_authority_components(auth);
    guard ok else { return "", "", "", false; }
    let rem = if auth_end < raw_url.len { raw_url[auth_end..] } else { "" };
    return host, port, rem, true;
}

// Automatically upgrades `http://` URL to `https://` if the host is a Known HSTS Host.
// Returns true if URL was upgraded, false if left unchanged or output buffer capacity exceeded.
fn hsts_upgrade_url<B>(
    cache:   const HstsCache&,
    raw_url: const u8[:],
    now_sec: i64,
    out_url: B&,
) -> bool {
    let parsed, err = url::parse(raw_url);
    guard err == url::ParseError.None && parsed.valid && !parsed.has_opaque_path else {
        return false;
    }
    guard parsed.scheme() == "http" && parsed.href.len >= 7 && goose_core::starts_with(parsed.href[..], "http://") else {
        return false;
    }
    let host = parsed.hostname();
    guard host.len > 0 && is_hsts_host(cache, host, now_sec) else { return false; }

    let href = parsed.href[..];
    guard href.len >= 7 else { return false; }
    let rest = href[7..];

    out_url.clear();
    var committed = false;
    defer if !committed { out_url.clear(); };
    guard out_url.try_append("https://") && out_url.try_append(rest) else {
        return false;
    }
    committed = true;
    return true;
}
