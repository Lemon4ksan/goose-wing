// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Cookie persistence, SQLite schema generation, batching, and file formats
// (RFC 6265bis Section 5.4, Netscape cookies.txt).
// ============================================================================
// Cookie Persistence & Batch Writer (cookie/store.goose, RFC 6265bis §5.4)
// ----------------------------------------------------------------------------
//   WriteBackBatcher.ops[..256] -> queue_{insert,delete} -> SQLite v24 SQL
//   Serialization: {export,import}_netscape / {export,import}_json
//   Request header: parse_server_cookie_header / get_server_cookie
//
// Usage:
//   var out: u8[..4096] = [];
//   let ok = cookie::export_netscape(jar, out);
// ============================================================================
namespace wing_cookie;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import json;
import .constants;
import .limits;
import .canonical;
import .psl;
import .engine;

namespace cookie = wing_cookie;
namespace cookie_internal = wing_cookie_internal;
namespace core = wing_core;

// ---- chromium sqlite v24 query generator -----------------------------------

// Serializes a CanonicalCookie into a SQLite V24 INSERT OR REPLACE statement.
// Rejects NUL bytes in string fields and rolls back `out` on capacity overflow.
fn generate_sqlite_insert_sql<B>(cookie_val: const CanonicalCookie&, out: B&) -> bool {
    guard cookie_internal::has_valid_sqlite_cookie_fields(cookie_val) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard out.try_append("INSERT OR REPLACE INTO cookies (creation_utc, top_frame_site_key, host_key, name, ")
        && out.try_append("value, encrypted_value, path, expires_utc, is_secure, is_httponly, ")
        && out.try_append("last_access_utc, has_expires, is_persistent, priority, samesite, source_scheme, ")
        && out.try_append("source_port, last_update_utc, source_type, has_cross_site_ancestor) VALUES (")
        && cookie_internal::try_append_i64_dec(cookie_val.creation_utc, out)
        && out.try_append(", ")
        && cookie_internal::append_sql_escaped_string(cookie_val.partition_key[..], out)
        && out.try_append(", ")
        && cookie_internal::append_sqlite_host_key(cookie_val, out)
        && out.try_append(", ")
        && cookie_internal::append_sql_escaped_string(cookie_val.name[..], out)
        && out.try_append(", ")
        && cookie_internal::append_sql_escaped_string(cookie_val.value[..], out)
        && out.try_append(", ")
        && cookie_internal::append_sqlite_encrypted_value(cookie_val.encrypted_value[..], out)
        && out.try_append(", ")
        && cookie_internal::append_sql_escaped_string(cookie_val.path[..], out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(cookie_val.expires_utc, out)
        && cookie_internal::append_sqlite_insert_tail(cookie_val, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Serializes a CanonicalCookie deletion into a SQLite V24 DELETE statement.
// Rejects NUL bytes in string fields and rolls back `out` on capacity overflow.
fn generate_sqlite_delete_sql<B>(cookie_val: const CanonicalCookie&, out: B&) -> bool {
    guard cookie_internal::has_valid_sqlite_cookie_fields(cookie_val) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let scheme_code = cookie_internal::source_scheme_sqlite_code(cookie_val.source_scheme);
    guard out.try_append("DELETE FROM cookies WHERE top_frame_site_key = ")
        && cookie_internal::append_sql_escaped_string(cookie_val.partition_key[..], out)
        && out.try_append(" AND host_key = ")
        && cookie_internal::append_sqlite_host_key(cookie_val, out)
        && out.try_append(" AND name = ")
        && cookie_internal::append_sql_escaped_string(cookie_val.name[..], out)
        && out.try_append(" AND path = ")
        && cookie_internal::append_sql_escaped_string(cookie_val.path[..], out)
        && out.try_append(" AND source_scheme = ")
        && cookie_internal::try_append_i64_dec(scheme_code, out)
        && out.try_append(" AND source_port = ")
        && cookie_internal::try_append_i64_dec(cookie_val.source_port as i64, out)
        && out.try_append(";\n") else {
        return false;
    }
    committed = true;
    return true;
}

// ---- write-back mutation batcher -------------------------------------------

// StoreOpType selects the SQLite statement WriteBackBatcher emits when flushed.
enum StoreOpType {
    // Queues INSERT OR REPLACE for a newly created or updated cookie. If a Delete for the same
    // store key is later queued, both operations cancel each other out.
    InsertOrUpdate,
    // Queues DELETE for a cookie that must be erased from persistent storage. If an InsertOrUpdate
    // for the same key is queued afterward, it replaces the Delete while keeping the Delete out.
    Delete,
}

struct PendingStoreOp {
    op_type: StoreOpType     = StoreOpType.InsertOrUpdate,
    cookie:  CanonicalCookie = CanonicalCookie { .. },
}

// Asynchronous mutation batcher that coalesces pending cookie writes by store key before
// flushing SQLite V24 statements. Use flush to emit SQL text, or drain to hand PendingStoreOp
// records to a custom storage backend.
struct WriteBackBatcher {
    max_batch_size:      i64 = cookie_internal::K_COMMIT_AFTER_BATCH_SIZE, // 256
    commit_interval_ms:  i64 = cookie_internal::K_COMMIT_INTERVAL_MS,      // 30000
    last_commit_ms:      i64 = 0,
    total_committed_ops: i64 = 0,
    total_coalesced_ops: i64 = 0,

    // Fixed-capacity queue to avoid heap allocations.
    ops: PendingStoreOp[..256] = [],
}

// Constructs a WriteBackBatcher initialized at now_ms.
fn new_write_back_batcher(now_ms: i64 = 0) -> WriteBackBatcher {
    return WriteBackBatcher { last_commit_ms: now_ms, .. };
}

fn wing_cookie_internal::queue_store_mutation(
    batcher:        cookie::WriteBackBatcher&,
    operation_type: cookie::StoreOpType,
    cookie_val:     const cookie::CanonicalCookie&,
) -> bool {
    for &op, op_idx in batcher.ops {
        if cookie_internal::are_cookies_store_identical(op.cookie, cookie_val) {
            return cookie_internal::coalesce_store_mutation(batcher, op_idx, operation_type, cookie_val);
        }
    }

    return batcher.ops.try_push(cookie::PendingStoreOp { op_type: operation_type, cookie: cookie_val });
}

// Enqueues a cookie insert or update into batcher, coalescing duplicate keys.
fn queue_insert(batcher: WriteBackBatcher&, cookie_val: const CanonicalCookie&) -> bool {
    return cookie_internal::queue_store_mutation(batcher, StoreOpType.InsertOrUpdate, cookie_val);
}

// Enqueues a cookie delete into batcher, coalescing with queued mutations.
fn queue_delete(batcher: WriteBackBatcher&, cookie_val: const CanonicalCookie&) -> bool {
    return cookie_internal::queue_store_mutation(batcher, StoreOpType.Delete, cookie_val);
}

// Returns true when batcher has reached `max_batch_size` or the `commit_interval_ms` deadline.
fn should_commit(batcher: const WriteBackBatcher&, now_ms: i64) -> bool {
    guard batcher.ops.len > 0 else { return false; }
    if batcher.ops.len >= batcher.max_batch_size { return true; }
    guard now_ms >= batcher.last_commit_ms else { return false; }
    return (now_ms - batcher.last_commit_ms) >= batcher.commit_interval_ms;
}

// Flushes all queued mutations as SQLite V24 statements into `out_sql`.
// Rolls back `out_sql` and preserves `batcher.ops` if serialization fails.
fn flush<B>(batcher: WriteBackBatcher&, now_ms: i64, out_sql: B&) -> i64, bool {
    let op_count = batcher.ops.len;
    guard op_count > 0 else { return 0, true; }
    let saved_len = out_sql.len;
    var committed = false;
    defer if !committed { out_sql.resize(saved_len); };
    for &op in batcher.ops {
        let ok = if op.op_type == StoreOpType.Delete {
            generate_sqlite_delete_sql(op.cookie, out_sql)
        } else {
            generate_sqlite_insert_sql(op.cookie, out_sql)
        };
        guard ok else { return 0, false; }
    }
    committed = true;
    batcher.total_committed_ops = goose_core::add_sat_i64(batcher.total_committed_ops, op_count);
    batcher.last_commit_ms = now_ms;
    batcher.ops.clear();
    return op_count, true;
}

// Drains all queued `PendingStoreOp` records into `out_ops` and clears `batcher.ops`.
fn drain<C>(batcher: WriteBackBatcher&, now_ms: i64, out_ops: C&) -> i64, bool {
    let op_count = batcher.ops.len;
    guard op_count > 0 else { return 0, true; }
    let saved_len = out_ops.len;
    var committed = false;
    defer if !committed { out_ops.resize(saved_len); };
    for &op in batcher.ops {
        guard out_ops.try_push(op) else { return 0, false; }
    }
    committed = true;
    batcher.total_committed_ops = goose_core::add_sat_i64(batcher.total_committed_ops, op_count);
    batcher.last_commit_ms = now_ms;
    batcher.ops.clear();
    return op_count, true;
}

// ---- outgoing header value formatting & ingestion --------------------------

const wing_cookie_internal::MAX_COOKIE_HEADER_LEN: i64 = 8192;

fn wing_cookie_internal::try_append_cookie_pair<B>(
    out:        B&,
    cookie_val: const cookie::CanonicalCookie&,
    with_delim: bool,
) -> bool {
    guard cookie_val.name.len > 0 || cookie_val.value.len > 0 else {
        return true;
    }
    let delim_len: i64 = if with_delim { 2 } else { 0 };
    let eq_len:    i64 = if cookie_val.name.len > 0 { 1 } else { 0 };
    let pair_len = goose_core::add_sat_i64(cookie_val.name.len, goose_core::add_sat_i64(eq_len, cookie_val.value.len));
    let needed = goose_core::add_sat_i64(delim_len, pair_len);
    guard goose_core::add_sat_i64(out.len, needed) <= cookie_internal::MAX_COOKIE_HEADER_LEN else {
        return false;
    }

    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    if with_delim {
        guard out.try_append("; ") else { return false; }
    }
    if cookie_val.name.len > 0 {
        guard out.try_append(cookie_val.name[..]) && out.try_push('=' as u8) else { return false; }
    }
    guard out.try_append(cookie_val.value[..]) else { return false; }
    committed = true;
    return true;
}

fn wing_cookie_internal::format_cookie_header_from_indices<B>(
    jar:     const cookie::CanonicalCookieJar&,
    indices: const u16[:],
    out:     B&,
) {
    for i in indices.len {
        let idx = indices[i] as i64;
        guard idx >= 0 && idx < jar.cookies.len else { continue; }
        guard cookie_internal::try_append_cookie_pair(out, jar.cookies[idx], out.len > 0) else {
            return;
        }
    }
}

// Formats cookies into an outgoing HTTP Cookie header value per RFC 6265 Section 5.4.
// Stops cleanly before exceeding the 8192-byte limit or buffer capacity.
fn format_cookie_header_value<B>(cookies: const CanonicalCookie[:], out: B&) {
    for &cookie_val in cookies {
        guard cookie_internal::try_append_cookie_pair(out, cookie_val, out.len > 0) else {
            return;
        }
    }
}

// Parses an incoming server-side Cookie request header ("a=1; b=2") into CanonicalCookie structs.
// Unlike parse_canonical_set_cookie (for client Set-Cookie response headers), Cookie headers carry
// no attributes (Domain/Path/Secure/Expires). Keeps the first occurrence on duplicate names and
// stops at max_cookies (default 100). For zero-copy scanning without building CanonicalCookie
// structs, use next_span or find_cookie_value (parser.goose).
//
// Example:
//   raw_header = "a=1; b=2", now_us = 1000
//   appends: CanonicalCookie{name="a", value="1"}, CanonicalCookie{name="b", value="2"}
// Defense(cookie-count-cap): Caps server-side parsed Cookie pairs at 100 to prevent flood
// amplification.
fn parse_server_cookie_header<C>(
    raw_header:  const u8[:],
    now_us:      i64,
    out:         C&,
    max_cookies: i64 = 100,
) {
    guard raw_header.len > 0 else { return; }

    var tok = goose_core::make_byte_tokenizer(raw_header, ';');
    loop {
        let pair_slice, ok = goose_core::token_next(tok);
        guard ok && out.len < max_cookies else { break; }
        guard cookie_internal::parse_single_server_cookie_pair(pair_slice, now_us, out) else { break; }
    }
}

// Parses an incoming Cookie header on the server side with default now_us = 0.
//
// Example:
//   raw_header = "session=xyz"
//   appends: CanonicalCookie{name="session", value="xyz"}
fn parse_server_cookie_header<C>(
    raw_header:  const u8[:],
    out:         C&,
    max_cookies: i64 = 100,
) {
    parse_server_cookie_header(raw_header, 0, out, max_cookies);
}

// Parses an incoming Cookie header into a growable array of CanonicalCookie.
//
// Example:
//   raw_header = "sid=xyz"
//   returns: [CanonicalCookie{name="sid", value="xyz"}]
fn parse_server_cookie_header(raw_header: const u8[:]) -> CanonicalCookie[>..] {
    var out: CanonicalCookie[>..] = [];
    parse_server_cookie_header(raw_header, 0, out);
    return out;
}

// Returns the value of the first cookie matching name, or "" if absent.
fn get_server_cookie(cookies: const CanonicalCookie[:], name: const u8[:]) -> const u8[:] {
    for &cookie_val in cookies {
        if cookie_val.name[..] == name {
            return cookie_val.value[..];
        }
    }
    return "";
}

// ---- netscape cookies.txt format interop -----------------------------------

inline fn wing_cookie_internal::has_netscape_ctl(s: const u8[:]) -> bool {
    for b in s {
        if b < 0x20 || b == 0x7F { return true; }
    }
    return false;
}

inline fn wing_cookie_internal::has_unsafe_netscape_cookie_ctl(cookie_val: const cookie::CanonicalCookie&) -> bool {
    return cookie_internal::has_netscape_ctl(cookie_val.domain[..])
        || cookie_internal::has_netscape_ctl(cookie_val.path[..])
        || cookie_internal::has_netscape_ctl(cookie_val.name[..])
        || cookie_internal::has_netscape_ctl(cookie_val.value[..]);
}

fn wing_cookie_internal::try_append_netscape_scope<B>(cookie_val: const cookie::CanonicalCookie&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let subdom_flag: const u8[:] = if !cookie_val.host_only { "TRUE\t" } else { "FALSE\t" };
    let secure_flag: const u8[:] = if cookie_val.secure { "TRUE\t" } else { "FALSE\t" };
    guard (!cookie_val.httponly || out.try_append("#HttpOnly_"))
        && out.try_append(cookie_val.domain[..])
        && out.try_push('\t')
        && out.try_append(subdom_flag)
        && out.try_append(cookie_val.path[..])
        && out.try_push('\t')
        && out.try_append(secure_flag) else {
        return false;
    }
    committed = true;
    return true;
}

fn wing_cookie_internal::try_append_netscape_cookie_line<B>(c: const cookie::CanonicalCookie&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let expires_sec: i64 = if c.persistent { c.expires_utc / 1000000 } else { 0 };
    guard cookie_internal::try_append_netscape_scope(c, out)
        && cookie_internal::try_append_i64_dec(expires_sec, out)
        && out.try_push('\t')
        && out.try_append(c.name[..])
        && out.try_push('\t')
        && out.try_append(c.value[..])
        && out.try_push('\n') else {
        return false;
    }
    committed = true;
    return true;
}

// Exports cookies as Netscape cookies.txt (curl/wget compatible).
// Netscape format cannot represent SameSite, Priority, SourceScheme, or CHIPS partition keys.
// export_json keeps those attributes, though import_json revalidates entries and replaces
// creation_utc == 0 with now_us. WriteBackBatcher drops a queued InsertOrUpdate+Delete pair without
// emitting a DELETE for rows already stored in SQLite.
// Rolls back out and returns false if buffer capacity is exceeded.
fn export_netscape<B>(jar: const CanonicalCookieJar&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard out.try_append("# Netscape HTTP Cookie File\n")
        && out.try_append("# https://curl.se/docs/http-cookies.html\n")
        && out.try_append("# This file was generated by goose-wing CanonicalCookieJar\n\n") else {
        return false;
    }

    for &cookie_val in jar.cookies {
        guard cookie_internal::has_unsafe_netscape_cookie_ctl(cookie_val)
            || cookie_internal::try_append_netscape_cookie_line(cookie_val, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

inline fn wing_cookie_internal::try_import_netscape_cookie(
    jar:      cookie::CanonicalCookieJar&,
    raw_line: const u8[:],
    now_us:   i64,
) -> bool {
    var parsed_cookie, ok = cookie::try_parse_netscape_cookie_line(raw_line);
    guard ok else { return false; }
    let src_opts = cookie::SourceOptions { is_http_api: true, url_is_secure: parsed_cookie.secure };
    return jar.set_canonical_cookie(parsed_cookie, src_opts, now_us);
}

// Extracts the next non-empty line slice from Netscape cookies.txt, skipping leading CR/LF bytes.
// Advances `pos` past the returned line; leaves `pos` unchanged and returns false at EOF.
//
// Example:
//   content = "\n# comment\r\n", pos = 0
//   returns: "# comment", ok = true, pos = 10
fn wing_cookie_internal::next_netscape_line(content: const u8[:], pos: i64&) -> const u8[:], bool {
    let start_pos = pos;
    guard start_pos >= 0 && start_pos < content.len else { return "", false; }
    let skip = goose_core::find_not_byteset(content[start_pos..], "\r\n");
    guard skip >= 0 else { return "", false; }
    let line_start = start_pos + skip;
    guard line_start >= 0 && line_start < content.len else { return "", false; }
    let eol_rel = goose_core::find_byteset(content[line_start..], "\r\n");
    let line_end = if eol_rel >= 0 { line_start + eol_rel } else { content.len };
    guard line_end >= line_start && line_end <= content.len else { return "", false; }
    pos = line_end;
    return content[line_start..line_end], true;
}

// Imports the next Netscape cookie line at `pos`, incrementing `imported_count` on insert.
// Advances `pos` past the processed line; returns false and leaves `pos` unchanged at EOF.
//
// Example:
//   content = "example.com\tFALSE\t/\tFALSE\t0\ta\t1\n", pos = 0 -> returns: true, pos = 34
fn wing_cookie_internal::import_netscape_step(
    jar:            cookie::CanonicalCookieJar&,
    content:        const u8[:],
    pos:            i64&,
    now_us:         i64,
    imported_count: i64&,
) -> bool {
    let line, has_line = cookie_internal::next_netscape_line(content, pos);
    guard has_line else { return false; }
    if cookie_internal::try_import_netscape_cookie(jar, line, now_us) {
        imported_count += 1;
    }
    return true;
}

// Imports cookies from Netscape cookies.txt format into CanonicalCookieJar.
// Defense(cookie-import-psl-ctl): Rejects public-suffix supercookies and CTL bytes during
// Netscape jar import.
fn import_netscape(jar: CanonicalCookieJar&, content: const u8[:], now_us: i64) -> i64 {
    var imported_count: i64 = 0;
    var pos:            i64 = 0;
    while imported_count < cookie_internal::K_MAX_COOKIES
        && cookie_internal::import_netscape_step(jar, content, pos, now_us, imported_count) {}
    return imported_count;
}

// Parses a single line from Netscape cookies.txt format into a CanonicalCookie.
// Rejects control characters, public suffixes, and payloads exceeding 4096 bytes.
//
// Example:
//   raw_line = ".example.com\tTRUE\t/\tTRUE\t2147483647\tsid\tabc"
//   returns: CanonicalCookie{domain=".example.com", name="sid", value="abc"}, ok = true
fn try_parse_netscape_cookie_line(raw_line: const u8[:]) -> CanonicalCookie, bool {
    var result = CanonicalCookie { .. };
    var line = raw_line;
    guard line.len > 0 && !cookie_internal::has_prohibited_ctl(line) else { return result, false; }

    var is_httponly = false;
    let stripped, has_http_only = line.strip_prefix("#HttpOnly_");
    if has_http_only {
        is_httponly = true;
        line = stripped;
    }
    guard line.len > 0 && line[0] != '#' else { return result, false; }

    let d_part, r1, ok0 = line.split_once_byte('\t');
    let subdom_part, r2, ok1 = r1.split_once_byte('\t');
    let p_part, r3, ok2 = r2.split_once_byte('\t');
    let sec_part, r4, ok3 = r3.split_once_byte('\t');
    let exp_part, r5, ok4 = r4.split_once_byte('\t');
    let n_part, v_part, ok5 = r5.split_once_byte('\t');
    guard ok0 && ok1 && ok2 && ok3 && ok4 && ok5 else { return result, false; }

    let clean_dom, _ = d_part.strip_prefix(".");
    guard clean_dom.len > 0 && clean_dom[0] != '.' && cookie_internal::is_valid_domain_attr(clean_dom) else {
        return result, false;
    }
    guard n_part.len <= cookie_internal::K_MAX_COOKIE_NAME_VAL_LEN
        && v_part.len <= cookie_internal::K_MAX_COOKIE_NAME_VAL_LEN
        && n_part.len + v_part.len <= cookie_internal::K_MAX_COOKIE_NAME_VAL_LEN
        && cookie_internal::is_valid_cookie_name(n_part)
        && cookie_internal::is_valid_cookie_val(v_part) else {
        return result, false;
    }

    guard result.domain.try_set(d_part)
        && result.path.try_set(p_part)
        && result.name.try_set(n_part)
        && result.value.try_set(v_part) else {
        return CanonicalCookie { .. }, false;
    }

    cookie_internal::populate_netscape_cookie_fields(
        result, subdom_part, p_part, sec_part, exp_part, is_httponly,
    );
    goose_core::make_ascii_lowercase(result.domain[..]);

    let psl_check_dom, _ = result.domain[..].strip_prefix(".");
    if !result.host_only && is_public_suffix_domain(psl_check_dom) {
        return CanonicalCookie { .. }, false;
    }
    return result, true;
}

// ---- structured chromium v24 json interop ----------------------------------

inline fn wing_cookie_internal::append_json_bool_field<B>(out: B&, key: const u8[:], val: bool) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    let lit: const u8[:] = if val { "true," } else { "false," };
    guard goose_core::try_format_json_key(out, key) && out.try_append(lit) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn wing_cookie_internal::append_json_str_field<B>(out: B&, key: const u8[:], val: const u8[:]) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard goose_core::try_format_json_key(out, key)
        && goose_core::try_format_json_string(out, val)
        && out.try_push(',') else {
        return false;
    }
    committed = true;
    return true;
}

inline fn wing_cookie_internal::append_json_i64_field<B>(out: B&, key: const u8[:], val: i64) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard goose_core::try_format_json_key(out, key)
        && cookie_internal::try_append_i64_dec(val, out)
        && out.try_push(',') else {
        return false;
    }
    committed = true;
    return true;
}

fn wing_cookie_internal::format_json_cookie_object<B>(cookie_val: const cookie::CanonicalCookie&, out: B&) -> bool {
    guard cookie_val.value.len == 0 || cookie_val.encrypted_value.len == 0 else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    var enc_b64: u8[..512] = [];
    if cookie_val.encrypted_value.len > 0 {
        guard core::try_base64_encode(cookie_val.encrypted_value[..], enc_b64) else { return false; }
    }
    guard out.try_push('{')
        && cookie_internal::append_json_str_field(out, "name", cookie_val.name[..])
        && cookie_internal::append_json_str_field(out, "value", cookie_val.value[..])
        && (enc_b64.len == 0
            || cookie_internal::append_json_str_field(out, "encrypted_value_b64", enc_b64[..]))
        && cookie_internal::append_json_str_field(out, "domain", cookie_val.domain[..])
        && cookie_internal::append_json_str_field(out, "path", cookie_val.path[..])
        && cookie_internal::append_json_i64_field(out, "creation_utc", cookie_val.creation_utc)
        && cookie_internal::append_json_i64_field(out, "last_access_utc", cookie_val.last_access_utc)
        && cookie_internal::append_json_i64_field(out, "last_update_utc", cookie_val.last_update_utc)
        && cookie_internal::append_json_i64_field(out, "expires_utc", cookie_val.expires_utc)
        && cookie_internal::append_json_bool_field(out, "host_only", cookie_val.host_only)
        && cookie_internal::append_json_bool_field(out, "has_path_attr", cookie_val.has_path_attr)
        && cookie_internal::append_json_bool_field(out, "has_domain_attr", cookie_val.has_domain_attr)
        && cookie_internal::append_json_bool_field(out, "persistent", cookie_val.persistent)
        && cookie_internal::append_json_bool_field(out, "secure", cookie_val.secure)
        && cookie_internal::append_json_bool_field(out, "httponly", cookie_val.httponly)
        && cookie_internal::append_json_bool_field(out, "partitioned", cookie_val.partitioned)
        && cookie_internal::append_json_str_field(out, "partition_key", cookie_val.partition_key[..])
        && cookie_internal::append_json_str_field(
            out, "same_site", cookie_internal::same_site_to_string(cookie_val.same_site),
        )
        && cookie_internal::append_json_str_field(
            out, "priority", cookie_internal::priority_to_string(cookie_val.priority),
        )
        && cookie_internal::append_json_str_field(
            out, "source_scheme", cookie_internal::source_scheme_to_string(cookie_val.source_scheme),
        )
        && goose_core::try_format_json_key(out, "source_port")
        && cookie_internal::try_append_i64_dec(cookie_val.source_port as i64, out)
        && out.try_push('}') else {
        return false;
    }
    committed = true;
    return true;
}

// Exports CanonicalCookieJar as structured Chromium V24 JSON, including SameSite, Priority,
// SourceScheme, source_port, partition_key, and encrypted_value_b64.
// Prefer this over export_netscape when modern security attributes matter. Note that round-trips
// are not strictly lossless: import_json revalidates via set_canonical_cookie (so cookies added
// via jar.add may be rejected) and replaces creation_utc == 0 with now_us, which can alter
// SameSite Default 2-minute window sendability.
// Rolls back out and returns false if buffer capacity is exceeded.
fn export_json<B>(jar: const CanonicalCookieJar&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    var ok = out.try_push('[');
    for &cookie_val, idx in jar.cookies {
        guard ok else { return false; }
        ok = (idx == 0 || out.try_push(','))
            && cookie_internal::format_json_cookie_object(cookie_val, out);
    }
    guard ok && out.try_push(']') else { return false; }
    committed = true;
    return true;
}

fn wing_cookie_internal::is_importable_json_cookie(c: const cookie::CanonicalCookie&, read_ok: bool) -> bool {
    guard read_ok && (c.name.len > 0 || c.value.len > 0) else { return false; }
    guard c.value.len == 0 || c.encrypted_value.len == 0 else { return false; }
    return !cookie_internal::has_prohibited_ctl(c.name[..])
        && !cookie_internal::has_prohibited_ctl(c.value[..])
        && !cookie_internal::has_prohibited_ctl(c.path[..]);
}

// Imports cookies from structured Chromium V24 JSON into CanonicalCookieJar.
fn import_json(jar: CanonicalCookieJar&, json_text: const u8[:], now_us: i64) -> i64 {
    guard json_text.len > 0 else { return 0; }
    var json_reader = json::reader(json_text);
    var imported_count: i64 = 0;

    json::each_element(json_reader) {
        guard imported_count < cookie_internal::K_MAX_COOKIES else { return imported_count; }
        var parsed_cookie = CanonicalCookie { .. };
        let read_ok = cookie_internal::read_canonical_cookie_json_object(json_reader, parsed_cookie);
        let src_opts = SourceOptions { is_http_api: true, url_is_secure: parsed_cookie.secure };
        if cookie_internal::is_importable_json_cookie(parsed_cookie, read_ok)
            && jar.set_canonical_cookie(parsed_cookie, src_opts, now_us) {
            imported_count += 1;
        }
    };

    return imported_count;
}

// ---- internal implementation helpers ---------------------------------------

fn wing_cookie_internal::same_site_sqlite_code(same_site: cookie::SameSite) -> i64 {
    return match same_site {
        Lax => 1,
        Strict => 2,
        None => 3,
        _ => 0,
    };
}

fn wing_cookie_internal::source_scheme_sqlite_code(scheme: cookie::SourceScheme) -> i64 {
    return match scheme {
        NonSecure => 1,
        Secure => 2,
        _ => 0,
    };
}

inline fn wing_cookie_internal::try_append_i64_dec<B>(val: i64, out: B&) -> bool {
    var num_buf: u8[..32] = [];
    val.format_i64_dec(num_buf);
    return out.try_append(num_buf[..]);
}

fn wing_cookie_internal::append_sqlite_insert_tail<B>(cookie_val: const cookie::CanonicalCookie&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let sec_flag:     i64 = if cookie_val.secure { 1 } else { 0 };
    let http_flag:    i64 = if cookie_val.httponly { 1 } else { 0 };
    let persist_flag: i64 = if cookie_val.persistent { 1 } else { 0 };
    let prio = cookie_internal::priority_rank(cookie_val.priority) as i64;
    let ss_code = cookie_internal::same_site_sqlite_code(cookie_val.same_site);
    let src_code = cookie_internal::source_scheme_sqlite_code(cookie_val.source_scheme);
    guard out.try_append(", ")
        && cookie_internal::try_append_i64_dec(sec_flag, out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(http_flag, out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(cookie_val.last_access_utc, out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(persist_flag, out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(persist_flag, out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(prio, out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(ss_code, out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(src_code, out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(cookie_val.source_port as i64, out)
        && out.try_append(", ")
        && cookie_internal::try_append_i64_dec(cookie_val.last_update_utc, out)
        && out.try_append(", 0, 0);\n") else {
        return false;
    }
    committed = true;
    return true;
}

inline fn wing_cookie_internal::append_sqlite_encrypted_value<B>(enc: const u8[:], out: B&) -> bool {
    if enc.len == 0 {
        return out.try_append("''");
    }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append("X'") else { return false; }
    for b in enc {
        var hex_pair: u8[..4] = [];
        goose_core::format_u8_hex(b, hex_pair, false);
        if hex_pair.len < 2 {
            guard out.try_push('0') else { return false; }
        }
        guard out.try_append(hex_pair[..]) else { return false; }
    }
    guard out.try_push('\'') else { return false; }
    committed = true;
    return true;
}

inline fn wing_cookie_internal::has_valid_sqlite_cookie_fields(c: const cookie::CanonicalCookie&) -> bool {
    return !c.partition_key[..].contains_byte(0) && !c.domain[..].contains_byte(0)
        && !c.name[..].contains_byte(0) && !c.value[..].contains_byte(0) && !c.path[..].contains_byte(0);
}

inline fn wing_cookie_internal::append_sql_escaped_body<B>(sql_str: const u8[:], out: B&) -> bool {
    guard !sql_str.contains_byte(0) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    for char_byte in sql_str {
        if char_byte == '\'' {
            guard out.try_append("''") else { return false; }
        } else {
            guard out.try_push(char_byte) else { return false; }
        }
    }
    committed = true;
    return true;
}

fn wing_cookie_internal::append_sql_escaped_string<B>(sql_str: const u8[:], out: B&) -> bool {
    guard !sql_str.contains_byte(0) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_push('\'')
        && cookie_internal::append_sql_escaped_body(sql_str, out)
        && out.try_push('\'') else {
        return false;
    }
    committed = true;
    return true;
}

fn wing_cookie_internal::append_sqlite_host_key<B>(cookie_val: const cookie::CanonicalCookie&, out: B&) -> bool {
    guard !cookie_val.domain[..].contains_byte(0) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_push('\'') else { return false; }
    if !cookie_val.host_only && (cookie_val.domain.len == 0 || cookie_val.domain[0] != '.') {
        guard out.try_push('.') else { return false; }
    }
    guard cookie_internal::append_sql_escaped_body(cookie_val.domain[..], out)
        && out.try_push('\'') else {
        return false;
    }
    committed = true;
    return true;
}

fn wing_cookie_internal::coalesce_store_mutation(
    batcher:        cookie::WriteBackBatcher&,
    op_idx:         i64,
    operation_type: cookie::StoreOpType,
    cookie_val:     const cookie::CanonicalCookie&,
) -> bool {
    guard op_idx >= 0 && op_idx < batcher.ops.len else { return false; }
    let existing_op = batcher.ops[op_idx].op_type;
    if operation_type == cookie::StoreOpType.Delete {
        if existing_op == cookie::StoreOpType.InsertOrUpdate {
            cookie_internal::remove_ordered_at(batcher.ops, op_idx);
        }
        batcher.total_coalesced_ops = goose_core::add_sat_i64(batcher.total_coalesced_ops, 1);
        return true;
    }
    let slot .= batcher.ops[op_idx];
    let orig_creation = slot.cookie.creation_utc;
    let orig_seq = slot.cookie.creation_seq;
    slot.cookie = cookie_val;
    if existing_op == cookie::StoreOpType.InsertOrUpdate {
        slot.cookie.creation_utc = orig_creation;
        slot.cookie.creation_seq = orig_seq;
    }
    slot.op_type = cookie::StoreOpType.InsertOrUpdate;
    batcher.total_coalesced_ops = goose_core::add_sat_i64(batcher.total_coalesced_ops, 1);
    return true;
}

fn wing_cookie_internal::are_cookies_store_identical(
    cookie_a: const cookie::CanonicalCookie&,
    cookie_b: const cookie::CanonicalCookie&,
) -> bool {
    if cookie_a.name[..] != cookie_b.name[..] { return false; }
    if cookie_a.host_only != cookie_b.host_only { return false; }
    if cookie_a.path[..] != cookie_b.path[..] { return false; }
    if cookie_a.partition_key[..] != cookie_b.partition_key[..] { return false; }

    let port_match = cookie_a.source_port == -1 || cookie_b.source_port == -1
        || cookie_a.source_port == cookie_b.source_port;
    let scheme_match = cookie_a.source_scheme == cookie::SourceScheme.Unset
        || cookie_b.source_scheme == cookie::SourceScheme.Unset
        || cookie_a.source_scheme == cookie_b.source_scheme;
    if !port_match || !scheme_match { return false; }

    let clean_dom_a = cookie_a.domain[..].trim_byte('.');
    let clean_dom_b = cookie_b.domain[..].trim_byte('.');
    return clean_dom_a.eq_ascii_fold(clean_dom_b);
}

inline fn wing_cookie_internal::push_server_cookie(
    out: cookie::CanonicalCookie[>..]&,
    c:   const cookie::CanonicalCookie&,
) -> bool {
    out.push(c);
    return true;
}

inline fn wing_cookie_internal::push_server_cookie<C>(out: C&, c: const cookie::CanonicalCookie&) -> bool {
    return out.try_push(c);
}

// Parses a single name=value cookie pair into out if valid and not already present.
// Returns false only when `out` reached capacity and cannot accept more cookies.
//
// Example:
//   pair_slice = "user=alice", now_us = 1000
//   returns: true (appends CanonicalCookie{name="user", value="alice"})
fn wing_cookie_internal::parse_single_server_cookie_pair<C>(
    pair_slice: const u8[:],
    now_us:     i64,
    out:        C&,
) -> bool {
    if cookie_internal::has_prohibited_ctl(pair_slice) { return true; }
    let clean_pair = pair_slice.trim_lws();
    guard clean_pair.len > 0 else { return true; }

    let lhs, rhs, has_eq = clean_pair.split_once_byte('=');
    guard has_eq else { return true; }
    let cookie_name = lhs.trim_lws();
    let cookie_val = rhs.trim_lws();
    guard cookie_name.len > 0 && cookie_name.len <= cookie_internal::K_MAX_COOKIE_NAME_VAL_LEN
        && cookie_val.len <= cookie_internal::K_MAX_COOKIE_NAME_VAL_LEN
        && cookie_name.len + cookie_val.len <= cookie_internal::K_MAX_COOKIE_NAME_VAL_LEN
        && cookie_internal::is_valid_cookie_name(cookie_name)
        && cookie_internal::is_valid_cookie_val(cookie_val) else {
        return true;
    }

    for &existing in out {
        if existing.name[..] == cookie_name {
            return true;
        }
    }

    var new_cookie = cookie::CanonicalCookie { .. };
    guard new_cookie.name.try_set(cookie_name) && new_cookie.value.try_set(cookie_val) else { return true; }
    new_cookie.creation_utc = now_us;
    new_cookie.last_access_utc = now_us;
    new_cookie.last_update_utc = now_us;
    return cookie_internal::push_server_cookie(out, new_cookie);
}

fn wing_cookie_internal::populate_netscape_cookie_fields(
    cookie_ref:  cookie::CanonicalCookie&,
    subdom_flag: const u8[:],
    path_val:    const u8[:],
    secure_flag: const u8[:],
    expires_str: const u8[:],
    is_httponly: bool,
) {
    if path_val.len > 0 {
        cookie_ref.has_path_attr = true;
    }
    cookie_ref.has_domain_attr = !subdom_flag.eq_ascii_fold("false");
    cookie_ref.host_only = subdom_flag.eq_ascii_fold("false");
    cookie_ref.secure = secure_flag.eq_ascii_fold("true");
    cookie_ref.httponly = is_httponly;
    cookie_ref.source_scheme = if cookie_ref.secure {
        cookie::SourceScheme.Secure
    } else {
        cookie::SourceScheme.NonSecure
    };
    cookie_ref.source_port = if cookie_ref.secure { 443 } else { 80 };

    let expires_sec, parse_ok = expires_str.parse_i64_dec();
    if parse_ok && expires_sec > 0 {
        let safe_sec = min(expires_sec, 9000000000000);
        cookie_ref.expires_utc = goose_core::mul_sat_i64(safe_sec, 1000000);
        cookie_ref.persistent = true;
    }
}

fn wing_cookie_internal::peek_json_byte(r: json::Reader&) -> u8 {
    let cur = r.pos;
    guard cur >= 0 && cur < r.text.len else {
        r.pos = r.text.len;
        return 0;
    }
    let skip = goose_core::find_not_byteset(r.text[cur..], " \t\r\n");
    let pos = if skip >= 0 { goose_core::add_sat_i64(cur, skip) } else { r.text.len };
    guard pos >= 0 && pos < r.text.len else {
        r.pos = r.text.len;
        return 0;
    }
    let ch = r.text[pos];
    r.pos = pos;
    return ch;
}

fn wing_cookie_internal::open_json_object(r: json::Reader&) -> bool {
    guard cookie_internal::peek_json_byte(r) == '{' else {
        json::fail(r, "expected '{'");
        return false;
    }
    r.pos += 1;
    if cookie_internal::peek_json_byte(r) == '}' { r.pos += 1; return false; }
    return true;
}

fn wing_cookie_internal::next_json_object_sep(r: json::Reader&) -> bool {
    let sep = cookie_internal::peek_json_byte(r);
    if sep == ',' { r.pos += 1; return true; }
    if sep == '}' { r.pos += 1; } else { json::fail(r, "expected ',' or '}'"); }
    return false;
}

fn wing_cookie_internal::read_json_member_key_span(r: json::Reader&) -> i64, i64, bool {
    guard cookie_internal::peek_json_byte(r) == '"' else {
        json::fail(r, "expected a key");
        return 0, 0, false;
    }
    let start = r.pos + 1;
    let end, escaped = json::scan_string(r.text, start);
    guard start >= 0 && end >= start && end <= r.text.len else {
        json::fail(r, "bad string");
        return 0, 0, false;
    }
    if escaped && !json::valid_escapes(r.text, start, end) {
        json::fail(r, "bad string");
        return 0, 0, false;
    }
    r.pos = end + 1;
    guard cookie_internal::peek_json_byte(r) == ':' else {
        json::fail(r, "expected ':'");
        return 0, 0, false;
    }
    r.pos += 1;
    return start, end, true;
}

fn wing_cookie_internal::read_json_object_step(
    json_reader:   json::Reader&,
    parsed_cookie: cookie::CanonicalCookie&,
    enum_scratch:  u8[..256]&,
    ok:            bool&,
) -> bool {
    let start, end, key_ok = cookie_internal::read_json_member_key_span(json_reader);
    guard key_ok && start >= 0 && end >= start && end <= json_reader.text.len else {
        return false;
    }
    cookie_internal::read_json_cookie_member(
        json_reader, json_reader.text[start..end], parsed_cookie, enum_scratch, ok,
    );
    return cookie_internal::next_json_object_sep(json_reader);
}

fn wing_cookie_internal::read_json_object_body(
    json_reader:   json::Reader&,
    parsed_cookie: cookie::CanonicalCookie&,
    enum_scratch:  u8[..256]&,
) -> bool {
    var ok = true;
    while cookie_internal::read_json_object_step(json_reader, parsed_cookie, enum_scratch, ok) {}
    return ok;
}

fn wing_cookie_internal::read_canonical_cookie_json_object(r: json::Reader&, c: cookie::CanonicalCookie&) -> bool {
    guard cookie_internal::open_json_object(r) else {
        return r.error.len == 0;
    }
    var enum_scratch: u8[..256] = [];
    let ok = cookie_internal::read_json_object_body(r, c, enum_scratch);
    return ok && r.error.len == 0;
}

fn wing_cookie_internal::read_json_cookie_string_member(
    json_reader:  json::Reader&,
    key:          const u8[:],
    cookie_ref:   cookie::CanonicalCookie&,
    enum_scratch: u8[..256]&,
    ok:           bool&,
) -> bool {
    if key == "name" {
        if !goose_core::read_json_string_into(json_reader, cookie_ref.name) { ok = false; }
        return true;
    }
    if key == "value" {
        if !goose_core::read_json_string_into(json_reader, cookie_ref.value) { ok = false; }
        return true;
    }
    if key == "encrypted_value_b64" {
        var b64_tmp: u8[..512] = [];
        if !goose_core::read_json_string_into(json_reader, b64_tmp) ||
            !core::base64_decode(b64_tmp[..], cookie_ref.encrypted_value) {
            ok = false;
        }
        return true;
    }
    if key == "encrypted_value" {
        if !goose_core::read_json_string_into(json_reader, cookie_ref.encrypted_value) { ok = false; }
        return true;
    }
    if key == "domain" {
        if !goose_core::read_json_string_into(json_reader, cookie_ref.domain) { ok = false; }
        return true;
    }
    if key == "path" {
        if !goose_core::read_json_string_into(json_reader, cookie_ref.path) { ok = false; return true; }
        if cookie_ref.path.len > 0 { cookie_ref.has_path_attr = true; }
        return true;
    }
    if key == "partition_key" {
        if !goose_core::read_json_string_into(json_reader, cookie_ref.partition_key) { ok = false; }
        return true;
    }
    if key == "same_site" {
        guard goose_core::read_json_string_into(json_reader, enum_scratch) else { ok = false; return true; }
        cookie_ref.same_site = if enum_scratch[..].eq_ascii_fold("default") {
            cookie::SameSite.Default
        } else {
            cookie::parse_same_site(enum_scratch[..])
        };
        return true;
    }
    if key == "priority" {
        guard goose_core::read_json_string_into(json_reader, enum_scratch) else { ok = false; return true; }
        cookie_ref.priority = cookie::parse_priority(enum_scratch[..]);
        return true;
    }
    if key == "source_scheme" {
        guard goose_core::read_json_string_into(json_reader, enum_scratch) else { ok = false; return true; }
        cookie_ref.source_scheme = cookie_internal::parse_source_scheme(enum_scratch[..]);
        return true;
    }
    return false;
}

fn wing_cookie_internal::read_json_cookie_scalar_member(
    json_reader: json::Reader&,
    key:         const u8[:],
    cookie_ref:  cookie::CanonicalCookie&,
) -> bool {
    if key == "has_path_attr" { cookie_ref.has_path_attr = json::read_bool(json_reader); return true; }
    if key == "has_domain_attr" { cookie_ref.has_domain_attr = json::read_bool(json_reader); return true; }
    if key == "creation_utc" { cookie_ref.creation_utc = json::read_int(json_reader); return true; }
    if key == "last_access_utc" { cookie_ref.last_access_utc = json::read_int(json_reader); return true; }
    if key == "last_update_utc" { cookie_ref.last_update_utc = json::read_int(json_reader); return true; }
    if key == "expires_utc" { cookie_ref.expires_utc = json::read_int(json_reader); return true; }
    if key == "host_only" { cookie_ref.host_only = json::read_bool(json_reader); return true; }
    if key == "persistent" { cookie_ref.persistent = json::read_bool(json_reader); return true; }
    if key == "secure" { cookie_ref.secure = json::read_bool(json_reader); return true; }
    if key == "httponly" { cookie_ref.httponly = json::read_bool(json_reader); return true; }
    if key == "partitioned" { cookie_ref.partitioned = json::read_bool(json_reader); return true; }
    if key == "source_port" {
        let port = json::read_int(json_reader);
        cookie_ref.source_port = if port >= -1 && port <= 65535 { port as i32 } else { -1 };
        return true;
    }
    return false;
}

fn wing_cookie_internal::read_json_cookie_member(
    json_reader:  json::Reader&,
    key:          const u8[:],
    cookie_ref:   cookie::CanonicalCookie&,
    enum_scratch: u8[..256]&,
    ok:           bool&,
) {
    if cookie_internal::read_json_cookie_string_member(json_reader, key, cookie_ref, enum_scratch, ok) {
        return;
    }
    if !cookie_internal::read_json_cookie_scalar_member(json_reader, key, cookie_ref) {
        json::skip_value(json_reader);
    }
}
