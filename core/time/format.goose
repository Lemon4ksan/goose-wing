// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 3339 / ISO 8601 and RFC 9110 HTTP-Date codecs and formatters.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";

// ---- codecs: RFC 3339 & RFC 9110 HTTP-Date (public API) --------------------

// Formats Time into an RFC 3339 / ISO 8601 string (e.g. "2026-10-22T23:18:18Z").
fn format_rfc3339<B>(out: B&, time_val: Time) {
    let year_val, month_val, day_val, hour_val, min_val, sec_val = civil_parts(time_val);
    append_4d(out, year_val);
    out.push('-');
    append_2d(out, month_val);
    out.push('-');
    append_2d(out, day_val);
    out.push('T');
    append_2d(out, hour_val);
    out.push(':');
    append_2d(out, min_val);
    out.push(':');
    append_2d(out, sec_val);

    if time_val.tz_offset == 0 {
        out.push('Z');
    } else {
        var offset_val: i64 = time_val.tz_offset as i64;
        if offset_val < 0 {
            out.push('-');
            offset_val = -offset_val;
        } else {
            out.push('+');
        }
        let offset_hours = offset_val / 3600;
        let offset_mins = (offset_val % 3600) / 60;
        append_2d(out, offset_hours);
        out.push(':');
        append_2d(out, offset_mins);
    }
}

// Universal format hook for Time: used automatically by print(time_val) and str(time_val).
fn format<B>(out: B&, time_val: Time) {
    format_rfc3339(out, time_val);
}

fn format<B>(out: B&, month_val: Month) {
    out.append(month_name(month_val));
}

fn format<B>(out: B&, weekday_val: Weekday) {
    out.append(weekday_name(weekday_val));
}

inline fn is_valid_rfc3339_clock(hour_val: i64, min_val: i64, sec_val: i64, offset_val: i32) -> bool {
    guard hour_val >= 0 && hour_val <= 23 && min_val >= 0 && min_val <= 59 else { return false; }
    if sec_val >= 0 && sec_val < 60 { return true; }
    guard sec_val == 60 else { return false; }
    let hm_secs = goose_core::add_sat_i64(
        goose_core::mul_sat_i64(hour_val, 3600),
        goose_core::mul_sat_i64(min_val, 60),
    );
    let utc_hm = goose_core::sub_sat_i64(hm_secs, offset_val);
    return goose_core::rem_euclid_i64(utc_hm, 86400) == 86340;
}

// Parses an RFC 3339 / ISO 8601 string into a Time.
//
// Example:
//   raw_str = "2026-10-30T16:00:00Z"
//   returns: Time { ... }, ok = true
fn parse_rfc3339(raw_str: const u8[:]) -> Time, bool {
    let text = raw_str;
    guard text.len >= 19 else { return Time { .. }, false; }

    let is_delim = text[4] == '-' && text[7] == '-' &&
                   (text[10] == 'T' || text[10] == 't' || text[10] == ' ') &&
                   text[13] == ':' && text[16] == ':';
    guard is_delim else { return Time { .. }, false; }

    let year_val, ok_year = parse_digits(text[..4]);
    let month_val, ok_month = parse_digits(text[5..7]);
    let day_val, ok_day = parse_digits(text[8..10]);
    let hour_val, ok_hour = parse_digits(text[11..13]);
    let min_val, ok_min = parse_digits(text[14..16]);
    let sec_val, ok_sec = parse_digits(text[17..19]);

    guard ok_year && ok_month && ok_day && ok_hour && ok_min && ok_sec else { return Time { .. }, false; }
    let valid_date = year_val >= 1 && month_val >= 1 && month_val <= 12 &&
        day_val >= 1 && day_val <= days_in_month(year_val, month_val);
    guard valid_date else { return Time { .. }, false; }

    let nsec_val, cursor, ok_frac = parse_fractional_nanos(text, 19);
    guard ok_frac && cursor >= 0 && cursor < text.len else { return Time { .. }, false; }

    let offset_val, ok_offset = parse_timezone_offset(text[cursor..]);
    guard ok_offset && is_valid_rfc3339_clock(hour_val, min_val, sec_val, offset_val) else {
        return Time { .. }, false;
    }

    let days_count = civil_to_days(year_val, month_val, day_val);
    let hm_secs = goose_core::add_sat_i64(
        goose_core::mul_sat_i64(hour_val, 3600),
        goose_core::mul_sat_i64(min_val, 60),
    );
    let clock_secs = goose_core::sub_sat_i64(goose_core::add_sat_i64(hm_secs, sec_val), offset_val);
    let total_secs = goose_core::add_sat_i64(goose_core::mul_sat_i64(days_count, 86400), clock_secs);

    return Time {
        wall_sec:  total_secs,
        nsec:      nsec_val as i32,
        tz_offset: offset_val,
    }, true;
}

// Formats Time into RFC 9110 Section 5.6.7 / RFC 1123 IMF-fixdate (e.g. "Thu, 22 Oct 2026 23:18:18 GMT").
// Always formats in UTC/GMT regardless of local timezone offset.
fn format_http<B>(out: B&, time_val: Time) {
    let utc_time = time_val.utc();
    let year_val, month_val, day_val, hour_val, min_val, sec_val = civil_parts(utc_time);
    let weekday_val = utc_time.weekday();

    out.append(weekday_short_name(weekday_val));
    out.append(", ");
    append_2d(out, day_val);
    out.push(' ');
    out.append(month_short_name(month_from_number(month_val)));
    out.push(' ');
    append_4d(out, year_val);
    out.push(' ');
    append_2d(out, hour_val);
    out.push(':');
    append_2d(out, min_val);
    out.push(':');
    append_2d(out, sec_val);
    out.append(" GMT");
}

// Parses RFC 9110 Section 5.6.7 HTTP-Date formats (IMF-fixdate, RFC 850, asctime).
// Returns (Time, false) if the string is malformed or represents an invalid calendar date.
//
// Example:
//   raw_str = "Sun, 06 Nov 1994 08:49:37 GMT"
//   returns: Time { ... }, ok = true
// Defense(http-date-strict): Requires a single SP after ',' without trimming, full 6..9-byte
// weekday names for RFC 850, and fixed 2-digit days per RFC 9110 Section 5.6.7.
fn parse_http_date(raw_str: const u8[:]) -> Time, bool {
    let text = goose_core::trim_lws(raw_str);
    guard text.len >= 24 else { return Time { .. }, false; }

    let comma_idx = goose_core::index_of_byte(text, ',');
    if comma_idx > 0 {
        guard comma_idx < text.len else { return Time { .. }, false; }
        let tail = text[comma_idx..];
        guard tail.len >= 2 && tail[1] == ' ' else { return Time { .. }, false; }
        let day_prefix = text[..comma_idx];
        let rest = tail[2..];
        if goose_core::contains_byte(rest, '-') {
            let expected_wday = parse_weekday_name(day_prefix);
            guard expected_wday >= 0 else { return Time { .. }, false; }
            return parse_rfc850_date(rest, expected_wday);
        }
        let expected_wday = parse_weekday_short(day_prefix);
        guard expected_wday >= 0 else { return Time { .. }, false; }
        return parse_imf_fixdate(rest, expected_wday);
    }

    return parse_asctime_date(text);
}

// ---- internal implementation helpers ---------------------------------------
// Formatting helpers, unit multipliers, and sub-parsers.

inline fn append_2d<B>(out: B&, value: i64) {
    let clamped_val = min(max(0, value), 99);
    out.push(('0' as i64 + clamped_val / 10) as u8);
    out.push(('0' as i64 + clamped_val % 10) as u8);
}

inline fn append_4d<B>(out: B&, value: i64) {
    let clamped_val = min(max(0, value), 9999);
    out.push(('0' as i64 + (clamped_val / 1000) % 10) as u8);
    out.push(('0' as i64 + (clamped_val / 100) % 10) as u8);
    out.push(('0' as i64 + (clamped_val / 10) % 10) as u8);
    out.push(('0' as i64 + clamped_val % 10) as u8);
}

fn append_trimmed_fraction<B>(out: B&, fraction_val: i64, num_digits: i64) {
    guard fraction_val > 0 && num_digits >= 1 && num_digits <= 9 else { return; }
    var digits: u8[9] = [0; 9];
    var current_val = fraction_val as u64;
    for digit_idx in num_digits {
        let array_idx = num_digits - 1 - digit_idx;
        guard array_idx >= 0 && array_idx < 9 else { break; }
        digits[array_idx] = ((current_val % 10) + ('0' as u64)) as u8;
        current_val /= 10;
    }
    var emit_len = num_digits;
    while emit_len > 0 && digits[emit_len - 1] == '0' {
        emit_len -= 1;
    }
    if emit_len > 0 && emit_len <= 9 {
        out.push('.');
        out.append(digits[..emit_len]);
    }
}

// Example:
//   str_val = "1234"
//   returns: 1234, ok = true
fn parse_digits(str_val: const u8[:]) -> i64, bool {
    guard str_val.len > 0 else { return 0, false; }
    let max_i64 = 9223372036854775807;
    var val: i64 = 0;
    for idx in str_val.len {
        let ch = str_val[idx];
        guard ch >= '0' && ch <= '9' else { return 0, false; }
        let digit_val = (ch - '0') as i64;
        guard val <= (max_i64 - digit_val) / 10 else { return 0, false; }
        val = val * 10 + digit_val;
    }
    return val, true;
}

// Example:
//   token = "Sun"
//   returns: 0
fn parse_weekday_short(token: const u8[:]) -> i64 {
    guard token.len == 3 else { return -1; }
    var idx: i64 = 0;
    const for <N, V> in variants<Weekday> {
        if goose_core::starts_with_fold(N, token) { return idx; }
        idx += 1;
    }
    return -1;
}

// Example:
//   token = "Sunday"
//   returns: 0
fn parse_weekday_name(token: const u8[:]) -> i64 {
    guard token.len >= 6 && token.len <= 9 else { return -1; }
    var idx: i64 = 0;
    const for <N, V> in variants<Weekday> {
        if goose_core::eq_ascii_fold(token, N) { return idx; }
        idx += 1;
    }
    return -1;
}

// Example:
//   text = ".500", start_pos = 0
//   returns: 500000000, cursor = 4, ok = true
fn parse_fractional_nanos(text: const u8[:], start_pos: i64) -> i64, i64, bool {
    var cursor = start_pos;
    if cursor < 0 || cursor >= text.len || (text[cursor] != '.' && text[cursor] != ',') {
        return 0, cursor, true;
    }
    cursor++;
    let digit_start = cursor;
    var nsec_val: i64 = 0;
    var scale:    i64 = 100000000;
    let tail = text[digit_start..];
    for ch in tail {
        guard ch >= '0' && ch <= '9' else { break; }
        if scale > 0 {
            nsec_val += (ch - '0') * scale;
            scale /= 10;
        }
        cursor++;
    }
    guard cursor > digit_start else { return 0, cursor, false; }
    return nsec_val, cursor, true;
}

// Example:
//   tz_text = "+02:00"
//   returns: 7200, ok = true
fn parse_timezone_offset(tz_text: const u8[:]) -> i32, bool {
    guard tz_text.len > 0 else { return 0, false; }
    let tz_char = tz_text[0];
    if tz_char == 'Z' || tz_char == 'z' {
        guard tz_text.len == 1 else { return 0, false; }
        return 0, true;
    }
    guard tz_char == '+' || tz_char == '-' else { return 0, false; }

    let sign = if tz_char == '-' { -1 } else { 1 };
    guard tz_text.len >= 3 else { return 0, false; }
    let off_hours, ok_tz_h = parse_digits(tz_text[1..3]);
    guard ok_tz_h && off_hours <= 23 else { return 0, false; }

    var off_mins: i64 = 0;
    if tz_text.len == 3 {
        off_mins = 0;
    } else if tz_text.len == 5 {
        let parsed_mins, ok_tz_m = parse_digits(tz_text[3..5]);
        guard ok_tz_m && parsed_mins <= 59 else { return 0, false; }
        off_mins = parsed_mins;
    } else if tz_text.len == 6 && tz_text[3] == ':' {
        let parsed_mins, ok_tz_m = parse_digits(tz_text[4..6]);
        guard ok_tz_m && parsed_mins <= 59 else { return 0, false; }
        off_mins = parsed_mins;
    } else {
        return 0, false;
    }

    let offset_seconds = sign * (off_hours * 3600 + off_mins * 60);
    return offset_seconds as i32, true;
}

// Example:
//   token = "Jan"
//   returns: 1
fn parse_month_name(token: const u8[:]) -> i64 {
    guard token.len == 3 else { return 0; }
    var idx: i64 = 1;
    const for <N, V> in variants<Month> {
        if goose_core::starts_with_fold(N, token) { return idx; }
        idx += 1;
    }
    return 0;
}

fn make_validated_civil_time(
    year_val:      i64,
    month_val:     i64,
    day_val:       i64,
    hour_val:      i64,
    min_val:       i64,
    sec_val:       i64,
    expected_wday: i64,
) -> Time, bool {
    guard year_val >= 1 else { return Time { .. }, false; }
    guard month_val >= 1 && month_val <= 12 else { return Time { .. }, false; }
    guard day_val >= 1 && day_val <= days_in_month(year_val, month_val) else { return Time { .. }, false; }
    let valid_clock = hour_val >= 0 && hour_val <= 23 &&
        min_val >= 0 && min_val <= 59 && sec_val >= 0 && sec_val <= 60;
    guard valid_clock else { return Time { .. }, false; }
    guard sec_val < 60 || (hour_val == 23 && min_val == 59) else { return Time { .. }, false; }

    let days_count = civil_to_days(year_val, month_val, day_val);
    let wday = goose_core::rem_euclid_i64(goose_core::add_sat_i64(goose_core::rem_euclid_i64(days_count, 7), 4), 7);
    guard wday == expected_wday else { return Time { .. }, false; }

    let hm_secs = goose_core::add_sat_i64(
        goose_core::mul_sat_i64(hour_val, 3600),
        goose_core::mul_sat_i64(min_val, 60),
    );
    let day_secs = goose_core::mul_sat_i64(days_count, 86400);
    let total_secs = goose_core::add_sat_i64(day_secs, goose_core::add_sat_i64(hm_secs, sec_val));
    return unix(total_secs, 0), true;
}

// Example:
//   rest = "06 Nov 1994 08:49:37 GMT", expected_wday = 0
//   returns: Time { ... }, ok = true
fn parse_imf_fixdate(rest: const u8[:], expected_wday: i64) -> Time, bool {
    guard rest.len == 24 else { return Time { .. }, false; }
    guard rest[2] == ' ' && rest[6] == ' ' && rest[11] == ' ' && rest[14] == ':' &&
        rest[17] == ':' && goose_core::eq_ascii_fold(rest[20..24], " GMT") else {
        return Time { .. }, false;
    }
    let day_val, ok_day = parse_digits(rest[..2]);
    let month_val = parse_month_name(rest[3..6]);
    let year_val, ok_year = parse_digits(rest[7..11]);
    let hour_val, ok_hour = parse_digits(rest[12..14]);
    let min_val, ok_min = parse_digits(rest[15..17]);
    let sec_val, ok_sec = parse_digits(rest[18..20]);

    guard ok_day && month_val > 0 && ok_year && ok_hour && ok_min && ok_sec else {
        return Time { .. }, false;
    }
    return make_validated_civil_time(year_val, month_val, day_val, hour_val, min_val, sec_val, expected_wday);
}

inline fn resolve_rfc850_two_digit_year(parsed_year: i64, ref_year: i64) -> i64 {
    let century = goose_core::mul_sat_i64(goose_core::div_euclid_i64(ref_year, 100), 100);
    let candidate = goose_core::add_sat_i64(century, parsed_year);
    if candidate > goose_core::add_sat_i64(ref_year, 50) {
        return goose_core::sub_sat_i64(candidate, 100);
    }
    if candidate < goose_core::sub_sat_i64(ref_year, 49) {
        return goose_core::add_sat_i64(candidate, 100);
    }
    return candidate;
}

// Example:
//   rest = "06-Nov-94 08:49:37 GMT", expected_wday = 0
//   returns: Time { ... }, ok = true
fn parse_rfc850_date(rest: const u8[:], expected_wday: i64) -> Time, bool {
    guard rest.len == 22 else { return Time { .. }, false; }
    guard rest[2] == '-' && rest[6] == '-' && rest[9] == ' ' && rest[12] == ':' &&
        rest[15] == ':' && goose_core::eq_ascii_fold(rest[18..22], " GMT") else {
        return Time { .. }, false;
    }
    let day_val, ok_day = parse_digits(rest[..2]);
    let month_val = parse_month_name(rest[3..6]);
    let parsed_year, ok_year = parse_digits(rest[7..9]);
    let hour_val, ok_hour = parse_digits(rest[10..12]);
    let min_val, ok_min = parse_digits(rest[13..15]);
    let sec_val, ok_sec = parse_digits(rest[16..18]);
    guard ok_day && month_val > 0 && ok_year && ok_hour && ok_min && ok_sec else {
        return Time { .. }, false;
    }
    let year_val = resolve_rfc850_two_digit_year(parsed_year, now().utc().year());
    return make_validated_civil_time(year_val, month_val, day_val, hour_val, min_val, sec_val, expected_wday);
}

// Example:
//   text = "Sun Nov  6 08:49:37 1994"
//   returns: Time { ... }, ok = true
fn parse_asctime_date(text: const u8[:]) -> Time, bool {
    guard text.len == 24 else { return Time { .. }, false; }
    guard text[3] == ' ' && text[7] == ' ' && text[10] == ' ' &&
        text[13] == ':' && text[16] == ':' && text[19] == ' ' else {
        return Time { .. }, false;
    }
    let expected_wday = parse_weekday_short(text[..3]);
    guard expected_wday >= 0 else { return Time { .. }, false; }
    let month_val = parse_month_name(text[4..7]);
    guard month_val > 0 else { return Time { .. }, false; }

    let day_part = if text[8] == ' ' { text[9..10] } else { text[8..10] };
    let valid_d0 = text[8] == ' ' || (text[8] >= '0' && text[8] <= '9');
    guard valid_d0 && text[9] >= '0' && text[9] <= '9' else { return Time { .. }, false; }
    let day_val, ok_day = parse_digits(day_part);
    guard ok_day else { return Time { .. }, false; }

    let hour_val, ok_hour = parse_digits(text[11..13]);
    let min_val, ok_min = parse_digits(text[14..16]);
    let sec_val, ok_sec = parse_digits(text[17..19]);
    let year_val, ok_year = parse_digits(text[20..24]);
    guard ok_hour && ok_min && ok_sec && ok_year else { return Time { .. }, false; }

    return make_validated_civil_time(year_val, month_val, day_val, hour_val, min_val, sec_val, expected_wday);
}
