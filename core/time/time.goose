// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Absolute wall-clock instant, timezone offsets, Date and Time models.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import os;
import core.time.sim;

// ---- time: wall-clock instant & civil projection ---------------------------

// Represents an absolute instant in time with an explicit timezone offset.
// Monotonic time is strictly separated into Stopwatch and Deadline.
struct Time {
    wall_sec:  i64 = 0,   // Seconds elapsed since Unix epoch 1970-01-01 00:00:00 UTC.
    nsec:      i32 = 0,   // Subsecond fractional nanoseconds in range [0, 999_999_999].
    tz_offset: i32 = 0,   // Seconds east of UTC (e.g. +10800 for UTC+3, -18000 for UTC-5; 0 = UTC).
}

fn now() -> Time {
    if sim_clock_is_active() {
        return unix_nano(sim_now_ns());
    }
    return unix_nano(time_ns());
}

// unix returns the local Time corresponding to the given Unix time,
// secs_count seconds and nano_count nanoseconds since January 1, 1970 UTC.
//
// It is valid to pass nano_count outside the range [0, 999_999_999].
// Negative nanoseconds are normalized properly without two's complement sign
// inversion: passing INT64_MIN (-9223372036854775808) correctly normalizes
// seconds into the past without wrapping into future timestamps.
//
// Zero allocations. O(1) arithmetic complexity.
fn unix(secs_count: i64, nano_count: i64 = 0) -> Time {
    let sec_delta = goose_core::div_euclid_i64(nano_count, 1000000000);
    let nsec_rem = goose_core::rem_euclid_i64(nano_count, 1000000000);
    return Time {
        wall_sec:  goose_core::add_sat_i64(secs_count, sec_delta),
        nsec:      nsec_rem as i32,
        tz_offset: 0,
    };
}

inline fn unix_scaled(count: i64, units_per_sec: i64, nanos_per_unit: i64) -> Time {
    return Time {
        wall_sec:  goose_core::div_euclid_i64(count, units_per_sec),
        nsec:      goose_core::mul_sat_i64(goose_core::rem_euclid_i64(count, units_per_sec), nanos_per_unit) as i32,
        tz_offset: 0,
    };
}

fn unix_milli(millis_count: i64) -> Time { return unix_scaled(millis_count, 1000, 1000000); }
fn unix_micro(micros_count: i64) -> Time { return unix_scaled(micros_count, 1000000, 1000); }
fn unix_nano(nanos_count: i64) -> Time { return unix_scaled(nanos_count, 1000000000, 1); }

fn date(
    year_val:  i64,
    month_val: Month,
    day_val:   i64,
    hour_val:  i64 = 0,
    min_val:   i64 = 0,
    sec_val:   i64 = 0,
    nsec_val:  i64 = 0,
    tz_offset: i32 = 0,
) -> Time {
    return date(year_val, month_number(month_val), day_val, hour_val, min_val, sec_val, nsec_val, tz_offset);
}

fn date(
    year_val:  i64,
    month_num: i64,
    day_val:   i64,
    hour_val:  i64 = 0,
    min_val:   i64 = 0,
    sec_val:   i64 = 0,
    nsec_val:  i64 = 0,
    tz_offset: i32 = 0,
) -> Time {
    let days_count = civil_to_days(year_val, month_num, day_val);
    let day_secs = goose_core::mul_sat_i64(days_count, 86400);
    let hms_secs = goose_core::add_sat_i64(
        goose_core::add_sat_i64(goose_core::mul_sat_i64(hour_val, 3600), goose_core::mul_sat_i64(min_val, 60)),
        sec_val,
    );
    let total_secs = goose_core::sub_sat_i64(goose_core::add_sat_i64(day_secs, hms_secs), tz_offset);
    var result_time = unix(total_secs, nsec_val);
    result_time.tz_offset = tz_offset;
    return result_time;
}

// Decomposes local instant into civil components: year, month, day, hour, minute, second.
fn civil_parts(time_val: Time) -> i64, i64, i64, i64, i64, i64 {
    let local_secs = goose_core::add_sat_i64(time_val.wall_sec, time_val.tz_offset);
    let days_count = goose_core::div_euclid_i64(local_secs, 86400);
    let remainder_secs = goose_core::rem_euclid_i64(local_secs, 86400);

    let year_val, month_val, day_val = days_to_civil(days_count);
    let hour_val = goose_core::div_euclid_i64(remainder_secs, 3600);
    let min_val = goose_core::div_euclid_i64(goose_core::rem_euclid_i64(remainder_secs, 3600), 60);
    let sec_val = goose_core::rem_euclid_i64(remainder_secs, 60);
    return year_val, month_val, day_val, hour_val, min_val, sec_val;
}

fn year(time_val: Time) -> i64 { let year_val, _, _, _, _, _ = civil_parts(time_val); return year_val; }
fn month(time_val: Time) -> Month {
    let _, month_val, _, _, _, _ = civil_parts(time_val);
    return month_from_number(month_val);
}
fn month_number(time_val: Time) -> i64 { let _, month_val, _, _, _, _ = civil_parts(time_val); return month_val; }
fn day(time_val: Time) -> i64 { let _, _, day_val, _, _, _ = civil_parts(time_val); return day_val; }
fn weekday(time_val: Time) -> Weekday {
    let local_secs = goose_core::add_sat_i64(time_val.wall_sec, time_val.tz_offset);
    let days_count = goose_core::div_euclid_i64(local_secs, 86400);
    let day_mod = goose_core::add_sat_i64(goose_core::rem_euclid_i64(days_count, 7), 4);
    let weekday_num = goose_core::rem_euclid_i64(day_mod, 7);
    return weekday_from_number(weekday_num);
}

fn clock(time_val: Time) -> i64, i64, i64 {
    let _, _, _, hour_val, min_val, sec_val = civil_parts(time_val);
    return hour_val, min_val, sec_val;
}

fn hour(time_val: Time) -> i64 { let _, _, _, hour_val, _, _ = civil_parts(time_val); return hour_val; }
fn minute(time_val: Time) -> i64 { let _, _, _, _, min_val, _ = civil_parts(time_val); return min_val; }
fn second(time_val: Time) -> i64 { let _, _, _, _, _, sec_val = civil_parts(time_val); return sec_val; }

inline fn scale_wall_time_sat(wall_sec: i64, sub_units: i64, scale: i64) -> i64 {
    if wall_sec < 0 && sub_units > 0 {
        let next_scaled = goose_core::mul_sat_i64(goose_core::add_sat_i64(wall_sec, 1), scale);
        return goose_core::sub_sat_i64(next_scaled, goose_core::sub_sat_i64(scale, sub_units));
    }
    return goose_core::add_sat_i64(goose_core::mul_sat_i64(wall_sec, scale), sub_units);
}

fn unix(time_val: Time) -> i64 { return time_val.wall_sec; }
fn unix_milli(time_val: Time) -> i64 {
    return scale_wall_time_sat(time_val.wall_sec, goose_core::div_euclid_i64(time_val.nsec, 1000000), 1000);
}
fn unix_micro(time_val: Time) -> i64 {
    return scale_wall_time_sat(time_val.wall_sec, goose_core::div_euclid_i64(time_val.nsec, 1000), 1000000);
}
fn unix_nano(time_val: Time) -> i64 {
    return scale_wall_time_sat(time_val.wall_sec, time_val.nsec, 1000000000);
}
fn is_zero(time_val: Time) -> bool { return time_val.wall_sec == 0 && time_val.nsec == 0; }

// --- Time Arithmetic ---

inline fn normalize_wall_time(sec_in: i64, nsec_in: i64, tz_offset: i32) -> Time {
    var sec_val = sec_in;
    var nsec_val = nsec_in;
    if nsec_val >= NANOS_PER_SEC {
        sec_val = goose_core::add_sat_i64(sec_val, 1);
        nsec_val = goose_core::sub_sat_i64(nsec_val, NANOS_PER_SEC);
    } else if nsec_val < 0 {
        sec_val = goose_core::sub_sat_i64(sec_val, 1);
        nsec_val = goose_core::add_sat_i64(nsec_val, NANOS_PER_SEC);
    }
    return Time { wall_sec: sec_val, nsec: nsec_val as i32, tz_offset: tz_offset };
}

fn add(time_val: Time, dur: Duration) -> Time {
    let dur_sec = goose_core::div_euclid_i64(dur.nanos, NANOS_PER_SEC);
    let dur_nsec = goose_core::rem_euclid_i64(dur.nanos, NANOS_PER_SEC);
    return normalize_wall_time(
        goose_core::add_sat_i64(time_val.wall_sec, dur_sec),
        goose_core::add_sat_i64(time_val.nsec, dur_nsec),
        time_val.tz_offset,
    );
}

// The duration elapsed between two Time points (time_val - other_time).
// Clamps to Duration.max or Duration.min if the difference exceeds the representable range.
// Defense(time-sub-overflow): Guards cross-sign deltas in saturating u64 and uses
// sub_sat_i64/mul_sat_i64/add_sat_i64 so extreme Time pairs clamp without signed overflow.
fn sub(time_val: Time, other_time: Time) -> Duration {
    let nsec_diff = goose_core::sub_sat_i64(time_val.nsec, other_time.nsec);
    if time_val.wall_sec >= 0 && other_time.wall_sec < 0 {
        let neg_other = goose_core::sub_sat_i64(0, other_time.wall_sec);
        if goose_core::add_sat_u64(time_val.wall_sec as u64, neg_other as u64) > (MAX_WALL_SEC_FOR_NANOS as u64) {
            return Duration { nanos: DURATION_MAX_NANOS };
        }
    } else if time_val.wall_sec < 0 && other_time.wall_sec >= 0 {
        let neg_self = goose_core::sub_sat_i64(0, time_val.wall_sec);
        if goose_core::add_sat_u64(other_time.wall_sec as u64, neg_self as u64) > (MAX_WALL_SEC_FOR_NANOS as u64) {
            return Duration { nanos: DURATION_MIN_NANOS };
        }
    }
    let sec_diff = goose_core::sub_sat_i64(time_val.wall_sec, other_time.wall_sec);
    if sec_diff > MAX_WALL_SEC_FOR_NANOS || (sec_diff == MAX_WALL_SEC_FOR_NANOS && nsec_diff > 854775807) {
        return Duration { nanos: DURATION_MAX_NANOS };
    }
    let min_wall = goose_core::sub_sat_i64(0, MAX_WALL_SEC_FOR_NANOS);
    let min_nsec = goose_core::sub_sat_i64(0, 854775808);
    if sec_diff < min_wall || (sec_diff == min_wall && nsec_diff < min_nsec) {
        return Duration { nanos: DURATION_MIN_NANOS };
    }
    return Duration { nanos: goose_core::add_sat_i64(goose_core::mul_sat_i64(sec_diff, NANOS_PER_SEC), nsec_diff) };
}

fn sub(time_val: Time, dur: Duration) -> Time {
    let dur_sec = goose_core::div_euclid_i64(dur.nanos, NANOS_PER_SEC);
    let dur_nsec = goose_core::rem_euclid_i64(dur.nanos, NANOS_PER_SEC);
    return normalize_wall_time(
        goose_core::sub_sat_i64(time_val.wall_sec, dur_sec),
        goose_core::sub_sat_i64(time_val.nsec, dur_nsec),
        time_val.tz_offset,
    );
}

fn days_in_month(time_val: Time) -> i64 {
    let year_val, month_val, _, _, _, _ = civil_parts(time_val);
    return days_in_month(year_val, month_val);
}

fn is_leap_year(time_val: Time) -> bool {
    return is_leap_year(time_val.year());
}

fn since(time_val: Time) -> Duration {
    return now().sub(time_val);
}

// Three-way comparison hook (-1 for earlier, 0 for equal, +1 for later).
// std::sort automatically utilizes this hook.
fn compare(time_val: Time, other_time: Time) -> i64 {
    if time_val.wall_sec != other_time.wall_sec {
        return if time_val.wall_sec < other_time.wall_sec { -1 } else { 1 };
    }
    if time_val.nsec != other_time.nsec {
        return if time_val.nsec < other_time.nsec { -1 } else { 1 };
    }
    return 0;
}

fn before(time_val: Time, other_time: Time) -> bool {
    return compare(time_val, other_time) < 0;
}

fn after(time_val: Time, other_time: Time) -> bool {
    return compare(time_val, other_time) > 0;
}

fn utc(time_val: Time) -> Time {
    var utc_time = time_val;
    utc_time.tz_offset = 0;
    return utc_time;
}

fn tz_offset(time_val: Time) -> i32 {
    return time_val.tz_offset;
}
