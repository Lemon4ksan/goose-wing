// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Gregorian calendar enums, month/weekday names, and civil calendar math (Howard Hinnant).
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";

// Gregorian calendar month. `month_number` maps variants to 1..12; `month_name` and
// `month_short_name` return English full and 3-letter names (matching HTTP-date IMF-fixdate).
enum Month {
    // Month 1 ("January" / "Jan").
    January,
    // Month 2 ("February" / "Feb").
    February,
    // Month 3 ("March" / "Mar").
    March,
    // Month 4 ("April" / "Apr").
    April,
    // Month 5 ("May" / "May").
    May,
    // Month 6 ("June" / "Jun").
    June,
    // Month 7 ("July" / "Jul").
    July,
    // Month 8 ("August" / "Aug").
    August,
    // Month 9 ("September" / "Sep").
    September,
    // Month 10 ("October" / "Oct").
    October,
    // Month 11 ("November" / "Nov").
    November,
    // Month 12 ("December" / "Dec").
    December,
}

// Day of the week indexed from Sunday=0 through Saturday=6 by `weekday_from_number`.
enum Weekday {
    // Day 0 ("Sunday" / "Sun").
    Sunday,
    // Day 1 ("Monday" / "Mon").
    Monday,
    // Day 2 ("Tuesday" / "Tue").
    Tuesday,
    // Day 3 ("Wednesday" / "Wed").
    Wednesday,
    // Day 4 ("Thursday" / "Thu").
    Thursday,
    // Day 5 ("Friday" / "Fri").
    Friday,
    // Day 6 ("Saturday" / "Sat").
    Saturday,
}

fn month_number(month_val: Month) -> i64 {
    var idx: i64 = 1;
    const for <N, V> in variants<Month> {
        let v: Month = default<V>();
        if month_val == v { return idx; }
        idx += 1;
    }
    return 1;
}

// Converts a 1-based month number to `Month` with Euclidean wrap-around mod 12
// (0 and 12 wrap to `December`, 13 wraps to `January`). Never fails; callers that must reject
// out-of-range inputs should check `1 <= month_num && month_num <= 12` before calling.
fn month_from_number(month_num: i64) -> Month {
    let target = (goose_core::rem_euclid_i64(month_num, 12) + 11) % 12;
    var idx: i64 = 0;
    const for <N, V> in variants<Month> {
        if target == idx { return default<V>(); }
        idx += 1;
    }
    return Month.January;
}

fn month_name(month_val: Month) -> const u8[:] {
    return match month_val {
        const for <N, V> in variants<Month> {
            V => N,
        },
    };
}

fn month_short_name(month_val: Month) -> const u8[:] {
    let name = month_name(month_val);
    guard name.len >= 3 else { return name; }
    return name[..3];
}

// Converts a 0-based weekday number (Sunday=0 .. Saturday=6) to `Weekday` using Euclidean
// modulo 7 (so negative values wrap safely). Unlike `month_from_number`, this is 0-based.
fn weekday_from_number(weekday_num: i64) -> Weekday {
    let norm = goose_core::rem_euclid_i64(weekday_num, 7);
    var idx: i64 = 0;
    const for <N, V> in variants<Weekday> {
        if norm == idx { return default<V>(); }
        idx += 1;
    }
    return Weekday.Sunday;
}

fn weekday_name(weekday_val: Weekday) -> const u8[:] {
    return match weekday_val {
        const for <N, V> in variants<Weekday> {
            V => N,
        },
    };
}

fn weekday_short_name(weekday_val: Weekday) -> const u8[:] {
    let name = weekday_name(weekday_val);
    guard name.len >= 3 else { return name; }
    return name[..3];
}

// ---- civil calendar math (Howard Hinnant) ----------------------------------

// Converts between proleptic Gregorian calendar (year, month, day) and days since
// Unix epoch (1970-01-01) in O(1) time without loops, lookup tables, or heap allocations.
// Reference: Howard Hinnant, "chrono-Compatible Low-Level Date Algorithms" (2013).
fn days_to_civil(days_since_epoch: i64) -> i64, i64, i64 {
    let shifted_days = goose_core::add_sat_i64(days_since_epoch, 719468);
    let era = goose_core::div_euclid_i64(shifted_days, 146097);
    let day_of_era = shifted_days % 146097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    var year_val = goose_core::add_sat_i64(year_of_era, goose_core::mul_sat_i64(era, 400));
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day_val = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month_val = if month_prime < 10 { month_prime + 3 } else { month_prime - 9 };
    if month_val <= 2 { year_val = goose_core::add_sat_i64(year_val, 1); }
    return year_val, month_val, day_val;
}

fn civil_to_days(year_val: i64, month_val: i64, day_val: i64) -> i64 {
    let m0 = goose_core::sub_sat_i64(month_val, 1);
    let year_carry = goose_core::div_euclid_i64(m0, 12);
    let adjusted_month = (m0 % 12) + 1;
    var adjusted_year = goose_core::add_sat_i64(year_val, year_carry);
    if adjusted_month <= 2 { adjusted_year = goose_core::sub_sat_i64(adjusted_year, 1); }
    let era = goose_core::div_euclid_i64(adjusted_year, 400);
    let year_of_era = adjusted_year % 400;
    let m_shift = if adjusted_month > 2 { adjusted_month - 3 } else { adjusted_month + 9 };
    let day_of_year = goose_core::add_sat_i64((153 * m_shift + 2) / 5, goose_core::sub_sat_i64(day_val, 1));
    let day_of_era = goose_core::add_sat_i64(365 * year_of_era + year_of_era / 4 - year_of_era / 100, day_of_year);
    return goose_core::sub_sat_i64(goose_core::add_sat_i64(goose_core::mul_sat_i64(era, 146097), day_of_era), 719468);
}

fn is_leap_year(year_val: i64) -> bool {
    return (year_val % 4 == 0 && year_val % 100 != 0) || (year_val % 400 == 0);
}

fn days_in_month(year_val: i64, month_val: i64) -> i64 {
    match month_val {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if is_leap_year(year_val) { 29 } else { 28 },
        _ => 0,
    }
}
